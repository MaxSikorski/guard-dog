//! Each endpoint runs a credential-free gate. Core also needs confirmation
//! from the authenticated reply after the privilege check.

use crate::creds::SensorCredentials;
use crate::http::{CallError, Client, Request, Response};
use crate::json::{field_str, parse_bounded};
use crate::scan::Unidentified;
use crate::table::{self, CANARY_CALLS, CredentialKind, SensorRow};
use crate::target::LabTarget;
use crate::tls::PinnedCert;
use gd_core::catalog::{
    self, Call, CallKind, Entry, HttpMethod, Pattern, Probe, ProbeKind, ReplyMatch,
};
use gd_core::{SensorId, UnknownReason, Untrusted};
use serde_json::Value;
use std::sync::LazyLock;

/// The JSON-RPC methods the scan may call: the two a narrow login reads, then
/// the canaries.
const RPC_METHODS: [&str; 2] = ["getnetworkinfo", "getblockchaininfo"];

/// The fixed method name matching `name`, if the scan may call it.
pub(crate) fn rpc_method(name: &str) -> Option<&'static str> {
    RPC_METHODS
        .into_iter()
        .chain(CANARY_CALLS)
        .find(|method| *method == name)
}

/// The fixed media type for a catalog `accept` value, if the client can send it.
fn media(accept: Option<&str>) -> Option<&'static str> {
    match accept {
        None | Some("application/json") => Some("application/json"),
        Some("application/nostr+json") => Some("application/nostr+json"),
        Some(_) => None,
    }
}

/// The request on the wire, before the pin and credential. HTTP and
/// NIP-11 use the same GET, including the client's default Accept header.
#[derive(Clone, Copy, Eq, PartialEq)]
enum WireCall<'a> {
    Http(HttpMethod, &'a str, &'static str),
    Rpc(&'static str),
}

fn wire_call(call: &Call) -> Option<WireCall<'_>> {
    match call.kind() {
        CallKind::Http {
            method,
            path,
            accept,
        } => Some(WireCall::Http(*method, path, media(accept.as_deref())?)),
        CallKind::Rpc { method } => Some(WireCall::Rpc(rpc_method(method)?)),
        _ => None,
    }
}

impl WireCall<'_> {
    fn request(self) -> Option<Request> {
        match self {
            Self::Http(HttpMethod::Get, path, accept) => {
                Some(Request::get(path).ok()?.accept(accept))
            }
            Self::Http(HttpMethod::Post, path, accept) => {
                Some(Request::post_empty_object(path).ok()?.accept(accept))
            }
            Self::Rpc(method) => Request::json_rpc(method).ok(),
        }
    }
}

pub(crate) fn version_request(call: &Call) -> Option<Request> {
    wire_call(call)?.request()
}

/// A loaded entry may refine matching, but cannot choose what constitutes
/// evidence for a sensor. Check the complete primary request and probe set
/// before calling anything. Other ports and secondary sources are irrelevant.
fn reviewed_requests(entry: &Entry, row: SensorRow) -> bool {
    use HttpMethod::{Get, Post};
    use SensorId::{BitcoindRpc, ClnRest, LndRest, Nip11, Nut06};
    use WireCall::{Http, Rpc};
    use catalog::Source;

    let version = entry.version_call();
    let Some(call) = version.call().call() else {
        return false;
    };
    let field = if row.sensor == BitcoindRpc {
        "subversion"
    } else {
        "version"
    };
    if version.call().field() != field
        || (version.credential() == "none") != (row.credential == CredentialKind::None)
        || version.tls().is_some() != matches!(row.sensor, LndRest | ClnRest)
    {
        return false;
    }
    // The loader can bind identity and version to one document only when
    // the kind and call agree literally, even for equivalent wire spellings.
    let same_document = |probe: &Probe, field: &str| {
        probe.kind().as_str() == version.source().as_str()
            && probe.call() == Some(call)
            && probe.field() == field
            && probe.needs_credential() == (row.credential != CredentialKind::None)
    };
    let probes = entry.identity_probes();
    match (
        row.sensor,
        version.source(),
        wire_call(call),
        probes.as_slice(),
    ) {
        (BitcoindRpc, Source::Rpc, Some(Rpc("getnetworkinfo")), [challenge, confirm]) => {
            challenge.kind() == ProbeKind::RpcChallenge
                && challenge.call() == Some(call)
                && same_document(confirm, "subversion")
        }
        (ClnRest, Source::Http, Some(Http(Post, "/v1/getinfo", "application/json")), [pin]) => {
            pin.kind() == ProbeKind::TlsPin
        }
        (
            LndRest,
            Source::Http,
            Some(Http(Get, "/v2/versioner/version", "application/json")),
            [pin, state],
        ) => pin.kind() == ProbeKind::TlsPin && is_lnd_state(state),
        (Nut06, Source::Http, Some(Http(Get, "/v1/info", "application/json")), [probe]) => {
            same_document(probe, "version")
        }
        (Nip11, Source::Nip11, Some(Http(Get, "/", "application/nostr+json")), [probe]) => {
            same_document(probe, "software")
        }
        _ => false,
    }
}

/// Independent of the loaded patterns, including when a catalog edit is
/// built into the binary. The catalog must also match the very same field.
pub(crate) fn reviewed_identity(sensor: SensorId, text: &Untrusted<String>) -> bool {
    static CORE: LazyLock<Option<Pattern>> = LazyLock::new(|| {
        Pattern::new(concat!(
            r"^/Satoshi:(?:0\.[0-9]+|2[2-9]|[3-9][0-9]|[1-9][0-9]{2,})",
            r"(?:\.[0-9A-Za-z.]*)?(?:\([^/]*\))?/$"
        ))
        .ok()
    });
    static NUTSHELL: LazyLock<Option<Pattern>> =
        LazyLock::new(|| Pattern::new(r"^Nutshell/[0-9A-Za-z.+~-]{1,64}$").ok());
    static STRFRY: LazyLock<Option<Pattern>> =
        LazyLock::new(|| Pattern::new(r"^git\+https://github\.com/hoytech/strfry(\.git)?$").ok());
    let pattern = match sensor {
        SensorId::BitcoindRpc => &CORE,
        SensorId::Nut06 => &NUTSHELL,
        SensorId::Nip11 => &STRFRY,
        _ => return false,
    };
    pattern.as_ref().is_some_and(|p| p.matches(text).is_read())
}

/// Match the original bounded field again. A catalog refinement can reject
/// a version, but cannot admit a new spelling or silently change the capture.
pub(crate) fn reviewed_version(sensor: SensorId, field: &Untrusted<String>) -> Option<&str> {
    use SensorId::{BitcoindRpc, ClnRest, LndRest, Nip11, Nut06};
    static VERSIONS: LazyLock<[(SensorId, Option<Pattern>); 5]> = LazyLock::new(|| {
        [
            (
                BitcoindRpc,
                r"^/Satoshi:(?P<version>0\.\d+\.\d+|[1-9]\d*\.\d+)(?:\.0)?/$",
            ),
            (
                ClnRest,
                r"^v(?P<version>\d+\.\d+(?:\.\d+)?(?:rc\d+)?(?:-\d+-g[0-9a-f]{7,})?(?:-modded)?)$",
            ),
            (LndRest, r"^(?P<version>\d+\.\d+\.\d+-beta(?:\.rc\d+)?)$"),
            (Nut06, r"^Nutshell/(?P<version>\d+\.\d+\.\d+)$"),
            (
                Nip11,
                r"^(?P<version>\d+\.\d+\.\d+(?:-\d+-g[0-9a-f]{7,})?)$",
            ),
        ]
        .map(|(id, regex)| (id, Pattern::new_version(regex).ok()))
    });
    let (_, pattern) = VERSIONS.iter().find(|(id, _)| *id == sensor)?;
    pattern.as_ref()?.version(field).read()
}

/// Is the media type JSON or Nostr JSON, with at most `; charset=utf-8`?
fn media_ok(content_type: Option<&Untrusted<String>>) -> bool {
    let Some(value) = content_type else {
        return false;
    };
    // expose_untrusted: compared case-insensitively with two fixed media types and one
    // fixed parameter; nothing is kept, returned or shown.
    let value = value.expose_untrusted();
    let (media, parameter) = match value.split_once(';') {
        Some((media, parameter)) => (media, Some(parameter)),
        None => (value.as_str(), None),
    };
    let media = media.trim_ascii();
    (media.eq_ignore_ascii_case("application/json")
        || media.eq_ignore_ascii_case("application/nostr+json"))
        && parameter
            .is_none_or(|parameter| parameter.trim_ascii().eq_ignore_ascii_case("charset=utf-8"))
}

/// A string field of a bounded reply, still outside text.
pub(crate) fn field(document: &Value, dotted: &str) -> Option<Untrusted<String>> {
    field_str(document, dotted).map(|value| Untrusted::new(value.to_owned()))
}

/// The JSON of a gate reply that may be read: status 200, a JSON media type
/// and a bounded document.
fn gate_document(response: &Response) -> Option<Value> {
    if response.status != 200 || !media_ok(response.content_type.as_ref()) {
        return None;
    }
    parse_bounded(&response.body).ok()
}

/// The lab's JSON-RPC replies need an explicit null error and an object
/// result. The general catalog reader also accepts an omitted error.
pub(crate) fn rpc_document(response: &Response) -> Option<Value> {
    let document = gate_document(response)?;
    (document.get("error")?.is_null() && document.get("result")?.is_object()).then_some(document)
}

/// Compare the validated version token with the other field in the same
/// document. Malformed fields and two readable but different versions have
/// different outcomes.
pub(crate) fn cross_check(
    kind: CredentialKind,
    token: &str,
    document: &Value,
    creds: &SensorCredentials,
) -> Result<(), UnknownReason> {
    use UnknownReason::{Conflict, Unparsable};
    let agrees = match kind {
        CredentialKind::BitcoindLogin => {
            let n = document
                .get("result")
                .and_then(|result| result.get("version"))
                .and_then(Value::as_u64)
                .filter(|n| (1..10_000_000).contains(n))
                .ok_or(Unparsable)?;
            core_version(n) == token
        }
        CredentialKind::LndMacaroon => {
            if document.get("commit").is_none() {
                return Ok(());
            }
            let commit = field(document, "commit").ok_or(Unparsable)?;
            if commit.byte_len() > catalog::MAX_REPLY {
                return Err(Unparsable);
            }
            // expose_untrusted: check for credential echoes and match the fixed LND tag
            // or hash grammar in memory. No commit text becomes evidence or an error.
            let commit = commit.expose_untrusted();
            if creds.echoed_in(commit) {
                return Err(Unparsable);
            }
            if commit.is_empty() || lower_hash(commit) {
                return Ok(());
            }
            lnd_tag(commit).ok_or(Unparsable)? == token
        }
        CredentialKind::ClnRune | CredentialKind::None => return Ok(()),
    };
    if agrees { Ok(()) } else { Err(Conflict) }
}

fn core_version(n: u64) -> String {
    if n < 220_000 {
        // Before 22 the major is necessarily zero and the last two
        // digits are the build number.
        return format!("0.{}.{}", n / 10_000, n / 100 % 100);
    }
    let (major, minor, patch) = (n / 10_000, n / 100 % 100, n % 100);
    if patch == 0 {
        format!("{major}.{minor}")
    } else {
        format!("{major}.{minor}.{patch}")
    }
}

fn lower_hash(text: &str) -> bool {
    (7..=40).contains(&text.len()) && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn decimal(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

/// vX.Y.Z-beta[.rcN][-N-gHASH][-dirty]. Compare digits as text, including
/// any leading zeroes. No outside number needs to fit a machine integer.
fn lnd_tag(commit: &str) -> Option<&str> {
    let text = commit.strip_prefix('v')?;
    let text = text.strip_suffix("-dirty").unwrap_or(text);
    let tag = if let Some((prefix, hash)) = text.split_once("-g") {
        let (tag, distance) = prefix.rsplit_once('-')?;
        if !decimal(distance) || !lower_hash(hash) {
            return None;
        }
        tag
    } else {
        text
    };
    let beta = match tag.split_once(".rc") {
        Some((beta, rc)) if decimal(rc) => beta,
        Some(_) => return None,
        None => tag,
    };
    let mut parts = beta.strip_suffix("-beta")?.split('.');
    (decimal(parts.next()?)
        && decimal(parts.next()?)
        && decimal(parts.next()?)
        && parts.next().is_none())
    .then_some(tag)
}

/// Why a credentialed reply gave no document.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReplyFailure {
    /// No connection, a timeout, or no TLS session with the pinned certificate.
    NoReply,
    /// HTTP 401 or 403.
    NoPermission,
    /// Any other reply that can't be read.
    Unparsable,
    /// A body over the size limit.
    TooBig,
}

/// A completed HTTP call can confirm a service even if its JSON is unreadable.
pub(crate) fn successful_http(response: &Response, post: bool) -> bool {
    response.status == 200 || (post && response.status == 201)
}

/// The JSON of a credentialed reply: status 200 (or 201 for a POST), a JSON
/// media type and a bounded document.
pub(crate) fn credentialed_document(
    reply: &Result<Response, CallError>,
    post: bool,
) -> Result<Value, ReplyFailure> {
    let response = match reply {
        Ok(response) => response,
        Err(CallError::BodyTooBig) => return Err(ReplyFailure::TooBig),
        Err(
            CallError::NotLab
            | CallError::Connect
            | CallError::Timeout
            | CallError::PinMismatch
            | CallError::Tls,
        ) => return Err(ReplyFailure::NoReply),
        Err(_) => return Err(ReplyFailure::Unparsable),
    };
    if matches!(response.status, 401 | 403) {
        return Err(ReplyFailure::NoPermission);
    }
    if !successful_http(response, post) || !media_ok(response.content_type.as_ref()) {
        return Err(ReplyFailure::Unparsable);
    }
    parse_bounded(&response.body).map_err(|_| ReplyFailure::Unparsable)
}

/// What one gate probe got.
#[derive(Clone)]
enum Answer {
    /// The probe's reply field, still outside text.
    Field(Untrusted<String>),
    /// The `tls-pin` marker, after a completed pinned handshake.
    Marker(Untrusted<String>),
    /// Connection refused or timed out.
    NoReply,
    /// The pinned handshake met another certificate.
    PinMismatch,
    /// A reply came back, but the probe's field could not be read from it.
    Unreadable,
    /// A reply of another shape: an `rpc-challenge` that was not a 401 with a
    /// `WWW-Authenticate` header.
    NoMatch,
    /// Guard Dog could not make this probe's call.
    NotRun,
}

impl Answer {
    fn text(&self) -> Option<&Untrusted<String>> {
        match self {
            Self::Field(text) | Self::Marker(text) => Some(text),
            _ => None,
        }
    }
}

fn error_answer(error: CallError) -> Answer {
    match error {
        CallError::PinMismatch => Answer::PinMismatch,
        CallError::NotLab | CallError::Connect | CallError::Timeout => Answer::NoReply,
        _ => Answer::Unreadable,
    }
}

/// Reads a gate probe's field from its call's reply (the reply rules for
/// gate replies).
fn read_gate_reply(probe: &Probe, reply: &Result<Response, CallError>) -> Answer {
    let response = match reply {
        Ok(response) => response,
        Err(error) => return error_answer(*error),
    };
    match probe.kind() {
        ProbeKind::RpcChallenge => match (&response.www_authenticate, response.status) {
            (Some(value), 401) => Answer::Field(value.clone()),
            _ => Answer::NoMatch,
        },
        ProbeKind::Http | ProbeKind::Nip11 => gate_document(response)
            .and_then(|document| field(&document, probe.field()))
            .map_or(Answer::Unreadable, Answer::Field),
        ProbeKind::Rpc | ProbeKind::Grpc | ProbeKind::TlsPin => Answer::NotRun,
    }
}

/// Proof that a TLS handshake against an entry's pinned certificate completed
/// on this endpoint. Made only from a successful pinned call or handshake.
struct HandshakeDone(());

/// The reply of a `tls-pin` probe. The only place the marker is made, and only
/// from a completed pinned handshake.
fn pin_marker(_proof: &HandshakeDone) -> Untrusted<String> {
    Untrusted::new(catalog::TLS_PIN_MARKER.to_owned())
}

/// The gate calls made on one endpoint. Identical calls (the same call and
/// the same pinned certificate, never a credential) are made once and their
/// reply reused; so is the pinned handshake.
#[derive(Default)]
struct GateCalls {
    calls: Vec<(Call, Option<CredentialKind>, Result<Response, CallError>)>,
    handshakes: Vec<(CredentialKind, Result<(), CallError>)>,
}

impl GateCalls {
    // All gate calls are unauthenticated, on this target only. Each
    // credential kind has at most one pin for the duration of a scan.
    fn index_of(&self, call: WireCall<'_>, pin: Option<CredentialKind>) -> Option<usize> {
        self.calls
            .iter()
            .position(|(made, kind, _)| *kind == pin && wire_call(made) == Some(call))
    }

    /// The index of `call`'s reply, making the call if it was not made yet.
    fn call(
        &mut self,
        client: &mut Client,
        target: LabTarget,
        call: &Call,
        pin: Option<(CredentialKind, &PinnedCert)>,
    ) -> Option<usize> {
        let kind = pin.map(|(kind, _)| kind);
        let wire = wire_call(call)?;
        if matches!(wire, WireCall::Http(HttpMethod::Post, ..)) {
            return None;
        }
        if let Some(index) = self.index_of(wire, kind) {
            return Some(index);
        }
        let mut request = wire.request()?;
        if let Some((_, cert)) = pin {
            request = request.pinned(cert.clone());
        }
        let reply = client.call(&target, &request);
        self.calls.push((call.clone(), kind, reply));
        Some(self.calls.len() - 1)
    }

    fn reply_at(&self, index: usize) -> Option<&Result<Response, CallError>> {
        self.calls.get(index).map(|(_, _, reply)| reply)
    }

    fn reply(
        &self,
        call: &Call,
        kind: Option<CredentialKind>,
    ) -> Option<&Result<Response, CallError>> {
        self.reply_at(self.index_of(wire_call(call)?, kind)?)
    }

    /// The pinned handshake alone, once per endpoint and certificate.
    fn handshake(
        &mut self,
        client: &mut Client,
        target: LabTarget,
        kind: CredentialKind,
        cert: &PinnedCert,
    ) -> Result<HandshakeDone, CallError> {
        let result = match self.handshakes.iter().find(|(made, _)| *made == kind) {
            Some((_, result)) => *result,
            None => {
                let result = client.handshake(&target, cert);
                self.handshakes.push((kind, result));
                result
            }
        };
        result.map(|()| HandshakeDone(()))
    }
}

/// How one attempted entry's gate went.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GateResult {
    /// Every gate probe matched.
    Matched,
    /// A gate reply was read and is not this entry's.
    NoMatch,
    /// A gate reply could not be read.
    Unreadable,
    /// Every gate call was refused or timed out.
    NoReply,
    /// The pinned handshake met another certificate.
    PinMismatch,
    /// The entry needs a pinned certificate and none was given: no connection.
    NoPin,
    /// Guard Dog could not run this entry's gate.
    NotChecked,
}

/// What the gate decided for one endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GateDecision {
    /// Exactly one attempted entry matched and every other plainly did not:
    /// its index.
    Gated(usize),
    /// Two or more attempted entries matched.
    Ambiguous,
    /// No entry may be sent a credential, and why.
    Unrecognized(Unidentified),
}

/// The order in which unmatched results explain an endpoint: a reply that came
/// back says more than none, and trying says more than not trying.
const PRECEDENCE: [(GateResult, Unidentified); 6] = [
    (GateResult::PinMismatch, Unidentified::PinMismatch),
    (GateResult::Unreadable, Unidentified::Unreadable),
    (GateResult::NoMatch, Unidentified::NoMatch),
    (GateResult::NoReply, Unidentified::NoReply),
    (GateResult::NoPin, Unidentified::NoPin),
    (GateResult::NotChecked, Unidentified::NotChecked),
];

fn strongest(results: &[GateResult]) -> Option<Unidentified> {
    PRECEDENCE
        .iter()
        .find(|(result, _)| results.contains(result))
        .map(|(_, why)| *why)
}

/// Decides an endpoint's gate from each attempted entry's result. One match
/// gates only when every other attempted entry plainly did not match: one
/// beside an unread, silent or unattempted entry could still be that other
/// product, so it gets no credential either.
pub(crate) fn decide_gate(results: &[GateResult]) -> GateDecision {
    let mut matched = results
        .iter()
        .enumerate()
        .filter(|(_, result)| **result == GateResult::Matched)
        .map(|(index, _)| index);
    let first = matched.next();
    if matched.next().is_some() {
        return GateDecision::Ambiguous;
    }
    match first {
        Some(index) => {
            let others: Vec<GateResult> = results
                .iter()
                .copied()
                .filter(|result| !matches!(result, GateResult::Matched | GateResult::NoMatch))
                .collect();
            match strongest(&others) {
                None => GateDecision::Gated(index),
                Some(why) => GateDecision::Unrecognized(why),
            }
        }
        None => GateDecision::Unrecognized(strongest(results).unwrap_or(Unidentified::NotChecked)),
    }
}

/// One attempted entry's gate.
struct EntryGate<'e> {
    entry: &'e Entry,
    row: SensorRow,
    /// Whose certificate the entry's calls were pinned to.
    pin: Option<CredentialKind>,
    result: GateResult,
    /// One per `gate_probes()` item, in order; empty when nothing was sent.
    answers: Vec<Answer>,
}

/// The macaroon gate needs this exact field from this exact request on
/// the version endpoint. An arbitrary HTTP probe cannot stand in for it.
fn is_lnd_state(probe: &Probe) -> bool {
    probe.kind() == ProbeKind::Http
        && probe.field() == "state"
        && probe.call().and_then(wire_call)
            == Some(WireCall::Http(
                HttpMethod::Get,
                "/v1/state",
                "application/json",
            ))
}

/// A catalog pattern may narrow these gates, never widen them.
fn reviewed_gate_value(sensor: SensorId, probe: &Probe, text: &Untrusted<String>) -> bool {
    let allowed: &[&str] = match (sensor, probe.kind()) {
        (SensorId::Nut06 | SensorId::Nip11, _) => return reviewed_identity(sensor, text),
        (SensorId::LndRest | SensorId::ClnRest, ProbeKind::TlsPin) => return true,
        (SensorId::BitcoindRpc, ProbeKind::RpcChallenge) => &[r#"Basic realm="jsonrpc""#],
        (SensorId::LndRest, ProbeKind::Http) => &[
            "NON_EXISTING",
            "LOCKED",
            "UNLOCKED",
            "RPC_ACTIVE",
            "SERVER_ACTIVE",
            "WAITING_TO_START",
        ],
        _ => return false,
    };
    // expose_untrusted: compare only to the fixed Core realm or LND states.
    allowed.contains(&text.expose_untrusted().as_str())
}

impl<'e> EntryGate<'e> {
    fn stopped(entry: &'e Entry, row: SensorRow, result: GateResult) -> Self {
        Self {
            entry,
            row,
            pin: None,
            result,
            answers: Vec::new(),
        }
    }

    fn run(
        client: &mut Client,
        target: LabTarget,
        entry: &'e Entry,
        row: SensorRow,
        creds: &SensorCredentials,
        calls: &mut GateCalls,
    ) -> Self {
        if !reviewed_requests(entry, row) {
            return Self::stopped(entry, row, GateResult::NotChecked);
        }
        let probes = entry.gate_probes();
        let pin = if entry.version_call().tls().is_some() {
            match creds.pin(row.credential) {
                Some(cert) => Some((row.credential, cert)),
                None => return Self::stopped(entry, row, GateResult::NoPin),
            }
        } else {
            None
        };
        let mut answers: Vec<Answer> = probes.iter().map(|_| Answer::NotRun).collect();
        // The probes that make a call first. A pinned call that came back
        // completed the pinned handshake; one that failed says why it did not.
        let mut done = None;
        let mut pinned_failure = None;
        for (answer, probe) in answers.iter_mut().zip(&probes) {
            let Some(call) = probe.call() else {
                continue;
            };
            let Some(reply) = calls
                .call(client, target, call, pin)
                .and_then(|index| calls.reply_at(index))
            else {
                continue;
            };
            if pin.is_some() {
                match reply {
                    Ok(_) => done = Some(HandshakeDone(())),
                    Err(error) => {
                        pinned_failure.get_or_insert_with(|| error_answer(*error));
                    }
                }
            }
            *answer = read_gate_reply(probe, reply);
        }
        // Then the pinned handshake, from those calls or made alone.
        for (answer, probe) in answers.iter_mut().zip(&probes) {
            if probe.kind() != ProbeKind::TlsPin {
                continue;
            }
            let Some((kind, cert)) = pin else {
                continue;
            };
            *answer = match (&done, &pinned_failure) {
                (Some(done), _) => Answer::Marker(pin_marker(done)),
                (None, Some(failure)) => failure.clone(),
                (None, None) => match calls.handshake(client, target, kind, cert) {
                    Ok(done) => Answer::Marker(pin_marker(&done)),
                    Err(error) => error_answer(error),
                },
            };
        }
        let result = entry_result(row.sensor, &probes, &answers);
        Self {
            entry,
            row,
            pin: pin.map(|(kind, _)| kind),
            result,
            answers,
        }
    }
}

/// Folds one entry's probe answers: a pin mismatch decides; then no reply at
/// all; then any reply that is not this product's; then anything unread.
fn entry_result(sensor: SensorId, probes: &[&Probe], answers: &[Answer]) -> GateResult {
    #[derive(PartialEq)]
    enum Got {
        Read,
        NoMatch,
        Unreadable,
        NoReply,
        PinMismatch,
        NotRun,
    }
    let got: Vec<Got> = probes
        .iter()
        .zip(answers)
        .map(|(probe, answer)| match answer {
            Answer::Field(text) | Answer::Marker(text) => match probe.matches(text) {
                ReplyMatch::Read(()) if !reviewed_gate_value(sensor, probe, text) => Got::NoMatch,
                ReplyMatch::Read(()) => Got::Read,
                ReplyMatch::NoMatch => Got::NoMatch,
                ReplyMatch::Unreadable(_) => Got::Unreadable,
            },
            Answer::NoReply => Got::NoReply,
            Answer::PinMismatch => Got::PinMismatch,
            Answer::Unreadable => Got::Unreadable,
            Answer::NoMatch => Got::NoMatch,
            Answer::NotRun => Got::NotRun,
        })
        .collect();
    if got.is_empty() || got.contains(&Got::NotRun) {
        GateResult::NotChecked
    } else if got.contains(&Got::PinMismatch) {
        GateResult::PinMismatch
    } else if got.iter().all(|got| *got == Got::NoReply) {
        GateResult::NoReply
    } else if got.contains(&Got::NoMatch) {
        GateResult::NoMatch
    } else if got.iter().all(|got| *got == Got::Read) {
        GateResult::Matched
    } else {
        GateResult::Unreadable
    }
}

/// Proof that one entry, alone, passed its gate on this target. Only the gate
/// makes one; a credential is built only against it.
pub(crate) struct Gated<'e> {
    index: usize,
    entry: &'e Entry,
    row: SensorRow,
    target: LabTarget,
}

impl<'e> Gated<'e> {
    /// The entry that gated.
    pub(crate) fn entry(&self) -> &'e Entry {
        self.entry
    }

    /// Its sensor row.
    pub(crate) fn row(&self) -> SensorRow {
        self.row
    }

    /// The target it gated on.
    pub(crate) fn target(&self) -> LabTarget {
        self.target
    }
}

/// The gate on one endpoint: each attempted entry's gate probes, sent with no
/// credential, and the decision.
pub(crate) struct Gate<'e> {
    target: LabTarget,
    entries: Vec<EntryGate<'e>>,
    calls: GateCalls,
    decision: GateDecision,
}

impl<'e> Gate<'e> {
    /// Runs the gate of every attempted entry (each in the scan's table, with
    /// this port as its version endpoint), in order, and decides.
    pub(crate) fn run(
        client: &mut Client,
        target: LabTarget,
        attempted: &[(&'e Entry, SensorRow)],
        creds: &SensorCredentials,
    ) -> Self {
        let mut calls = GateCalls::default();
        let entries: Vec<EntryGate<'e>> = attempted
            .iter()
            .map(|(entry, row)| EntryGate::run(client, target, entry, *row, creds, &mut calls))
            .collect();
        let results: Vec<GateResult> = entries.iter().map(|gate| gate.result).collect();
        Self {
            target,
            entries,
            calls,
            decision: decide_gate(&results),
        }
    }

    /// What the gate decided.
    pub(crate) fn decision(&self) -> GateDecision {
        self.decision
    }

    /// The proof for the entry that gated, if one did.
    pub(crate) fn gated(&self) -> Option<Gated<'e>> {
        let GateDecision::Gated(index) = self.decision else {
            return None;
        };
        let gate = self.entries.get(index)?;
        Some(Gated {
            index,
            entry: gate.entry,
            row: gate.row,
            target: self.target,
        })
    }

    fn answer_for(&self, gated: &Gated<'_>, probe: &Probe) -> Option<&Answer> {
        let gate = self.entries.get(gated.index)?;
        let position = gate
            .entry
            .gate_probes()
            .iter()
            .position(|gate_probe| std::ptr::eq(*gate_probe, probe))?;
        gate.answers.get(position)
    }

    /// One reply per identity probe, in order, when every identity probe is a
    /// gate probe that was answered.
    pub(crate) fn identity_replies(&self, gated: &Gated<'_>) -> Option<Vec<Untrusted<String>>> {
        gated
            .entry
            .identity_probes()
            .iter()
            .map(|probe| self.answer_for(gated, probe)?.text().cloned())
            .collect()
    }

    /// One reply per identity probe answered apart from the version reply
    /// (the 401 challenge, the pinned handshake), in order.
    pub(crate) fn apart_replies(&self, gated: &Gated<'_>) -> Option<Vec<Untrusted<String>>> {
        gated
            .entry
            .identity_probes()
            .iter()
            .filter(|probe| matches!(probe.kind(), ProbeKind::RpcChallenge | ProbeKind::TlsPin))
            .map(|probe| self.answer_for(gated, probe)?.text().cloned())
            .collect()
    }

    /// The gate's reply to the version call itself, for an entry whose version
    /// call needs no credential and is one of its gate probes.
    pub(crate) fn version_reply(&self, gated: &Gated<'_>) -> Option<&Response> {
        let gate = self.entries.get(gated.index)?;
        if gate.row.credential != CredentialKind::None {
            return None;
        }
        let call = gate.entry.version_call().call().call()?;
        self.calls.reply(call, gate.pin)?.as_ref().ok()
    }

    /// Every gate reply field that was read, under its call id.
    pub(crate) fn evidence(&self) -> Vec<(&'static str, Untrusted<String>)> {
        let mut out: Vec<(&'static str, Untrusted<String>)> = Vec::new();
        for gate in &self.entries {
            for (probe, answer) in gate.entry.gate_probes().iter().zip(&gate.answers) {
                let (Answer::Field(text), Some(id)) = (
                    answer,
                    table::gate_call_id(gate.entry.id(), probe.kind().as_str()),
                ) else {
                    continue;
                };
                if !out.iter().any(|(seen, _)| *seen == id) {
                    out.push((id, text.clone()));
                }
            }
        }
        out
    }

    /// The version field of the first credential-free version reply the gate
    /// read, if any: what the endpoint said its version was.
    pub(crate) fn version_label(&self) -> Option<Untrusted<String>> {
        self.entries.iter().find_map(|gate| {
            if gate.result == GateResult::NotChecked || gate.row.credential != CredentialKind::None
            {
                return None;
            }
            let call = gate.entry.version_call().call();
            let reply = self.calls.reply(call.call()?, gate.pin)?.as_ref().ok()?;
            field(&gate_document(reply)?, call.field())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_challenge_cannot_be_relaxed_by_the_catalog() {
        let text = catalog::embedded_files()
            .iter()
            .find(|(id, _)| *id == "bitcoin-core")
            .unwrap()
            .1;
        let changed = text.replace(r#"^Basic realm="jsonrpc"$"#, r#"^Basic realm="other"$"#);
        let entry = catalog::load("bitcoin-core", &changed).unwrap();
        let probes = entry.gate_probes();
        let other = Untrusted::new(r#"Basic realm="other""#.to_owned());
        assert!(matches!(probes[0].matches(&other), ReplyMatch::Read(())));
        assert_eq!(
            entry_result(SensorId::BitcoindRpc, &probes, &[Answer::Field(other)]),
            GateResult::NoMatch
        );
    }

    #[test]
    fn lnd_state_cannot_be_removed_or_relaxed_by_the_catalog() {
        use crate::common::lab::{TestCreds, altered_lnd_catalog, cert};
        use crate::creds::LndAccess;
        use crate::dial::LoopbackDial;
        use crate::http::Limits;
        use crate::target::LabHost;

        let row = table::row(&table::SENSOR_TABLE, "lnd").unwrap();
        let target = LabTarget {
            host: LabHost::Lnd,
            port: 8080,
        };
        let access =
            LndAccess::new(&TestCreds::new().macaroon, cert("lnd").pem.as_bytes()).unwrap();
        let creds = SensorCredentials::none().with_lnd(access);
        // Give the real gate a cached pinned reply or standalone handshake.
        // The dialler has no routes, so this check needs no sockets.
        let check = |catalog: &catalog::Catalog, status, state| {
            let mut client = Client::new(Limits::LAB, Box::new(LoopbackDial::new()));
            let entry = catalog.get("lnd").unwrap();
            let mut calls = GateCalls::default();
            calls.handshakes.push((row.credential, Ok(())));
            for call in entry.gate_probes().into_iter().filter_map(Probe::call) {
                let reply = Ok(Response {
                    status,
                    content_type: Some(Untrusted::new("application/json".to_owned())),
                    www_authenticate: None,
                    body: Untrusted::new(format!(r#"{{"state":"{state}","other":"{state}"}}"#)),
                });
                calls
                    .calls
                    .push((call.clone(), Some(row.credential), reply));
            }
            let gate = EntryGate::run(&mut client, target, entry, row, &creds, &mut calls);
            assert!(client.log().is_empty());
            gate.result
        };
        let relaxed = altered_lnd_catalog(Some(("/v1/state", "state")));
        for state in [
            "NON_EXISTING",
            "LOCKED",
            "UNLOCKED",
            "RPC_ACTIVE",
            "SERVER_ACTIVE",
            "WAITING_TO_START",
        ] {
            assert_eq!(check(&relaxed, 200, state), GateResult::Matched);
        }
        assert_eq!(
            check(&relaxed, 201, "SERVER_ACTIVE"),
            GateResult::Unreadable
        );
        assert_eq!(
            [
                check(&altered_lnd_catalog(None), 200, "SERVER_ACTIVE"),
                check(&relaxed, 200, "UNREVIEWED"),
                check(
                    &altered_lnd_catalog(Some(("/v1/info", "state"))),
                    200,
                    "SERVER_ACTIVE"
                ),
                check(
                    &altered_lnd_catalog(Some(("/v1/state", "other"))),
                    200,
                    "SERVER_ACTIVE"
                ),
            ],
            [
                GateResult::NotChecked,
                GateResult::NoMatch,
                GateResult::NotChecked,
                GateResult::NotChecked
            ]
        );
    }

    #[test]
    fn core_version_int_rule() {
        let check = |number: Value, token| {
            cross_check(
                CredentialKind::BitcoindLogin,
                token,
                &serde_json::json!({"result": {"version": number}}),
                &SensorCredentials::none(),
            )
        };
        for (number, token) in [
            (320100, "32.1"),
            (280100, "28.1"),
            (220000, "22.0"),
            (320101, "32.1.1"),
            (210100, "0.21.1"),
            (179900, "0.17.99"),
            (219999, "0.21.99"),
            (9_999_999, "999.99.99"),
        ] {
            assert_eq!(check(number.into(), token), Ok(()));
            assert_eq!(check(number.into(), "1.0"), Err(UnknownReason::Conflict));
        }
        for invalid in [
            Value::Null,
            (-1).into(),
            0.into(),
            10_000_000.into(),
            320100.0.into(),
            "320100".into(),
            true.into(),
        ] {
            assert_eq!(check(invalid, "32.1"), Err(UnknownReason::Unparsable));
        }
        assert_eq!(
            cross_check(
                CredentialKind::BitcoindLogin,
                "32.1",
                &serde_json::json!({"result":{}}),
                &SensorCredentials::none(),
            ),
            Err(UnknownReason::Unparsable)
        );
    }

    #[test]
    fn lnd_commit_rule() {
        let check = |commit: Value| {
            cross_check(
                CredentialKind::LndMacaroon,
                "0.21.6-beta.rc1",
                &serde_json::json!({"commit": commit}),
                &SensorCredentials::none(),
            )
        };
        assert_eq!(
            cross_check(
                CredentialKind::LndMacaroon,
                "0.21.6-beta.rc1",
                &serde_json::json!({}),
                &SensorCredentials::none(),
            ),
            Ok(())
        );
        for commit in [
            "",
            "abcdef0",
            "0123456789abcdef0123456789abcdef01234567",
            "v0.21.6-beta.rc1",
            "v0.21.6-beta.rc1-dirty",
            "v0.21.6-beta.rc1-10-g123abcd",
            "v0.21.6-beta.rc1-0-g0123456789abcdef0123456789abcdef01234567-dirty",
        ] {
            assert_eq!(check(commit.into()), Ok(()));
        }
        for commit in ["v0.21.6-beta", "v0.21.6-beta.rc2-4-g123abcd-dirty"] {
            assert_eq!(check(commit.into()), Err(UnknownReason::Conflict));
        }
        let tag = |len: usize| {
            let digits = "1".repeat(len - "v0.21.6-beta.rc1--g123abcd".len());
            format!("v0.21.6-beta.rc1-{digits}-g123abcd")
        };
        assert_eq!(check(tag(256).into()), Ok(()));
        assert_eq!(check(tag(257).into()), Err(UnknownReason::Unparsable));
        for commit in [
            "123456",
            "0123456789abcdef0123456789abcdef012345678",
            "ABCDEF0",
            "abcdefg",
            "0.21.6-beta.rc1",
            "v.21.6-beta",
            "v0.21.-beta",
            "v0.21.6-beta.rc",
            "v0.21.6-beta.rc1--g123abcd",
            "v0.21.6-beta.rc1-1-gabcdef",
            "v0.21.6-beta.rc1-1-gABCDEF0",
            "v0.21.6-beta.rc1-dirty-dirty",
            "v0.21.6-beta.rc1\n",
            "v0.21.6-beta.rc１",
        ] {
            assert_eq!(check(commit.into()), Err(UnknownReason::Unparsable));
        }
        for invalid in [Value::Null, 7.into(), false.into()] {
            assert_eq!(check(invalid), Err(UnknownReason::Unparsable));
        }
    }

    #[test]
    fn decide_gate_two_matches_are_ambiguous() {
        use GateResult::*;
        assert_eq!(decide_gate(&[Matched, Matched]), GateDecision::Ambiguous);
        assert_eq!(
            decide_gate(&[NoMatch, Matched, Unreadable, Matched]),
            GateDecision::Ambiguous
        );
    }

    #[test]
    fn decide_gate_one_match_beside_an_unread_entry_gates_nothing() {
        use GateResult::*;
        assert_eq!(
            decide_gate(&[Matched, Unreadable]),
            GateDecision::Unrecognized(Unidentified::Unreadable)
        );
        for (other, why) in [
            (NoReply, Unidentified::NoReply),
            (PinMismatch, Unidentified::PinMismatch),
            (NoPin, Unidentified::NoPin),
            (NotChecked, Unidentified::NotChecked),
        ] {
            assert_eq!(
                decide_gate(&[other, Matched]),
                GateDecision::Unrecognized(why)
            );
        }
        assert_eq!(decide_gate(&[NoMatch, Matched]), GateDecision::Gated(1));
        assert_eq!(decide_gate(&[Matched]), GateDecision::Gated(0));
    }

    #[test]
    fn decide_gate_with_no_match_says_why() {
        use GateResult::*;
        assert_eq!(
            decide_gate(&[]),
            GateDecision::Unrecognized(Unidentified::NotChecked)
        );
        for (results, why) in [
            (vec![NoReply], Unidentified::NoReply),
            (vec![NoMatch], Unidentified::NoMatch),
            (vec![Unreadable], Unidentified::Unreadable),
            (vec![PinMismatch], Unidentified::PinMismatch),
            (vec![NoPin], Unidentified::NoPin),
            (vec![NoReply, NoMatch], Unidentified::NoMatch),
            (vec![NoMatch, Unreadable], Unidentified::Unreadable),
            (vec![NoPin, NoReply], Unidentified::NoReply),
            (vec![Unreadable, PinMismatch], Unidentified::PinMismatch),
        ] {
            assert_eq!(decide_gate(&results), GateDecision::Unrecognized(why));
        }
    }

    #[test]
    fn only_listed_rpc_methods_and_media_types_are_sent() {
        for method in [
            "getnetworkinfo",
            "getblockchaininfo",
            "getblockcount",
            "getbestblockhash",
            "uptime",
        ] {
            assert_eq!(rpc_method(method), Some(method));
        }
        for method in ["stop", "getwalletinfo", "sendtoaddress", "", "Uptime"] {
            assert_eq!(rpc_method(method), None);
        }
        assert_eq!(media(None), Some("application/json"));
        assert_eq!(
            media(Some("application/nostr+json")),
            Some("application/nostr+json")
        );
        assert_eq!(media(Some("text/html")), None);
    }

    #[test]
    fn json_media_types_are_read_and_others_are_not() {
        let ok = |value: &str| media_ok(Some(&Untrusted::new(value.to_owned())));
        for value in [
            "application/json",
            "Application/JSON",
            "application/nostr+json",
            "application/json; charset=utf-8",
            "application/json;charset=UTF-8",
        ] {
            assert!(ok(value), "{value}");
        }
        for value in [
            "",
            "text/html",
            "text/html; charset=ISO-8859-1",
            "application/json; charset=latin1",
            "application/json; charset=utf-8; x=1",
            "application/jsonx",
        ] {
            assert!(!ok(value), "{value}");
        }
        assert!(!media_ok(None));
    }
}
