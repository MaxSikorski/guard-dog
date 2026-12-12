//! The lab scan: each target endpoint in the order given, one at a time.
//! First the gate, with no credential; then, for the one entry that gated,
//! its own credential on its own reviewed route; then identity and version.
//! Every target names every candidate in the facts, including candidates
//! still unresolved beside an identified service.

use crate::canary;
use crate::creds::{CredentialRefusal, SensorCredentials, routed};
use crate::http::{Auth, CallError, Client};
use crate::identify::{
    Gate, GateDecision, Gated, ReplyFailure, credentialed_document, cross_check, field,
    is_one_request, needs_pin, rpc_document, successful_http, version_request,
};
use crate::table::{self, CredentialKind, LAB_TARGETS, SENSOR_TABLE, SensorRow};
use crate::target::LabTarget;
use gd_core::catalog::{
    CallKind, Catalog, EndpointKey, Entry, HttpMethod, ProbeKind, ReplyMatch, VersionMatch,
};
use gd_core::privilege::bitcoind::BitcoindRefusal;
use gd_core::{
    Area, Backend, BlindSpotKind, CallId, CatalogId, Chain, Claim, Evidence, Fact, HintId,
    InstanceName, InstanceRef, Observed, OutsideText, PlainVersion, RunsAs, SensorId, ServiceState,
    Source, Subject, Timestamp, Unknown, UnknownReason, Untrusted,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

// The blind-spot hints this scan writes. Each is a literal that `HintId::parse`
// accepts (pinned by a test), so none is ever dropped.
const NO_DOCKER_PROXY: &str = "no-docker-proxy-in-lab";
const REPLY_ONLY: &str = "identified-by-reply-only";
const TWO_PRODUCTS: &str = "two-products-one-endpoint";
const REPLY_TOO_BIG: &str = "reply-too-big";
const VERSION_DISAGREEMENT: &str = "version-fields-disagree";
const NOT_RECORDED: &str = "unidentified-service-not-recorded";

/// Why an endpoint was not identified.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unidentified {
    /// Every gate call was refused or timed out.
    NoReply,
    /// The pinned handshake met another certificate.
    PinMismatch,
    /// The product needs a pinned certificate and none was given, so nothing
    /// was sent.
    NoPin,
    /// A gate reply was read and is not any product checked on this port.
    NoMatch,
    /// A gate reply could not be read.
    Unreadable,
    /// The endpoint answered like more than one product.
    Ambiguous,
    /// The endpoint gated as a product whose credential was not given, or is
    /// not for this endpoint, so it was not confirmed.
    NoCredential,
    /// The online privilege check refused the login.
    Refused,
    /// No product Guard Dog checks has its version endpoint on this port, so
    /// nothing was sent.
    NotChecked,
}

impl Unidentified {
    /// The fixed plain-English reason recorded with the endpoint.
    pub fn source_label(self) -> &'static str {
        match self {
            Self::NoReply => "no reply on this port",
            Self::PinMismatch => "the certificate is not the one you gave Guard Dog",
            Self::NoPin => "no certificate given, so Guard Dog did not connect",
            Self::NoMatch => "answered, but not as any product Guard Dog checks on this port",
            Self::Unreadable => "answered, but the reply could not be read",
            Self::Ambiguous => "answered like more than one product",
            Self::NoCredential => {
                "Guard Dog has no login it can use on this endpoint, so it could not confirm what it is"
            }
            Self::Refused => "Guard Dog did not use this login",
            Self::NotChecked => "Guard Dog has no check for this port, so it did not connect",
        }
    }
}

/// Only these fixed classes may enter a refusal label, even if the
/// privilege module adds a refusal with details in the future.
fn refusal_class(reason: &BitcoindRefusal) -> &'static str {
    match reason {
        BitcoindRefusal::CookieLogin => "CookieLogin",
        BitcoindRefusal::CannotReadWhatItNeeds => "CannotReadWhatItNeeds",
        BitcoindRefusal::TooWide => "TooWide",
        BitcoindRefusal::WrongPassword => "WrongPassword",
        BitcoindRefusal::CouldNotProve => "CouldNotProve",
        _ => "Other",
    }
}

/// What one endpoint turned out to be.
#[derive(Clone, Debug)]
pub enum EndpointOutcome {
    /// Identified as one product, with its version or why it is unknown.
    Identified {
        /// The product.
        product: CatalogId,
        /// Its version.
        version: Observed<PlainVersion>,
    },
    /// Not identified: every product it might be, and why.
    Unrecognized {
        /// Every catalog product listing this port.
        candidates: Vec<CatalogId>,
        /// Why it was not identified.
        why: Unidentified,
    },
    /// The privilege check stopped the scan of this product.
    Refused {
        /// The product.
        product: CatalogId,
    },
}

/// One target and its outcome.
#[derive(Clone, Debug)]
pub struct EndpointReport {
    /// The target.
    pub target: LabTarget,
    /// What it turned out to be.
    pub outcome: EndpointOutcome,
}

/// Everything one scan saw.
#[derive(Clone, Debug)]
pub struct ScanReport {
    /// The facts, for the store and the matcher.
    pub facts: Vec<Fact>,
    /// Each target's outcome, in the order scanned.
    pub endpoints: Vec<EndpointReport>,
    /// The credentials refused while scanning.
    pub refusals: Vec<CredentialRefusal>,
    /// True when any endpoint or candidate is unresolved, or the targets were not
    /// exactly the five reviewed lab targets.
    pub incomplete: bool,
}

/// Scans each target in order, one at a time. `backend` and `observed_at`
/// come from the caller and go on every fact.
pub fn scan(
    targets: &[LabTarget],
    creds: &SensorCredentials,
    catalog: &Catalog,
    client: &mut Client,
    backend: Backend,
    observed_at: Timestamp,
) -> ScanReport {
    Walk::new(creds, client, backend, observed_at).run(
        targets,
        &Entries::Catalog(catalog),
        &SENSOR_TABLE,
    )
}

/// Like [`scan`], with the catalog entries and sensor rows given: for tests
/// that need entries the shipped catalog can't hold together.
#[cfg(any(test, feature = "test-support"))]
pub fn scan_with_entries(
    targets: &[LabTarget],
    creds: &SensorCredentials,
    entries: &[&Entry],
    rows: &[SensorRow],
    client: &mut Client,
    backend: Backend,
    observed_at: Timestamp,
) -> ScanReport {
    Walk::new(creds, client, backend, observed_at).run(targets, &Entries::Listed(entries), rows)
}

/// Where the candidates come from.
enum Entries<'c> {
    Catalog(&'c Catalog),
    #[cfg(any(test, feature = "test-support"))]
    Listed(&'c [&'c Entry]),
}

impl<'c> Entries<'c> {
    /// Every entry listing this port, sorted by id.
    fn on_port(&self, port: u16) -> Vec<&'c Entry> {
        match self {
            Self::Catalog(catalog) => catalog.entries_on_port(port),
            #[cfg(any(test, feature = "test-support"))]
            Self::Listed(entries) => {
                let mut found: Vec<&'c Entry> = entries
                    .iter()
                    .copied()
                    .filter(|entry| entry.recognize().ports.iter().any(|p| p.port == port))
                    .collect();
                found.sort_by(|a, b| a.id().cmp(b.id()));
                found.dedup_by(|a, b| a.id() == b.id());
                found
            }
        }
    }
}

/// One endpoint's result before it becomes facts.
enum Step {
    Identified(Identity),
    Unrecognized(Unidentified),
    Refused(CatalogId, BitcoindRefusal),
}

struct Identity {
    product: CatalogId,
    row: SensorRow,
    version: Observed<PlainVersion>,
    /// The public version field, or only a validated token for a
    /// credentialed call.
    raw: Option<Untrusted<String>>,
    chain: Option<Observed<Chain>>,
    notes: Vec<(BlindSpotKind, &'static str)>,
}

fn unknown<T>(reason: UnknownReason) -> Observed<T> {
    Observed::Unknown(Unknown::new(reason))
}

impl Identity {
    fn new(product: CatalogId, row: SensorRow) -> Self {
        Self {
            product,
            row,
            version: unknown(UnknownReason::NotChecked),
            raw: None,
            chain: None,
            notes: Vec::new(),
        }
    }

    fn read_version(
        &mut self,
        matched: Option<VersionMatch>,
        document: &Value,
        creds: &SensorCredentials,
    ) {
        let Some(token) = matched
            .as_ref()
            .and_then(VersionMatch::read)
            // A valid token can still contain a credential. Check it before
            // it can enter either the service fact or the endpoint summary.
            .filter(|token| !creds.echoed_in(token))
            .and_then(|token| PlainVersion::parse(token).ok())
        else {
            self.version = unknown(UnknownReason::Unparsable);
            return;
        };
        if let Err(reason) = cross_check(self.row.credential, token.as_str(), document, creds) {
            self.version = unknown(reason);
            if reason == UnknownReason::Conflict {
                self.notes
                    .push((BlindSpotKind::MethodsDisagree, VERSION_DISAGREEMENT));
            }
            return;
        }
        if self.row.credential != CredentialKind::None {
            self.raw = Some(Untrusted::new(token.as_str().to_owned()));
        }
        self.version = Observed::Seen(token);
    }
}

fn reply_unknown(failure: ReplyFailure) -> UnknownReason {
    match failure {
        ReplyFailure::NoReply => UnknownReason::NoReply,
        ReplyFailure::NoPermission => UnknownReason::NoPermission,
        ReplyFailure::Unparsable | ReplyFailure::TooBig => UnknownReason::Unparsable,
    }
}

/// The chain a reply names, when the value is one the table lists.
fn chain_of(
    document: &Value,
    call: &table::ChainCall,
    creds: &SensorCredentials,
) -> Observed<Chain> {
    let Some(value) = field(document, call.field) else {
        return unknown(UnknownReason::Unparsable);
    };
    // expose_untrusted: compare with fixed names and check for an echoed
    // credential. Only the matching Chain value leaves.
    let value = value.expose_untrusted();
    call.values
        .iter()
        .find(|(name, _)| name == value)
        .filter(|_| !creds.echoed_in(value))
        .map_or_else(
            || unknown(UnknownReason::Unparsable),
            |(_, chain)| Observed::Seen(*chain),
        )
}

/// The walk over the targets.
struct Walk<'s> {
    creds: &'s SensorCredentials,
    client: &'s mut Client,
    backend: Backend,
    observed_at: Timestamp,
    facts: Vec<Fact>,
    endpoints: Vec<EndpointReport>,
    refusals: Vec<CredentialRefusal>,
    refused: BTreeMap<LabTarget, EndpointReport>,
}

impl<'s> Walk<'s> {
    fn new(
        creds: &'s SensorCredentials,
        client: &'s mut Client,
        backend: Backend,
        observed_at: Timestamp,
    ) -> Self {
        Self {
            creds,
            client,
            backend,
            observed_at,
            facts: Vec::new(),
            endpoints: Vec::new(),
            refusals: Vec::new(),
            refused: BTreeMap::new(),
        }
    }

    fn run(
        mut self,
        targets: &[LabTarget],
        entries: &Entries<'_>,
        rows: &[SensorRow],
    ) -> ScanReport {
        for target in targets {
            // Public callers can bypass the target-list parser. Preserve
            // input order, but never retry a refused login in this walk.
            if let Some(report) = self.refused.get(target) {
                self.endpoints.push(report.clone());
                continue;
            }
            self.endpoint(*target, entries, rows);
        }
        for (area, what, hint) in [
            (Area::Containers, BlindSpotKind::NotChecked, NO_DOCKER_PROXY),
            (
                Area::Services,
                BlindSpotKind::BetterMethodUnavailable,
                REPLY_ONLY,
            ),
        ] {
            self.blind_spot(Subject::Setup, SensorId::EndpointProbe, area, what, hint);
        }
        let reviewed = targets.len() == LAB_TARGETS.len()
            && LAB_TARGETS.iter().all(|lab| targets.contains(lab));
        let incomplete = !reviewed
            || self
                .facts
                .iter()
                .any(|fact| matches!(fact.claim, Claim::Unrecognized { .. }))
            || self
                .endpoints
                .iter()
                .any(|endpoint| !matches!(endpoint.outcome, EndpointOutcome::Identified { .. }));
        ScanReport {
            facts: self.facts,
            endpoints: self.endpoints,
            refusals: self.refusals,
            incomplete,
        }
    }

    fn source(&self, sensor: SensorId) -> Source {
        Source {
            sensor,
            backend: self.backend.clone(),
        }
    }

    fn push(&mut self, subject: Subject, claim: Claim, sensor: SensorId, evidence: Vec<Evidence>) {
        let source = self.source(sensor);
        self.facts.push(Fact::new_or_blind_spot(
            subject,
            claim,
            source,
            self.observed_at,
            evidence,
        ));
    }

    fn blind_spot(
        &mut self,
        subject: Subject,
        sensor: SensorId,
        area: Area,
        what: BlindSpotKind,
        hint: &str,
    ) {
        if let Ok(hint) = HintId::parse(hint) {
            self.push(
                subject,
                Claim::BlindSpot { area, what, hint },
                sensor,
                Vec::new(),
            );
        }
    }

    /// Outside text for a fact, unless it carries a given credential.
    fn outside<'t>(&self, text: &'t Untrusted<String>) -> Option<&'t str> {
        // expose_untrusted: checked in memory for the given credentials, then handed
        // straight to Evidence or OutsideText. With credentials, refuse
        // overlong fields before redaction so a cut cannot retain a prefix.
        let text = text.expose_untrusted();
        if self.creds.has_credentials()
            && text.len() > gd_core::MAX_EVIDENCE_BYTES.min(gd_core::MAX_OUTSIDE_TEXT_BYTES)
        {
            return None;
        }
        (!self.creds.echoed_in(text)).then_some(text)
    }

    fn evidence(&self, call: &str, text: &Untrusted<String>) -> Option<Evidence> {
        Some(Evidence::new(
            CallId::parse(call).ok()?,
            self.outside(text)?,
        ))
    }

    fn endpoint(&mut self, target: LabTarget, entries: &Entries<'_>, rows: &[SensorRow]) {
        let key = EndpointKey::new(
            SocketAddr::new(IpAddr::V4(target.host.addr()), target.port),
            target.host.name(),
        );
        let candidates = entries.on_port(target.port);
        let ids: Vec<CatalogId> = candidates
            .iter()
            .filter_map(|entry| CatalogId::parse(entry.id()).ok())
            .collect();
        if ids.len() != candidates.len() {
            // A candidate the fact model can't name (the loader's ids always
            // parse): nothing is sent, and the gap is said, never dropped.
            self.blind_spot(
                Subject::Setup,
                SensorId::EndpointProbe,
                Area::Services,
                BlindSpotKind::Unparsable,
                NOT_RECORDED,
            );
            let gate = Gate::run(self.client, target, &[], self.creds);
            self.record(
                target,
                ids,
                &gate,
                Step::Unrecognized(Unidentified::Unreadable),
            );
            return;
        }
        let attempted: Vec<(&Entry, SensorRow)> = candidates
            .iter()
            .filter_map(|entry| {
                let row = table::row(rows, entry.id())?;
                (entry.version_call().endpoint_port() == Some(target.port)).then_some((*entry, row))
            })
            .collect();
        let gate = Gate::run(self.client, target, &attempted, self.creds);
        let step = match gate.decision() {
            GateDecision::Gated(_) => match gate.gated() {
                Some(gated) => self.after_gate(&key, &gate, &gated),
                None => Step::Unrecognized(Unidentified::Unreadable),
            },
            GateDecision::Ambiguous => Step::Unrecognized(Unidentified::Ambiguous),
            GateDecision::Unrecognized(why) => Step::Unrecognized(why),
        };
        self.record(target, ids, &gate, step);
    }

    /// The steps after one entry gated: identity, its credential on its own
    /// route, and the version.
    fn after_gate(&mut self, key: &EndpointKey, gate: &Gate<'_>, gated: &Gated<'_>) -> Step {
        let entry = gated.entry();
        let row = gated.row();
        let Ok(product) = CatalogId::parse(entry.id()) else {
            return Step::Unrecognized(Unidentified::Unreadable);
        };
        if is_one_request(entry) {
            return self.one_request(key, gate, gated, product);
        }
        // Several requests: identity from the gate replies alone, before any
        // credential, then the version call on the same endpoint key.
        let Some(replies) = gate.identity_replies(gated) else {
            return Step::Unrecognized(Unidentified::Unreadable);
        };
        let proof = match entry.identify_endpoint(key, &replies) {
            ReplyMatch::Read(proof) => proof,
            ReplyMatch::NoMatch => return Step::Unrecognized(Unidentified::NoMatch),
            ReplyMatch::Unreadable(_) => return Step::Unrecognized(Unidentified::Unreadable),
        };
        let Some(call) = entry.version_call().call().call() else {
            return Step::Unrecognized(Unidentified::NotChecked);
        };
        let pinned = needs_pin(entry)
            || matches!(
                row.credential,
                CredentialKind::LndMacaroon | CredentialKind::ClnRune
            );
        let pin = match (pinned, self.creds.pin(row.credential)) {
            (false, _) => None,
            (true, Some(pin)) => Some(pin),
            (true, None) => return Step::Unrecognized(Unidentified::NoPin),
        };
        let (form, descriptor) = call.descriptor();
        let auth = match row.credential {
            CredentialKind::None => Auth::None,
            // A changed catalog must never send a login around its canaries.
            CredentialKind::BitcoindLogin => return Step::Unrecognized(Unidentified::NoCredential),
            _ => match self.creds.auth_for(gated, (form, descriptor.as_str())) {
                Some(auth) => auth,
                None => return Step::Unrecognized(Unidentified::NoCredential),
            },
        };
        let Some(mut request) = version_request(call) else {
            return Step::Unrecognized(Unidentified::NotChecked);
        };
        if let Some(pin) = pin {
            request = request.pinned(pin.clone());
        }
        let reply = self.client.call(&gated.target(), &request.auth(auth));
        let post = matches!(
            call.kind(),
            CallKind::Http {
                method: HttpMethod::Post,
                ..
            }
        );
        // LND already supplied a pinned 200 on /v1/state. CLN has only
        // proved possession of the certificate so far. Require this very
        // call to succeed, never an earlier call in the client's log.
        if row.credential == CredentialKind::ClnRune
            && !reply
                .as_ref()
                .is_ok_and(|response| successful_http(response, post))
        {
            let why = match reply {
                Err(CallError::PinMismatch) => Unidentified::PinMismatch,
                Err(
                    CallError::NotLab | CallError::Connect | CallError::Timeout | CallError::Tls,
                ) => Unidentified::NoReply,
                Err(CallError::BodyTooBig) => {
                    self.blind_spot(
                        Subject::Setup,
                        SensorId::EndpointProbe,
                        Area::Services,
                        BlindSpotKind::TooBig,
                        REPLY_TOO_BIG,
                    );
                    Unidentified::Unreadable
                }
                _ => Unidentified::Unreadable,
            };
            return Step::Unrecognized(why);
        }
        let mut identity = Identity::new(product, row);
        let document = match credentialed_document(&reply, post) {
            Ok(document) => document,
            Err(failure) => {
                identity.version = unknown(reply_unknown(failure));
                if failure == ReplyFailure::TooBig {
                    identity.notes.push((BlindSpotKind::TooBig, REPLY_TOO_BIG));
                }
                if table::chain_call(entry.id()).is_some_and(|chain| {
                    (chain.form, chain.descriptor) == (form, descriptor.as_str())
                }) {
                    identity.chain = Some(unknown(reply_unknown(failure)));
                }
                return Step::Identified(identity);
            }
        };
        let raw = field(&document, entry.version_call().call().field());
        identity.read_version(
            raw.as_ref().map(|value| proof.read_version(key, value)),
            &document,
            self.creds,
        );
        if row.credential == CredentialKind::None {
            identity.raw = raw;
        }
        if let Some(chain) = table::chain_call(entry.id())
            && (chain.form, chain.descriptor) == (form, descriptor.as_str())
        {
            identity.chain = Some(chain_of(&document, chain, self.creds));
        }
        Step::Identified(identity)
    }

    /// Identity and version come from one document. For Core the challenge
    /// was answered separately and the privilege check supplies the document.
    fn one_request(
        &mut self,
        key: &EndpointKey,
        gate: &Gate<'_>,
        gated: &Gated<'_>,
        product: CatalogId,
    ) -> Step {
        let entry = gated.entry();
        let row = gated.row();
        let Some(apart) = gate.apart_replies(gated) else {
            return Step::Unrecognized(Unidentified::Unreadable);
        };
        let cached = match row.credential {
            CredentialKind::None => None,
            CredentialKind::BitcoindLogin => {
                let Some(user) = self.creds.bitcoind_user() else {
                    return Step::Unrecognized(Unidentified::NoCredential);
                };
                if entry.id() != "bitcoin-core"
                    || !entry
                        .gate_probes()
                        .iter()
                        .any(|p| p.kind() == ProbeKind::RpcChallenge)
                    || !routed(gated, ("rpc", "getnetworkinfo"))
                {
                    return Step::Unrecognized(Unidentified::NoCredential);
                }
                match canary::check(user, self.client, self.creds, gated) {
                    Ok(replies) => Some(replies),
                    Err(reason) => return Step::Refused(product, reason),
                }
            }
            _ => return Step::Unrecognized(Unidentified::NoCredential),
        };
        let (response, document) = match &cached {
            Some((network, _)) => (network, rpc_document(network)),
            None => {
                let Some(reply) = gate.version_reply(gated) else {
                    return Step::Unrecognized(Unidentified::Unreadable);
                };
                (reply, crate::json::parse_bounded(&reply.body).ok())
            }
        };
        let Some(document) = document else {
            return Step::Unrecognized(Unidentified::Unreadable);
        };
        let (proof, version) = entry.identify_and_read_reply(key, &apart, &response.body);
        match proof {
            ReplyMatch::Read(_) => {}
            ReplyMatch::NoMatch => return Step::Unrecognized(Unidentified::NoMatch),
            ReplyMatch::Unreadable(_) => return Step::Unrecognized(Unidentified::Unreadable),
        }
        let mut identity = Identity::new(product, row);
        identity.read_version(version, &document, self.creds);
        if let Some((_, blockchain)) = cached {
            identity.chain = Some(
                rpc_document(&blockchain)
                    .zip(table::chain_call(entry.id()))
                    .map_or_else(
                        || unknown(UnknownReason::Unparsable),
                        |(doc, call)| chain_of(&doc, call, self.creds),
                    ),
            );
        } else {
            identity.raw = field(&document, entry.version_call().call().field());
        }
        Step::Identified(identity)
    }

    fn record(
        &mut self,
        target: LabTarget,
        candidates: Vec<CatalogId>,
        gate: &Gate<'_>,
        step: Step,
    ) {
        let (why, refusal) = match step {
            Step::Identified(identity) => {
                match self.record_identified(target, identity, &candidates) {
                    Ok(()) => return,
                    Err(why) => (why, None),
                }
            }
            Step::Unrecognized(why) => (why, None),
            Step::Refused(product, reason) => (Unidentified::Refused, Some((product, reason))),
        };
        let (outcome, version_label, source_label) = if let Some((product, reason)) = refusal {
            let label = format!("{}: {}", why.source_label(), refusal_class(&reason));
            self.refusals.push(CredentialRefusal::Bitcoind(reason));
            (
                EndpointOutcome::Refused { product },
                None,
                OutsideText::new(&label),
            )
        } else {
            let label = gate
                .version_label()
                .and_then(|label| self.outside(&label).map(OutsideText::new));
            (
                EndpointOutcome::Unrecognized {
                    candidates: candidates.clone(),
                    why,
                },
                label,
                OutsideText::new(why.source_label()),
            )
        };
        let evidence = gate
            .evidence()
            .iter()
            .filter_map(|(call, text)| self.evidence(call, text))
            .collect();
        self.record_unrecognized(target, candidates, version_label, source_label, evidence);
        if why == Unidentified::Ambiguous {
            self.blind_spot(
                Subject::Setup,
                SensorId::EndpointProbe,
                Area::Services,
                BlindSpotKind::MethodsDisagree,
                TWO_PRODUCTS,
            );
        }
        let report = EndpointReport { target, outcome };
        if matches!(report.outcome, EndpointOutcome::Refused { .. }) {
            self.refused.insert(target, report.clone());
        }
        self.endpoints.push(report);
    }

    fn record_unrecognized(
        &mut self,
        target: LabTarget,
        candidates: Vec<CatalogId>,
        version_label: Option<OutsideText>,
        source_label: OutsideText,
        evidence: Vec<Evidence>,
    ) {
        self.push(
            Subject::Setup,
            Claim::Unrecognized {
                runs_as: endpoint(target),
                candidates,
                version_label,
                source_label: Some(source_label),
            },
            SensorId::EndpointProbe,
            evidence,
        );
    }

    /// The facts of an identified endpoint: the service, its chain and any
    /// notes, on the instance named after the host.
    fn record_identified(
        &mut self,
        target: LabTarget,
        identity: Identity,
        candidates: &[CatalogId],
    ) -> Result<(), Unidentified> {
        let instance =
            InstanceName::parse(target.host.name()).map_err(|_| Unidentified::Unreadable)?;
        let subject = Subject::Service(InstanceRef {
            catalog: identity.product.clone(),
            instance,
        });
        let sensor = identity.row.sensor;
        let evidence = identity
            .raw
            .as_ref()
            .and_then(|raw| self.evidence(identity.row.version_call_id, raw))
            .into_iter()
            .collect();
        self.push(
            subject.clone(),
            Claim::Service {
                state: Observed::Seen(ServiceState::Running),
                version: identity.version.clone(),
                runs_as: endpoint(target),
                method: gd_core::Method::ServiceReply,
            },
            sensor,
            evidence,
        );
        if let Some(chain) = identity.chain {
            // Only a listed chain name is kept from the reply.
            let chain_id = match identity.row.credential {
                CredentialKind::BitcoindLogin => "bitcoind-getblockchaininfo",
                _ => identity.row.version_call_id,
            };
            let evidence = match (&chain, table::chain_call(identity.product.as_str())) {
                (Observed::Seen(seen), Some(call)) => call
                    .values
                    .iter()
                    .find(|(_, listed)| listed == seen)
                    .zip(CallId::parse(chain_id).ok())
                    .map(|((name, _), id)| Evidence::new(id, name))
                    .into_iter()
                    .collect(),
                _ => Vec::new(),
            };
            self.push(subject.clone(), Claim::Chain(chain), sensor, evidence);
        }
        for (what, hint) in identity.notes {
            self.blind_spot(subject.clone(), sensor, Area::Services, what, hint);
        }
        // A service's version and evidence belong only to that product.
        // Keep every other candidate open on this same endpoint.
        let others: Vec<_> = candidates
            .iter()
            .filter(|candidate| **candidate != identity.product)
            .cloned()
            .collect();
        if !others.is_empty() {
            self.record_unrecognized(
                target,
                others,
                None,
                OutsideText::new("Guard Dog could not rule out other products on this port"),
                Vec::new(),
            );
        }
        self.endpoints.push(EndpointReport {
            target,
            outcome: EndpointOutcome::Identified {
                product: identity.product,
                version: identity.version,
            },
        });
        Ok(())
    }
}

/// How a fact names an endpoint: its fixed lab host name and port.
fn endpoint(target: LabTarget) -> RunsAs {
    RunsAs::Endpoint {
        host: OutsideText::new(target.host.name()),
        port: target.port,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_blind_spot_hint_parses() {
        for hint in [
            NO_DOCKER_PROXY,
            REPLY_ONLY,
            TWO_PRODUCTS,
            REPLY_TOO_BIG,
            VERSION_DISAGREEMENT,
            NOT_RECORDED,
        ] {
            assert!(HintId::parse(hint).is_ok(), "{hint}");
        }
    }
}
