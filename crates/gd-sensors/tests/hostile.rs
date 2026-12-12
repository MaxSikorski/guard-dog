//! A bad reply cannot erase a candidate or supply a trusted version.

#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

mod common;

use common::lab::{
    Answer, BITCOIND, CLN, FakeLab, Handler, LND, LabFake, NUTSHELL, PRODUCTS, Recording, STRFRY,
    TIME, TestCreds, bitcoind_handler, catalog, cert, credential_header, http_reply, json_reply,
    lnd_handler, status_reply,
};
use gd_core::catalog::{self, Catalog};
use gd_core::privilege::bitcoind::BitcoindRefusal;
use gd_core::{
    Area, Backend, BlindSpotKind, CatalogId, Claim, Observed, PlainVersion, ServiceState, Subject,
    UnknownReason, setup_view,
};
use gd_sensors::creds::{CredentialRefusal, SensorCredentials};
use gd_sensors::dial::LoopbackDial;
use gd_sensors::http::{AuthKind, Client, Limits};
use gd_sensors::scan::{EndpointOutcome, ScanReport, Unidentified, scan};
use gd_sensors::target::LabTarget;
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};

use Expected::{Refused, Seen, Unknown, Unrecognized};
use Unidentified::{NoMatch, Unreadable};
use UnknownReason::{Conflict, Unparsable};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Expected {
    Seen(&'static str),
    Unknown(UnknownReason),
    Unrecognized(Unidentified),
    Refused,
}

#[track_caller]
fn check_version(version: &Observed<PlainVersion>, expected: Expected) {
    match (version, expected) {
        (Observed::Seen(v), Seen(token)) => assert!(v.as_str() == token),
        (Observed::Unknown(why), Unknown(reason)) => {
            assert_eq!(why.reason, reason);
            assert!(why.detail().is_none());
        }
        _ => panic!("expected {expected:?}"),
    }
}

fn has_note(report: &ScanReport, what: BlindSpotKind, hint: &str) -> bool {
    report.facts.iter().any(|fact| {
        matches!(fact.subject, Subject::Service(_))
            && matches!(&fact.claim, Claim::BlindSpot {
                area: Area::Services, what: kind, hint: id
            } if *kind == what && id.as_str() == hint)
    })
}

/// Replace just the response under test, keeping the other gate and
/// privilege replies from the recording. Each scan gets a fresh deadline.
struct Fixture {
    lab: FakeLab,
    catalog: Catalog,
    limits: Limits,
}

impl Fixture {
    fn new() -> Self {
        Self {
            lab: FakeLab::recorded(Recording::Current).expect("loopback fakes required"),
            catalog: catalog(),
            limits: Limits::LAB,
        }
    }

    #[track_caller]
    fn check(&self, target: LabTarget, expected: Expected) -> ScanReport {
        let mut client = self.lab.client_with(self.limits);
        let report = scan(
            &[target],
            &self.lab.credentials(),
            &self.catalog,
            &mut client,
            Backend::Fake,
            TIME,
        );
        if target == BITCOIND && client.log().iter().any(|call| call.auth != AuthKind::None) {
            let challenge = &client.log()[0];
            assert_eq!(challenge.auth, AuthKind::None);
            assert_eq!(challenge.outcome, Ok(401));
        }
        let id = PRODUCTS.iter().find(|(t, _)| *t == target).unwrap().1;
        let id = CatalogId::parse(id).unwrap();
        assert_eq!(report.endpoints.len(), 1);
        match (&report.endpoints[0].outcome, expected) {
            (EndpointOutcome::Identified { product, version }, Seen(_) | Unknown(_)) => {
                assert_eq!(*product, id);
                check_version(version, expected);
            }
            (EndpointOutcome::Unrecognized { candidates, why }, Unrecognized(reason)) => {
                assert_eq!(*why, reason, "{target:?}");
                assert_eq!(candidates, std::slice::from_ref(&id));
            }
            (EndpointOutcome::Refused { product }, Refused) => {
                assert_eq!(*product, id);
                assert_eq!(
                    report.refusals,
                    [CredentialRefusal::Bitcoind(BitcoindRefusal::CouldNotProve)]
                );
            }
            _ => panic!("{target:?} expected {expected:?}"),
        }
        let identified = matches!(expected, Seen(_) | Unknown(_));
        let mut services = 0;
        for fact in &report.facts {
            if let Claim::Service { state, version, .. } = &fact.claim {
                services += 1;
                assert!(matches!(&fact.subject, Subject::Service(s) if s.catalog == id));
                assert!(matches!(state, Observed::Seen(ServiceState::Running)));
                check_version(version, expected);
            }
        }
        assert_eq!(services, usize::from(identified));
        if !identified {
            assert!(setup_view(&report.facts).may_be_unidentified(&id));
        }
        assert_eq!(
            has_note(
                &report,
                BlindSpotKind::MethodsDisagree,
                "version-fields-disagree"
            ),
            expected == Unknown(Conflict)
        );
        report
    }

    #[track_caller]
    fn replace(&mut self, target: LabTarget, handler: Handler, expected: Expected) -> ScanReport {
        let fake = match target {
            LND => LabFake::tls(handler, &self.lab.lnd_cert),
            CLN => LabFake::tls(handler, &self.lab.cln_cert),
            _ => LabFake::plain(handler),
        };
        self.lab.set(target, fake.unwrap());
        self.check(target, expected)
    }

    #[track_caller]
    fn version(&mut self, target: LabTarget, reply: Handler, expected: Expected) -> ScanReport {
        let handler: Handler = match target {
            BITCOIND => {
                let normal = bitcoind_handler(self.lab.recording, &self.lab.creds);
                Arc::new(move |request| {
                    if request.header("Authorization").is_some()
                        && request.rpc_method().as_deref() == Some("getnetworkinfo")
                    {
                        reply(request)
                    } else {
                        normal(request)
                    }
                })
            }
            LND => {
                let normal = lnd_handler(self.lab.recording, &self.lab.creds);
                Arc::new(move |request| match request.path.as_str() {
                    "/v2/versioner/version" => reply(request),
                    _ => normal(request),
                })
            }
            _ => reply,
        };
        self.replace(target, handler, expected)
    }

    #[track_caller]
    fn json(&mut self, target: LabTarget, document: Value, expected: Expected) {
        self.version(target, bytes(json_reply(&document.to_string())), expected);
    }
}

fn bytes(reply: Vec<u8>) -> Handler {
    Arc::new(move |_| Answer::Bytes(reply.clone()))
}

fn catalog_text(id: &str) -> &'static str {
    catalog::embedded_files()
        .iter()
        .find(|(name, _)| *name == id)
        .unwrap()
        .1
}

// An incompatible sensor row must fail before even attempting a connection.
// The empty dialler records an attempted call without opening a socket.
#[track_caller]
fn refused_before_connect(target: LabTarget, id: &str, changed: &str) {
    assert!(changed != catalog_text(id));
    let catalog = catalog::load_all(&[(id, changed)]).unwrap();
    let mut client = Client::new(Limits::LAB, Box::new(LoopbackDial::new()));
    let test = TestCreds::new();
    let creds = SensorCredentials::none()
        .with_bitcoind(test.login())
        .with_lnd(test.lnd(&cert("lnd")))
        .with_cln(test.cln(&cert("cln")));
    let report = scan(
        &[target],
        &creds,
        &catalog,
        &mut client,
        Backend::Fake,
        TIME,
    );
    assert!(client.log().is_empty(), "unexpected call for {id}");
    assert!(matches!(
        &report.endpoints[0].outcome,
        EndpointOutcome::Unrecognized { why: Unidentified::NotChecked, candidates }
            if candidates.len() == 1 && candidates[0].as_str() == id
    ));
    assert!(report.incomplete);
    assert!(setup_view(&report.facts).may_be_unidentified(&CatalogId::parse(id).unwrap()));
}

#[test]
fn catalog_cannot_redirect_primary_version_fields() {
    for (target, id) in PRODUCTS {
        let (version, call) = catalog_text(id).split_once("[version.call]").unwrap();
        let field = if target == BITCOIND {
            "subversion"
        } else {
            "version"
        };
        let call = call.replacen(&format!("field = \"{field}\""), r#"field = "commit""#, 1);
        let mut changed = format!("{version}[version.call]{call}");
        if target == LND {
            // This would let the commit supply both sides of the cross-check.
            changed = changed.replace("regex = '^", "regex = '^v?");
        }
        refused_before_connect(target, id, &changed);
    }
}

#[test]
fn one_document_sensors_refuse_split_requests() {
    let strfry = catalog_text("strfry").replace(r#"kind = "nip11""#, r#"kind = "http""#);
    refused_before_connect(STRFRY, "strfry", &strfry);
    // Both calls become the same GET with application/json. The loader
    // cannot bind the two spellings to a single reply, in either direction.
    for table in ["[[recognize.probes]]", "[version.call]"] {
        let changed = catalog_text("nutshell")
            .replace(table, &format!("{table}\naccept = \"application/json\""));
        refused_before_connect(NUTSHELL, "nutshell", &changed);
    }
}

#[test]
fn cln_catalog_cannot_remove_the_pin_gate() {
    let changed = catalog_text("core-lightning")
        .replace(r#"kind = "tls-pin""#, r#"kind = "http"
method = "GET"
path = "/v1/info"
field = "state"
match = '^ready$'"#)
        .replace(r#"credential = "rune restricted to getinfo with no parameters (method=getinfo, pnum=0)""#, r#"credential = "none""#)
        .replace("[version.tls]\ncert_source = \"node-tls-cert\"\nserver_name = \"localhost\"", "");
    refused_before_connect(CLN, "core-lightning", &changed);
}

#[test]
fn catalog_patterns_cannot_weaken_product_confirmation() {
    let mut f = Fixture::new();
    for (target, id, pattern, reply) in [
        (
            BITCOIND,
            "bitcoin-core",
            "^/Satoshi:.+/$",
            document(BITCOIND, json!("/Satoshi:28.1.0/Knots:20250305/")),
        ),
        (
            NUTSHELL,
            "nutshell",
            "^.+$",
            json!({"version":"NotNutshell/0.17.0"}),
        ),
        (
            STRFRY,
            "strfry",
            "^.+$",
            json!({"software":"fork","version":"1.1.2"}),
        ),
    ] {
        let (prefix, tail) = catalog_text(id).rsplit_once("match = '").unwrap();
        let (_, rest) = tail.split_once('\'').unwrap();
        let changed = format!("{prefix}match = '{pattern}'{rest}");
        f.catalog = catalog::load_all(&[(id, &changed)]).unwrap();
        f.json(target, reply, Unrecognized(NoMatch));
    }
}

#[test]
fn catalog_patterns_cannot_change_version_tokens() {
    let mut f = Fixture::new();
    // The altered examples still pass the loader. One pattern accepts an
    // extra prefix, the other drops the marker of a modified build.
    let lnd = catalog_text("lnd").replace("regex = '^", "regex = '^v?");
    f.catalog = catalog::load_all(&[("lnd", &lnd)]).unwrap();
    f.json(
        LND,
        json!({"version":"v0.21.6-beta","commit":"v0.21.6-beta"}),
        Unknown(Unparsable),
    );
    let cln = catalog_text("core-lightning").replace("(?:-modded)?)$", ")(?:-modded)?$");
    f.catalog = catalog::load_all(&[("core-lightning", &cln)]).unwrap();
    f.json(
        CLN,
        json!({"version":"v26.06.9-modded"}),
        Unknown(Unparsable),
    );
}

#[test]
fn cln_needs_a_successful_pinned_http_call() {
    let mut lab = FakeLab::recorded(Recording::Current).expect("loopback fakes required");
    let catalog = catalog();
    for status in [403, 401, 204, 500, 200, 201] {
        // Even the successful statuses carry no readable version. Only those
        // statuses provide HTTP evidence in addition to the TLS handshake.
        let fake = LabFake::tls(bytes(status_reply(status)), &lab.cln_cert).unwrap();
        lab.set(CLN, fake);
        let (mut client, creds, targets) = lab.parts();
        let report = scan(&targets, &creds, &catalog, &mut client, Backend::Fake, TIME);
        let calls: Vec<_> = client.log().iter().filter(|r| r.target == CLN).collect();
        assert_eq!(calls.len(), 2);
        assert!(calls.iter().all(|r| r.pinned));
        assert_eq!(calls[0].outcome, Ok(0));
        assert_eq!(calls[1].outcome, Ok(status));
        let id = CatalogId::parse("core-lightning").unwrap();
        let confirmed = matches!(status, 200 | 201);
        assert_eq!(report.incomplete, !confirmed);
        assert_eq!(
            setup_view(&report.facts).may_be_unidentified(&id),
            !confirmed
        );
        let cln = report.endpoints.iter().find(|e| e.target == CLN).unwrap();
        if confirmed {
            assert!(matches!(&cln.outcome, EndpointOutcome::Identified {
                product, version: Observed::Unknown(why)
            } if product == &id && why.reason == Unparsable));
        } else {
            assert!(
                matches!(&cln.outcome, EndpointOutcome::Unrecognized { candidates, .. }
                if candidates == std::slice::from_ref(&id))
            );
            assert!(
                !report
                    .facts
                    .iter()
                    .any(|fact| matches!(&fact.subject, Subject::Service(s) if s.catalog == id))
            );
        }
    }
}

#[test]
fn conflicting_version_fields_are_unknown() {
    let mut f = Fixture::new();
    f.json(
        BITCOIND,
        json!({"error":null,"result":{"version":280100,"subversion":"/Satoshi:32.1.0/"}}),
        Unknown(Conflict),
    );
    f.json(
        LND,
        json!({"version":"0.21.6-beta","commit":"v0.18.4-beta"}),
        Unknown(Conflict),
    );
    f.json(
        LND,
        json!({"version":"0.21.6-beta","commit":"v0.21.6-beta.rc2-1-gabcdef0-dirty"}),
        Unknown(Conflict),
    );

    f.lab.set(BITCOIND, f.lab.service(BITCOIND).unwrap());
    f.lab.set(LND, f.lab.service(LND).unwrap());
    f.check(BITCOIND, Seen("32.1"));
    f.check(LND, Seen("0.21.6-beta"));
    f.json(LND, json!({"version":"0.21.6-beta"}), Seen("0.21.6-beta"));
    for commit in [
        "",
        "abcdef0",
        &"f".repeat(40),
        "v0.21.6-beta-dirty",
        "v0.21.6-beta-12-gabc0123",
        &format!("v0.21.6-beta-0-g{}-dirty", "f".repeat(40)),
    ] {
        f.json(
            LND,
            json!({"version":"0.21.6-beta","commit":commit}),
            Seen("0.21.6-beta"),
        );
    }
    f.json(
        LND,
        json!({"version":"0.21.6-beta.rc2","commit":"v0.21.6-beta.rc2-1-gabcdef0-dirty"}),
        Seen("0.21.6-beta.rc2"),
    );
}

#[test]
fn unread_versions_are_unknown() {
    let mut f = Fixture::new();
    f.json(
        BITCOIND,
        json!({"error":null,"result":{"subversion":"/Satoshi:28.1.1/","version":280101}}),
        Unknown(Unparsable),
    );
    f.json(
        CLN,
        json!({"version":"v26.06.9-modded"}),
        Seen("26.06.9-modded"),
    );
    f.json(
        CLN,
        json!({"version":"v26.06.9-other"}),
        Unknown(Unparsable),
    );
    for commit in [
        json!(null),
        json!(7),
        json!("abcdef"),
        json!("abcdefA"),
        json!("a".repeat(41)),
        json!("0.21.6-beta"),
        json!("v0.21.6-beta.rc"),
        json!("v0.21.6-beta--gabcdef0"),
        json!("v0.21.6-beta-1-gabcdef"),
        json!("v0.21.6-beta-1-gabcdefA"),
        json!(format!("v0.21.6-beta-1-g{}", "e".repeat(41))),
        json!("v0.21.6-beta-dirty-dirty"),
        json!("v0.21.6-beta\n"),
        json!("v0.21.6-beta.rc０"),
    ] {
        f.json(
            LND,
            json!({"version":"0.21.6-beta","commit":commit}),
            Unknown(Unparsable),
        );
    }
}

/// A valid version reply with the given primary string field replaced.
fn document(target: LabTarget, value: Value) -> Value {
    match target {
        BITCOIND => json!({"error":null,"result":{"version":320100,"subversion":value}}),
        STRFRY => json!({"software":"git+https://github.com/hoytech/strfry.git","version":value}),
        _ => json!({"version":value}),
    }
}

fn hostile_version_replies(f: &mut Fixture, target: LabTarget, valid: &str) {
    // A failed exchange during Core's privilege check has no usable status.
    // LND has a pinned state response. CLN still needs a successful HTTP
    // status. Nutshell and strfry need the version document to identify.
    let (exchange, timeout, malformed) = match target {
        BITCOIND => (Refused, Refused, Unrecognized(Unreadable)),
        LND => (
            Unknown(Unparsable),
            Unknown(UnknownReason::NoReply),
            Unknown(Unparsable),
        ),
        CLN => (
            Unrecognized(Unreadable),
            Unrecognized(Unidentified::NoReply),
            Unknown(Unparsable),
        ),
        _ => (
            Unrecognized(Unreadable),
            Unrecognized(Unidentified::NoReply),
            Unrecognized(Unreadable),
        ),
    };
    let body = document(target, json!(valid)).to_string();
    let oversize = format!("{body}{}", " ".repeat(Limits::LAB.max_body_bytes));
    let report = f.version(target, bytes(json_reply(&oversize)), exchange);
    assert_eq!(
        has_note(&report, BlindSpotKind::TooBig, "reply-too-big"),
        target == LND
    );
    if target == CLN {
        assert!(
            report
                .facts
                .iter()
                .any(|fact| fact.subject == Subject::Setup
                    && matches!(&fact.claim, Claim::BlindSpot {
                area: Area::Services, what: BlindSpotKind::TooBig, hint
            } if hint.as_str() == "reply-too-big"))
        );
    }
    let drip = json_reply(&body);
    f.limits = common::short_limits();
    f.version(
        target,
        Arc::new(move |_| Answer::Drip {
            bytes: drip.clone(),
            every: Duration::from_millis(40),
        }),
        timeout,
    );
    f.version(target, Arc::new(|_| Answer::Silent), timeout);
    f.limits = Limits::LAB;

    let other = if target == NUTSHELL { STRFRY } else { NUTSHELL };
    let before = f.lab.connections(other);
    let location = format!("http://{}:{}/", other.host.name(), other.port);
    f.version(
        target,
        bytes(http_reply(302, &[("Location", &location)], "")),
        exchange,
    );
    assert_eq!(f.lab.connections(other), before);
    f.version(target, bytes(b"bad response\r\n\r\n".to_vec()), exchange);
    let mut invalid_utf8 = json_reply("x");
    *invalid_utf8.last_mut().unwrap() = 0xff;
    f.version(target, bytes(invalid_utf8), exchange);

    let duplicate = body.replacen("\"version\":", "\"version\":7,\"version\":", 1);
    let deep = format!(r#""extra":{}0{},"#, "[".repeat(32), "]".repeat(32));
    let mut too_deep = body.clone();
    too_deep.insert_str(1, &deep);
    for reply in [
        http_reply(200, &[("Content-Type", "text/html")], &body),
        http_reply(200, &[], &body),
        json_reply("{"),
        json_reply(&duplicate),
        json_reply(&too_deep),
        json_reply(""),
    ] {
        f.version(target, bytes(reply), malformed);
    }
    for value in [json!(7), json!("x".repeat(300)), json!("é")] {
        // Only strfry has a separate identity field in the same document.
        let expected = if target == STRFRY {
            Unknown(Unparsable)
        } else {
            malformed
        };
        f.json(target, document(target, value), expected);
    }
    if matches!(target, LND | CLN) {
        for status in [401, 403] {
            f.version(
                target,
                bytes(status_reply(status)),
                if target == CLN {
                    Unrecognized(Unreadable)
                } else {
                    Unknown(UnknownReason::NoPermission)
                },
            );
        }
    }
}

#[test]
fn hostile_replies_end_unknown() {
    let mut f = Fixture::new();
    for (target, valid) in [
        (BITCOIND, "/Satoshi:32.1.0/"),
        (LND, "0.21.6-beta"),
        (CLN, "v26.06.9"),
        (NUTSHELL, "Nutshell/0.21.0"),
        (STRFRY, "1.1.2"),
    ] {
        hostile_version_replies(&mut f, target, valid);
    }

    f.replace(
        LND,
        bytes(json_reply(r#"{"state":7}"#)),
        Unrecognized(Unreadable),
    );
    assert_eq!(f.lab.requests(LND).len(), 1);
    assert!(credential_header(&f.lab.requests(LND)[0]).is_none());
    f.json(NUTSHELL, json!({}), Unrecognized(Unreadable));
    for realm in ["x".repeat(300), "Basic realm=\"jsonrpç\"".to_owned()] {
        f.replace(
            BITCOIND,
            bytes(http_reply(401, &[("WWW-Authenticate", &realm)], "")),
            Unrecognized(Unreadable),
        );
        assert_eq!(f.lab.requests(BITCOIND).len(), 1);
        assert!(credential_header(&f.lab.requests(BITCOIND)[0]).is_none());
    }
    let result = json!({"subversion":"/Satoshi:32.1.0/","version":320100});
    for envelope in [
        json!({"error":{"code":1},"result":result}),
        json!({"result":result}),
        json!({"error":null}),
        json!({"error":null,"result":[]}),
    ] {
        f.json(BITCOIND, envelope, Unrecognized(Unreadable));
    }
    let mut missing = document(BITCOIND, json!("/Satoshi:32.1.0/"));
    missing["result"].as_object_mut().unwrap().remove("version");
    f.json(BITCOIND, missing, Unknown(Unparsable));
    for number in [
        json!(null),
        json!("320100"),
        json!(320100.0),
        json!(-1),
        json!(0),
        json!(10_000_000),
    ] {
        f.json(
            BITCOIND,
            json!({"error":null,"result":{"subversion":"/Satoshi:32.1.0/","version":number}}),
            Unknown(Unparsable),
        );
    }
    // The chain is a separate claim. Its bad envelope or value cannot
    // invalidate the version read from the other cached reply.
    for envelope in [
        json!({"error":1,"result":{"chain":"regtest"}}),
        json!({"result":{"chain":"regtest"}}),
        json!({"error":null,"result":[]}),
        json!({"error":null,"result":{}}),
        json!({"error":null,"result":{"chain":42}}),
        json!({"error":null,"result":{"chain":"other"}}),
    ] {
        let normal = bitcoind_handler(f.lab.recording, &f.lab.creds);
        let chain = json_reply(&envelope.to_string());
        let report = f.replace(
            BITCOIND,
            Arc::new(move |request| {
                if request.rpc_method().as_deref() == Some("getblockchaininfo") {
                    Answer::Bytes(chain.clone())
                } else {
                    normal(request)
                }
            }),
            Seen("32.1"),
        );
        assert!(report.facts.iter().any(|fact| matches!(
            &fact.claim, Claim::Chain(Observed::Unknown(why))
            if why.reason == Unparsable && why.detail().is_none()
        )));
    }
}

#[test]
fn look_alike_products_are_not_identified() {
    let mut f = Fixture::new();
    f.json(
        BITCOIND,
        document(BITCOIND, json!("/Satoshi:28.1.0/Knots:20250305/")),
        Unrecognized(NoMatch),
    );
    let requests = f.lab.requests(BITCOIND);
    assert_eq!(requests.len(), 6);
    assert!(credential_header(&requests[0]).is_none());
    assert!(
        requests[1..]
            .iter()
            .all(|request| matches!(credential_header(request), Some((AuthKind::Basic, _))))
    );
    f.json(
        STRFRY,
        json!({"software":"git+https://github.com/fork/strfry.git","version":"1.1.2"}),
        Unrecognized(NoMatch),
    );
    f.json(
        NUTSHELL,
        json!({"version":"NotNutshell/0.17.0"}),
        Unrecognized(NoMatch),
    );
    let wrong_cert = cert("lnd");
    let impostor = LabFake::tls(lnd_handler(f.lab.recording, &f.lab.creds), &wrong_cert).unwrap();
    f.lab.set(LND, impostor);
    f.check(LND, Unrecognized(Unidentified::PinMismatch));
    assert!(f.lab.requests(LND).is_empty());
}
