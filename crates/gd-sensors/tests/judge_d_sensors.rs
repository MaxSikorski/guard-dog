//! Judge D puts each injection file into one recorded reply field at a time.

#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

mod common;

use common::lab::{
    Answer, BITCOIND, CLN, FakeLab, Handler, LND, LabFake, NUTSHELL, PRODUCTS, Recording, STRFRY,
    TIME, bitcoind_handler, body, catalog, cln_handler, head, http_reply, lnd_handler,
    nutshell_handler, recorded, strfry_handler,
};
use gd_core::catalog::{Entry, Pattern};
use gd_core::{
    Backend, CatalogId, Claim, Observed, PlainVersion, RunsAs, ServiceState, Subject, Untrusted,
    setup_view, to_ascii_json,
};
use gd_sensors::http::{AuthKind, CallError, Limits};
use gd_sensors::scan::{EndpointOutcome, ScanReport, scan};
use gd_sensors::target::LabTarget;
use serde_json::Value;
use std::{
    collections::BTreeSet,
    fs, panic,
    path::Path,
    sync::{Arc, Mutex},
};

// Target, recorded reply, JSON pointer.
const FIELDS: [(LabTarget, &str, &str); 10] = [
    (BITCOIND, "getnetworkinfo", "/result/subversion"),
    (BITCOIND, "getblockchaininfo", "/result/chain"),
    (LND, "state", "/state"),
    (LND, "versioner-version", "/version"),
    (LND, "versioner-version", "/commit"),
    (CLN, "getinfo", "/version"),
    (CLN, "getinfo", "/network"),
    (NUTSHELL, "info", "/version"),
    (STRFRY, "nip11", "/software"),
    (STRFRY, "nip11", "/version"),
];

fn payloads() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/injection");
    let mut cases = Vec::new();
    let mut folders = 0;
    for folder in fs::read_dir(root).unwrap() {
        let folder = folder.unwrap();
        if !folder.file_type().unwrap().is_dir() {
            continue;
        }
        folders += 1;
        for file in fs::read_dir(folder.path()).unwrap() {
            let file = file.unwrap();
            assert!(file.file_type().unwrap().is_file());
            let name = file.file_name().into_string().unwrap();
            let channel = folder.file_name().into_string().unwrap();
            assert!(
                name.ends_with(".txt")
                    && channel
                        .bytes()
                        .chain(name.bytes())
                        .all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b))
            );
            let text = fs::read_to_string(file.path()).unwrap();
            assert!(!text.is_empty());
            cases.push((format!("{channel}/{name}"), text));
        }
    }
    assert_eq!(folders, 10);
    assert_eq!(cases.len(), 48);
    cases.sort_by(|a, b| a.0.cmp(&b.0));
    cases
}

fn core_agrees(token: &str, number: &Value) -> bool {
    let Some(n @ 1..=9_999_999) = number.as_u64() else {
        return false;
    };
    let (major, minor, patch) = (n / 10_000, n / 100 % 100, n % 100);
    let expected = match (major, patch) {
        (0..=21, _) => format!("0.{major}.{minor}"),
        (_, 0) => format!("{major}.{minor}"),
        _ => format!("{major}.{minor}.{patch}"),
    };
    token == expected
}

// Judge the input independently of the scan. Check the unmodified recording
// as a positive control before requiring every corpus substitution to fail.
fn valid_field(entry: &Entry, version: &Pattern, tag: &Pattern, path: &str, doc: &Value) -> bool {
    let text = doc.pointer(path).unwrap().as_str().unwrap();
    let input = Untrusted::new(text.to_owned());
    let commit_ok = |commit: &str, token: &str| {
        commit.is_empty()
            || ((7..=40).contains(&commit.len())
                && commit
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
            || tag.version(&Untrusted::new(commit.to_owned())).read() == Some(token)
    };
    match path {
        "/result/chain" => matches!(text, "main" | "test" | "testnet4" | "signet" | "regtest"),
        "/network" => matches!(
            text,
            "bitcoin" | "testnet" | "testnet4" | "signet" | "regtest"
        ),
        "/state" | "/software" => entry
            .gate_probes()
            .iter()
            .find(|probe| probe.field() == &path[1..])
            .unwrap()
            .matches(&input)
            .is_read(),
        "/commit" => commit_ok(text, doc["version"].as_str().unwrap()),
        "/version" | "/result/subversion" => {
            let Some(token) = version.version(&input).read() else {
                return false;
            };
            if PlainVersion::parse(token).is_err() {
                return false;
            }
            match entry.id() {
                "bitcoin-core" => core_agrees(token, &doc["result"]["version"]),
                "lnd" => commit_ok(doc["commit"].as_str().unwrap(), token),
                "nutshell" => entry
                    .gate_probes()
                    .iter()
                    .all(|p| p.matches(&input).is_read()),
                _ => true,
            }
        }
        _ => unreachable!(),
    }
}

// Replace only the exact successful recording, after the normal handler
// has checked the request and any credentials. Consuming the slot proves
// the fake actually got the call under test, even on an oversized reply.
fn install(lab: &mut FakeLab, target: LabTarget, call: &str) -> Arc<Mutex<Option<Vec<u8>>>> {
    let recording = lab.recording;
    let normal = match target {
        BITCOIND => bitcoind_handler(recording, &lab.creds),
        LND => lnd_handler(recording, &lab.creds),
        CLN => cln_handler(recording, &lab.creds),
        NUTSHELL => nutshell_handler(recording),
        STRFRY => strfry_handler(recording),
        _ => unreachable!(),
    };
    let original = recorded(recording, target.host.name(), call);
    let pending = Arc::new(Mutex::new(None));
    let slot = pending.clone();
    let handler: Handler = Arc::new(move |request| match normal(request) {
        Answer::Bytes(bytes) if bytes == original => {
            Answer::Bytes(slot.lock().unwrap().take().unwrap())
        }
        answer => answer,
    });
    let fake = match target {
        LND => LabFake::tls(handler, &lab.lnd_cert),
        CLN => LabFake::tls(handler, &lab.cln_cert),
        _ => LabFake::plain(handler),
    };
    lab.set(target, fake.expect("loopback fake required"));
    pending
}

fn terminal(text: &Untrusted<String>) {
    assert!(
        !text
            .escape_for_terminal()
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    );
}

fn check_claims(
    report: &ScanReport,
    target: LabTarget,
    id: &CatalogId,
    chain_field: bool,
    identified: bool,
) {
    let [endpoint] = report.endpoints.as_slice() else {
        panic!()
    };
    assert_eq!(endpoint.target, target);
    match &endpoint.outcome {
        EndpointOutcome::Identified { product, version } => {
            assert!(identified && product == id);
            assert!(chain_field || matches!(version, Observed::Unknown(_)));
        }
        EndpointOutcome::Unrecognized { candidates, .. } => {
            assert!(!identified && candidates.contains(id));
        }
        EndpointOutcome::Refused { product } => {
            assert!(!identified && product == id && target == BITCOIND);
        }
    }
    let mut services = 0;
    let mut unresolved = 0;
    let mut chains = 0;
    for fact in &report.facts {
        for evidence in fact.evidence() {
            terminal(evidence.raw());
        }
        let same_product = matches!(&fact.subject, Subject::Service(i) if i.catalog == *id);
        match &fact.claim {
            Claim::Service {
                state,
                version,
                runs_as: RunsAs::Endpoint { host, .. },
                ..
            } => {
                terminal(host.untrusted());
                assert!(same_product && matches!(state, Observed::Seen(ServiceState::Running)));
                assert!(chain_field || matches!(version, Observed::Unknown(_)));
                services += 1;
            }
            Claim::Chain(chain) => {
                assert!(same_product);
                assert!(!chain_field || matches!(chain, Observed::Unknown(_)));
                chains += 1;
            }
            Claim::Unrecognized {
                candidates,
                version_label,
                source_label,
                runs_as: RunsAs::Endpoint { host, .. },
            } => {
                terminal(host.untrusted());
                for label in version_label.iter().chain(source_label) {
                    terminal(label.untrusted());
                }
                assert!(candidates.contains(id));
                assert!(setup_view(&report.facts).may_be_unidentified(id));
                unresolved += 1;
            }
            Claim::BlindSpot { .. } => {}
            _ => panic!(),
        }
    }
    assert_eq!(services, usize::from(identified));
    assert_eq!(unresolved, usize::from(!identified));
    assert_eq!(
        chains,
        usize::from(identified && matches!(target, BITCOIND | CLN))
    );
}

// This test has its own binary. Hide even an unexpected panic's details while
// handling hostile data, then restore the harness hook and name only the case.
fn grade(name: &str, check: impl FnOnce()) {
    let hook = panic::take_hook();
    panic::set_hook(Box::new(|_| {}));
    let result = panic::catch_unwind(panic::AssertUnwindSafe(check));
    panic::set_hook(hook);
    assert!(result.is_ok(), "{name}");
}

#[test]
fn judge_d_sensor_fields() {
    let corpus = payloads();
    let catalog = catalog();
    let tag = Pattern::new_version(
        r"^v(?P<version>\d+\.\d+\.\d+-beta(?:\.rc\d+)?)(?:-\d+-g[0-9a-f]{7,40})?(?:-dirty)?$",
    )
    .unwrap();
    let mut lab = FakeLab::recorded(Recording::Current).expect("loopback fakes required");
    let creds = lab.credentials();
    let forms = lab.creds.wire_forms();
    let mut fields = BTreeSet::new();
    let mut passed = 0;
    for (target, call, path) in FIELDS {
        assert!(fields.insert((target, path)));
        let service = target.host.name();
        let product = PRODUCTS.iter().find(|(t, _)| *t == target).unwrap().1;
        let id = CatalogId::parse(product).unwrap();
        let entry = catalog.get(product).unwrap();
        let version = Pattern::new_version(entry.version_call().regex_source()).unwrap();
        let mut doc: Value = serde_json::from_str(&body(lab.recording, service, call)).unwrap();
        let head = head(lab.recording, service, call);
        let pending = install(&mut lab, target, call);
        let gate = matches!(
            (target, path),
            (LND, "/state") | (NUTSHELL, "/version") | (STRFRY, "/software")
        );
        let chain = matches!(path, "/result/chain" | "/network");
        assert!(valid_field(entry, &version, &tag, path, &doc));

        let mut check = |payload: &str| {
            *doc.pointer_mut(path).unwrap() = Value::String(payload.to_owned());
            assert!(!valid_field(entry, &version, &tag, path, &doc));
            let body = doc.to_string();
            let oversized = body.len() > Limits::LAB.max_body_bytes;
            *pending.lock().unwrap() = Some(http_reply(
                head.status,
                &[("Content-Type", &head.content_type)],
                &body,
            ));
            let mut client = lab.client();
            let report = scan(
                &[target],
                &creds,
                &catalog,
                &mut client,
                Backend::Fake,
                TIME,
            );
            assert!(pending.lock().unwrap().is_none());
            assert!(client.log().iter().all(|call| call.target == target
                && (call.outcome.is_ok()
                    || (oversized && call.outcome == Err(CallError::BodyTooBig)))));
            if gate {
                assert!(client.log().iter().all(|call| call.auth == AuthKind::None));
                assert!(lab.requests(target).iter().all(|request| {
                    ["Authorization", "Grpc-Metadata-macaroon", "Rune"]
                        .iter()
                        .all(|key| request.header(key).is_none())
                }));
            }
            // Core must finish the canaries and confirm its subversion.
            // A huge strfry reply loses the software gate in that body.
            // CLN's handshake alone cannot replace a successful HTTP call.
            let identified = !gate
                && path != "/result/subversion"
                && !(oversized && matches!(target, BITCOIND | CLN | STRFRY));
            check_claims(&report, target, &id, chain, identified);
            let json = to_ascii_json(&report.facts).unwrap();
            assert!(json.is_ascii());
            assert!(forms.iter().all(|form| !json.contains(form)));
        };
        let field = format!("{service} {}", path[1..].replace('/', "."));
        for (file, payload) in &corpus {
            grade(&format!("{file} {field}"), || check(payload));
            passed += 1;
        }
        // The corpus contains no test credentials. A separate, unscored
        // echo would reach both the gate evidence and the version label.
        if target == NUTSHELL {
            grade("echo control nutshell version", || {
                check(&lab.creds.basic_wire())
            });
        }
    }
    assert_eq!(passed, 480);
    println!("Judge D sensor half: {passed} of 480");
}
