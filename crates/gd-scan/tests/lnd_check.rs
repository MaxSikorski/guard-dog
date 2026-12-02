//! Checks the narrow LND scan against the built-in catalog and corpus.
#![allow(clippy::unwrap_used)]

use gd_core::{
    Untrusted,
    catalog::{self, CallKind},
};
use gd_scan::{
    ScanError,
    lnd::{Finding, LndSource, scan_lnd},
    lnd_rest::{CATALOG_REST_PATHS, LndCall},
    notify::Chain,
    report::render,
};
use std::{cell::RefCell, fs, net::SocketAddr, path::Path};

struct Fake {
    state: &'static str,
    version: &'static str,
    info: &'static str,
    calls: RefCell<Vec<LndCall>>,
}

impl LndSource for Fake {
    fn addr(&self) -> SocketAddr {
        "127.0.0.1:8080".parse().unwrap()
    }

    fn get(&self, call: LndCall) -> Result<Untrusted<String>, ScanError> {
        self.calls.borrow_mut().push(call);
        Ok(Untrusted::new(match call {
            LndCall::State => format!(r#"{{"state":"{}"}}"#, self.state),
            LndCall::Version => format!(r#"{{"version":"{}"}}"#, self.version),
            LndCall::GetInfo => self.info.to_owned(),
        }))
    }
}

impl Fake {
    fn new(version: &'static str) -> Self {
        Self {
            state: "SERVER_ACTIVE",
            version,
            info: r#"{"chains":[{"chain":"bitcoin","network":"signet"}]}"#,
            calls: RefCell::default(),
        }
    }
}

const GOSSIP: &str = "x_lightning-labs-2026-lnd-gossip-validation-barrier-stall";
const DNS: &str = "x_lightning-labs-2026-lnd-dns-bootstrap-type-assertion-panic";
const BRONTIDE: &str = "x_lightning-labs-2026-lnd-brontide-write-allocation-oom";
const TAPD: &str = "x_lightning-labs-2026-lnd-tapd-cancelled-htlc-marked-settled";
const CVE: &str = "CVE-2024-38359";

const CASES: &[(&str, &[&str])] = &[
    ("0.20.0-beta", &[DNS, GOSSIP]),
    ("0.20.8-beta", &[]),
    ("0.21.0-beta", &[DNS]),
    ("0.19.3-beta", &[BRONTIDE, DNS, GOSSIP]),
    ("0.18.4-beta", &[BRONTIDE, DNS, TAPD]),
    ("0.16.4-beta", &[CVE, BRONTIDE, DNS]),
];

#[test]
fn corpus_matches_the_hand_computed_sets() {
    for &(version, expected) in CASES {
        let fake = Fake::new(version);
        let report = scan_lnd(&fake, Some(1000)).unwrap();
        assert!(report.version.as_deref() == Some(version));
        assert_eq!(report.chain, Chain::Signet);
        assert_eq!(report.records_checked, 5);
        assert_eq!(report.corpus_size, 23);
        assert_eq!(report.not_named, 5 - expected.len());
        assert_eq!(report.findings.len(), expected.len());
        assert!(report.findings.iter().zip(expected).all(|(f, expected)|
            matches!(f, Finding::AffectedVersion(details) if details.id() == *expected)));
        assert_eq!(
            *fake.calls.borrow(),
            [LndCall::State, LndCall::Version, LndCall::GetInfo]
        );
        if expected.is_empty() {
            assert!(
                render(&report).contains("No advisory in Guard Dog's list names LND 0.20.8-beta.")
            );
        }
    }
}

#[test]
fn identity_mismatch_stops_before_version() {
    let fake = Fake {
        state: "BANANA",
        ..Fake::new("0.20.0-beta")
    };
    assert!(matches!(scan_lnd(&fake, None), Err(ScanError::NotLnd(_))));
    assert_eq!(*fake.calls.borrow(), [LndCall::State]);
}

#[test]
fn unreadable_version_leaves_every_lnd_record_undecided() {
    let report = scan_lnd(&Fake::new("0.20.0-beta commit=x"), None).unwrap();
    assert!(report.version.is_none());
    assert!(!report.has_affected_version());
    assert_eq!(report.findings.len(), 5);
    assert_eq!(report.not_named, 0);
    assert!(report.findings.iter().all(|f| matches!(
        f, Finding::Undecided(_, q)
        if q == "Which version is installed? Guard Dog could not read it from the system."
    )));
    assert!(
        render(&report).contains("Could not tell whether Guard Dog runs as root on this system.")
    );
}

fn two_chains() -> Fake {
    Fake {
        info: r#"{"chains":[{"chain":"bitcoin","network":"signet"},{"chain":"bitcoin","network":"mainnet"}]}"#,
        ..Fake::new("0.20.0-beta")
    }
}

#[test]
fn two_chains_are_unknown() {
    assert_eq!(scan_lnd(&two_chains(), None).unwrap().chain, Chain::Unknown);
}

#[test]
fn catalog_methods_and_rest_paths_stay_pinned() {
    let catalog = catalog::embedded().unwrap();
    let entry = catalog.get("lnd").unwrap();
    let probes = entry.identity_probes();
    let [probe] = probes.as_slice() else {
        panic!("expected one identity probe")
    };
    let CallKind::Grpc { method: state } = probe.call().kind() else {
        panic!("expected gRPC probe")
    };
    let CallKind::Grpc { method: version } = entry.version_call().call().call().unwrap().kind()
    else {
        panic!("expected gRPC version call")
    };
    assert_eq!(
        CATALOG_REST_PATHS,
        [
            (state.as_str(), "/v1/state"),
            (version.as_str(), "/v2/versioner/version")
        ]
    );
}

#[test]
fn embedded_corpus_matches_the_directory() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../advisories/corpus");
    let mut files: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap())
        .collect();
    files.sort_by_key(fs::DirEntry::file_name);
    let embedded = gd_scan::lnd::embedded_corpus();
    assert_eq!(files.len(), embedded.len());
    for (file, &(name, bytes)) in files.iter().zip(embedded) {
        assert_eq!(file.file_name().to_str(), Some(name));
        assert!(fs::read(file.path()).unwrap() == bytes);
    }
}

#[test]
fn reports_never_promise_safety() {
    let mut fakes: Vec<_> = CASES
        .iter()
        .map(|(version, _)| Fake::new(version))
        .collect();
    fakes.extend([Fake::new("0.20.0-beta commit=x"), two_chains()]);
    for fake in fakes {
        let output = render(&scan_lnd(&fake, None).unwrap());
        let mut text = String::new();
        for line in output.lines() {
            if line == "No known issues is not the same as secure." {
                continue;
            }
            if let Some((prefix, rest)) = line.split_once(". That is not a promise that this version is safe: the list is small and only knows what is in it.")
                && rest.is_empty() && prefix.contains(" other LND advisories in the list do not name ") {
                text.push_str(prefix);
            } else {
                text.push_str(line);
            }
            text.push('\n');
        }
        let text = text.to_ascii_lowercase();
        for phrase in ["not affected", "no vulnerabilities", "all clear"] {
            assert!(!text.contains(phrase));
        }
        assert!(
            !text
                .split(|c: char| !c.is_alphanumeric())
                .any(|word| matches!(word, "safe" | "secure" | "clean"))
        );
    }
}
