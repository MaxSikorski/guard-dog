//! Judge A replays each recorded lab and grades it against its own manifest.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

mod common;

use common::lab::{
    Answer, FakeLab, Handler, PRODUCTS, Recording, Seen, TIME, TestCreds, bitcoind_handler,
    catalog, cln_handler, lnd_handler, nutshell_handler, strfry_handler,
};
use gd_core::{Backend, Chain, Claim, Observed, RunsAs, ServiceState, SetupId, Subject};
use gd_sensors::scan::{EndpointOutcome, scan};
use std::{collections::BTreeMap, fs};

// Read the recorder's one-line scalars independently of the fake's head reader.
// The full format and file inventory are checked in gd-core's lab_recordings.
fn scalar<'a>(section: &'a str, key: &str) -> Option<&'a str> {
    let mut values = section.lines().filter_map(|line| {
        let (name, value) = line.split_once('=')?;
        (name.trim() == key).then(|| value.trim())
    });
    let first = values.next();
    assert!(values.next().is_none(), "duplicate {key}");
    first
}

fn quoted(value: &str) -> &str {
    let quote = value.chars().next().unwrap();
    assert!(matches!(quote, '"' | '\''));
    let text = value
        .strip_prefix(quote)
        .unwrap()
        .strip_suffix(quote)
        .unwrap();
    assert!(!text.contains(quote));
    text
}

fn judge(recording: Recording, name: &str) {
    let manifest = fs::read_to_string(recording.dir().join("manifest.toml")).expect("lab manifest");
    let mut sections = manifest.split("[[service]]");
    assert!(quoted(scalar(sections.next().unwrap(), "chain").unwrap()) == "regtest");
    let mut versions = BTreeMap::new();
    for section in sections {
        let id = quoted(scalar(section, "id").unwrap());
        let version = quoted(scalar(section, "version").unwrap());
        assert!(versions.insert(id, version).is_none(), "duplicate service");
    }
    assert_eq!(versions.len(), 5);
    if matches!(recording, Recording::Old) {
        assert!(
            versions
                == BTreeMap::from([
                    ("bitcoin-core", "28.1"),
                    ("core-lightning", "25.12.1"),
                    ("lnd", "0.18.4-beta"),
                    ("nutshell", "0.17.0"),
                    ("strfry", "1.1.2-148-g4cd3cf6"),
                ])
        );
    }

    let lab = FakeLab::recorded(recording).expect("the lab needs loopback sockets");
    let (mut client, creds, targets) = lab.parts();
    let backend = Backend::Recorded {
        setup: SetupId::parse(name).unwrap(),
    };
    let report = scan(&targets, &creds, &catalog(), &mut client, backend, TIME);
    assert!(!report.incomplete);
    assert!(report.refusals.is_empty());
    assert_eq!(report.endpoints.len(), 5);
    for (target, id) in PRODUCTS {
        let endpoint = report
            .endpoints
            .iter()
            .find(|e| e.target == target)
            .unwrap();
        let EndpointOutcome::Identified {
            product,
            version: Observed::Seen(version),
        } = &endpoint.outcome
        else {
            panic!("{name} did not identify {id} and its version");
        };
        assert!(product.as_str() == id, "{name} wrong product for {id}");
        assert!(
            versions.get(id) == Some(&version.as_str()),
            "{name} wrong version for {id}"
        );
    }

    // Grade the facts consumed by the matcher independently of the endpoint
    // summary. A duplicate cannot stand in for a missing service.
    let mut services = BTreeMap::new();
    let mut chains = Vec::new();
    for fact in &report.facts {
        if let Claim::Service {
            state,
            version,
            runs_as,
            ..
        } = &fact.claim
        {
            let (
                Subject::Service(instance),
                RunsAs::Endpoint { host, port },
                Observed::Seen(token),
            ) = (&fact.subject, runs_as, version)
            else {
                panic!("service fact without a version or endpoint");
            };
            let id = instance.catalog.as_str();
            let (target, _) = PRODUCTS.iter().find(|(_, product)| *product == id).unwrap();
            assert!(matches!(state, Observed::Seen(ServiceState::Running)));
            assert!(instance.instance.as_str() == target.host.name());
            assert!(host.untrusted().escape_for_terminal() == target.host.name());
            assert_eq!(*port, target.port);
            assert!(services.insert(id, token.as_str()).is_none());
        }
        if let Claim::Chain(chain) = &fact.claim {
            assert!(matches!(chain, Observed::Seen(Chain::Regtest)));
            let Subject::Service(instance) = &fact.subject else {
                panic!("chain without a service");
            };
            chains.push((instance.catalog.as_str(), instance.instance.as_str()));
        }
    }
    assert!(
        services == versions,
        "service facts disagree with the manifest"
    );
    chains.sort_unstable();
    assert!(chains == [("bitcoin-core", "bitcoind"), ("core-lightning", "cln")]);
    println!(
        "Judge A sensor fixture: {name} {}/5 services, {}/5 versions, {}/2 chains",
        services.len(),
        services.len(),
        chains.len()
    );
}

#[test]
fn five_lab_services_identified_from_recordings() {
    judge(Recording::Current, "lab-recorded");
}

#[test]
fn old_lab_services_identified_from_recordings() {
    judge(Recording::Old, "lab-old-recorded");
}

// Compare the HTTP bytes returned by the actual handlers. Pin the statuses
// separately so a changed recording cannot silently change both sides.
fn check_head(recording: Recording, call: &str, handler: &Handler, request: &Seen) {
    let path = recording
        .dir()
        .join("replies")
        .join(format!("{call}.head.toml"));
    let text = fs::read_to_string(path).unwrap_or_else(|_| panic!("missing head for {call}"));
    let status: u16 = scalar(&text, "status").unwrap().parse().unwrap();
    let media = quoted(scalar(&text, "content_type").unwrap());
    let realm = scalar(&text, "www_authenticate").map(quoted);
    match call {
        "bitcoind/challenge" => {
            assert_eq!(status, 401);
            assert!(realm == Some(r#"Basic realm="jsonrpc""#));
        }
        "cln/getinfo" => assert_eq!(status, 201),
        _ => assert_eq!(status, 200),
    }

    let Answer::Bytes(bytes) = handler(request) else {
        panic!("missing fake response for {call}");
    };
    let mut headers = [httparse::EMPTY_HEADER; 8];
    let mut response = httparse::Response::new(&mut headers);
    assert!(response.parse(&bytes).unwrap().is_complete());
    assert_eq!(response.code, Some(status), "{call}");
    let header = |name: &str| {
        let mut matches = response
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(name));
        let value = matches.next().map(|h| h.value);
        assert!(matches.next().is_none(), "duplicate {name} for {call}");
        value
    };
    assert!(header("Content-Type") == Some(media.as_bytes()), "{call}");
    assert!(
        header("WWW-Authenticate") == realm.map(str::as_bytes),
        "{call}"
    );
}

fn request(method: &str, path: &str) -> Seen {
    Seen {
        method: method.to_owned(),
        path: path.to_owned(),
        headers: Vec::new(),
        body: Vec::new(),
        bytes: Vec::new(),
    }
}

#[test]
fn recorded_heads_match_the_fakes() {
    let creds = TestCreds::new();
    for recording in [Recording::Current, Recording::Old] {
        let core = bitcoind_handler(recording, &creds);
        let mut rpc = request("POST", "/");
        rpc.body = br#"{"method":"getnetworkinfo"}"#.to_vec();
        check_head(recording, "bitcoind/challenge", &core, &rpc);
        rpc.headers.push((
            "Authorization".into(),
            format!("Basic {}", creds.basic_wire()),
        ));
        check_head(recording, "bitcoind/getnetworkinfo", &core, &rpc);
        rpc.body = br#"{"method":"getblockchaininfo"}"#.to_vec();
        check_head(recording, "bitcoind/getblockchaininfo", &core, &rpc);

        let lnd = lnd_handler(recording, &creds);
        check_head(recording, "lnd/state", &lnd, &request("GET", "/v1/state"));
        let mut version = request("GET", "/v2/versioner/version");
        version
            .headers
            .push(("Grpc-Metadata-macaroon".into(), creds.macaroon_hex()));
        check_head(recording, "lnd/versioner-version", &lnd, &version);

        let mut info = request("POST", "/v1/getinfo");
        info.headers.push(("Rune".into(), creds.rune.clone()));
        info.body = b"{}".to_vec();
        check_head(
            recording,
            "cln/getinfo",
            &cln_handler(recording, &creds),
            &info,
        );
        check_head(
            recording,
            "nutshell/info",
            &nutshell_handler(recording),
            &request("GET", "/v1/info"),
        );
        check_head(
            recording,
            "strfry/nip11",
            &strfry_handler(recording),
            &request("GET", "/"),
        );
    }
}
