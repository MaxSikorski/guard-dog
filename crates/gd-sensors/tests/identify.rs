//! The credential-free gate, each credential on its one route, Core's
//! authenticated confirmation, and the facts the lab scan emits (N2b).

#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

mod common;

use common::lab::{
    Answer, BITCOIND, CLN, FakeLab, LAB, LND, LabFake, NUTSHELL, PRODUCTS, Recording, STRFRY, Seen,
    TIME, altered_lnd_catalog, bitcoind_handler, catalog, cert, cln_handler, contains,
    credential_header, http_reply, json_reply, lnd_handler, recorded, status_reply,
};
use gd_core::catalog::{self, READ_ONLY_CALLS};
use gd_core::privilege::bitcoind::BitcoindRefusal;
use gd_core::{
    Area, Backend, BlindSpotKind, CallId, CatalogId, Chain, Claim, Method, Observed, RunsAs,
    SensorId, ServiceState, SetupId, Subject, Timestamp, setup_view,
};
use gd_sensors::creds::{CredentialRefusal, SensorCredentials};
use gd_sensors::http::{AuthKind, Method as HttpMethod};
use gd_sensors::scan::{EndpointOutcome, ScanReport, Unidentified, scan, scan_with_entries};
use gd_sensors::table::{
    CANARY_CALLS, CHAIN_CALLS, CREDENTIAL_ROUTES, CredentialKind, LAB_TARGETS, SENSOR_TABLE,
    SensorRow,
};
use gd_sensors::target::{LabHost, LabTarget};
use std::sync::Arc;

const CURRENT: Recording = Recording::Current;

fn fake_lab() -> FakeLab {
    FakeLab::recorded(CURRENT).expect("the lab needs loopback sockets")
}

/// Override just one authenticated RPC. The initial challenge always comes
/// from the recorded handler.
fn refusing_lab(method: &'static str, status: u16) -> FakeLab {
    let mut lab = fake_lab();
    let normal = bitcoind_handler(CURRENT, &lab.creds);
    let fake = LabFake::plain(Arc::new(move |seen| {
        if seen.header("Authorization").is_some() && seen.rpc_method().as_deref() == Some(method) {
            Answer::Bytes(status_reply(status))
        } else {
            normal(seen)
        }
    }))
    .expect("the Core fake needs a loopback socket");
    lab.set(BITCOIND, fake);
    lab
}

fn id(text: &str) -> CatalogId {
    CatalogId::parse(text).unwrap()
}

fn outcome(report: &ScanReport, target: LabTarget) -> &EndpointOutcome {
    &report
        .endpoints
        .iter()
        .find(|endpoint| endpoint.target == target)
        .unwrap()
        .outcome
}

fn unrecognized(report: &ScanReport, target: LabTarget) -> (Vec<CatalogId>, Unidentified) {
    match outcome(report, target) {
        EndpointOutcome::Unrecognized { candidates, why } => (candidates.clone(), *why),
        other => panic!("{target:?} is {other:?}"),
    }
}

/// The `Unrecognized` facts, as (host, port, candidates).
fn unrecognized_facts(report: &ScanReport) -> Vec<(String, u16, Vec<CatalogId>)> {
    report
        .facts
        .iter()
        .filter_map(|fact| match &fact.claim {
            Claim::Unrecognized {
                runs_as: RunsAs::Endpoint { host, port },
                candidates,
                ..
            } => Some((
                host.untrusted().escape_for_terminal(),
                *port,
                candidates.clone(),
            )),
            _ => None,
        })
        .collect()
}

/// No fact says `product` is absent or running on `host`, and the view keeps
/// it as something an unrecognised endpoint might be.
fn never_absent(report: &ScanReport, product: &str, host: &str) {
    let product = id(product);
    for fact in &report.facts {
        if let Claim::Service { state, .. } = &fact.claim {
            assert!(!matches!(state, Observed::Seen(ServiceState::NotFound(_))));
            if let Subject::Service(instance) = &fact.subject {
                assert!(!(instance.catalog == product && instance.instance.as_str() == host));
            }
        }
    }
    assert!(setup_view(&report.facts).may_be_unidentified(&product));
}

/// Every credential header the fakes saw is on its one route, carries the
/// test credential, and no credential travels anywhere else in a request.
/// Returns how many requests carried one.
fn assert_routed(lab: &FakeLab) -> usize {
    let basic = format!("Basic {}", lab.creds.basic_wire());
    let macaroon = lab.creds.macaroon_hex();
    let mut credentialed = 0;
    for (target, fake) in &lab.fakes {
        for (index, request) in fake.requests().iter().enumerate() {
            let header = credential_header(request);
            let headers = request
                .headers
                .iter()
                .filter(|(name, _)| {
                    ["Authorization", "Grpc-Metadata-macaroon", "Rune"]
                        .iter()
                        .any(|key| name.eq_ignore_ascii_case(key))
                })
                .count();
            assert_eq!(headers, usize::from(header.is_some()));
            match header {
                None => {}
                Some((AuthKind::Basic, value)) => {
                    assert!(
                        *target == BITCOIND
                            && index > 0
                            && request.method == "POST"
                            && request.path == "/",
                        "a login went to {target:?}"
                    );
                    assert!(value == basic, "another login reached {target:?}");
                }
                Some((AuthKind::Macaroon, value)) => {
                    assert!(
                        *target == LND
                            && request.method == "GET"
                            && request.path == "/v2/versioner/version",
                        "a macaroon went to {target:?}"
                    );
                    assert!(value == macaroon, "another macaroon reached {target:?}");
                }
                Some((AuthKind::Rune, value)) => {
                    assert!(
                        *target == CLN && request.method == "POST" && request.path == "/v1/getinfo",
                        "a rune went to {target:?}"
                    );
                    assert!(value == lab.creds.rune, "another rune reached {target:?}");
                }
                Some((AuthKind::None, _)) => unreachable!(),
            }
            credentialed += usize::from(header.is_some());
            for form in lab.creds.wire_forms() {
                let copies = request
                    .bytes
                    .windows(form.len())
                    .filter(|window| *window == form.as_bytes())
                    .count();
                let in_header = header.is_some_and(|(_, value)| value.ends_with(form.as_str()));
                assert_eq!(
                    copies,
                    usize::from(in_header),
                    "a credential travelled outside its header to {target:?}"
                );
            }
        }
    }
    credentialed
}

#[test]
fn scan_order_is_gate_then_canary_then_version() {
    use AuthKind::{Basic, Macaroon, Rune};
    use HttpMethod::{Get, Post};

    let lab = fake_lab();
    let (report, client) = lab.scan(&LAB, &lab.credentials());
    let calls: Vec<_> = client
        .log()
        .iter()
        .map(|call| {
            assert_eq!(call.pinned, matches!(call.target, LND | CLN));
            (
                call.target,
                call.method,
                call.path.as_str(),
                call.rpc_method,
                call.auth,
                call.outcome,
            )
        })
        .collect();
    // Both Core reads must come from the privilege check. No fresh version
    // or chain request is allowed before or after those five calls.
    assert_eq!(
        calls,
        [
            (
                BITCOIND,
                Post,
                "/",
                Some("getnetworkinfo"),
                AuthKind::None,
                Ok(401)
            ),
            (BITCOIND, Post, "/", Some("getnetworkinfo"), Basic, Ok(200)),
            (
                BITCOIND,
                Post,
                "/",
                Some("getblockchaininfo"),
                Basic,
                Ok(200)
            ),
            (BITCOIND, Post, "/", Some("getblockcount"), Basic, Ok(403)),
            (
                BITCOIND,
                Post,
                "/",
                Some("getbestblockhash"),
                Basic,
                Ok(403)
            ),
            (BITCOIND, Post, "/", Some("uptime"), Basic, Ok(403)),
            (LND, Get, "/v1/state", None, AuthKind::None, Ok(200)),
            (LND, Get, "/v2/versioner/version", None, Macaroon, Ok(200)),
            (CLN, Get, "", None, AuthKind::None, Ok(0)),
            (CLN, Post, "/v1/getinfo", None, Rune, Ok(201)),
            (NUTSHELL, Get, "/v1/info", None, AuthKind::None, Ok(200)),
            (STRFRY, Get, "/", None, AuthKind::None, Ok(200)),
        ]
    );
    assert!(!report.incomplete);
    assert!(report.refusals.is_empty());
    assert!(
        matches!(outcome(&report, BITCOIND), EndpointOutcome::Identified {
        product, version: Observed::Seen(version),
    } if product.as_str() == "bitcoin-core" && version.as_str() == "32.1")
    );
}

#[test]
fn sensor_table_matches_catalog() {
    let catalog = catalog();
    let ids: Vec<&str> = SENSOR_TABLE.iter().map(|row| row.catalog_id).collect();
    assert!(ids.is_sorted());
    assert_eq!(ids.len(), 5);
    for row in SENSOR_TABLE {
        let entry = catalog.get(row.catalog_id).unwrap();
        let credential = entry.version_call().credential();
        let kind = if credential == "none" {
            CredentialKind::None
        } else if credential.starts_with("rpcauth") {
            CredentialKind::BitcoindLogin
        } else if credential.starts_with("macaroon") {
            CredentialKind::LndMacaroon
        } else if credential.starts_with("rune") {
            CredentialKind::ClnRune
        } else {
            panic!("{}: a credential the table does not know", row.catalog_id);
        };
        assert_eq!(row.credential, kind, "{}", row.catalog_id);
        assert!(CallId::parse(row.version_call_id).is_ok());
        let port = entry.version_call().endpoint_port().unwrap();
        let target = PRODUCTS
            .iter()
            .find(|(_, product)| *product == row.catalog_id)
            .unwrap()
            .0;
        assert_eq!(target.port, port);
        assert!(LAB_TARGETS.contains(&target));
        // A credentialed row has exactly one route: its lab target, carrying
        // its version call.
        let routes: Vec<_> = CREDENTIAL_ROUTES
            .iter()
            .filter(|route| route.credential == row.credential)
            .collect();
        if kind == CredentialKind::None {
            assert!(routes.is_empty());
        } else {
            assert_eq!(routes.len(), 1);
            assert_eq!(routes[0].target, target);
            let (form, descriptor) = entry.version_call().call().call().unwrap().descriptor();
            assert!(routes[0].calls.contains(&(form, descriptor.as_str())));
        }
    }
    // Every call a credential may carry is a reviewed read: a catalog call, a
    // chain call or a Bitcoin Core canary.
    for route in CREDENTIAL_ROUTES {
        for call in route.calls {
            assert!(
                READ_ONLY_CALLS.contains(call)
                    || CHAIN_CALLS
                        .iter()
                        .any(|chain| (chain.form, chain.descriptor) == *call)
                    || (call.0 == "rpc" && CANARY_CALLS.contains(&call.1)),
                "{call:?}"
            );
        }
    }
    for chain in CHAIN_CALLS {
        assert!(
            SENSOR_TABLE
                .iter()
                .any(|row| row.catalog_id == chain.catalog_id)
        );
    }
    assert_eq!(LAB_TARGETS, LAB);
}

#[test]
fn credential_goes_only_to_its_identified_endpoint() {
    let lab = fake_lab();
    let (mut client, creds, targets) = lab.parts();
    let report = scan(
        &targets,
        &creds,
        &catalog(),
        &mut client,
        Backend::Fake,
        TIME,
    );
    // Five authenticated RPCs after the challenge, one macaroon and one rune.
    assert_eq!(assert_routed(&lab), 7);
    assert_eq!(lab.requests(BITCOIND).len(), 6);
    assert!(
        matches!(outcome(&report, BITCOIND), EndpointOutcome::Identified { product, .. }
        if product.as_str() == "bitcoin-core")
    );
    for target in [NUTSHELL, STRFRY] {
        assert!(!lab.requests(target).is_empty());
        assert!(
            lab.requests(target)
                .iter()
                .all(|r| credential_header(r).is_none())
        );
    }
    for record in client.log() {
        match record.auth {
            AuthKind::Basic => assert_eq!(record.target, BITCOIND),
            AuthKind::Macaroon => assert!(record.pinned && record.target == LND),
            AuthKind::Rune => assert!(record.pinned && record.target == CLN),
            AuthKind::None => {}
        }
    }

    // Each credentialed product's gate, replayed on every other lab host:
    // the gate passes there, and still no credential is sent.
    let mut cross = fake_lab();
    cross.fakes.clear();
    let mut expected = Vec::new();
    for host in LabHost::ALL {
        for (home, port, product) in [
            (LabHost::Bitcoind, 18443, "bitcoin-core"),
            (LabHost::Lnd, 8080, "lnd"),
            (LabHost::Cln, 3010, "core-lightning"),
        ] {
            if host == home {
                continue;
            }
            let target = LabTarget { host, port };
            let fake = cross.service(target).expect("a fake for the cross pairing");
            cross.set(target, fake);
            expected.push((target, product));
        }
    }
    let targets: Vec<LabTarget> = expected.iter().map(|(target, _)| *target).collect();
    assert_eq!(targets.len(), 12);
    let (report, client) = cross.scan(&targets, &cross.credentials());
    assert_eq!(assert_routed(&cross), 0);
    assert!(report.refusals.is_empty());
    assert!(
        client
            .log()
            .iter()
            .all(|record| record.auth == AuthKind::None)
    );
    for (target, product) in expected {
        assert_eq!(
            unrecognized(&report, target),
            (vec![id(product)], Unidentified::NoCredential),
            "{target:?}"
        );
        assert!(cross.connections(target) > 0, "{target:?} was never asked");
    }
}

#[test]
fn no_credential_without_identity() {
    // Bitcoin Core's gate: anything but a 401 with `Basic realm="jsonrpc"` is
    // not Bitcoin Core, and no login is ever sent to it.
    for reply in [
        recorded(CURRENT, "bitcoind", "getnetworkinfo"),
        http_reply(401, &[("WWW-Authenticate", "Basic realm=\"other\"")], ""),
        http_reply(401, &[], ""),
    ] {
        let mut lab = fake_lab();
        let fake = LabFake::plain(Arc::new(move |_: &Seen| Answer::Bytes(reply.clone())))
            .expect("the Core fake needs a loopback socket");
        lab.set(BITCOIND, fake);
        let (report, client) = lab.scan(&[BITCOIND], &lab.credentials());
        assert_eq!(
            unrecognized(&report, BITCOIND),
            (vec![id("bitcoin-core")], Unidentified::NoMatch)
        );
        assert_eq!(lab.requests(BITCOIND).len(), 1);
        assert_eq!(assert_routed(&lab), 0);
        assert!(report.refusals.is_empty());
        never_absent(&report, "bitcoin-core", "bitcoind");
        assert!(
            client
                .log()
                .iter()
                .all(|record| record.auth == AuthKind::None)
        );
    }

    // LND and Core Lightning presenting another certificate: no HTTP request
    // at all reaches them.
    let other = cert("other");
    for target in [LND, CLN] {
        let mut lab = fake_lab();
        let handler = if target == LND {
            lnd_handler(CURRENT, &lab.creds)
        } else {
            cln_handler(CURRENT, &lab.creds)
        };
        let fake = LabFake::tls(handler, &other).expect("the TLS fake needs a loopback socket");
        lab.set(target, fake);
        let (report, client) = lab.scan(&[target], &lab.credentials());
        assert_eq!(unrecognized(&report, target).1, Unidentified::PinMismatch);
        assert!(lab.requests(target).is_empty());
        assert!(lab.connections(target) > 0);
        assert!(
            client
                .log()
                .iter()
                .all(|record| record.auth == AuthKind::None)
        );
    }

    // Plain HTTP on LND's port, answering LND's state: never LND.
    let mut lab = fake_lab();
    let fake = LabFake::greeting(json_reply(r#"{"state":"SERVER_ACTIVE"}"#))
        .expect("the plain LND fake needs a loopback socket");
    lab.set(LND, fake);
    let (report, client) = lab.scan(&[LND], &lab.credentials());
    assert_eq!(
        unrecognized(&report, LND),
        (vec![id("lnd")], Unidentified::Unreadable)
    );
    assert!(
        client
            .log()
            .iter()
            .all(|record| record.auth == AuthKind::None && record.pinned)
    );

    // Even with the correct certificate, a missing or weakened state
    // probe must never let a non-LND reply unlock the macaroon.
    for (probe, why) in [
        (None, Unidentified::NotChecked),
        (Some(("/v1/state", "state")), Unidentified::NoMatch),
    ] {
        let mut lab = fake_lab();
        let fake = LabFake::tls(
            Arc::new(|_| Answer::Bytes(json_reply(r#"{"state":"UNREVIEWED"}"#))),
            &lab.lnd_cert,
        )
        .expect("the LND fake needs a loopback socket");
        lab.set(LND, fake);
        let mut client = lab.client();
        let report = scan(
            &[LND],
            &lab.credentials(),
            &altered_lnd_catalog(probe),
            &mut client,
            Backend::Fake,
            TIME,
        );
        assert_eq!(unrecognized(&report, LND), (vec![id("lnd")], why));
        never_absent(&report, "lnd", "lnd");
        assert_eq!(assert_routed(&lab), 0);
        assert_eq!(lab.connections(LND), usize::from(probe.is_some()));
        assert!(
            client
                .log()
                .iter()
                .all(|call| call.pinned && call.auth == AuthKind::None)
        );
    }

    // No LND or Core Lightning access given: no connection at all.
    let lab = fake_lab();
    let creds = SensorCredentials::none().with_bitcoind(lab.creds.login());
    let (report, _) = lab.scan(&LAB, &creds);
    for (target, product) in [(LND, "lnd"), (CLN, "core-lightning")] {
        assert_eq!(
            unrecognized(&report, target),
            (vec![id(product)], Unidentified::NoPin)
        );
        assert_eq!(lab.connections(target), 0);
    }

    // No Bitcoin Core login: only the challenge is sent.
    let lab = fake_lab();
    let (report, _) = lab.scan(&[BITCOIND], &SensorCredentials::none());
    assert_eq!(
        unrecognized(&report, BITCOIND),
        (vec![id("bitcoin-core")], Unidentified::NoCredential)
    );
    let requests = lab.requests(BITCOIND);
    assert_eq!(requests.len(), 1);
    assert!(report.refusals.is_empty());
    never_absent(&report, "bitcoin-core", "bitcoind");
    assert!(credential_header(&requests[0]).is_none());
    assert!(contains(
        &requests[0].body,
        b"\"method\":\"getnetworkinfo\""
    ));
}

#[test]
fn bitcoind_canary_refusal_stops_the_endpoint() {
    use BitcoindRefusal::{CannotReadWhatItNeeds, CouldNotProve, TooWide, WrongPassword};

    // Include a second candidate on the same port, outside the sensor table.
    // A refusal must keep even the product that was never attempted.
    let catalog = catalog();
    let core = catalog.get("bitcoin-core").unwrap();
    let text = catalog::embedded_files()
        .iter()
        .find(|(name, _)| *name == "strfry")
        .unwrap()
        .1;
    let other = catalog::load("strfry", &text.replace("port = 7777", "port = 18443")).unwrap();
    let rows = [*SENSOR_TABLE
        .iter()
        .find(|row| row.catalog_id == "bitcoin-core")
        .unwrap()];
    for (method, status, expected, count) in [
        ("getblockcount", 200, TooWide, 4),
        ("getnetworkinfo", 401, WrongPassword, 2),
        ("getblockchaininfo", 403, CannotReadWhatItNeeds, 3),
        ("getbestblockhash", 500, CouldNotProve, 5),
    ] {
        let lab = refusing_lab(method, status);
        let mut client = lab.client();
        let report = scan_with_entries(
            &[BITCOIND],
            &lab.credentials(),
            &[core, &other],
            &rows,
            &mut client,
            Backend::Fake,
            TIME,
        );
        assert_eq!(client.log().len(), count);
        assert_eq!(lab.requests(BITCOIND).len(), count);
        assert_eq!(assert_routed(&lab), count - 1);
        assert!(
            matches!(outcome(&report, BITCOIND), EndpointOutcome::Refused { product }
            if product.as_str() == "bitcoin-core")
        );
        let label = format!("Guard Dog did not use this login: {expected:?}");
        assert_eq!(report.refusals, [CredentialRefusal::Bitcoind(expected)]);
        assert_eq!(
            unrecognized_facts(&report),
            [(
                "bitcoind".to_owned(),
                18443,
                vec![id("bitcoin-core"), id("strfry")]
            )]
        );
        for fact in &report.facts {
            assert_eq!(fact.subject, Subject::Setup);
            assert_eq!(fact.source.sensor, SensorId::EndpointProbe);
            match &fact.claim {
                Claim::Unrecognized {
                    version_label,
                    source_label,
                    ..
                } => {
                    assert!(version_label.is_none());
                    assert!(
                        source_label
                            .as_ref()
                            .unwrap()
                            .untrusted()
                            .escape_for_terminal()
                            == label
                    );
                }
                Claim::BlindSpot { .. } => {}
                _ => panic!("unexpected fact after refusing a login"),
            }
        }
        never_absent(&report, "bitcoin-core", "bitcoind");
        never_absent(&report, "strfry", "bitcoind");
        assert!(report.incomplete);
    }
}

#[test]
fn missing_reply_is_unknown_never_absent() {
    for (target, product) in PRODUCTS {
        let mut lab = fake_lab();
        lab.drop_target(target);
        let (report, _) = lab.scan(&LAB, &lab.credentials());
        assert_eq!(
            unrecognized(&report, target),
            (vec![id(product)], Unidentified::NoReply),
            "{target:?}"
        );
        assert!(report.incomplete);
        never_absent(&report, product, target.host.name());
        assert!(unrecognized_facts(&report).contains(&(
            target.host.name().to_owned(),
            target.port,
            vec![id(product)]
        )));
    }
    // On a complete target list a refused login still leaves coverage incomplete.
    for (method, status, refusal) in [
        ("getblockcount", 200, BitcoindRefusal::TooWide),
        ("getnetworkinfo", 401, BitcoindRefusal::WrongPassword),
    ] {
        let lab = refusing_lab(method, status);
        let (report, _) = lab.scan(&LAB, &lab.credentials());
        assert_eq!(report.endpoints.len(), LAB.len());
        assert_eq!(report.refusals, [CredentialRefusal::Bitcoind(refusal)]);
        assert!(report.incomplete);
        never_absent(&report, "bitcoin-core", "bitcoind");
        assert_eq!(
            unrecognized_facts(&report),
            [("bitcoind".to_owned(), 18443, vec![id("bitcoin-core")])]
        );
        assert!(
            report
                .endpoints
                .iter()
                .filter(|entry| entry.target != BITCOIND)
                .all(|entry| matches!(entry.outcome, EndpointOutcome::Identified { .. }))
        );
    }
    let lab = fake_lab();
    let (report, _) = lab.scan(&LAB, &lab.credentials());
    assert!(!report.incomplete);
    assert!(
        matches!(outcome(&report, BITCOIND), EndpointOutcome::Identified { product, .. }
        if product.as_str() == "bitcoin-core")
    );

    // A target list that is not exactly the five lab services never claims
    // complete coverage, even when every endpoint it names is identified.
    for targets in [
        &[][..],
        &[NUTSHELL, STRFRY],
        &[LND, CLN, NUTSHELL, STRFRY],
        &[LND, LND, CLN, NUTSHELL, STRFRY],
    ] {
        let (report, _) = lab.scan(targets, &lab.credentials());
        assert_eq!(report.endpoints.len(), targets.len());
        assert!(
            report
                .endpoints
                .iter()
                .all(|endpoint| matches!(endpoint.outcome, EndpointOutcome::Identified { .. }))
        );
        assert!(report.incomplete, "{targets:?}");
    }
}

#[test]
fn two_products_on_one_endpoint_is_a_blind_spot() {
    // `load_all` refuses two entries on 7777, so the twin is loaded alone. Its
    // version regex reads no bare plain version, which the loader requires of
    // an entry outside `PLAIN_VERSION_OK`.
    let text = catalog::embedded_files()
        .iter()
        .find(|(name, _)| *name == "strfry")
        .unwrap()
        .1;
    let twin_text = text
        .replacen("id = \"strfry\"", "id = \"strfry-twin\"", 1)
        .replacen("name = \"strfry\"", "name = \"strfry twin\"", 1)
        .replacen(
            r"regex = '^(?P<version>\d+\.\d+\.\d+(?:-\d+-g[0-9a-f]{7,})?)$'",
            r"regex = '^(?P<version>\d+\.\d+\.\d+-\d+-g[0-9a-f]{7,})$'",
            1,
        );
    let strfry = catalog::load("strfry", text).unwrap();
    let twin = catalog::load("strfry-twin", &twin_text).unwrap();
    let rows = [
        SENSOR_TABLE[4],
        SensorRow {
            catalog_id: "strfry-twin",
            sensor: SensorId::Nip11,
            credential: CredentialKind::None,
            version_call_id: "strfry-nip11",
        },
    ];
    let lab = fake_lab();
    let mut client = lab.client();
    let report = scan_with_entries(
        &[STRFRY],
        &lab.credentials(),
        &[&twin, &strfry],
        &rows,
        &mut client,
        Backend::Fake,
        TIME,
    );
    let both = vec![id("strfry"), id("strfry-twin")];
    assert_eq!(
        unrecognized(&report, STRFRY),
        (both.clone(), Unidentified::Ambiguous)
    );
    assert_eq!(
        unrecognized_facts(&report),
        [("strfry".to_owned(), 7777, both.clone())]
    );
    let spots = report
        .facts
        .iter()
        .filter(|fact| {
            matches!(&fact.claim, Claim::BlindSpot { area: Area::Services, what: BlindSpotKind::MethodsDisagree, hint }
                if hint.as_str() == "two-products-one-endpoint")
        })
        .count();
    assert_eq!(spots, 1);
    // The identical NIP-11 call was made once, with no credential.
    assert_eq!(lab.requests(STRFRY).len(), 1);
    assert_eq!(assert_routed(&lab), 0);
    let view = setup_view(&report.facts);
    assert!(both.iter().all(|product| view.may_be_unidentified(product)));
    assert!(report.incomplete);
}

#[test]
fn two_unresolved_endpoints_keep_both_candidate_sets() {
    let mut lab = fake_lab();
    lab.drop_target(LND);
    let other = cert("other");
    let fake = LabFake::tls(cln_handler(CURRENT, &lab.creds), &other)
        .expect("the CLN fake needs a loopback socket");
    lab.set(CLN, fake);
    let (report, _) = lab.scan(&LAB, &lab.credentials());
    assert_eq!(
        unrecognized(&report, LND),
        (vec![id("lnd")], Unidentified::NoReply)
    );
    assert_eq!(
        unrecognized(&report, CLN),
        (vec![id("core-lightning")], Unidentified::PinMismatch)
    );
    let facts = unrecognized_facts(&report);
    assert!(facts.contains(&("lnd".to_owned(), 8080, vec![id("lnd")])));
    assert!(facts.contains(&("cln".to_owned(), 3010, vec![id("core-lightning")])));
    let view = setup_view(&report.facts);
    assert!(view.may_be_unidentified(&id("lnd")));
    assert!(view.may_be_unidentified(&id("core-lightning")));
    assert!(report.incomplete);

    // Two hosts on one port, both silent: two facts, the same candidates,
    // different hosts, both kept.
    let mut lab = fake_lab();
    lab.drop_target(LND);
    let elsewhere = LabTarget {
        host: LabHost::Nutshell,
        port: 8080,
    };
    let (report, _) = lab.scan(&[LND, elsewhere], &lab.credentials());
    for target in [LND, elsewhere] {
        assert_eq!(
            unrecognized(&report, target),
            (vec![id("lnd")], Unidentified::NoReply)
        );
    }
    assert_eq!(
        unrecognized_facts(&report),
        [
            ("lnd".to_owned(), 8080, vec![id("lnd")]),
            ("nutshell".to_owned(), 8080, vec![id("lnd")]),
        ]
    );
    assert!(setup_view(&report.facts).may_be_unidentified(&id("lnd")));
    assert!(report.incomplete);
}

#[test]
fn facts_carry_sensor_method_and_endpoint() {
    let lab = fake_lab();
    let backend = Backend::Recorded {
        setup: SetupId::parse("lab-regtest").unwrap(),
    };
    let time = Timestamp(1_790_000_123);
    let (mut client, creds, targets) = lab.parts();
    let report = scan(
        &targets,
        &creds,
        &catalog(),
        &mut client,
        backend.clone(),
        time,
    );
    let mut services = Vec::new();
    let mut chains = Vec::new();
    let mut scan_spots = Vec::new();
    for fact in &report.facts {
        assert_eq!(fact.source.backend, backend);
        assert_eq!(fact.observed_at, time);
        match &fact.claim {
            Claim::Service {
                state,
                runs_as,
                method,
                ..
            } => {
                let Subject::Service(instance) = &fact.subject else {
                    panic!("a service fact about {:?}", fact.subject);
                };
                let row = SENSOR_TABLE
                    .iter()
                    .find(|row| row.catalog_id == instance.catalog.as_str())
                    .unwrap();
                let target = PRODUCTS
                    .iter()
                    .find(|(_, product)| *product == row.catalog_id)
                    .unwrap()
                    .0;
                assert_eq!(fact.source.sensor, row.sensor);
                assert_eq!(*method, Method::ServiceReply);
                assert!(matches!(state, Observed::Seen(ServiceState::Running)));
                let RunsAs::Endpoint { host, port } = runs_as else {
                    panic!("{runs_as:?}");
                };
                assert_eq!(*port, target.port);
                assert_eq!(host.untrusted().escape_for_terminal(), target.host.name());
                assert_eq!(instance.instance.as_str(), target.host.name());
                assert_eq!(fact.evidence().len(), 1);
                assert_eq!(fact.evidence()[0].call().as_str(), row.version_call_id);
                if target == BITCOIND {
                    assert!(fact.evidence()[0].raw().escape_for_terminal() == "32.1");
                }
                // LND's and Core Lightning's facts stand on a pinned,
                // credentialed call to the same target that succeeded.
                if matches!(row.sensor, SensorId::LndRest | SensorId::ClnRest) {
                    assert!(client.log().iter().any(|record| record.target == target
                        && record.pinned
                        && record.auth != AuthKind::None
                        && matches!(record.outcome, Ok(200 | 201))));
                }
                services.push(row.catalog_id);
            }
            Claim::Chain(chain) => {
                assert!(matches!(chain, Observed::Seen(Chain::Regtest)));
                let Subject::Service(instance) = &fact.subject else {
                    panic!("a chain fact about {:?}", fact.subject);
                };
                let (sensor, call) = match instance.catalog.as_str() {
                    "bitcoin-core" => (SensorId::BitcoindRpc, "bitcoind-getblockchaininfo"),
                    "core-lightning" => (SensorId::ClnRest, "cln-getinfo"),
                    _ => panic!("unexpected chain source"),
                };
                assert_eq!(fact.source.sensor, sensor);
                assert_eq!(fact.evidence().len(), 1);
                assert_eq!(fact.evidence()[0].call().as_str(), call);
                chains.push(instance.catalog.as_str().to_owned());
            }
            Claim::BlindSpot { area, what, hint } => {
                assert_eq!(fact.subject, Subject::Setup);
                assert_eq!(fact.source.sensor, SensorId::EndpointProbe);
                scan_spots.push((*area, *what, hint.as_str().to_owned()));
            }
            other => panic!("unexpected claim {other:?}"),
        }
    }
    services.sort_unstable();
    assert_eq!(
        services,
        [
            "bitcoin-core",
            "core-lightning",
            "lnd",
            "nutshell",
            "strfry"
        ]
    );
    assert_eq!(chains, ["bitcoin-core", "core-lightning"]);
    scan_spots.sort();
    assert_eq!(
        scan_spots,
        [
            (
                Area::Services,
                BlindSpotKind::BetterMethodUnavailable,
                "identified-by-reply-only".to_owned()
            ),
            (
                Area::Containers,
                BlindSpotKind::NotChecked,
                "no-docker-proxy-in-lab".to_owned()
            ),
        ]
    );
}

#[test]
fn identified_service_keeps_other_port_candidates() {
    // The loader permits shared TCP 9735. It also permits different
    // protocols on one port number, which share the same candidate list.
    let mut lab = fake_lab();
    let shared = LabTarget {
        port: 9735,
        ..STRFRY
    };
    lab.set(shared, lab.service(STRFRY).unwrap());
    for target in [shared, STRFRY] {
        let mut files = catalog::embedded_files().to_vec();
        let (entry, old, new) = if target == shared {
            ("strfry", "port = 7777", "port = 9735")
        } else {
            (
                "lnd",
                "port = 9735\nproto = \"tcp\"",
                "port = 7777\nproto = \"udp\"",
            )
        };
        let (_, text) = files.iter_mut().find(|(name, _)| *name == entry).unwrap();
        let changed = text.replace(old, new);
        assert!(*text != changed);
        *text = &changed;
        let catalog = catalog::load_all(&files).unwrap();
        let (mut client, credentials, mut targets) = lab.parts();
        *targets.iter_mut().find(|t| **t == STRFRY).unwrap() = target;
        let report = scan(
            &targets,
            &credentials,
            &catalog,
            &mut client,
            Backend::Fake,
            TIME,
        );
        assert_eq!(report.endpoints.len(), 5);
        assert!(
            report
                .endpoints
                .iter()
                .all(|e| matches!(e.outcome, EndpointOutcome::Identified { .. }))
        );
        assert!(matches!(outcome(&report, target),
            EndpointOutcome::Identified { product, version: Observed::Seen(_) } if product == &id("strfry")));
        let mut others = vec![id("lnd")];
        if target == shared {
            others.insert(0, id("core-lightning"));
        }
        assert_eq!(
            unrecognized_facts(&report),
            [("strfry".to_owned(), target.port, others.clone())]
        );
        for product in others {
            never_absent(&report, product.as_str(), "strfry");
        }
        assert!(report.incomplete);
    }
}

#[test]
fn repeated_targets_do_not_resend_credentials() {
    let lab = fake_lab();
    let targets = [BITCOIND, LND, CLN, LND, BITCOIND, CLN];
    let (report, _) = lab.scan(&targets, &lab.credentials());
    assert_eq!(assert_routed(&lab), 7);
    assert_eq!(report.endpoints.len(), targets.len());
    for (endpoint, target) in report.endpoints.iter().zip(targets) {
        assert_eq!(endpoint.target, target);
        assert!(matches!(
            endpoint.outcome,
            EndpointOutcome::Identified { .. }
        ));
    }
    assert_eq!(
        report
            .facts
            .iter()
            .filter(|fact| matches!(fact.claim, Claim::Service { .. }))
            .count(),
        3
    );
    assert!(report.incomplete);
}

#[test]
fn repeated_targets_never_retry_a_refused_login() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let mut lab = fake_lab();
    let normal = bitcoind_handler(CURRENT, &lab.creds);
    let first = AtomicBool::new(true);
    let fake = LabFake::plain(Arc::new(move |seen| {
        if seen.header("Authorization").is_some() && first.swap(false, Ordering::Relaxed) {
            Answer::Bytes(status_reply(401))
        } else {
            normal(seen)
        }
    }))
    .expect("the Core fake needs a loopback socket");
    lab.set(BITCOIND, fake);
    let targets = [BITCOIND, STRFRY, BITCOIND, BITCOIND];
    let (report, client) = lab.scan(&targets, &lab.credentials());
    assert_eq!(lab.requests(BITCOIND).len(), 2);
    assert_eq!(
        client.log().iter().filter(|r| r.target == BITCOIND).count(),
        2
    );
    assert_eq!(
        report.refusals,
        [CredentialRefusal::Bitcoind(BitcoindRefusal::WrongPassword)]
    );
    assert_eq!(report.endpoints.len(), targets.len());
    for (endpoint, target) in report.endpoints.iter().zip(targets) {
        assert_eq!(endpoint.target, target);
        if target == BITCOIND {
            assert!(
                matches!(&endpoint.outcome, EndpointOutcome::Refused { product } if product == &id("bitcoin-core"))
            );
        } else {
            assert!(matches!(
                endpoint.outcome,
                EndpointOutcome::Identified { .. }
            ));
        }
    }
    never_absent(&report, "bitcoin-core", "bitcoind");
    assert!(report.incomplete);
    // Refusals belong to one scan. A new walk may try again.
    let (next, _) = lab.scan(&[BITCOIND], &lab.credentials());
    assert!(matches!(
        outcome(&next, BITCOIND),
        EndpointOutcome::Identified { .. }
    ));
}
