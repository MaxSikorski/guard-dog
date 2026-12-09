//! Identification before any credential, each credential on its one route,
//! and the facts the lab scan emits (N2b). Bitcoin Core's login, canaries and
//! version come in the next stage: until then its endpoint gates and stays
//! unrecognised, never absent.

#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

mod common;

use common::lab::{
    Answer, BITCOIND, CLN, FakeLab, LAB, LND, LabFake, NUTSHELL, PRODUCTS, Recording, STRFRY, Seen,
    TIME, catalog, cert, cln_handler, contains, credential_header, http_reply, json_reply,
    lnd_handler, recorded,
};
use gd_core::catalog::{self, READ_ONLY_CALLS};
use gd_core::{
    Area, Backend, BlindSpotKind, CallId, CatalogId, Chain, Claim, Method, Observed, RunsAs,
    SensorId, ServiceState, SetupId, Subject, Timestamp, setup_view,
};
use gd_sensors::creds::SensorCredentials;
use gd_sensors::http::AuthKind;
use gd_sensors::scan::{EndpointOutcome, ScanReport, Unidentified, scan, scan_with_entries};
use gd_sensors::table::{
    CANARY_CALLS, CHAIN_CALLS, CREDENTIAL_ROUTES, CredentialKind, LAB_TARGETS, SENSOR_TABLE,
    SensorRow,
};
use gd_sensors::target::{LabHost, LabTarget};
use std::sync::Arc;

const CURRENT: Recording = Recording::Current;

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
            match header {
                None => {}
                Some((AuthKind::Basic, value)) => {
                    assert!(
                        *target == BITCOIND && index > 0,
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
                if contains(&request.bytes, form.as_bytes()) {
                    assert!(
                        header.is_some_and(|(_, value)| value.ends_with(form.as_str())),
                        "a credential travelled outside its header to {target:?}"
                    );
                }
            }
        }
    }
    credentialed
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
    let Some(lab) = FakeLab::recorded(CURRENT) else {
        return;
    };
    let (mut client, creds, targets) = lab.parts();
    let report = scan(
        &targets,
        &creds,
        &catalog(),
        &mut client,
        Backend::Fake,
        TIME,
    );
    // The macaroon went once to LND's version call and the rune once to Core
    // Lightning's; nothing else carried a credential.
    assert_eq!(assert_routed(&lab), 2);
    for target in [NUTSHELL, STRFRY] {
        assert!(!lab.requests(target).is_empty());
        assert!(
            lab.requests(target)
                .iter()
                .all(|r| credential_header(r).is_none())
        );
    }
    for record in client.log() {
        if record.auth != AuthKind::None {
            assert!(
                record.pinned && matches!(record.target, LND | CLN),
                "{record:?}"
            );
        }
    }
    // Bitcoin Core gated, but its login waits for the canaries (next stage):
    // only the 401 challenge was sent.
    assert_eq!(
        unrecognized(&report, BITCOIND),
        (vec![id("bitcoin-core")], Unidentified::NoCredential)
    );
    assert_eq!(lab.requests(BITCOIND).len(), 1);

    // Each credentialed product's gate, replayed on every other lab host:
    // the gate passes there, and still no credential is sent.
    let Some(mut cross) = FakeLab::recorded(CURRENT) else {
        return;
    };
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
            let Some(fake) = cross.service(target) else {
                return;
            };
            cross.set(target, fake);
            expected.push((target, product));
        }
    }
    let targets: Vec<LabTarget> = expected.iter().map(|(target, _)| *target).collect();
    let (report, client) = cross.scan(&targets, &cross.credentials());
    assert_eq!(assert_routed(&cross), 0);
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
        let Some(mut lab) = FakeLab::recorded(CURRENT) else {
            return;
        };
        let Some(fake) = LabFake::plain(Arc::new(move |_: &Seen| Answer::Bytes(reply.clone())))
        else {
            return;
        };
        lab.set(BITCOIND, fake);
        let (report, client) = lab.scan(&[BITCOIND], &lab.credentials());
        assert_eq!(
            unrecognized(&report, BITCOIND),
            (vec![id("bitcoin-core")], Unidentified::NoMatch)
        );
        assert_eq!(lab.requests(BITCOIND).len(), 1);
        assert_eq!(assert_routed(&lab), 0);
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
        let Some(mut lab) = FakeLab::recorded(CURRENT) else {
            return;
        };
        let handler = if target == LND {
            lnd_handler(CURRENT, &lab.creds)
        } else {
            cln_handler(CURRENT, &lab.creds)
        };
        let Some(fake) = LabFake::tls(handler, &other) else {
            return;
        };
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
    let Some(mut lab) = FakeLab::recorded(CURRENT) else {
        return;
    };
    let Some(fake) = LabFake::greeting(json_reply(r#"{"state":"SERVER_ACTIVE"}"#)) else {
        return;
    };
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

    // No LND or Core Lightning access given: no connection at all.
    let Some(lab) = FakeLab::recorded(CURRENT) else {
        return;
    };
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
    let Some(lab) = FakeLab::recorded(CURRENT) else {
        return;
    };
    let (report, _) = lab.scan(&[BITCOIND], &SensorCredentials::none());
    assert_eq!(
        unrecognized(&report, BITCOIND),
        (vec![id("bitcoin-core")], Unidentified::NoCredential)
    );
    let requests = lab.requests(BITCOIND);
    assert_eq!(requests.len(), 1);
    assert!(credential_header(&requests[0]).is_none());
    assert!(contains(
        &requests[0].body,
        b"\"method\":\"getnetworkinfo\""
    ));
}

#[test]
fn missing_reply_is_unknown_never_absent() {
    for (target, product) in PRODUCTS {
        let Some(mut lab) = FakeLab::recorded(CURRENT) else {
            return;
        };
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
    // Bitcoin Core answering its challenge but not yet logged into (next
    // stage) is not absent either.
    let Some(lab) = FakeLab::recorded(CURRENT) else {
        return;
    };
    let (report, _) = lab.scan(&LAB, &lab.credentials());
    assert!(report.incomplete);
    never_absent(&report, "bitcoin-core", "bitcoind");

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
    let Some(lab) = FakeLab::recorded(CURRENT) else {
        return;
    };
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
    let Some(mut lab) = FakeLab::recorded(CURRENT) else {
        return;
    };
    lab.drop_target(LND);
    let other = cert("other");
    let Some(fake) = LabFake::tls(cln_handler(CURRENT, &lab.creds), &other) else {
        return;
    };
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
    let Some(mut lab) = FakeLab::recorded(CURRENT) else {
        return;
    };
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
    let Some(lab) = FakeLab::recorded(CURRENT) else {
        return;
    };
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
                assert_eq!(fact.source.sensor, SensorId::ClnRest);
                chains.push(instance.catalog.as_str().to_owned());
            }
            Claim::Unrecognized { runs_as, .. } => {
                assert_eq!(fact.subject, Subject::Setup);
                assert_eq!(fact.source.sensor, SensorId::EndpointProbe);
                assert!(matches!(runs_as, RunsAs::Endpoint { port: 18443, .. }));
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
    assert_eq!(services, ["core-lightning", "lnd", "nutshell", "strfry"]);
    assert_eq!(chains, ["core-lightning"]);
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
