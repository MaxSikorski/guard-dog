//! The requests recorded by both sides must be reviewed reads. The three
//! canaries are also pinned to the proof in gd-core.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::lab::{BITCOIND, CLN, FakeLab, LAB, LND, Recording, TestCreds, credential_header};
use gd_core::catalog::READ_ONLY_CALLS;
use gd_core::privilege::bitcoind::{self, CanaryReply, CanaryRpc};
use gd_sensors::http::{AuthKind, Method};
use gd_sensors::table::{CANARY_CALLS, CHAIN_CALLS, CREDENTIAL_ROUTES, CredentialKind};

#[test]
fn every_call_is_listed() {
    let lab = FakeLab::recorded(Recording::Current).expect("the lab needs loopback sockets");
    let (_, client) = lab.scan(&LAB, &lab.credentials());
    assert_eq!(client.log().len(), 12);
    for target in LAB {
        let requests = lab.requests(target);
        let mut wire = requests.iter();
        let mut connections = 0;
        for call in client.log().iter().filter(|call| call.target == target) {
            connections += 1;
            if call.path.is_empty() {
                assert!(matches!(target, LND | CLN) && call.pinned);
                assert_eq!(call.auth, AuthKind::None);
                assert_eq!(call.outcome, Ok(0));
                continue;
            }
            let seen = wire.next().expect("the fake received the call");
            let method = match call.method {
                Method::Get => "GET",
                Method::Post => "POST",
            };
            assert!(seen.method == method && seen.path == call.path);
            assert!(seen.rpc_method().as_deref() == call.rpc_method);
            assert_eq!(
                credential_header(seen).map_or(AuthKind::None, |(kind, _)| kind),
                call.auth
            );
            let (form, descriptor) = match call.rpc_method {
                Some(rpc) => {
                    assert_eq!(target, BITCOIND);
                    assert!(method == "POST" && call.path == "/");
                    let body: serde_json::Value = serde_json::from_slice(&seen.body).unwrap();
                    assert!(
                        body.get("params")
                            .and_then(serde_json::Value::as_array)
                            .is_some_and(Vec::is_empty)
                    );
                    ("rpc", rpc.to_owned())
                }
                None => {
                    assert!(if method == "GET" {
                        seen.body.is_empty()
                    } else {
                        seen.body == b"{}"
                    });
                    ("http", format!("{method} {}", call.path))
                }
            };
            let pair = (form, descriptor.as_str());
            assert!(
                READ_ONLY_CALLS.contains(&pair)
                    || CHAIN_CALLS
                        .iter()
                        .any(|chain| (chain.form, chain.descriptor) == pair)
                    || (form == "rpc" && CANARY_CALLS.contains(&pair.1)),
                "unlisted call to {target:?}"
            );
        }
        assert!(wire.next().is_none(), "unlogged request to {target:?}");
        assert_eq!(lab.connections(target), connections);
    }
}

#[test]
fn canary_calls_equal_the_privilege_check() {
    struct RecordingRpc(Vec<String>);
    impl CanaryRpc for RecordingRpc {
        fn call(&mut self, method: &str) -> CanaryReply {
            self.0.push(method.to_owned());
            CanaryReply::Status(match method {
                "getnetworkinfo" | "getblockchaininfo" => 200,
                _ => 403,
            })
        }
    }

    let mut rpc = RecordingRpc(Vec::new());
    bitcoind::check(TestCreds::new().user, &mut rpc).unwrap();
    let expected: Vec<_> = ["getnetworkinfo", "getblockchaininfo"]
        .into_iter()
        .chain(CANARY_CALLS)
        .collect();
    assert_eq!(rpc.0, expected);
    let route = CREDENTIAL_ROUTES
        .iter()
        .find(|route| route.credential == CredentialKind::BitcoindLogin)
        .unwrap();
    assert_eq!(route.target, BITCOIND);
    assert!(
        route
            .calls
            .iter()
            .copied()
            .eq(expected.iter().map(|method| ("rpc", *method)))
    );
}
