//! Credentials are proved narrow before use, are sent exactly as given, and
//! never print or reach a fact (N2b).

#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

mod common;

use common::creds::{admin_ops, hex, lnd_id, mac, macaroon_bytes, readonly_ops, rune_text};
use common::lab::{
    Answer, BITCOIND, CLN, FakeLab, LAB, LND, LabFake, NUTSHELL, Recording, STRFRY, TestCreds,
    bitcoind_handler, cert, contains, credential_header, json_reply, routes,
};
use gd_core::privilege::bitcoind::BitcoindRefusal;
use gd_core::privilege::macaroon::MacaroonRefusal;
use gd_core::privilege::rune::RuneRefusal;
use gd_core::{Claim, Observed, UnknownReason, to_ascii_json};
use gd_sensors::creds::{
    BitcoindLogin, ClnAccess, CredentialRefusal, LndAccess, SensorCredentials,
};
use gd_sensors::http::AuthKind;
use gd_sensors::scan::{EndpointOutcome, ScanReport};
use gd_sensors::tls::PinError;
use std::sync::Arc;

/// Fails to compile when `$ty` implements any of the traits: the
/// `static_assertions` trick, written out. With the trait, the blanket impls
/// make `<$ty as AmbiguousIfImpl<_>>` ambiguous.
macro_rules! assert_not_impl {
    ($ty:ty: $($tr:path),+) => {{
        trait AmbiguousIfImpl<A> {
            fn some_item() {}
        }
        impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
        $({
            #[allow(dead_code)]
            struct Invalid;
            impl<T: ?Sized + $tr> AmbiguousIfImpl<Invalid> for T {}
        })+
        let _ = <$ty as AmbiguousIfImpl<_>>::some_item;
    }};
}

/// An `info:read` macaroon of exactly `len` bytes, padded with a caveat.
fn sized_macaroon(len: usize) -> Vec<u8> {
    (0..len)
        .map(|pad| macaroon_bytes(&lnd_id(&[("info", &["read"])]), &[&vec![b'x'; pad]], &[]))
        .find(|macaroon| macaroon.len() == len)
        .unwrap()
}

/// Hex text the way `xxd -p` writes it: wrapped lines, here in upper case.
fn wrapped_hex(bytes: &[u8]) -> String {
    hex(bytes)
        .to_uppercase()
        .as_bytes()
        .chunks(60)
        .map(|line| format!("{}\n", std::str::from_utf8(line).unwrap()))
        .collect()
}

#[test]
fn credentials_are_proved_before_use() {
    let pem = cert("lnd").pem;
    let pem = pem.as_bytes();

    // Macaroons wider than `info:read` are refused, as binary and as hex.
    let info_and_offchain = mac(&[("info", &["read"]), ("offchain", &["read"])]);
    for (macaroon, admin) in [
        (mac(&admin_ops()), true),
        (mac(&readonly_ops()), false),
        (info_and_offchain, false),
    ] {
        for given in [macaroon.clone(), hex(&macaroon).into_bytes()] {
            match LndAccess::new(&given, pem).unwrap_err() {
                CredentialRefusal::Macaroon(MacaroonRefusal::Admin) => assert!(admin),
                CredentialRefusal::Macaroon(MacaroonRefusal::TooWide { .. }) => assert!(!admin),
                other => panic!("{other:?}"),
            }
        }
    }
    // `info:read` alone is accepted, binary and hex.
    let narrow = mac(&[("info", &["read"])]);
    assert!(LndAccess::new(&narrow, pem).is_ok());
    assert!(LndAccess::new(hex(&narrow).as_bytes(), pem).is_ok());
    assert!(LndAccess::new(wrapped_hex(&narrow).as_bytes(), pem).is_ok());

    // The header form's size: 2048 binary bytes are 4096 hex digits, the most a
    // header carries; one byte more is refused before anything is sent.
    let fits = sized_macaroon(2048);
    assert!(LndAccess::new(&fits, pem).is_ok());
    assert!(LndAccess::new(hex(&fits).as_bytes(), pem).is_ok());
    assert_eq!(
        LndAccess::new(&sized_macaroon(2049), pem).unwrap_err(),
        CredentialRefusal::Shape
    );

    // Runes: an unrestricted one is refused; one that can't be a header is
    // refused as Shape before it is read; the getinfo rune is accepted.
    for unrestricted in ["", "=0"] {
        assert_eq!(
            ClnAccess::new(rune_text(unrestricted, false).as_bytes(), pem).unwrap_err(),
            CredentialRefusal::Rune(RuneRefusal::Unrestricted)
        );
    }
    let rune = rune_text("=0&method=getinfo&pnum=0", false);
    for unsafe_rune in [
        format!("{rune}:"),
        format!("{} {}", &rune[..10], &rune[10..]),
        format!("{rune}\u{1}"),
        format!("{}\r\nX-Other: 1", &rune[..20]),
        "x".repeat(4097),
    ] {
        assert_eq!(
            ClnAccess::new(unsafe_rune.as_bytes(), pem).unwrap_err(),
            CredentialRefusal::Shape
        );
    }
    for given in [
        rune.clone(),
        rune_text("=0&method=getinfo&pnum=0", true),
        format!("{rune}\r\n"),
    ] {
        assert!(ClnAccess::new(given.as_bytes(), pem).is_ok());
    }

    // The cookie login is refused before anything; a login that can't be a
    // Basic header is Shape.
    assert_eq!(
        BitcoindLogin::new(b"__cookie__", b"gdsensorcanary-password").unwrap_err(),
        CredentialRefusal::Bitcoind(BitcoindRefusal::CookieLogin)
    );
    for (user, password) in [
        (&b"gdsensorcanary:user"[..], &b"gdsensorcanary-password"[..]),
        (b"gdsensorcanary-user", b"gdsensorcanary\npassword"),
        (b"", b"gdsensorcanary-password"),
        (b"gdsensorcanary-user", b""),
    ] {
        assert_eq!(
            BitcoindLogin::new(user, password).unwrap_err(),
            CredentialRefusal::Shape
        );
    }
    assert!(BitcoindLogin::new(b"gdsensorcanary-user", b"gdsensorcanary-password").is_ok());

    // A certificate that can't be pinned refuses the credential it came with.
    let two = format!("{0}{0}", std::str::from_utf8(pem).unwrap());
    for (bad, error) in [
        (&b""[..], PinError::Empty),
        (two.as_bytes(), PinError::NotOneCertificate),
        (
            b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
            PinError::PrivateKey,
        ),
    ] {
        assert_eq!(
            LndAccess::new(&narrow, bad).unwrap_err(),
            CredentialRefusal::Pin(error)
        );
        assert_eq!(
            ClnAccess::new(rune.as_bytes(), bad).unwrap_err(),
            CredentialRefusal::Pin(error)
        );
    }

    // What is sent is the credential as given: a binary macaroon byte for
    // byte as hex, even when its last byte looks like whitespace; hex text
    // without its whitespace, in lower case.
    let mut binary = narrow.clone();
    *binary.last_mut().unwrap() = b'\n';
    for (given, sent) in [
        (binary.clone(), hex(&binary)),
        (wrapped_hex(&narrow).into_bytes(), hex(&narrow)),
    ] {
        let lab = FakeLab::recorded(Recording::Current).expect("the lab needs loopback sockets");
        let creds = SensorCredentials::none()
            .with_lnd(LndAccess::new(&given, lab.lnd_cert.pem.as_bytes()).unwrap());
        let (report, _) = lab.scan(&[LND], &creds);
        assert!(matches!(
            report.endpoints[0].outcome,
            EndpointOutcome::Identified { .. }
        ));
        let requests = lab.requests(LND);
        let headers: Vec<(AuthKind, &str)> =
            requests.iter().filter_map(credential_header).collect();
        assert_eq!(headers.len(), 1);
        assert!(headers[0] == (AuthKind::Macaroon, sent.as_str()));
    }
}

#[test]
fn credentials_never_print() {
    assert_not_impl!(SensorCredentials: std::fmt::Display, serde::Serialize, Clone);
    assert_not_impl!(BitcoindLogin: std::fmt::Display, serde::Serialize, Clone);
    assert_not_impl!(LndAccess: std::fmt::Display, serde::Serialize, Clone);
    assert_not_impl!(ClnAccess: std::fmt::Display, serde::Serialize, Clone);

    let test = TestCreds::new();
    let lnd_cert = cert("lnd");
    let cln_cert = cert("cln");
    let mut forms = test.wire_forms();
    forms.push(test.macaroon_hex().to_uppercase());
    forms.push("gdsensorcanary-".to_owned());
    let creds = SensorCredentials::none()
        .with_bitcoind(test.login())
        .with_lnd(test.lnd(&lnd_cert))
        .with_cln(test.cln(&cln_cert));
    for text in [
        format!("{creds:?}"),
        format!("{:?}", test.login()),
        format!("{:?}", test.lnd(&lnd_cert)),
        format!("{:?}", test.cln(&cln_cert)),
    ] {
        assert!(text == "<redacted>", "a credential was not redacted");
    }

    // Refusals built from canary-carrying credentials say why, and hold none
    // of them.
    let wide = macaroon_bytes(&lnd_id(&admin_ops()), &[b"gdsensorcanary-caveat"], &[]);
    let refusals = [
        BitcoindLogin::new(b"__cookie__", test.password.as_bytes()).unwrap_err(),
        BitcoindLogin::new(test.user.as_bytes(), b"gdsensorcanary-\npassword").unwrap_err(),
        LndAccess::new(&wide, lnd_cert.pem.as_bytes()).unwrap_err(),
        LndAccess::new(hex(&wide).as_bytes(), lnd_cert.pem.as_bytes()).unwrap_err(),
        LndAccess::new(&test.macaroon, b"gdsensorcanary-not-a-certificate").unwrap_err(),
        ClnAccess::new(
            format!("{} gdsensorcanary-", test.rune).as_bytes(),
            cln_cert.pem.as_bytes(),
        )
        .unwrap_err(),
        ClnAccess::new(
            rune_text("=0&method=getinfo", false).as_bytes(),
            cln_cert.pem.as_bytes(),
        )
        .unwrap_err(),
        ClnAccess::new(test.rune.as_bytes(), b"gdsensorcanary-not-a-certificate").unwrap_err(),
    ];
    for refusal in refusals {
        let text = format!("{refusal} {refusal:?}");
        assert!(!text.trim().is_empty());
        for form in &forms {
            assert!(
                !contains(text.as_bytes(), form.as_bytes()),
                "a refusal printed a credential"
            );
        }
    }
}

#[test]
fn echoed_credentials_never_reach_the_report() {
    let mut lab = FakeLab::recorded(Recording::Current).expect("the lab needs loopback sockets");
    let macaroon = lab.creds.macaroon_hex();
    let rune = lab.creds.rune.clone();
    let basic = lab.creds.basic_wire();
    // One field at a time: a bad subversion alone would stop identification
    // before the scan read the numeric version or the chain.
    for (method, field) in [
        ("getnetworkinfo", "subversion"),
        ("getnetworkinfo", "version"),
        ("getblockchaininfo", "chain"),
    ] {
        let normal = bitcoind_handler(Recording::Current, &lab.creds);
        let mut reply = serde_json::json!({
            "result": {"subversion": "/Satoshi:32.1.0/", "version": 320100},
            "error": null
        });
        reply["result"][field] = serde_json::Value::String(basic.clone());
        let bytes = json_reply(&reply.to_string());
        let fake = LabFake::plain(Arc::new(move |seen| {
            if seen.header("Authorization").is_some()
                && seen.rpc_method().as_deref() == Some(method)
            {
                Answer::Bytes(bytes.clone())
            } else {
                normal(seen)
            }
        }))
        .expect("the Core fake needs a loopback socket");
        lab.set(BITCOIND, fake);
        let (report, _) = lab.scan(&[BITCOIND], &lab.credentials());
        assert_eq!(lab.requests(BITCOIND).len(), 6);
        assert_no_echo(&report, &lab.creds);
        let outcome = &report.endpoints[0].outcome;
        match field {
            "subversion" => assert!(matches!(outcome, EndpointOutcome::Unrecognized { .. })),
            "version" => assert!(matches!(
                outcome,
                EndpointOutcome::Identified {
                    version: Observed::Unknown(_),
                    ..
                }
            )),
            "chain" => {
                assert!(matches!(
                    outcome,
                    EndpointOutcome::Identified {
                        version: Observed::Seen(_),
                        ..
                    }
                ));
                assert!(
                    report
                        .facts
                        .iter()
                        .any(|fact| matches!(fact.claim, Claim::Chain(Observed::Unknown(_))))
                );
            }
            _ => unreachable!(),
        }
    }
    // One credentialed field at a time. An invalid version must not hide
    // the commit check, and a bad network must leave a good version alone.
    for (version, commit) in [
        (macaroon.as_str(), "v0.21.6-beta"),
        ("0.21.6-beta", macaroon.to_uppercase().as_str()),
    ] {
        set_lnd_reply(&mut lab, version, commit);
        let (report, _) = lab.scan(&[LND], &lab.credentials());
        assert_unknown_version(&report);
        assert_no_echo(&report, &lab.creds);
    }
    for (version, network, bad_version) in [
        (rune.as_str(), "regtest", true),
        ("v26.06.9", rune.as_str(), false),
    ] {
        set_cln_reply(&mut lab, version, network);
        let (report, _) = lab.scan(&[CLN], &lab.credentials());
        if bad_version {
            assert_unknown_version(&report);
        } else {
            assert!(matches!(
                &report.endpoints[0].outcome,
                EndpointOutcome::Identified {
                    version: Observed::Seen(_),
                    ..
                }
            ));
        }
        assert!(report.facts.iter().any(|fact| match &fact.claim {
            Claim::Chain(Observed::Seen(_)) => bad_version,
            Claim::Chain(Observed::Unknown(why)) =>
                !bad_version && why.reason == UnknownReason::Unparsable,
            _ => false,
        }));
        assert_no_echo(&report, &lab.creds);
    }
    // The credential-free services echo the other credentials in theirs.
    let nutshell = LabFake::plain(routes(vec![(
        "GET",
        "/v1/info",
        json_reply(&format!(r#"{{"version":"{rune}"}}"#)),
    )]))
    .expect("the Nutshell fake needs a loopback socket");
    let strfry = LabFake::plain(routes(vec![(
        "GET",
        "/",
        json_reply(&format!(
            r#"{{"software":"{macaroon}","version":"{basic}"}}"#
        )),
    )]))
    .expect("the strfry fake needs a loopback socket");
    lab.set(NUTSHELL, nutshell);
    lab.set(STRFRY, strfry);
    let (report, _) = lab.scan(&LAB, &lab.credentials());
    assert_no_echo(&report, &lab.creds);
}

fn set_lnd_reply(lab: &mut FakeLab, version: &str, commit: &str) {
    let reply = serde_json::json!({ "version": version, "commit": commit });
    let fake = LabFake::tls(
        routes(vec![
            (
                "GET",
                "/v1/state",
                json_reply(r#"{"state":"SERVER_ACTIVE"}"#),
            ),
            (
                "GET",
                "/v2/versioner/version",
                json_reply(&reply.to_string()),
            ),
        ]),
        &lab.lnd_cert,
    )
    .expect("the LND fake needs a loopback socket");
    lab.set(LND, fake);
}

fn set_cln_reply(lab: &mut FakeLab, version: &str, network: &str) {
    let reply = serde_json::json!({ "version": version, "network": network });
    let fake = LabFake::tls(
        routes(vec![(
            "POST",
            "/v1/getinfo",
            json_reply(&reply.to_string()),
        )]),
        &lab.cln_cert,
    )
    .expect("the CLN fake needs a loopback socket");
    lab.set(CLN, fake);
}

fn assert_unknown_version(report: &ScanReport) {
    assert!(matches!(
        &report.endpoints[0].outcome,
        EndpointOutcome::Identified { version: Observed::Unknown(why), .. }
            if why.reason == UnknownReason::Unparsable
    ));
    assert!(report.facts.iter().any(|fact| matches!(
        &fact.claim,
        Claim::Service { version: Observed::Unknown(why), .. }
            if why.reason == UnknownReason::Unparsable
    )));
}

#[test]
fn valid_version_tokens_cannot_echo_credentials() {
    let mut lab = FakeLab::recorded(Recording::Current).expect("the lab needs loopback sockets");
    // This synthetic login has an eight-digit lowercase hex Basic encoding.
    lab.creds.user = "kg";
    lab.creds.password = "kgt";
    let hash = lab.creds.basic_wire();
    let reply = serde_json::json!({
        "software": "git+https://github.com/hoytech/strfry.git",
        "version": format!("1.1.2-148-g{hash}"),
    });
    let fake = LabFake::plain(routes(vec![("GET", "/", json_reply(&reply.to_string()))]))
        .expect("the strfry fake needs a loopback socket");
    lab.set(STRFRY, fake);
    set_cln_reply(&mut lab, &format!("v26.06.9-1-g{hash}"), "regtest");
    set_lnd_reply(&mut lab, "0.21.6-beta", &hash);
    for target in [STRFRY, CLN, LND] {
        // Prove that each field passes its normal grammar and cross-checks.
        let clean = lab.credentials().with_bitcoind(TestCreds::new().login());
        let (control, _) = lab.scan(&[target], &clean);
        assert!(matches!(
            &control.endpoints[0].outcome,
            EndpointOutcome::Identified {
                version: Observed::Seen(_),
                ..
            }
        ));
        let (report, _) = lab.scan(&[target], &lab.credentials());
        assert_no_echo(&report, &lab.creds);
        assert_unknown_version(&report);
    }

    // The recorded Core subversion agrees with its integer, but the token
    // itself now equals the synthetic password.
    lab.creds.password = "32.1";
    lab.set(
        BITCOIND,
        lab.service(BITCOIND)
            .expect("the Core fake needs a loopback socket"),
    );
    let (report, _) = lab.scan(&[BITCOIND], &lab.credentials());
    assert_no_echo(&report, &lab.creds);
    assert_unknown_version(&report);

    // The same protection applies to listed chain names. A bad chain
    // leaves an independent, valid CLN version intact.
    lab.creds.password = "regtest";
    set_cln_reply(&mut lab, "v26.06.9", "regtest");
    let (report, _) = lab.scan(&[CLN], &lab.credentials());
    assert_no_echo(&report, &lab.creds);
    assert!(matches!(
        &report.endpoints[0].outcome,
        EndpointOutcome::Identified {
            version: Observed::Seen(_),
            ..
        }
    ));
    assert!(report.facts.iter().any(|fact| matches!(
        &fact.claim,
        Claim::Chain(Observed::Unknown(why)) if why.reason == UnknownReason::Unparsable
    )));
}

#[test]
fn equivalent_credentials_stay_out_of_public_gate_fields() {
    let mut lab = FakeLab::recorded(Recording::Current).expect("the lab needs loopback sockets");
    let wrapped = wrapped_hex(&lab.creds.macaroon);
    let padded = rune_text("=0&method=getinfo&pnum=0", true);
    assert!(padded.ends_with('='));
    let creds = lab
        .credentials()
        .with_lnd(LndAccess::new(wrapped.as_bytes(), lab.lnd_cert.pem.as_bytes()).unwrap())
        .with_cln(ClnAccess::new(padded.as_bytes(), lab.cln_cert.pem.as_bytes()).unwrap());
    for echo in [
        wrapped,
        lab.creds.rune.clone(),
        lab.creds.password.to_ascii_uppercase(),
    ] {
        let reply = serde_json::json!({ "software": echo, "version": echo });
        let fake = LabFake::plain(routes(vec![("GET", "/", json_reply(&reply.to_string()))]))
            .expect("the strfry fake needs a loopback socket");
        lab.set(STRFRY, fake);
        let (report, _) = lab.scan(&[STRFRY], &creds);
        assert!(
            report.facts.iter().any(|fact| {
                matches!(
                    &fact.claim,
                    Claim::Unrecognized {
                        version_label: None,
                        ..
                    }
                ) && fact.evidence().is_empty()
            }),
            "a credential survived in public evidence or the version label"
        );
        assert_no_echo(&report, &lab.creds);
    }
}

#[test]
fn escaped_credentials_stay_out_of_public_facts() {
    let mut lab = FakeLab::recorded(Recording::Current).expect("the lab needs loopback sockets");
    // Exercise common escapes and escapes specific to each output format.
    // Never print the strings on failure.
    for (password, decoded) in [
        (r"gd\ncanary", "gd\ncanary"),
        (r"gd\u003ccanary", "gd<canary"),
        (r"gd\u{1b}canary", "gd\x1bcanary"),
        (r#"gd\"<canary"#, "gd\"<canary"),
        ("gd&lt;canary", "gd<canary"),
    ] {
        lab.creds.password = password;
        let value = format!("{}:{decoded}", lab.creds.user);
        let outside = gd_core::Untrusted::new(&value);
        assert!(!value.contains(password));
        assert!(
            [
                to_ascii_json(&value).unwrap(),
                serde_json::to_string(&value).unwrap(),
                outside.escape_for_terminal(),
                outside.escape_for_html(),
            ]
            .iter()
            .any(|text| text.contains(password))
        );
        let reply = serde_json::json!({ "version": value });
        let fake = LabFake::plain(routes(vec![(
            "GET",
            "/v1/info",
            json_reply(&reply.to_string()),
        )]))
        .expect("the Nutshell fake needs a loopback socket");
        lab.set(NUTSHELL, fake);
        let (report, _) = lab.scan(&[NUTSHELL], &lab.credentials());
        assert_no_echo(&report, &lab.creds);
        assert!(report.facts.iter().any(|fact| {
            matches!(
                fact.claim,
                Claim::Unrecognized {
                    version_label: None,
                    ..
                }
            ) && fact.evidence().is_empty()
        }));
    }
}

#[test]
fn original_version_fields_cannot_echo_credentials() {
    let mut lab = FakeLab::recorded(Recording::Current).expect("the lab needs loopback sockets");
    // Each capture drops a prefix, a suffix, or both. The password is the
    // complete version field and the capture must also stay out of Debug.
    let cln = "v26.06.9-1-g0123456789abcdef";
    set_cln_reply(&mut lab, cln, "regtest");
    for (target, password) in [
        (CLN, cln),
        (NUTSHELL, "Nutshell/0.21.0"),
        (BITCOIND, "/Satoshi:32.1.0/"),
    ] {
        let clean = lab.credentials().with_bitcoind(TestCreds::new().login());
        let (control, _) = lab.scan(&[target], &clean);
        let EndpointOutcome::Identified {
            version: Observed::Seen(token),
            ..
        } = &control.endpoints[0].outcome
        else {
            panic!("the control must supply a version");
        };
        assert!(password.contains(token.as_str()) && password != token.as_str());
        lab.creds.password = password;
        if target == BITCOIND {
            lab.set(BITCOIND, lab.service(BITCOIND).unwrap());
        }
        let (report, _) = lab.scan(&[target], &lab.credentials());
        assert_unknown_version(&report);
        assert_no_echo(&report, &lab.creds);
        assert!(
            !to_ascii_json(&report.facts)
                .unwrap()
                .contains(token.as_str())
        );
        assert!(!format!("{report:?}").contains(token.as_str()));
    }
}

fn assert_no_echo(report: &ScanReport, creds: &TestCreds) {
    let json = to_ascii_json(&report.facts).unwrap();
    let debug = format!("{report:?}");
    let mut forms = creds.wire_forms();
    forms.push(creds.macaroon_hex().to_uppercase());
    for form in &forms {
        assert!(
            !contains(json.as_bytes(), form.as_bytes()),
            "a credential reached the facts"
        );
        assert!(
            !contains(debug.as_bytes(), form.as_bytes()),
            "a credential reached the report"
        );
        for refusal in &report.refusals {
            assert!(
                !contains(refusal.to_string().as_bytes(), form.as_bytes()),
                "a credential reached an error"
            );
        }
    }
}
