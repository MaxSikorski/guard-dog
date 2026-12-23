//! Synthetic values for the alert-content check. Failures identify rows and shapes only.

mod common;

use Shape::*;
use gd_core::{Untrusted, catalog::scan_secret_shapes};
use gd_notify::alert::{
    Alert, AlertParts, Chain, MatchResult, Severity, plan_dms, plan_dms_noting,
};
use gd_notify::content::{Shape, check, shapes};
use gd_notify::relay::RelayUrl;
use gd_notify::{Clock, Entropy, NotifyError, test_support};
use std::{fs, path::PathBuf};

#[test]
fn names_and_refusals_are_fixed() {
    let expected = [
        (ExtendedKey, "an extended key"),
        (NostrKey, "a Nostr key or id"),
        (BitcoinAddress, "a Bitcoin address"),
        (PaymentString, "a Lightning or Cashu payment string"),
        (LongHex, "a long hex string"),
        (KeyBlock, "a key or certificate block"),
        (SecretToken, "a secret token"),
        (OnionName, "an onion name"),
        (IpAddress, "an IP address"),
        (HostPort, "a host with a port or a local host name"),
        (Link, "a link or email address"),
        (FilePath, "a file path"),
        (Amount, "a bitcoin amount"),
        (ChannelId, "a channel id"),
    ];
    assert_eq!(Shape::ALL.len(), expected.len());
    for (row, (actual, (shape, name))) in Shape::ALL.into_iter().zip(expected).enumerate() {
        assert_eq!(actual, shape, "row {row} {shape:?}");
        assert!(shape.name() == name, "row {row} {shape:?}");
        let refusal = format!(
            "a message held {name}, which Guard Dog never sends through a relay; nothing was sent"
        );
        assert!(shape.refusal() == refusal, "row {row} {shape:?}");
    }
}

fn table_a() -> Vec<(Shape, String)> {
    let mut rows = vec![
        (ExtendedKey, format!("xpub{}", "Q".repeat(24))),
        (ExtendedKey, format!("tprv{}", "Q".repeat(24))),
        (NostrKey, format!("nsec1{}", "q".repeat(58))),
        (NostrKey, format!("npub1{}", "q".repeat(58))),
        (NostrKey, format!("NPROFILE1{}", "Q".repeat(30))),
        (BitcoinAddress, format!("bcrt1q{}", "q".repeat(38))),
        (BitcoinAddress, format!("tb1q{}", "q".repeat(38))),
        (BitcoinAddress, format!("BC1Q{}", "Q".repeat(38))),
        (BitcoinAddress, format!("m{}", "z".repeat(33))),
        (BitcoinAddress, format!("2N{}", "x".repeat(33))),
        (BitcoinAddress, format!("1{}", "z".repeat(33))),
        (BitcoinAddress, format!("3{}", "Q".repeat(33))),
        (PaymentString, format!("lnbcrt1{}", "q".repeat(10))),
        (PaymentString, format!("LNBC25{}", "Q".repeat(10))),
        (PaymentString, format!("lno1{}", "q".repeat(40))),
        (PaymentString, format!("lnurl1{}", "q".repeat(40))),
        (PaymentString, format!("cashuA{}", "q".repeat(12))),
        (LongHex, "ab".repeat(32)),
        (LongHex, format!("02{}", "ab".repeat(32))),
        (LongHex, "AB".repeat(16)),
        (LongHex, "aa:bb:cc:dd:ee:ff".into()),
        (KeyBlock, "-----BEGIN CERTIFICATE-----".into()),
        (KeyBlock, "-----begin private key-----".into()),
        (SecretToken, "Zz9".repeat(14)),
        (SecretToken, format!("AgE{}", "Q".repeat(30))),
        (SecretToken, format!("ASIA{}", "Q".repeat(16))),
        (SecretToken, format!("K{}", "y".repeat(51))),
    ];

    // Keep the prefix lists independent of the scanners.
    for letter in "xyztuvXYZTUV".chars() {
        for kind in ["pub", "prv"] {
            rows.push((ExtendedKey, format!("{letter}{kind}{}", "Q".repeat(24))));
        }
    }
    for prefix in [
        "nsec1",
        "npub1",
        "note1",
        "nprofile1",
        "nevent1",
        "naddr1",
        "ncryptsec1",
    ] {
        rows.push((NostrKey, format!("{prefix}{}", "q".repeat(58))));
    }
    for network in ["bcrt", "bc", "tbs", "tb", "sb"] {
        rows.push((PaymentString, format!("ln{network}1{}", "q".repeat(10))));
    }
    for prefix in ["lnurl1", "lno1", "lnr1", "lni1"] {
        rows.push((PaymentString, format!("{prefix}{}", "q".repeat(40))));
    }
    rows.push((PaymentString, format!("cashuB{}", "q".repeat(12))));
    for (prefix, body, count) in [
        ("AgF", "Q", 30),
        ("sk-", "a", 20),
        ("sk_live_", "a", 20),
        ("rk_test_", "a", 20),
        ("ghp_", "a", 30),
        ("github_pat_", "a", 20),
        ("glpat-", "a", 20),
        ("xoxb-", "a", 10),
        ("AKIA", "Q", 16),
        ("AIza", "z", 35),
        ("5", "H", 50),
        ("S", "z", 21),
        ("AGE-SECRET-KEY-1", "q", 20),
        ("123456:", "z", 35),
    ] {
        rows.push((SecretToken, format!("{prefix}{}", body.repeat(count))));
    }
    rows
}

fn table_b() -> Vec<(Shape, String)> {
    let mut rows = vec![
        (OnionName, format!("{}.onion", "q".repeat(56))),
        (OnionName, "QQQQ.ONION".into()),
        (IpAddress, "10.0.0.1".into()),
        (IpAddress, "192.168.1.20".into()),
        (IpAddress, "203.0.113.7".into()),
        (IpAddress, "10.0.0.1:8332".into()),
        (IpAddress, "fd00::1".into()),
        (IpAddress, "fe80::1%eth0".into()),
        (IpAddress, "2001:db8::1".into()),
        (IpAddress, "[fd00::1]".into()),
        (IpAddress, "::1".into()),
        (IpAddress, "gd-node:fd00::1".into()),
        (HostPort, "localhost:18443".into()),
        (HostPort, "gd-test.example:9735".into()),
        (HostPort, ":9735".into()),
        (HostPort, "gd-test-node.local".into()),
        (HostPort, "[::]:9735".into()),
        (HostPort, "*:9735".into()),
        (Link, "https://example.invalid/x".into()),
        (Link, "ws://strfry".into()),
        (Link, "www.example.invalid".into()),
        (Link, "ops@example.invalid".into()),
        (FilePath, concat!("/ho", "me/gd-test/.lnd/tls.cert").into()),
        (FilePath, concat!("~", "/.bitcoin/bitcoin.conf").into()),
        (FilePath, "./data/gd".into()),
        (FilePath, concat!("C:\\Us", "ers\\gd-test").into()),
        (FilePath, "data/chain/bitcoin/regtest/admin.macaroon".into()),
        (Amount, "150000 sats".into()),
        (Amount, "0.015 BTC".into()),
        (Amount, "25000msat".into()),
        (Amount, "\u{20bf}".into()),
        (ChannelId, "821432x1234x1".into()),
        (ChannelId, "821432704172032000".into()),
    ];
    for suffix in [
        ".local",
        ".lan",
        ".home",
        ".internal",
        ".localdomain",
        ".home.arpa",
    ] {
        rows.push((HostPort, format!("gd-a{suffix}")));
    }
    rows.push((HostPort, "GD-A.LAN".into()));
    for unit in [
        "btc",
        "xbt",
        "tbtc",
        "sbtc",
        "sat",
        "sats",
        "satoshi",
        "satoshis",
        "msat",
        "msats",
        "millisat",
        "millisats",
        "millisatoshi",
        "millisatoshis",
    ] {
        rows.push((Amount, format!("21 {unit}")));
    }
    rows.push((Amount, "21 SATS".into()));
    rows
}

fn frames(value: &str) -> [String; 5] {
    [
        value.to_owned(),
        format!("The node at {value} was checked."),
        format!("({value})"),
        format!("[{value}]"),
        format!("a {value}, b"),
    ]
}

#[test]
fn planted_key_and_address_values_are_each_caught_as_their_own_shape() {
    let rows = table_a();
    assert_eq!(rows.len(), 82);
    check_frames(rows.into_iter().map(|(shape, value)| (vec![shape], value)));
}

#[test]
fn planted_network_place_and_money_values_are_each_caught_as_their_own_shape() {
    let rows = table_b();
    assert_eq!(rows.len(), 55);
    let table_c = (vec![IpAddress, HostPort], "[fd00::1]:8332".to_owned());
    let cases = rows
        .into_iter()
        .map(|(shape, value)| (vec![shape], value))
        .chain([table_c]);
    check_frames(cases);
}

#[track_caller]
fn check_frames(cases: impl Iterator<Item = (Vec<Shape>, String)>) {
    // Report every affected row when a scanner is disabled, without its text.
    let mut failures = Vec::new();
    for (row, (expected, value)) in cases.enumerate() {
        for (frame, text) in frames(&value).into_iter().enumerate() {
            let found = shapes(&text);
            if found != expected {
                failures.push(format!(
                    "row {row} {expected:?} frame {frame} got {found:?}"
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn node_output_is_refused_by_shape() {
    let cases = [
        (ChannelId, "channel 821432:1234:1 failed"),
        (ChannelId, "12345:0:0"),
        (ChannelId, "1234567:42:2"),
        (HostPort, "lightning_lnd_1:10009"),
        (HostPort, "tcp6 0 0 :::9735 :::* LISTEN"),
        (HostPort, "listens on `:9735`"),
        (HostPort, "<:9735>"),
        (HostPort, r"\u{200b}:9735"),
        (HostPort, "|:18443"),
        (Amount, "1.50 mBTC"),
        (Amount, "15.0 \u{00b5}BTC"),
        (Amount, "15.0 \u{03bc}BTC"),
        (Amount, "15uBTC"),
        (Amount, "150000\tsats"),
        (Amount, "150000\nsats"),
        (Amount, "150000  sats"),
        (Amount, r"150000\tsats"),
        (Amount, r"150000\nsats"),
        (Amount, r"150000\rsats"),
        (Amount, r#""amount_msat": 25000"#),
        (Amount, r#""num_satoshis": "250""#),
        (Amount, "fee_sat=17"),
        (Amount, "BTC 0.15"),
    ];
    let addresses = [("sp1q", "q"), ("tsp1q", "q"), ("TSP1Q", "Q")]
        .into_iter()
        .map(|(prefix, digit)| {
            (
                vec![BitcoinAddress],
                format!("{prefix}{}", digit.repeat(112)),
            )
        });
    check_frames(
        cases
            .into_iter()
            .map(|(shape, text)| (vec![shape], text.to_owned()))
            .chain(addresses)
            .chain([(vec![HostPort, Amount], r#""amount_msat":25000"#.to_owned())]),
    );
}

#[test]
fn other_credential_prefixes_and_port_delimiters_are_caught() {
    let tokens = [
        ("gho_", "a", 30),
        ("ghs_", "a", 30),
        ("ghu_", "a", 30),
        ("ghr_", "a", 30),
        ("sk_test_", "a", 20),
        ("rk_live_", "a", 20),
        ("xoxa-", "a", 10),
        ("xoxp-", "a", 10),
        ("xoxr-", "a", 10),
        ("9", "H", 50),
        ("L", "y", 51),
        ("c", "y", 51),
        ("S", "z", 29),
        ("api/bot123456:", "z", 35),
    ]
    .into_iter()
    .map(|(prefix, body, count)| (vec![SecretToken], format!("{prefix}{}", body.repeat(count))));
    let ports = "([]*\"'=,"
        .chars()
        .map(|prefix| (vec![HostPort], format!("{prefix}:9735")));
    check_frames(tokens.chain(ports));
}

#[test]
fn rendered_node_output_refuses_the_whole_run() {
    let clean = Alert::render_fixture(parts()).unwrap();
    for (row, (shape, value)) in [
        (Amount, "150000\tsats"),
        (Amount, "150000\nsats"),
        (Amount, "150000\rsats"),
        (HostPort, "\u{200b}:9735"),
        (HostPort, "peer:::1"),
        (ChannelId, "channel 821432:1234:1 failed"),
    ]
    .into_iter()
    .enumerate()
    {
        let text = Alert::render_fixture(AlertParts {
            playbook: Untrusted::new(value.to_owned()),
            ..parts()
        })
        .unwrap_or_else(|_| panic!("row {row} {shape:?}"));
        let messages = vec![clean.clone(), text, clean.clone()];
        assert!(
            test_support::checked_messages(messages) == Err(NotifyError::Refused(shape.refusal())),
            "row {row} {shape:?}"
        );
    }
}

#[test]
fn a_full_onion_label_at_the_renderer_cap_is_refused() {
    let label = format!("{}d", "q".repeat(55));
    let padding = " ".repeat(gd_notify::alert::PLAYBOOK_CAP - 3 - label.len());
    let text = Alert::render_fixture(AlertParts {
        playbook: Untrusted::new(format!("{padding}{label}.onion")),
        ..parts()
    })
    .unwrap();
    assert!(text.contains(&format!("{label}...")) && !text.contains(".onion"));
    assert_eq!(shapes(&text), vec![OnionName]);
}

#[test]
fn every_shape_has_planted_rows() {
    let mut rows = table_a();
    rows.extend(table_b());
    for (row, shape) in Shape::ALL.into_iter().enumerate() {
        let count = rows.iter().filter(|(kind, _)| *kind == shape).count();
        assert!(count >= 2, "row {row} {shape:?} has {count} planted rows");
    }
}

#[test]
fn a_value_after_an_escaped_line_break_is_still_caught() {
    let mut seen = Vec::new();
    for (row, (shape, value)) in table_a().into_iter().chain(table_b()).enumerate() {
        if seen.contains(&shape) {
            continue;
        }
        seen.push(shape);
        for escape in [r"\n", r"\r", r"\t"] {
            let text = format!("Step one.{escape}{value}");
            assert_eq!(check(&text), Err(shape), "row {row} {shape:?}");
            assert!(shapes(&text).contains(&shape), "row {row} {shape:?}");
        }
    }
    assert_eq!(seen, Shape::ALL);
}

#[test]
fn plain_alert_text_has_no_shape() {
    let clean = [
        "",
        "LND 0.18.4-beta on this node is affected by x_lightning-labs-2026-lnd-tapd-cancelled-htlc-marked-settled.",
        "GHSA-wj92-jhwh-85j5 and CVE-2024-52911, fixed in v26.06.8 (commit abc1234).",
        "Close port 8080 and port 9735.",
        "é ñ 日本語",
    ];
    for (row, text) in clean.into_iter().enumerate() {
        let found = shapes(text);
        assert!(found.is_empty(), "row {row} {found:?}");
    }
}

#[test]
fn plain_prose_has_no_shape() {
    let clean = [
        "A std::bad_alloc is thrown and boost::asio stops; see CVE-2024-52911.",
        "Wait +/- 2 hours, then and/or restart; TCP/IP and I/O are fine 24/7 (n/a w/o Tor).",
        "Versions 0.18.4-beta, v26.06.8, 1.7.0 through 1.18.5 and 28.1 at 12:00 or 9:30 on 2026-11-17.",
        "Close port 8080 and port 9735; bind the RPC to localhost only.",
        "Ratio 3:1, step 2: restart. Note: read lnd.conf and bitcoin.conf, e.g. the rpcallowip line.",
        "The 2026/11/17 release (11/17/2026 in the US) fixes it.",
        "Checked: 2026-11-17 12:00 UTC.",
        "Reach it over a .onion address, at home or on the LAN.",
        "Wait until 12:00:05 to check the balance in sats.",
        "At 9:30:05 check 3:1 ratios, then see section 1234:12:1.",
        "Check the sats field and restart in 2 hours. Results: 3 errors.",
    ];
    for (row, text) in clean.into_iter().enumerate() {
        let found = shapes(text);
        assert!(found.is_empty(), "row {row} {found:?}");
    }
}

#[test]
fn long_repeats_are_scanned_without_panic() {
    const SIZE: usize = 64 * 1024;
    let cases = [
        ("aa:", Err(LongHex)),
        (":", Ok(())),
        ("1.", Err(IpAddress)),
        ("/a", Err(FilePath)),
        ("a@b.", Ok(())),
        ("0", Err(LongHex)),
        ("q", Ok(())),
        ("é", Ok(())),
        (r"\n", Ok(())),
    ];
    for (row, (pattern, expected)) in cases.into_iter().enumerate() {
        let mut text = pattern.repeat(SIZE.div_ceil(pattern.len()));
        text.truncate(SIZE);
        assert_eq!(check(&text), expected, "row {row}");
    }
}

const CHECKED: u64 = 1_795_000_000;

fn parts() -> AlertParts {
    AlertParts {
        product: "LND",
        version: "0.18.4-beta".to_owned(),
        chain: Chain::Regtest,
        advisory_id: "x_lightning-labs-example-1".to_owned(),
        result: MatchResult::Affected,
        severity: Severity::High,
        fixed_in: Some("0.18.5-beta".to_owned()),
        summary: Untrusted::new("A crafted invoice can crash the node.".to_owned()),
        playbook: Untrusted::new("1. Stop LND. 2. Install the new release.".to_owned()),
        question: None,
        checked_at: CHECKED,
        blind_spots: vec!["Container images were not checked."],
    }
}

// A high-severity regtest example with the exact prose of one shipped record.
fn reviewed_parts() -> AlertParts {
    AlertParts {
        version: "0.20.0-beta".to_owned(),
        advisory_id: "x_lightning-labs-2026-lnd-gossip-validation-barrier-stall".to_owned(),
        fixed_in: Some("0.20.1-beta".to_owned()),
        summary: Untrusted::new("LND: a flood of malformed channel announcements can stall the node's gossip processing".to_owned()),
        playbook: Untrusted::new(concat!(
            "Check the LND version. ",
            "If it is 0.19.0-beta up to (not including) 0.20.1-beta, update to 0.20.1-beta or later. ",
            "If gossip seems stuck in the meantime, restart LND."
        ).to_owned()),
        blind_spots: vec!["No network exposure check was run."],
        ..parts()
    }
}

const QUESTION: &str = "Is port 9735 open?";

fn refused_parts() -> AlertParts {
    AlertParts {
        version: "0.18.3-beta.rc821432704172032000".to_owned(),
        ..reviewed_parts()
    }
}

#[test]
fn every_fixture_message_passes() {
    for (row, question) in [None, Some(QUESTION)].into_iter().enumerate() {
        let text = Alert::render_fixture(AlertParts {
            question: question.map(|q| Untrusted::new(q.to_owned())),
            ..parts()
        })
        .unwrap_or_else(|_| panic!("fixture row {row}"));
        assert_eq!(check(&text), Ok(()), "fixture row {row}");
    }

    let mut alerts: Vec<_> = (0..23)
        .map(|row| {
            Alert::new(AlertParts {
                version: format!("0.19.{row}-beta"),
                ..reviewed_parts()
            })
            .unwrap_or_else(|_| panic!("alert row {row}"))
        })
        .collect();
    alerts.push(
        Alert::new(AlertParts {
            severity: Severity::Medium,
            ..reviewed_parts()
        })
        .expect("alert row 23"),
    );
    let messages = plan_dms_noting(&alerts, 2);
    assert_eq!(messages.len(), 21);
    let summary = &messages[20];
    assert!(summary.contains("3 more findings"), "row 20");
    assert!(
        summary.contains("1 medium or low finding not sent"),
        "row 20"
    );
    assert!(summary.contains("2 findings not sent because"), "row 20");
    for (row, message) in messages.iter().enumerate() {
        assert_eq!(check(message), Ok(()), "message row {row}");
    }
}

#[test]
fn every_corpus_record_passes_as_an_alert() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../advisories/corpus");
    let mut files: Vec<_> = fs::read_dir(dir)
        .expect("corpus directory")
        .map(|entry| entry.expect("corpus entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    files.sort();
    assert_eq!(files.len(), 23);
    // A filename can contain the same sensitive value as the advisory ID.
    for (row, path) in files.iter().enumerate() {
        let bytes = fs::read(path).unwrap_or_else(|_| panic!("read corpus row {row}"));
        let record: serde_json::Value =
            serde_json::from_slice(&bytes).unwrap_or_else(|_| panic!("parse corpus row {row}"));
        let id = record["id"]
            .as_str()
            .unwrap_or_else(|| panic!("id in corpus row {row}"));
        let summary = record["summary"]
            .as_str()
            .unwrap_or_else(|| panic!("summary in corpus row {row}"));
        let steps = record["database_specific"]["guard_dog"]["playbook"]
            .as_array()
            .unwrap_or_else(|| panic!("playbook in corpus row {row}"));
        let playbook = steps
            .iter()
            .map(|step| {
                step.as_str()
                    .unwrap_or_else(|| panic!("step in corpus row {row}"))
            })
            .collect::<Vec<_>>()
            .join(" ");
        let text = Alert::render_fixture(AlertParts {
            advisory_id: id.to_owned(),
            summary: Untrusted::new(summary.to_owned()),
            playbook: Untrusted::new(playbook),
            ..parts()
        })
        .unwrap_or_else(|_| panic!("render corpus row {row}"));
        assert_eq!(check(&text), Ok(()), "corpus row {row}");
    }
}

#[test]
fn a_planted_value_in_any_outside_field_refuses_the_whole_run() {
    let clean = vec![Alert::render_fixture(parts()).unwrap(); 3];
    assert!(test_support::checked_messages(clean.clone()) == Ok(clean.clone()));

    let rows: Vec<_> = table_a().into_iter().chain(table_b()).collect();
    for (row, shape) in Shape::ALL.into_iter().enumerate() {
        let (_, value) = rows
            .iter()
            .find(|(kind, _)| *kind == shape)
            .unwrap_or_else(|| panic!("row {row} {shape:?}"));
        for placement in 0..4 {
            let case = 4 * row + placement;
            let mut fixture = parts();
            match placement {
                0 => {
                    fixture.summary =
                        Untrusted::new(format!("{} {value}", fixture.summary.expose_untrusted()))
                }
                1 => {
                    fixture.playbook =
                        Untrusted::new(format!("{} {value}", fixture.playbook.expose_untrusted()))
                }
                2 => fixture.question = Some(Untrusted::new(format!("{QUESTION} {value}"))),
                _ => {
                    fixture.playbook =
                        Untrusted::new(format!("{}\n{value}", fixture.playbook.expose_untrusted()))
                }
            }
            let text =
                Alert::render_fixture(fixture).unwrap_or_else(|_| panic!("row {case} {shape:?}"));
            if placement == 3 {
                assert!(
                    text.contains(&format!(r"\n{value}")),
                    "row {case} {shape:?}"
                );
            }
            let mut messages = clean.clone();
            messages[case % 3] = text;
            // Never print the returned messages, even if the gate fails open.
            assert!(
                matches!(test_support::checked_messages(messages),
                    Err(error) if error == NotifyError::Refused(shape.refusal())
                        && !error.to_string().contains(value)),
                "row {case} {shape:?}"
            );
        }
    }

    let real = Alert::new(reviewed_parts()).unwrap();
    let refused = Alert::new(refused_parts()).unwrap();
    assert_eq!(shapes(&refused.render()), vec![ChannelId], "row 56");
    let chains = [Chain::Regtest];
    assert!(
        test_support::planned_messages(&[real.clone(), refused, real.clone()], &chains)
            == Err(NotifyError::Refused(ChannelId.refusal())),
        "row 56 {ChannelId:?}"
    );
    let alerts = [real.clone(), real];
    assert!(
        test_support::planned_messages(&alerts, &chains) == Ok(plan_dms(&alerts)),
        "row 57"
    );
}

#[test]
fn a_refused_message_is_never_wrapped_or_sent() {
    struct TestClock;
    impl Clock for TestClock {
        fn now_unix(&self) -> Result<u64, NotifyError> {
            Err(NotifyError::Invalid("test clock"))
        }
    }
    struct TestEntropy;
    impl Entropy for TestEntropy {
        fn fill(&mut self, _: &mut [u8]) -> Result<(), NotifyError> {
            Err(NotifyError::Entropy)
        }
    }

    let sender = test_support::keys_generate(&mut common::SeqEntropy(1)).unwrap();
    let recipient = sender.public_x().unwrap();
    let relay = RelayUrl::parse("ws://strfry:7777").unwrap();
    let send = |alerts: &[Alert]| {
        test_support::send_alerts_with(
            &relay,
            &sender,
            &recipient,
            alerts,
            &[Chain::Regtest],
            &TestClock,
            &mut TestEntropy,
        )
        .err()
    };
    let real = Alert::new(reviewed_parts()).unwrap();
    let refused = Alert::new(refused_parts()).unwrap();
    assert!(
        send(&[real.clone(), refused]) == Some(NotifyError::Refused(ChannelId.refusal())),
        "row 0 {ChannelId:?}"
    );
    assert!(
        matches!(
            send(&[real]),
            Some(NotifyError::Invalid("test clock") | NotifyError::Entropy)
        ),
        "row 1"
    );
}

#[test]
fn the_check_agrees_with_gd_cores_public_scan() {
    let samples = [
        (ExtendedKey, format!("xpub{}", "Q".repeat(24))),
        (NostrKey, format!("nsec1{}", "q".repeat(24))),
        (LongHex, "ab".repeat(32)),
        (SecretToken, format!("ASIA{}", "Q".repeat(16))),
        (OnionName, "qqqq.onion".into()),
        (KeyBlock, concat!("-----BEGIN ", "PRIVATE KEY-----").into()),
        (PaymentString, format!("lnbc1{}", "q".repeat(10))),
        (PaymentString, format!("cashuA{}", "q".repeat(12))),
        // Also a mixed-case token, but long hex comes first in refusal order.
        (LongHex, "Aa1".repeat(14)),
        (IpAddress, "10.0.0.1".into()),
        (IpAddress, "fd00::1".into()),
    ];
    let catalog_refuses = |s: &str| scan_secret_shapes(&format!("x = \"{s}\"\n")).is_err();
    for (row, (shape, sample)) in samples.iter().enumerate() {
        assert_eq!(check(sample), Err(*shape), "row {row}");
        assert!(catalog_refuses(sample), "row {row} {shape:?}");
    }
    // The catalog's seed-word rule also catches ordinary playbook prose.
    // The alert check deliberately lets these twelve words through.
    let prose = "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima";
    assert!(catalog_refuses(prose), "row 11");
    assert_eq!(check(prose), Ok(()), "row 11");
}

// SplitMix64 keeps every round reproducible, including on 32-bit hosts.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    #[allow(clippy::indexing_slicing)]
    fn pick<T: Copy>(&mut self, choices: &[T]) -> T {
        choices[self.below(choices.len())]
    }

    fn body(&mut self, alphabet: &[u8], min: usize, max: usize) -> String {
        let len = min + self.below(max - min + 1);
        (0..len).map(|_| char::from(self.pick(alphabet))).collect()
    }

    fn planted_value(&mut self, shape: Shape) -> String {
        const BECH: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
        const BASE58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        match shape {
            ExtendedKey => format!(
                "{}{}",
                self.pick(&["tpub", "tprv", "Vpub"]),
                self.body(BASE58, 20, 48)
            ),
            NostrKey => format!(
                "{}{}",
                self.pick(&["npub1", "NOTE1", "naddr1"]),
                self.body(BECH, 20, 48)
            ),
            BitcoinAddress if self.below(2) == 0 => {
                format!(
                    "{}{}",
                    self.pick(&["m", "n", "2"]),
                    self.body(BASE58, 25, 34)
                )
            }
            BitcoinAddress => format!("bcrt1{}", self.body(BECH, 11, 42)),
            PaymentString => format!("lnbcrt{}{}", self.below(10), self.body(BECH, 1, 32)),
            LongHex => self.body(b"0123456789abcdefABCDEF", 32, 64),
            KeyBlock => format!(
                "-----{} CERTIFICATE-----",
                self.pick(&["BEGIN", "begin", "bEgIn"])
            ),
            SecretToken => format!("Zz9{}", self.body(b"abcXYZ123+/=_-", 37, 60)),
            OnionName => format!(
                "{}.onion",
                self.body(b"abcdefghijklmnopqrstuvwxyz234567", 1, 32)
            ),
            IpAddress if self.below(2) == 0 => {
                format!(
                    "10.{}.{}.{}",
                    self.below(256),
                    self.below(256),
                    self.below(256)
                )
            }
            IpAddress => {
                let bits = (u128::from(self.next()) << 64) | u128::from(self.next());
                std::net::Ipv6Addr::from(bits).to_string()
            }
            HostPort => format!("gd-test.example:{}", 1 + self.below(65_535)),
            Link => format!("https://example.invalid/{}", self.below(1000)),
            FilePath => format!(
                "{}{}",
                self.pick(&["/data/gd/", r"C:\nodes\", "data/chain/regtest/"]),
                self.below(1000)
            ),
            Amount => format!(
                "{}{}{}",
                self.below(1_000_000),
                self.pick(&["", " "]),
                self.pick(&["BTC", "sats", "msat", "satoshi"])
            ),
            ChannelId if self.below(2) == 0 => {
                format!(
                    "{}x{}x{}",
                    self.below(1_000_000),
                    self.below(1_000),
                    self.below(10)
                )
            }
            ChannelId => self.body(b"0123456789", 15, 20),
        }
    }
}

#[test]
fn seeded_values_are_always_caught_and_prose_never_is() {
    let mut rng = SplitMix64(0x5EED_0004);
    let words: Vec<_> = "check the node after each update and before you start \
        use new release with this service keep an eye on \
        any change to your setup restart only when it is \
        safe then read all steps again open local report now \
        0.18.4-beta port 8080 12:00 2026-11-17 and/or std::bad_alloc"
        .split_ascii_whitespace()
        .collect();
    assert_eq!(words.len(), 40 + 7);
    for round in 0..2_000 {
        let mut sentence: Vec<_> = (0..2 + rng.below(19)).map(|_| rng.pick(&words)).collect();
        let found = shapes(&sentence.join(" "));
        assert!(found.is_empty(), "round {round} {found:?}");

        let shape = rng.pick(&Shape::ALL);
        let value = rng.planted_value(shape);
        sentence.insert(1 + rng.below(sentence.len() - 1), &value);
        let found = shapes(&sentence.join(" "));
        assert!(
            found.contains(&shape),
            "round {round} {shape:?} got {found:?}"
        );
    }
}
