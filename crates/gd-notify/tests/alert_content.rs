//! Synthetic values for the alert-content check. Failures identify rows and shapes only.

use Shape::*;
use gd_notify::content::{Shape, check, shapes};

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
    for (row, (shape, value)) in rows.into_iter().enumerate() {
        for (frame, text) in frames(&value).into_iter().enumerate() {
            assert_eq!(
                shapes(&text),
                vec![shape],
                "row {row} {shape:?} frame {frame}"
            );
        }
    }
}

#[test]
fn a_value_after_an_escaped_line_break_is_still_caught() {
    let mut seen = Vec::new();
    for (row, (shape, value)) in table_a().into_iter().enumerate() {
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
    assert_eq!(seen.len(), 7);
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
