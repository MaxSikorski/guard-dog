//! Generated coin lists, independent counts and checks for accidental disclosure.

// Test-only crate: failed checks are panics. See expected_matches.rs.
#![allow(clippy::indexing_slicing, clippy::panic)]

use std::{collections::BTreeMap, fmt};

use gd_core::Untrusted;
use gd_core::coin_list::{
    CoinCounts,
    CoinListError::{self, *},
    History::{self, *},
    MAX_COINS, MAX_LIST_BYTES, MAX_NESTING, MAX_SCRIPT_BYTES, count_coins,
};
use gd_core::key_visibility::{
    KeyVisibility::{self, *},
    ScriptKind::{self, *},
    UnknownWhy::*,
};
use proptest::prelude::*;

const ANSWERS: [KeyVisibility; 5] = [
    Visible,
    NotSeen,
    NoKey,
    Unknown(HistoryNotKnown),
    Unknown(UnrecognizedScript),
];

fn config(cases: u32) -> ProptestConfig {
    let seed = std::env::var("GD_PROPTEST_SEED")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0x6764_5f70_726f_7074);
    ProptestConfig {
        cases,
        rng_seed: proptest::test_runner::RngSeed::Fixed(seed),
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

type Coin = (ScriptKind, Option<bool>);

fn script(kind: ScriptKind, filler: &str) -> String {
    match kind {
        P2pk => format!("2102{}ac", "22".repeat(32)),
        BareMultisig => format!("512102{}51ae", "22".repeat(32)),
        P2tr => format!("5120{}", "11".repeat(32)),
        P2pkh => format!("76a914{}88ac", filler.repeat(20)),
        P2sh => format!("a914{}87", filler.repeat(20)),
        P2wpkh => format!("0014{}", filler.repeat(20)),
        P2wsh => format!("0020{}", filler.repeat(32)),
        Anchor => "51024e73".into(),
        Unrecognized => String::new(),
    }
}

fn entry((kind, reused): Coin) -> String {
    // Different reuse marks must describe different addresses.
    let script = script(kind, if reused == Some(true) { "cd" } else { "ab" });
    let field = match reused {
        Some(value) => format!(r#","reused":{value}"#),
        None => String::new(),
    };
    format!(r#"{{"scriptPubKey":"{script}"{field}}}"#)
}

fn list(coins: &[Coin]) -> String {
    format!(
        "[{}]",
        coins
            .iter()
            .copied()
            .map(entry)
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn read(bytes: impl Into<Vec<u8>>, history: History) -> Result<CoinCounts, CoinListError> {
    count_coins(&Untrusted::new(bytes.into()), history)
}

fn accepted(label: &'static str, bytes: impl Into<Vec<u8>>, history: History) -> CoinCounts {
    let Ok(counts) = read(bytes, history) else {
        panic!("{label}");
    };
    counts
}

#[test]
fn limits_are_the_reviewed_numbers() {
    assert_eq!(MAX_LIST_BYTES, 33_554_432, "list size");
    assert_eq!(MAX_COINS, 20_000, "coin count");
    assert_eq!(MAX_NESTING, 8, "nesting");
    assert_eq!(MAX_SCRIPT_BYTES, 10_000, "decoded script size");
}

#[test]
fn counts_match_the_hand_table() {
    let uncertain = Unknown(HistoryNotKnown);
    let other = Unknown(UnrecognizedScript);
    // In each row, true, false and missing without confirmation, then with it.
    for (kind, unconfirmed, confirmed) in [
        (
            P2pk,
            [Visible, Visible, Visible],
            [Visible, Visible, Visible],
        ),
        (
            BareMultisig,
            [Visible, Visible, Visible],
            [Visible, Visible, Visible],
        ),
        (
            P2tr,
            [Visible, Visible, Visible],
            [Visible, Visible, Visible],
        ),
        (
            P2pkh,
            [Visible, uncertain, uncertain],
            [Visible, NotSeen, uncertain],
        ),
        (
            P2sh,
            [Visible, uncertain, uncertain],
            [Visible, NotSeen, uncertain],
        ),
        (
            P2wpkh,
            [Visible, uncertain, uncertain],
            [Visible, NotSeen, uncertain],
        ),
        (
            P2wsh,
            [Visible, uncertain, uncertain],
            [Visible, NotSeen, uncertain],
        ),
        (Anchor, [NoKey, NoKey, NoKey], [NoKey, NoKey, NoKey]),
        (Unrecognized, [other, other, other], [other, other, other]),
    ] {
        for (history, row) in [(NotConfirmed, unconfirmed), (UserSaysComplete, confirmed)] {
            for (reused, expected) in [Some(true), Some(false), None].into_iter().zip(row) {
                let counts = accepted("hand table", list(&[(kind, reused)]), history);
                assert_eq!(counts.total(), 1, "single coin");
                assert_eq!(counts.count(kind, expected), 1, "kind and answer");
                assert_eq!(counts.with(expected), 1, "answer");
                assert_eq!(
                    counts.reuse_field_on_every_coin(),
                    reused.is_some(),
                    "field present"
                );
                assert_eq!(
                    counts.history_used(),
                    history == UserSaysComplete && reused.is_some(),
                    "claim used"
                );
            }
        }
    }
}

#[test]
fn one_script_cannot_have_opposite_reuse_marks() {
    let coin = |hex: &str, mark: bool| format!(r#"{{"scriptPubKey":"{hex}","reused":{mark}}}"#);
    for kind in [P2pkh, P2sh, P2wpkh, P2wsh] {
        let hex = script(kind, "af");
        let escaped = hex.to_ascii_uppercase().replacen('A', r#"\u0041"#, 1);
        let missing = format!(r#"{{"scriptPubKey":"{hex}"}}"#);
        for history in [NotConfirmed, UserSaysComplete] {
            for mark in [false, true] {
                let first = coin(&hex, mark);
                let opposite = coin(&escaped, !mark);
                let other = entry((P2tr, Some(false)));
                for input in [
                    format!("[{first},{opposite}]"),
                    format!("[{first},{other},{missing},{opposite}]"),
                ] {
                    assert!(
                        read(input, history) == Err(NotACoinList),
                        "conflicting marks"
                    );
                }
                let repeated = format!("[{first},{}]", coin(&escaped, mark));
                let counts = accepted("consistent marks", repeated, history);
                let answer = match (mark, history) {
                    (true, _) => Visible,
                    (false, UserSaysComplete) => NotSeen,
                    (false, NotConfirmed) => Unknown(HistoryNotKnown),
                };
                assert_eq!(counts.count(kind, answer), 2);
            }
        }
    }

    // Equal payloads under different script types are different addresses.
    let hash = "ab".repeat(20);
    let legacy = coin(&format!("76a914{hash}88ac"), true);
    let native = coin(&format!("0014{hash}"), false);
    let distinct = format!("[{legacy},{native}]");
    let counts = accepted("different scripts", distinct, UserSaysComplete);
    assert_eq!(counts.count(P2pkh, Visible), 1);
    assert_eq!(counts.count(P2wpkh, NotSeen), 1);
}

#[test]
fn the_claim_needs_the_field_on_every_coin() {
    let coins = [P2pkh, P2sh, P2wpkh, P2wsh, P2pkh].map(|kind| (kind, Some(false)));
    let counts = accepted("all fields", list(&coins), UserSaysComplete);
    assert!(
        counts.history_used() && counts.reuse_field_on_every_coin(),
        "complete"
    );
    assert_eq!(counts.with(NotSeen), 5, "complete");
    for (label, missing) in [("first", 0), ("middle", 2), ("last", 4), ("taproot", 5)] {
        let mut mixed = coins.to_vec();
        if missing == mixed.len() {
            mixed.push((P2tr, None));
        } else {
            mixed[missing].1 = None;
        }
        let counts = accepted(label, list(&mixed), UserSaysComplete);
        assert!(
            !counts.history_used() && !counts.reuse_field_on_every_coin(),
            "{label}"
        );
        assert_eq!(counts.with(NotSeen), 0, "{label}");
        assert_eq!(counts.with(Unknown(HistoryNotKnown)), 5, "{label}");
        assert_eq!(counts.total(), mixed.len(), "{label}");
    }
    let empty = accepted("empty array", "[]", UserSaysComplete);
    assert!(
        !empty.history_used() && !empty.reuse_field_on_every_coin(),
        "empty array"
    );
    assert_eq!(empty.total(), 0, "empty array");
}

// Proptest prints failing cases, including during shrinking. Hide all generated inputs.
struct Generated<T>(T);

impl<T> fmt::Debug for Generated<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("generated case")
    }
}

fn coins() -> impl Strategy<Value = Generated<Vec<Coin>>> {
    let kind = prop::sample::select(ScriptKind::ALL.to_vec());
    // Also generate lists where every coin has the field, even on long lists.
    (
        any::<bool>(),
        prop::collection::vec((kind, any::<bool>(), any::<bool>()), 0..=40),
    )
        .prop_map(|(all, entries)| {
            Generated(
                entries
                    .into_iter()
                    .map(|(kind, present, reused)| (kind, (all || present).then_some(reused)))
                    .collect(),
            )
        })
}

fn sum(counts: &CoinCounts) -> usize {
    ScriptKind::ALL
        .into_iter()
        .map(|kind| {
            ANSWERS
                .into_iter()
                .map(|answer| counts.count(kind, answer))
                .sum::<usize>()
        })
        .sum()
}

proptest! {
    #![proptest_config(config(256))]

    #[test]
    fn without_the_claim_nothing_is_not_seen(generated in coins()) {
        let counts = accepted("no claim", list(&generated.0), NotConfirmed);
        prop_assert_eq!(counts.with(NotSeen), 0, "no claim");
        prop_assert!(!counts.history_used(), "no claim");
    }

    #[test]
    fn counts_add_up_and_match_an_independent_tally(generated in coins()) {
        let coins = &generated.0;
        let all = !coins.is_empty() && coins.iter().all(|(_, value)| value.is_some());
        for history in [NotConfirmed, UserSaysComplete] {
            let used = history == UserSaysComplete && all;
            let counts = accepted("independent tally", list(coins), history);
            let mut tally = BTreeMap::new();
            for &(kind, reused) in coins {
                let answer = match kind {
                    P2pk | BareMultisig | P2tr => Visible,
                    Anchor => NoKey,
                    Unrecognized => Unknown(UnrecognizedScript),
                    P2pkh | P2sh | P2wpkh | P2wsh => match reused {
                        Some(true) => Visible,
                        Some(false) if used => NotSeen,
                        _ => Unknown(HistoryNotKnown),
                    },
                };
                *tally.entry((kind, answer)).or_insert(0) += 1;
            }
            prop_assert_eq!(counts.total(), coins.len(), "number of coins");
            prop_assert_eq!(sum(&counts), counts.total(), "sum of cells");
            prop_assert_eq!(counts.reuse_field_on_every_coin(), all, "field coverage");
            prop_assert_eq!(counts.history_used(), used, "history decision");
            for answer in ANSWERS {
                let mut subtotal = 0;
                for kind in ScriptKind::ALL {
                    let n = tally.get(&(kind, answer)).copied().unwrap_or(0);
                    prop_assert_eq!(counts.count(kind, answer), n, "cell");
                    subtotal += n;
                }
                prop_assert_eq!(counts.with(answer), subtotal, "subtotal");
            }
        }
    }
}

#[test]
fn only_the_two_read_fields_matter() {
    let hex = script(P2sh, "ab");
    let mut fields = vec![
        format!(r#""txid":"{}""#, "33".repeat(32)),
        r#""vout":1"#.into(),
        r#""address":"invented address""#.into(),
        r#""label":"invented label""#.into(),
        r#""redeemScript":"0011""#.into(),
        r#""witnessScript":"2233""#.into(),
        format!(r#""scriptPubKey":"{hex}""#),
        r#""amount":0.12345678"#.into(),
        r#""confirmations":0"#.into(),
        r#""ancestorcount":2"#.into(),
        r#""ancestorsize":500"#.into(),
        r#""ancestorfees":300"#.into(),
        r#""spendable":true"#.into(),
        r#""solvable":true"#.into(),
        r#""desc":"invented description""#.into(),
        r#""parent_descs":["invented parent"]"#.into(),
        r#""reused":false"#.into(),
        r#""safe":true"#.into(),
    ];
    let packed = format!("[{{{}}}]", fields.join(","));
    let pretty = format!(" [\n  {{\n    {}\n  }}\n]\r\n", fields.join(",\n    "));
    fields.reverse();
    let reversed = format!("[{{{}}}]", fields.join(","));
    let extra = r#""extra":[null, -4, true, {"reused":true,"scriptPubKey":false}]"#;
    let variants = [
        ("packed", packed.clone()),
        ("pretty", pretty),
        ("reversed", reversed),
        ("flipped", packed.replace(":true", ":false")),
        ("extra", format!("[{{{},{extra}}}]", fields.join(","))),
        (
            "repeated",
            format!(r#"[{{{},"label":false}}]"#, fields.join(",")),
        ),
        ("uppercase", packed.replace(&hex, &hex.to_ascii_uppercase())),
        (
            "escaped",
            packed
                .replace("reused", r#"\u0072eused"#)
                .replace("scriptPubKey", r#"scriptPub\u004bey"#),
        ),
    ];
    for history in [NotConfirmed, UserSaysComplete] {
        let expected = accepted("short entry", list(&[(P2sh, Some(false))]), history);
        for (label, variant) in &variants {
            assert!(
                accepted(label, variant.as_str(), history) == expected,
                "{label}"
            );
        }
    }
}

// The same failures are tested alone and with a marked coin already in the input.
fn refusals(marked: Option<&str>) -> Vec<(&'static str, Vec<u8>, CoinListError)> {
    let mut cases = Vec::new();
    let good = marked.unwrap_or(r#"{"scriptPubKey":"00"}"#);
    let prior = marked.map(|s| format!("{s},")).unwrap_or_default();
    let suffix = marked.map(|s| format!("[{s}]")).unwrap_or_default();
    for (label, root) in [
        ("object", "{}"),
        ("null", "null"),
        ("string", r#""x""#),
        ("number", "1"),
        ("command error", "error code: -18"),
        ("non-JSON whitespace", "\u{000c}"),
    ] {
        cases.push((label, format!("{root}{suffix}").into_bytes(), NotACoinList));
    }
    for (label, bad) in [
        ("number entry", "1"),
        ("array entry", "[]"),
        ("null entry", "null"),
        ("empty entry", "{}"),
        ("missing script", r#"{"reused":false}"#),
        ("null script", r#"{"scriptPubKey":null}"#),
        ("number script", r#"{"scriptPubKey":1}"#),
        ("object script", r#"{"scriptPubKey":{}}"#),
        ("odd hex", r#"{"scriptPubKey":"abc"}"#),
        ("non-hex", r#"{"scriptPubKey":"gg"}"#),
        ("signed hex", r#"{"scriptPubKey":"+1"}"#),
        (
            "skipped number out of range",
            r#"{"scriptPubKey":"","extra":1e400}"#,
        ),
        (
            "oversized script",
            &format!(r#"{{"scriptPubKey":"{}"}}"#, "11".repeat(10_001)),
        ),
        ("null reuse", r#"{"scriptPubKey":"00","reused":null}"#),
        ("string reuse", r#"{"scriptPubKey":"00","reused":"true"}"#),
        ("number reuse", r#"{"scriptPubKey":"00","reused":0}"#),
        ("array reuse", r#"{"scriptPubKey":"00","reused":[]}"#),
        ("two scripts", r#"{"scriptPubKey":"","scriptPubKey":"00"}"#),
        (
            "escaped duplicate script",
            r#"{"scriptPubKey":"","\u0073criptPubKey":""}"#,
        ),
        (
            "two reuse fields",
            r#"{"scriptPubKey":"00","reused":true,"reused":false}"#,
        ),
        (
            "escaped duplicate reuse",
            r#"{"scriptPubKey":"00","reused":false,"\u0072eused":true}"#,
        ),
    ] {
        cases.push((label, format!("[{prior}{bad}]").into_bytes(), NotACoinList));
    }
    let valid = format!("[{good}]");
    for (label, bad) in [
        ("wrapped array", format!(r#"{{"unspents":{valid}}}"#)),
        ("good then bad", format!("[{good},{{}}]")),
        ("two arrays", format!("{valid}[]")),
        ("trailing word", format!("{valid} word")),
        ("byte order mark", format!("\u{feff}{valid}")),
    ] {
        cases.push((label, bad.into_bytes(), NotACoinList));
    }
    let mut outside = valid.into_bytes();
    outside.push(0xff);
    cases.push(("invalid UTF-8 outside", outside, NotACoinList));
    for (label, tail) in [
        ("invalid UTF-8 in skipped string", r#""extra":"!"}"#),
        ("invalid UTF-8 in nested name", r#""extra":{"!":0}}"#),
    ] {
        let mut bytes = format!(r#"[{prior}{{"scriptPubKey":"00",{tail}]"#).into_bytes();
        for byte in &mut bytes {
            if *byte == b'!' {
                *byte = 0xff;
            }
        }
        cases.push((label, bytes, NotACoinList));
    }
    // These inputs cannot contain a marker and still be empty.
    cases.push(("no bytes", vec![], Empty));
    cases.push(("whitespace", b" \r\t\n ".to_vec(), Empty));
    cases
}

#[test]
fn lists_core_does_not_print_are_refused() {
    for (label, bytes, expected) in refusals(None) {
        let input = Untrusted::new(bytes);
        for history in [NotConfirmed, UserSaysComplete] {
            assert!(
                count_coins(&input, history).as_ref() == Err(&expected),
                "{label}"
            );
        }
    }
}

#[test]
fn every_cut_list_is_refused() {
    let valid = list(&[(P2pk, None), (P2sh, Some(true))]);
    accepted("uncut", valid.as_str(), NotConfirmed);
    for end in 0..valid.len() {
        assert!(
            read(&valid.as_bytes()[..end], NotConfirmed).is_err(),
            "strict prefix"
        );
    }
}

#[test]
fn limits_hold_exactly() {
    let mut bytes = list(&[(Anchor, None)]).into_bytes();
    bytes.resize(MAX_LIST_BYTES, b' ');
    assert_eq!(
        accepted("byte limit", bytes.clone(), NotConfirmed).total(),
        1,
        "byte limit"
    );
    bytes.push(b' ');
    assert!(
        read(bytes, NotConfirmed) == Err(TooLarge),
        "over byte limit"
    );

    let mut many = list(&vec![(Unrecognized, None); MAX_COINS]);
    assert_eq!(
        accepted("coin limit", many.as_str(), NotConfirmed).total(),
        MAX_COINS,
        "coin limit"
    );
    many.pop();
    assert!(
        read(format!("{many},{}]", entry((Anchor, None))), NotConfirmed) == Err(TooManyCoins),
        "over coin limit"
    );
    assert!(
        read(format!("{many},{{}}]"), NotConfirmed) == Err(TooManyCoins),
        "coin limit before reading another entry"
    );

    let nested = |value: &str| format!(r#"[{{"scriptPubKey":"00","extra":{value}}}]"#);
    for (label, open, close) in [("arrays", "[", "]"), ("objects", r#"{"x":"#, "}")] {
        let at_limit = format!("{}null{}", open.repeat(6), close.repeat(6));
        accepted(label, nested(&at_limit), NotConfirmed);
        let over = format!("{open}{at_limit}{close}");
        assert!(read(nested(&over), NotConfirmed) == Err(TooDeep), "{label}");
    }
    assert!(
        read(nested(&"[".repeat(100_000)), NotConfirmed) == Err(TooDeep),
        "deep input"
    );
    let long = format!(r#"[{{"scriptPubKey":"{}"}}]"#, "ff".repeat(10_000));
    assert_eq!(
        accepted("script limit", long, NotConfirmed).total(),
        1,
        "script limit"
    );
}

#[test]
fn nothing_from_the_list_reaches_an_error_or_debug() {
    let address = "invented-A18391";
    let label = "planted-L29783";
    let txid = "37".repeat(32);
    let amount = "0.58172946";
    let script = format!("a914{}87", "ad".repeat(20));
    let redeem = "de".repeat(12);
    let witness = "ac".repeat(16);
    let desc = "invented-D83719";
    let parent = "invented-P73921";
    let name = "invented-N56193";
    let markers = [
        address, label, &txid, amount, &script, &redeem, &witness, desc, parent, name,
    ];
    let marked = format!(
        r#"{{
        "address":"{address}","label":"{label}","txid":"{txid}","amount":{amount},
        "scriptPubKey":"{script}","redeemScript":"{redeem}","witnessScript":"{witness}",
        "desc":"{desc}","parent_descs":["{parent}"],"{name}":null,"reused":true
    }}"#
    );
    let check = |case: &'static str, result: Result<CoinCounts, CoinListError>| {
        let mut text = format!("{result:?}");
        if let Err(err) = &result {
            text.push_str(&err.to_string());
        }
        for marker in markers {
            for part in marker.as_bytes().windows(8) {
                assert!(!text.as_bytes().windows(8).any(|w| w == part), "{case}");
            }
        }
        // Even a parser diagnostic with just the position must stay private.
        if let Err(err) = &result {
            assert!(
                matches!(format!("{err:?}").as_str(), "NotACoinList" | "Empty"),
                "{case}"
            );
        }
    };
    let valid = read(format!("[{marked}]"), UserSaysComplete);
    assert!(valid.is_ok(), "marked entry");
    check("marked entry", valid);

    // A type error can include the offending string in the parser's message.
    let wrong_type = marked.replace(":true", &format!(r#":"{label}""#));
    let result = read(format!("[{wrong_type}]"), NotConfirmed);
    assert!(result.is_err(), "marked wrong type");
    check("marked wrong type", result);
    for (case, bytes, _) in refusals(Some(&marked)) {
        let result = read(bytes, NotConfirmed);
        assert!(result.is_err(), "{case}");
        check(case, result);
    }
}

fn damaged() -> impl Strategy<Value = Generated<(Vec<u8>, Vec<u8>)>> {
    let edits = prop::collection::vec((0..3u8, any::<u16>(), any::<u8>()), 1..=5);
    let random = prop::collection::vec(any::<u8>(), 0..=512);
    (edits, random).prop_map(|(edits, random)| {
        let mut bytes = list(&[(P2pkh, Some(false)), (P2tr, Some(true))]).into_bytes();
        for (edit, pos, byte) in edits {
            let at = usize::from(pos) % bytes.len();
            match edit {
                0 => bytes[at] = byte,
                1 => bytes.insert(at, byte),
                _ => {
                    bytes.remove(at);
                }
            }
        }
        Generated((bytes, random))
    })
}

proptest! {
    #![proptest_config(config(1_024))]

    #[test]
    fn damaged_lists_never_panic(generated in damaged()) {
        let Generated((edited, random)) = generated;
        for bytes in [edited, random] {
            let input = Untrusted::new(bytes);
            for history in [NotConfirmed, UserSaysComplete] {
                if let Ok(counts) = count_coins(&input, history) {
                    prop_assert_eq!(sum(&counts), counts.total(), "sum after damage");
                    if history != UserSaysComplete || !counts.history_used() {
                        prop_assert_eq!(counts.with(NotSeen), 0, "history after damage");
                    }
                }
            }
        }
    }
}
