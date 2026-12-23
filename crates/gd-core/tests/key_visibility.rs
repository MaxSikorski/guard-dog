//! Check public key visibility with generated scripts and an independent
//! decoder that reads one Bitcoin Script instruction at a time.

// Test-only crate: failed checks are panics. See expected_matches.rs.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::fmt;

use gd_core::key_visibility::{
    KeyVisibility::*,
    PastSpends::*,
    ScriptKind::{self, *},
    UnknownWhy::*,
    key_visibility,
};
use proptest::prelude::*;

fn config() -> ProptestConfig {
    let seed = std::env::var("GD_PROPTEST_SEED")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0x6764_5f70_726f_7074);
    ProptestConfig {
        cases: 2_048,
        rng_seed: proptest::test_runner::RngSeed::Fixed(seed),
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

#[test]
fn kinds_are_the_reviewed_list() {
    assert_eq!(
        ScriptKind::ALL,
        [
            P2pk,
            BareMultisig,
            P2tr,
            P2pkh,
            P2sh,
            P2wpkh,
            P2wsh,
            Anchor,
            Unrecognized
        ]
    );
    // A new kind must also be considered for the list that callers iterate.
    for kind in ScriptKind::ALL {
        match kind {
            P2pk | BareMultisig | P2tr | P2pkh | P2sh | P2wpkh | P2wsh | Anchor | Unrecognized => {}
        }
    }
}

#[test]
fn every_cell_of_the_table() {
    for (kind, spent, none_confirmed, unknown) in [
        (P2pk, Visible, Visible, Visible),
        (BareMultisig, Visible, Visible, Visible),
        (P2tr, Visible, Visible, Visible),
        (P2pkh, Visible, NotSeen, Unknown(HistoryNotKnown)),
        (P2sh, Visible, NotSeen, Unknown(HistoryNotKnown)),
        (P2wpkh, Visible, NotSeen, Unknown(HistoryNotKnown)),
        (P2wsh, Visible, NotSeen, Unknown(HistoryNotKnown)),
        (Anchor, NoKey, NoKey, NoKey),
        (
            Unrecognized,
            Unknown(UnrecognizedScript),
            Unknown(UnrecognizedScript),
            Unknown(UnrecognizedScript),
        ),
    ] {
        assert_eq!(key_visibility(kind, SpentBefore), spent, "{kind:?} spent");
        assert_eq!(
            key_visibility(kind, NoneRecordedHistoryConfirmed),
            none_confirmed,
            "{kind:?} complete"
        );
        assert_eq!(key_visibility(kind, NotKnown), unknown, "{kind:?} unknown");
    }
}

fn key(len: u8, first: u8) -> Vec<u8> {
    let mut bytes = vec![0x22; usize::from(len)];
    bytes[0] = first;
    bytes
}

fn push(len: u8, first: u8) -> Vec<u8> {
    [&[len][..], &key(len, first)].concat()
}

fn multisig(m: &[u8], keys: &[u8], n: &[u8]) -> Vec<u8> {
    [m, keys, n, &[0xae]].concat()
}

struct Template {
    label: &'static str,
    kind: ScriptKind,
    script: Vec<u8>,
    fixed: &'static [usize],
}

fn templates() -> [Template; 9] {
    [
        Template {
            label: "compressed",
            kind: P2pk,
            script: [push(33, 2), vec![0xac]].concat(),
            fixed: &[0, 1, 34],
        },
        Template {
            label: "uncompressed",
            kind: P2pk,
            script: [push(65, 4), vec![0xac]].concat(),
            fixed: &[0, 1, 66],
        },
        Template {
            label: "bare multisig",
            kind: BareMultisig,
            script: multisig(&[0x51], &push(33, 2), &[0x51]),
            fixed: &[0, 1, 2, 35, 36],
        },
        Template {
            label: "public key hash",
            kind: P2pkh,
            script: [vec![0x76, 0xa9, 0x14], vec![0x11; 20], vec![0x88, 0xac]].concat(),
            fixed: &[0, 1, 2, 23, 24],
        },
        Template {
            label: "script hash",
            kind: P2sh,
            script: [vec![0xa9, 0x14], vec![0x11; 20], vec![0x87]].concat(),
            fixed: &[0, 1, 22],
        },
        Template {
            label: "witness key hash",
            kind: P2wpkh,
            script: [vec![0, 0x14], vec![0x11; 20]].concat(),
            fixed: &[0, 1],
        },
        Template {
            label: "witness script hash",
            kind: P2wsh,
            script: [vec![0, 0x20], vec![0x11; 32]].concat(),
            fixed: &[0, 1],
        },
        Template {
            label: "taproot",
            kind: P2tr,
            script: [vec![0x51, 0x20], vec![0x11; 32]].concat(),
            fixed: &[0, 1],
        },
        Template {
            label: "anchor",
            kind: Anchor,
            script: vec![0x51, 2, 0x4e, 0x73],
            fixed: &[0, 1, 2, 3],
        },
    ]
}

#[test]
fn each_template_is_recognised() {
    for case in templates() {
        assert_eq!(ScriptKind::of(&case.script), case.kind, "{}", case.label);
    }
}

#[test]
fn near_misses_are_unrecognized() {
    for Template {
        label,
        kind,
        mut script,
        fixed,
    } in templates()
    {
        for end in 0..script.len() {
            assert_eq!(
                ScriptKind::of(&script[..end]),
                Unrecognized,
                "{label} prefix"
            );
        }
        script.push(0);
        assert_eq!(
            ScriptKind::of(&script),
            Unrecognized,
            "{label} trailing byte"
        );
        script.pop();

        for &pos in fixed {
            let original = script[pos];
            for byte in 0..=u8::MAX {
                if byte == original {
                    continue;
                }
                script[pos] = byte;
                let expected = match (kind, pos, original, byte) {
                    (P2pk, 1, 2, 3) | (P2pk, 1, 4, 6 | 7) => P2pk,
                    (BareMultisig, 2, 2, 3) => BareMultisig,
                    (P2wsh, 0, 0, 0x51) => P2tr,
                    (P2tr, 0, 0x51, 0) => P2wsh,
                    _ => Unrecognized,
                };
                assert_eq!(ScriptKind::of(&script), expected, "{label} fixed byte");
            }
            script[pos] = original;
        }
    }

    for (label, script) in [
        ("empty", vec![]),
        ("return", vec![0x6a]),
        ("return with data", vec![0x6a, 1, 0]),
        (
            "indirect public key",
            [vec![0x4c], push(33, 2), vec![0xac]].concat(),
        ),
        (
            "indirect witness",
            [vec![0x51, 0x4c, 32], vec![0x11; 32]].concat(),
        ),
        ("version two", [vec![0x52, 32], vec![0x11; 32]].concat()),
        ("short taproot", [vec![0x51, 31], vec![0x11; 31]].concat()),
        ("long taproot", [vec![0x51, 33], vec![0x11; 33]].concat()),
        ("anchor last byte", vec![0x51, 2, 0x4e, 0x74]),
        ("anchor first data byte", vec![0x51, 2, 0x4f, 0x73]),
        (
            "short witness key hash",
            [vec![0, 19], vec![0x11; 19]].concat(),
        ),
        (
            "long witness script hash",
            [vec![0, 33], vec![0x11; 33]].concat(),
        ),
    ] {
        assert_eq!(ScriptKind::of(&script), Unrecognized, "{label}");
    }
}

#[test]
fn witness_versions_and_lengths() {
    for version in 0..=16 {
        let opcode = if version == 0 { 0 } else { 0x50 + version };
        for len in 2..=40 {
            let script = [vec![opcode, len], vec![0x11; usize::from(len)]].concat();
            let expected = match (version, len) {
                (0, 20) => P2wpkh,
                (0, 32) => P2wsh,
                (1, 32) => P2tr,
                _ => Unrecognized,
            };
            assert_eq!(
                ScriptKind::of(&script),
                expected,
                "witness version and length"
            );
        }
    }
}

#[test]
fn key_shapes_by_length_and_first_byte() {
    for len in [32, 33, 34, 64, 65, 66] {
        for first in 0..=u8::MAX {
            let accepted = matches!((len, first), (33, 2 | 3) | (65, 4 | 6 | 7));
            let pushed = push(len, first);
            let bare = multisig(&[0x51], &pushed, &[0x51]);
            let single = [pushed, vec![0xac]].concat();
            assert_eq!(
                ScriptKind::of(&single),
                if accepted { P2pk } else { Unrecognized },
                "single key"
            );
            assert_eq!(
                ScriptKind::of(&bare),
                if accepted { BareMultisig } else { Unrecognized },
                "multisig key"
            );
        }
    }
}

#[test]
fn multisig_accepts_what_core_accepts() {
    let short = push(33, 2);
    let mixed = [short.clone(), push(65, 7)].concat();
    for (label, script) in [
        ("one of one", multisig(&[0x51], &short, &[0x51])),
        ("two of three", multisig(&[0x52], &short.repeat(3), &[0x53])),
        ("mixed", multisig(&[0x51], &mixed, &[0x52])),
        ("sixteen", multisig(&[0x60], &short.repeat(16), &[0x60])),
        ("seventeen", multisig(&[1, 17], &short.repeat(17), &[1, 17])),
        (
            "one of twenty",
            multisig(&[0x51], &short.repeat(20), &[1, 20]),
        ),
        ("twenty", multisig(&[1, 20], &short.repeat(20), &[1, 20])),
    ] {
        assert_eq!(ScriptKind::of(&script), BareMultisig, "{label}");
    }
    for header in [vec![0x4c, 33], vec![0x4d, 33, 0], vec![0x4e, 33, 0, 0, 0]] {
        let keys = [short.clone(), header, key(33, 3), push(65, 4)].concat();
        assert_eq!(
            ScriptKind::of(&multisig(&[0x52], &keys, &[0x53])),
            BareMultisig,
            "long key push"
        );
    }
}

#[test]
fn multisig_refuses_what_core_refuses() {
    let k = push(33, 2);
    let one = &[0x51];
    for (label, script) in [
        ("zero required", multisig(&[0], &k, one)),
        ("more required than available", multisig(&[0x52], &k, one)),
        ("one extra declared", multisig(one, &k.repeat(2), &[0x53])),
        ("one fewer declared", multisig(one, &k.repeat(2), one)),
        ("twenty-one keys", multisig(one, &k.repeat(21), &[1, 21])),
        ("no keys", multisig(one, &[], one)),
        ("zero declared", multisig(one, &[], &[0])),
        ("verify", [vec![0x51], k.clone(), vec![0x51, 0xaf]].concat()),
        ("extra byte", [multisig(one, &k, one), vec![0]].concat()),
        ("bad key prefix", multisig(one, &push(33, 4), one)),
        ("short push", multisig(one, &k[..30], one)),
        (
            "high byte in two-byte length",
            multisig(one, &[vec![0x4d, 33, 1], key(33, 2)].concat(), one),
        ),
        (
            "high byte in four-byte length",
            multisig(one, &[vec![0x4e, 33, 0, 0, 1], key(33, 2)].concat(), one),
        ),
        (
            "huge push",
            multisig(one, &[0x4e, 0xff, 0xff, 0xff, 0xff], one),
        ),
    ] {
        assert_eq!(ScriptKind::of(&script), Unrecognized, "{label}");
    }

    for (bad, count, n) in [
        (vec![1, 2], 2, vec![0x52]),
        (vec![1, 16], 16, vec![0x60]),
        (vec![1, 21], 20, vec![1, 20]),
        (vec![0x4c, 1, 17], 17, vec![1, 17]),
    ] {
        let keys = k.repeat(count);
        assert_eq!(
            ScriptKind::of(&multisig(&bad, &keys, &n)),
            Unrecognized,
            "invalid required count"
        );
        assert_eq!(
            ScriptKind::of(&multisig(one, &keys, &bad)),
            Unrecognized,
            "invalid declared count"
        );
    }
}

// Read every instruction before deciding what the script means. Keep the
// push opcode, since two ways of pushing the same bytes need not be equivalent.
type Step<'a> = (u8, &'a [u8]);

fn steps(mut input: &[u8]) -> Option<Vec<Step<'_>>> {
    let mut result = Vec::new();
    while let Some((&opcode, rest)) = input.split_first() {
        input = rest;
        let size = match opcode {
            0..=75 => usize::from(opcode),
            76..=78 => {
                let width = 1 << (opcode - 76);
                let (length, rest) = input.split_at_checked(width)?;
                input = rest;
                let mut bytes = [0; 4];
                bytes[..width].copy_from_slice(length);
                usize::try_from(u32::from_le_bytes(bytes)).ok()?
            }
            _ => 0,
        };
        let (data, rest) = input.split_at_checked(size)?;
        result.push((opcode, data));
        input = rest;
    }
    Some(result)
}

fn key_data(bytes: &[u8]) -> bool {
    match bytes.first() {
        Some(2 | 3) => bytes.len() == 33,
        Some(4 | 6 | 7) => bytes.len() == 65,
        _ => false,
    }
}

fn number((opcode, data): Step<'_>) -> Option<usize> {
    match opcode {
        81..=96 => Some(usize::from(opcode - 80)),
        1 if (17..=20).contains(&data[0]) => Some(usize::from(data[0])),
        _ => None,
    }
}

fn classify_steps(script: &[u8]) -> ScriptKind {
    let Some(ops) = steps(script) else {
        return Unrecognized;
    };
    match ops.as_slice() {
        [(33 | 65, data), (0xac, _)] if key_data(data) => P2pk,
        [(0x76, _), (0xa9, _), (20, _), (0x88, _), (0xac, _)] => P2pkh,
        [(0xa9, _), (20, _), (0x87, _)] => P2sh,
        [(0, _), (20, _)] => P2wpkh,
        [(0, _), (32, _)] => P2wsh,
        [(81, _), (32, _)] => P2tr,
        [(81, _), (2, [0x4e, 0x73])] => Anchor,
        [m, keys @ .., n, (0xae, _)]
            if number(*m).is_some_and(|m| m <= keys.len())
                && number(*n) == Some(keys.len())
                && keys.iter().all(|(_, data)| key_data(data)) =>
        {
            BareMultisig
        }
        _ => Unrecognized,
    }
}

fn count(value: u8) -> Vec<u8> {
    if value <= 16 {
        vec![0x50 + value]
    } else {
        vec![1, value]
    }
}

fn valid_multisig() -> impl Strategy<Value = Vec<u8>> {
    let pushed_key =
        (prop::sample::select(vec![2, 3, 4, 6, 7]), 0..4u8).prop_map(|(first, form)| {
            let len = if first <= 3 { 33 } else { 65 };
            let mut header = match form {
                0 => vec![len],
                1 => vec![0x4c, len],
                2 => vec![0x4d, len, 0],
                _ => vec![0x4e, len, 0, 0, 0],
            };
            header.extend(key(len, first));
            header
        });
    (any::<u8>(), prop::collection::vec(pushed_key, 1..=20)).prop_map(|(choice, keys)| {
        let n = u8::try_from(keys.len()).unwrap();
        multisig(&count(1 + choice % n), &keys.concat(), &count(n))
    })
}

// Proptest prints the smallest failing input with Debug. Keep script bytes
// out of its diagnostics, including when shrinking a failing case.
struct Script(Vec<u8>);

impl fmt::Debug for Script {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("generated script")
    }
}

fn scripts() -> impl Strategy<Value = Script> {
    let examples = templates().map(|case| case.script);
    let valid = prop_oneof![
        8 => prop::sample::select(examples.to_vec()),
        2 => valid_multisig(),
    ];
    let edits = prop::collection::vec((0..5u8, any::<u16>(), any::<u8>()), 0..=3);
    let edited = (valid, edits).prop_map(|(mut bytes, edits)| {
        for (edit, pos, byte) in edits {
            let at = usize::from(pos) % bytes.len().max(1);
            match edit {
                0 if !bytes.is_empty() => bytes[at] = byte,
                1 => bytes.insert(at, byte),
                2 if !bytes.is_empty() => {
                    bytes.remove(at);
                }
                3 => bytes.push(byte),
                _ => bytes.truncate(at),
            }
        }
        bytes
    });
    prop_oneof![
        3 => edited,
        1 => prop::collection::vec(any::<u8>(), 0..=200),
    ]
    .prop_map(Script)
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn two_classifiers_agree(script in scripts()) {
        prop_assert_eq!(ScriptKind::of(&script.0), classify_steps(&script.0), "classifier agreement");
    }

    #[test]
    fn unknown_never_becomes_not_seen(script in scripts()) {
        let kind = ScriptKind::of(&script.0);
        for history in [SpentBefore, NoneRecordedHistoryConfirmed, NotKnown] {
            let answer = key_visibility(kind, history);
            if answer == NotSeen {
                prop_assert_eq!(history, NoneRecordedHistoryConfirmed, "complete history required");
                prop_assert!(matches!(kind, P2pkh | P2sh | P2wpkh | P2wsh), "hashed scripts only");
            }
            if kind == Unrecognized {
                prop_assert_eq!(answer, Unknown(UnrecognizedScript), "unknown script");
            }
        }
    }
}
