//! Version 1 of the shared signed envelope. The hand vectors and the raw
//! encoder pin the bytes independently of the writer.

// Test-only crate: failed checks are panics. See expected_matches.rs.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::fmt;

use gd_core::signed::SignatureCheck::{Invalid, Unsupported, Valid};
use gd_core::signed::{
    Algorithm, BuildError, Context, FORMAT_VERSION, KEY_ID_BYTES, KeyId, MAGIC, MAX_CONTEXT_BYTES,
    MAX_ENVELOPE_BYTES, MAX_PAYLOAD_BYTES, MAX_SIGNATURE_BYTES, MAX_SIGNERS, Policy,
    SignatureCheck, Signer, Unsigned, Verified, VerifyError, verify,
};
use proptest::prelude::*;
use proptest::sample::Index;
use sha2::{Digest, Sha256};

const LABEL: &str = "gd-test/v1";
const A: Signer = Signer::new(Algorithm::Secp256k1Bip340, KeyId::new([0x11; 32]));
const B: Signer = Signer::new(Algorithm::MlDsa65, KeyId::new([0x22; 32]));
const SIG_A: &[u8] = &[0xaa; 64];
const SIG_B: &[u8] = &[0xbb; 3309];

#[test]
fn bounds_are_the_reviewed_numbers() {
    assert_eq!(MAGIC, *b"GDSIGNED");
    assert_eq!(FORMAT_VERSION, 1u8);
    assert_eq!(KEY_ID_BYTES, 32);
    assert_eq!(MAX_CONTEXT_BYTES, 64);
    assert_eq!(MAX_SIGNERS, 8);
    assert_eq!(MAX_PAYLOAD_BYTES, 1_048_576);
    assert_eq!(MAX_SIGNATURE_BYTES, 65_536);
    assert_eq!(MAX_ENVELOPE_BYTES, 1_573_247);
}

#[test]
fn algorithm_table_is_the_reviewed_list() {
    use Algorithm::*;
    let reviewed = [
        (Secp256k1Bip340, 0x0101, "secp256k1-bip340", 64),
        (P384EcdsaSha384, 0x0201, "p384-ecdsa-sha384", 96),
        (Rsa4096PssSha512, 0x0301, "rsa4096-pss-sha512", 512),
        (MlDsa44, 0x1001, "ml-dsa-44", 2420),
        (MlDsa65, 0x1002, "ml-dsa-65", 3309),
        (MlDsa87, 0x1003, "ml-dsa-87", 4627),
        (SlhDsa128sSha2, 0x2001, "slh-dsa-sha2-128s", 7856),
        (SlhDsa128sShake, 0x2002, "slh-dsa-shake-128s", 7856),
        (SlhDsa128fSha2, 0x2003, "slh-dsa-sha2-128f", 17_088),
        (SlhDsa128fShake, 0x2004, "slh-dsa-shake-128f", 17_088),
        (SlhDsa192sSha2, 0x2005, "slh-dsa-sha2-192s", 16_224),
        (SlhDsa192sShake, 0x2006, "slh-dsa-shake-192s", 16_224),
        (SlhDsa192fSha2, 0x2007, "slh-dsa-sha2-192f", 35_664),
        (SlhDsa192fShake, 0x2008, "slh-dsa-shake-192f", 35_664),
        (SlhDsa256sSha2, 0x2009, "slh-dsa-sha2-256s", 29_792),
        (SlhDsa256sShake, 0x200a, "slh-dsa-shake-256s", 29_792),
        (SlhDsa256fSha2, 0x200b, "slh-dsa-sha2-256f", 49_856),
        (SlhDsa256fShake, 0x200c, "slh-dsa-shake-256f", 49_856),
    ];
    assert_eq!(Algorithm::ALL, reviewed.map(|row| row.0));
    let mut previous = 0;
    let mut largest = 0;
    for (algorithm, id, name, len) in reviewed {
        assert_eq!(algorithm.id(), id);
        assert_eq!(algorithm.name(), name);
        assert_eq!(algorithm.signature_len(), len);
        assert!(id > previous);
        assert!(len <= MAX_SIGNATURE_BYTES);
        previous = id;
        largest = largest.max(len);
    }
    assert_eq!(largest, 49_856);
    for id in 0..=u16::MAX {
        let expected = reviewed.iter().find(|row| row.1 == id).map(|row| row.0);
        assert_eq!(Algorithm::from_id(id), expected, "algorithm {id}");
    }
}

#[test]
fn context_accepts_only_plain_labels() {
    for label in ["a", LABEL, &"a".repeat(64), "0./-"] {
        assert_eq!(Context::new(label).unwrap().as_str(), label);
    }
    assert_eq!(Context::new(""), Err(BuildError::ContextEmpty));
    for long in ["a".repeat(65), "A".repeat(65)] {
        assert_eq!(Context::new(&long), Err(BuildError::ContextTooLong));
    }
    for (i, label) in ["A", "a b", "/a", "a\n", "a\0", "é", ".a", "-a", "aA", "a_"]
        .iter()
        .enumerate()
    {
        assert_eq!(
            Context::new(label),
            Err(BuildError::ContextCharacter),
            "label {i}"
        );
    }
}

fn nine_signers() -> Vec<Signer> {
    (1..=9)
        .map(|byte| Signer::new(Algorithm::Secp256k1Bip340, KeyId::new([byte; 32])))
        .collect()
}

#[test]
fn policy_refuses_empty_duplicate_and_oversized_lists() {
    let context = Context::new(LABEL).unwrap();
    let policy = |required: &[Signer]| Policy::new(context.clone(), required);
    assert_eq!(policy(&[]), Err(BuildError::NoSigners));
    assert_eq!(policy(&[A, B, A]), Err(BuildError::DuplicateSigner));
    let nine = nine_signers();
    assert_eq!(policy(&[A]).unwrap().required(), &[A]);
    assert_eq!(policy(&nine[..8]).unwrap().required(), &nine[..8]);
    assert_eq!(policy(&nine), Err(BuildError::TooManySigners(9)));
    assert_eq!(policy(&[A; 9]), Err(BuildError::TooManySigners(9)));

    // Order by algorithm first and then by all 32 bytes of the key id.
    let mut key = [0x11; 32];
    key[31] = 0xaf;
    let c = Signer::new(A.algorithm(), KeyId::new(key));
    let d = Signer::new(B.algorithm(), A.key());
    assert_eq!(format!("{:?}", c.key()), "11".repeat(31) + "af");
    let canonical = [A, c, d, B];
    for order in [canonical, [B, d, c, A], [d, A, B, c]] {
        let pinned = policy(&order).unwrap();
        assert_eq!(pinned.context(), &context);
        assert_eq!(pinned.required(), canonical);
    }
}

// Hand-written vectors. Neither encoder supplies any field here.
fn v1() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend(b"GDSIGNED"); // magic
    v.push(0x01); // version
    v.push(0x0a); // context length
    v.extend(b"gd-test/v1"); // context
    v.push(0x01); // signer count
    v.extend([0x01, 0x01]); // A algorithm
    v.extend([0x11; 32]); // A key id
    v.extend([0, 0, 0, 2]); // payload length
    v.extend(b"hi"); // payload, end of signed bytes
    v.extend([0, 0, 0, 0x40]); // A signature length
    v.extend([0xaa; 64]); // A signature
    v
}

fn v2() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend(b"GDSIGNED"); // magic
    v.push(0x01); // version
    v.push(0x0a); // context length
    v.extend(b"gd-test/v1"); // context
    v.push(0x02); // signer count
    v.extend([0x01, 0x01]); // A algorithm
    v.extend([0x11; 32]); // A key id
    v.extend([0x10, 0x02]); // B algorithm
    v.extend([0x22; 32]); // B key id
    v.extend([0, 0, 0, 3]); // payload length
    v.extend([0, 1, 2]); // payload, end of signed bytes
    v.extend([0, 0, 0, 0x40]); // A signature length
    v.extend([0xaa; 64]); // A signature
    v.extend([0, 0, 0x0c, 0xed]); // B signature length
    v.extend([0xbb; 3309]); // B signature
    v
}

#[test]
fn hand_written_vectors_are_what_the_writer_produces() {
    let context = Context::new(LABEL).unwrap();
    let one = v1();
    assert_eq!(one.len(), 129);
    let writer = Unsigned::new(&context, &[A], b"hi").unwrap();
    assert_eq!(writer.signers(), &[A]);
    assert!(writer.signed_bytes() == &one[..61], "V1 prefix");
    assert!(writer.finish(&[(A, SIG_A)]).unwrap() == one, "V1");

    let two = v2();
    assert_eq!(two.len(), 3477);
    for signers in [[A, B], [B, A]] {
        for pairs in [[(A, SIG_A), (B, SIG_B)], [(B, SIG_B), (A, SIG_A)]] {
            let writer = Unsigned::new(&context, &signers, &[0, 1, 2]).unwrap();
            assert_eq!(writer.signers(), &[A, B]);
            assert!(writer.signed_bytes() == &two[..96], "V2 prefix");
            assert!(writer.finish(&pairs).unwrap() == two, "V2");
        }
    }
}

#[test]
fn writer_refuses_bad_input() {
    let context = Context::new(LABEL).unwrap();
    let new = |signers: &[Signer], payload: &[u8]| Unsigned::new(&context, signers, payload);
    let nine = nine_signers();
    assert_eq!(new(&[], b"hi").err(), Some(BuildError::NoSigners));
    assert_eq!(new(&nine, b"hi").err(), Some(BuildError::TooManySigners(9)));
    assert_eq!(new(&nine[..8], b"hi").unwrap().signers(), &nine[..8]);
    assert_eq!(new(&[A, A], b"hi").err(), Some(BuildError::DuplicateSigner));
    assert_eq!(new(&[A], b"").err(), Some(BuildError::EmptyPayload));
    let zeros = vec![0; MAX_PAYLOAD_BYTES + 1];
    assert_eq!(new(&[A], &zeros).err(), Some(BuildError::PayloadTooLarge));
    assert!(new(&[A], &zeros[..MAX_PAYLOAD_BYTES]).is_ok());

    let finish = |pairs: &[(Signer, &[u8])]| new(&[A, B], &[0, 1, 2]).unwrap().finish(pairs).err();
    assert_eq!(
        finish(&[(nine[0], SIG_A), (A, SIG_A), (B, SIG_B)]),
        Some(BuildError::UnexpectedSignature { index: 0 })
    );
    let wrong_algorithm = Signer::new(B.algorithm(), A.key());
    assert_eq!(
        finish(&[(B, SIG_B), (wrong_algorithm, SIG_B)]),
        Some(BuildError::UnexpectedSignature { index: 1 })
    );
    assert_eq!(
        finish(&[(A, SIG_A), (A, SIG_A)]),
        Some(BuildError::UnexpectedSignature { index: 1 })
    );
    assert_eq!(
        finish(&[(A, SIG_A)]),
        Some(BuildError::MissingSignature { index: 1 })
    );
    for got in [63, 65] {
        let wrong = vec![0xaa; got];
        let expected = Some(BuildError::SignatureLength {
            index: 0,
            expected: 64,
            got,
        });
        assert_eq!(finish(&[(A, &wrong)]), expected);
        assert_eq!(finish(&[(A, &wrong), (B, SIG_B)]), expected);
        assert_eq!(finish(&[(B, SIG_B), (A, &wrong)]), expected);
    }

    // Multiple faults pin the order of checks, including pair vs. signer indices.
    assert_eq!(new(&[], b"").err(), Some(BuildError::NoSigners));
    assert_eq!(new(&[A; 9], b"").err(), Some(BuildError::TooManySigners(9)));
    assert_eq!(
        new(&[A, B, A], b"").err(),
        Some(BuildError::DuplicateSigner)
    );
    assert_eq!(
        finish(&[(A, b""), (A, SIG_A)]),
        Some(BuildError::UnexpectedSignature { index: 1 })
    );
    assert_eq!(
        finish(&[(B, b"")]),
        Some(BuildError::MissingSignature { index: 0 })
    );
    assert_eq!(
        finish(&[(A, b"")]),
        Some(BuildError::SignatureLength {
            index: 0,
            expected: 64,
            got: 0
        })
    );
}

type Entry = (u16, [u8; 32]);

// Unchecked, independent encoder. Keep the order, ids and claimed signature
// lengths as supplied, even for malformed messages. An empty signature list
// produces just the signed prefix.
fn raw_envelope(
    context: &[u8],
    entries: &[Entry],
    payload: &[u8],
    signatures: &[(u32, &[u8])],
) -> Vec<u8> {
    let mut bytes = b"GDSIGNED\x01".to_vec();
    bytes.push(u8::try_from(context.len()).unwrap());
    bytes.extend(context);
    bytes.push(u8::try_from(entries.len()).unwrap());
    for (id, key) in entries {
        bytes.extend(id.to_be_bytes());
        bytes.extend(key);
    }
    bytes.extend(u32::try_from(payload.len()).unwrap().to_be_bytes());
    bytes.extend(payload);
    for &(length, signature) in signatures {
        bytes.extend(length.to_be_bytes());
        bytes.extend(signature);
    }
    bytes
}

// This is not a signature scheme. Anyone can compute it. It exists only
// so that changing a signed byte changes the value the test expects.
fn stand_in(signer: Signer, signed: &[u8]) -> Vec<u8> {
    let len = signer.algorithm().signature_len();
    let mut bytes = Vec::new();
    for counter in 0u32.. {
        let block = Sha256::new()
            .chain_update(b"pq07 test stand-in")
            .chain_update(signer.algorithm().id().to_be_bytes())
            .chain_update(signer.key().as_bytes())
            .chain_update(counter.to_be_bytes())
            .chain_update(signed)
            .finalize();
        bytes.extend_from_slice(&block);
        if bytes.len() >= len {
            bytes.truncate(len);
            break;
        }
    }
    bytes
}

/// Fixed seed, like every property test here. GD_PROPTEST_SEED explores another.
fn config() -> ProptestConfig {
    let seed = std::env::var("GD_PROPTEST_SEED")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0x6764_5f70_726f_7074);
    ProptestConfig {
        cases: 256,
        failure_persistence: None,
        rng_seed: proptest::test_runner::RngSeed::Fixed(seed),
        ..ProptestConfig::default()
    }
}

#[derive(Clone)]
struct Case {
    policy: Policy,
    entries: Vec<Entry>,
    payload: Vec<u8>,
}

// Proptest prints its failing input. Keep even generated bytes out of reports.
impl fmt::Debug for Case {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("generated envelope case")
    }
}

fn signer(&(id, key): &Entry) -> Signer {
    Signer::new(Algorithm::from_id(id).unwrap(), KeyId::new(key))
}

fn cases() -> impl Strategy<Value = Case> {
    let id = prop::sample::select(vec![0x0101u16, 0x0201, 0x0301, 0x1001, 0x1002, 0x1003]);
    let entries =
        prop::collection::vec((id, any::<[u8; 32]>()), 1..=4).prop_flat_map(|mut entries| {
            // The raw encoder's order is independent of Signer::cmp. Collapse
            // collisions before choosing a nonempty subset, never reject a case.
            entries.sort_unstable();
            entries.dedup();
            let subsets = 1u8..(1u8 << entries.len());
            (Just(entries), subsets)
        });
    (
        "[a-z0-9][a-z0-9./-]{0,15}",
        entries,
        prop::collection::vec(any::<u8>(), 1..=64),
    )
        .prop_map(|(label, (entries, mask), payload)| {
            let required: Vec<_> = entries
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, entry)| signer(entry))
                .collect();
            let policy = Policy::new(Context::new(&label).unwrap(), &required).unwrap();
            Case {
                policy,
                entries,
                payload,
            }
        })
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn two_encoders_agree(case in cases()) {
        let context = case.policy.context();
        let label = context.as_str().as_bytes();
        let prefix = raw_envelope(label, &case.entries, &case.payload, &[]);
        let signers: Vec<_> = case.entries.iter().map(signer).collect();
        let signatures: Vec<_> = signers.iter().map(|&s| stand_in(s, &prefix)).collect();
        let raw: Vec<_> = signatures.iter()
            .map(|sig| (u32::try_from(sig.len()).unwrap(), sig.as_slice()))
            .collect();
        let expected = raw_envelope(label, &case.entries, &case.payload, &raw);

        let pairs: Vec<_> = signers.iter().copied().zip(signatures.iter().map(Vec::as_slice)).rev().collect();
        let mut input = signers.clone();
        input.reverse();
        let writer = Unsigned::new(context, &input, &case.payload).unwrap();
        prop_assert!(writer.signers() == signers, "signer order");
        prop_assert!(writer.signed_bytes() == prefix, "signed prefix");
        prop_assert!(writer.finish(&pairs).unwrap() == expected, "complete envelope");
    }
}

const ENTRY_A: Entry = (0x0101, [0x11; 32]);
const ENTRY_B: Entry = (0x1002, [0x22; 32]);

fn raw_v1() -> Vec<u8> {
    raw_envelope(LABEL.as_bytes(), &[ENTRY_A], b"hi", &[(64, SIG_A)])
}

fn raw_v2() -> Vec<u8> {
    raw_envelope(
        LABEL.as_bytes(),
        &[ENTRY_A, ENTRY_B],
        &[0, 1, 2],
        &[(64, SIG_A), (3309, SIG_B)],
    )
}

fn policy(required: &[Signer]) -> Policy {
    Policy::new(Context::new(LABEL).unwrap(), required).unwrap()
}

fn vector_checker(expected: &[u8]) -> impl Fn(Signer, &[u8], &[u8]) -> SignatureCheck {
    move |signer, signed, signature| {
        if signed == expected
            && ((signer == A && signature == SIG_A) || (signer == B && signature == SIG_B))
        {
            Valid
        } else {
            Invalid
        }
    }
}

fn honest(signer: Signer, signed: &[u8], signature: &[u8]) -> SignatureCheck {
    if signature == stand_in(signer, signed) {
        Valid
    } else {
        Invalid
    }
}

fn stand_ins(label: &[u8], entries: &[Entry], payload: &[u8]) -> Vec<Vec<u8>> {
    let prefix = raw_envelope(label, entries, payload, &[]);
    entries
        .iter()
        .map(|entry| stand_in(signer(entry), &prefix))
        .collect()
}

fn raw_pairs(signatures: &[Vec<u8>]) -> Vec<(u32, &[u8])> {
    signatures
        .iter()
        .map(|s| (u32::try_from(s.len()).unwrap(), s.as_slice()))
        .collect()
}

fn assert_message(error: &dyn std::error::Error) {
    let line = error.to_string();
    assert!((1..=120).contains(&line.len()));
    assert!(line.bytes().all(|b| b.is_ascii_graphic() || b == b' '));
}

// Check Display on every actual refusal, including all numeric values reached
// by exhaustive sweeps and generated inputs.
fn checked_verify<'a>(
    policy: &Policy,
    bytes: &'a [u8],
    check: impl FnMut(Signer, &[u8], &[u8]) -> SignatureCheck,
) -> Result<Verified<'a>, VerifyError> {
    verify(policy, bytes, check).inspect_err(|error| assert_message(error))
}

#[track_caller]
fn refusal_before_check(policy: &Policy, bytes: &[u8]) -> VerifyError {
    let mut calls = 0;
    let result = checked_verify(policy, bytes, |_, _, _| {
        calls += 1;
        Valid
    });
    assert_eq!(calls, 0);
    result.unwrap_err()
}

#[test]
fn hand_written_vectors_verify() {
    let one = v1();
    let verified = checked_verify(&policy(&[A]), &one, vector_checker(&one[..61])).unwrap();
    assert!(std::ptr::eq(verified.signed_bytes(), &one[..61]));
    assert!(verified.payload() == b"hi");
    assert!(std::ptr::eq(verified.payload(), &one[59..61]));
    assert_eq!(verified.unchecked_signers(), 0);

    let two = v2();
    for required in [&[A, B][..], &[A], &[B]] {
        let verified = checked_verify(&policy(required), &two, vector_checker(&two[..96])).unwrap();
        assert!(std::ptr::eq(verified.signed_bytes(), &two[..96]));
        assert!(verified.payload() == [0, 1, 2]);
        assert!(std::ptr::eq(verified.payload(), &two[93..96]));
        assert_eq!(verified.unchecked_signers(), 2 - required.len());
    }
}

#[test]
fn every_required_signature_must_verify() {
    let all = [
        ENTRY_A,
        (0x0201, [0x22; 32]),
        (0x1001, [0x33; 32]),
        (0x1002, [0x44; 32]),
    ];
    let encode = |entries: &[Entry]| {
        let signatures = stand_ins(LABEL.as_bytes(), entries, b"hi");
        raw_envelope(LABEL.as_bytes(), entries, b"hi", &raw_pairs(&signatures))
    };
    for n in 1..=4 {
        let entries = &all[..n];
        let required: Vec<_> = entries.iter().map(signer).collect();
        let pinned = policy(&required);
        let envelope = encode(entries);
        for mask in 0..(1 << n) {
            let first_missing = (0..n).find(|i| mask & (1 << i) == 0);
            for failure in [Invalid, Unsupported] {
                let mut calls = 0;
                let result = checked_verify(&pinned, &envelope, |s, signed, sig| {
                    assert_eq!(s, required[calls]);
                    let in_subset = mask & (1 << calls) != 0;
                    calls += 1;
                    if in_subset {
                        honest(s, signed, sig)
                    } else {
                        failure
                    }
                });
                let expected = first_missing.map(|required| {
                    if failure == Invalid {
                        VerifyError::BadSignature { required }
                    } else {
                        VerifyError::CannotCheck { required }
                    }
                });
                assert_eq!(result.err(), expected, "n={n}, mask={mask}");
                assert_eq!(calls, first_missing.map_or(n, |j| j + 1));
            }
        }

        for required in 0..n {
            let mut remaining = entries.to_vec();
            remaining.remove(required);
            // Keep one extra with the same algorithm and a different key.
            // An empty list fails earlier with NoSigners.
            if remaining.is_empty() {
                remaining.push((0x0101, [0x55; 32]));
            }
            assert_eq!(
                refusal_before_check(&pinned, &encode(&remaining)),
                VerifyError::MissingRequired { required }
            );
        }
    }
}

#[test]
fn the_checker_runs_last_and_only_for_required_signers() {
    let two = v2();
    let prefix = &two[..96];
    let expected = [(A, prefix, SIG_A), (B, prefix, SIG_B)];
    for required in [&[B, A][..], &[B]] {
        let mut calls = Vec::new();
        checked_verify(&policy(required), &two, |s, signed, sig| {
            assert!(std::ptr::eq(signed, prefix));
            calls.push((s, signed.to_vec(), sig.to_vec()));
            Valid
        })
        .unwrap();
        let recorded: Vec<_> = calls
            .iter()
            .map(|(s, signed, sig)| (*s, signed.as_slice(), sig.as_slice()))
            .collect();
        assert!(recorded == expected[2 - required.len()..]);
    }

    let pinned = policy(&[A, B]);
    for required in 0..2 {
        let mut calls = 0;
        let result = checked_verify(&pinned, &two, |s, _, _| {
            assert_eq!(s, pinned.required()[calls]);
            calls += 1;
            if calls == required + 1 {
                Invalid
            } else {
                Valid
            }
        });
        assert_eq!(result.unwrap_err(), VerifyError::BadSignature { required });
        assert_eq!(calls, required + 1);
    }

    // The same zero-call assertion covers every structural refusal below.
    assert_eq!(
        refusal_before_check(&pinned, &raw_v1()),
        VerifyError::MissingRequired { required: 1 }
    );
    let mut trailing = raw_v1();
    trailing.push(0);
    assert_eq!(
        refusal_before_check(&pinned, &trailing),
        VerifyError::TrailingBytes
    );

    // Pin the equal-length swap even on seeds where both extras are rare.
    let second = (0x0101, [0x33; 32]);
    let entries = [ENTRY_A, second, ENTRY_B];
    let mut signatures = stand_ins(LABEL.as_bytes(), &entries, b"hi");
    signatures.swap(0, 1);
    let swapped = raw_envelope(LABEL.as_bytes(), &entries, b"hi", &raw_pairs(&signatures));
    let verified = checked_verify(&policy(&[B]), &swapped, honest).unwrap();
    assert_eq!(verified.unchecked_signers(), 2);
    let require_second = policy(&[signer(&second), B]);
    assert_eq!(
        checked_verify(&require_second, &swapped, honest).unwrap_err(),
        VerifyError::BadSignature { required: 0 }
    );
}

#[test]
fn every_strict_prefix_is_refused() {
    for (bytes, pinned) in [(raw_v1(), policy(&[A])), (raw_v2(), policy(&[A, B]))] {
        for end in 0..bytes.len() {
            assert_eq!(
                refusal_before_check(&pinned, &bytes[..end]),
                VerifyError::Truncated,
                "prefix {end}"
            );
        }
    }
    let mut trailing = raw_v1();
    trailing.push(0);
    assert_eq!(
        refusal_before_check(&policy(&[A]), &trailing),
        VerifyError::TrailingBytes
    );
}

#[test]
fn structural_refusals_have_fixed_errors() {
    use VerifyError::*;
    let pinned = policy(&[A]);
    let refuse = |bytes: &[u8]| refusal_before_check(&pinned, bytes);
    let zeros = vec![0; MAX_ENVELOPE_BYTES + 1];
    assert_eq!(refuse(&zeros), TooLarge);
    assert_eq!(refuse(&zeros[..MAX_ENVELOPE_BYTES]), BadMagic);
    let mut bad_magic = raw_v1();
    bad_magic[0] ^= 1;
    assert_eq!(refuse(&bad_magic), BadMagic);

    for version in 0..=u8::MAX {
        if version != 1 {
            let mut bytes = raw_v1();
            bytes[8] = version;
            assert_eq!(refuse(&bytes), UnsupportedVersion(version));
        }
    }
    let mut bad_context = raw_v1();
    bad_context[10] = b'A';
    assert_eq!(refuse(&bad_context), BadContext);
    let other = Policy::new(Context::new("gd-test/v2").unwrap(), &[A]).unwrap();
    assert_eq!(refusal_before_check(&other, &raw_v1()), WrongContext);

    let label = LABEL.as_bytes();
    assert_eq!(refuse(&raw_envelope(label, &[], b"hi", &[])), NoSigners);
    let duplicate = raw_envelope(
        label,
        &[ENTRY_A, ENTRY_A],
        &[0, 1, 2],
        &[(64, SIG_A), (3309, SIG_B)],
    );
    assert_eq!(refuse(&duplicate), DuplicateSigner { index: 1 });
    let reversed = raw_envelope(
        label,
        &[ENTRY_B, ENTRY_A],
        &[0, 1, 2],
        &[(3309, SIG_B), (64, SIG_A)],
    );
    assert_eq!(refuse(&reversed), SignersNotSorted { index: 1 });
    assert_eq!(
        refuse(&raw_envelope(label, &[ENTRY_A], b"", &[(64, SIG_A)])),
        EmptyPayload
    );
    for got in [63, 65] {
        let signature = vec![0xaa; got];
        let bytes = raw_envelope(
            label,
            &[ENTRY_A],
            b"hi",
            &[(u32::try_from(got).unwrap(), &signature)],
        );
        assert_eq!(
            refuse(&bytes),
            SignatureLength {
                index: 0,
                expected: 64,
                got
            }
        );
    }
    let mut trailing = raw_v1();
    trailing.push(0);
    assert_eq!(refuse(&trailing), TrailingBytes);

    // An unchecked extra must still have a known id and the right size.
    let mut extra = raw_v2();
    extra[55..57].copy_from_slice(&0xffffu16.to_be_bytes());
    assert_eq!(refuse(&extra[..88]), Truncated);
    assert_eq!(refuse(&extra[..89]), UnknownAlgorithm(0xffff));
    let mut short = raw_v2();
    short[164..168].copy_from_slice(&3308u32.to_be_bytes());
    assert_eq!(
        refuse(&short[..168]),
        SignatureLength {
            index: 1,
            expected: 3309,
            got: 3308
        }
    );
}

#[test]
fn unknown_algorithms_are_refused() {
    let pinned = policy(&[A]);
    let mut bytes = raw_v1();
    let mut count = 0;
    for id in 0..=u16::MAX {
        if !Algorithm::ALL.iter().any(|a| a.id() == id) {
            bytes[21..23].copy_from_slice(&id.to_be_bytes());
            assert_eq!(
                refusal_before_check(&pinned, &bytes),
                VerifyError::UnknownAlgorithm(id)
            );
            count += 1;
        }
    }
    assert_eq!(count, 65_518);
}

#[test]
fn oversized_claims_are_refused_before_any_read() {
    use VerifyError::*;
    let pinned = policy(&[A]);
    let refuse_field = |offset: usize, field: &[u8]| {
        let mut bytes = raw_v1();
        bytes.truncate(offset);
        bytes.extend(field);
        refusal_before_check(&pinned, &bytes)
    };
    assert_eq!(refuse_field(9, &[0]), BadContext);
    assert_eq!(refuse_field(9, &[0x41]), BadContext);
    assert_eq!(refuse_field(20, &[0]), NoSigners);
    assert_eq!(refuse_field(20, &[9]), TooManySigners(9));
    assert_eq!(refuse_field(20, &[255]), TooManySigners(255));
    assert_eq!(refuse_field(55, &0u32.to_be_bytes()), EmptyPayload);
    for length in [0x0010_0001, u32::MAX] {
        assert_eq!(refuse_field(55, &length.to_be_bytes()), PayloadTooLarge);
    }
    for length in [0x0001_0001, u32::MAX] {
        assert_eq!(
            refuse_field(61, &length.to_be_bytes()),
            SignatureTooLarge { index: 0 }
        );
    }
    for got in [0u32, 65, 65_536] {
        assert_eq!(
            refuse_field(61, &got.to_be_bytes()),
            SignatureLength {
                index: 0,
                expected: 64,
                got: usize::try_from(got).unwrap(),
            }
        );
    }
}

impl Case {
    fn label(&self) -> &[u8] {
        self.policy.context().as_str().as_bytes()
    }

    fn signatures(&self) -> Vec<Vec<u8>> {
        stand_ins(self.label(), &self.entries, &self.payload)
    }

    fn raw(&self, signatures: &[Vec<u8>]) -> Vec<u8> {
        raw_envelope(
            self.label(),
            &self.entries,
            &self.payload,
            &raw_pairs(signatures),
        )
    }

    fn required_index(&self, i: usize) -> Option<usize> {
        self.policy
            .required()
            .iter()
            .position(|s| *s == signer(&self.entries[i]))
    }
}

#[derive(Clone, Copy, Debug)]
enum Edit {
    Strip(usize),
    Swap(usize, usize),
    Duplicate(usize),
    Reorder(usize),
}

// Pick from the legal edits directly. Even a one-signer case has an edit.
fn edits() -> impl Strategy<Value = (Case, Edit)> {
    cases().prop_flat_map(|case| {
        let n = case.entries.len();
        let mut choices = Vec::new();
        for i in 0..n {
            choices.push(Edit::Duplicate(i));
            if n >= 2 {
                choices.push(Edit::Strip(i));
            }
            if i + 1 < n {
                choices.push(Edit::Reorder(i));
            }
            for j in i + 1..n {
                choices.push(Edit::Swap(i, j));
            }
        }
        (Just(case), prop::sample::select(choices))
    })
}

fn edited_envelope(case: &Case, edit: Edit) -> (Vec<u8>, Option<VerifyError>) {
    use VerifyError::*;
    let mut entries = case.entries.clone();
    let mut signatures = case.signatures();
    let expected = match edit {
        Edit::Strip(i) => {
            entries.remove(i);
            signatures.remove(i);
            Some(match case.required_index(i) {
                Some(required) => MissingRequired { required },
                None => BadSignature { required: 0 },
            })
        }
        Edit::Swap(i, j) => {
            // i < j, so a length mismatch must be noticed first at i.
            let expected = signatures[i].len();
            signatures.swap(i, j);
            let got = signatures[i].len();
            if expected != got {
                Some(SignatureLength {
                    index: i,
                    expected,
                    got,
                })
            } else {
                case.required_index(i)
                    .or_else(|| case.required_index(j))
                    .map(|required| BadSignature { required })
            }
        }
        Edit::Duplicate(i) => {
            entries.insert(i + 1, entries[i]);
            signatures.insert(i + 1, signatures[i].clone());
            Some(DuplicateSigner { index: i + 1 })
        }
        Edit::Reorder(i) => {
            entries.swap(i, i + 1);
            signatures.swap(i, i + 1);
            Some(SignersNotSorted { index: i + 1 })
        }
    };
    let bytes = raw_envelope(
        case.label(),
        &entries,
        &case.payload,
        &raw_pairs(&signatures),
    );
    (bytes, expected)
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn prop_round_trip(case in cases()) {
        let signers: Vec<_> = case.entries.iter().map(signer).collect();
        let writer = Unsigned::new(case.policy.context(), &signers, &case.payload).unwrap();
        let prefix = writer.signed_bytes().to_vec();
        let signatures = case.signatures();
        let pairs: Vec<_> = signers.iter().copied().zip(signatures.iter().map(Vec::as_slice)).collect();
        let bytes = writer.finish(&pairs).unwrap();
        let verified = checked_verify(&case.policy, &bytes, honest).unwrap();
        prop_assert!(verified.payload() == case.payload, "payload");
        prop_assert!(verified.signed_bytes() == prefix, "signed bytes");
        prop_assert_eq!(verified.unchecked_signers(), signers.len() - case.policy.required().len());
    }

    #[test]
    fn prop_any_change_to_the_signed_bytes_is_refused(
        case in cases(), offset in any::<Index>(), xor in 1..=u8::MAX,
    ) {
        let mut bytes = case.raw(&case.signatures());
        let prefix_len = case.raw(&[]).len();
        bytes[offset.index(prefix_len)] ^= xor;
        prop_assert!(checked_verify(&case.policy, &bytes, honest).is_err());
    }

    #[test]
    fn prop_signature_bytes_are_checked_only_for_required_signers(
        case in cases(), which in any::<Index>(), offset in any::<Index>(), xor in 1..=u8::MAX,
    ) {
        let mut signatures = case.signatures();
        let i = which.index(signatures.len());
        let byte = offset.index(signatures[i].len());
        signatures[i][byte] ^= xor;
        let bytes = case.raw(&signatures);
        let result = checked_verify(&case.policy, &bytes, honest);
        if let Some(required) = case.required_index(i) {
            prop_assert_eq!(result.unwrap_err(), VerifyError::BadSignature { required });
        } else {
            prop_assert!(result.unwrap().payload() == case.payload, "unchecked signature");
        }
    }

    #[test]
    fn prop_stripped_swapped_duplicated_reordered_are_refused((case, edit) in edits()) {
        let (bytes, expected) = edited_envelope(&case, edit);
        let mut calls = 0;
        let result = checked_verify(&case.policy, &bytes, |s, signed, sig| {
            calls += 1;
            honest(s, signed, sig)
        });
        let expected_calls = match expected {
            Some(VerifyError::BadSignature { required }) => required + 1,
            None => case.policy.required().len(),
            _ => 0,
        };
        prop_assert_eq!(calls, expected_calls);
        prop_assert_eq!(result.err(), expected);
    }

    #[test]
    fn prop_downgrades_are_refused(
        case in cases(), which in any::<Index>(), version in prop_oneof![Just(0u8), 2..=u8::MAX],
    ) {
        let required = which.index(case.policy.required().len());
        let old = case.policy.required()[required];
        let key = *old.key().as_bytes();
        let mut entries = case.entries.clone();
        let replacement = [0x0101, 0x0201, 0x0301, 0x1001, 0x1002, 0x1003]
            .into_iter().find(|&id| !entries.contains(&(id, key))).unwrap();
        let index = entries.binary_search(&(old.algorithm().id(), key)).unwrap();
        entries[index] = (replacement, key);
        entries.sort_unstable();
        let signatures = stand_ins(case.label(), &entries, &case.payload);
        let changed = raw_envelope(case.label(), &entries, &case.payload, &raw_pairs(&signatures));
        let mut wrong_version = case.raw(&case.signatures());
        wrong_version[8] = version;
        for (bytes, expected) in [
            (changed, VerifyError::MissingRequired { required }),
            (wrong_version, VerifyError::UnsupportedVersion(version)),
        ] {
            let mut calls = 0;
            let result = checked_verify(&case.policy, &bytes, |s, signed, sig| {
                calls += 1;
                honest(s, signed, sig)
            });
            prop_assert_eq!(result.unwrap_err(), expected);
            prop_assert_eq!(calls, 0);
        }
    }

    #[test]
    fn prop_arbitrary_bytes_never_verify(
        bytes in prop::collection::vec(any::<u8>(), 0..=300),
        tail in prop::collection::vec(any::<u8>(), 0..=300),
    ) {
        // No generated input can fit B's signature, even with a permissive checker.
        let pinned = policy(&[B]);
        let mut headed = MAGIC.to_vec();
        headed.push(1);
        headed.extend(tail);
        for input in [bytes, headed] {
            refusal_before_check(&pinned, &input);
        }
    }
}

#[test]
fn every_byte_of_v2s_signed_part_is_covered() {
    let pinned = policy(&[A, B]);
    let expected = v2();
    let check = vector_checker(&expected[..96]);
    let mut bytes = raw_v2();
    assert!(bytes == expected);
    for offset in 0..96 {
        for xor in 1..=u8::MAX {
            bytes[offset] ^= xor;
            assert!(
                checked_verify(&pinned, &bytes, &check).is_err(),
                "offset {offset}, xor {xor}"
            );
            bytes[offset] ^= xor;
        }
    }
}

#[test]
fn largest_envelope_round_trips() {
    use Algorithm::*;
    let algorithms = [
        SlhDsa256fSha2,
        SlhDsa256fShake,
        SlhDsa192fSha2,
        SlhDsa192fShake,
        SlhDsa256sSha2,
        SlhDsa256sShake,
        SlhDsa128fSha2,
        SlhDsa128fShake,
    ];
    let signers: Vec<_> = algorithms
        .into_iter()
        .zip(1..=8)
        .map(|(a, byte)| Signer::new(a, KeyId::new([byte; 32])))
        .collect();
    let context = Context::new(&"a".repeat(64)).unwrap();
    let pinned = Policy::new(context, &signers).unwrap();
    let payload = vec![0x5a; MAX_PAYLOAD_BYTES];
    let writer = Unsigned::new(pinned.context(), &signers, &payload).unwrap();
    assert_eq!(writer.signed_bytes().len(), 1_048_927);
    let signatures: Vec<_> = pinned
        .required()
        .iter()
        .map(|s| vec![s.key().as_bytes()[0]; s.algorithm().signature_len()])
        .collect();
    let pairs: Vec<_> = pinned
        .required()
        .iter()
        .copied()
        .zip(signatures.iter().map(Vec::as_slice))
        .collect();
    let bytes = writer.finish(&pairs).unwrap();
    assert_eq!(bytes.len(), 1_313_759);
    let mut calls = 0;
    let verified = checked_verify(&pinned, &bytes, |s, signed, sig| {
        calls += 1;
        if signed.len() == 1_048_927
            && sig.len() == s.algorithm().signature_len()
            && sig.iter().all(|&byte| byte == s.key().as_bytes()[0])
        {
            Valid
        } else {
            Invalid
        }
    })
    .unwrap();
    assert_eq!(calls, 8);
    assert!(verified.payload() == payload);
    assert_eq!(verified.signed_bytes().len(), 1_048_927);
    assert_eq!(verified.unchecked_signers(), 0);

    let entries: Vec<_> = pinned
        .required()
        .iter()
        .map(|s| (s.algorithm().id(), *s.key().as_bytes()))
        .collect();
    let mut trailing = raw_envelope(
        pinned.context().as_str().as_bytes(),
        &entries,
        &payload,
        &raw_pairs(&signatures),
    );
    assert!(trailing == bytes);
    trailing.push(0);
    assert_eq!(
        refusal_before_check(&pinned, &trailing),
        VerifyError::TrailingBytes
    );
}

#[test]
fn errors_carry_numbers_only() {
    use BuildError::*;
    for error in [
        ContextEmpty,
        ContextTooLong,
        ContextCharacter,
        NoSigners,
        TooManySigners(9),
        DuplicateSigner,
        EmptyPayload,
        PayloadTooLarge,
        UnexpectedSignature { index: 0 },
        UnexpectedSignature { index: 1 },
        MissingSignature { index: 0 },
        MissingSignature { index: 1 },
        SignatureLength {
            index: 0,
            expected: 64,
            got: 0,
        },
        SignatureLength {
            index: 0,
            expected: 64,
            got: 63,
        },
        SignatureLength {
            index: 0,
            expected: 64,
            got: 65,
        },
    ] {
        assert_message(&error);
    }
    // checked_verify also checks every value actually encountered in the tests.
    for error in [
        VerifyError::TooLarge,
        VerifyError::Truncated,
        VerifyError::BadMagic,
        VerifyError::UnsupportedVersion(255),
        VerifyError::BadContext,
        VerifyError::WrongContext,
        VerifyError::NoSigners,
        VerifyError::TooManySigners(255),
        VerifyError::UnknownAlgorithm(u16::MAX),
        VerifyError::DuplicateSigner { index: 7 },
        VerifyError::SignersNotSorted { index: 7 },
        VerifyError::EmptyPayload,
        VerifyError::PayloadTooLarge,
        VerifyError::SignatureTooLarge { index: 7 },
        VerifyError::SignatureLength {
            index: 7,
            expected: 49_856,
            got: 65_536,
        },
        VerifyError::TrailingBytes,
        VerifyError::MissingRequired { required: 7 },
        VerifyError::BadSignature { required: 7 },
        VerifyError::CannotCheck { required: 7 },
    ] {
        assert_message(&error);
    }

    let pinned = policy(&[A]);
    let other = Context::new("zz-canary/v9").unwrap();
    let writer = Unsigned::new(&other, &[A], b"hi").unwrap();
    let signature = stand_in(A, writer.signed_bytes());
    let bytes = writer.finish(&[(A, &signature)]).unwrap();
    let error = refusal_before_check(&pinned, &bytes);
    assert_eq!(error, VerifyError::WrongContext);
    assert!(!error.to_string().contains("canary"));
    assert!(!format!("{error:?}").contains("canary"));

    let writer = Unsigned::new(pinned.context(), &[A], b"zz-canary").unwrap();
    let unsigned_debug = format!("{writer:?}");
    let signature = stand_in(A, writer.signed_bytes());
    let bytes = writer.finish(&[(A, &signature)]).unwrap();
    let verified = checked_verify(&pinned, &bytes, honest).unwrap();
    for debug in [unsigned_debug, format!("{verified:?}")] {
        for needle in ["canary", "63616e617279", "99, 97, 110, 97, 114, 121"] {
            assert!(!debug.contains(needle));
        }
    }
}
