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

use gd_core::signed::{
    Algorithm, BuildError, Context, FORMAT_VERSION, KEY_ID_BYTES, KeyId, MAGIC, MAX_CONTEXT_BYTES,
    MAX_ENVELOPE_BYTES, MAX_PAYLOAD_BYTES, MAX_SIGNATURE_BYTES, MAX_SIGNERS, Policy, Signer,
    Unsigned,
};
use proptest::prelude::*;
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
