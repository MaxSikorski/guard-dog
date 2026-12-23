//! The two text forms of Guard Dog's sender key. No filesystem access.

use super::refuse;
use crate::NotifyError;
use crate::encoding::{hex_encode, hex32, hex32_secret};
use gd_core::signed::Algorithm;
use sha2::{Digest, Sha256};
use std::fmt;
use std::str::from_utf8;
use zeroize::Zeroizing;

pub(crate) const MAX_KEY_FILE_BYTES: usize = 16_384;
pub(crate) const READ_BUF_BYTES: usize = MAX_KEY_FILE_BYTES + 1;
pub(crate) const MAX_CREATED: u64 = 999_999_999_999;

const PREFIX: &str = "guard-dog-notify-key ";
const VERSION: &str = "v2";
const ALGORITHM: &str = "algorithm: ";
const CREATED: &str = "created: ";
const FINGERPRINT: &str = "fingerprint: ";
const HASH: &str = "sha256:";
const SECRET: &str = "secret: ";

pub(crate) const NOT_A_KEY: &str = "the key file does not hold a key";
pub(crate) const KEY_TOO_LARGE: &str =
    "the key file is too large to be a Guard Dog key file; it was left untouched";
pub(crate) const KEY_UNKNOWN_VERSION: &str = "the key file's version is not one this Guard Dog can read (it may come from a newer Guard Dog); it was left untouched";
pub(crate) const KEY_UNKNOWN_ALGORITHM: &str = "the key file names an algorithm this Guard Dog does not know (it may come from a newer Guard Dog); it was left untouched";
pub(crate) const KEY_DAMAGED: &str = "the key file is damaged or incomplete; it was left untouched";
pub(crate) const KEY_FINGERPRINT: &str = "the key file's fingerprint does not match its key, so the file is damaged; it was left untouched";
pub(crate) const KEY_NOT_VALID: &str = "the key file does not hold a valid key";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyAlgorithm {
    Secp256k1Bip340,
}

impl KeyAlgorithm {
    pub(crate) const fn signed(self) -> Algorithm {
        match self {
            Self::Secp256k1Bip340 => Algorithm::Secp256k1Bip340,
        }
    }

    pub(crate) const fn id(self) -> &'static str {
        self.signed().name()
    }

    // Only the key file's own list can admit a scheme the envelope knows.
    pub(crate) fn from_id(id: &[u8]) -> Option<Self> {
        [Self::Secp256k1Bip340]
            .into_iter()
            .find(|algorithm| algorithm.id().as_bytes() == id)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    V1,
    V2 {
        algorithm: KeyAlgorithm,
        created: u64,
        fingerprint: [u8; 32],
    },
}

pub(crate) struct Parsed {
    pub(crate) secret: Zeroizing<[u8; 32]>,
    pub(crate) form: Form,
}

impl fmt::Debug for Parsed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyFile(<redacted>)")
    }
}

fn decode_secret(bytes: &[u8], reason: &'static str) -> Result<Zeroizing<[u8; 32]>, NotifyError> {
    let text = from_utf8(bytes).map_err(|_| refuse(reason))?;
    hex32_secret(text).map_err(|_| refuse(reason))
}

fn parse_created(bytes: &[u8]) -> Option<u64> {
    if (bytes.starts_with(b"0") && bytes.len() > 1) || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    from_utf8(bytes)
        .ok()?
        .parse()
        .ok()
        .filter(|&t| t <= MAX_CREATED)
}

/// Check the text one field at a time. A newer version or algorithm must
/// still be identified even if we cannot decode anything that follows it.
pub(crate) fn parse(bytes: &[u8]) -> Result<Parsed, NotifyError> {
    if bytes.is_empty() {
        return Err(refuse(NOT_A_KEY));
    }
    if bytes.len() > MAX_KEY_FILE_BYTES {
        return Err(refuse(KEY_TOO_LARGE));
    }
    let Some(versioned) = bytes.strip_prefix(PREFIX.as_bytes()) else {
        let hex = bytes.strip_suffix(b"\n").unwrap_or(bytes);
        return Ok(Parsed {
            secret: decode_secret(hex, NOT_A_KEY)?,
            form: Form::V1,
        });
    };

    let damaged = refuse(KEY_DAMAGED);
    if !versioned.contains(&b'\n') {
        return Err(damaged);
    }
    let mut lines = versioned.split(|&b| b == b'\n');
    if lines.next() != Some(VERSION.as_bytes()) {
        return Err(refuse(KEY_UNKNOWN_VERSION));
    }
    let mut field = |prefix: &str| {
        lines
            .next()
            .and_then(|line| line.strip_prefix(prefix.as_bytes()))
            .ok_or(damaged)
    };
    let algorithm =
        KeyAlgorithm::from_id(field(ALGORITHM)?).ok_or(refuse(KEY_UNKNOWN_ALGORITHM))?;
    let created = parse_created(field(CREATED)?).ok_or(damaged)?;
    let hex = field(FINGERPRINT)?
        .strip_prefix(HASH.as_bytes())
        .ok_or(refuse(KEY_UNKNOWN_ALGORITHM))?;
    if hex.len() != 64 {
        return Err(damaged);
    }
    let fingerprint = hex32(from_utf8(hex).map_err(|_| damaged)?).map_err(|_| damaged)?;
    let secret = decode_secret(field(SECRET)?, KEY_DAMAGED)?;
    // Splitting after the final LF must leave exactly one empty part.
    if lines.next() != Some(b"") || lines.next().is_some() {
        return Err(damaged);
    }
    Ok(Parsed {
        secret,
        form: Form::V2 {
            algorithm,
            created,
            fingerprint,
        },
    })
}

/// The signed envelope's recommended key id, including the algorithm number.
pub(crate) fn fingerprint(algorithm: KeyAlgorithm, public_key: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(algorithm.signed().id().to_be_bytes())
        .chain_update(public_key)
        .finalize()
        .into()
}

pub(crate) fn render_v2(
    algorithm: KeyAlgorithm,
    created: u64,
    fingerprint: &[u8; 32],
    secret_hex: &str,
) -> Result<Zeroizing<String>, NotifyError> {
    if created > MAX_CREATED || hex32_secret(secret_hex).is_err() {
        return Err(refuse(KEY_DAMAGED));
    }
    // Reserve all 220 fixed bytes and up to 12 time digits before appending
    // anything. Reallocation could leave the secret in an unwiped buffer.
    let mut text = Zeroizing::new(String::with_capacity(232));
    text.push_str(PREFIX);
    text.push_str(VERSION);
    text.push('\n');
    text.push_str(ALGORITHM);
    text.push_str(algorithm.id());
    text.push('\n');
    text.push_str(CREATED);
    text.push_str(&created.to_string());
    text.push('\n');
    text.push_str(FINGERPRINT);
    text.push_str(HASH);
    text.push_str(&hex_encode(fingerprint));
    text.push('\n');
    text.push_str(SECRET);
    text.push_str(secret_hex);
    text.push('\n');
    Ok(text)
}

#[cfg(test)]
pub(crate) mod vectors {
    // Independent fixtures. The 03 public key is from BIP-340 test vector 0.
    pub(crate) const SECRET_03: &str =
        "0000000000000000000000000000000000000000000000000000000000000003";
    pub(crate) const SECRET_1F: &str =
        "1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f";
    pub(crate) const SECRET_11: &str =
        "1111111111111111111111111111111111111111111111111111111111111111";
    pub(crate) const PUBLIC_03: &str =
        "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
    pub(crate) const PUBLIC_1F: &str =
        "505f234a81fe3af88625ebda259dbaec44c72b181e2f64735f8b8ec8d7cf7377";
    pub(crate) const PUBLIC_11: &str =
        "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";
    pub(crate) const FP_03: &str =
        "5d7c2467b25529cccc485b249d98ecdff887fad8476ed0d30f4e67fbbc896aae";
    pub(crate) const FP_1F: &str =
        "a1ad400e6948bee3bf50b6a7416909a853c91b1c73c1a153f748eeef190c7f52";
    pub(crate) const FP_11: &str =
        "2671ad9b019bcda14c2f81c823323285a082927428c7adb31e7b501d2b24831c";
    pub(crate) const V2_1F_0: &str = concat!(
        "guard-dog-notify-key v2\n",
        "algorithm: secp256k1-bip340\n",
        "created: 0\n",
        "fingerprint: sha256:a1ad400e6948bee3bf50b6a7416909a853c91b1c73c1a153f748eeef190c7f52\n",
        "secret: 1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f\n",
    );
    pub(crate) const V2_1F_T: &str = concat!(
        "guard-dog-notify-key v2\n",
        "algorithm: secp256k1-bip340\n",
        "created: 1795000000\n",
        "fingerprint: sha256:a1ad400e6948bee3bf50b6a7416909a853c91b1c73c1a153f748eeef190c7f52\n",
        "secret: 1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f\n",
    );
    pub(crate) const V2_11_0: &str = concat!(
        "guard-dog-notify-key v2\n",
        "algorithm: secp256k1-bip340\n",
        "created: 0\n",
        "fingerprint: sha256:2671ad9b019bcda14c2f81c823323285a082927428c7adb31e7b501d2b24831c\n",
        "secret: 1111111111111111111111111111111111111111111111111111111111111111\n",
    );
}

#[cfg(test)]
mod tests {
    use super::vectors::*;
    use super::*;

    fn refused(bytes: &[u8], reason: &'static str, index: usize) {
        assert!(
            parse(bytes).is_err_and(|error| error == NotifyError::KeyFile(reason)),
            "case {index}"
        );
    }

    #[test]
    fn version_2_has_exactly_one_form() {
        let algorithm = KeyAlgorithm::Secp256k1Bip340;
        let fp = hex32(FP_1F).unwrap();
        let secret = hex32_secret(SECRET_1F).unwrap();
        for (index, (created, file, len, digest)) in [
            (
                0,
                V2_1F_0.to_owned(),
                221,
                "20f106ae7329a64f25a30466e023f76818df6afcaf23fbb99c2c857a98a71669",
            ),
            (
                1_795_000_000,
                V2_1F_T.to_owned(),
                230,
                "90374e769e20ae2197e0cb2915146f2eda241db543d15fc188816850973696c0",
            ),
            (
                999_999_999_999,
                V2_1F_0.replace("created: 0", "created: 999999999999"),
                232,
                "949a5a2b2d6727a2b0a013b20a5c5ff5da00fb9f542bd3a911b881ab47db492f",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let form = Form::V2 {
                algorithm,
                created,
                fingerprint: fp,
            };
            assert!(
                parse(file.as_bytes()).is_ok_and(|p| p.form == form && p.secret == secret),
                "case {index}"
            );
            assert!(
                render_v2(algorithm, created, &fp, SECRET_1F).is_ok_and(|text| {
                    text.len() == len
                        && *text == file
                        && hex_encode(&Sha256::digest(text.as_bytes())) == digest
                }),
                "case {index}"
            );
        }
        assert!(
            hex_encode(&Sha256::digest(V2_11_0.as_bytes()))
                == "d9f0a9534aeb8e2a438d57bc0d5e2ca7e25e11188079dd98535d1beb3684a89a",
            "case 3"
        );
        for (index, (created, secret)) in [
            (1_000_000_000_000, SECRET_1F),
            (0, &SECRET_1F[..63]),
            (0, &SECRET_1F.to_uppercase()),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                render_v2(algorithm, created, &fp, secret)
                    .is_err_and(|error| error == NotifyError::KeyFile(KEY_DAMAGED)),
                "case {index}"
            );
        }
    }

    #[test]
    fn a_version_1_file_is_64_hex_and_at_most_one_newline() {
        let secret = hex32_secret(SECRET_1F).unwrap();
        for (index, file) in [SECRET_1F, &format!("{SECRET_1F}\n")]
            .into_iter()
            .enumerate()
        {
            assert!(
                parse(file.as_bytes()).is_ok_and(|p| p.form == Form::V1 && p.secret == secret),
                "case {index}"
            );
        }
        for (index, file) in [
            format!("{SECRET_1F}\n\n"),
            "1f".repeat(33),
            "1f".repeat(31),
            "zz".repeat(32),
            "1F".repeat(32),
            format!(" {SECRET_1F}"),
            format!("{SECRET_1F} "),
            format!("{SECRET_1F}\r\n"),
            "1f".repeat(1000),
            String::new(),
        ]
        .into_iter()
        .enumerate()
        {
            refused(file.as_bytes(), NOT_A_KEY, index);
        }
        refused(&[0xff; 64], NOT_A_KEY, 10);
    }

    #[test]
    fn an_unknown_version_is_refused_before_anything_else_is_read() {
        let (_, rest) = V2_1F_T.split_once('\n').unwrap();
        for (index, version) in ["v1", "v3", "v02", "v20", "V2", "v2 ", "v2\r", "v", "2", ""]
            .into_iter()
            .enumerate()
        {
            for tail in [rest, "garbage\n"] {
                let file = format!("guard-dog-notify-key {version}\n{tail}");
                refused(file.as_bytes(), KEY_UNKNOWN_VERSION, index);
            }
        }
        refused(b"guard-dog-notify-key v3", KEY_DAMAGED, 10);
        refused(b"guard-dog-notify-key v3\n\xff", KEY_UNKNOWN_VERSION, 11);
    }

    #[test]
    fn an_unknown_algorithm_is_refused() {
        let (_, rest) = V2_1F_T.split_once("secp256k1-bip340\n").unwrap();
        for (index, name) in [
            "ml-dsa-65",
            "secp256k1-bip340+ml-dsa-65",
            "secp256k1-bip341",
            "SECP256K1-BIP340",
            "secp256k1-bip340 ",
            "",
            "ed25519",
            "secp256k1-bip340\r",
        ]
        .into_iter()
        .enumerate()
        {
            for tail in [rest, "garbage\n"] {
                let file = format!("guard-dog-notify-key v2\nalgorithm: {name}\n{tail}");
                refused(file.as_bytes(), KEY_UNKNOWN_ALGORITHM, index);
            }
        }
        for (index, hash) in ["sha512:", "blake3:"].into_iter().enumerate() {
            let file = V2_1F_T.replace("sha256:", hash);
            refused(file.as_bytes(), KEY_UNKNOWN_ALGORITHM, index);
        }
    }

    #[test]
    fn damaged_and_oversized_files_are_refused() {
        const {
            assert!(
                MAX_KEY_FILE_BYTES == 16_384 && READ_BUF_BYTES == 16_385,
                "case 0"
            );
        }
        refused(&[b'1'; 16_385], KEY_TOO_LARGE, 1);
        let mut padded = V2_1F_T.as_bytes().to_vec();
        padded.resize(16_385, b'a');
        refused(&padded, KEY_TOO_LARGE, 2);
        refused(&[b'a'; 16_384], NOT_A_KEY, 3);

        let lines: Vec<_> = V2_1F_T.split_inclusive('\n').collect();
        let mut swapped = lines.clone();
        swapped.swap(3, 4);
        let mut damaged = vec![
            format!("{V2_1F_T}\n"),
            format!("{V2_1F_T}rotation: x\n"),
            format!("{V2_1F_T}\0"),
            V2_1F_T.trim_end().to_owned(),
            swapped.concat(),
            V2_1F_T.replace(lines[1], ""),
            V2_1F_T.replace("algorithm: ", "algorithm:"),
        ];
        for line in &lines[2..] {
            damaged.push(V2_1F_T.replace(line, &line.replace('\n', "\r\n")));
        }
        for line in &lines[..4] {
            damaged.push(V2_1F_T.replace(line, &format!("{line}\n")));
        }
        for time in ["01", "", "-1", "+1", "1e3", "1795000000 ", "1000000000000"] {
            damaged.push(V2_1F_T.replace("1795000000", time));
        }
        for field in [FP_1F, SECRET_1F] {
            damaged.push(V2_1F_T.replace(field, &field.replacen('f', "F", 1)));
            damaged.push(V2_1F_T.replace(field, &field[..63]));
            damaged.push(V2_1F_T.replace(field, &format!("{field}0")));
        }
        for (index, file) in damaged.iter().enumerate() {
            refused(file.as_bytes(), KEY_DAMAGED, index);
        }
    }

    #[test]
    fn key_file_refusals_are_fixed_text_and_debug_is_redacted() {
        for (index, file) in [SECRET_1F, V2_1F_0].into_iter().enumerate() {
            assert!(
                parse(file.as_bytes()).is_ok_and(|p| format!("{p:?}") == "KeyFile(<redacted>)"),
                "case {index}"
            );
        }
        for (index, (reason, expected)) in [
            (NOT_A_KEY, "the key file does not hold a key"),
            (KEY_TOO_LARGE, "the key file is too large to be a Guard Dog key file; it was left untouched"),
            (KEY_UNKNOWN_VERSION, "the key file's version is not one this Guard Dog can read (it may come from a newer Guard Dog); it was left untouched"),
            (KEY_UNKNOWN_ALGORITHM, "the key file names an algorithm this Guard Dog does not know (it may come from a newer Guard Dog); it was left untouched"),
            (KEY_DAMAGED, "the key file is damaged or incomplete; it was left untouched"),
            (KEY_FINGERPRINT, "the key file's fingerprint does not match its key, so the file is damaged; it was left untouched"),
            (KEY_NOT_VALID, "the key file does not hold a valid key"),
        ].into_iter().enumerate() {
            let error = NotifyError::KeyFile(reason);
            assert!(error == NotifyError::KeyFile(expected), "case {index}");
            let shown = format!("{error} {error:?}");
            for marker in ["1f1f1f1f", &FP_03[..16], &FP_1F[..16], &FP_11[..16]] {
                assert!(!shown.contains(marker), "case {index}");
            }
        }
    }

    #[test]
    fn the_fingerprint_matches_vectors_computed_outside_this_code() {
        for (index, (public, expected)) in
            [(PUBLIC_03, FP_03), (PUBLIC_1F, FP_1F), (PUBLIC_11, FP_11)]
                .into_iter()
                .enumerate()
        {
            let bytes = hex32(public).unwrap();
            let fp = fingerprint(KeyAlgorithm::Secp256k1Bip340, &bytes);
            assert!(hex_encode(&fp) == expected, "case {index}");
        }
    }
}
