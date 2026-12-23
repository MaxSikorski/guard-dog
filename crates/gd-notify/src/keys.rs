//! Guard Dog's own Nostr key pair and validated notification recipients.

use crate::encoding::{hex_encode, npub_decode};
use crate::keyfile::format::{self, KeyAlgorithm};
use crate::{Entropy, NotifyError};
use k256::schnorr::{SigningKey, VerifyingKey};
use std::fmt;
use zeroize::Zeroizing;

/// A BIP-340 key pair. The secret never leaves this type except to be written
/// to the 0600 key file, and `Debug` shows nothing.
///
/// Production code gets the sender key only from the key store.
///
/// ```compile_fail,E0624
/// let _ = gd_notify::Keys::generate(&mut gd_notify::OsEntropy);
/// ```
///
/// ```compile_fail,E0624
/// let _ = gd_notify::Keys::from_secret_hex(&"01".repeat(32));
/// ```
pub struct Keys {
    signing: SigningKey,
}

/// Guard Dog's sender key, obtained from [`crate::keyfile::load_or_create`].
///
/// ```compile_fail,E0423
/// use gd_notify::{OsEntropy, SenderKey, test_support};
/// let keys = test_support::keys_generate(&mut OsEntropy).unwrap();
/// let _ = SenderKey(keys);
/// ```
pub struct SenderKey(Keys);

impl SenderKey {
    /// The sender's public key as 64 lowercase hex characters.
    pub fn public_hex(&self) -> Result<String, NotifyError> {
        self.0.public_hex()
    }

    /// The public key's fingerprint as 64 lowercase hex characters.
    pub fn fingerprint_hex(&self) -> Result<String, NotifyError> {
        self.0.fingerprint_hex()
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn new(keys: Keys) -> Self {
        Self(keys)
    }

    pub(crate) fn keys(&self) -> &Keys {
        &self.0
    }
}

impl fmt::Debug for SenderKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SenderKey(<redacted>)")
    }
}

/// The recipient's x-only public key, read from a lowercase NIP-19 `npub`.
pub struct Recipient([u8; 32]);

impl Recipient {
    /// Reads a valid secp256k1 public key from lowercase `npub` text.
    pub fn from_npub(text: &str) -> Result<Recipient, NotifyError> {
        let bytes = npub_decode(text)?;
        VerifyingKey::from_slice(&bytes)
            .map_err(|_| NotifyError::Invalid("recipient is not a valid public key"))?;
        Ok(Self(bytes))
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Recipient(npub)")
    }
}

impl Keys {
    /// A fresh key pair from `entropy` (the OS generator in production).
    pub(crate) fn generate(entropy: &mut dyn Entropy) -> Result<Keys, NotifyError> {
        for _ in 0..16 {
            let mut bytes = Zeroizing::new([0u8; 32]);
            entropy.fill(bytes.as_mut_slice())?;
            if let Ok(signing) = SigningKey::from_slice(bytes.as_slice()) {
                return Ok(Keys { signing });
            }
        }
        Err(NotifyError::Entropy)
    }

    /// From 64 lowercase hex characters. Zero and out-of-range values are refused.
    #[cfg(any(feature = "test-support", all(test, target_os = "linux")))]
    pub(crate) fn from_secret_hex(text: &str) -> Result<Keys, NotifyError> {
        let bad = NotifyError::Invalid("not a valid secret key");
        let bytes = crate::encoding::hex32_secret(text).map_err(|_| bad)?;
        Keys::from_secret_bytes(&bytes)
    }

    /// From the 32 secret bytes, already decoded once. Zero and out-of-range
    /// values are refused.
    #[cfg(any(target_os = "linux", feature = "test-support", test))]
    pub(crate) fn from_secret_bytes(bytes: &[u8; 32]) -> Result<Keys, NotifyError> {
        let signing = SigningKey::from_slice(bytes.as_slice())
            .map_err(|_| NotifyError::Invalid("not a valid secret key"))?;
        Ok(Keys { signing })
    }

    /// The x-only public key (32 bytes).
    pub fn public_x(&self) -> Result<[u8; 32], NotifyError> {
        let bytes = self.signing.verifying_key().to_bytes();
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| NotifyError::Crypto("internal length error"))
    }

    /// The public key as 64 lowercase hex characters.
    pub fn public_hex(&self) -> Result<String, NotifyError> {
        Ok(hex_encode(&self.public_x()?))
    }

    /// The public key's fingerprint as 64 lowercase hex characters.
    pub fn fingerprint_hex(&self) -> Result<String, NotifyError> {
        Ok(hex_encode(&format::fingerprint(
            KeyAlgorithm::Secp256k1Bip340,
            &self.public_x()?,
        )))
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn from_key_file(parsed: &format::Parsed) -> Result<Keys, NotifyError> {
        let invalid = NotifyError::KeyFile(format::KEY_NOT_VALID);
        let keys = Self::from_secret_bytes(&parsed.secret).map_err(|_| invalid)?;
        if let format::Form::V2 {
            algorithm,
            fingerprint,
            ..
        } = parsed.form
        {
            let actual = match algorithm {
                KeyAlgorithm::Secp256k1Bip340 => {
                    format::fingerprint(algorithm, &keys.public_x().map_err(|_| invalid)?)
                }
            };
            if actual != fingerprint {
                return Err(NotifyError::KeyFile(format::KEY_FINGERPRINT));
            }
        }
        Ok(keys)
    }

    /// Return only text that reads back as the same sender and creation time.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn key_file_text(&self, created: u64) -> Result<Zeroizing<String>, NotifyError> {
        self.checked_key_file_text(created, &self.secret_hex())
    }

    // A BIP-340 signer can normalize the secret to give an even-Y public key.
    // An upgrade must preserve the original version 1 bytes in either case.
    #[cfg(target_os = "linux")]
    pub(crate) fn upgraded_key_file_text(
        &self,
        original: &[u8; 32],
    ) -> Result<Zeroizing<String>, NotifyError> {
        self.checked_key_file_text(0, &Zeroizing::new(hex_encode(original)))
    }

    #[cfg(any(target_os = "linux", test))]
    fn checked_key_file_text(
        &self,
        created: u64,
        secret_hex: &str,
    ) -> Result<Zeroizing<String>, NotifyError> {
        let failed = NotifyError::KeyFile("cannot create the key file");
        let algorithm = KeyAlgorithm::Secp256k1Bip340;
        let public = self.public_x().map_err(|_| failed)?;
        let fingerprint = format::fingerprint(algorithm, &public);
        let text =
            format::render_v2(algorithm, created, &fingerprint, secret_hex).map_err(|_| failed)?;
        let parsed = format::parse(text.as_bytes()).map_err(|_| failed)?;
        let loaded = Self::from_key_file(&parsed).map_err(|_| failed)?;
        let expected = format::Form::V2 {
            algorithm,
            created,
            fingerprint,
        };
        if parsed.form != expected || loaded.public_x().map_err(|_| failed)? != public {
            return Err(failed);
        }
        Ok(text)
    }

    pub(crate) fn signing_key(&self) -> &SigningKey {
        &self.signing
    }

    /// The secret as hex, for the key file only.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn secret_hex(&self) -> Zeroizing<String> {
        let bytes = Zeroizing::new(self.signing.to_bytes());
        Zeroizing::new(hex_encode(bytes.as_slice()))
    }
}

impl fmt::Debug for Keys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Keys(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::{Keys, SenderKey};
    use crate::keyfile::format::{
        self, Form, KEY_FINGERPRINT, KEY_NOT_VALID, KeyAlgorithm, vectors::*,
    };
    use crate::{Entropy, NotifyError, encoding};
    use sha2::{Digest, Sha256};
    use zeroize::Zeroizing;

    fn load(bytes: &[u8]) -> Result<Keys, NotifyError> {
        Keys::from_key_file(&format::parse(bytes)?)
    }

    fn checked<T>(i: usize, result: Result<T, NotifyError>) -> T {
        result.unwrap_or_else(|_| panic!("case {i}"))
    }

    fn check_identity(key: &Keys, i: usize) {
        assert!(key.public_hex().as_deref() == Ok(PUBLIC_1F), "case {i}");
        assert!(key.fingerprint_hex().as_deref() == Ok(FP_1F), "case {i}");
    }

    // Keep partial blocks so four successive draws consume one SHA-256 block.
    struct Counter {
        seed: &'static [u8],
        next: u64,
        block: [u8; 32],
        offset: usize,
    }

    impl Counter {
        fn new(seed: &'static [u8]) -> Self {
            Self {
                seed,
                next: 0,
                block: [0; 32],
                offset: 32,
            }
        }

        fn draw(&mut self, limit: usize) -> usize {
            let mut bytes = [0; 8];
            self.fill(&mut bytes).unwrap();
            (u64::from_be_bytes(bytes) % limit as u64) as usize
        }
    }

    impl Entropy for Counter {
        fn fill(&mut self, buf: &mut [u8]) -> Result<(), NotifyError> {
            for byte in buf {
                if self.offset == self.block.len() {
                    self.block = Sha256::new()
                        .chain_update(self.seed)
                        .chain_update(self.next.to_be_bytes())
                        .finalize()
                        .into();
                    self.next += 1;
                    self.offset = 0;
                }
                *byte = self.block[self.offset];
                self.offset += 1;
            }
            Ok(())
        }
    }

    #[test]
    fn a_key_loads_from_both_forms_and_is_written_only_as_version_2() {
        let key = checked(0, load(SECRET_1F.as_bytes()));
        check_identity(&key, 0);
        for (i, (created, expected)) in [(0, V2_1F_0), (1_795_000_000, V2_1F_T)]
            .into_iter()
            .enumerate()
        {
            let text = checked(i, key.key_file_text(created));
            assert!(text.as_str() == expected, "case {i}");
            check_identity(&checked(i, load(text.as_bytes())), i);
        }
        assert!(
            matches!(
                key.key_file_text(1_000_000_000_000),
                Err(NotifyError::KeyFile("cannot create the key file"))
            ),
            "case 2"
        );
        for (i, (secret, expected)) in [(SECRET_03, FP_03), (SECRET_1F, FP_1F), (SECRET_11, FP_11)]
            .into_iter()
            .enumerate()
        {
            let secret = checked(i, encoding::hex32_secret(secret));
            let key = checked(i, Keys::from_secret_bytes(&secret));
            assert!(key.fingerprint_hex().as_deref() == Ok(expected), "case {i}");
            assert!(
                SenderKey(key).fingerprint_hex().as_deref() == Ok(expected),
                "case {i}"
            );
        }

        let mut stream = Counter::new(b"pq06a-keys");
        for i in 0..64 {
            let key = checked(i, Keys::generate(&mut stream));
            let time = [0, 1, 1_795_000_000, 999_999_999_999][i % 4];
            let text = checked(i, key.key_file_text(time));
            let parsed = checked(i, format::parse(text.as_bytes()));
            let Form::V2 {
                algorithm,
                created,
                fingerprint,
            } = parsed.form
            else {
                panic!("case {i}");
            };
            assert!(
                algorithm == KeyAlgorithm::Secp256k1Bip340 && created == time,
                "case {i}"
            );
            let loaded = checked(i, Keys::from_key_file(&parsed));
            assert!(
                checked(i, loaded.public_x()) == checked(i, key.public_x()),
                "case {i}"
            );
            let hex = Zeroizing::new(encoding::hex_encode(parsed.secret.as_slice()));
            let rendered = checked(i, format::render_v2(algorithm, created, &fingerprint, &hex));
            assert!(rendered == text, "case {i}");
        }
    }

    #[test]
    fn a_fingerprint_or_secret_that_does_not_match_is_refused() {
        for (i, text) in [
            V2_1F_0.replace(FP_1F, FP_11),
            V2_1F_0.replace(SECRET_1F, SECRET_11),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                matches!(
                    load(text.as_bytes()),
                    Err(NotifyError::KeyFile(KEY_FINGERPRINT))
                ),
                "case {i}"
            );
        }
        for (i, invalid) in ["00".repeat(32), "ff".repeat(32)].into_iter().enumerate() {
            let v2 = V2_1F_0.replace(SECRET_1F, &invalid);
            for text in [invalid, v2] {
                assert!(
                    matches!(
                        load(text.as_bytes()),
                        Err(NotifyError::KeyFile(KEY_NOT_VALID))
                    ),
                    "case {i}"
                );
            }
        }
    }

    #[test]
    fn every_truncation_and_single_byte_change_is_refused_or_keeps_the_same_key() {
        let bytes = V2_1F_T.as_bytes();
        assert!(bytes.len() == 230, "case 0");
        let mut deletions = 0;
        let mut substitutions = 0;
        let mut mismatches = 0;
        for (i, &original) in bytes.iter().enumerate() {
            assert!(load(&bytes[..i]).is_err(), "byte {i}");
            let time_digit = (61..=70).contains(&i);
            let mut shorter = bytes.to_vec();
            shorter.remove(i);
            let result = load(&shorter);
            assert!(result.is_ok() == time_digit, "byte {i}");
            if let Ok(key) = result {
                check_identity(&key, i);
                deletions += 1;
            }

            let mut changed = bytes.to_vec();
            for replacement in 0..=u8::MAX {
                if replacement == original {
                    continue;
                }
                changed[i] = replacement;
                let result = load(&changed);
                let valid_time =
                    time_digit && replacement.is_ascii_digit() && !(i == 61 && replacement == b'0');
                assert!(result.is_ok() == valid_time, "byte {i}");
                match result {
                    Ok(key) => {
                        check_identity(&key, i);
                        substitutions += 1;
                    }
                    Err(NotifyError::KeyFile(KEY_FINGERPRINT)) => mismatches += 1,
                    Err(_) => {}
                }
            }
        }
        assert!(deletions == 10, "case 1");
        assert!(substitutions == 89, "case 2");
        assert!(mismatches == 1_920, "case 3");
    }

    fn edit(bytes: &mut Vec<u8>, kind: usize, stream: &mut Counter) {
        match kind {
            0 => bytes.insert(stream.draw(bytes.len() + 1), stream.draw(256) as u8),
            1 => {
                let start = stream.draw(bytes.len());
                for byte in bytes[start..].iter_mut().take(2 + stream.draw(7)) {
                    *byte = stream.draw(256) as u8;
                }
            }
            2 | 3 => {
                let mut lines: Vec<_> = bytes.split_inclusive(|&b| b == b'\n').collect();
                let i = stream.draw(lines.len());
                if kind == 2 {
                    lines.insert(i + 1, lines[i]);
                } else if lines.len() > 1 {
                    let j = (i + 1 + stream.draw(lines.len() - 1)) % lines.len();
                    lines.swap(i, j);
                }
                *bytes = lines.concat();
            }
            4 => {
                for _ in 0..1 + stream.draw(4) {
                    bytes.push(stream.draw(256) as u8);
                }
            }
            5 => {
                const PREFIX: &[u8] = b"algorithm: ";
                const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-";
                let Some(pos) = bytes.windows(PREFIX.len()).position(|w| w == PREFIX) else {
                    return;
                };
                let start = pos + PREFIX.len();
                let Some(len) = bytes[start..].iter().position(|&b| b == b'\n') else {
                    return;
                };
                let id = (0..1 + stream.draw(24)).map(|_| ALPHABET[stream.draw(ALPHABET.len())]);
                bytes.splice(start..start + len, id);
            }
            _ => unreachable!(),
        }
    }

    #[test]
    fn seeded_edits_never_load_a_different_key() {
        assert!(load(V2_1F_T.as_bytes()).is_ok(), "case 0");
        let mut stream = Counter::new(b"pq06a");
        let mut counts = [0; 6];
        let mut refused = 0;
        for i in 0..2_000 {
            let mut bytes = V2_1F_T.as_bytes().to_vec();
            for _ in 0..1 + stream.draw(3) {
                let kind = stream.draw(counts.len());
                counts[kind] += 1;
                edit(&mut bytes, kind, &mut stream);
            }
            match load(&bytes) {
                Ok(key) => check_identity(&key, i),
                Err(_) => refused += 1,
            }
        }
        assert!(refused >= 1_900, "case 2000");
        for (i, count) in counts.into_iter().enumerate() {
            assert!(count >= 100, "case {i}");
        }
    }
}
