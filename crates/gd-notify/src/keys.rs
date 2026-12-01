//! Guard Dog's own Nostr key pair and validated notification recipients.

use crate::encoding::{hex_encode, npub_decode};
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
    #[cfg(any(target_os = "linux", feature = "test-support"))]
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

    pub(crate) fn signing_key(&self) -> &SigningKey {
        &self.signing
    }

    /// The secret as hex, for the key file only.
    #[cfg(target_os = "linux")]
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
