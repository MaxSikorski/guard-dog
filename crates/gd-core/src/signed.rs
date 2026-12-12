//! A shared binary envelope for signed Guard Dog formats.
//!
//! JSON permits several spellings of the same value, and parsers can disagree
//! about repeated keys. Here the signed bytes have one encoding. Verification
//! must use the exact prefix received, without rebuilding it from parsed fields.
//! The payload is opaque and may itself contain JSON.
//!
//! # Version 1
//!
//! All integers are fixed-width and big-endian. The fields in order are
//!
//! * `GDSIGNED` (8 bytes), then the version (1 byte).
//! * A one-byte length followed by 1 to 64 bytes naming the format and its
//!   version, such as `guard-dog/key-rotation/v1`. The first byte is a lowercase
//!   ASCII letter or digit. Later bytes may also be `.`, `/` or `-`.
//! * A one-byte count followed by 1 to 8 signers. Each has a two-byte algorithm
//!   id and a 32-byte key id. They are strictly increasing by algorithm id,
//!   then by key id bytes compared from left to right.
//! * A four-byte length followed by 1 to 1,048,576 payload bytes.
//! * In signer order, a four-byte length and the signature for each signer.
//!   Each algorithm has one exact signature length. There are no optional
//!   fields, padding or trailing bytes.
//!
//! Every signer signs the same prefix, from the magic through the last
//! payload byte. This binds the version, context and entire signer list.
//! Changing the format or adding, removing, replacing or moving a signer
//! invalidates the signatures.
//!
//! # What a check means
//!
//! The caller pins a [`Policy`] independently of the message. Every required
//! signature must verify with the public key pinned for that entry. Retrying
//! with a weaker policy defeats that protection. A valid check establishes
//! who signed which bytes for which format. For freshness or replay protection,
//! put a time or counter in the payload and check it after verification.
//!
//! The signature bytes themselves are outside the signed prefix. Extra
//! signers must be well formed but their signatures are unchecked. Use
//! [`signed_bytes()`](Unsigned::signed_bytes) to identify the envelope.
//! Never use a hash of the whole file for this, since changing an unchecked
//! signature would change the hash.
//!
//! This writer handles no secrets and performs no cryptography. The
//! post-quantum entries are identifiers only. Nothing in Guard Dog can make
//! or check those signatures yet. Nothing here has been audited.

use std::cmp::Ordering;
use std::fmt;

/// First eight bytes of every envelope.
pub const MAGIC: [u8; 8] = *b"GDSIGNED";
/// Version of the binary layout.
pub const FORMAT_VERSION: u8 = 1;
/// Size of a public key identifier.
pub const KEY_ID_BYTES: usize = 32;
/// Maximum byte length of a format label.
pub const MAX_CONTEXT_BYTES: usize = 64;
/// Maximum number of signers in a policy or envelope.
pub const MAX_SIGNERS: usize = 8;
/// Maximum payload size in bytes.
pub const MAX_PAYLOAD_BYTES: usize = 1_048_576;
/// Space allowed per signature, including room for future algorithms.
pub const MAX_SIGNATURE_BYTES: usize = 65_536;
/// Size ceiling with every field at its limit, including all length fields.
pub const MAX_ENVELOPE_BYTES: usize = MAGIC.len()
    + 1
    + 1
    + MAX_CONTEXT_BYTES
    + 1
    + MAX_SIGNERS * (2 + KEY_ID_BYTES)
    + 4
    + MAX_PAYLOAD_BYTES
    + MAX_SIGNERS * (4 + MAX_SIGNATURE_BYTES);

// Keep both directions of the id mapping, the names and the sizes in one table.
macro_rules! algorithms {
    ($( $(#[$doc:meta])* $variant:ident, $id:literal, $name:literal, $len:literal; )+) => {
        /// Signature schemes the envelope can name. A format's policy selects
        /// the ones it requires. Recognition alone says nothing about support.
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Algorithm {
            $( $(#[$doc])* $variant, )+
        }

        impl Algorithm {
            /// All known algorithms in ascending id order.
            pub const ALL: [Self; 18] = [$(Self::$variant),+];

            /// Two-byte id used on the wire.
            pub const fn id(self) -> u16 {
                match self {
                    $(Self::$variant => $id,)+
                }
            }

            /// Look up a wire id. Unknown ids have no fallback.
            pub const fn from_id(id: u16) -> Option<Self> {
                match id {
                    $($id => Some(Self::$variant),)+
                    _ => None,
                }
            }

            /// Stable name of this scheme.
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)+
                }
            }

            /// Exact signature size in bytes, excluding the length field.
            pub const fn signature_len(self) -> usize {
                match self {
                    $(Self::$variant => $len,)+
                }
            }
        }
    };
}

algorithms! {
    /// BIP-340 Schnorr over the 32-byte SHA-256 digest of the signed bytes.
    Secp256k1Bip340,  0x0101, "secp256k1-bip340",   64;
    /// P-384 ECDSA with SHA-384, encoded as r then s, each 48 bytes big-endian.
    P384EcdsaSha384,  0x0201, "p384-ecdsa-sha384",  96;
    /// RSASSA-PSS with a 4096-bit key, SHA-512, MGF1-SHA-512 and a 64-byte salt.
    Rsa4096PssSha512, 0x0301, "rsa4096-pss-sha512", 512;
    /// ML-DSA-44 (FIPS 204, pure mode, empty context).
    MlDsa44,          0x1001, "ml-dsa-44",           2420;
    /// ML-DSA-65 (FIPS 204, pure mode, empty context).
    MlDsa65,          0x1002, "ml-dsa-65",           3309;
    /// ML-DSA-87 (FIPS 204, pure mode, empty context).
    MlDsa87,          0x1003, "ml-dsa-87",           4627;
    /// SLH-DSA-SHA2-128s (FIPS 205, pure mode, empty context).
    SlhDsa128sSha2,   0x2001, "slh-dsa-sha2-128s",   7856;
    /// SLH-DSA-SHAKE-128s (FIPS 205, pure mode, empty context).
    SlhDsa128sShake,  0x2002, "slh-dsa-shake-128s",  7856;
    /// SLH-DSA-SHA2-128f (FIPS 205, pure mode, empty context).
    SlhDsa128fSha2,   0x2003, "slh-dsa-sha2-128f",   17_088;
    /// SLH-DSA-SHAKE-128f (FIPS 205, pure mode, empty context).
    SlhDsa128fShake,  0x2004, "slh-dsa-shake-128f",  17_088;
    /// SLH-DSA-SHA2-192s (FIPS 205, pure mode, empty context).
    SlhDsa192sSha2,   0x2005, "slh-dsa-sha2-192s",   16_224;
    /// SLH-DSA-SHAKE-192s (FIPS 205, pure mode, empty context).
    SlhDsa192sShake,  0x2006, "slh-dsa-shake-192s",  16_224;
    /// SLH-DSA-SHA2-192f (FIPS 205, pure mode, empty context).
    SlhDsa192fSha2,   0x2007, "slh-dsa-sha2-192f",   35_664;
    /// SLH-DSA-SHAKE-192f (FIPS 205, pure mode, empty context).
    SlhDsa192fShake,  0x2008, "slh-dsa-shake-192f",  35_664;
    /// SLH-DSA-SHA2-256s (FIPS 205, pure mode, empty context).
    SlhDsa256sSha2,   0x2009, "slh-dsa-sha2-256s",   29_792;
    /// SLH-DSA-SHAKE-256s (FIPS 205, pure mode, empty context).
    SlhDsa256sShake,  0x200a, "slh-dsa-shake-256s",  29_792;
    /// SLH-DSA-SHA2-256f (FIPS 205, pure mode, empty context).
    SlhDsa256fSha2,   0x200b, "slh-dsa-sha2-256f",   49_856;
    /// SLH-DSA-SHAKE-256f (FIPS 205, pure mode, empty context).
    SlhDsa256fShake,  0x200c, "slh-dsa-shake-256f",  49_856;
}

/// A label for a pinned public key. The recommended label is SHA-256 of
/// the two-byte big-endian algorithm id followed by the public key.
/// The caller supplies it. Guard Dog's core never computes it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct KeyId([u8; KEY_ID_BYTES]);

impl KeyId {
    /// Use the caller's fixed-width label.
    pub const fn new(bytes: [u8; KEY_ID_BYTES]) -> Self {
        Self(bytes)
    }

    /// The bytes as they appear in the signer list.
    pub fn as_bytes(&self) -> &[u8; KEY_ID_BYTES] {
        &self.0
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in &self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// One algorithm and public key id, ordered as a pair on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signer {
    algorithm: Algorithm,
    key: KeyId,
}

impl Signer {
    /// Pair a scheme with the id of the key to use for it.
    pub const fn new(algorithm: Algorithm, key: KeyId) -> Self {
        Self { algorithm, key }
    }

    /// The scheme for this signature.
    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The public key label for this signature.
    pub const fn key(&self) -> KeyId {
        self.key
    }
}

impl Ord for Signer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.algorithm.id(), self.key.as_bytes())
            .cmp(&(other.algorithm.id(), other.key.as_bytes()))
    }
}

impl PartialOrd for Signer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// A checked label naming a format and its version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Context(String);

impl Context {
    /// Accept 1 to 64 lowercase ASCII letters or digits, also allowing
    /// dots, slashes and hyphens after the first byte.
    pub fn new(label: &str) -> Result<Self, BuildError> {
        let mut bytes = label.bytes();
        let first = bytes.next().ok_or(BuildError::ContextEmpty)?;
        if label.len() > MAX_CONTEXT_BYTES {
            return Err(BuildError::ContextTooLong);
        }
        let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        if !plain(first) || !bytes.all(|b| plain(b) || matches!(b, b'.' | b'/' | b'-')) {
            return Err(BuildError::ContextCharacter);
        }
        Ok(Self(label.to_owned()))
    }

    /// The original label without any normalization.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

// Check the size before copying or sorting a caller's list.
fn canonical_signers(signers: &[Signer]) -> Result<Vec<Signer>, BuildError> {
    if signers.is_empty() {
        return Err(BuildError::NoSigners);
    }
    if signers.len() > MAX_SIGNERS {
        return Err(BuildError::TooManySigners(signers.len()));
    }
    let mut sorted = signers.to_vec();
    sorted.sort_unstable();
    if sorted.array_windows().any(|[a, b]| a == b) {
        return Err(BuildError::DuplicateSigner);
    }
    Ok(sorted)
}

/// The context and signers a verifier pins independently of any message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    context: Context,
    required: Vec<Signer>,
}

impl Policy {
    /// Require every listed signer. Empty, oversized and duplicate lists fail.
    pub fn new(context: Context, required: &[Signer]) -> Result<Self, BuildError> {
        Ok(Self {
            context,
            required: canonical_signers(required)?,
        })
    }

    /// The format and version this policy accepts.
    pub fn context(&self) -> &Context {
        &self.context
    }

    /// All required signers in canonical order.
    pub fn required(&self) -> &[Signer] {
        &self.required
    }
}

/// A mistake in a local context, signer list, payload or set of signatures.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuildError {
    /// The label has no bytes.
    ContextEmpty,
    /// The label exceeds the context limit.
    ContextTooLong,
    /// A byte is not permitted at its position in the label.
    ContextCharacter,
    /// The signer list is empty.
    NoSigners,
    /// The list contains this many signers, more than the limit.
    TooManySigners(usize),
    /// The same algorithm and key id appear more than once.
    DuplicateSigner,
    /// The payload has no bytes.
    EmptyPayload,
    /// The payload exceeds the size limit.
    PayloadTooLarge,
    /// A signature names an unlisted or already supplied signer.
    UnexpectedSignature {
        /// Zero-based position in the caller's signature pairs.
        index: usize,
    },
    /// The caller gave no signature for a listed signer.
    MissingSignature {
        /// Zero-based position in the canonical signer list.
        index: usize,
    },
    /// A signature has the wrong size for its scheme.
    SignatureLength {
        /// Zero-based position in the canonical signer list.
        index: usize,
        /// Exact size required by the algorithm, in bytes.
        expected: usize,
        /// Size supplied by the caller, in bytes.
        got: usize,
    },
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ContextEmpty => f.write_str("The context label is empty."),
            Self::ContextTooLong => {
                write!(f, "The context label exceeds {MAX_CONTEXT_BYTES} bytes.")
            }
            Self::ContextCharacter => {
                f.write_str("The context label contains a character that is not allowed here.")
            }
            Self::NoSigners => f.write_str("At least one signer is required."),
            Self::TooManySigners(n) => write!(
                f,
                "The list contains {n} signers and the limit is {MAX_SIGNERS}."
            ),
            Self::DuplicateSigner => f.write_str("The same signer appears twice in the list."),
            Self::EmptyPayload => f.write_str("The payload is empty."),
            Self::PayloadTooLarge => write!(f, "The payload exceeds {MAX_PAYLOAD_BYTES} bytes."),
            Self::UnexpectedSignature { index } => write!(
                f,
                "Signature pair {index} names an unlisted or repeated signer."
            ),
            Self::MissingSignature { index } => write!(f, "Signer {index} is missing a signature."),
            Self::SignatureLength {
                index,
                expected,
                got,
            } => write!(
                f,
                "Signature {index} requires {expected} bytes but received {got}."
            ),
        }
    }
}

impl std::error::Error for BuildError {}

/// A complete prefix ready for every listed signer to sign.
pub struct Unsigned {
    signers: Vec<Signer>,
    signed: Vec<u8>,
}

impl fmt::Debug for Unsigned {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Unsigned")
            .field("signers", &self.signers.len())
            .field("signed_bytes", &self.signed.len())
            .finish()
    }
}

impl Unsigned {
    /// Check the signer list and payload, then write the canonical signed bytes.
    pub fn new(context: &Context, signers: &[Signer], payload: &[u8]) -> Result<Self, BuildError> {
        let signers = canonical_signers(signers)?;
        if payload.is_empty() {
            return Err(BuildError::EmptyPayload);
        }
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(BuildError::PayloadTooLarge);
        }

        let label = context.as_str().as_bytes();
        let label_len = u8::try_from(label.len()).map_err(|_| BuildError::ContextTooLong)?;
        let count =
            u8::try_from(signers.len()).map_err(|_| BuildError::TooManySigners(signers.len()))?;
        let payload_len = u32::try_from(payload.len()).map_err(|_| BuildError::PayloadTooLarge)?;

        let mut signed = MAGIC.to_vec();
        signed.push(FORMAT_VERSION);
        signed.push(label_len);
        signed.extend_from_slice(label);
        signed.push(count);
        for signer in &signers {
            signed.extend_from_slice(&signer.algorithm.id().to_be_bytes());
            signed.extend_from_slice(signer.key.as_bytes());
        }
        signed.extend_from_slice(&payload_len.to_be_bytes());
        signed.extend_from_slice(payload);
        Ok(Self { signers, signed })
    }

    /// The complete signer list in wire order.
    pub fn signers(&self) -> &[Signer] {
        &self.signers
    }

    /// The exact bytes every signer must sign.
    pub fn signed_bytes(&self) -> &[u8] {
        &self.signed
    }

    /// Append exactly one signature per signer in canonical order. Pairs
    /// can arrive in any order. This checks their shape only.
    pub fn finish(mut self, signatures: &[(Signer, &[u8])]) -> Result<Vec<u8>, BuildError> {
        // Resolve every pair in caller order before checking for missing or
        // wrong-sized signatures. Never allocate from the supplied pair count.
        let mut ordered = [None; MAX_SIGNERS];
        for (index, &(signer, signature)) in signatures.iter().enumerate() {
            let Some(slot) = self
                .signers
                .binary_search(&signer)
                .ok()
                .and_then(|i| ordered.get_mut(i))
            else {
                return Err(BuildError::UnexpectedSignature { index });
            };
            if slot.replace(signature).is_some() {
                return Err(BuildError::UnexpectedSignature { index });
            }
        }

        for (index, (signer, slot)) in self.signers.iter().zip(ordered).enumerate() {
            let signature = slot.ok_or(BuildError::MissingSignature { index })?;
            let expected = signer.algorithm.signature_len();
            let got = signature.len();
            let wrong_length = BuildError::SignatureLength {
                index,
                expected,
                got,
            };
            if got != expected {
                return Err(wrong_length);
            }
            let length = u32::try_from(got).map_err(|_| wrong_length)?;
            self.signed.extend_from_slice(&length.to_be_bytes());
            self.signed.extend_from_slice(signature);
        }
        Ok(self.signed)
    }
}
