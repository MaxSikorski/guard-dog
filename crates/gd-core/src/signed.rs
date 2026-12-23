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
//! [`Verified::signed_bytes`] to identify the envelope.
//! Never use a hash of the whole file for this, since changing an unchecked
//! signature would change the hash.
//!
//! This module handles no secrets. The caller supplies the cryptographic
//! check to [`verify`]. The post-quantum entries are identifiers only.
//! Nothing in Guard Dog can make or check those signatures yet.
//! Nothing here has been audited.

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
        if label.is_empty() {
            return Err(BuildError::ContextEmpty);
        }
        if label.len() > MAX_CONTEXT_BYTES {
            return Err(BuildError::ContextTooLong);
        }
        if !valid_label(label.as_bytes()) {
            return Err(BuildError::ContextCharacter);
        }
        Ok(Self(label.to_owned()))
    }

    /// The original label without any normalization.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

// Both callers check the length first. Check the wire bytes directly so
// verification never allocates a string from an untrusted length.
fn valid_label(label: &[u8]) -> bool {
    let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let mut bytes = label.iter().copied();
    bytes.next().is_some_and(plain) && bytes.all(|b| plain(b) || matches!(b, b'.' | b'/' | b'-'))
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

/// The caller's result for one required signature.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureCheck {
    /// The signature verified with the pinned public key.
    Valid,
    /// The signature failed verification.
    Invalid,
    /// This build cannot check the required algorithm.
    Unsupported,
}

/// The first reason an envelope failed verification. Signer indices count
/// from zero in the envelope. Required indices count from zero in the policy.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// The envelope exceeds the total size limit.
    TooLarge,
    /// A field ended before all its bytes were present.
    Truncated,
    /// The first eight bytes are wrong.
    BadMagic,
    /// The format version is unknown.
    UnsupportedVersion(u8),
    /// The context length or characters are invalid.
    BadContext,
    /// A well-formed context differs from the pinned one.
    WrongContext,
    /// The envelope lists no signers.
    NoSigners,
    /// The envelope claims more signers than the limit.
    TooManySigners(usize),
    /// The algorithm id is unknown, even for an extra signer.
    UnknownAlgorithm(u16),
    /// A signer repeats the preceding entry.
    DuplicateSigner {
        /// Position of the repeated entry.
        index: usize,
    },
    /// A signer sorts before its predecessor.
    SignersNotSorted {
        /// Position of the out-of-order entry.
        index: usize,
    },
    /// The payload has no bytes.
    EmptyPayload,
    /// The payload exceeds the size limit.
    PayloadTooLarge,
    /// The signature exceeds the size limit for any algorithm.
    SignatureTooLarge {
        /// Position in the envelope.
        index: usize,
    },
    /// The claimed signature length differs from the algorithm's exact size.
    SignatureLength {
        /// Position in the envelope.
        index: usize,
        /// Required length in bytes.
        expected: usize,
        /// Claimed length in bytes.
        got: usize,
    },
    /// Bytes remain after the last signature.
    TrailingBytes,
    /// A pinned algorithm and key id pair is absent.
    MissingRequired {
        /// Position in the policy.
        required: usize,
    },
    /// A required signature failed verification.
    BadSignature {
        /// Position in the policy.
        required: usize,
    },
    /// The checker does not support a required algorithm.
    CannotCheck {
        /// Position in the policy.
        required: usize,
    },
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "The envelope exceeds {MAX_ENVELOPE_BYTES} bytes."),
            Self::Truncated => f.write_str("The envelope ends before a field is complete."),
            Self::BadMagic => f.write_str("The envelope has the wrong header."),
            Self::UnsupportedVersion(v) => write!(f, "Envelope version {v} is unsupported."),
            Self::BadContext => f.write_str("The envelope has an invalid context label."),
            Self::WrongContext => {
                f.write_str("The context differs from the one required by the policy.")
            }
            Self::NoSigners => f.write_str("The envelope lists no signers."),
            Self::TooManySigners(n) => write!(
                f,
                "The envelope lists {n} signers and the limit is {MAX_SIGNERS}."
            ),
            Self::UnknownAlgorithm(id) => write!(f, "Algorithm id {id} is unknown."),
            Self::DuplicateSigner { index } => {
                write!(f, "Signer {index} repeats the preceding signer.")
            }
            Self::SignersNotSorted { index } => write!(f, "Signer {index} is out of order."),
            Self::EmptyPayload => f.write_str("The payload is empty."),
            Self::PayloadTooLarge => write!(f, "The payload exceeds {MAX_PAYLOAD_BYTES} bytes."),
            Self::SignatureTooLarge { index } => {
                write!(f, "Signature {index} exceeds {MAX_SIGNATURE_BYTES} bytes.")
            }
            Self::SignatureLength {
                index,
                expected,
                got,
            } => write!(
                f,
                "Signature {index} requires {expected} bytes but claims {got}."
            ),
            Self::TrailingBytes => {
                f.write_str("The envelope contains bytes after the last signature.")
            }
            Self::MissingRequired { required } => {
                write!(f, "Required signer {required} is missing.")
            }
            Self::BadSignature { required } => write!(
                f,
                "The signature for required signer {required} is invalid."
            ),
            Self::CannotCheck { required } => write!(
                f,
                "This build cannot check the signature for required signer {required}."
            ),
        }
    }
}

impl std::error::Error for VerifyError {}

/// An envelope accepted by every check the policy requires.
#[derive(Clone, Copy)]
pub struct Verified<'a> {
    signed: &'a [u8],
    payload: &'a [u8],
    unchecked: usize,
}

impl fmt::Debug for Verified<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verified")
            .field("signed_bytes", &self.signed.len())
            .field("payload_bytes", &self.payload.len())
            .field("unchecked_signers", &self.unchecked)
            .finish()
    }
}

impl<'a> Verified<'a> {
    /// The opaque payload. Its format must check freshness if needed.
    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// The exact prefix that every required signature covered.
    pub fn signed_bytes(&self) -> &'a [u8] {
        self.signed
    }

    /// Number of extra signers whose signatures were never checked.
    pub fn unchecked_signers(&self) -> usize {
        self.unchecked
    }
}

fn field<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], VerifyError> {
    let (bytes, rest) = input.split_first_chunk().ok_or(VerifyError::Truncated)?;
    *input = rest;
    Ok(*bytes)
}

fn length(input: &mut &[u8], limit: usize, too_large: VerifyError) -> Result<usize, VerifyError> {
    let claimed = u32::from_be_bytes(field(input)?);
    usize::try_from(claimed)
        .ok()
        .filter(|&n| n <= limit)
        .ok_or(too_large)
}

/// Verify a received envelope against an independently pinned policy.
///
/// The checker receives a signer from the policy, the original signed prefix
/// and that signer's signature. Use the public key pinned for that signer.
/// All fields and all required signers are checked for presence before the
/// first call. Calls follow policy order and stop at the first failure.
/// Extra signers must be well formed but their signatures are never checked.
///
/// # Examples
///
/// This example uses a made-up checker that compares the signature with
/// fixed bytes. It authenticates nothing. A real checker must verify the
/// signed prefix with the signer's pinned public key.
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use gd_core::signed::{
///     Algorithm, Context, KeyId, Policy, SignatureCheck, Signer, Unsigned, verify,
/// };
///
/// let signer = Signer::new(Algorithm::Secp256k1Bip340, KeyId::new([0x11; 32]));
/// let policy = Policy::new(Context::new("gd-test/v1")?, &[signer])?;
/// let unsigned = Unsigned::new(policy.context(), &[signer], b"hi")?;
/// let message = unsigned.finish(&[(signer, &[0xaa; 64])])?;
///
/// let verified = verify(&policy, &message, |_, _, signature| {
///     if signature == [0xaa; 64] {
///         SignatureCheck::Valid
///     } else {
///         SignatureCheck::Invalid
///     }
/// })?;
/// assert_eq!(verified.payload(), b"hi");
/// # Ok(())
/// # }
/// ```
///
/// Omitting the policy fails to compile. A `compile_fail` example passes on
/// any compiler error, so the real proof is the trybuild case
/// `tests/ui/signed_verify_needs_a_policy.rs`, which checks the diagnostic
/// for the missing policy.
///
/// ```compile_fail
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use gd_core::signed::{
///     Algorithm, Context, KeyId, Policy, SignatureCheck, Signer, Unsigned, verify,
/// };
///
/// let signer = Signer::new(Algorithm::Secp256k1Bip340, KeyId::new([0x11; 32]));
/// let policy = Policy::new(Context::new("gd-test/v1")?, &[signer])?;
/// let unsigned = Unsigned::new(policy.context(), &[signer], b"hi")?;
/// let message = unsigned.finish(&[(signer, &[0xaa; 64])])?;
///
/// let verified = verify(&message, |_, _, signature| {
///     if signature == [0xaa; 64] {
///         SignatureCheck::Valid
///     } else {
///         SignatureCheck::Invalid
///     }
/// })?;
/// assert_eq!(verified.payload(), b"hi");
/// # Ok(())
/// # }
/// ```
pub fn verify<'a, F>(
    policy: &Policy,
    envelope: &'a [u8],
    mut check: F,
) -> Result<Verified<'a>, VerifyError>
where
    F: FnMut(Signer, &[u8], &[u8]) -> SignatureCheck,
{
    use VerifyError::*;

    if envelope.len() > MAX_ENVELOPE_BYTES {
        return Err(TooLarge);
    }
    let mut input = envelope;
    if field::<8>(&mut input)? != MAGIC {
        return Err(BadMagic);
    }
    let [version] = field(&mut input)?;
    if version != FORMAT_VERSION {
        return Err(UnsupportedVersion(version));
    }
    let [context_len] = field(&mut input)?;
    let context_len = usize::from(context_len);
    if !(1..=MAX_CONTEXT_BYTES).contains(&context_len) {
        return Err(BadContext);
    }
    let label = input.split_off(..context_len).ok_or(Truncated)?;
    if !valid_label(label) {
        return Err(BadContext);
    }
    if label != policy.context().as_str().as_bytes() {
        return Err(WrongContext);
    }

    let [count] = field(&mut input)?;
    let count = usize::from(count);
    if count == 0 {
        return Err(NoSigners);
    }
    let mut entries = [None; MAX_SIGNERS];
    let entries = entries.get_mut(..count).ok_or(TooManySigners(count))?;
    let mut previous = None;
    for (index, entry) in entries.iter_mut().enumerate() {
        // Read the whole pair before interpreting even the algorithm id.
        let id = u16::from_be_bytes(field(&mut input)?);
        let key = KeyId::new(field(&mut input)?);
        let algorithm = Algorithm::from_id(id).ok_or(UnknownAlgorithm(id))?;
        let signer = Signer::new(algorithm, key);
        if let Some(prev) = previous {
            match signer.cmp(&prev) {
                Ordering::Equal => return Err(DuplicateSigner { index }),
                Ordering::Less => return Err(SignersNotSorted { index }),
                Ordering::Greater => {}
            }
        }
        previous = Some(signer);
        *entry = Some((signer, &[][..]));
    }

    let payload_len = length(&mut input, MAX_PAYLOAD_BYTES, PayloadTooLarge)?;
    if payload_len == 0 {
        return Err(EmptyPayload);
    }
    let payload = input.split_off(..payload_len).ok_or(Truncated)?;
    // input is always a suffix of the received envelope.
    let signed = envelope
        .get(..envelope.len() - input.len())
        .ok_or(Truncated)?;

    for (index, (signer, signature)) in entries.iter_mut().flatten().enumerate() {
        let got = length(&mut input, MAX_SIGNATURE_BYTES, SignatureTooLarge { index })?;
        let expected = signer.algorithm().signature_len();
        if got != expected {
            return Err(SignatureLength {
                index,
                expected,
                got,
            });
        }
        *signature = input.split_off(..got).ok_or(Truncated)?;
    }
    if !input.is_empty() {
        return Err(TrailingBytes);
    }

    // Both lists are strictly increasing. Walk the envelope list once,
    // resolving every pin before any cryptographic work begins.
    let mut listed = entries.iter().flatten();
    let mut checks = [None; MAX_SIGNERS];
    for (required, &pinned) in policy.required().iter().enumerate() {
        let (_, signature) = listed
            .find(|(signer, _)| *signer == pinned)
            .ok_or(MissingRequired { required })?;
        let slot = checks
            .get_mut(required)
            .ok_or(MissingRequired { required })?;
        *slot = Some((pinned, *signature));
    }
    for (required, (pinned, signature)) in checks.into_iter().flatten().enumerate() {
        match check(pinned, signed, signature) {
            SignatureCheck::Valid => {}
            SignatureCheck::Invalid => return Err(BadSignature { required }),
            SignatureCheck::Unsupported => return Err(CannotCheck { required }),
        }
    }

    Ok(Verified {
        signed,
        payload,
        unchecked: count - policy.required().len(),
    })
}
