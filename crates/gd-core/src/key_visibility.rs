//! What a coin's locking script and the wallet's history say about its public key.
//!
//! The table in draft BIP-360 lists P2PK, bare multisig and Taproot as showing
//! their keys even before a spend. [Visible](KeyVisibility::Visible) means
//! others can read the key or we have reason to assume they can. It does not
//! mean anything is broken.
//!
//! [NotSeen](KeyVisibility::NotSeen) means only "not seen through this script".
//! The same key can be public through another address type, a shared xpub or
//! descriptor, a signed message or an announced Lightning channel. A wallet can
//! also miss a spend that never confirmed. This rule sees none of that.

/// The form of a coin's locking script.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ScriptKind {
    /// Pay to a public key.
    P2pk,
    /// Multisig with the public keys in the locking script itself.
    BareMultisig,
    /// Pay to Taproot, which shows the output key.
    P2tr,
    /// Pay to a public key hash.
    P2pkh,
    /// Pay to a script hash.
    P2sh,
    /// Pay to a witness public key hash.
    P2wpkh,
    /// Pay to a witness script hash.
    P2wsh,
    /// Pay to anchor, a specific four-byte script with no key.
    Anchor,
    /// The script matches none of the known forms.
    Unrecognized,
}

impl ScriptKind {
    /// Every kind in reporting order, including scripts we cannot identify.
    pub const ALL: [Self; 9] = [
        Self::P2pk,
        Self::BareMultisig,
        Self::P2tr,
        Self::P2pkh,
        Self::P2sh,
        Self::P2wpkh,
        Self::P2wsh,
        Self::Anchor,
        Self::Unrecognized,
    ];

    /// Recognise a complete locking script by shape, without checking curve points.
    pub fn of(script: &[u8]) -> Self {
        match script {
            [size @ (33 | 65), key @ .., 0xac]
                if key.len() == usize::from(*size) && is_key(key) =>
            {
                Self::P2pk
            }
            [0x76, 0xa9, 0x14, hash @ .., 0x88, 0xac] if hash.len() == 20 => Self::P2pkh,
            [0xa9, 0x14, hash @ .., 0x87] if hash.len() == 20 => Self::P2sh,
            [0x00, 0x14, hash @ ..] if hash.len() == 20 => Self::P2wpkh,
            [0x00, 0x20, hash @ ..] if hash.len() == 32 => Self::P2wsh,
            [0x51, 0x20, key @ ..] if key.len() == 32 => Self::P2tr,
            [0x51, 0x02, 0x4e, 0x73] => Self::Anchor,
            _ if is_bare_multisig(script) => Self::BareMultisig,
            _ => Self::Unrecognized,
        }
    }
}

fn is_key(key: &[u8]) -> bool {
    matches!(
        (key.len(), key.first()),
        (33, Some(2 | 3)) | (65, Some(4 | 6 | 7))
    )
}

// Counts must use the shortest encoding, even though key pushes need not.
fn count(script: &[u8]) -> Option<(u8, &[u8])> {
    match script {
        [op @ 0x51..=0x60, rest @ ..] => Some((op - 0x50, rest)),
        [0x01, n @ 17..=20, rest @ ..] => Some((*n, rest)),
        _ => None,
    }
}

fn after_key(script: &[u8]) -> Option<&[u8]> {
    // Both key sizes fit in one byte. All higher length bytes in a
    // little-endian PUSHDATA2 or PUSHDATA4 must therefore be zero.
    let (size, data) = match script {
        [size @ (33 | 65), data @ ..]
        | [0x4c, size, data @ ..]
        | [0x4d, size, 0, data @ ..]
        | [0x4e, size, 0, 0, 0, data @ ..] => (*size, data),
        _ => return None,
    };
    let (key, rest) = data.split_at_checked(usize::from(size))?;
    is_key(key).then_some(rest)
}

fn is_bare_multisig(script: &[u8]) -> bool {
    let Some((m, mut rest)) = count(script) else {
        return false;
    };
    let mut keys = 0;
    while let Some(tail) = after_key(rest) {
        if keys == 20 {
            return false;
        }
        keys += 1;
        rest = tail;
    }
    matches!(count(rest), Some((n, [0xae])) if m <= n && n == keys)
}

/// What the wallet and its user know about spends from this exact script.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PastSpends {
    /// The wallet recorded a spend, even if it never reached the network.
    SpentBefore,
    /// The wallet recorded none and the user confirmed its history is complete.
    NoneRecordedHistoryConfirmed,
    /// Any other case, including no recorded spends without that confirmation.
    NotKnown,
}

/// Why the rule cannot tell whether others can read the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UnknownWhy {
    /// The script has no recognised template.
    UnrecognizedScript,
    /// The wallet's spend history for this script is uncertain.
    HistoryNotKnown,
}

/// What others can learn about a coin's public key through this script.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeyVisibility {
    /// Others can read the key, or a recorded spend means we assume they can.
    Visible,
    /// Not seen through this script. Others may still know the key.
    NotSeen,
    /// The script contains no key and requires none to spend it.
    NoKey,
    /// The script or the history leaves the question open.
    Unknown(UnknownWhy),
}

/// Decide visibility from the script kind and the wallet's record of past spends.
pub fn key_visibility(kind: ScriptKind, spends: PastSpends) -> KeyVisibility {
    use KeyVisibility::*;
    use PastSpends::*;
    use ScriptKind::*;
    use UnknownWhy::*;

    match (kind, spends) {
        (P2pk | BareMultisig | P2tr, SpentBefore | NoneRecordedHistoryConfirmed | NotKnown) => {
            Visible
        }
        // A spend from a script hash reveals a script that usually contains keys.
        (P2pkh | P2sh | P2wpkh | P2wsh, SpentBefore) => Visible,
        (P2pkh | P2sh | P2wpkh | P2wsh, NoneRecordedHistoryConfirmed) => NotSeen,
        (P2pkh | P2sh | P2wpkh | P2wsh, NotKnown) => Unknown(HistoryNotKnown),
        (Anchor, SpentBefore | NoneRecordedHistoryConfirmed | NotKnown) => NoKey,
        (Unrecognized, SpentBefore | NoneRecordedHistoryConfirmed | NotKnown) => {
            Unknown(UnrecognizedScript)
        }
    }
}
