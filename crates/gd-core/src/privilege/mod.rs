//! Least privilege: Guard Dog logs into a node only with credentials it has
//! proved narrow, and refuses wider ones with a plain-English reason and fix.
//!
//! Everything here is pure: no files, no network, no clock. The caller reads
//! the credential (from systemd's `LoadCredential=` directory, never an
//! environment variable or argument) and hands the bytes in.
//!
//! - [`macaroon`]: an LND macaroon must allow exactly `info:read`.
//! - [`rune`]: a Core Lightning rune must allow exactly `getinfo` with no
//!   parameters.
//! - [`bitcoind`]: a Bitcoin Core login must be refused a canary call by
//!   `rpcwhitelist`.
//! - [`check`]: checks Guard Dog's own process facts for excess privileges.
//!
//! No refusal or accepted value ever holds credential bytes, so none can
//! print them with `Display` or `Debug`.

pub mod bitcoind;
pub mod macaroon;
mod process;
pub mod rune;

pub use process::{CredentialPath, PrivilegedGroup, ProcessFacts, Refusal, RuntimeSocket, check};

/// A tiny bounded reader over bytes, shared by the macaroon decoder.
/// It never indexes, so it cannot panic.
pub(crate) struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub(crate) fn byte(&mut self) -> Option<u8> {
        let (first, rest) = self.data.split_first()?;
        self.data = rest;
        Some(*first)
    }

    /// An unsigned LEB128 number of at most 10 bytes.
    pub(crate) fn varint(&mut self) -> Option<u64> {
        let mut value: u64 = 0;
        for i in 0..10u32 {
            let b = self.byte()?;
            let low = u64::from(b & 0x7f);
            if i == 9 && low > 1 {
                return None;
            }
            value |= low.checked_shl(7 * i)?;
            if b & 0x80 == 0 {
                // A last byte of 0 after a continuation is a non-canonical number.
                if i > 0 && b == 0 {
                    return None;
                }
                return Some(value);
            }
        }
        None
    }

    /// The next `n` bytes, if that many are left.
    pub(crate) fn take(&mut self, n: u64) -> Option<&'a [u8]> {
        let n = usize::try_from(n).ok()?;
        if n > self.data.len() {
            return None;
        }
        let (head, rest) = self.data.split_at(n);
        self.data = rest;
        Some(head)
    }
}
