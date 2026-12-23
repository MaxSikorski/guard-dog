//! Guard Dog's alerts as private Nostr direct messages (NIP-17).
//!
//! In this version the only relay it may talk to is the regtest lab's own
//! (`ws://strfry:7777`), and it only sends when the node is on regtest or
//! signet. Everything is built from RustCrypto primitives (the `nostr` crate
//! depends on libsecp256k1, which `deny.toml` refuses): NIP-44 v2 encryption,
//! NIP-59 seal and gift wrap, NIP-17 kind-14 rumors, and BIP-340 signatures.
//!
//! The only production send entry point is [`send_alerts`]. It requires the
//! key store's [`SenderKey`] and a [`Recipient`] from [`Recipient::from_npub`].
//! It uses [`OsEntropy`] and [`SystemClock`].
//! Guard Dog's own key pair is never the user's `nsec`; it
//! lives in `<state_dir>/notify.key`. That key store runs only on Linux (extended
//! ACLs on macOS and the BSDs are not visible in the mode bits); elsewhere it
//! returns `NotifyError::UnsupportedPlatform`. No key and no message text ever reaches
//! a log or `Debug` output.
//!
//! # Content check
//!
//! Before wrapping anything, [`send_alerts`] checks the final text of every
//! planned message, including the summary. If [`content::check`] finds a
//! sensitive value, the whole run is refused. The error names only its shape.
//! See [`content`] for the limits of the check.
//!
//! # Logging
//!
//! Builds that link `gd-notify` cap the `log` crate at INFO at compile time.
//! This removes `tungstenite`'s DEBUG and TRACE logs, which can contain relay text.
//!
//! # No sender copy
//!
//! NIP-17 suggests a sender also wraps a copy of each message to itself.
//! Guard Dog's alert key is a send-only notifier, so it does not: this is an
//! intentional deviation from NIP-17's sender copy, and it means no
//! sender-side history of what was sent exists anywhere.
//!
//! # Inbox list (kind 10050)
//!
//! Before sending, Guard Dog asks the relay for the recipient's kind-10050
//! direct-message inbox list and sends only if the newest validly signed one
//! lists that relay. Otherwise nothing is sent and the error says why (NIP-17
//! asks senders not to send to someone without one). Blind spot: the list is
//! looked for only on the lab relay being sent to. A live lab send needs a
//! kind-10050 for the test recipient on the lab relay, which the later
//! lab-check work will publish.
//!
//! # Sending
//!
//! The key store and `send_alerts` draw their randomness from the OS
//! internally. `send_alerts` also reads the system clock internally.
//!
//! ```
//! use gd_notify::alert::{Alert, Chain};
//! use gd_notify::relay::{PublishOutcome, RelayUrl};
//! use gd_notify::{NotifyError, Recipient, SenderKey, send_alerts};
//! let _: fn(&RelayUrl, &SenderKey, &Recipient, &[Alert], &[Chain])
//!     -> Result<Vec<PublishOutcome>, NotifyError> = send_alerts;
//! ```
//!
//! ```compile_fail,E0308
//! use gd_notify::{OsEntropy, Recipient, relay::RelayUrl, send_alerts, test_support};
//! fn send_with_fixture_key(relay: &RelayUrl, recipient: &Recipient) {
//!     let sender = test_support::keys_generate(&mut OsEntropy).unwrap();
//!     let _ = send_alerts(relay, &sender, recipient, &[], &[]);
//! }
//! ```
//!
//! ```compile_fail,E0308
//! use gd_notify::{SenderKey, relay::RelayUrl, send_alerts};
//! fn send_to_raw_bytes(relay: RelayUrl, sender: SenderKey) {
//!     let _ = send_alerts(&relay, &sender, &[0u8; 32], &[], &[]);
//! }
//! ```
//!
//! # The raw publisher is private
//!
//! ```compile_fail
//! use gd_notify::relay::publish;
//! ```
//!
//! ```compile_fail
//! use gd_notify::event::gift_wrap_dm;
//! ```
//!
//! ```compile_fail
//! use gd_notify::nip44::encrypt_with_nonce;
//! ```

pub mod alert;
pub mod content;
pub mod encoding;
pub mod event;
pub mod keyfile;
pub mod keys;
pub mod nip44;
pub mod relay;

mod error;
mod sources;

pub use error::NotifyError;
pub use keys::{Keys, Recipient, SenderKey};
pub use sources::{Clock, Entropy, OsEntropy, SystemClock};

const _: () = assert!(
    log::STATIC_MAX_LEVEL as usize <= log::LevelFilter::Info as usize,
    "dependency logs must be capped at INFO"
);

/// Test helpers for fixture keys, message building and deterministic sends.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod test_support {
    use crate::{Entropy, Keys, NotifyError};

    /// Generates a fresh key pair for a test.
    pub fn keys_generate(entropy: &mut dyn Entropy) -> Result<Keys, NotifyError> {
        Keys::generate(entropy)
    }

    /// Reads a test key from 64 lowercase hex characters.
    pub fn keys_from_secret_hex(text: &str) -> Result<Keys, NotifyError> {
        Keys::from_secret_hex(text)
    }

    /// Opens the key store with caller-supplied randomness for tests.
    #[cfg(target_os = "linux")]
    pub fn load_or_create_with(
        state_dir: &std::path::Path,
        entropy: &mut dyn Entropy,
    ) -> Result<Keys, NotifyError> {
        crate::keyfile::load_or_create_with(state_dir, entropy)
    }

    /// Plans and checks a run without wrapping or sending it.
    pub fn planned_messages(
        alerts: &[crate::alert::Alert],
        chains: &[crate::alert::Chain],
    ) -> Result<Vec<String>, NotifyError> {
        crate::planned_messages(alerts, chains)
    }

    /// Checks final message text without handing it to the sender.
    pub fn checked_messages(messages: Vec<String>) -> Result<Vec<String>, NotifyError> {
        crate::checked_messages(messages)
    }

    /// Sends with a fixture key and caller-supplied time and randomness.
    pub fn send_alerts_with(
        relay: &crate::relay::RelayUrl,
        sender: &Keys,
        recipient: &[u8; 32],
        alerts: &[crate::alert::Alert],
        chains: &[crate::alert::Chain],
        clock: &dyn crate::Clock,
        entropy: &mut dyn Entropy,
    ) -> Result<Vec<crate::relay::PublishOutcome>, NotifyError> {
        crate::send_alerts_with(relay, sender, recipient, alerts, chains, clock, entropy)
    }

    /// Raw gift wrap for protocol tests. This helper skips the sender's
    /// content check and cannot publish. Test the gate with [`send_alerts_with`].
    pub fn gift_wrap_dm(
        sender: &crate::Keys,
        recipient: &[u8; 32],
        message: &str,
        clock: &dyn crate::Clock,
        entropy: &mut dyn crate::Entropy,
    ) -> Result<crate::event::Event, crate::NotifyError> {
        crate::event::gift_wrap_dm(sender, recipient, message, clock, entropy)
    }

    /// NIP-44 encryption with caller-supplied randomness for tests.
    pub fn nip44_encrypt_with(
        conversation_key: &[u8; 32],
        plaintext: &str,
        entropy: &mut dyn Entropy,
    ) -> Result<String, NotifyError> {
        crate::nip44::encrypt_with_entropy(conversation_key, plaintext, entropy)
    }

    /// NIP-44 encryption with a given nonce, for the official vectors only.
    pub fn nip44_encrypt_with_nonce(
        conversation_key: &[u8; 32],
        nonce: &[u8; 32],
        plaintext: &str,
    ) -> Result<String, crate::NotifyError> {
        crate::nip44::encrypt_with_nonce(conversation_key, nonce, plaintext)
    }
}

use alert::{Alert, Chain, notify_allowed, plan_dms_noting};
use relay::{PublishOutcome, RelayUrl};

pub(crate) const NOTHING_ELIGIBLE: &str = "none of the alerts is about regtest or signet on a chain the node reported, so nothing was sent";

/// Plans the direct messages for `alerts` (policy, cap and summary included),
/// wraps each for `recipient`, and publishes them to the lab relay.
///
/// Uses the key store's sender key, a recipient from [`Recipient::from_npub`],
/// the OS random generator and the system clock.
///
/// Chain and content refusals happen before connecting. It refuses
/// unless [`notify_allowed`] says the node's chains are regtest or signet only.
/// An alert about any other chain (or one the node did not report) is dropped
/// and never sent. When other alerts are sent, the summary counts the dropped
/// ones. When alerts were given but none is eligible, nothing is sent and it
/// returns `NotifyError::Refused`. An empty list returns an empty result.
///
/// If any planned message fails [`content::check`], the whole run is refused
/// before reading the clock, drawing randomness or wrapping any message.
///
/// The inbox refusals come after connecting: before sending anything it asks
/// the relay for the recipient's kind-10050 inbox list and sends only if the
/// newest validly signed one lists that relay; otherwise nothing is sent and
/// the error says why.
pub fn send_alerts(
    relay: &RelayUrl,
    sender: &SenderKey,
    recipient: &Recipient,
    alerts: &[Alert],
    chains: &[Chain],
) -> Result<Vec<PublishOutcome>, NotifyError> {
    send_alerts_with(
        relay,
        sender.keys(),
        recipient.bytes(),
        alerts,
        chains,
        &SystemClock,
        &mut OsEntropy,
    )
}

/// Apply the chain and delivery policies, then check the complete plan.
pub(crate) fn planned_messages(
    alerts: &[Alert],
    chains: &[Chain],
) -> Result<Vec<String>, NotifyError> {
    if !notify_allowed(chains) {
        return Err(NotifyError::Refused(
            "notifications are only sent when the node is on regtest or signet",
        ));
    }
    // Each alert's own chain must be one the node set reported and one we may
    // notify about. An alert that is not is dropped (never sent) and counted
    // in the summary, so one odd finding cannot silence the rest; a mixed run
    // cannot carry a mainnet finding.
    let (allowed, dropped): (Vec<&Alert>, Vec<&Alert>) = alerts
        .iter()
        .partition(|a| notify_allowed(&[a.chain()]) && chains.contains(&a.chain()));
    if allowed.is_empty() {
        return if alerts.is_empty() {
            Ok(Vec::new())
        } else {
            Err(NotifyError::Refused(NOTHING_ELIGIBLE))
        };
    }
    let allowed: Vec<Alert> = allowed.into_iter().cloned().collect();
    checked_messages(plan_dms_noting(&allowed, dropped.len()))
}

/// Check every final message before wrapping any of them. Future message
/// forms, including minimal alerts and digests, must pass through here too.
pub(crate) fn checked_messages(messages: Vec<String>) -> Result<Vec<String>, NotifyError> {
    for message in &messages {
        content::check(message).map_err(|shape| NotifyError::Refused(shape.refusal()))?;
    }
    Ok(messages)
}

pub(crate) fn send_alerts_with(
    relay: &RelayUrl,
    sender: &Keys,
    recipient: &[u8; 32],
    alerts: &[Alert],
    chains: &[Chain],
    clock: &dyn Clock,
    entropy: &mut dyn Entropy,
) -> Result<Vec<PublishOutcome>, NotifyError> {
    let messages = planned_messages(alerts, chains)?;
    let mut wraps = Vec::new();
    for message in messages {
        wraps.push(event::gift_wrap_dm(
            sender, recipient, &message, clock, entropy,
        )?);
    }
    if wraps.is_empty() {
        return Ok(Vec::new());
    }
    relay::publish(relay, recipient, &wraps)
}
