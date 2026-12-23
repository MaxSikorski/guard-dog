//! Guard Dog's scanner. In this version it holds one narrow, clearly labelled
//! check for the live demo: LND's version, read over LND's own REST API on this
//! machine, against the advisories compiled into Guard Dog. The full matcher
//! replaces the check later. Spec: the demo slice D-2 and D-3. A separate
//! offline check reports public key visibility for a piped list of coins.

use gd_core::{
    catalog::Unreadable,
    privilege::{self, macaroon::MacaroonRefusal},
};
use std::{fmt, net::SocketAddr};

/// Counts coins from one piped wallet list and reports what the check cannot see.
pub mod coins;
mod corpus_files;
/// Reads and checks LND's version for the live demo.
pub mod lnd;
/// Reads LND's fixed local REST calls over pinned TLS.
pub mod lnd_rest;
/// Builds and sends private alerts for the scan findings.
pub mod notify;
pub mod preflight;
/// Renders a plain-English scan report.
pub mod report;

/// Why the scan or notification could not finish. No reply or credential bytes are retained.
#[derive(Debug)]
pub enum ScanError {
    /// The address is outside loopback.
    NotLoopback,
    /// The macaroon could not be proved narrow.
    Macaroon(MacaroonRefusal),
    /// The certificate file is missing, oversized or does not contain one certificate.
    TlsCert,
    /// The TLS handshake or connection failed.
    Tls,
    /// The TCP connection or request could not be written.
    Connection,
    /// The request ran out of time.
    Timeout,
    /// LND returned a status other than 200.
    Status(u16),
    /// HTTP framing, body size or encoding was invalid.
    BadResponse,
    /// The catalog could not be loaded or its LND entry no longer fits this scan.
    CatalogChanged,
    /// Guard Dog's process failed a privilege check.
    Privilege(privilege::Refusal),
    /// The service's identity reply did not match LND.
    NotLnd(SocketAddr),
    /// The service's identity reply could not be read.
    IdentityUnreadable(Unreadable),
    /// A compiled-in advisory could not be read.
    Corpus,
    /// The node's chain is outside the notification policy.
    NotifyRefused,
    /// The notification library refused or could not send.
    Notify(gd_notify::NotifyError),
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotLoopback => f.write_str("Guard Dog only reads LND on this machine (127.0.0.1 or ::1) in this version."),
            Self::Macaroon(error) => error.fmt(f),
            Self::TlsCert => f.write_str("Give Guard Dog a readable LND TLS certificate file with exactly one PEM certificate, at most 16 KiB."),
            Self::Tls => f.write_str("Guard Dog could not establish TLS with the pinned LND certificate."),
            Self::Connection => f.write_str("Guard Dog could not connect to or write to LND's REST port."),
            Self::Timeout => f.write_str("Guard Dog timed out waiting for LND's REST reply."),
            Self::Status(code) => write!(f, "LND's REST port returned HTTP status {code}."),
            Self::BadResponse => f.write_str("Guard Dog could not read a complete REST reply in the expected size and format."),
            Self::CatalogChanged => f.write_str("Guard Dog's catalog does not have the LND entry this scan needs."),
            Self::Privilege(error) => error.fmt(f),
            Self::NotLnd(addr) => write!(f, "The service at {addr} answered, but not the way LND does, so Guard Dog did not go on."),
            Self::IdentityUnreadable(reason) => f.write_str(match reason {
                Unreadable::TooLong => "The LND state field was too long for Guard Dog to read.",
                Unreadable::NonAscii => "The LND state field contained characters Guard Dog could not read.",
                Unreadable::BadToken => "Guard Dog could not read the LND state field as a plain value.",
                Unreadable::NotAVersion => "Guard Dog could not recognize the form of the LND state field.",
                Unreadable::MissingEvidence => "Guard Dog could not read the state field it needs to identify LND.",
            }),
            Self::Corpus => f.write_str("Guard Dog could not read an advisory in its built-in list."),
            Self::NotifyRefused => f.write_str("Guard Dog only sends alerts about regtest or signet nodes in this version, so nothing was sent."),
            Self::Notify(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for ScanError {}

fn effective_uid() -> Option<u32> {
    #[cfg(unix)]
    {
        Some(rustix::process::geteuid().as_raw())
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// Refuses to run as root on systems where Guard Dog can read the effective user id.
pub fn refuse_root() -> Result<(), ScanError> {
    check_euid(effective_uid())
}

/// Tests the root check with a supplied effective user id. For tests only.
#[cfg(feature = "test-support")]
pub fn refuse_root_with_euid(euid: Option<u32>) -> Result<(), ScanError> {
    check_euid(euid)
}

fn check_euid(euid: Option<u32>) -> Result<(), ScanError> {
    if let Some(uid) = euid
        && let Err(refusals) = privilege::check(&privilege::ProcessFacts::new(uid))
        && let Some(refusal) = refusals.into_iter().next()
    {
        return Err(ScanError::Privilege(refusal));
    }
    Ok(())
}
