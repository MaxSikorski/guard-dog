//! Bounded HTTP transport for the Guard Dog lab. The scan checks a
//! credential-free gate before sending a login. It confirms Bitcoin Core
//! from the authenticated reply after the privilege check.

mod base64;
mod canary;
#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod common;
mod identify;
mod wire;

/// The narrow credentials the scan may send, each proved before use.
pub mod creds;
/// Restricted TCP dialling and lab address checks.
pub mod dial;
/// A synchronous HTTP client with bounded exchanges.
pub mod http;
/// Bounded parsing of reply JSON.
pub mod json;
/// The lab scan: gate, credential, identity and version, as facts.
pub mod scan;
/// The fixed sensor, chain, canary and credential-route tables.
pub mod table;
/// The fixed lab target table and target-list parser.
pub mod target;
/// Certificate pins for lab TLS.
pub mod tls;
