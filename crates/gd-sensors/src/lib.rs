//! Bounded HTTP transport for the Guard Dog lab.

mod base64;
mod wire;

/// Restricted TCP dialling and lab address checks.
pub mod dial;
/// A synchronous HTTP client with bounded exchanges.
pub mod http;
/// Bounded parsing of reply JSON.
pub mod json;
/// The fixed lab target table and target-list parser.
pub mod target;
/// Certificate pins for lab TLS.
pub mod tls;
