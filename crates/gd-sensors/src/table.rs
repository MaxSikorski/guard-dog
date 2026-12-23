//! The fixed tables the lab scan reads: which catalog entries it checks and
//! with which sensor, the chain calls, the Bitcoin Core canaries, and the one
//! destination each credential may go to.

use crate::target::{LabHost, LabTarget};
use gd_core::{Chain, SensorId};

/// The credential a sensor row sends with its version call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialKind {
    /// None: the version reply is public.
    None,
    /// A Bitcoin Core `rpcauth` login limited by `rpcwhitelist`.
    BitcoindLogin,
    /// An LND macaroon allowing exactly `info:read`.
    LndMacaroon,
    /// A Core Lightning rune limited to `getinfo` with no parameters.
    ClnRune,
}

/// One catalog entry the lab scan identifies and reads.
#[derive(Clone, Copy, Debug)]
pub struct SensorRow {
    /// The catalog entry's id.
    pub catalog_id: &'static str,
    /// The sensor named on the entry's facts.
    pub sensor: SensorId,
    /// The credential its version call carries.
    pub credential: CredentialKind,
    /// The call id named on the version fact's evidence.
    pub version_call_id: &'static str,
}

/// Every catalog entry the lab scan reads, sorted by id.
pub const SENSOR_TABLE: [SensorRow; 5] = [
    SensorRow {
        catalog_id: "bitcoin-core",
        sensor: SensorId::BitcoindRpc,
        credential: CredentialKind::BitcoindLogin,
        version_call_id: "bitcoind-getnetworkinfo",
    },
    SensorRow {
        catalog_id: "core-lightning",
        sensor: SensorId::ClnRest,
        credential: CredentialKind::ClnRune,
        version_call_id: "cln-getinfo",
    },
    SensorRow {
        catalog_id: "lnd",
        sensor: SensorId::LndRest,
        credential: CredentialKind::LndMacaroon,
        version_call_id: "lnd-versioner-version",
    },
    SensorRow {
        catalog_id: "nutshell",
        sensor: SensorId::Nut06,
        credential: CredentialKind::None,
        version_call_id: "nutshell-v1-info",
    },
    SensorRow {
        catalog_id: "strfry",
        sensor: SensorId::Nip11,
        credential: CredentialKind::None,
        version_call_id: "strfry-nip11",
    },
];

/// Where a node says which chain it is on.
#[derive(Clone, Copy, Debug)]
pub struct ChainCall {
    /// The catalog entry's id.
    pub catalog_id: &'static str,
    /// The call's form, as `READ_ONLY_CALLS` spells forms.
    pub form: &'static str,
    /// The call, as `READ_ONLY_CALLS` spells descriptors.
    pub descriptor: &'static str,
    /// The dotted reply field naming the chain.
    pub field: &'static str,
    /// Every value read as a chain. Any other value, or a missing or
    /// non-string field, is a chain `Unknown(Unparsable)`.
    pub values: &'static [(&'static str, Chain)],
}

/// The chain calls. Core Lightning's chain comes from the same reply as its
/// version, with no second call.
pub const CHAIN_CALLS: [ChainCall; 2] = [
    ChainCall {
        catalog_id: "bitcoin-core",
        form: "rpc",
        descriptor: "getblockchaininfo",
        field: "result.chain",
        values: &[
            ("main", Chain::Main),
            ("test", Chain::Testnet3),
            ("testnet4", Chain::Testnet4),
            ("signet", Chain::Signet),
            ("regtest", Chain::Regtest),
        ],
    },
    ChainCall {
        catalog_id: "core-lightning",
        form: "http",
        descriptor: "POST /v1/getinfo",
        field: "network",
        values: &[
            ("bitcoin", Chain::Main),
            ("testnet", Chain::Testnet3),
            ("testnet4", Chain::Testnet4),
            ("signet", Chain::Signet),
            ("regtest", Chain::Regtest),
        ],
    },
];

/// The harmless read-only calls a narrow Bitcoin Core login must be refused.
pub const CANARY_CALLS: [&str; 3] = ["getblockcount", "getbestblockhash", "uptime"];

/// The one lab target a credential may go to, and the calls it may carry there.
#[derive(Clone, Copy, Debug)]
pub struct CredentialRoute {
    /// The credential.
    pub credential: CredentialKind,
    /// Its only destination.
    pub target: LabTarget,
    /// The calls that may carry it, as (form, descriptor).
    pub calls: &'static [(&'static str, &'static str)],
}

/// Each credential's one destination. The scan sends a credential only on
/// these calls to this target, and only after the target gated as the
/// credential's product.
pub const CREDENTIAL_ROUTES: [CredentialRoute; 3] = [
    CredentialRoute {
        credential: CredentialKind::BitcoindLogin,
        target: LabTarget {
            host: LabHost::Bitcoind,
            port: 18443,
        },
        calls: &[
            ("rpc", "getnetworkinfo"),
            ("rpc", "getblockchaininfo"),
            ("rpc", "getblockcount"),
            ("rpc", "getbestblockhash"),
            ("rpc", "uptime"),
        ],
    },
    CredentialRoute {
        credential: CredentialKind::LndMacaroon,
        target: LabTarget {
            host: LabHost::Lnd,
            port: 8080,
        },
        calls: &[("http", "GET /v2/versioner/version")],
    },
    CredentialRoute {
        credential: CredentialKind::ClnRune,
        target: LabTarget {
            host: LabHost::Cln,
            port: 3010,
        },
        calls: &[("http", "POST /v1/getinfo")],
    },
];

/// The call ids of the gate probes, as (catalog id, probe kind, call id). A
/// gate reply field becomes evidence under this id. LND's pinned handshake is
/// proved by its `GET /v1/state` call and has no row of its own.
pub const GATE_CALL_IDS: [(&str, &str, &str); 5] = [
    ("bitcoin-core", "rpc-challenge", "bitcoind-rpc-challenge"),
    ("core-lightning", "tls-pin", "cln-tls-handshake"),
    ("lnd", "http", "lnd-state"),
    ("nutshell", "http", "nutshell-v1-info"),
    ("strfry", "nip11", "strfry-nip11"),
];

/// The five reviewed lab targets. Only a scan of exactly these can claim
/// complete coverage of the lab's services.
pub const LAB_TARGETS: [LabTarget; 5] = [
    LabTarget {
        host: LabHost::Bitcoind,
        port: 18443,
    },
    LabTarget {
        host: LabHost::Lnd,
        port: 8080,
    },
    LabTarget {
        host: LabHost::Cln,
        port: 3010,
    },
    LabTarget {
        host: LabHost::Nutshell,
        port: 3338,
    },
    LabTarget {
        host: LabHost::Strfry,
        port: 7777,
    },
];

/// The row for a catalog id, if the lab scan reads that entry.
pub(crate) fn row(rows: &[SensorRow], catalog_id: &str) -> Option<SensorRow> {
    rows.iter()
        .copied()
        .find(|row| row.catalog_id == catalog_id)
}

/// The chain call for a catalog id, if the entry reports its chain.
pub(crate) fn chain_call(catalog_id: &str) -> Option<&'static ChainCall> {
    CHAIN_CALLS
        .iter()
        .find(|call| call.catalog_id == catalog_id)
}

/// The call id of a gate probe, if it has one.
pub(crate) fn gate_call_id(catalog_id: &str, probe_kind: &str) -> Option<&'static str> {
    GATE_CALL_IDS
        .iter()
        .find(|(id, kind, _)| *id == catalog_id && *kind == probe_kind)
        .map(|(_, _, call)| *call)
}
