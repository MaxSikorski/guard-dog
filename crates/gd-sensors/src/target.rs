use std::{
    fmt,
    net::{Ipv4Addr, SocketAddr},
};

/// A service at a fixed address on the Guard Dog lab network.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum LabHost {
    /// Bitcoin Core.
    Bitcoind,
    /// LND.
    Lnd,
    /// Core Lightning.
    Cln,
    /// strfry.
    Strfry,
    /// Cashu Nutshell.
    Nutshell,
}

impl LabHost {
    /// Every dialable lab host, in address order.
    pub const ALL: [Self; 5] = [
        Self::Bitcoind,
        Self::Lnd,
        Self::Cln,
        Self::Strfry,
        Self::Nutshell,
    ];

    /// The exact Compose service name, also used as HTTP and TLS authority.
    pub fn name(self) -> &'static str {
        match self {
            Self::Bitcoind => "bitcoind",
            Self::Lnd => "lnd",
            Self::Cln => "cln",
            Self::Strfry => "strfry",
            Self::Nutshell => "nutshell",
        }
    }

    /// The literal Compose address. No name lookup is needed.
    pub fn addr(self) -> Ipv4Addr {
        let last = match self {
            Self::Bitcoind => 10,
            Self::Lnd => 11,
            Self::Cln => 12,
            Self::Strfry => 13,
            Self::Nutshell => 14,
        };
        Ipv4Addr::new(172, 29, 208, last)
    }

    /// Looks up an exact, lowercase lab name.
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|host| host.name() == text)
    }
}

/// A port on one of the five lab hosts.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct LabTarget {
    /// Fixed destination host.
    pub host: LabHost,
    /// TCP destination port.
    pub port: u16,
}

impl LabTarget {
    pub(crate) fn addr(self) -> SocketAddr {
        (self.host.addr(), self.port).into()
    }
}

/// Maximum endpoints in one target list.
pub const MAX_TARGETS: usize = 16;

/// A target list error. Item numbers start at one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TargetError {
    /// The input was empty.
    Empty,
    /// The input exceeded the target limit.
    TooMany,
    /// The item was missing its host or port separator.
    BadItem {
        /// One-based item number.
        index: usize,
    },
    /// The host was outside the fixed table.
    UnknownHost {
        /// One-based item number.
        index: usize,
    },
    /// The port was not a canonical decimal number in 1–65535.
    BadPort {
        /// One-based item number.
        index: usize,
    },
    /// The host and port already appeared in the list.
    Duplicate {
        /// One-based item number.
        index: usize,
    },
}

impl fmt::Display for TargetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("the lab target list is empty"),
            Self::TooMany => f.write_str("too many lab targets"),
            Self::BadItem { index } => write!(f, "lab target {index} must be a host and port"),
            Self::UnknownHost { index } => write!(f, "lab target {index} has an unknown host"),
            Self::BadPort { index } => write!(f, "lab target {index} has an invalid port"),
            Self::Duplicate { index } => write!(f, "lab target {index} is repeated"),
        }
    }
}

impl std::error::Error for TargetError {}

/// Parses a comma-separated list of exact lab names and canonical ports.
pub fn parse_lab_targets(text: &str) -> Result<Vec<LabTarget>, TargetError> {
    if text.is_empty() {
        return Err(TargetError::Empty);
    }
    let mut targets = Vec::new();
    for (offset, item) in text.split(',').enumerate() {
        if offset == MAX_TARGETS {
            return Err(TargetError::TooMany);
        }
        let index = offset + 1;
        let (host, port) = item.split_once(':').ok_or(TargetError::BadItem { index })?;
        let host = LabHost::parse(host).ok_or(TargetError::UnknownHost { index })?;
        if port.starts_with('0') || !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(TargetError::BadPort { index });
        }
        let port = port.parse().map_err(|_| TargetError::BadPort { index })?;
        let target = LabTarget { host, port };
        if targets.contains(&target) {
            return Err(TargetError::Duplicate { index });
        }
        targets.push(target);
    }
    Ok(targets)
}
