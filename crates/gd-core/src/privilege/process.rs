use std::fmt;

/// What the caller learned about Guard Dog's own process.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProcessFacts {
    /// Effective user ID.
    pub euid: u32,
    /// Bits set in the effective Linux capability mask.
    pub effective_capabilities: u64,
    /// Bits set in the permitted Linux capability mask.
    pub permitted_capabilities: u64,
    /// Privileged groups the process belongs to.
    pub privileged_groups: Vec<PrivilegedGroup>,
    /// Raw runtime sockets the process can write to.
    pub writable_sockets: Vec<RuntimeSocket>,
    /// Known unrestricted credential paths that are readable or allow unauthenticated RPC.
    pub accessible_credentials: Vec<CredentialPath>,
}

impl ProcessFacts {
    /// Starts with an effective user ID and no positive evidence of other privileges.
    pub fn new(euid: u32) -> Self {
        Self {
            euid,
            effective_capabilities: 0,
            permitted_capabilities: 0,
            privileged_groups: Vec::new(),
            writable_sockets: Vec::new(),
            accessible_credentials: Vec::new(),
        }
    }
}

/// A group Guard Dog must not belong to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivilegedGroup {
    /// The Docker runtime group.
    Docker,
    /// The Podman runtime group.
    Podman,
    /// The LXD runtime group.
    Lxd,
    /// The sudo administrator group.
    Sudo,
    /// The wheel administrator group.
    Wheel,
    /// The adm system group.
    Adm,
}

impl PrivilegedGroup {
    /// The checked group names in refusal order.
    pub const ALL: [Self; 6] = [
        Self::Docker,
        Self::Podman,
        Self::Lxd,
        Self::Sudo,
        Self::Wheel,
        Self::Adm,
    ];

    /// The exact local group name to look up.
    pub fn name(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Podman => "podman",
            Self::Lxd => "lxd",
            Self::Sudo => "sudo",
            Self::Wheel => "wheel",
            Self::Adm => "adm",
        }
    }
}

/// A container runtime's raw management socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeSocket {
    /// Docker's management socket.
    Docker,
    /// Podman's management socket.
    Podman,
}

/// A local path that would give Guard Dog unrestricted access to a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialPath {
    /// Bitcoin Core's full-access RPC cookie.
    BitcoinCookie,
    /// Core Lightning's unauthenticated RPC socket.
    ClnRpc,
}

/// A reason Guard Dog's own process is unsafe to start.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// The process runs as root (user ID 0).
    RunningAsRoot,
    /// At least one capability is effective.
    EffectiveCapabilities,
    /// At least one capability is permitted.
    PermittedCapabilities,
    /// The process belongs to a privileged group.
    PrivilegedGroup(PrivilegedGroup),
    /// The process can write to a raw container runtime socket.
    WritableSocket(RuntimeSocket),
    /// The process has access to an unrestricted credential path.
    AccessibleCredential(CredentialPath),
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RunningAsRoot => f.write_str(
                "Guard Dog never runs as root: a watchdog with full control of the machine is itself something to guard against. \
                 Start it as its own unprivileged user (the packaged service does this with User=guard-dog).",
            ),
            Self::EffectiveCapabilities => f.write_str(
                "Guard Dog has effective Linux capabilities. Start it with empty AmbientCapabilities= and CapabilityBoundingSet= in its service and remove any file capabilities from its executable.",
            ),
            Self::PermittedCapabilities => f.write_str(
                "Guard Dog has permitted Linux capabilities. Start it with an empty CapabilityBoundingSet= and remove any file capabilities from its executable.",
            ),
            Self::PrivilegedGroup(group) => write!(
                f,
                "Guard Dog belongs to the {} group. Remove that group from the Guard Dog account and its service settings, then restart the service.",
                group.name(),
            ),
            Self::WritableSocket(runtime) => {
                let name = match runtime {
                    RuntimeSocket::Docker => "Docker",
                    RuntimeSocket::Podman => "Podman",
                };
                write!(
                    f,
                    "Guard Dog can write to the raw {name} socket. Remove direct socket access from the Guard Dog account and use a read-only socket proxy.",
                )
            }
            Self::AccessibleCredential(CredentialPath::BitcoinCookie) => f.write_str(
                "Guard Dog can read Bitcoin Core's full-access .cookie. Remove the account's access to that file and give it a separate rpcauth login limited to getnetworkinfo and getblockchaininfo.",
            ),
            Self::AccessibleCredential(CredentialPath::ClnRpc) => f.write_str(
                "Guard Dog can access Core Lightning's unauthenticated lightning-rpc socket. Remove direct socket access from its account and use clnrest with a rune restricted to getinfo and pnum=0.",
            ),
        }
    }
}

impl std::error::Error for Refusal {}

/// Refuses an unsafe start. Returns every refusal supported by the supplied facts in a fixed order.
pub fn check(facts: &ProcessFacts) -> Result<(), Vec<Refusal>> {
    let mut refusals = Vec::new();
    if facts.euid == 0 {
        refusals.push(Refusal::RunningAsRoot);
    }
    if facts.effective_capabilities != 0 {
        refusals.push(Refusal::EffectiveCapabilities);
    }
    if facts.permitted_capabilities != 0 {
        refusals.push(Refusal::PermittedCapabilities);
    }
    for group in PrivilegedGroup::ALL {
        if facts.privileged_groups.contains(&group) {
            refusals.push(Refusal::PrivilegedGroup(group));
        }
    }
    for socket in [RuntimeSocket::Docker, RuntimeSocket::Podman] {
        if facts.writable_sockets.contains(&socket) {
            refusals.push(Refusal::WritableSocket(socket));
        }
    }
    for path in [CredentialPath::BitcoinCookie, CredentialPath::ClnRpc] {
        if facts.accessible_credentials.contains(&path) {
            refusals.push(Refusal::AccessibleCredential(path));
        }
    }
    if refusals.is_empty() {
        Ok(())
    } else {
        Err(refusals)
    }
}
