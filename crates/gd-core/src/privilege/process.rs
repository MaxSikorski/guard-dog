use std::fmt;

/// What the caller learned about Guard Dog's own process.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProcessFacts {
    /// Every user ID the process holds: on Linux its real, effective, saved and
    /// filesystem IDs. An empty list counts as root, because a user ID nobody read
    /// never passes.
    pub user_ids: Vec<u32>,
    /// The process's own group IDs, not its supplementary groups: on Linux its real,
    /// effective, saved and filesystem IDs. Empty when the caller could not read them,
    /// which the caller reports as a blind spot.
    pub group_ids: Vec<u32>,
    /// Bits set in the effective Linux capability mask.
    pub effective_capabilities: u64,
    /// Bits set in the permitted Linux capability mask.
    pub permitted_capabilities: u64,
    /// Privileged groups the process belongs to, through any group ID it holds.
    pub privileged_groups: Vec<PrivilegedGroup>,
    /// Raw runtime sockets the process can write to.
    pub writable_sockets: Vec<RuntimeSocket>,
    /// Known unrestricted credential paths that are readable or allow unauthenticated RPC.
    pub accessible_credentials: Vec<CredentialPath>,
}

impl ProcessFacts {
    /// Starts with one user ID and no positive evidence of other privileges.
    pub fn new(uid: u32) -> Self {
        Self {
            user_ids: vec![uid],
            group_ids: Vec::new(),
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
    /// The root group, which owns most system files.
    Root,
    /// The Docker runtime group.
    Docker,
    /// The Podman runtime group.
    Podman,
    /// The LXD runtime group.
    Lxd,
    /// The Incus administrator group.
    IncusAdmin,
    /// The libvirt virtual machine group.
    Libvirt,
    /// The sudo administrator group.
    Sudo,
    /// The wheel administrator group.
    Wheel,
    /// The adm system group.
    Adm,
    /// The disk group, which reads and writes raw disks.
    Disk,
}

impl PrivilegedGroup {
    /// The checked groups in refusal order.
    pub const ALL: [Self; 10] = [
        Self::Root,
        Self::Docker,
        Self::Podman,
        Self::Lxd,
        Self::IncusAdmin,
        Self::Libvirt,
        Self::Sudo,
        Self::Wheel,
        Self::Adm,
        Self::Disk,
    ];

    /// The exact local group name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::Docker => "docker",
            Self::Podman => "podman",
            Self::Lxd => "lxd",
            Self::IncusAdmin => "incus-admin",
            Self::Libvirt => "libvirt",
            Self::Sudo => "sudo",
            Self::Wheel => "wheel",
            Self::Adm => "adm",
            Self::Disk => "disk",
        }
    }

    /// The group ID when the system fixes it, so no lookup by name is needed: the
    /// root group is always 0.
    pub fn fixed_id(self) -> Option<u32> {
        match self {
            Self::Root => Some(0),
            _ => None,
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
    /// containerd's management socket.
    Containerd,
}

impl RuntimeSocket {
    /// Every runtime socket in refusal order.
    pub const ALL: [Self; 3] = [Self::Docker, Self::Podman, Self::Containerd];

    /// What the socket is called in messages.
    pub fn name(self) -> &'static str {
        match self {
            Self::Docker => "the raw Docker socket",
            Self::Podman => "the raw Podman socket",
            Self::Containerd => "the raw containerd socket",
        }
    }
}

/// A local path that would give Guard Dog unrestricted access to a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialPath {
    /// Bitcoin Core's full-access RPC cookie.
    BitcoinCookie,
    /// LND's admin macaroon, which allows every call.
    LndAdminMacaroon,
    /// Core Lightning's unauthenticated RPC socket.
    ClnRpc,
}

impl CredentialPath {
    /// Every credential path in refusal order.
    pub const ALL: [Self; 3] = [Self::BitcoinCookie, Self::LndAdminMacaroon, Self::ClnRpc];

    /// What the path is called in messages.
    pub fn name(self) -> &'static str {
        match self {
            Self::BitcoinCookie => "Bitcoin Core's .cookie",
            Self::LndAdminMacaroon => "LND's admin.macaroon",
            Self::ClnRpc => "Core Lightning's lightning-rpc socket",
        }
    }
}

/// A reason Guard Dog's own process is unsafe to start.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// The process runs as root (user ID 0), or its user ID is unknown.
    RunningAsRoot,
    /// The process's user or group IDs differ, so it could switch to one whose
    /// access the other checks did not see.
    SwitchableIds,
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
            Self::SwitchableIds => f.write_str(
                "Guard Dog's real, effective, saved and filesystem user or group IDs differ, so it could switch to one whose access these checks did not see. \
                 Start it directly as its own user and group (the packaged service does this with User=guard-dog), never through a setuid or setgid program.",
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
            Self::WritableSocket(RuntimeSocket::Containerd) => f.write_str(
                "Guard Dog can write to the raw containerd socket, which controls every container. \
                 Remove the Guard Dog account's access to it; Guard Dog reads containers only through a read-only Docker or Podman socket proxy.",
            ),
            Self::WritableSocket(runtime) => write!(
                f,
                "Guard Dog can write to {}. Remove direct socket access from the Guard Dog account and use a read-only socket proxy.",
                runtime.name(),
            ),
            Self::AccessibleCredential(CredentialPath::BitcoinCookie) => f.write_str(
                "Guard Dog can read Bitcoin Core's full-access .cookie. Remove the account's access to that file and give Guard Dog its own rpcauth login, \
                 limited with rpcwhitelist to getnetworkinfo and getblockchaininfo and with rpcwhitelistdefault=0.",
            ),
            Self::AccessibleCredential(CredentialPath::LndAdminMacaroon) => f.write_str(
                "Guard Dog can read LND's admin.macaroon, which allows every call on your node. Remove the account's access to that file, \
                 then bake a macaroon with only info:read and give Guard Dog that one (`lncli bakemacaroon info:read`).",
            ),
            Self::AccessibleCredential(CredentialPath::ClnRpc) => f.write_str(
                "Guard Dog can access Core Lightning's unauthenticated lightning-rpc socket. Remove direct socket access from its account and use clnrest \
                 with a rune with restrictions method=getinfo and pnum=0 (`lightning-cli createrune restrictions='[[\"method=getinfo\"],[\"pnum=0\"]]'`).",
            ),
        }
    }
}

impl std::error::Error for Refusal {}

/// Refuses an unsafe start. Returns every refusal supported by the supplied facts in a fixed order.
pub fn check(facts: &ProcessFacts) -> Result<(), Vec<Refusal>> {
    let mut refusals = Vec::new();
    if facts.user_ids.is_empty() || facts.user_ids.contains(&0) {
        refusals.push(Refusal::RunningAsRoot);
    }
    if differ(&facts.user_ids) || differ(&facts.group_ids) {
        refusals.push(Refusal::SwitchableIds);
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
    for socket in RuntimeSocket::ALL {
        if facts.writable_sockets.contains(&socket) {
            refusals.push(Refusal::WritableSocket(socket));
        }
    }
    for path in CredentialPath::ALL {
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

fn differ(ids: &[u32]) -> bool {
    ids.iter().any(|id| Some(id) != ids.first())
}
