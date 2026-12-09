//! Checks the process before startup can open credentials or make connections.
//!
//! Every piece of evidence goes through one rule, the function `evidence`: it is
//! present, not applicable (nothing is there to check), or unavailable. Unavailable
//! evidence refuses startup, so a check that cannot read its evidence never passes,
//! and a configured path that is not there is a blind spot startup reports.

use gd_core::privilege::{
    self, CredentialPath, PrivilegedGroup, ProcessFacts, Refusal, RuntimeSocket,
};
#[cfg(any(target_os = "linux", test))]
use std::{ffi::OsString, io, path::PathBuf};
use std::{fmt, path::Path};

/// Known local paths from trusted configuration.
#[derive(Default)]
#[non_exhaustive]
pub struct Paths<'a> {
    /// Additional raw Docker socket path, if configured.
    pub docker_socket: Option<&'a Path>,
    /// Additional raw Podman socket path, if configured.
    pub podman_socket: Option<&'a Path>,
    /// Bitcoin Core's unrestricted RPC cookie, if its path is known.
    pub bitcoin_cookie: Option<&'a Path>,
    /// LND's admin macaroon, if its path is known.
    pub lnd_admin_macaroon: Option<&'a Path>,
    /// Core Lightning's unauthenticated RPC socket, if its path is known.
    pub cln_rpc: Option<&'a Path>,
}

/// A path whose access preflight checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// A container runtime's raw socket.
    Socket(RuntimeSocket),
    /// A credential path with unrestricted access to a node.
    Credential(CredentialPath),
}

impl Target {
    fn name(self) -> &'static str {
        match self {
            Self::Socket(socket) => socket.name(),
            Self::Credential(path) => path.name(),
        }
    }
}

/// Evidence a check needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The thread's own status file, /proc/thread-self/status.
    ProcessStatus,
    /// The local group file, /etc/group.
    GroupFile,
    /// A socket or credential path, at its usual place or as configured.
    Path(Target),
    /// The effective user ID, on a system with no way to read it.
    EffectiveUid,
}

/// A privilege check that could not be made. Startup goes on and reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlindSpot {
    /// No-new-privileges is off, so a setuid program could still raise the process's privileges.
    CanRegainPrivileges,
    /// The group has no valid local definition in /etc/group, or there is no /etc/group.
    Group(PrivilegedGroup),
    /// A configured path was not there to check.
    NotPresent(Target),
    /// Linux capability, ID, group and path checks are unavailable on this platform.
    LinuxChecksUnavailable,
}

impl fmt::Display for BlindSpot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CanRegainPrivileges => f.write_str(
                "this process could regain privileges through setuid programs; run Guard Dog under the provided service unit with NoNewPrivileges=yes",
            ),
            Self::Group(group) => write!(f, "could not check group {}", group.name()),
            Self::NotPresent(target) => {
                write!(f, "could not check {}: file not present", target.name())
            }
            Self::LinuxChecksUnavailable => f.write_str(
                "could not check capabilities, saved and filesystem IDs, groups or path access on this platform; these checks need Linux",
            ),
        }
    }
}

/// Why preflight stopped startup.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// Privilege refusals in policy order.
    Refused {
        /// The process facts that made startup unsafe.
        reasons: Vec<Refusal>,
        /// Checks that could not be made, reported with the refusal.
        blind_spots: Vec<BlindSpot>,
    },
    /// Evidence a check needs could not be read, so the check cannot pass.
    EvidenceUnavailable(Source),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused {
                reasons,
                blind_spots,
            } => {
                for (i, refusal) in reasons.iter().enumerate() {
                    if i > 0 {
                        writeln!(f)?;
                    }
                    write!(f, "{refusal}")?;
                }
                for blind_spot in blind_spots {
                    write!(f, "\n{blind_spot}")?;
                }
                Ok(())
            }
            Self::EvidenceUnavailable(Source::ProcessStatus) => f.write_str(
                "Guard Dog could not read its own user IDs, groups and capabilities from /proc/thread-self/status, so it did not start. \
                 Run it on Linux 4.10 or newer, with /proc mounted and readable by its account.",
            ),
            Self::EvidenceUnavailable(Source::GroupFile) => f.write_str(
                "Guard Dog could not read /etc/group to see whether its account is in a privileged group, so it did not start. \
                 Let its account read /etc/group, as every account normally can.",
            ),
            Self::EvidenceUnavailable(Source::Path(target)) => write!(
                f,
                "Guard Dog could not check whether it can use {}, so it did not start. \
                 Check that path, in Guard Dog's settings or at its usual place: no file where a folder should be, no symlink loop, \
                 a mounted and working file system, and no sandbox rule that stops Guard Dog checking file permissions.",
                target.name(),
            ),
            Self::EvidenceUnavailable(Source::EffectiveUid) => f.write_str(
                "Guard Dog could not read its effective user ID on this system, so it did not start. Run it on Linux.",
            ),
        }
    }
}

impl std::error::Error for Error {}

/// Gathers process evidence and runs startup only if the process passes the policy.
/// Startup receives any blind spots and must still prove its credentials narrow.
/// Path probes check permissions without opening credentials or connecting to sockets.
///
/// Linux keeps user IDs, groups and capabilities per thread, and the evidence is
/// the calling thread's own: call this on the thread that goes on to start Guard
/// Dog, before it starts any other thread.
pub fn run<T>(paths: &Paths<'_>, startup: impl FnOnce(Vec<BlindSpot>) -> T) -> Result<T, Error> {
    #[cfg(target_os = "linux")]
    {
        preflight(&System, paths, startup)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = paths;
        elsewhere(crate::effective_uid(), startup)
    }
}

/// Outside Linux only the effective user ID can be checked, and startup gets the
/// rest as a blind spot. With no effective user ID at all, nothing can pass.
#[cfg(any(not(target_os = "linux"), test))]
fn elsewhere<T>(euid: Option<u32>, startup: impl FnOnce(Vec<BlindSpot>) -> T) -> Result<T, Error> {
    let euid = euid.ok_or(Error::EvidenceUnavailable(Source::EffectiveUid))?;
    run_checked(
        &ProcessFacts::new(euid),
        vec![BlindSpot::LinuxChecksUnavailable],
        startup,
    )
}

fn run_checked<T>(
    facts: &ProcessFacts,
    blind_spots: Vec<BlindSpot>,
    startup: impl FnOnce(Vec<BlindSpot>) -> T,
) -> Result<T, Error> {
    match privilege::check(facts) {
        Ok(()) => Ok(startup(blind_spots)),
        Err(reasons) => Err(Error::Refused {
            reasons,
            blind_spots,
        }),
    }
}

/// Exercises startup ordering with supplied evidence. For tests only.
#[cfg(feature = "test-support")]
pub fn run_with_facts<T>(
    facts: &ProcessFacts,
    blind_spots: Vec<BlindSpot>,
    startup: impl FnOnce(Vec<BlindSpot>) -> T,
) -> Result<T, Error> {
    run_checked(facts, blind_spots, startup)
}

#[cfg(any(target_os = "linux", test))]
const STATUS: &str = "/proc/thread-self/status";
#[cfg(any(target_os = "linux", test))]
const GROUP_FILE: &str = "/etc/group";

/// Whether a path probe asks about reading or writing.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    Read,
    Write,
}

/// Where preflight reads its evidence: the real system on Linux, a fake in tests.
#[cfg(any(target_os = "linux", test))]
trait Host {
    /// A small system file, whole.
    fn read(&self, path: &Path) -> io::Result<Vec<u8>>;
    /// Whether the kernel's permission check lets this process read or write the
    /// path with its effective IDs. Its "no" (EACCES) is the answer `Ok(false)`.
    fn may(&self, path: &Path, access: Access) -> io::Result<bool>;
    /// Whether the path, following symlinks, is a Unix socket.
    fn is_socket(&self, path: &Path) -> io::Result<bool>;
    /// An environment variable the operator set.
    fn var(&self, name: &str) -> Option<OsString>;
}

/// The one rule every evidence read goes through. The evidence is present
/// (`Ok(Some)`); not applicable when the file or socket does not exist (`Ok(None)`,
/// and each caller says what that means); or unavailable for any other error,
/// which refuses startup and names the source.
#[cfg(any(target_os = "linux", test))]
fn evidence<T>(source: Source, result: io::Result<T>) -> Result<Option<T>, Error> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Error::EvidenceUnavailable(source)),
    }
}

#[cfg(any(target_os = "linux", test))]
fn preflight<T>(
    host: &impl Host,
    paths: &Paths<'_>,
    startup: impl FnOnce(Vec<BlindSpot>) -> T,
) -> Result<T, Error> {
    let (facts, blind_spots) = gather(host, paths)?;
    run_checked(&facts, blind_spots, startup)
}

#[cfg(any(target_os = "linux", test))]
fn gather(host: &impl Host, paths: &Paths<'_>) -> Result<(ProcessFacts, Vec<BlindSpot>), Error> {
    use CredentialPath::{BitcoinCookie, ClnRpc, LndAdminMacaroon};

    let status = evidence(Source::ProcessStatus, host.read(Path::new(STATUS)))?
        .and_then(|file| Status::parse(&file))
        .ok_or(Error::EvidenceUnavailable(Source::ProcessStatus))?;
    if status.uids.contains(&0) {
        return Err(Error::Refused {
            reasons: vec![Refusal::RunningAsRoot],
            blind_spots: Vec::new(),
        });
    }
    let [_, euid, _, _] = status.uids;
    let mut facts = ProcessFacts::new(euid);
    facts.user_ids = status.uids.to_vec();
    facts.group_ids = status.gids.to_vec();
    facts.effective_capabilities = status.effective_capabilities;
    facts.permitted_capabilities = status.permitted_capabilities;

    let mut blind_spots = Vec::new();
    // An empty bounding set still lets a setuid-root program give user ID 0, so
    // no-new-privileges alone decides whether privileges can come back.
    if !status.no_new_privs {
        blind_spots.push(BlindSpot::CanRegainPrivileges);
    }

    let group_file = evidence(Source::GroupFile, host.read(Path::new(GROUP_FILE)))?;
    let gids: Vec<u32> = status.gids.iter().chain(&status.groups).copied().collect();
    let (memberships, unchecked) = privileged_groups(group_file.as_deref(), &gids);
    facts.privileged_groups = memberships;
    blind_spots.extend(unchecked.into_iter().map(BlindSpot::Group));

    for (runtime, path, configured) in socket_paths(host, euid, paths) {
        if facts.writable_sockets.contains(&runtime) {
            continue;
        }
        match writable_socket(host, &path, Target::Socket(runtime))? {
            Some(true) => facts.writable_sockets.push(runtime),
            Some(false) => {}
            None if configured => {
                blind_spots.push(BlindSpot::NotPresent(Target::Socket(runtime)));
            }
            None => {}
        }
    }

    for (credential, path) in [
        (BitcoinCookie, paths.bitcoin_cookie),
        (LndAdminMacaroon, paths.lnd_admin_macaroon),
        (ClnRpc, paths.cln_rpc),
    ] {
        let Some(path) = path else { continue };
        let target = Target::Credential(credential);
        let mut usable = evidence(Source::Path(target), host.may(path, Access::Read))?;
        // On Linux, write permission on a Unix socket is what allows connecting.
        if credential == ClnRpc && usable == Some(false) {
            usable = writable_socket(host, path, target)?;
        }
        match usable {
            Some(true) => facts.accessible_credentials.push(credential),
            Some(false) => {}
            None => blind_spots.push(BlindSpot::NotPresent(target)),
        }
    }

    Ok((facts, blind_spots))
}

/// Whether the process can write to a socket at `path`, or `None` when nothing is there.
#[cfg(any(target_os = "linux", test))]
fn writable_socket(host: &impl Host, path: &Path, target: Target) -> Result<Option<bool>, Error> {
    let source = Source::Path(target);
    match evidence(source, host.may(path, Access::Write))? {
        Some(true) => evidence(source, host.is_socket(path)),
        other => Ok(other),
    }
}

/// The usual places of the raw runtime sockets, then the configured ones (marked `true`).
#[cfg(any(target_os = "linux", test))]
fn socket_paths(
    host: &impl Host,
    euid: u32,
    paths: &Paths<'_>,
) -> Vec<(RuntimeSocket, PathBuf, bool)> {
    use RuntimeSocket::{Containerd, Docker, Podman};

    // Folders the operator controls. Only absolute ones count, as the XDG rules
    // say, and they are never printed.
    let folder = |name| {
        host.var(name)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    let runtime_dir = folder("XDG_RUNTIME_DIR");
    let home = folder("HOME");
    let user_run = PathBuf::from(format!("/run/user/{euid}"));

    let mut docker = vec![
        PathBuf::from("/var/run/docker.sock"),
        PathBuf::from("/run/docker.sock"),
        user_run.join("docker.sock"),
    ];
    docker.extend(runtime_dir.iter().map(|dir| dir.join("docker.sock")));
    docker.extend(
        home.iter()
            .map(|home| home.join(".docker/desktop/docker.sock")),
    );
    let mut podman = vec![
        PathBuf::from("/run/podman/podman.sock"),
        PathBuf::from("/var/run/podman/podman.sock"),
        user_run.join("podman/podman.sock"),
    ];
    podman.extend(runtime_dir.iter().map(|dir| dir.join("podman/podman.sock")));
    let containerd = vec![
        PathBuf::from("/run/containerd/containerd.sock"),
        PathBuf::from("/var/run/containerd/containerd.sock"),
    ];

    let usual =
        |runtime, list: Vec<PathBuf>| list.into_iter().map(move |path| (runtime, path, false));
    let configured =
        |runtime, path: Option<&Path>| path.map(|path| (runtime, path.to_path_buf(), true));
    usual(Docker, docker)
        .chain(configured(Docker, paths.docker_socket))
        .chain(usual(Podman, podman))
        .chain(configured(Podman, paths.podman_socket))
        .chain(usual(Containerd, containerd))
        .collect()
}

/// What preflight reads about its own thread from /proc/thread-self/status.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, PartialEq, Eq)]
struct Status {
    /// Real, effective, saved and filesystem user IDs.
    uids: [u32; 4],
    /// Real, effective, saved and filesystem group IDs.
    gids: [u32; 4],
    /// Supplementary group IDs.
    groups: Vec<u32>,
    effective_capabilities: u64,
    permitted_capabilities: u64,
    no_new_privs: bool,
}

#[cfg(any(target_os = "linux", test))]
impl Status {
    /// Every field must appear exactly once and be well formed (Linux 4.10 or newer).
    fn parse(file: &[u8]) -> Option<Self> {
        fn field<'a>(file: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
            let mut values = file
                .split(|&byte| byte == b'\n')
                .filter_map(|line| line.strip_prefix(key));
            let value = values.next()?.trim_ascii();
            values.next().is_none().then_some(value)
        }
        fn ids(value: &[u8]) -> Option<Vec<u32>> {
            value
                .split(u8::is_ascii_whitespace)
                .filter(|id| !id.is_empty())
                .map(|id| {
                    if !id.iter().all(u8::is_ascii_digit) {
                        return None;
                    }
                    std::str::from_utf8(id).ok()?.parse().ok()
                })
                .collect()
        }
        fn mask(value: &[u8]) -> Option<u64> {
            if !value.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            u64::from_str_radix(std::str::from_utf8(value).ok()?, 16).ok()
        }

        Some(Self {
            uids: ids(field(file, b"Uid:")?)?.try_into().ok()?,
            gids: ids(field(file, b"Gid:")?)?.try_into().ok()?,
            groups: ids(field(file, b"Groups:")?)?,
            effective_capabilities: mask(field(file, b"CapEff:")?)?,
            permitted_capabilities: mask(field(file, b"CapPrm:")?)?,
            no_new_privs: match field(file, b"NoNewPrivs:")? {
                b"0" => false,
                b"1" => true,
                _ => return None,
            },
        })
    }
}

/// The privileged groups the process belongs to, and those it could not check.
/// `file` is /etc/group, or `None` when the system has none.
#[cfg(any(target_os = "linux", test))]
fn privileged_groups(
    file: Option<&[u8]>,
    gids: &[u32],
) -> (Vec<PrivilegedGroup>, Vec<PrivilegedGroup>) {
    fn local_gid(line: &[u8], name: &[u8]) -> Option<u32> {
        let mut fields = line.split(|&byte| byte == b':');
        if fields.next()? != name {
            return None;
        }
        let _password = fields.next()?;
        let gid = fields.next()?;
        let _members = fields.next()?;
        if fields.next().is_some() || !gid.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(gid).ok()?.parse().ok()
    }

    let mut memberships = Vec::new();
    let mut unchecked = Vec::new();
    for group in PrivilegedGroup::ALL {
        let defined: Vec<u32> = match (group.fixed_id(), file) {
            (Some(gid), _) => vec![gid],
            (None, Some(file)) => file
                .split(|&byte| byte == b'\n')
                .filter_map(|line| local_gid(line, group.name().as_bytes()))
                .collect(),
            (None, None) => Vec::new(),
        };
        if defined.is_empty() {
            unchecked.push(group);
        } else if defined.iter().any(|gid| gids.contains(gid)) {
            memberships.push(group);
        }
    }
    (memberships, unchecked)
}

/// The real system, read with no `unsafe`, nothing opened but the two small files.
#[cfg(target_os = "linux")]
struct System;

#[cfg(target_os = "linux")]
impl Host for System {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        use std::io::Read;

        const LIMIT: u64 = 4 << 20;
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take(LIMIT + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > LIMIT {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        Ok(bytes)
    }

    fn may(&self, path: &Path, access: Access) -> io::Result<bool> {
        use rustix::{
            fs::{self, AtFlags, CWD},
            io::Errno,
        };

        let mode = match access {
            Access::Read => fs::Access::READ_OK,
            Access::Write => fs::Access::WRITE_OK,
        };
        match fs::accessat(CWD, path, mode, AtFlags::EACCESS) {
            Ok(()) => Ok(true),
            Err(Errno::ACCESS) => Ok(false),
            Err(errno) => Err(errno.into()),
        }
    }

    fn is_socket(&self, path: &Path) -> io::Result<bool> {
        use rustix::fs::{FileType, stat};

        Ok(FileType::from_raw_mode(stat(path)?.st_mode) == FileType::Socket)
    }

    fn var(&self, name: &str) -> Option<OsString> {
        std::env::var_os(name)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Access, BlindSpot, Error, GROUP_FILE, Host, Paths, STATUS, Source, Status, Target,
        elsewhere, preflight, privileged_groups,
    };
    use gd_core::privilege::{
        CredentialPath::{self, BitcoinCookie, ClnRpc, LndAdminMacaroon},
        PrivilegedGroup::{
            self, Adm, Disk, Docker, IncusAdmin, Libvirt, Lxd, Podman, Root, Sudo, Wheel,
        },
        Refusal,
        RuntimeSocket::{self, Containerd},
    };
    use std::{
        cell::RefCell,
        ffi::OsString,
        io::{self, ErrorKind},
        path::{Path, PathBuf},
    };

    /// An unprivileged thread, shaped like the kernel's own file.
    const UNPRIVILEGED: &str = "Name:\tguard-dog\nUmask:\t0077\nState:\tR (running)\n\
        Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nFDSize:\t64\nGroups:\t1000 \n\
        CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n\
        CapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n";
    /// Every named privileged group defined, none of them the process's.
    const GROUPS: &str = "root:x:0:\nadm:x:4:syslog\ndisk:x:6:\nwheel:x:10:\nsudo:x:27:\n\
        lxd:x:990:\nincus-admin:x:991:\nlibvirt:x:992:\ndocker:x:993:\npodman:x:994:\n\
        guard-dog:x:1000:\n";

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Call {
        Read(PathBuf),
        May(PathBuf, Access),
        IsSocket(PathBuf),
    }

    #[derive(Debug, Clone, Copy)]
    struct Node {
        socket: bool,
        read: bool,
        write: bool,
    }

    /// A socket the process can connect to (mode 0200 for its user).
    const SOCKET: Node = Node {
        socket: true,
        read: false,
        write: true,
    };
    /// A file or socket the process cannot use.
    const LOCKED: Node = Node {
        socket: false,
        read: false,
        write: false,
    };
    /// A plain file the process can write but not read.
    const WRITABLE_FILE: Node = Node {
        socket: false,
        read: false,
        write: true,
    };
    /// A plain file the process can read.
    const READABLE: Node = Node {
        socket: false,
        read: true,
        write: false,
    };

    struct Fake {
        status: Result<String, ErrorKind>,
        group: Result<&'static str, ErrorKind>,
        nodes: Vec<(PathBuf, Result<Node, ErrorKind>)>,
        vars: Vec<(&'static str, &'static str)>,
        fail: Option<(usize, ErrorKind)>,
        calls: RefCell<Vec<Call>>,
    }

    impl Fake {
        fn new() -> Self {
            Self {
                status: Ok(UNPRIVILEGED.to_string()),
                group: Ok(GROUPS),
                nodes: Vec::new(),
                vars: Vec::new(),
                fail: None,
                calls: RefCell::default(),
            }
        }

        fn node(mut self, path: &str, node: Result<Node, ErrorKind>) -> Self {
            self.nodes.push((path.into(), node));
            self
        }

        fn status_line(mut self, key: &str, value: &str) -> Self {
            let status = self.status.unwrap_or_default();
            let start = status.find(&format!("\n{key}\t")).unwrap() + 1;
            let end = start + status[start..].find('\n').unwrap();
            self.status = Ok(format!(
                "{}{key}\t{value}{}",
                &status[..start],
                &status[end..]
            ));
            self
        }

        fn record(&self, call: Call) -> io::Result<()> {
            let mut calls = self.calls.borrow_mut();
            calls.push(call);
            match self.fail {
                Some((index, kind)) if index + 1 == calls.len() => Err(kind.into()),
                _ => Ok(()),
            }
        }

        fn find(&self, path: &Path) -> io::Result<Node> {
            match self.nodes.iter().find(|(known, _)| known == path) {
                Some((_, node)) => node.map_err(io::Error::from),
                None => Err(ErrorKind::NotFound.into()),
            }
        }

        fn outcome(&self, paths: &Paths<'_>) -> Result<Vec<BlindSpot>, Error> {
            preflight(self, paths, |blind_spots| blind_spots)
        }
    }

    impl Host for Fake {
        fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
            self.record(Call::Read(path.into()))?;
            if path == Path::new(STATUS) {
                self.status
                    .clone()
                    .map(String::into_bytes)
                    .map_err(io::Error::from)
            } else if path == Path::new(GROUP_FILE) {
                self.group
                    .map(|text| text.as_bytes().to_vec())
                    .map_err(io::Error::from)
            } else {
                Err(ErrorKind::NotFound.into())
            }
        }

        fn may(&self, path: &Path, access: Access) -> io::Result<bool> {
            self.record(Call::May(path.into(), access))?;
            let node = self.find(path)?;
            Ok(match access {
                Access::Read => node.read,
                Access::Write => node.write,
            })
        }

        fn is_socket(&self, path: &Path) -> io::Result<bool> {
            self.record(Call::IsSocket(path.into()))?;
            Ok(self.find(path)?.socket)
        }

        fn var(&self, name: &str) -> Option<OsString> {
            self.vars
                .iter()
                .find(|(known, _)| *known == name)
                .map(|(_, value)| value.into())
        }
    }

    fn refused(
        reasons: Vec<Refusal>,
        blind_spots: Vec<BlindSpot>,
    ) -> Result<Vec<BlindSpot>, Error> {
        Err(Error::Refused {
            reasons,
            blind_spots,
        })
    }

    fn unavailable(source: Source) -> Result<Vec<BlindSpot>, Error> {
        Err(Error::EvidenceUnavailable(source))
    }

    fn credential(path: CredentialPath) -> Target {
        Target::Credential(path)
    }

    fn socket(runtime: RuntimeSocket) -> Target {
        Target::Socket(runtime)
    }

    /// Every privileged group that is looked up by name, as blind spots.
    fn named_groups() -> Vec<BlindSpot> {
        PrivilegedGroup::ALL
            .into_iter()
            .filter(|group| group.fixed_id().is_none())
            .map(BlindSpot::Group)
            .collect()
    }

    const DOCKER: &str = "/srv/docker.sock";
    const PODMAN: &str = "/srv/podman.sock";
    const COOKIE: &str = "/srv/bitcoin/.cookie";
    const MACAROON: &str = "/srv/lnd/admin.macaroon";
    const CLN: &str = "/srv/cln/lightning-rpc";

    fn configured() -> Paths<'static> {
        Paths {
            docker_socket: Some(Path::new(DOCKER)),
            podman_socket: Some(Path::new(PODMAN)),
            bitcoin_cookie: Some(Path::new(COOKIE)),
            lnd_admin_macaroon: Some(Path::new(MACAROON)),
            cln_rpc: Some(Path::new(CLN)),
        }
    }

    /// Every socket place for an operator with XDG_RUNTIME_DIR=/run/xdg and
    /// HOME=/home/user, in probe order; `true` marks a configured one.
    const SOCKET_PLACES: [(RuntimeSocket, &str, bool); 13] = [
        (RuntimeSocket::Docker, "/var/run/docker.sock", false),
        (RuntimeSocket::Docker, "/run/docker.sock", false),
        (RuntimeSocket::Docker, "/run/user/1000/docker.sock", false),
        (RuntimeSocket::Docker, "/run/xdg/docker.sock", false),
        (
            RuntimeSocket::Docker,
            "/home/user/.docker/desktop/docker.sock",
            false,
        ),
        (RuntimeSocket::Docker, DOCKER, true),
        (RuntimeSocket::Podman, "/run/podman/podman.sock", false),
        (RuntimeSocket::Podman, "/var/run/podman/podman.sock", false),
        (
            RuntimeSocket::Podman,
            "/run/user/1000/podman/podman.sock",
            false,
        ),
        (RuntimeSocket::Podman, "/run/xdg/podman/podman.sock", false),
        (RuntimeSocket::Podman, PODMAN, true),
        (Containerd, "/run/containerd/containerd.sock", false),
        (Containerd, "/var/run/containerd/containerd.sock", false),
    ];

    fn operator_vars(fake: Fake) -> Fake {
        Fake {
            vars: vec![("XDG_RUNTIME_DIR", "/run/xdg"), ("HOME", "/home/user")],
            ..fake
        }
    }

    /// Every path exists, so every probe runs and every answer is a pass: writable
    /// files that are not sockets, and credentials the process cannot use.
    fn every_probe_runs() -> Fake {
        let mut fake = operator_vars(Fake::new());
        for (_, path, _) in SOCKET_PLACES {
            fake = fake.node(path, Ok(WRITABLE_FILE));
        }
        fake.node(COOKIE, Ok(LOCKED))
            .node(MACAROON, Ok(LOCKED))
            .node(CLN, Ok(WRITABLE_FILE))
    }

    #[derive(Debug, Clone)]
    enum Missing {
        /// The evidence is required: a missing file refuses startup.
        Refuses,
        /// Nothing at a usual place means nothing to refuse.
        Passes,
        /// Startup goes on and reports these blind spots.
        Reports(Vec<BlindSpot>),
    }

    #[test]
    fn every_evidence_read_follows_the_one_rule() {
        let mut table = vec![
            (
                Call::Read(STATUS.into()),
                Source::ProcessStatus,
                Missing::Refuses,
            ),
            (
                Call::Read(GROUP_FILE.into()),
                Source::GroupFile,
                Missing::Reports(named_groups()),
            ),
        ];
        for (runtime, path, configured) in SOCKET_PLACES {
            let missing = if configured {
                Missing::Reports(vec![BlindSpot::NotPresent(socket(runtime))])
            } else {
                Missing::Passes
            };
            let source = Source::Path(socket(runtime));
            table.push((
                Call::May(path.into(), Access::Write),
                source,
                missing.clone(),
            ));
            table.push((Call::IsSocket(path.into()), source, missing));
        }
        for (path, file) in [(BitcoinCookie, COOKIE), (LndAdminMacaroon, MACAROON)] {
            let missing = Missing::Reports(vec![BlindSpot::NotPresent(credential(path))]);
            table.push((
                Call::May(file.into(), Access::Read),
                Source::Path(credential(path)),
                missing,
            ));
        }
        let cln = Missing::Reports(vec![BlindSpot::NotPresent(credential(ClnRpc))]);
        for call in [
            Call::May(CLN.into(), Access::Read),
            Call::May(CLN.into(), Access::Write),
            Call::IsSocket(CLN.into()),
        ] {
            table.push((call, Source::Path(credential(ClnRpc)), cln.clone()));
        }

        // The table lists every evidence read preflight makes, in order.
        let fake = every_probe_runs();
        assert_eq!(fake.outcome(&configured()), Ok(vec![]));
        let calls: Vec<Call> = table.iter().map(|(call, ..)| call.clone()).collect();
        assert_eq!(*fake.calls.borrow(), calls);

        for (index, (call, source, missing)) in table.into_iter().enumerate() {
            for kind in [
                ErrorKind::PermissionDenied,
                ErrorKind::ReadOnlyFilesystem,
                ErrorKind::NotADirectory,
                ErrorKind::InvalidData,
                ErrorKind::FileTooLarge,
                ErrorKind::Other,
            ] {
                let fake = Fake {
                    fail: Some((index, kind)),
                    ..every_probe_runs()
                };
                assert_eq!(
                    fake.outcome(&configured()),
                    unavailable(source),
                    "{call:?} failing with {kind:?} must refuse startup",
                );
            }
            let fake = Fake {
                fail: Some((index, ErrorKind::NotFound)),
                ..every_probe_runs()
            };
            let expected = match missing {
                Missing::Refuses => unavailable(source),
                Missing::Passes => Ok(vec![]),
                Missing::Reports(blind_spots) => Ok(blind_spots),
            };
            assert_eq!(fake.outcome(&configured()), expected, "{call:?} not found");
        }
    }

    #[test]
    fn unreadable_group_file_refuses_and_a_missing_one_is_a_blind_spot() {
        for kind in [ErrorKind::PermissionDenied, ErrorKind::Other] {
            let fake = Fake {
                group: Err(kind),
                ..Fake::new()
            };
            assert_eq!(
                fake.outcome(&Paths::default()),
                unavailable(Source::GroupFile)
            );
        }
        let error = Error::EvidenceUnavailable(Source::GroupFile).to_string();
        assert!(error.contains("Let its account read /etc/group"), "{error}");

        // A system with no /etc/group (NSS only): every named group is a blind spot,
        // and the root group, fixed at ID 0, is still checked.
        let fake = Fake {
            group: Err(ErrorKind::NotFound),
            ..Fake::new()
        };
        assert_eq!(fake.outcome(&Paths::default()), Ok(named_groups()));
        let fake = Fake {
            group: Err(ErrorKind::NotFound),
            ..Fake::new().status_line("Groups:", "0 1000")
        };
        assert_eq!(
            fake.outcome(&Paths::default()),
            refused(vec![Refusal::PrivilegedGroup(Root)], named_groups()),
        );
    }

    #[test]
    fn missing_configured_paths_are_listed_blind_spots() {
        let blind_spots = Fake::new().outcome(&configured()).unwrap();
        assert_eq!(
            blind_spots,
            [
                BlindSpot::NotPresent(socket(RuntimeSocket::Docker)),
                BlindSpot::NotPresent(socket(RuntimeSocket::Podman)),
                BlindSpot::NotPresent(credential(BitcoinCookie)),
                BlindSpot::NotPresent(credential(LndAdminMacaroon)),
                BlindSpot::NotPresent(credential(ClnRpc)),
            ],
        );
        let shown: Vec<String> = blind_spots.iter().map(ToString::to_string).collect();
        assert_eq!(
            shown,
            [
                "could not check the raw Docker socket: file not present",
                "could not check the raw Podman socket: file not present",
                "could not check Bitcoin Core's .cookie: file not present",
                "could not check LND's admin.macaroon: file not present",
                "could not check Core Lightning's lightning-rpc socket: file not present",
            ],
        );
        // Not configured, not checked, so nothing to report.
        assert_eq!(Fake::new().outcome(&Paths::default()), Ok(vec![]));
    }

    #[test]
    fn read_only_file_system_refuses_instead_of_passing() {
        let fake = Fake::new().node("/var/run/docker.sock", Err(ErrorKind::ReadOnlyFilesystem));
        assert_eq!(
            fake.outcome(&Paths::default()),
            unavailable(Source::Path(socket(RuntimeSocket::Docker))),
        );
        let fake = Fake::new().node(COOKIE, Err(ErrorKind::ReadOnlyFilesystem));
        let paths = Paths {
            bitcoin_cookie: Some(Path::new(COOKIE)),
            ..Paths::default()
        };
        let error = fake.outcome(&paths).unwrap_err();
        assert_eq!(
            error,
            Error::EvidenceUnavailable(Source::Path(credential(BitcoinCookie)))
        );
        assert!(
            error
                .to_string()
                .starts_with("Guard Dog could not check whether it can use Bitcoin Core's .cookie, so it did not start."),
            "{error}",
        );
    }

    #[test]
    fn every_user_and_group_id_counts() {
        let root = refused(vec![Refusal::RunningAsRoot], vec![]);
        for (slot, fields) in [
            "0\t1000\t1000\t1000",
            "1000\t0\t1000\t1000",
            "1000\t1000\t0\t1000",
            "1000\t1000\t1000\t0",
        ]
        .into_iter()
        .enumerate()
        {
            let fake = Fake::new().status_line("Uid:", fields);
            assert_eq!(fake.outcome(&Paths::default()), root, "root in slot {slot}");
        }
        // A saved group ID of docker: in the group, and able to switch to it.
        let fake = Fake::new().status_line("Gid:", "1000\t1000\t993\t1000");
        assert_eq!(
            fake.outcome(&Paths::default()),
            refused(
                vec![Refusal::SwitchableIds, Refusal::PrivilegedGroup(Docker)],
                vec![]
            ),
        );
        // A saved user ID that is not root still lets the process switch to it.
        let fake = Fake::new().status_line("Uid:", "1000\t1000\t1001\t1000");
        assert_eq!(
            fake.outcome(&Paths::default()),
            refused(vec![Refusal::SwitchableIds], vec![]),
        );
        let fake = Fake::new().status_line("Groups:", "1000 6");
        assert_eq!(
            fake.outcome(&Paths::default()),
            refused(vec![Refusal::PrivilegedGroup(Disk)], vec![]),
        );
        for (key, value) in [
            ("Uid:", "1000\t1000\t1000"),
            ("Gid:", "1000\t1000\t1000\t1000\t1000"),
            ("Uid:", "1000\t1000\t1000\t-1"),
            ("Groups:", "1000 x"),
        ] {
            let fake = Fake::new().status_line(key, value);
            assert_eq!(
                fake.outcome(&Paths::default()),
                unavailable(Source::ProcessStatus),
                "{key} {value}",
            );
        }
        let fake = Fake {
            status: Ok(UNPRIVILEGED.replace("Gid:", "Gidx:")),
            ..Fake::new()
        };
        assert_eq!(
            fake.outcome(&Paths::default()),
            unavailable(Source::ProcessStatus)
        );
    }

    #[test]
    fn status_parser_needs_every_field_exactly_once() {
        let full = "Uid:\t1\t2\t3\t4\nGid:\t5\t6\t7\t8\nGroups:\t9 10 \n\
                    CapPrm:\t8000000000000000\nCapEff:\t0000000000000001\nNoNewPrivs:\t0\n";
        assert_eq!(
            Status::parse(full.as_bytes()),
            Some(Status {
                uids: [1, 2, 3, 4],
                gids: [5, 6, 7, 8],
                groups: vec![9, 10],
                effective_capabilities: 1,
                permitted_capabilities: 1 << 63,
                no_new_privs: false,
            }),
        );
        let no_groups = full.replace("Groups:\t9 10 ", "Groups:\t");
        assert_eq!(
            Status::parse(no_groups.as_bytes()).map(|status| status.groups),
            Some(vec![])
        );
        for (from, to) in [
            ("Uid:\t1\t2\t3\t4\n", ""),
            ("NoNewPrivs:\t0\n", ""),
            ("NoNewPrivs:\t0", "NoNewPrivs:\t2"),
            ("CapEff:\t0000000000000001\n", "CapEff:\t1\nCapEff:\t1\n"),
            ("CapPrm:\t8000000000000000", "CapPrm:\t+1"),
            ("CapPrm:\t8000000000000000", "CapPrm:\t10000000000000000"),
            ("Gid:\t5\t6\t7\t8", "Gid:\t5\t6\t7\t4294967296"),
            ("Groups:\t9 10 ", "Groups:\t9,10"),
        ] {
            let broken = full.replace(from, to);
            assert_ne!(broken, full);
            assert_eq!(Status::parse(broken.as_bytes()), None, "{broken:?}");
        }
    }

    #[test]
    fn privileged_group_file_uses_exact_names_and_numeric_membership() {
        let file = b"# group fixture\ndocker:x:100:\npodman:x:101:someone\nwheel:x:102:\n\
                     adm:x:+103:\nsudo:x:104::\nlxd:x:4294967296:\nother:x:10000:\n\
                     adm-other:x:103:\ndisk:x:6:\nincus-admin:x:105:\nlibvirt:x:106:\n";
        let unchecked = vec![Lxd, Sudo, Adm];
        // The listed usernames are irrelevant. The process belongs to the numeric GIDs.
        assert_eq!(
            privileged_groups(Some(file), &[100, 102, 103, 104, 10000]),
            (vec![Docker, Wheel], unchecked.clone()),
        );
        assert_eq!(
            privileged_groups(Some(file), &[101]),
            (vec![Podman], unchecked.clone())
        );
        assert_eq!(
            privileged_groups(Some(file), &[0, 6, 105, 106]),
            (vec![Root, IncusAdmin, Libvirt, Disk], unchecked),
        );
        let every_named = vec![
            Docker, Podman, Lxd, IncusAdmin, Libvirt, Sudo, Wheel, Adm, Disk,
        ];
        assert_eq!(
            privileged_groups(Some(b""), &[100]),
            (vec![], every_named.clone())
        );
        assert_eq!(privileged_groups(None, &[0]), (vec![Root], every_named));
    }

    #[test]
    fn root_disk_incus_and_libvirt_groups_are_refused() {
        let fake = Fake::new().status_line("Groups:", "0 6 991 992 1000");
        let groups = [Root, IncusAdmin, Libvirt, Disk].map(Refusal::PrivilegedGroup);
        assert_eq!(
            fake.outcome(&Paths::default()),
            refused(groups.to_vec(), vec![])
        );
    }

    #[test]
    fn readable_admin_macaroon_is_refused() {
        let paths = Paths {
            lnd_admin_macaroon: Some(Path::new(MACAROON)),
            ..Paths::default()
        };
        let fake = Fake::new().node(MACAROON, Ok(READABLE));
        let refusal = Refusal::AccessibleCredential(LndAdminMacaroon);
        assert_eq!(fake.outcome(&paths), refused(vec![refusal.clone()], vec![]));
        assert!(
            refusal
                .to_string()
                .contains("bake a macaroon with only info:read and give Guard Dog that one")
        );
        assert_eq!(
            Fake::new().node(MACAROON, Ok(LOCKED)).outcome(&paths),
            Ok(vec![])
        );
    }

    #[test]
    fn no_new_privileges_off_is_a_blind_spot() {
        let fake = Fake::new().status_line("NoNewPrivs:", "0");
        assert_eq!(
            fake.outcome(&Paths::default()),
            Ok(vec![BlindSpot::CanRegainPrivileges])
        );
        assert_eq!(
            BlindSpot::CanRegainPrivileges.to_string(),
            "this process could regain privileges through setuid programs; \
             run Guard Dog under the provided service unit with NoNewPrivileges=yes",
        );
        // An empty bounding set does not help: a setuid-root program still gives user ID 0.
        let fake = Fake::new()
            .status_line("NoNewPrivs:", "0")
            .status_line("CapBnd:", "0000000000000000");
        assert_eq!(
            fake.outcome(&Paths::default()),
            Ok(vec![BlindSpot::CanRegainPrivileges])
        );
    }

    #[test]
    fn usual_socket_places_cover_run_containerd_desktop_and_xdg() {
        for (runtime, path, configured) in SOCKET_PLACES {
            if configured {
                continue;
            }
            let fake = operator_vars(Fake::new()).node(path, Ok(SOCKET));
            assert_eq!(
                fake.outcome(&Paths::default()),
                refused(vec![Refusal::WritableSocket(runtime)], vec![]),
                "{path}",
            );
        }
        // A writable plain file is not a socket, and a socket Guard Dog cannot write is no risk.
        let fake = Fake::new()
            .node("/run/docker.sock", Ok(WRITABLE_FILE))
            .node("/run/containerd/containerd.sock", Ok(LOCKED));
        assert_eq!(fake.outcome(&Paths::default()), Ok(vec![]));

        // A relative XDG_RUNTIME_DIR or HOME is ignored, and the operator's folders never show.
        let fake = Fake {
            vars: vec![("XDG_RUNTIME_DIR", "run/xdg"), ("HOME", "home/user")],
            ..Fake::new()
        };
        assert_eq!(fake.outcome(&Paths::default()), Ok(vec![]));
        assert!(
            fake.calls
                .borrow()
                .iter()
                .all(|call| !format!("{call:?}").contains("xdg")
                    && !format!("{call:?}").contains("home"))
        );
        let fake = operator_vars(Fake::new()).node("/run/xdg/docker.sock", Ok(SOCKET));
        let shown = fake.outcome(&Paths::default()).unwrap_err().to_string();
        assert!(
            !shown.contains("/run/xdg") && !shown.contains("/home"),
            "{shown}"
        );
    }

    #[test]
    fn lightning_rpc_counts_when_readable_or_a_writable_socket() {
        let paths = Paths {
            cln_rpc: Some(Path::new(CLN)),
            ..Paths::default()
        };
        let reached = refused(vec![Refusal::AccessibleCredential(ClnRpc)], vec![]);
        assert_eq!(Fake::new().node(CLN, Ok(READABLE)).outcome(&paths), reached);
        assert_eq!(Fake::new().node(CLN, Ok(SOCKET)).outcome(&paths), reached);
        assert_eq!(
            Fake::new().node(CLN, Ok(WRITABLE_FILE)).outcome(&paths),
            Ok(vec![])
        );
        assert_eq!(
            Fake::new().node(CLN, Ok(LOCKED)).outcome(&paths),
            Ok(vec![])
        );
    }

    #[test]
    fn outside_linux_only_a_known_effective_user_id_can_pass() {
        assert_eq!(
            elsewhere(None, |blind_spots| blind_spots),
            unavailable(Source::EffectiveUid)
        );
        assert_eq!(
            elsewhere(Some(0), |blind_spots| blind_spots),
            refused(
                vec![Refusal::RunningAsRoot],
                vec![BlindSpot::LinuxChecksUnavailable]
            ),
        );
        assert_eq!(
            elsewhere(Some(1000), |blind_spots| blind_spots),
            Ok(vec![BlindSpot::LinuxChecksUnavailable])
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_preflight_uses_real_process_and_path_evidence() {
        use super::run;
        use rustix::process::{geteuid, getuid};

        // Use a readable kernel file as the stand-in for a known cookie path.
        let paths = Paths {
            bitcoin_cookie: Some(Path::new("/proc/thread-self/status")),
            ..Paths::default()
        };
        let error = run(&paths, |_| panic!("preflight allowed startup")).unwrap_err();
        let Error::Refused { reasons, .. } = error else {
            panic!("expected a privilege refusal, got {error}");
        };
        if geteuid().is_root() || getuid().is_root() {
            assert_eq!(reasons, [Refusal::RunningAsRoot]);
        } else {
            assert!(reasons.contains(&Refusal::AccessibleCredential(BitcoinCookie)));
        }
    }
}
