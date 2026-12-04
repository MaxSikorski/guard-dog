//! Checks the process before startup can open credentials or make connections.

use gd_core::privilege::{self, PrivilegedGroup, ProcessFacts, Refusal};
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
    /// Core Lightning's unauthenticated RPC socket, if its path is known.
    pub cln_rpc: Option<&'a Path>,
}

/// A privilege check that could not be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlindSpot {
    /// The group name had no valid local definition in /etc/group.
    Group(PrivilegedGroup),
    /// Linux capability, group and path checks are unavailable on this platform.
    LinuxChecksUnavailable,
    /// The platform does not expose an effective user ID to this check.
    EffectiveUidUnavailable,
}

impl fmt::Display for BlindSpot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Group(group) => write!(f, "could not check group {}", group.name()),
            Self::LinuxChecksUnavailable => f.write_str(
                "could not check Linux capabilities, groups or path access on this platform",
            ),
            Self::EffectiveUidUnavailable => {
                f.write_str("could not check the effective user ID on this platform")
            }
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
        /// Checks whose evidence was unavailable.
        blind_spots: Vec<BlindSpot>,
    },
    /// Required Linux evidence could not be gathered.
    EvidenceUnavailable(&'static str),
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
            Self::EvidenceUnavailable(what) => write!(
                f,
                "Guard Dog could not check {what}. Check that the service can inspect its own privileges."
            ),
        }
    }
}

impl std::error::Error for Error {}

/// Gathers process evidence and runs startup only if the process passes the policy.
/// Startup receives any blind spots and must still prove its credentials narrow.
/// Path probes check permissions without opening credentials or connecting to sockets.
pub fn run<T>(paths: &Paths<'_>, startup: impl FnOnce(Vec<BlindSpot>) -> T) -> Result<T, Error> {
    #[cfg(target_os = "linux")]
    {
        let (facts, blind_spots) = linux_facts(paths)?;
        run_checked(&facts, blind_spots, startup)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = paths;
        let blind_spots = vec![BlindSpot::LinuxChecksUnavailable];
        if let Some(euid) = crate::effective_uid() {
            run_checked(&ProcessFacts::new(euid), blind_spots, startup)
        } else {
            let mut blind_spots = blind_spots;
            blind_spots.push(BlindSpot::EffectiveUidUnavailable);
            Ok(startup(blind_spots))
        }
    }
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

#[cfg(target_os = "linux")]
fn linux_facts(paths: &Paths<'_>) -> Result<(ProcessFacts, Vec<BlindSpot>), Error> {
    use gd_core::privilege::{CredentialPath, RuntimeSocket};
    use rustix::{
        fs::Access,
        process::{getegid, geteuid, getgid, getgroups, getuid},
    };
    use std::fs;

    let euid = geteuid().as_raw();
    let mut facts = ProcessFacts::new(euid);
    if euid == 0 || getuid().is_root() {
        return Err(Error::Refused {
            reasons: vec![Refusal::RunningAsRoot],
            blind_spots: Vec::new(),
        });
    }

    let status = fs::read("/proc/thread-self/status").ok();
    (facts.effective_capabilities, facts.permitted_capabilities) = status
        .as_deref()
        .and_then(capability_masks)
        .ok_or(Error::EvidenceUnavailable(
            "Linux capabilities in /proc/thread-self/status",
        ))?;

    let gids: Vec<_> = getgroups()
        .map_err(|_| Error::EvidenceUnavailable("the process group IDs"))?
        .into_iter()
        .chain([getegid(), getgid()])
        .map(|gid| gid.as_raw())
        .collect();
    let group_file = fs::read("/etc/group").unwrap_or_default();
    let (memberships, unchecked) = privileged_groups(&group_file, &gids);
    facts.privileged_groups = memberships;

    let user_docker = format!("/run/user/{euid}/docker.sock");
    let user_podman = format!("/run/user/{euid}/podman/podman.sock");
    for (runtime, location, defaults, configured) in [
        (
            RuntimeSocket::Docker,
            "access to the raw Docker socket",
            ["/var/run/docker.sock", user_docker.as_str()],
            paths.docker_socket,
        ),
        (
            RuntimeSocket::Podman,
            "access to the raw Podman socket",
            ["/run/podman/podman.sock", user_podman.as_str()],
            paths.podman_socket,
        ),
    ] {
        for path in defaults.into_iter().map(Path::new).chain(configured) {
            if is_socket(path, location)? && has_access(path, Access::WRITE_OK, location)? {
                facts.writable_sockets.push(runtime);
                break;
            }
        }
    }

    if let Some(path) = paths.bitcoin_cookie
        && has_access(path, Access::READ_OK, "access to Bitcoin Core's .cookie")?
    {
        facts
            .accessible_credentials
            .push(CredentialPath::BitcoinCookie);
    }
    if let Some(path) = paths.cln_rpc {
        let location = "access to Core Lightning's lightning-rpc socket";
        // On Linux, write permission on a Unix socket can also allow connecting.
        if has_access(path, Access::READ_OK, location)?
            || (is_socket(path, location)? && has_access(path, Access::WRITE_OK, location)?)
        {
            facts.accessible_credentials.push(CredentialPath::ClnRpc);
        }
    }

    Ok((facts, unchecked.into_iter().map(BlindSpot::Group).collect()))
}

#[cfg(target_os = "linux")]
fn is_socket(path: &Path, location: &'static str) -> Result<bool, Error> {
    // The Linux key-store dependency gd-notify enables rustix's fs feature.
    use rustix::fs::{FileType, stat};

    path_result(
        stat(path).map(|metadata| FileType::from_raw_mode(metadata.st_mode) == FileType::Socket),
        location,
    )
}

#[cfg(target_os = "linux")]
fn has_access(
    path: &Path,
    access: rustix::fs::Access,
    location: &'static str,
) -> Result<bool, Error> {
    use rustix::fs::{AtFlags, CWD, accessat};

    path_result(
        accessat(CWD, path, access, AtFlags::EACCESS).map(|()| true),
        location,
    )
}

#[cfg(target_os = "linux")]
fn path_result(result: rustix::io::Result<bool>, location: &'static str) -> Result<bool, Error> {
    use rustix::io::Errno;

    match result {
        Ok(matches) => Ok(matches),
        Err(Errno::ACCESS | Errno::NOENT | Errno::NOTDIR | Errno::ROFS) => Ok(false),
        Err(_) => Err(Error::EvidenceUnavailable(location)),
    }
}

#[cfg(any(target_os = "linux", test))]
fn capability_masks(status: &[u8]) -> Option<(u64, u64)> {
    fn mask(status: &[u8], key: &[u8]) -> Option<u64> {
        let mut matches = status
            .split(|&byte| byte == b'\n')
            .filter_map(|line| line.strip_prefix(key));
        let hex = matches.next()?.trim_ascii();
        if matches.next().is_some() || !hex.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        u64::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()
    }

    Some((mask(status, b"CapEff:")?, mask(status, b"CapPrm:")?))
}

#[cfg(any(target_os = "linux", test))]
fn privileged_groups(file: &[u8], gids: &[u32]) -> (Vec<PrivilegedGroup>, Vec<PrivilegedGroup>) {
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
        let mut candidates = file
            .split(|&byte| byte == b'\n')
            .filter_map(|line| local_gid(line, group.name().as_bytes()))
            .peekable();
        if candidates.peek().is_none() {
            unchecked.push(group);
        } else if candidates.any(|gid| gids.contains(&gid)) {
            memberships.push(group);
        }
    }
    (memberships, unchecked)
}

#[cfg(test)]
mod tests {
    use super::{capability_masks, privileged_groups};
    use gd_core::privilege::PrivilegedGroup::{Adm, Docker, Lxd, Podman, Sudo, Wheel};

    #[test]
    fn capability_status_requires_both_valid_masks() {
        assert_eq!(
            capability_masks(
                b"Name:\tfixture\nCapPrm:\t8000000000000000\nCapEff:\t0000000000000001\n"
            ),
            Some((1, 1 << 63)),
        );
        for status in [
            &b"CapEff:\t0\n"[..],
            b"CapEff:\t0\nCapPrm:\t0\nCapPrm:\t1\n",
            b"CapEff:\t0\nCapPrm:\t+1\n",
            b"CapEff:\t0\nCapPrm:\t10000000000000000\n",
        ] {
            assert_eq!(capability_masks(status), None);
        }
    }

    #[test]
    fn privileged_group_file_uses_exact_names_and_numeric_membership() {
        let file = b"# group fixture\ndocker:x:100:\npodman:x:101:someone\nwheel:x:102:\n\
                     adm:x:+103:\nsudo:x:104::\nlxd:x:4294967296:\nother:x:10000:\n\
                     adm-other:x:103:\n";
        // The listed usernames are irrelevant. The process belongs to the numeric GIDs.
        assert_eq!(
            privileged_groups(file, &[100, 102, 103, 104, 10000]),
            (vec![Docker, Wheel], vec![Lxd, Sudo, Adm]),
        );
        assert_eq!(
            privileged_groups(file, &[101]),
            (vec![Podman], vec![Lxd, Sudo, Adm]),
        );
        assert_eq!(
            privileged_groups(b"", &[100]),
            (vec![], vec![Docker, Podman, Lxd, Sudo, Wheel, Adm])
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_preflight_uses_real_process_and_path_evidence() {
        use super::{Error, Paths, run};
        use gd_core::privilege::{CredentialPath, Refusal};
        use rustix::process::{geteuid, getuid};
        use std::path::Path;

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
            assert!(reasons.contains(&Refusal::AccessibleCredential(
                CredentialPath::BitcoinCookie
            )));
        }
    }
}
