//! Startup ordering tests with no credentials, sockets or lab.

use std::cell::Cell;

use gd_core::privilege::{CredentialPath, PrivilegedGroup, ProcessFacts, Refusal};
use gd_scan::preflight::{BlindSpot, Error, Paths, run, run_with_facts};

#[test]
fn preflight_refuses_before_open_or_dial() {
    let credential_opens = Cell::new(0);
    let connection_attempts = Cell::new(0);
    let startup = |_| {
        credential_opens.set(credential_opens.get() + 1);
        connection_attempts.set(connection_attempts.get() + 1);
    };

    let mut facts = ProcessFacts::new(1000);
    facts.permitted_capabilities = 1;
    assert_eq!(
        run_with_facts(&facts, vec![], startup),
        Err(Error::Refused {
            reasons: vec![Refusal::PermittedCapabilities],
            blind_spots: vec![],
        }),
    );
    assert_eq!(credential_opens.get(), 0);
    assert_eq!(connection_attempts.get(), 0);

    assert_eq!(
        run_with_facts(&ProcessFacts::new(1000), vec![], startup),
        Ok(())
    );
    assert_eq!(credential_opens.get(), 1);
    assert_eq!(connection_attempts.get(), 1);

    // The production entry point, on this machine's own evidence. A readable
    // stand-in for Bitcoin Core's cookie (this test program) must stop it on Linux.
    let cookie = std::env::current_exe().unwrap();
    let mut paths = Paths::default();
    paths.bitcoin_cookie = Some(&cookie);
    let seen = Cell::new(None);
    let result = run(&paths, |blind_spots| {
        seen.set(Some(blind_spots.clone()));
        startup(blind_spots);
    });
    if cfg!(target_os = "linux") {
        let Err(Error::Refused { reasons, .. }) = &result else {
            panic!("Linux preflight let a readable cookie through: {result:?}");
        };
        assert!(
            reasons.contains(&Refusal::AccessibleCredential(
                CredentialPath::BitcoinCookie
            )) || reasons == &[Refusal::RunningAsRoot],
            "{reasons:?}",
        );
        assert_eq!(credential_opens.get(), 1);
        assert_eq!(connection_attempts.get(), 1);
    } else if result.is_ok() {
        // Elsewhere the Linux checks cannot run: startup goes on only with that
        // blind spot in hand, never as a silent pass.
        let blind_spots = seen.take().unwrap();
        assert!(blind_spots.contains(&BlindSpot::LinuxChecksUnavailable));
        assert_eq!(credential_opens.get(), 2);
    } else {
        assert_eq!(credential_opens.get(), 1);
    }
}

#[test]
fn unknown_group_is_reported_without_refusing_startup() {
    let gap = BlindSpot::Group(PrivilegedGroup::Docker);
    let seen = run_with_facts(&ProcessFacts::new(1000), vec![gap], |blind_spots| {
        blind_spots
    });
    assert_eq!(seen, Ok(vec![gap]));
    assert_eq!(gap.to_string(), "could not check group docker");

    let mut facts = ProcessFacts::new(1000);
    facts.effective_capabilities = 1;
    let error = run_with_facts(&facts, vec![gap], |_| ()).unwrap_err();
    assert!(error.to_string().contains("could not check group docker"));
}

/// Binds real Unix sockets and sets their modes, so the Linux permission and
/// socket checks run against the kernel. Core Lightning's socket is the probe:
/// it counts when readable, or when writable and really a socket.
#[cfg(target_os = "linux")]
#[test]
fn linux_socket_modes_decide_lightning_rpc_access() {
    use std::{
        fs,
        os::unix::{fs::PermissionsExt, net::UnixListener},
        path::Path,
    };

    if rustix::process::geteuid().is_root() {
        // Root can use every file, and the root refusal comes first.
        return;
    }
    let dir = std::env::temp_dir().join(format!("gd-preflight-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir(&dir).unwrap();
    let socket = dir.join("lightning-rpc");
    let _listener = UnixListener::bind(&socket).unwrap();
    let file = dir.join("plain-file");
    fs::write(&file, b"").unwrap();

    let reached = |path: &Path, mode: u32| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        let mut paths = Paths::default();
        paths.cln_rpc = Some(path);
        match run(&paths, |_| ()) {
            Ok(()) => false,
            Err(Error::Refused { reasons, .. }) => {
                reasons.contains(&Refusal::AccessibleCredential(CredentialPath::ClnRpc))
            }
            Err(error) => panic!("{error}"),
        }
    };
    let seen = [
        reached(&socket, 0o600),
        reached(&socket, 0o200),
        reached(&socket, 0o000),
        reached(&file, 0o200),
        reached(&file, 0o400),
    ];
    fs::remove_dir_all(dir).unwrap();
    assert_eq!(seen, [true, true, false, false, true]);
}
