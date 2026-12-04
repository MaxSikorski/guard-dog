//! Checks the notification content and the guard before the key store.
#![allow(clippy::unwrap_used)]

use gd_core::Untrusted;
use gd_scan::{
    ScanError,
    lnd::{LndSource, scan_lnd_with_euid},
    lnd_rest::LndCall,
    notify::{Chain, SendError, alerts, send},
};
use std::{net::SocketAddr, path::PathBuf};

struct Fake {
    network: &'static str,
    version: &'static str,
}

fn affected(network: &'static str) -> Fake {
    Fake {
        network,
        version: "0.20.0-beta",
    }
}

impl LndSource for Fake {
    fn addr(&self) -> SocketAddr {
        "127.0.0.1:8080".parse().unwrap()
    }

    fn get(&self, call: LndCall) -> Result<Untrusted<String>, ScanError> {
        Ok(Untrusted::new(match call {
            LndCall::State => r#"{"state":"SERVER_ACTIVE"}"#.to_owned(),
            LndCall::Version => format!(r#"{{"version":"{}"}}"#, self.version),
            LndCall::GetInfo => format!(
                r#"{{"chains":[{{"chain":"bitcoin","network":"{}"}}]}}"#,
                self.network
            ),
        }))
    }
}

#[test]
fn signet_findings_become_two_alerts() {
    let report = scan_lnd_with_euid(&affected("signet"), None).unwrap();
    let alerts = alerts(&report, 0).unwrap();
    assert_eq!(alerts.len(), 2);
    for alert in alerts {
        assert_eq!(alert.chain(), Chain::Signet);
        let text = alert.render();
        assert!(text.starts_with("LND 0.20.0-beta on this node is affected by "));
        let spots: Vec<_> = text
            .lines()
            .filter_map(|line| line.strip_prefix("- "))
            .collect();
        assert_eq!(spots.len(), 3);
        assert!(spots.iter().all(|spot| spot.chars().count() <= 120));
    }
}

#[test]
fn mainnet_is_refused_before_the_key_store() {
    let dir = absent_state_dir();
    assert!(!dir.exists());
    let report = scan_lnd_with_euid(&affected("mainnet"), None).unwrap();
    assert!(matches!(
        send(&report, "unused", &dir),
        Err(SendError::Scan(ScanError::NotifyRefused))
    ));
    assert!(!dir.exists());
}

#[test]
fn no_findings_skip_the_key_store() {
    let dir = absent_state_dir();
    assert!(!dir.exists());
    let source = Fake {
        network: "signet",
        version: "0.20.8-beta",
    };
    let report = scan_lnd_with_euid(&source, None).unwrap();
    assert!(send(&report, "unused", &dir).unwrap().is_empty());
    assert!(!dir.exists());
}

fn absent_state_dir() -> PathBuf {
    std::env::temp_dir().join(format!("absent-state-{}", std::process::id()))
}

fn recipient() -> String {
    // The public generator point, used here only as a syntactically valid recipient.
    let public = gd_notify::encoding::hex32(
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    )
    .unwrap();
    gd_notify::encoding::npub_encode(&public)
}

#[test]
fn signet_with_findings_requires_an_existing_state_dir() {
    let dir = absent_state_dir().join("key's state");
    assert!(!dir.exists());
    let report = scan_lnd_with_euid(&affected("signet"), None).unwrap();
    let error = send(&report, &recipient(), &dir).unwrap_err();
    assert!(matches!(&error, SendError::MissingStateDir(path) if path == &dir));
    let hint = error.to_string();
    assert!(hint.contains("mkdir -p -m 700 -- '"));
    assert!(hint.ends_with(r"/key'\''s state'"));
    assert!(!dir.exists());
}

#[test]
fn unsafe_state_dir_has_no_copyable_hint() {
    let error = SendError::MissingStateDir(PathBuf::from("./line\nbreak"));
    let hint = error.to_string();
    assert!(hint.contains("--state-dir"));
    assert!(!hint.contains("mkdir"));
    assert!(!hint.contains("line\nbreak"));
}

#[cfg(not(target_os = "linux"))]
#[test]
fn signet_reaches_the_unsupported_platform_error() {
    let report = scan_lnd_with_euid(&affected("signet"), None).unwrap();
    assert!(matches!(
        send(
            &report,
            &recipient(),
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        ),
        Err(SendError::Scan(ScanError::Notify(
            gd_notify::NotifyError::UnsupportedPlatform
        )))
    ));
}
