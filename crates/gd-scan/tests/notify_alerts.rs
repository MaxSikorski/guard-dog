//! Checks the notification content and the guard before the key store.
#![allow(clippy::unwrap_used)]

use gd_core::Untrusted;
use gd_scan::{
    ScanError,
    lnd::{LndSource, scan_lnd_with_euid},
    lnd_rest::LndCall,
    notify::{Chain, alerts, send},
};
use std::{net::SocketAddr, path::Path};

struct Fake(&'static str);

impl LndSource for Fake {
    fn addr(&self) -> SocketAddr {
        "127.0.0.1:8080".parse().unwrap()
    }

    fn get(&self, call: LndCall) -> Result<Untrusted<String>, ScanError> {
        Ok(Untrusted::new(match call {
            LndCall::State => r#"{"state":"SERVER_ACTIVE"}"#.to_owned(),
            LndCall::Version => r#"{"version":"0.20.0-beta"}"#.to_owned(),
            LndCall::GetInfo => format!(
                r#"{{"chains":[{{"chain":"bitcoin","network":"{}"}}]}}"#,
                self.0
            ),
        }))
    }
}

#[test]
fn signet_findings_become_two_alerts() {
    let report = scan_lnd_with_euid(&Fake("signet"), None).unwrap();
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
    let dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("absent-state-{}", std::process::id()));
    assert!(!dir.exists());
    let report = scan_lnd_with_euid(&Fake("mainnet"), None).unwrap();
    assert!(matches!(
        send(&report, "unused", &dir),
        Err(ScanError::NotifyRefused)
    ));
    assert!(!dir.exists());
}

#[cfg(not(target_os = "linux"))]
#[test]
fn signet_reaches_the_unsupported_platform_error() {
    // The public generator point, used here only as a syntactically valid recipient.
    let public = gd_notify::encoding::hex32(
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    )
    .unwrap();
    let recipient = gd_notify::encoding::npub_encode(&public);
    let report = scan_lnd_with_euid(&Fake("signet"), None).unwrap();
    assert!(matches!(
        send(&report, &recipient, Path::new("unused")),
        Err(ScanError::Notify(
            gd_notify::NotifyError::UnsupportedPlatform
        ))
    ));
}
