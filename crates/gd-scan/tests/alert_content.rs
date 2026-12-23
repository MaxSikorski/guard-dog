//! Checks the final alert text built from LND findings without opening a socket.

use gd_core::Untrusted;
use gd_notify::{
    NotifyError,
    alert::plan_dms,
    content::{Shape, check},
};
use gd_scan::{
    ScanError,
    lnd::{LndSource, scan_lnd_with_corpus, scan_lnd_with_euid},
    lnd_rest::LndCall,
    notify::{Chain, alerts},
};
use std::{cell::RefCell, net::SocketAddr};

struct Fake {
    state: &'static str,
    version: &'static str,
    info: &'static str,
    calls: RefCell<Vec<LndCall>>,
}

impl LndSource for Fake {
    fn addr(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 8080))
    }

    fn get(&self, call: LndCall) -> Result<Untrusted<String>, ScanError> {
        self.calls.borrow_mut().push(call);
        Ok(Untrusted::new(match call {
            LndCall::State => format!(r#"{{"state":"{}"}}"#, self.state),
            LndCall::Version => format!(r#"{{"version":"{}"}}"#, self.version),
            LndCall::GetInfo => self.info.to_owned(),
        }))
    }
}

impl Fake {
    fn new(version: &'static str) -> Self {
        Self {
            state: "SERVER_ACTIVE",
            version,
            info: r#"{"chains":[{"chain":"bitcoin","network":"signet"}]}"#,
            calls: RefCell::default(),
        }
    }
}

#[test]
fn every_lnd_alert_passes_the_content_check() {
    // The same twelve scans as advisory_steps_reach_the_report_and_the_dm_whole.
    let versions = [
        "0.16.4-beta",
        "0.17.0-beta",
        "0.18.4-beta",
        "0.18.5-beta",
        "0.19.0-beta",
        "0.19.3-beta",
        "0.20.0-beta",
        "0.20.1-beta",
        "0.20.2-beta",
        "0.21.0-beta",
        "0.21.1-beta",
        "0.20.0-beta commit=x",
    ];
    let mut checked = 0;
    for (row, version) in versions.into_iter().enumerate() {
        let report = scan_lnd_with_euid(&Fake::new(version), Some(1000))
            .unwrap_or_else(|_| panic!("scan row {row}"));
        assert_eq!(report.chain(), Chain::Signet, "row {row}");
        let built = alerts(&report, 0).unwrap_or_else(|_| panic!("builder row {row}"));
        assert_eq!(built.len(), report.findings().len(), "row {row}");
        for alert in &built {
            assert_eq!(check(&alert.render()), Ok(()), "row {row} alert {checked}");
            checked += 1;
        }
        for (index, message) in plan_dms(&built).iter().enumerate() {
            assert_eq!(check(message), Ok(()), "row {row} message {index}");
        }
    }
    assert_eq!(checked, 26);
}

#[test]
fn a_planted_value_in_a_record_is_caught_through_the_real_builder() {
    let record = br#"{
        "id": "x_test-1",
        "modified": "2026-11-17T00:00:00Z",
        "summary": "Check the node.",
        "affected": [{
            "package": {"ecosystem": "Go", "name": "github.com/lightningnetwork/lnd"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.20.2-beta"}]}]
        }],
        "database_specific": {"guard_dog": {"playbook": ["Open the node at 10.0.0.1 first."]}}
    }"#;
    let report = scan_lnd_with_corpus(&Fake::new("0.20.0-beta"), Some(1000), &[("test", record)])
        .unwrap_or_else(|_| panic!("scan row 0 IpAddress"));
    let [finding] = report.findings() else {
        panic!("row 0 IpAddress expected one finding");
    };
    assert_eq!(
        check(finding.details().playbook().expose_untrusted()),
        Err(Shape::IpAddress),
        "row 0"
    );
    // The wording review rejects the synthetic record before message planning.
    assert!(
        matches!(
            alerts(&report, 0),
            Err(ScanError::Notify(NotifyError::Refused(_)))
        ),
        "row 0 IpAddress"
    );

    // A release candidate number comes from the node and passes wording review.
    let report = scan_lnd_with_euid(&Fake::new("0.18.3-beta.rc821432704172032000"), Some(1000))
        .unwrap_or_else(|_| panic!("scan row 1 ChannelId"));
    assert_eq!(report.chain(), Chain::Signet, "row 1 ChannelId");
    assert!(
        matches!(report.findings(), [first, second]
            if first.details().id() == "x_lightning-labs-2026-lnd-brontide-write-allocation-oom"
            && second.details().id() == "x_lightning-labs-2026-lnd-dns-bootstrap-type-assertion-panic"),
        "row 1 ChannelId"
    );
    let built = alerts(&report, 0).unwrap_or_else(|_| panic!("builder row 1 ChannelId"));
    assert_eq!(built.len(), 2, "row 1 ChannelId");
    for (index, alert) in built.iter().enumerate() {
        assert_eq!(
            check(&alert.render()),
            Err(Shape::ChannelId),
            "row 1 alert {index}"
        );
    }
}
