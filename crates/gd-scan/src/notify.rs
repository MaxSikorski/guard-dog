use crate::{
    ScanError,
    lnd::{Finding, LndReport, version_token},
};
use gd_core::Untrusted;
use gd_notify::{
    NotifyError, Recipient,
    alert::{Alert, AlertParts, MatchResult, notify_allowed},
    keyfile::load_or_create,
    relay::{PublishOutcome, RelayUrl},
};
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

/// The networks a node can report, shared with the notifier.
pub use gd_notify::alert::Chain;

fn alert_for(report: &LndReport, finding: &Finding, checked_at: u64) -> Result<Alert, NotifyError> {
    let details = finding.details();
    let (result, question) = match finding {
        Finding::AffectedVersion(_) => (MatchResult::Affected, None),
        Finding::Undecided(_, question) => (
            MatchResult::PossiblyAffected,
            Some(Untrusted::new(question.clone())),
        ),
    };
    let version = report
        .version
        .as_deref()
        .filter(|version| version_token(version))
        .unwrap_or("unknown");
    Alert::new(AlertParts {
        product: "LND",
        version: version.to_owned(),
        chain: report.chain,
        advisory_id: details.id().to_owned(),
        result,
        severity: details.severity,
        fixed_in: details.fixed.first().cloned(),
        summary: details.summary.clone(),
        playbook: details.playbook.clone(),
        question,
        checked_at,
        blind_spots: crate::lnd::BLIND_SPOTS.to_vec(),
    })
}

/// Builds an alert for each finding using the supplied check time in Unix seconds.
pub fn alerts(report: &LndReport, checked_at: u64) -> Vec<Alert> {
    report
        .findings
        .iter()
        .filter_map(|finding| alert_for(report, finding, checked_at).ok())
        .collect()
}

/// Sends the scan findings through the Pi's strfry relay when the chain allows it.
pub fn send(
    report: &LndReport,
    recipient_npub: &str,
    state_dir: &Path,
) -> Result<Vec<PublishOutcome>, ScanError> {
    if report.findings.is_empty() {
        return Ok(Vec::new());
    }
    let chains = [report.chain];
    if !notify_allowed(&chains) {
        return Err(ScanError::NotifyRefused);
    }
    let recipient = Recipient::from_npub(recipient_npub).map_err(ScanError::Notify)?;
    let checked_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ScanError::Notify(NotifyError::Invalid("the system clock is before 1970")))?
        .as_secs();
    let alerts = report
        .findings
        .iter()
        .map(|finding| alert_for(report, finding, checked_at))
        .collect::<Result<Vec<_>, _>>()
        .map_err(ScanError::Notify)?;
    #[cfg(target_os = "linux")]
    create_state_dir(state_dir)?;
    let key = load_or_create(state_dir).map_err(ScanError::Notify)?;
    let relay = RelayUrl::parse("ws://strfry:7777").map_err(ScanError::Notify)?;
    gd_notify::send_alerts(&relay, &key, &recipient, &alerts, &chains).map_err(ScanError::Notify)
}

#[cfg(target_os = "linux")]
fn create_state_dir(path: &Path) -> Result<(), ScanError> {
    use std::{
        fs::DirBuilder,
        io::ErrorKind,
        os::unix::{ffi::OsStrExt, fs::DirBuilderExt},
    };
    let bytes = path.as_os_str().as_bytes();
    // Reject ambiguous paths before creating anything. The key store repeats
    // these checks and verifies the ownership, permissions and filesystem.
    if !path.is_absolute()
        || (bytes.len() > 1 && bytes.ends_with(b"/"))
        || bytes
            .split(|&b| b == b'/')
            .any(|part| part == b"." || part == b"..")
    {
        return Err(ScanError::Notify(NotifyError::KeyFile(
            "give the state folder's absolute path with no dot segments or trailing slash",
        )));
    }
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(()),
        Err(_) => Err(ScanError::Notify(NotifyError::KeyFile(
            "could not create the state folder; make sure its parent exists and is writable",
        ))),
    }
}
