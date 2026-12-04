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
    fmt, io,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

/// The networks a node can report, shared with the notifier.
pub use gd_notify::alert::Chain;

/// Why scan findings could not be sent.
#[derive(Debug)]
pub enum SendError {
    /// The folder for the sending key does not exist.
    MissingStateDir(PathBuf),
    /// The scan or notification policy refused to send, or sending failed.
    Scan(ScanError),
}

impl From<ScanError> for SendError {
    fn from(error: ScanError) -> Self {
        Self::Scan(error)
    }
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingStateDir(path) => {
                // A copyable shell hint must preserve the path byte for byte.
                let Some(path) = path.to_str().filter(|path| {
                    Untrusted::new(*path).escape_for_terminal() == path.replace('\\', r"\\")
                }) else {
                    return f.write_str(
                        "The sending key folder is missing and its path cannot be safely shown. Give a folder for the sending key with --state-dir.",
                    );
                };
                let quoted = path.replace('\'', r"'\''");
                write!(
                    f,
                    "Guard Dog keeps its sending key in {path}. Create that folder first: mkdir -p -m 700 -- '{quoted}'"
                )
            }
            Self::Scan(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for SendError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::MissingStateDir(_) => None,
            Self::Scan(error) => Some(error),
        }
    }
}

fn alert_for(report: &LndReport, finding: &Finding, checked_at: u64) -> Result<Alert, NotifyError> {
    let details = finding.details();
    let (result, question) = match finding {
        Finding::AffectedVersion(_) => (MatchResult::Affected, None),
        Finding::Undecided(finding) => (
            MatchResult::PossiblyAffected,
            Some(Untrusted::new(finding.question().to_owned())),
        ),
    };
    let version = report
        .version()
        .filter(|version| version_token(version))
        .unwrap_or("unknown");
    let playbook = match details.fix_guidance(report.version()) {
        Some(guidance) => Untrusted::new(format!(
            "{guidance} {}",
            details.playbook().expose_untrusted()
        )),
        None => details.playbook().clone(),
    };
    Alert::new(AlertParts {
        product: "LND",
        version: version.to_owned(),
        chain: report.chain(),
        advisory_id: details.id().to_owned(),
        result,
        severity: details.severity(),
        fixed_in: details.single_fix(),
        summary: details.summary().clone(),
        playbook,
        question,
        checked_at,
        blind_spots: crate::lnd::BLIND_SPOTS.to_vec(),
    })
}

/// Builds an alert for each finding using the supplied check time in Unix seconds.
pub fn alerts(report: &LndReport, checked_at: u64) -> Result<Vec<Alert>, ScanError> {
    report
        .findings()
        .iter()
        .map(|finding| alert_for(report, finding, checked_at))
        .collect::<Result<Vec<_>, _>>()
        .map_err(ScanError::Notify)
}

/// Sends the scan findings through the Pi's strfry relay when the chain allows it.
pub fn send(
    report: &LndReport,
    recipient_npub: &str,
    state_dir: &Path,
) -> Result<Vec<PublishOutcome>, SendError> {
    if report.findings().is_empty() {
        return Ok(Vec::new());
    }
    let chains = [report.chain()];
    if !notify_allowed(&chains) {
        return Err(ScanError::NotifyRefused.into());
    }
    let recipient = Recipient::from_npub(recipient_npub).map_err(ScanError::Notify)?;
    let checked_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ScanError::Notify(NotifyError::Invalid("the system clock is before 1970")))?
        .as_secs();
    let alerts = alerts(report, checked_at)?;
    if state_dir
        .symlink_metadata()
        .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
    {
        return Err(SendError::MissingStateDir(state_dir.to_owned()));
    }
    let key = load_or_create(state_dir).map_err(ScanError::Notify)?;
    let relay = RelayUrl::parse("ws://strfry:7777").map_err(ScanError::Notify)?;
    gd_notify::send_alerts(&relay, &key, &recipient, &alerts, &chains)
        .map_err(|error| ScanError::Notify(error).into())
}
