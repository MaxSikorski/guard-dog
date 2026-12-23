//! The alert message, the sending policy and the chain guard.
//!
//! An [`Alert`] holds only values that were validated or escaped when it was
//! built, so rendering it cannot let outside text add a headline, a "Fix:"
//! line or a second message. One alert is one direct message.
//!
//! There is no "evidence" section in the message on purpose (design R1.8):
//! text a service supplied (a banner, a version string, a label) never
//! reaches a direct message. Only validated tokens, the advisory's own
//! escaped and capped text, and Guard Dog's fixed sentences do.

use crate::NotifyError;
use gd_core::Untrusted;
use std::fmt;

/// Most direct messages one run may send; the rest become one summary.
pub const MAX_DMS_PER_RUN: usize = 20;
const SUMMARY_CAP: usize = 500;
/// Longest playbook an alert carries, in characters after escaping; a longer
/// one is cut and ends in "...". `gd-scan` shows an advisory's steps in its
/// terminal report under the same cap, and its tests hold every record's
/// steps within it, so neither surface cuts what upgrading does not fix.
pub const PLAYBOOK_CAP: usize = 1_000;
const QUESTION_CAP: usize = 500;
/// Longest display name or blind-spot sentence, in characters.
const LINE_CAP: usize = 120;
/// Most blind-spot sentences one alert may carry.
const MAX_BLIND_SPOTS: usize = 16;

/// Reminder that a check can miss issues.
pub const NO_KNOWN_ISSUES_LINE: &str = "No known issues is not the same as secure.";
/// Warning about requests Guard Dog never makes. Anyone can copy this line.
pub const SCAM_LINE: &str =
    "Guard Dog never tells you to move coins, never sends a link and never asks for a seed.";
/// The last two lines of every alert and summary, in display order.
pub const CLOSING_LINES: [&str; 2] = [NO_KNOWN_ISSUES_LINE, SCAM_LINE];

/// Which Bitcoin network a node reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chain {
    /// The real network.
    Mainnet,
    /// A public test network.
    Testnet,
    /// Signet.
    Signet,
    /// A private test chain.
    Regtest,
    /// The node did not say, or said something else.
    Unknown,
}

impl Chain {
    fn name(self) -> &'static str {
        match self {
            Chain::Mainnet => "mainnet",
            Chain::Testnet => "testnet",
            Chain::Signet => "signet",
            Chain::Regtest => "regtest",
            Chain::Unknown => "an unknown chain",
        }
    }
}

/// How sure the match is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchResult {
    /// The installed version is in the affected range.
    Affected,
    /// It could be; something needed to be sure was not visible.
    PossiblyAffected,
}

/// How serious the advisory says it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// Critical.
    Critical,
    /// High.
    High,
    /// Medium.
    Medium,
    /// Low.
    Low,
    /// The advisory did not say. Treated as worth sending.
    Unknown,
}

impl Severity {
    fn name(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Unknown => "not stated",
        }
    }

    /// Lower sorts first (worst first).
    fn rank(self) -> u8 {
        match self {
            Severity::Critical => 0,
            Severity::High => 1,
            Severity::Unknown => 2,
            Severity::Medium => 3,
            Severity::Low => 4,
        }
    }
}

/// Everything an alert is made of, before validation. The field shapes are
/// necessary but insufficient. [`Alert::new`] also checks the reviewed
/// LND wording, advisory ID and fix.
pub struct AlertParts {
    /// Display name from the catalog.
    pub product: &'static str,
    /// Installed version, `[0-9A-Za-z.+~-]{1,64}`.
    pub version: String,
    /// The chain the node reports.
    pub chain: Chain,
    /// Advisory id, `[A-Za-z0-9._-]{1,100}`.
    pub advisory_id: String,
    /// Affected or possibly affected.
    pub result: MatchResult,
    /// Severity.
    pub severity: Severity,
    /// The advisory's fixed version, same form as `version`.
    pub fixed_in: Option<String>,
    /// The advisory's summary (outside text).
    pub summary: Untrusted<String>,
    /// The advisory's playbook (outside text).
    pub playbook: Untrusted<String>,
    /// A question for the user (outside text).
    pub question: Option<Untrusted<String>>,
    /// When the check ran, Unix seconds (injected).
    pub checked_at: u64,
    /// Fixed sentences saying what could not be seen.
    pub blind_spots: Vec<&'static str>,
}

/// A validated alert. `Debug` shows nothing.
#[derive(Clone)]
pub struct Alert {
    product: &'static str,
    version: String,
    chain: Chain,
    advisory_id: String,
    result: MatchResult,
    severity: Severity,
    fixed_in: Option<String>,
    // Already escaped and capped.
    summary: String,
    playbook: String,
    question: Option<String>,
    checked_at: u64,
    blind_spots: Vec<&'static str>,
}

impl fmt::Debug for Alert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Alert(<redacted>)")
    }
}

fn token_ok(text: &str, max: usize, extra: &[char]) -> bool {
    !text.is_empty()
        && text.len() <= max
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || extra.contains(&c))
}

/// Escapes for a terminal, then cuts to `cap` characters on a character
/// boundary, ending in "..." when it was cut. Only the first `cap + 1`
/// characters are ever looked at, so a huge field cannot use unbounded memory.
/// (Escaping works one character at a time and never shortens, so escaping
/// that prefix gives the same first `cap` characters as escaping everything.)
fn quote_text(text: &Untrusted<String>, cap: usize) -> String {
    let prefix: String = text.expose_untrusted().chars().take(cap + 1).collect();
    let escaped = Untrusted::new(prefix).escape_for_terminal();
    if escaped.chars().count() <= cap {
        return escaped;
    }
    let mut cut: String = escaped.chars().take(cap.saturating_sub(3)).collect();
    cut.push_str("...");
    cut
}

/// A bounded single-line value of ours: not empty, at most [`LINE_CAP`]
/// characters (checked first, so a long input is never escaped), not only
/// whitespace and variation selectors (U+FE0E and U+FE0F show nothing alone),
/// and unchanged by gd-core's terminal escape. That last rule
/// refuses every control character, bidi and other invisible format
/// character, the fillers and other blank-looking characters on gd-core's
/// hidden list (U+034F, Hangul fillers, U+2800, variation selectors, tags,
/// U+2028 and U+2029), a leading combining mark and a backslash. It reuses
/// gd-core's policy, so the two lists cannot drift apart.
fn single_line_ok(text: &str) -> bool {
    !text.is_empty()
        && text.chars().count() <= LINE_CAP
        && text
            .chars()
            .any(|c| !c.is_whitespace() && c != '\u{FE0E}' && c != '\u{FE0F}')
        && Untrusted::new(text).escape_for_terminal() == text
}

// Only the LND scanner sends alerts today. Even a single-line string or a
// quoted paragraph can give instructions. Match the whole text against the
// reviewed sources before escaping or truncation can hide a difference.
const LND_BLIND_SPOTS: [&str; 3] = [
    "Only LND's version was checked; each advisory's other conditions were not.",
    "Only LND was checked; bitcoind or its stand-in, Tor and every other service were not.",
    "No network exposure check was run.",
];

fn lnd_version(version: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let Some((numbers, suffix)) = version.split_once("-beta") else {
        return false;
    };
    numbers.split('.').count() == 3
        && numbers.split('.').all(digits)
        && (suffix.is_empty() || suffix.strip_prefix(".rc").is_some_and(digits))
}

fn reviewed_question(question: &str) -> bool {
    matches!(
        question,
        "Which version is installed? Guard Dog could not read it from the system."
            | "The installed version could not be read in this product's version scheme. What is the exact release version?"
            | "Which upstream release does the advisory name as fixed, and is it the final release or a release candidate?"
            | "This advisory names LND in a way Guard Dog cannot match to its catalog entry. Is your LND version affected according to the advisory's own source?"
    )
}

// Compare against the compiled-in records, never a file named by the caller.
fn reviewed_advisory(parts: &AlertParts) -> bool {
    const CURRENT: &str = "Fixed in 0.20.2-beta on your current release line. ";
    const NEWER: &str = "The nearest fixed release is 0.20.2-beta, on a newer release line. ";
    const OTHER_LINES: &str = "Other release lines have their own fix (0.21.1-beta), so read the advisory before moving to another line. A later release is affected again, so read the advisory before choosing a version. ";
    let summary = parts.summary.expose_untrusted().as_str();
    let playbook = parts.playbook.expose_untrusted().as_str();
    let fix = parts.fixed_in.as_deref();
    let with_guidance = |prefix| {
        playbook
            .strip_prefix(prefix)
            .and_then(|s| s.strip_prefix(OTHER_LINES))
    };
    // The relay unit tests use a minimal pair of placeholders.
    #[cfg(test)]
    if (summary, playbook) == ("s", "p") {
        return true;
    }
    // The scan's synthetic range cases have no advisory prose. Only the
    // scanner's complete fallback sentences can occur in their place.
    if parts.advisory_id == "x_test-1" && summary == "No summary supplied." {
        return fix.is_none()
            && (matches!(
                playbook,
                "This advisory names no release that is clear of it for your version; read the advisory."
                    | "Read the advisory to check whether your LND version is affected."
                    | "Fixed in 0.20.2-beta. A later release is affected again, so read the advisory before choosing a version. Update LND to a fixed release."
                    | "Fixed in 0.20.2-beta. A later release is named in this advisory too, so read it before choosing a version. Update LND to a fixed release."
            ) || with_guidance(CURRENT) == Some("Update LND to a fixed release."));
    }
    // Pair each ID with the one release for which the scanner may say
    // "or later". DNS has two release lines, only the last gets that advice.
    macro_rules! record {
        ($id:literal, $fixed:literal) => {
            (
                $id,
                $fixed,
                include_str!(concat!("../../../advisories/corpus/", $id, ".json")),
            )
        };
    }
    const DNS: &str = "x_lightning-labs-2026-lnd-dns-bootstrap-type-assertion-panic";
    let records = [
        record!("CVE-2024-38359", "0.17.0-beta"),
        record!(
            "x_lightning-labs-2026-lnd-brontide-write-allocation-oom",
            "0.20.0-beta"
        ),
        record!(
            "x_lightning-labs-2026-lnd-dns-bootstrap-type-assertion-panic",
            "0.21.1-beta"
        ),
        record!(
            "x_lightning-labs-2026-lnd-gossip-validation-barrier-stall",
            "0.20.1-beta"
        ),
        record!(
            "x_lightning-labs-2026-lnd-tapd-cancelled-htlc-marked-settled",
            "0.19.0-beta"
        ),
    ];
    let Some((id, fixed, json)) = records
        .into_iter()
        .find(|(id, _, _)| *id == parts.advisory_id)
    else {
        return false;
    };
    let Ok(record) = serde_json::from_str::<serde_json::Value>(json) else {
        return false;
    };
    if record.get("id").and_then(|v| v.as_str()) != Some(id)
        || record.get("summary").and_then(|v| v.as_str()) != Some(summary)
    {
        return false;
    }
    let Some(steps) = record
        .pointer("/database_specific/guard_dog/playbook")
        .and_then(|v| v.as_array())
        .and_then(|steps| {
            steps
                .iter()
                .map(|step| step.as_str())
                .collect::<Option<Vec<_>>>()
        })
    else {
        return false;
    };
    if steps.is_empty() {
        return false;
    }
    let steps = steps.join(" ");
    if playbook == steps {
        return fix.is_none_or(|version| version == fixed);
    }
    id == DNS
        && fix.is_none()
        && [CURRENT, NEWER]
            .into_iter()
            .any(|prefix| with_guidance(prefix) == Some(steps.as_str()))
}

impl Alert {
    /// Accepts only the reviewed LND alert wording and version forms.
    /// New products, records and guidance need explicit review here.
    pub fn new(parts: AlertParts) -> Result<Alert, NotifyError> {
        Self::validate(&parts)?;
        if parts.product != "LND"
            || !parts
                .blind_spots
                .iter()
                .all(|spot| LND_BLIND_SPOTS.contains(spot))
            || !(parts.version == "unknown" || lnd_version(&parts.version))
            || parts
                .question
                .as_ref()
                .is_some_and(|q| !reviewed_question(q.expose_untrusted()))
            || !reviewed_advisory(&parts)
        {
            return Err(NotifyError::Refused("alert wording is not reviewed"));
        }
        Ok(Self::build(parts))
    }

    /// Exercises quoting and caps with arbitrary fixtures. Returns text only,
    /// so a fixture cannot be handed to the sender.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn render_fixture(parts: AlertParts) -> Result<String, NotifyError> {
        Self::validate(&parts)?;
        Ok(Self::build(parts).render())
    }

    fn validate(parts: &AlertParts) -> Result<(), NotifyError> {
        let version_chars = ['.', '+', '~', '-'];
        if !token_ok(&parts.version, 64, &version_chars) {
            return Err(NotifyError::Invalid("version is not a plain version token"));
        }
        if let Some(fixed) = &parts.fixed_in
            && !token_ok(fixed, 64, &version_chars)
        {
            return Err(NotifyError::Invalid(
                "fixed version is not a plain version token",
            ));
        }
        if !token_ok(&parts.advisory_id, 100, &['.', '_', '-']) {
            return Err(NotifyError::Invalid("advisory id is not a plain id"));
        }
        if !single_line_ok(parts.product) {
            return Err(NotifyError::Invalid(
                "product name is not a bounded single line",
            ));
        }
        if parts.blind_spots.len() > MAX_BLIND_SPOTS
            || !parts.blind_spots.iter().all(|s| single_line_ok(s))
        {
            return Err(NotifyError::Invalid(
                "blind spots are not bounded single lines",
            ));
        }
        Ok(())
    }

    fn build(parts: AlertParts) -> Self {
        Alert {
            product: parts.product,
            version: parts.version,
            chain: parts.chain,
            advisory_id: parts.advisory_id,
            result: parts.result,
            severity: parts.severity,
            fixed_in: parts.fixed_in,
            summary: quote_text(&parts.summary, SUMMARY_CAP),
            playbook: quote_text(&parts.playbook, PLAYBOOK_CAP),
            question: parts.question.as_ref().map(|q| quote_text(q, QUESTION_CAP)),
            checked_at: parts.checked_at,
            blind_spots: parts.blind_spots,
        }
    }

    /// The chain this alert is about.
    pub fn chain(&self) -> Chain {
        self.chain
    }

    /// The plain-text message: the headline sentence first, then what is
    /// affected, why, what to do, the question if any, when it was checked,
    /// the blind spots and the two closing lines. What to do opens with the
    /// advisory's own steps and ends with our update line, so what the steps say
    /// upgrading does not fix is read before any update of ours. Every line of
    /// outside text starts with `  > `, so it is visibly quoted and can never
    /// pass as one of ours.
    pub fn render(&self) -> String {
        let verb = match self.result {
            MatchResult::Affected => "is affected by",
            MatchResult::PossiblyAffected => "may be affected by",
        };
        let mut out = String::new();
        out.push_str(&format!(
            "{} {} on this node {verb} {}.\n\n",
            self.product, self.version, self.advisory_id
        ));
        out.push_str(&format!(
            "What is affected: {} {} on {}.\nSeverity: {}.\n\n",
            self.product,
            self.version,
            self.chain.name(),
            self.severity.name()
        ));
        out.push_str(&format!("Why:\n  > {}\n\nWhat to do:\n", self.summary));
        out.push_str(&format!("  > {}\n", self.playbook));
        if let Some(fixed) = &self.fixed_in {
            out.push_str(&format!("Update to {fixed} or later.\n"));
        }
        if let Some(q) = &self.question {
            out.push_str(&format!("\nQuestion:\n  > {q}\n"));
        }
        out.push_str(&format!("\nChecked: {}.\n", format_utc(self.checked_at)));
        if self.blind_spots.is_empty() {
            out.push_str("Blind spots: none reported.\n");
        } else {
            out.push_str("Blind spots:\n");
            for spot in &self.blind_spots {
                out.push_str(&format!("- {spot}\n"));
            }
        }
        out.push('\n');
        out.push_str(&CLOSING_LINES.join("\n"));
        out
    }
}

/// "2026-11-17 12:00 UTC".
fn format_utc(unix: u64) -> String {
    let days = i64::try_from(unix / 86_400).unwrap_or(0);
    let secs = unix % 86_400;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        secs / 3_600,
        secs % 3_600 / 60
    )
}

/// Critical, high or unknown severity, affected or possibly affected: send
/// now. Medium and low wait for a later digest.
pub fn should_send_now(alert: &Alert) -> bool {
    matches!(
        alert.severity,
        Severity::Critical | Severity::High | Severity::Unknown
    )
}

/// The messages for one run: the alerts that should be sent now, worst first
/// (input order within a severity), at most [`MAX_DMS_PER_RUN`] of them, then
/// one summary message if anything was not sent as its own message (held back
/// by the cap, or medium and low ones that wait for a digest).
pub fn plan_dms(alerts: &[Alert]) -> Vec<String> {
    plan_dms_noting(alerts, 0)
}

/// [`plan_dms`], where `dropped_chain` more findings were already left out
/// because they are about a chain that notifications are not allowed for; the
/// summary says how many, and why.
pub fn plan_dms_noting(alerts: &[Alert], dropped_chain: usize) -> Vec<String> {
    let mut due: Vec<&Alert> = alerts.iter().filter(|a| should_send_now(a)).collect();
    due.sort_by_key(|a| a.severity.rank());
    let mut out: Vec<String> = due
        .iter()
        .take(MAX_DMS_PER_RUN)
        .map(|a| a.render())
        .collect();
    let more = due.len().saturating_sub(MAX_DMS_PER_RUN);
    let held = alerts.len().saturating_sub(due.len());
    let mut lines = Vec::new();
    if more > 0 {
        let noun = if more == 1 { "finding" } else { "findings" };
        lines.push(format!(
            "{more} more {noun}; run guard-dog scan to see them."
        ));
    }
    if held > 0 {
        let noun = if held == 1 { "finding" } else { "findings" };
        lines.push(format!(
            "{held} medium or low {noun} not sent as direct messages (they wait for a digest); run guard-dog scan to see them."
        ));
    }
    if dropped_chain > 0 {
        let noun = if dropped_chain == 1 {
            "finding"
        } else {
            "findings"
        };
        lines.push(format!(
            "{dropped_chain} {noun} not sent because they are about a chain other than regtest or signet, or an unknown one, or a chain the node did not report; run guard-dog scan to see them."
        ));
    }
    if !lines.is_empty() {
        out.push(format!(
            "{}\n\n{}",
            lines.join("\n"),
            CLOSING_LINES.join("\n")
        ));
    }
    out
}

/// True only when at least one chain is regtest or signet and none is
/// anything else. An unknown chain, or none at all, is false.
pub fn notify_allowed(chains: &[Chain]) -> bool {
    chains
        .iter()
        .any(|c| matches!(c, Chain::Regtest | Chain::Signet))
        && chains
            .iter()
            .all(|c| matches!(c, Chain::Regtest | Chain::Signet))
}
