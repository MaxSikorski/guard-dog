//! Version-only advisory matching for the live demo. The full matcher will
//! replace the corpus evaluation here.

use crate::{
    ScanError, check_euid, corpus_files, effective_uid,
    lnd_rest::{CATALOG_REST_PATHS, LndCall, LndRest},
};
use gd_advisories::{
    Advisory, AffectedEntry, ChannelScheme, ChannelVersion, Event, Location, PackageKey, Place,
    SeverityKind, Source, VersionEvidence, VersionScheme, canonical_package,
    evaluate_channel_entry, parse_advisory_from,
};
use gd_core::{
    Untrusted,
    catalog::{
        self, Call, CallKind, EndpointKey, ReplyMatch, Scheme, Unreadable, VersionMatch,
        reply_document_array_len, reply_document_field,
    },
};
use gd_notify::alert::{Chain, Severity};
use std::net::SocketAddr;

/// The scan's source of replies and the address those replies belong to.
#[cfg(feature = "test-support")]
pub trait LndSource {
    /// Reads one fixed REST call.
    fn get(&self, call: LndCall) -> Result<Untrusted<String>, ScanError>;
    /// Gives the address of the endpoint being scanned.
    fn addr(&self) -> SocketAddr;
}

/// An advisory that names the installed version or could not be decided.
#[derive(Debug)]
pub enum Finding {
    /// The evaluator found the installed version in range.
    AffectedVersion(FindingDetails),
    /// The evaluator could not decide and gave a question for the user.
    Undecided(UndecidedFinding),
}

impl Finding {
    /// Gives the advisory information behind this finding.
    pub fn details(&self) -> &FindingDetails {
        match self {
            Self::AffectedVersion(details) => details,
            Self::Undecided(finding) => &finding.details,
        }
    }
}

/// An advisory whose applicability could not be decided.
#[derive(Debug)]
pub struct UndecidedFinding {
    details: FindingDetails,
    question: String,
}

impl UndecidedFinding {
    /// Gives the question that explains what still needs to be checked.
    pub fn question(&self) -> &str {
        &self.question
    }
}

/// Advisory information kept with a finding.
#[derive(Debug)]
pub struct FindingDetails {
    id: String,
    summary: Untrusted<String>,
    playbook: Untrusted<String>,
    fixed: Option<String>,
    other_fixes: Vec<String>,
    multi_line: bool,
    severity: Severity,
}

impl FindingDetails {
    /// Gives the advisory's id.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Gives the advisory summary as outside text.
    pub fn summary(&self) -> &Untrusted<String> {
        &self.summary
    }

    /// Gives the advisory's suggested action as outside text.
    pub fn playbook(&self) -> &Untrusted<String> {
        &self.playbook
    }

    /// Gives the deciding fixed version, as a slice with at most one item.
    pub fn fixed(&self) -> &[String] {
        self.fixed.as_slice()
    }

    /// Gives the other distinct fixed versions in the same affected entry.
    pub fn other_fixes(&self) -> &[String] {
        &self.other_fixes
    }

    /// Describes the deciding fix when the advisory needs release-line guidance.
    pub(crate) fn release_line_guidance(&self, installed: Option<&str>) -> Option<String> {
        if !self.multi_line {
            return None;
        }
        let fixed = self.fixed.as_deref()?;
        let same_line = installed
            .and_then(release_line)
            .zip(release_line(fixed))
            .is_some_and(|(installed, fixed)| installed == fixed);
        let mut guidance = if same_line {
            format!("Fixed in {fixed} on your current release line.")
        } else {
            format!("The nearest fixed release is {fixed}, on a newer release line.")
        };
        if !self.other_fixes.is_empty() {
            let others = self.other_fixes.join(", ");
            guidance.push_str(&format!(
                " Other release lines have their own fix ({others}), so read the advisory before moving to another line."
            ));
        }
        Some(guidance)
    }

    /// Gives the fix when the alert can safely say "or later".
    pub(crate) fn single_fix(&self) -> Option<String> {
        self.fixed
            .as_deref()
            .filter(|_| !self.multi_line)
            .map(str::to_owned)
    }

    /// Gives the severity derived from the advisory's score.
    pub fn severity(&self) -> Severity {
        self.severity
    }
}

/// The results and limits of one narrow version check.
#[derive(Debug)]
pub struct LndReport {
    addr: SocketAddr,
    version: Option<String>,
    chain: Chain,
    findings: Vec<Finding>,
    not_named: usize,
    withdrawn: usize,
    records_checked: usize,
    corpus_size: usize,
    blind_spots: Vec<&'static str>,
}

impl LndReport {
    /// The address the replies came from.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The installed version, if the catalog could read it.
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    /// The network LND reported.
    pub fn chain(&self) -> Chain {
        self.chain
    }

    /// Advisories with a positive or undecided result.
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// The applicable records with no affected entries and no unknowns.
    pub fn not_named(&self) -> usize {
        self.not_named
    }

    /// The withdrawn records skipped in the built-in list.
    pub fn withdrawn(&self) -> usize {
        self.withdrawn
    }

    /// The number of current LND advisories evaluated.
    pub fn records_checked(&self) -> usize {
        self.records_checked
    }

    /// The number of records in the built-in snapshot.
    pub fn corpus_size(&self) -> usize {
        self.corpus_size
    }

    /// Fixed sentences describing the limits of this scan.
    pub fn blind_spots(&self) -> &[&'static str] {
        &self.blind_spots
    }

    /// Whether at least one advisory names the installed version.
    pub fn has_affected_version(&self) -> bool {
        self.findings
            .iter()
            .any(|finding| matches!(finding, Finding::AffectedVersion(_)))
    }
}

pub(crate) const BLIND_SPOTS: [&str; 3] = [
    "Only LND's version was checked; each advisory's other conditions were not.",
    "Only LND was checked; bitcoind or its stand-in, Tor and every other service were not.",
    "No network exposure check was run.",
];

/// Gives the names and bytes of the compiled-in advisory snapshot.
pub fn embedded_corpus() -> &'static [(&'static str, &'static [u8])] {
    corpus_files::FILES
}

/// Identifies a local LND endpoint, reads its version and chain, and checks
/// its version against the built-in snapshot.
pub fn scan_lnd(rest: &LndRest) -> Result<LndReport, ScanError> {
    scan(
        rest.addr(),
        |call| rest.get(call),
        effective_uid(),
        embedded_corpus(),
    )
}

/// Runs the built-in scan with a supplied source of LND replies. For tests only.
#[cfg(feature = "test-support")]
pub fn scan_lnd_from(rest: &dyn LndSource) -> Result<LndReport, ScanError> {
    scan_lnd_with_euid(rest, effective_uid())
}

/// Runs the built-in scan with a supplied effective user id. For tests only.
#[cfg(feature = "test-support")]
pub fn scan_lnd_with_euid(rest: &dyn LndSource, euid: Option<u32>) -> Result<LndReport, ScanError> {
    scan_lnd_with_corpus(rest, euid, embedded_corpus())
}

/// Runs the scan with a supplied effective user id and advisory records. For tests only.
#[cfg(feature = "test-support")]
pub fn scan_lnd_with_corpus(
    rest: &dyn LndSource,
    euid: Option<u32>,
    corpus: &[(&str, &[u8])],
) -> Result<LndReport, ScanError> {
    scan(rest.addr(), |call| rest.get(call), euid, corpus)
}

fn scan(
    addr: SocketAddr,
    get: impl Fn(LndCall) -> Result<Untrusted<String>, ScanError>,
    euid: Option<u32>,
    corpus: &[(&str, &[u8])],
) -> Result<LndReport, ScanError> {
    check_euid(euid)?;
    let mut blind_spots = BLIND_SPOTS.to_vec();
    if euid.is_none() {
        blind_spots.push("Could not tell whether Guard Dog runs as root on this system.");
    }

    let catalog = catalog::embedded().map_err(|_| ScanError::CatalogChanged)?;
    let entry = catalog.get("lnd").ok_or(ScanError::CatalogChanged)?;
    let probes = entry.identity_probes();
    let [probe] = probes.as_slice() else {
        return Err(ScanError::CatalogChanged);
    };
    let version_call = entry.version_call().call();
    let [(state_method, _), (version_method, _)] = CATALOG_REST_PATHS;
    if !is_grpc_method(Some(probe.call()), state_method)
        || !is_grpc_method(version_call.call(), version_method)
        || entry.scheme() != Scheme::SemverBeta
    {
        return Err(ScanError::CatalogChanged);
    }
    let [package] = entry.osv_packages() else {
        return Err(ScanError::CatalogChanged);
    };
    let (ecosystem, name) = package.split_once(' ').ok_or(ScanError::CatalogChanged)?;
    let package = canonical_package(ecosystem, name).map_err(|_| ScanError::CatalogChanged)?;

    let key = EndpointKey::new(addr, &addr.to_string());
    let state = get(LndCall::State)?;
    let state = reply_document_field(&state, probe.field())
        .ok_or(ScanError::IdentityUnreadable(Unreadable::MissingEvidence))?;
    let identified = match entry.identify_endpoint(&key, &[state]) {
        ReplyMatch::Read(identified) => identified,
        ReplyMatch::NoMatch => return Err(ScanError::NotLnd(addr)),
        ReplyMatch::Unreadable(reason) => return Err(ScanError::IdentityUnreadable(reason)),
    };
    let reply = get(LndCall::Version)?;
    let version = reply_document_field(&reply, version_call.field()).and_then(|value| {
        match identified.read_version(&key, &value) {
            VersionMatch::Read(version) => Some(version),
            VersionMatch::Unreadable(_) => None,
        }
    });
    let chain = read_chain(&get(LndCall::GetInfo)?);

    let mut report = LndReport {
        addr,
        version,
        chain,
        findings: Vec::new(),
        not_named: 0,
        withdrawn: 0,
        records_checked: 0,
        corpus_size: corpus.len(),
        blind_spots,
    };
    for &(_, bytes) in corpus {
        let advisory =
            parse_advisory_from(bytes, Source::GuardDogCorpus).map_err(|_| ScanError::Corpus)?;
        if advisory.is_withdrawn() {
            report.withdrawn += 1;
        } else {
            record_result(&advisory, &package, &mut report);
        }
    }
    Ok(report)
}

fn is_grpc_method(call: Option<&Call>, expected: &str) -> bool {
    matches!(call.map(Call::kind), Some(CallKind::Grpc { method }) if method == expected)
}

fn read_chain(reply: &Untrusted<String>) -> Chain {
    if reply_document_array_len(reply, "chains") != Some(1)
        || !reply_document_field(reply, "chains.0.chain")
            .is_some_and(|v| v.expose_untrusted() == "bitcoin")
    {
        return Chain::Unknown;
    }
    match reply_document_field(reply, "chains.0.network")
        .as_ref()
        .map(|v| v.expose_untrusted().as_str())
    {
        Some("mainnet") => Chain::Mainnet,
        Some("testnet" | "testnet3" | "testnet4") => Chain::Testnet,
        Some("signet") => Chain::Signet,
        Some("regtest" | "simnet") => Chain::Regtest,
        _ => Chain::Unknown,
    }
}

fn record_result(advisory: &Advisory, package: &PackageKey, report: &mut LndReport) {
    let mut named = false;
    let mut affected = None;
    let mut undecided = None;
    let mut unmatched = false;
    let scheme = ChannelScheme::beta();
    for (index, entry) in advisory.affected.iter().enumerate() {
        if entry.package.key.as_ref() != Ok(package) {
            unmatched |= names_lnd(entry);
            continue;
        }
        named = true;
        match evaluate_channel_entry(&scheme, advisory, index, report.version.as_deref()) {
            VersionEvidence::InRange(location) => {
                affected = Some(location);
                break;
            }
            VersionEvidence::Unknown { question, .. } if undecided.is_none() => {
                undecided = Some(question);
            }
            _ => {}
        }
    }
    if !named && !unmatched {
        return;
    }
    report.records_checked += 1;
    if let Some(location) = affected {
        report.findings.push(Finding::AffectedVersion(details(
            advisory,
            package,
            Some(location),
            report.version.as_deref(),
        )));
        return;
    }
    if unmatched {
        undecided = Some(
            "This advisory names LND in a way Guard Dog cannot match to its catalog entry. Is your LND version affected according to the advisory's own source?".to_owned(),
        );
    }
    if let Some(question) = undecided {
        report.findings.push(Finding::Undecided(UndecidedFinding {
            details: details(advisory, package, None, report.version.as_deref()),
            question,
        }));
    } else {
        report.not_named += 1;
    }
}

fn names_lnd(entry: &AffectedEntry) -> bool {
    entry
        .package
        .name
        .expose_untrusted()
        .to_ascii_lowercase()
        .contains("lightningnetwork/lnd")
}

pub(crate) fn version_token(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+~-".contains(&b))
}

fn details(
    advisory: &Advisory,
    package: &PackageKey,
    location: Option<Location>,
    installed: Option<&str>,
) -> FindingDetails {
    let scheme = ChannelScheme::beta();
    let deciding_entry = location
        .and_then(|location| Some((advisory.affected.get(location.entry)?, location.place)));
    let fixed = deciding_entry
        .and_then(|(entry, place)| {
            let installed = scheme.parse(installed?).ok()?;
            deciding_fix(&scheme, entry, place, &installed)
        })
        .filter(|value| version_token(value));
    let mut other_fixes = Vec::new();
    for value in deciding_entry
        .into_iter()
        .flat_map(|(entry, _)| &entry.ranges)
        .flat_map(|range| &range.events)
        .filter_map(fixed_value)
    {
        if Some(value) != fixed
            && version_token(value)
            && !other_fixes.iter().any(|seen| seen == value)
        {
            other_fixes.push(value.to_owned());
        }
    }
    let reopens = fixed
        .and_then(|fixed| scheme.parse(fixed).ok())
        .is_some_and(|fixed| {
            advisory
                .affected
                .iter()
                .filter(|entry| entry.package.key.as_ref() == Ok(package) || names_lnd(entry))
                .flat_map(|entry| &entry.ranges)
                .flat_map(|range| &range.events)
                .any(|event| {
                    matches!(event, Event::Introduced(value)
                        if scheme.parse(value.expose_untrusted().trim_ascii())
                            .is_ok_and(|introduced| introduced > fixed))
                })
        });
    let multi_line = reopens || !other_fixes.is_empty();
    let playbook = advisory
        .curation
        .playbook
        .iter()
        .map(|line| line.expose_untrusted().as_str())
        .collect::<Vec<_>>()
        .join(" ");
    let playbook = match (playbook.is_empty(), fixed.is_some()) {
        (true, true) => "Update LND to a fixed release.".to_owned(),
        (true, false) => {
            "Read the advisory; it names no fixed release for this version.".to_owned()
        }
        (false, _) => playbook,
    };
    FindingDetails {
        id: advisory.id.as_str().to_owned(),
        summary: advisory
            .summary
            .clone()
            .unwrap_or_else(|| Untrusted::new("No summary supplied.".to_owned())),
        playbook: Untrusted::new(playbook),
        fixed: fixed.map(str::to_owned),
        other_fixes,
        multi_line,
        severity: severity(advisory),
    }
}

fn release_line(version: &str) -> Option<String> {
    let canonical = ChannelScheme::beta().parse(version).ok()?.to_string();
    let (major, rest) = canonical.split_once('.')?;
    let (minor, _) = rest.split_once('.')?;
    Some(format!("{major}.{minor}"))
}

fn deciding_fix<'a>(
    scheme: &ChannelScheme,
    entry: &'a AffectedEntry,
    place: Place,
    installed: &ChannelVersion,
) -> Option<&'a str> {
    let Place::Range { range, .. } = place else {
        return None;
    };
    // The evaluator has already verified that the range is open at this
    // version. The first closing boundary in version order ends that interval.
    entry
        .ranges
        .get(range)?
        .events
        .iter()
        .filter_map(|event| {
            let (value, is_fixed) = match event {
                Event::Fixed(value) => (value, true),
                Event::LastAffected(value) => (value, false),
                _ => return None,
            };
            let value = value.expose_untrusted().trim_ascii();
            let boundary = scheme.parse(value).ok()?;
            let closes_interval = &boundary > installed || (!is_fixed && &boundary == installed);
            closes_interval.then_some((boundary, is_fixed.then_some(value)))
        })
        .min_by(|(left, _), (right, _)| left.cmp(right))
        .and_then(|(_, fixed)| fixed)
}

fn fixed_value(event: &Event) -> Option<&str> {
    match event {
        Event::Fixed(value) => Some(value.expose_untrusted().as_str()),
        _ => None,
    }
}

fn severity(advisory: &Advisory) -> Severity {
    // Use a stated numeric CVSS score when we can map it directly.
    advisory
        .severity
        .iter()
        .filter_map(|severity| {
            let score: f32 = severity.score.expose_untrusted().parse().ok()?;
            if !(0.0..=10.0).contains(&score) {
                return None;
            }
            match severity.kind {
                SeverityKind::CvssV2 if score >= 7.0 => Some((3, Severity::High)),
                SeverityKind::CvssV3 | SeverityKind::CvssV4 if score >= 9.0 => {
                    Some((4, Severity::Critical))
                }
                SeverityKind::CvssV3 | SeverityKind::CvssV4 if score >= 7.0 => {
                    Some((3, Severity::High))
                }
                SeverityKind::CvssV2 | SeverityKind::CvssV3 | SeverityKind::CvssV4
                    if score >= 4.0 =>
                {
                    Some((2, Severity::Medium))
                }
                SeverityKind::CvssV2 | SeverityKind::CvssV3 | SeverityKind::CvssV4
                    if score > 0.0 =>
                {
                    Some((1, Severity::Low))
                }
                _ => None,
            }
        })
        .max_by_key(|(rank, _)| *rank)
        .map_or(Severity::Unknown, |(_, severity)| severity)
}
