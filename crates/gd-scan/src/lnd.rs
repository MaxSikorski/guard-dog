//! Version-only advisory matching for the live demo. The full matcher will
//! replace the corpus evaluation here.

use crate::{
    ScanError, check_euid, corpus_files, effective_uid,
    lnd_rest::{CATALOG_REST_PATHS, LndCall},
};
use gd_advisories::{
    Advisory, ChannelScheme, Event, Location, PackageKey, Place, SeverityKind, VersionEvidence,
    canonical_package, evaluate_channel_entry, parse_advisory,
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
    fixed: Vec<String>,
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

    /// Gives the fixed versions from the range that decided the finding.
    pub fn fixed(&self) -> &[String] {
        &self.fixed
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
pub fn scan_lnd(rest: &dyn LndSource) -> Result<LndReport, ScanError> {
    scan(rest, effective_uid(), embedded_corpus())
}

/// Runs the built-in scan with a supplied effective user id. For tests only.
#[cfg(feature = "test-support")]
pub fn scan_lnd_with_euid(rest: &dyn LndSource, euid: Option<u32>) -> Result<LndReport, ScanError> {
    scan(rest, euid, embedded_corpus())
}

/// Runs the scan with a supplied effective user id and advisory records. For tests only.
#[cfg(feature = "test-support")]
pub fn scan_lnd_with_corpus(
    rest: &dyn LndSource,
    euid: Option<u32>,
    corpus: &[(&str, &[u8])],
) -> Result<LndReport, ScanError> {
    scan(rest, euid, corpus)
}

fn scan(
    rest: &dyn LndSource,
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

    let addr = rest.addr();
    let key = EndpointKey::new(addr, &addr.to_string());
    let state = rest.get(LndCall::State)?;
    let state = reply_document_field(&state, probe.field())
        .ok_or(ScanError::IdentityUnreadable(Unreadable::MissingEvidence))?;
    let identified = match entry.identify_endpoint(&key, &[state]) {
        ReplyMatch::Read(identified) => identified,
        ReplyMatch::NoMatch => return Err(ScanError::NotLnd(addr)),
        ReplyMatch::Unreadable(reason) => return Err(ScanError::IdentityUnreadable(reason)),
    };
    let reply = rest.get(LndCall::Version)?;
    let version = reply_document_field(&reply, version_call.field()).and_then(|value| {
        match identified.read_version(&key, &value) {
            VersionMatch::Read(version) => Some(version),
            VersionMatch::Unreadable(_) => None,
        }
    });
    let chain = read_chain(&rest.get(LndCall::GetInfo)?);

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
        let advisory = parse_advisory(bytes).map_err(|_| ScanError::Corpus)?;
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
            unmatched |= entry.package.key.is_err()
                || entry
                    .package
                    .name
                    .expose_untrusted()
                    .to_ascii_lowercase()
                    .contains("lightningnetwork/lnd");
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
        report
            .findings
            .push(Finding::AffectedVersion(details(advisory, Some(location))));
        return;
    }
    if unmatched {
        undecided = Some(
            "This advisory names LND in a way Guard Dog cannot match to its catalog entry. Is your LND version affected according to the advisory's own source?".to_owned(),
        );
    }
    if let Some(question) = undecided {
        report.findings.push(Finding::Undecided(UndecidedFinding {
            details: details(advisory, None),
            question,
        }));
    } else {
        report.not_named += 1;
    }
}

pub(crate) fn version_token(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+~-".contains(&b))
}

fn details(advisory: &Advisory, location: Option<Location>) -> FindingDetails {
    let deciding_range = match location {
        Some(Location {
            entry,
            place: Place::Range { range, .. },
        }) => advisory
            .affected
            .get(entry)
            .and_then(|entry| Some((entry, entry.ranges.get(range)?))),
        _ => None,
    };
    let fixed: Vec<_> = deciding_range
        .into_iter()
        .flat_map(|(_, range)| fixed_versions(&range.events))
        .map(str::to_owned)
        .collect();
    let other_fixes: Vec<_> = deciding_range
        .into_iter()
        .flat_map(|(entry, _)| &entry.ranges)
        .flat_map(|range| fixed_versions(&range.events))
        .filter(|version| !fixed.iter().any(|selected| selected == version))
        .collect();
    let playbook = advisory
        .curation
        .playbook
        .iter()
        .map(|line| line.expose_untrusted().as_str())
        .filter(|line| {
            // The alert already names the chosen fix. Omit quoted instructions
            // that give upgrade targets from another range for this package.
            other_fixes.is_empty()
                || !line
                    .split(|c: char| !c.is_ascii_alphanumeric() && !".+~-".contains(c))
                    .any(|word| other_fixes.contains(&word.trim_end_matches('.')))
        })
        .collect::<Vec<_>>()
        .join(" ");
    let playbook = if playbook.is_empty() {
        "Update LND to a fixed release.".to_owned()
    } else {
        playbook
    };
    FindingDetails {
        id: advisory.id.as_str().to_owned(),
        summary: advisory
            .summary
            .clone()
            .unwrap_or_else(|| Untrusted::new("No summary supplied.".to_owned())),
        playbook: Untrusted::new(playbook),
        fixed,
        severity: severity(advisory),
    }
}

fn fixed_versions(events: &[Event]) -> impl Iterator<Item = &str> {
    events.iter().filter_map(|event| match event {
        Event::Fixed(value) if version_token(value.expose_untrusted()) => {
            Some(value.expose_untrusted().as_str())
        }
        _ => None,
    })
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
