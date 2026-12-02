//! Version-only advisory matching for the live demo. The full matcher will
//! replace the corpus evaluation here.

use crate::{
    ScanError, corpus_files,
    lnd_rest::{CATALOG_REST_PATHS, LndCall},
};
use gd_advisories::{
    Advisory, AffectedEntry, ChannelScheme, Event, PackageKey, SeverityKind, VersionEvidence,
    canonical_package, evaluate_channel_entry, parse_advisory,
};
use gd_core::{
    Untrusted,
    catalog::{
        self, Call, CallKind, EndpointKey, ReplyMatch, Scheme, Unreadable, VersionMatch,
        reply_document_field,
    },
    privilege::{self, ProcessFacts},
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
    Undecided(FindingDetails, String),
}

impl Finding {
    pub(crate) fn details(&self) -> &FindingDetails {
        match self {
            Self::AffectedVersion(details) | Self::Undecided(details, _) => details,
        }
    }
}

/// Advisory information kept with a finding.
#[derive(Debug)]
pub struct FindingDetails {
    id: String,
    pub(crate) summary: Untrusted<String>,
    pub(crate) playbook: Untrusted<String>,
    pub(crate) fixed: Vec<String>,
    pub(crate) severity: Severity,
}

impl FindingDetails {
    /// Gives the advisory's id.
    pub fn id(&self) -> &str {
        &self.id
    }
}

/// The results and limits of one narrow version check.
#[derive(Debug)]
pub struct LndReport {
    /// The address the replies came from.
    pub addr: SocketAddr,
    /// The installed version, if the catalog could read it.
    pub version: Option<String>,
    /// The network LND reported.
    pub chain: Chain,
    /// Advisories with a positive or undecided result.
    pub findings: Vec<Finding>,
    /// The applicable records with no affected entries and no unknowns.
    pub not_named: usize,
    /// The withdrawn records skipped in the built-in list.
    pub withdrawn: usize,
    /// The number of current LND advisories evaluated.
    pub records_checked: usize,
    /// The number of records in the built-in snapshot.
    pub corpus_size: usize,
    /// Fixed sentences describing the limits of this scan.
    pub blind_spots: Vec<&'static str>,
}

impl LndReport {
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
pub fn scan_lnd(rest: &dyn LndSource, euid: Option<u32>) -> Result<LndReport, ScanError> {
    let mut blind_spots = BLIND_SPOTS.to_vec();
    if let Some(uid) = euid {
        if let Err(refusals) = privilege::check(&ProcessFacts::new(uid))
            && let Some(refusal) = refusals.into_iter().next()
        {
            return Err(ScanError::Privilege(refusal));
        }
    } else {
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
        corpus_size: embedded_corpus().len(),
        blind_spots,
    };
    for &(_, bytes) in embedded_corpus() {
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
    if !reply_document_field(reply, "chains.0.chain")
        .is_some_and(|v| v.expose_untrusted() == "bitcoin")
        || reply_document_field(reply, "chains.1.chain").is_some()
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
    let scheme = ChannelScheme::beta();
    for (index, entry) in advisory.affected.iter().enumerate() {
        if entry.package.key.as_ref() != Ok(package) {
            continue;
        }
        named = true;
        match evaluate_channel_entry(&scheme, advisory, index, report.version.as_deref()) {
            VersionEvidence::InRange(_) if affected.is_none() => affected = Some(entry),
            VersionEvidence::Unknown { question, .. } if undecided.is_none() => {
                undecided = Some((entry, question));
            }
            _ => {}
        }
    }
    if named {
        report.records_checked += 1;
        if let Some(entry) = affected {
            report
                .findings
                .push(Finding::AffectedVersion(details(advisory, entry)));
        } else if let Some((entry, question)) = undecided {
            report
                .findings
                .push(Finding::Undecided(details(advisory, entry), question));
        } else {
            report.not_named += 1;
        }
    }
}

pub(crate) fn version_token(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+~-".contains(&b))
}

fn details(advisory: &Advisory, entry: &AffectedEntry) -> FindingDetails {
    let fixed = entry
        .ranges
        .iter()
        .flat_map(|range| &range.events)
        .filter_map(|event| {
            if let Event::Fixed(value) = event {
                let value = value.expose_untrusted();
                return version_token(value).then(|| value.clone());
            }
            None
        })
        .collect();
    let playbook = if advisory.curation.playbook.is_empty() {
        "Update LND to a fixed release.".to_owned()
    } else {
        advisory
            .curation
            .playbook
            .iter()
            .map(|line| line.expose_untrusted().as_str())
            .collect::<Vec<_>>()
            .join(" ")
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
