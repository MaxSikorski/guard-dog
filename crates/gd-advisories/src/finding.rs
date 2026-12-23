//! Findings for one setup. This module classifies delivery, but sends nothing.
//! Keep local observations separate from the fields a notification may use.

use std::collections::BTreeMap;

use gd_core::{CatalogId, PlainVersion, Untrusted};

use crate::scope::{merged, record_damaged};
use crate::{
    AdvisoryId, AnswerSubject, ConditionCall, DecidingFact, EntryAnswer, EntryOutcome, FixAdvice,
    HISTORY_BOUND, Intake, PairVerdict, PairVersion, Product, Products, RcEvidence, Record,
    Refusal, SchemeChoice, Setup, SeverityCall, Source, SubjectVerdict, Tri, UncorroboratedReason,
    UnknownReason, Verdict, VersionEvidence, fix_for_subject, history_gate, match_pair, presence,
    rc_evidence, severity,
};

/// How a finding reaches the owner. The local report lists all three classes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// An individual alert.
    Alert,
    /// Include in the summary of open questions when its membership changes.
    UnverifiedOnly,
    /// Local only.
    Quiet,
}

/// A source's withdrawal, including ones that could not be confirmed.
#[derive(Clone)]
pub struct Withdrawal {
    advisory: AdvisoryId,
    source: Source,
    honoured: bool,
}

impl Withdrawal {
    /// The withdrawn record's local id.
    pub fn advisory(&self) -> &AdvisoryId {
        &self.advisory
    }

    /// Which source withdrew this record. Other sources may use the same id.
    pub fn source(&self) -> Source {
        self.source
    }

    /// Whether the withdrawal suppressed this record's findings.
    pub fn honoured(&self) -> bool {
        self.honoured
    }
}

/// One advisory and one affected or possibly affected subject.
///
/// A notification may use only `shown_advisory`, `product_name`, `shown_version`,
/// `result`, `severity`, `delivery`, `fix` and `questions`. The remaining fields
/// include local observations and untrusted text.
#[derive(Clone)]
pub struct Finding {
    advisory: Option<AdvisoryId>,
    source: Source,
    shown_advisory: Option<AdvisoryId>,
    product: Option<CatalogId>,
    product_name: Option<String>,
    subject: AnswerSubject,
    shown_version: Option<PlainVersion>,
    reported_version: Option<PlainVersion>,
    result: Verdict,
    severity: SeverityCall,
    delivery: Delivery,
    fix: FixAdvice,
    questions: Vec<String>,
    required: Vec<ConditionCall>,
    exposure_notes: Vec<ConditionCall>,
    evidence: Vec<DecidingFact>,
    summary: Option<Untrusted<String>>,
    playbook: Vec<Untrusted<String>>,
}

impl Finding {
    /// Local id, absent when a refused file had no readable id.
    pub fn advisory(&self) -> Option<&AdvisoryId> {
        self.advisory.as_ref()
    }

    /// The intake's provenance.
    pub fn source(&self) -> Source {
        self.source
    }

    /// The reviewed corpus id, if any. External ids stay local.
    pub fn shown_advisory(&self) -> Option<&AdvisoryId> {
        self.shown_advisory.as_ref()
    }

    /// The product named by the deciding answer, upstream for a component.
    pub fn product(&self) -> Option<&CatalogId> {
        self.product.as_ref()
    }

    /// The catalog's display name for that product.
    pub fn product_name(&self) -> Option<&str> {
        self.product_name.as_deref()
    }

    /// Where the advisory may apply, local only.
    pub fn subject(&self) -> &AnswerSubject {
        &self.subject
    }

    /// A witnessed version of the product in a form safe to show.
    pub fn shown_version(&self) -> Option<&PlainVersion> {
        self.shown_version.as_ref()
    }

    /// The observed version, local only. It may be uncorroborated.
    pub fn reported_version(&self) -> Option<&PlainVersion> {
        self.reported_version.as_ref()
    }

    /// Affected or possibly affected.
    pub fn result(&self) -> Verdict {
        self.result
    }

    /// The vendor rating or Unknown.
    pub fn severity(&self) -> SeverityCall {
        self.severity
    }

    /// How this finding reaches the owner.
    pub fn delivery(&self) -> Delivery {
        self.delivery
    }

    /// Fix advice checked for this subject.
    pub fn fix(&self) -> &FixAdvice {
        &self.fix
    }

    /// The subject's open questions, empty only for an affected subject.
    pub fn questions(&self) -> &[String] {
        &self.questions
    }

    /// Conditions required for this subject, local only.
    pub fn required(&self) -> &[ConditionCall] {
        &self.required
    }

    /// Optional conditions, local only.
    pub fn exposure_notes(&self) -> &[ConditionCall] {
        &self.exposure_notes
    }

    /// The facts used by this subject's answers and calls, local only.
    pub fn evidence(&self) -> &[DecidingFact] {
        &self.evidence
    }

    /// Untrusted advisory summary, local only.
    pub fn summary(&self) -> Option<&Untrusted<String>> {
        self.summary.as_ref()
    }

    /// Untrusted advisory steps, local only.
    pub fn playbook(&self) -> &[Untrusted<String>] {
        &self.playbook
    }
}

/// A refused file retained for local inspection, even when reviewed entries
/// let the matcher produce a verdict.
#[derive(Clone, Debug)]
pub struct RefusedRecord {
    refusal: Refusal,
    source: Source,
}

impl RefusedRecord {
    /// The error and everything the parser could recover.
    pub fn refusal(&self) -> &Refusal {
        &self.refusal
    }

    /// The refused file's provenance.
    pub fn source(&self) -> Source {
        self.source
    }
}

/// The result of matching all the supplied intakes against one setup.
#[derive(Clone)]
pub struct MatchReport {
    findings: Vec<Finding>,
    verdicts: Vec<PairVerdict>,
    withdrawn: Vec<Withdrawal>,
    refused: Vec<RefusedRecord>,
}

impl MatchReport {
    /// Findings in severity, result, advisory and subject order.
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// Verdicts in advisory order, including withdrawn and reviewed fallback records.
    pub fn verdicts(&self) -> &[PairVerdict] {
        &self.verdicts
    }

    /// All withdrawals, honoured or otherwise.
    pub fn withdrawn(&self) -> &[Withdrawal] {
        &self.withdrawn
    }

    /// Every refusal, regardless of whether a reviewed record was available.
    pub fn refused(&self) -> &[RefusedRecord] {
        &self.refused
    }
}

/// Is the only obstacle in this unknown answer the precision or authority
/// of the version source? An interval in another version scheme does not qualify.
fn unverified_version(setup: &Setup, products: &Products, answer: &EntryAnswer) -> bool {
    match answer.outcome() {
        EntryOutcome::Uncorroborated(UncorroboratedReason::NoClearingSource) => true,
        EntryOutcome::Version(VersionEvidence::Unknown {
            reason: UnknownReason::CandidateIsAnInterval,
            ..
        }) => {
            matches!(answer.subject(), AnswerSubject::Instance(i) if rc_evidence(setup, i) == RcEvidence::Unknown)
                && answer
                    .product()
                    .and_then(|id| products.get(id))
                    .is_some_and(|p| p.scheme == SchemeChoice::BitcoinCore)
        }
        _ => false,
    }
}

/// One record's decisions, shared by all its subjects.
struct Matched<'a> {
    setup: &'a Setup,
    products: &'a Products,
    record: &'a Record,
    pair: PairVerdict,
    damaged: bool,
    severity: SeverityCall,
}

impl Matched<'_> {
    fn withdrawal(&self) -> Option<Withdrawal> {
        if !self.record.advisory().is_withdrawn() {
            return None;
        }
        let history = history_gate(self.setup, self.record);
        Some(Withdrawal {
            advisory: self.pair.advisory().clone(),
            source: self.record.source(),
            honoured: !self.damaged && (!history.is_bound() || history.is_cleared()),
        })
    }

    fn delivery(&self, subject: &SubjectVerdict, answers: &[&EntryAnswer]) -> Delivery {
        let combined = subject.combined();
        let possible = combined.result() == Verdict::PossiblyAffected;
        // Only an open version check may put a High, Critical or unrated
        // finding into the summary. Optional calls do not hold up a verdict.
        if possible
            && !self.damaged
            && !combined.withheld_applied()
            && !combined.uncertain_applied()
            && !combined.history_applied()
            && !combined.coverage_applied()
            && subject.conditions().required() == Tri::True
            && subject.version() == PairVersion::Unknown
            && answers
                .iter()
                .filter(|a| a.question().is_some())
                .all(|a| unverified_version(self.setup, self.products, a))
        {
            Delivery::UnverifiedOnly
        } else if self.severity.sends_alert() {
            Delivery::Alert
        } else if possible {
            // A stated Medium or Low still has a question for the owner.
            Delivery::UnverifiedOnly
        } else {
            Delivery::Quiet
        }
    }

    fn finding(&self, subject: &SubjectVerdict) -> Finding {
        let key = subject.subject();
        let answers: Vec<_> = self
            .pair
            .answers()
            .iter()
            .filter(|a| a.subject() == key)
            .collect();
        // Answers are in entry order. An in-range answer outranks an open
        // question, even if the question came from an earlier entry.
        let deciding = answers
            .iter()
            .copied()
            .find(|a| {
                matches!(
                    a.outcome(),
                    EntryOutcome::Version(VersionEvidence::InRange(_))
                )
            })
            .or_else(|| answers.iter().copied().find(|a| a.question().is_some()));
        let (product, fix) = match deciding {
            Some(answer) => (
                answer.product(),
                fix_for_subject(self.setup, self.products, self.record, key),
            ),
            // A gate can raise even a subject with only absence answers.
            // Keep its question without attributing a version or a fix.
            None => (key.product(), FixAdvice::NoneNamed),
        };
        let calls = subject.conditions().calls();
        let (required, exposure_notes) = calls.iter().cloned().partition(ConditionCall::required);
        let facts: Vec<_> = answers
            .iter()
            .map(|a| a.decided_by())
            .chain(calls.iter().map(ConditionCall::deciding))
            .collect();
        let advisory = self.record.advisory();
        Finding {
            advisory: Some(self.pair.advisory().clone()),
            source: self.record.source(),
            shown_advisory: self
                .record
                .reviewed_id()
                .and_then(|id| AdvisoryId::parse(id).ok()),
            product: product.cloned(),
            product_name: product
                .and_then(|id| self.products.get(id))
                .map(|p| p.name.clone()),
            subject: key.clone(),
            shown_version: deciding.and_then(EntryAnswer::shown).cloned(),
            reported_version: deciding.and_then(EntryAnswer::reported).cloned(),
            result: subject.combined().result(),
            severity: self.severity,
            delivery: self.delivery(subject, &answers),
            fix,
            questions: subject.questions().to_vec(),
            required,
            exposure_notes,
            evidence: merged(&facts),
            summary: advisory.summary.clone(),
            playbook: advisory.curation.playbook.clone(),
        }
    }
}

/// Without a record, even proved absence leaves a local question. Any
/// uncertainty about the complete set of products requires an alert.
fn refused_findings(
    setup: &Setup,
    products: &Products,
    source: Source,
    refusal: &Refusal,
) -> Vec<Finding> {
    let mut mapped = BTreeMap::new();
    let mut remainder = !refusal.packages_complete || refusal.packages.is_empty();
    for key in &refusal.packages {
        let owners = products.for_package(key);
        remainder |= owners.is_empty();
        for product in owners {
            mapped.insert(&product.id, product);
        }
    }
    let quiet = source == Source::External
        && !remainder
        && refusal
            .id
            .as_ref()
            .is_some_and(|id| !HISTORY_BOUND.iter().any(|(bound, _)| *bound == id.as_str()))
        && mapped
            .keys()
            .all(|id| presence(setup, products, id).proved_absent());
    let delivery = if quiet {
        Delivery::Quiet
    } else {
        Delivery::Alert
    };
    let mut findings: Vec<_> = mapped
        .into_values()
        .map(|p| refused_finding(source, refusal, Some(p), delivery))
        .collect();
    if remainder {
        findings.push(refused_finding(source, refusal, None, delivery));
    }
    findings
}

fn refused_finding(
    source: Source,
    refusal: &Refusal,
    product: Option<&Product>,
    delivery: Delivery,
) -> Finding {
    let name = product.map_or("the software it names", |p| p.name.as_str());
    Finding {
        advisory: refusal.id.clone(),
        source,
        shown_advisory: None,
        product: product.map(|p| p.id.clone()),
        product_name: product.map(|p| p.name.clone()),
        subject: product.map_or(AnswerSubject::Entry, |p| {
            AnswerSubject::Product(p.id.clone())
        }),
        shown_version: None,
        reported_version: None,
        result: Verdict::PossiblyAffected,
        severity: SeverityCall::UNKNOWN,
        delivery,
        fix: FixAdvice::NoneNamed,
        questions: vec![format!(
            "Guard Dog could not read this advisory (the file is damaged or in a form this version doesn't know). Is {name} installed here, and which version?"
        )],
        required: Vec::new(),
        exposure_notes: Vec::new(),
        evidence: Vec::new(),
        summary: None,
        playbook: Vec::new(),
    }
}

/// Match all the intakes on one setup and classify their findings for delivery.
/// A withdrawal can suppress only its own record's findings, never its verdict.
pub fn findings(setup: &Setup, products: &Products, intakes: &[Intake]) -> MatchReport {
    let mut report = MatchReport {
        findings: Vec::new(),
        verdicts: Vec::new(),
        withdrawn: Vec::new(),
        refused: Vec::new(),
    };
    for intake in intakes {
        let source = intake.source();
        // A refused corpus file can have both a refusal and a reviewed
        // record. Only use the parser's package hints if there is no record.
        if let Some(refusal) = intake.refusal() {
            report.refused.push(RefusedRecord {
                refusal: refusal.clone(),
                source,
            });
        }
        let Some(record) = intake.record() else {
            if let Some(refusal) = intake.refusal() {
                report
                    .findings
                    .extend(refused_findings(setup, products, source, refusal));
            }
            continue;
        };
        let matched = Matched {
            setup,
            products,
            record,
            pair: match_pair(setup, products, record),
            damaged: record_damaged(record, products),
            severity: severity(record, products),
        };
        let withdrawal = matched.withdrawal();
        if !withdrawal.as_ref().is_some_and(Withdrawal::honoured) {
            for subject in matched.pair.subjects() {
                if subject.combined().result() != Verdict::NotAffected {
                    report.findings.push(matched.finding(subject));
                }
            }
        }
        report.withdrawn.extend(withdrawal);
        report.verdicts.push(matched.pair);
    }
    report
        .verdicts
        .sort_by(|a, b| a.advisory().cmp(b.advisory()));
    report.findings.sort_by(|a, b| {
        a.severity
            .level()
            .cmp(&b.severity.level())
            .then_with(|| b.result.cmp(&a.result))
            .then_with(|| a.advisory.is_none().cmp(&b.advisory.is_none()))
            .then_with(|| a.advisory.cmp(&b.advisory))
            .then_with(|| a.subject.cmp(&b.subject))
    });
    report
}
