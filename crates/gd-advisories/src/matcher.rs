//! The verdict (design M8a, section 5.3): whether one advisory affects one
//! setup, per answer subject and for the pair, from the version answers, the
//! conditions, the vendor's withheld mark, record-wide uncertainty and the
//! seed history.
//!
//! Three rules shape every verdict:
//! - **Not affected names what it rests on.** A subject clears through a
//!   version clearance or a required False condition, and lists the witnesses
//!   (`cleared_by`) and the other facts the clearance needs (`support`).
//! - **The gates only raise.** Coverage (3b), record uncertainty (4) and the
//!   history gate (5) each test the base verdict on their own and can only turn
//!   not affected into possibly affected, each adding its fixed question. The
//!   one exception is named: a cleared history gate stands in for a device
//!   whose presence is unknown.
//! - **The fold is crate-private.** [`combine`] takes raw outcomes, so only
//!   [`match_pair`] reaches it; every type here is read-only.

use std::collections::BTreeMap;

use gd_core::{CatalogId, SettingId};

use crate::condition::{
    ConditionReport, ConditionScope, HISTORY, evaluate_conditions_in, owner_statement,
};
use crate::osv::{AdvisoryId, Source};
use crate::pins;
use crate::range::VersionEvidence;
use crate::scope::{
    AnswerSubject, ClearingClaim, Ctx, DecidingFact, EntryAnswer, EntryOutcome, PairVersion,
    Products, Record, Setup, Tri, combine_entries, merged, version_answers_in,
};

/// The withheld gate's question.
const WITHHELD: &str = "The vendor has not said what the flaws are. Do any of them need a feature or exposure this setup has?";
/// The record-uncertainty gate's question.
const UNCERTAIN: &str = "Guard Dog could not read all of this advisory, so it can't rule it out. Does it apply to this setup?";

// ------------------------------------------------------------ verdicts

/// Judge B's result for one subject or one pair. Ordered by severity:
/// `Affected` > `PossiblyAffected` > `NotAffected`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Verdict {
    /// Witnesses rule the advisory out for this setup.
    NotAffected,
    /// Guard Dog can't rule it out, and asks.
    PossiblyAffected,
    /// An installed build is in range and every required condition holds.
    Affected,
}

impl Verdict {
    /// Judge B's label: `affected`, `possibly-affected` or `not-affected`.
    pub fn label(self) -> &'static str {
        match self {
            Self::Affected => "affected",
            Self::PossiblyAffected => "possibly-affected",
            Self::NotAffected => "not-affected",
        }
    }
}

/// One fold of a version call and a condition report: the verdict, the
/// condition after the withheld gate, and which gate raised or spared it.
/// Read-only: built only inside this crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Combined {
    result: Verdict,
    condition: Tri,
    withheld_applied: bool,
    uncertain_applied: bool,
    history_applied: bool,
    coverage_applied: bool,
    history_covered: bool,
}

impl Combined {
    /// The verdict after every gate.
    pub fn result(&self) -> Verdict {
        self.result
    }
    /// The required conditions AND the withheld gate: Judge B's `condition` label.
    pub fn condition(&self) -> Tri {
        self.condition
    }
    /// The vendor withheld the flaws (or the mark is unreadable) and the
    /// version is in range or unknown, so the condition is at most Unknown.
    pub fn withheld_applied(&self) -> bool {
        self.withheld_applied
    }
    /// Record-wide uncertainty raised a clearance (step 4).
    pub fn uncertain_applied(&self) -> bool {
        self.uncertain_applied
    }
    /// An open seed history raised a clearance (step 5).
    pub fn history_applied(&self) -> bool {
        self.history_applied
    }
    /// An incomplete search raised a clearance (step 3b).
    pub fn coverage_applied(&self) -> bool {
        self.coverage_applied
    }
    /// Step 3b was skipped by the history exception: the owner's statement
    /// about every seed used in this setup stands in for the device.
    pub fn history_covered(&self) -> bool {
        self.history_covered
    }
}

// ------------------------------------------------------------ history

/// Records whose risk outlives today's inventory (binding rule 6): the
/// reviewed advisory id and the setting key of its seed-history statement.
/// Exact id match: a corpus record by its reviewed id, an `External` record by
/// its parsed id (which can only add a gate). `history_bound_list_matches_the_corpus`
/// checks it against the corpus's `updating_is_not_enough` marks.
pub const HISTORY_BOUND: &[(&str, &str)] = &[(
    "x_coinkite-2026-07-coldcard-weak-seed-entropy",
    "seed_generated_on_firmware_in_range",
)];

/// The seed-history key a test-local record marked history-bound reads (the
/// only key a test may mark: R7's `NewRecord` refuses any other record).
const SEED_HISTORY: &str = "seed_generated_on_firmware_in_range";

#[derive(Clone, Debug, PartialEq, Eq)]
enum GateState {
    NotBound,
    Cleared(Vec<DecidingFact>),
    Open,
}

/// Whether a record's past is settled for this setup, for the seeds used in
/// this setup only. Read-only: only [`history_gate`] builds one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryGate {
    state: GateState,
}

impl HistoryGate {
    /// Whether the record is history-bound.
    pub fn is_bound(&self) -> bool {
        !matches!(self.state, GateState::NotBound)
    }
    /// Whether the owner's statement settles the seed history for this setup.
    pub fn is_cleared(&self) -> bool {
        matches!(self.state, GateState::Cleared(_))
    }
    /// The history witnesses: the owner's statement (empty unless cleared).
    pub fn witnesses(&self) -> &[DecidingFact] {
        match &self.state {
            GateState::Cleared(w) => w,
            GateState::NotBound | GateState::Open => &[],
        }
    }
    fn is_open(&self) -> bool {
        matches!(self.state, GateState::Open)
    }
}

/// The setting key of the record's seed-history statement, when it is
/// history-bound.
fn history_key(record: &Record) -> Option<&'static str> {
    let id = if record.source() == Source::GuardDogCorpus {
        record.reviewed_id()
    } else {
        Some(record.advisory().id.as_str())
    };
    HISTORY_BOUND
        .iter()
        .find(|(bound, _)| Some(*bound) == id)
        .map(|(_, key)| *key)
        .or_else(|| record.history_bound().then_some(SEED_HISTORY))
}

/// The history gate: not bound unless the record is history-bound; then
/// cleared by the owner's setup-wide statement that no seed used in this setup
/// was made on affected firmware (every fact with the key is consulted, so a
/// device's own "made here" blocks), and open otherwise.
pub fn history_gate(setup: &Setup, record: &Record) -> HistoryGate {
    let Some(key) = history_key(record) else {
        return HistoryGate {
            state: GateState::NotBound,
        };
    };
    let state = match SettingId::parse(key)
        .ok()
        .map(|key| owner_statement(setup, ClearingClaim::SeedHistory, &key))
    {
        Some(Ok(w)) if !w.is_empty() => GateState::Cleared(w),
        _ => GateState::Open,
    };
    HistoryGate { state }
}

// ------------------------------------------------------------ withheld

/// Records the vendor marked `details_withheld_by_vendor: true`: the view of
/// the reviewed rows whose `WithheldByVendor` value is `true`. Exact id match;
/// `withheld_list_matches_the_corpus` checks it against the corpus and the rows.
pub const WITHHELD_BY_VENDOR: &[&str] = &["x_cln-2026-v26.06.8-unspecified-vulnerabilities"];

/// Whether the vendor withheld what the flaws are. A corpus record reads its
/// reviewed `WithheldByVendor` row, never the file: `true` is True, absent or
/// `false` is False, any other value Unknown (a file whose mark differs from
/// its row is damage). An `External` record's curation is never read: False.
pub fn withheld(record: &Record) -> Tri {
    if record.source() != Source::GuardDogCorpus {
        return Tri::False;
    }
    match pins::withheld_row(record.rows()) {
        Some(Some("true")) => Tri::True,
        Some(None | Some("false")) => Tri::False,
        _ => Tri::Unknown,
    }
}

// ------------------------------------------------------------ the fold

/// The verdict fold (steps 1 to 5). `coverage_open`: the answers being folded
/// include a `PresenceUnknown`. Crate-private: it takes raw outcomes, so only
/// [`match_pair`] calls it.
pub(crate) fn combine(
    version: PairVersion,
    conditions: &ConditionReport,
    withheld: Tri,
    uncertain: bool,
    coverage_open: bool,
    history: &HistoryGate,
) -> Combined {
    let version_open = matches!(version, PairVersion::InRange | PairVersion::Unknown);
    // 1 and 2: a withheld mark, True or Unknown, keeps the condition open
    // whenever the version does not clear.
    let withheld_applied = withheld != Tri::False && version_open;
    let condition = conditions.required().and(if withheld_applied {
        Tri::Unknown
    } else {
        Tri::True
    });
    // 3.
    let base = if !version_open || condition == Tri::False {
        Verdict::NotAffected
    } else if version == PairVersion::InRange && condition == Tri::True {
        Verdict::Affected
    } else {
        Verdict::PossiblyAffected
    };
    // 3b, 4 and 5 each test `base` on their own, so every reason is recorded.
    // With a `PresenceUnknown` answer the version neither clears nor is out of
    // range, so a clearing base there comes from a condition; 3b raises any
    // clearing base with an open search all the same (the fail-safe reading).
    let clears = base == Verdict::NotAffected;
    let history_covered = clears && coverage_open && history.is_cleared();
    let coverage_applied = clears && coverage_open && !history.is_cleared();
    let uncertain_applied = clears && uncertain;
    let history_applied = clears && history.is_open();
    let result = if coverage_applied || uncertain_applied || history_applied {
        Verdict::PossiblyAffected
    } else {
        base
    };
    Combined {
        result,
        condition,
        withheld_applied,
        uncertain_applied,
        history_applied,
        coverage_applied,
        history_covered,
    }
}

// ------------------------------------------------------------ subjects and pairs

/// One subject's verdict. Read-only.
#[derive(Clone, Debug)]
pub struct SubjectVerdict {
    subject: AnswerSubject,
    version: PairVersion,
    conditions: ConditionReport,
    combined: Combined,
    cleared_by: Vec<DecidingFact>,
    support: Vec<DecidingFact>,
    questions: Vec<String>,
}

impl SubjectVerdict {
    /// What the verdict is about.
    pub fn subject(&self) -> &AnswerSubject {
        &self.subject
    }
    /// The fold of this subject's answers.
    pub fn version(&self) -> PairVersion {
        self.version
    }
    /// The conditions, read for this subject.
    pub fn conditions(&self) -> &ConditionReport {
        &self.conditions
    }
    /// The fold and its gates.
    pub fn combined(&self) -> &Combined {
        &self.combined
    }
    /// The witnesses a clearance rests on: the clearing answers' witnesses,
    /// every required False call's witnesses and the absences that kept the
    /// search complete, and the history witnesses. Non-empty exactly when not
    /// affected.
    pub fn cleared_by(&self) -> &[DecidingFact] {
        &self.cleared_by
    }
    /// The facts a clearance needs that are not witnesses: the clearing
    /// answers' support and, for a condition clearance, the state facts of
    /// every present item. Empty unless not affected.
    pub fn support(&self) -> &[DecidingFact] {
        &self.support
    }
    /// The fixed-template questions, sorted, each once. Non-empty exactly when
    /// possibly affected.
    pub fn questions(&self) -> &[String] {
        &self.questions
    }
}

/// One advisory on one setup. Read-only.
#[derive(Clone, Debug)]
pub struct PairVerdict {
    advisory: AdvisoryId,
    result: Verdict,
    version: PairVersion,
    condition: Tri,
    answers: Vec<EntryAnswer>,
    conditions: ConditionReport,
    subjects: Vec<SubjectVerdict>,
    cleared_by: Vec<DecidingFact>,
    support: Vec<DecidingFact>,
    questions: Vec<String>,
}

impl PairVerdict {
    /// The advisory: a corpus record's reviewed id (its file stem), never the
    /// id inside the file; an `External` record's parsed id.
    pub fn advisory(&self) -> &AdvisoryId {
        &self.advisory
    }
    /// The most severe subject verdict.
    pub fn result(&self) -> Verdict {
        self.result
    }
    /// The fold of every answer: Judge B's `version` label.
    pub fn version(&self) -> PairVersion {
        self.version
    }
    /// The setup-wide condition after the withheld gate: Judge B's `condition` label.
    pub fn condition(&self) -> Tri {
        self.condition
    }
    /// Every answer, in entry order.
    pub fn answers(&self) -> &[EntryAnswer] {
        &self.answers
    }
    /// The conditions, read setup-wide.
    pub fn conditions(&self) -> &ConditionReport {
        &self.conditions
    }
    /// One verdict per answer subject, in subject order.
    pub fn subjects(&self) -> &[SubjectVerdict] {
        &self.subjects
    }
    /// When the pair is not affected, every subject's witnesses; otherwise
    /// empty (each subject keeps its own).
    pub fn cleared_by(&self) -> &[DecidingFact] {
        &self.cleared_by
    }
    /// When the pair is not affected, every subject's support; otherwise empty.
    pub fn support(&self) -> &[DecidingFact] {
        &self.support
    }
    /// Every possibly-affected subject's questions, sorted, each once.
    pub fn questions(&self) -> &[String] {
        &self.questions
    }
}

fn presence_unknown(a: &EntryAnswer) -> bool {
    matches!(a.outcome(), EntryOutcome::PresenceUnknown(_))
}

/// An answer that clears on its own: out of range, absent or scope excluded.
fn clearing_answer(a: &EntryAnswer) -> bool {
    matches!(
        a.outcome(),
        EntryOutcome::Version(VersionEvidence::OutOfRange)
            | EntryOutcome::Absent
            | EntryOutcome::ScopeExcluded
    )
}

/// What a not-affected subject rests on: (`cleared_by`, `support`).
fn clearance(
    ctx: &Ctx,
    answers: &[EntryAnswer],
    combined: &Combined,
    version: PairVersion,
    conditions: &ConditionReport,
    history: &HistoryGate,
) -> (Vec<DecidingFact>, Vec<DecidingFact>) {
    let mut cleared: Vec<DecidingFact> = Vec::new();
    let mut support: Vec<DecidingFact> = Vec::new();
    if matches!(
        version,
        PairVersion::OutOfRange | PairVersion::NotApplicable
    ) {
        for a in answers.iter().filter(|a| clearing_answer(a)) {
            cleared.extend_from_slice(a.decided_by());
            support.extend_from_slice(a.support());
        }
    }
    if combined.condition == Tri::False {
        for c in conditions.calls() {
            if c.required() && c.value() == Tri::False {
                cleared.extend_from_slice(c.deciding());
            }
        }
        // The products the answers are about (each entry's product): their
        // absences kept the search complete (a fork's or bundler's included,
        // so a component subject's own instances are covered there too), and
        // their present items' state facts keep the subject known.
        let mut about: Vec<&CatalogId> = answers.iter().filter_map(EntryAnswer::product).collect();
        about.sort();
        about.dedup();
        for id in about {
            let presence = ctx.presence(id);
            cleared.extend_from_slice(presence.covered_by());
            support.extend_from_slice(presence.present_by());
        }
        // A sibling the sibling rule checked without firing was proved absent.
        for (_, sibling) in pins::sibling_conditions(ctx.record.rows()) {
            if let Some(q) = ctx.products.resolve(&sibling) {
                let presence = ctx.presence(&q.id);
                if presence.proved_absent() {
                    cleared.extend_from_slice(presence.absent_by());
                }
            }
        }
    }
    cleared.extend_from_slice(history.witnesses());
    (merged(&[&cleared]), merged(&[&support]))
}

/// The questions of a possibly-affected subject: its unknown answers', its
/// required Unknown calls', and each applied gate's, sorted, each once.
fn questions_of(
    answers: &[EntryAnswer],
    conditions: &ConditionReport,
    combined: &Combined,
) -> Vec<String> {
    let mut out: Vec<String> = answers
        .iter()
        .filter_map(|a| a.question().map(str::to_string))
        .collect();
    out.extend(
        conditions
            .calls()
            .iter()
            .filter(|c| c.required() && c.value() == Tri::Unknown)
            .filter_map(|c| c.question().map(str::to_string)),
    );
    for (applied, question) in [
        (combined.withheld_applied, WITHHELD),
        (combined.uncertain_applied, UNCERTAIN),
        (combined.history_applied, HISTORY),
    ] {
        if applied {
            out.push(question.to_string());
        }
    }
    out.sort();
    out.dedup();
    out
}

fn subject_verdict(
    ctx: &Ctx,
    subject: AnswerSubject,
    answers: &[EntryAnswer],
    withheld: Tri,
    history: &HistoryGate,
) -> SubjectVerdict {
    let version = combine_entries(answers);
    let conditions = evaluate_conditions_in(ctx, ConditionScope::Subject(&subject));
    let coverage_open = answers.iter().any(presence_unknown);
    let combined = combine(
        version,
        &conditions,
        withheld,
        ctx.uncertain,
        coverage_open,
        history,
    );
    let (cleared_by, support) = if combined.result == Verdict::NotAffected {
        clearance(ctx, answers, &combined, version, &conditions, history)
    } else {
        (Vec::new(), Vec::new())
    };
    let questions = if combined.result == Verdict::PossiblyAffected {
        questions_of(answers, &conditions, &combined)
    } else {
        Vec::new()
    };
    SubjectVerdict {
        subject,
        version,
        conditions,
        combined,
        cleared_by,
        support,
        questions,
    }
}

/// The id the verdict names: a corpus record's reviewed id, else the parsed id.
fn advisory_id(record: &Record) -> AdvisoryId {
    record
        .reviewed_id()
        .and_then(|id| AdvisoryId::parse(id).ok())
        .unwrap_or_else(|| record.advisory().id.clone())
}

/// One advisory on one setup: a verdict per answer subject (in subject order:
/// instances, packages, the platform, products, entries), and the pair's
/// verdict, the most severe of them. The `condition` label is the setup-wide
/// conditions folded with every answer. A withdrawn record is matched too.
pub fn match_pair(setup: &Setup, products: &Products, record: &Record) -> PairVerdict {
    let ctx = Ctx::new(setup, products, record);
    let answers = version_answers_in(&ctx);
    let history = history_gate(setup, record);
    let withheld = withheld(record);
    let mut groups: BTreeMap<AnswerSubject, Vec<EntryAnswer>> = BTreeMap::new();
    for a in &answers {
        groups
            .entry(a.subject().clone())
            .or_default()
            .push(a.clone());
    }
    let subjects: Vec<SubjectVerdict> = groups
        .into_iter()
        .map(|(subject, list)| subject_verdict(&ctx, subject, &list, withheld, &history))
        .collect();
    let version = combine_entries(&answers);
    let conditions = evaluate_conditions_in(&ctx, ConditionScope::Setup);
    let coverage_open = answers.iter().any(presence_unknown);
    let condition = combine(
        version,
        &conditions,
        withheld,
        ctx.uncertain,
        coverage_open,
        &history,
    )
    .condition;
    // Every record has at least one answer, so at least one subject; with
    // none, nothing was read, and the pair asks.
    let result = subjects
        .iter()
        .map(|s| s.combined.result)
        .max()
        .unwrap_or(Verdict::PossiblyAffected);
    let (cleared_by, support) = if result == Verdict::NotAffected {
        let cleared: Vec<&[DecidingFact]> = subjects.iter().map(|s| s.cleared_by()).collect();
        let support: Vec<&[DecidingFact]> = subjects.iter().map(|s| s.support()).collect();
        (merged(&cleared), merged(&support))
    } else {
        (Vec::new(), Vec::new())
    };
    let mut questions: Vec<String> = subjects
        .iter()
        .filter(|s| s.combined.result == Verdict::PossiblyAffected)
        .flat_map(|s| s.questions.iter().cloned())
        .collect();
    if subjects.is_empty() {
        questions.push(UNCERTAIN.to_string());
    }
    questions.sort();
    questions.dedup();
    PairVerdict {
        advisory: advisory_id(record),
        result,
        version,
        condition,
        answers,
        conditions,
        subjects,
        cleared_by,
        support,
        questions,
    }
}

/// Every record on one setup, sorted by advisory id.
pub fn verdicts(setup: &Setup, products: &Products, records: &[Record]) -> Vec<PairVerdict> {
    let mut out: Vec<PairVerdict> = records
        .iter()
        .map(|r| match_pair(setup, products, r))
        .collect();
    out.sort_by(|a, b| a.advisory.cmp(&b.advisory));
    out
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;
    use crate::condition::testing::report;

    const VERSIONS: [PairVersion; 4] = [
        PairVersion::InRange,
        PairVersion::OutOfRange,
        PairVersion::Unknown,
        PairVersion::NotApplicable,
    ];
    const TRIS: [Tri; 3] = [Tri::True, Tri::False, Tri::Unknown];

    fn not_bound() -> HistoryGate {
        HistoryGate {
            state: GateState::NotBound,
        }
    }
    /// A cleared gate: only `is_cleared` reaches the fold, so no witness is needed here.
    fn cleared() -> HistoryGate {
        HistoryGate {
            state: GateState::Cleared(Vec::new()),
        }
    }
    fn open() -> HistoryGate {
        HistoryGate {
            state: GateState::Open,
        }
    }

    /// One fold's inputs, in `combine`'s order.
    #[derive(Clone, Debug)]
    struct In {
        version: PairVersion,
        required: Tri,
        withheld: Tri,
        uncertain: bool,
        coverage_open: bool,
        history: HistoryGate,
    }

    impl In {
        fn new(version: PairVersion, required: Tri) -> Self {
            In {
                version,
                required,
                withheld: Tri::False,
                uncertain: false,
                coverage_open: false,
                history: not_bound(),
            }
        }
        fn withheld(mut self, t: Tri) -> Self {
            self.withheld = t;
            self
        }
        fn uncertain(mut self) -> Self {
            self.uncertain = true;
            self
        }
        fn coverage_open(mut self) -> Self {
            self.coverage_open = true;
            self
        }
        fn history(mut self, h: HistoryGate) -> Self {
            self.history = h;
            self
        }
        fn fold(&self) -> Combined {
            combine(
                self.version,
                &report(self.required),
                self.withheld,
                self.uncertain,
                self.coverage_open,
                &self.history,
            )
        }
    }

    /// Every combination of inputs (4 x 3 x 3 x 2 x 2 x 3 = 432).
    fn every_input() -> Vec<In> {
        let mut out = Vec::new();
        for version in VERSIONS {
            for required in TRIS {
                for withheld in TRIS {
                    for uncertain in [false, true] {
                        for coverage_open in [false, true] {
                            for history in [not_bound(), cleared(), open()] {
                                out.push(In {
                                    version,
                                    required,
                                    withheld,
                                    uncertain,
                                    coverage_open,
                                    history,
                                });
                            }
                        }
                    }
                }
            }
        }
        out
    }

    /// The flags a fold set, in a fixed order: withheld, uncertain, history,
    /// coverage, history-covered.
    fn flags(c: &Combined) -> [bool; 5] {
        [
            c.withheld_applied,
            c.uncertain_applied,
            c.history_applied,
            c.coverage_applied,
            c.history_covered,
        ]
    }

    #[test]
    fn combine_follows_each_step() {
        use PairVersion::{InRange, NotApplicable, OutOfRange, Unknown};
        use Verdict::{Affected, NotAffected, PossiblyAffected};
        const NONE: [bool; 5] = [false; 5];
        let cases: Vec<(&str, In, Verdict, Tri, [bool; 5])> = vec![
            (
                "affected",
                In::new(InRange, Tri::True),
                Affected,
                Tri::True,
                NONE,
            ),
            // Steps 1 and 2: the withheld gate, for True and Unknown alike (C5, C20).
            (
                "withheld true, in range",
                In::new(InRange, Tri::True).withheld(Tri::True),
                PossiblyAffected,
                Tri::Unknown,
                [true, false, false, false, false],
            ),
            (
                "withheld unknown, in range",
                In::new(InRange, Tri::True).withheld(Tri::Unknown),
                PossiblyAffected,
                Tri::Unknown,
                [true, false, false, false, false],
            ),
            (
                "withheld, version unknown",
                In::new(Unknown, Tri::True).withheld(Tri::True),
                PossiblyAffected,
                Tri::Unknown,
                [true, false, false, false, false],
            ),
            // ... never when the version clears (C6).
            (
                "withheld, out of range",
                In::new(OutOfRange, Tri::True).withheld(Tri::True),
                NotAffected,
                Tri::True,
                NONE,
            ),
            // ... and a required False still clears beside it.
            (
                "withheld, condition false",
                In::new(InRange, Tri::False).withheld(Tri::True),
                NotAffected,
                Tri::False,
                [true, false, false, false, false],
            ),
            // Step 3.
            (
                "condition false",
                In::new(InRange, Tri::False),
                NotAffected,
                Tri::False,
                NONE,
            ),
            (
                "condition unknown",
                In::new(InRange, Tri::Unknown),
                PossiblyAffected,
                Tri::Unknown,
                NONE,
            ),
            (
                "version unknown",
                In::new(Unknown, Tri::True),
                PossiblyAffected,
                Tri::True,
                NONE,
            ),
            (
                "out of range",
                In::new(OutOfRange, Tri::Unknown),
                NotAffected,
                Tri::Unknown,
                NONE,
            ),
            (
                "not applicable",
                In::new(NotApplicable, Tri::True),
                NotAffected,
                Tri::True,
                NONE,
            ),
            // 3b: an open search raises a condition clearance (C29, C31) ...
            (
                "coverage",
                In::new(Unknown, Tri::False).coverage_open(),
                PossiblyAffected,
                Tri::False,
                [false, false, false, true, false],
            ),
            // ... except through a cleared history gate (C34, CV20e).
            (
                "coverage, history cleared",
                In::new(Unknown, Tri::False)
                    .coverage_open()
                    .history(cleared()),
                NotAffected,
                Tri::False,
                [false, false, false, false, true],
            ),
            // The gates test `base` on their own (C37, CV20f).
            (
                "coverage and history open",
                In::new(Unknown, Tri::False).coverage_open().history(open()),
                PossiblyAffected,
                Tri::False,
                [false, false, true, true, false],
            ),
            // 4: record uncertainty raises a clearance (C22); a positive stands.
            (
                "uncertain clearance",
                In::new(InRange, Tri::False).uncertain(),
                PossiblyAffected,
                Tri::False,
                [false, true, false, false, false],
            ),
            (
                "uncertain affected",
                In::new(InRange, Tri::True).uncertain(),
                Affected,
                Tri::True,
                NONE,
            ),
            (
                "uncertain beside the history exception",
                In::new(Unknown, Tri::False)
                    .coverage_open()
                    .uncertain()
                    .history(cleared()),
                PossiblyAffected,
                Tri::False,
                [false, true, false, false, true],
            ),
            // 5: an open history raises every clearance, version (C25) and
            // condition (C26) alike; a positive stands.
            (
                "history open, absent",
                In::new(NotApplicable, Tri::Unknown).history(open()),
                PossiblyAffected,
                Tri::Unknown,
                [false, false, true, false, false],
            ),
            (
                "history open, condition false",
                In::new(Unknown, Tri::False).history(open()),
                PossiblyAffected,
                Tri::False,
                [false, false, true, false, false],
            ),
            (
                "history open, affected",
                In::new(InRange, Tri::True).history(open()),
                Affected,
                Tri::True,
                NONE,
            ),
            (
                "history cleared",
                In::new(OutOfRange, Tri::False).history(cleared()),
                NotAffected,
                Tri::False,
                NONE,
            ),
        ];
        for (name, input, result, condition, want) in cases {
            let c = input.fold();
            assert_eq!(c.result(), result, "{name}");
            assert_eq!(c.condition(), condition, "{name}");
            assert_eq!(flags(&c), want, "{name}");
        }
    }

    #[test]
    fn combine_only_raises() {
        use Verdict::{Affected, NotAffected, PossiblyAffected};
        for input in every_input() {
            let c = input.fold();
            let open_version = matches!(input.version, PairVersion::InRange | PairVersion::Unknown);
            // Steps 1 and 2, exactly.
            assert_eq!(
                c.withheld_applied(),
                input.withheld != Tri::False && open_version,
                "{input:?}"
            );
            let term = if c.withheld_applied() {
                Tri::Unknown
            } else {
                Tri::True
            };
            assert_eq!(c.condition(), input.required.and(term), "{input:?}");
            // The base, before any gate.
            let base_clears = !open_version || c.condition() == Tri::False;
            // Affected only from an in-range version, a True condition and no withheld mark.
            assert_eq!(
                c.result() == Affected,
                input.version == PairVersion::InRange
                    && input.required == Tri::True
                    && input.withheld == Tri::False,
                "{input:?}"
            );
            // A gate acts only on a clearing base, and only raises.
            if c.uncertain_applied()
                || c.history_applied()
                || c.coverage_applied()
                || c.history_covered()
            {
                assert!(base_clears, "{input:?}");
            }
            if c.uncertain_applied() || c.history_applied() || c.coverage_applied() {
                assert_eq!(c.result(), PossiblyAffected, "{input:?}");
            }
            assert!(!(c.coverage_applied() && c.history_covered()), "{input:?}");
            // Not affected needs a clearing base and no open gate.
            if c.result() == NotAffected {
                assert!(base_clears, "{input:?}");
                assert!(!input.uncertain, "{input:?}");
                assert!(!input.history.is_open(), "{input:?}");
                assert!(
                    !input.coverage_open || input.history.is_cleared(),
                    "{input:?}"
                );
            }
        }
    }

    #[test]
    fn losing_sight_never_clears() {
        // Each step makes one input less known; a pair that was not cleared
        // must stay not cleared.
        let losses = |x: &In| -> Vec<In> {
            let mut out = Vec::new();
            if x.version != PairVersion::Unknown {
                let mut y = x.clone();
                y.version = PairVersion::Unknown;
                out.push(y);
            }
            if x.required != Tri::Unknown {
                let mut y = x.clone();
                y.required = Tri::Unknown;
                out.push(y);
            }
            if x.withheld != Tri::Unknown {
                let mut y = x.clone();
                y.withheld = Tri::Unknown;
                out.push(y);
            }
            if !x.uncertain {
                out.push(x.clone().uncertain());
            }
            if !x.coverage_open {
                out.push(x.clone().coverage_open());
            }
            if !x.history.is_open() {
                out.push(x.clone().history(open()));
            }
            out
        };
        for x in every_input() {
            if x.fold().result() == Verdict::NotAffected {
                continue;
            }
            for y in losses(&x) {
                assert_ne!(y.fold().result(), Verdict::NotAffected, "{x:?} -> {y:?}");
            }
        }
    }

    #[test]
    fn verdicts_order_by_severity() {
        assert!(Verdict::Affected > Verdict::PossiblyAffected);
        assert!(Verdict::PossiblyAffected > Verdict::NotAffected);
        assert_eq!(
            [
                Verdict::NotAffected,
                Verdict::Affected,
                Verdict::PossiblyAffected
            ]
            .into_iter()
            .max(),
            Some(Verdict::Affected)
        );
        assert_eq!(
            [
                Verdict::Affected,
                Verdict::PossiblyAffected,
                Verdict::NotAffected
            ]
            .map(Verdict::label),
            ["affected", "possibly-affected", "not-affected"]
        );
    }
}
