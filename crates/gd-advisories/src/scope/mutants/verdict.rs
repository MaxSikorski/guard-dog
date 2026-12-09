//! The verdict mutants (design M8a, Appendix K.3) and the verdict's allowlist
//! rows (K.2 rows 15 to 19): a test copy of the condition reader, the rules
//! per name, the sibling rule, the verdict fold and `match_pair`, with one
//! switch per mutant, over the stage copy's clearing gate (`Pipe`).
//!
//! Test code only: `scope.rs` declares the grandparent module `#[cfg(test)]`,
//! and the source scans in `tests/scope.rs` stop reading a file at that
//! attribute's module.
//!
//! The copy follows `condition.rs` and `matcher.rs` line for line and calls
//! the real crate-private helpers (presence, version answers, the scope
//! readers) wherever no mutant changes a rule. Unswitched, it equals the real
//! `match_pair` on every judged setup (`kills`); each mutant then changes
//! exactly one rule, and the case it is named for must move. Production code
//! has no hook for any of it.

use std::collections::{BTreeMap, BTreeSet};

use gd_core::{
    BackendKind, CatalogId, Chain, Claim, Fact, InstanceRef, Observed, Proto, Reach, SensorId,
    SettingId, SettingValue, Subject, Untrusted, WordSize,
};
use serde_json::Value;

use super::Pipe;
use crate::condition::{
    ConditionName, ConditionReport, ConditionScope, ConditionShapes, HISTORY, Parsed, SUBJECTS,
    ShapeItem, SubjectRow, setting_key,
};
use crate::matcher::{HISTORY_BOUND, PairVerdict, Verdict, withheld};
use crate::osv::Source;
use crate::pins::{self, PinField, PinPlace, canonical_json};
use crate::range::VersionEvidence;
use crate::scope::{
    AnswerSubject, Blocked, ClearingClaim, Component, Ctx, DecidingFact, EntryAnswer, EntryOutcome,
    Located, PairVersion, Products, Reading, Record, Setup, Tri, combine_entries,
    curation_unreadable, deciding_fact, fact_method, facts_where, fat32, instances_in_scope,
    merged, name_of, presence_question, reading, version_answers_in, word_size,
};

mod kills;

/// A verdict mutant of Appendix K.3: the one rule it changes. C12 has two
/// runs (`C12a`: unreadable is met; `C12b`: unreadable is not met), so the
/// 45 mutants make 46 runs. C42 was retired into C46 (Revision 14).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum V {
    /// A required Unknown call is met.
    C1,
    /// A required Unknown call is not met.
    C2,
    /// Optional calls join the AND.
    C3,
    /// Any optional False clears.
    C4,
    /// The vendor's silence is ignored (`withheld` False).
    C5,
    /// The withheld gate applies whatever the version.
    C6,
    /// Regtest counts as a listed chain.
    C7,
    /// `option_disabled` read as "the option is set" (value negated).
    C8,
    /// Product aliases dropped (an input mutant).
    C9,
    /// A stopped instance counts as running.
    C10,
    /// Required calls OR-ed.
    C11,
    /// An unreadable call is met.
    C12a,
    /// An unreadable call is not met.
    C12b,
    /// The reader accepts an empty `any_of`.
    C13,
    /// Any chain fact clears (`may_clear(Chain)` forced true).
    C14,
    /// Settings fold across instances: every fact with the key, on any
    /// subject, is consulted and may witness.
    C15,
    /// The widest reach decides: any service's exposure fact for the port.
    C16,
    /// The named service's absence makes a setting False whatever its row says.
    C17,
    /// No sibling rule.
    C18,
    /// Unreadable curation is an empty, satisfied list.
    C19,
    /// An unreadable withheld mark is "not withheld".
    C20,
    /// An empty set of facts clears.
    C21,
    /// Record uncertainty ignored.
    C22,
    /// Exposure and setting reads take any instance of the product.
    C23,
    /// `Product` and `Entry` subjects read the setup-wide conditions.
    C24,
    /// The history gate is never bound.
    C25,
    /// Step 5 only on a version clearance.
    C26,
    /// A valueless setting on the table vouches (Revision 2's aggregation).
    C27,
    /// The sibling rule only for a present sibling.
    C28,
    /// `coverage_open` is "the subject is a `Product` or an `Entry`".
    C29,
    /// An any-client row binds the named service's instances too.
    C30,
    /// Step 3b skipped when the required False calls' witnesses are all on `Setup`.
    C31,
    /// An any-client row reads `Setup` alone.
    C32,
    /// A port's facts are read on any protocol.
    C33,
    /// Step 3b applies through a cleared history gate.
    C34,
    /// The table check ignores `setup_wide`.
    C35,
    /// Docker publication (`LabManifest`, `Recorded`) clears reach.
    C36,
    /// The gates read each other's output (3b, then 4, then 5).
    C37,
    /// A condition clearance leaves out its coverage witnesses.
    C38,
    /// A clearance's support is empty.
    C39,
    /// A corpus record's missing conditions are "no conditions".
    C40,
    /// Revision 8's `covered_by`: a partly present component's absent
    /// instances left out.
    C41,
    /// An empty conditions array is "no conditions".
    C43,
    /// The sibling rule fires only for a parsed `service_running(q)` call.
    C44,
    /// A condition's arguments are not compared with their rows (only `required` is).
    C45,
    /// `required` is read from the parse (missing is true), and not compared.
    C46,
}

// ------------------------------------------------------------ outcomes the copy gives

/// One call, as the copy reads it, or as the real report gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CallOut {
    pub(super) index: usize,
    pub(super) name: ConditionName,
    pub(super) required: bool,
    pub(super) value: Tri,
    pub(super) deciding: Vec<DecidingFact>,
    pub(super) question: Option<String>,
}

/// Every call of one scope, and the required AND.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ReportOut {
    pub(super) calls: Vec<CallOut>,
    pub(super) required: Tri,
}

impl ReportOut {
    pub(super) fn of(real: &ConditionReport) -> ReportOut {
        ReportOut {
            calls: real
                .calls()
                .iter()
                .map(|c| CallOut {
                    index: c.index(),
                    name: c.name(),
                    required: c.required(),
                    value: c.value(),
                    deciding: c.deciding().to_vec(),
                    question: c.question().map(str::to_string),
                })
                .collect(),
            required: real.required(),
        }
    }
}

/// The fold's result and its gates: withheld, uncertain, history, coverage,
/// history-covered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Folded {
    pub(super) result: Verdict,
    pub(super) condition: Tri,
    pub(super) flags: [bool; 5],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SubjectOut {
    pub(super) subject: AnswerSubject,
    pub(super) version: PairVersion,
    pub(super) conditions: ReportOut,
    pub(super) combined: Folded,
    pub(super) cleared_by: Vec<DecidingFact>,
    pub(super) support: Vec<DecidingFact>,
    pub(super) questions: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PairOut {
    pub(super) advisory: String,
    pub(super) result: Verdict,
    pub(super) version: PairVersion,
    pub(super) condition: Tri,
    pub(super) answers: Vec<EntryAnswer>,
    pub(super) conditions: ReportOut,
    pub(super) subjects: Vec<SubjectOut>,
    pub(super) cleared_by: Vec<DecidingFact>,
    pub(super) support: Vec<DecidingFact>,
    pub(super) questions: Vec<String>,
}

impl PairOut {
    /// The real verdict, read through its getters.
    pub(super) fn of(real: &PairVerdict) -> PairOut {
        PairOut {
            advisory: real.advisory().as_str().to_string(),
            result: real.result(),
            version: real.version(),
            condition: real.condition(),
            answers: real.answers().to_vec(),
            conditions: ReportOut::of(real.conditions()),
            subjects: real
                .subjects()
                .iter()
                .map(|s| SubjectOut {
                    subject: s.subject().clone(),
                    version: s.version(),
                    conditions: ReportOut::of(s.conditions()),
                    combined: Folded {
                        result: s.combined().result(),
                        condition: s.combined().condition(),
                        flags: [
                            s.combined().withheld_applied(),
                            s.combined().uncertain_applied(),
                            s.combined().history_applied(),
                            s.combined().coverage_applied(),
                            s.combined().history_covered(),
                        ],
                    },
                    cleared_by: s.cleared_by().to_vec(),
                    support: s.support().to_vec(),
                    questions: s.questions().to_vec(),
                })
                .collect(),
            cleared_by: real.cleared_by().to_vec(),
            support: real.support().to_vec(),
            questions: real.questions().to_vec(),
        }
    }
}

// ------------------------------------------------------------ the copy

/// The history gate, as the copy reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Gate {
    NotBound,
    Cleared(Vec<DecidingFact>),
    Open,
}

impl Gate {
    fn is_cleared(&self) -> bool {
        matches!(self, Gate::Cleared(_))
    }
    fn is_open(&self) -> bool {
        matches!(self, Gate::Open)
    }
    fn witnesses(&self) -> &[DecidingFact] {
        match self {
            Gate::Cleared(w) => w,
            Gate::NotBound | Gate::Open => &[],
        }
    }
}

/// The copied verdict: the stage copy's clearing gate (`pipe`, which K.2 can
/// run without one row), and at most one verdict mutant on.
pub(super) struct Verdicts<'p> {
    pipe: &'p Pipe,
    mutant: Option<V>,
}

const GENERIC: &str =
    "This advisory has a condition Guard Dog can't check yet. Does it apply to this setup?";
const INTERCEPTOR: &str = "Does any program use LND's invoice HTLC interceptor here (tapd, Lightning Terminal or any other HtlcModifier client)?";
const CHAIN: &str = "Which chain is this node on: main, testnet3, testnet4, signet or regtest?";
const WITHHELD: &str = "The vendor has not said what the flaws are. Do any of them need a feature or exposure this setup has?";
const UNCERTAIN: &str = "Guard Dog could not read all of this advisory, so it can't rule it out. Does it apply to this setup?";
const SEED_HISTORY: &str = "seed_generated_on_firmware_in_range";

/// The 19 names, in `CONDITION_NAMES` order.
const NAMES: [ConditionName; 19] = [
    ConditionName::ServiceRunning,
    ConditionName::Chain,
    ConditionName::PackageInstalled,
    ConditionName::AcceptsInboundP2p,
    ConditionName::P2pInboundOrOutboundPeers,
    ConditionName::PortExposedToInternet,
    ConditionName::OptionEnabled,
    ConditionName::OptionDisabled,
    ConditionName::NodeBuildsBlockTemplates,
    ConditionName::Platform,
    ConditionName::BackendInUse,
    ConditionName::WebUiReachableFromInternet,
    ConditionName::FeatureEnabled,
    ConditionName::MultiStoreServer,
    ConditionName::HardwareModel,
    ConditionName::OwnerMayOpenUntrustedLinks,
    ConditionName::SeedGeneratedOnFirmwareInRange,
    ConditionName::SeedBuiltWith50OrMoreDiceRolls,
    ConditionName::PaymentStateTrustedForFulfilment,
];

fn parse_name(text: &str) -> Option<ConditionName> {
    NAMES.into_iter().find(|n| n.as_str() == text)
}

/// Whether a setting decides the name (`Some(true)`: its key names a subject).
fn keyed(name: ConditionName) -> Option<bool> {
    use ConditionName as N;
    match name {
        N::AcceptsInboundP2p
        | N::P2pInboundOrOutboundPeers
        | N::NodeBuildsBlockTemplates
        | N::MultiStoreServer
        | N::OwnerMayOpenUntrustedLinks
        | N::SeedGeneratedOnFirmwareInRange
        | N::SeedBuiltWith50OrMoreDiceRolls
        | N::PaymentStateTrustedForFulfilment => Some(false),
        N::OptionEnabled
        | N::OptionDisabled
        | N::BackendInUse
        | N::FeatureEnabled
        | N::HardwareModel => Some(true),
        N::ServiceRunning
        | N::Chain
        | N::PackageInstalled
        | N::PortExposedToInternet
        | N::Platform
        | N::WebUiReachableFromInternet
        | N::Unreadable => None,
    }
}

fn subject_row(name: &str, text: Option<&str>) -> Option<&'static SubjectRow> {
    SUBJECTS
        .iter()
        .find(|r| r.name == name && Some(r.text) == text)
}

fn chain_name(c: Chain) -> &'static str {
    match c {
        Chain::Main => "main",
        Chain::Testnet3 => "testnet3",
        Chain::Testnet4 => "testnet4",
        Chain::Signet => "signet",
        Chain::Regtest => "regtest",
    }
}

const CHAINS: [Chain; 5] = [
    Chain::Main,
    Chain::Testnet3,
    Chain::Testnet4,
    Chain::Signet,
    Chain::Regtest,
];

/// The condition fields and their JSON keys, in row order.
const CONDITION_FIELDS: [(PinField, &str); 9] = [
    (PinField::Fact, "fact"),
    (PinField::Required, "required"),
    (PinField::Service, "service"),
    (PinField::AnyOf, "any_of"),
    (PinField::Option, "option"),
    (PinField::Value, "value"),
    (PinField::Feature, "feature"),
    (PinField::Package, "package"),
    (PinField::Port, "port"),
];

/// Whether one condition field differs from its row (a missing row differs).
fn field_differs(
    rows: &[pins::Row],
    index: usize,
    item: &Value,
    field: PinField,
    key: &str,
) -> bool {
    match rows
        .iter()
        .find(|r| r.place == PinPlace::Condition(index) && r.field == field)
    {
        None => true,
        Some(row) => item.get(key).map(canonical_json).as_deref() != row.value.as_deref(),
    }
}

struct Outcome {
    value: Tri,
    deciding: Vec<DecidingFact>,
    question: Option<String>,
}

fn holds(deciding: Vec<DecidingFact>) -> Outcome {
    Outcome {
        value: Tri::True,
        deciding,
        question: None,
    }
}

fn ask(question: String) -> Outcome {
    Outcome {
        value: Tri::Unknown,
        deciding: Vec::new(),
        question: Some(question),
    }
}

#[derive(Clone, Copy)]
enum Bound<'a> {
    Instance(&'a InstanceRef),
    SetupOnly,
    Nothing,
}

impl<'a> Bound<'a> {
    fn of(subject: &'a AnswerSubject) -> Self {
        match subject {
            AnswerSubject::Instance(i) | AnswerSubject::Package { inside: i, .. } => {
                Bound::Instance(i)
            }
            AnswerSubject::Platform(_) => Bound::SetupOnly,
            AnswerSubject::Product(_) | AnswerSubject::Entry => Bound::Nothing,
        }
    }
    fn consults(self, s: &Subject) -> bool {
        match self {
            Bound::Instance(i) => {
                *s == Subject::Setup || matches!(s, Subject::Service(x) if x == i)
            }
            Bound::SetupOnly | Bound::Nothing => *s == Subject::Setup,
        }
    }
    fn subject(self) -> Subject {
        match self {
            Bound::Instance(i) => Subject::Service(i.clone()),
            Bound::SetupOnly | Bound::Nothing => Subject::Setup,
        }
    }
    fn instance(self) -> Option<&'a InstanceRef> {
        match self {
            Bound::Instance(i) => Some(i),
            Bound::SetupOnly | Bound::Nothing => None,
        }
    }
}

fn setting_reading<'f>(f: &'f Fact, key: &SettingId) -> Option<Reading<'f, SettingValue>> {
    match &f.claim {
        Claim::Setting { key: k, value } if k == key => Some(reading(value)),
        _ => None,
    }
}

fn enabled(f: &Fact, key: &SettingId) -> bool {
    matches!(&f.claim, Claim::Setting { key: k, value: Observed::Seen(SettingValue::Enabled) } if k == key)
}

fn is_bundle(l: &Located) -> bool {
    matches!(l.via(), Some(Component::Bundle { .. }))
}

fn presence_unknown(a: &EntryAnswer) -> bool {
    matches!(a.outcome(), EntryOutcome::PresenceUnknown(_))
}

fn clearing_answer(a: &EntryAnswer) -> bool {
    matches!(
        a.outcome(),
        EntryOutcome::Version(VersionEvidence::OutOfRange)
            | EntryOutcome::Absent
            | EntryOutcome::ScopeExcluded
    )
}

/// One call while the report is built.
struct Working {
    call: CallOut,
    service: Option<CatalogId>,
    parsed: Option<Parsed>,
}

impl<'p> Verdicts<'p> {
    pub(super) fn new(pipe: &'p Pipe, mutant: Option<V>) -> Verdicts<'p> {
        Verdicts { pipe, mutant }
    }

    fn is(&self, m: V) -> bool {
        self.mutant == Some(m)
    }

    /// The products the copy reads: C9 empties every alias.
    pub(super) fn products(&self, products: &Products) -> Products {
        if !self.is(V::C9) {
            return products.clone();
        }
        let rows = products
            .clone()
            .__test_only_into_vec()
            .into_iter()
            .map(|mut p| {
                p.aliases.clear();
                p
            })
            .collect();
        Products::__test_only_new(rows).expect("the same products without aliases")
    }

    // -------------------------------------------------------- the clearing gate

    /// The table check over the stage copy's rows; C14 accepts any chain
    /// source, C35 ignores `setup_wide`, C36 accepts Docker publication.
    fn allowed(&self, claim: ClearingClaim, fact: &Fact) -> bool {
        if self.is(V::C14) && claim == ClearingClaim::Chain {
            return true;
        }
        if self.is(V::C36)
            && claim == ClearingClaim::Exposure
            && fact.source.sensor == SensorId::LabManifest
            && fact.source.backend.kind() == BackendKind::Recorded
        {
            return true;
        }
        let method = fact_method(fact);
        self.pipe.rows.iter().any(|r| {
            r.claim == claim
                && r.sensor == fact.source.sensor
                && r.backends.contains(&fact.source.backend.kind())
                && (r.method.is_none() || r.method == method)
                && (r.setup_wide || self.is(V::C35) || matches!(fact.subject, Subject::Service(_)))
        })
    }

    /// `clearing_witnesses`, copied: C21 lets an empty set clear; C27 lets a
    /// valueless setting on the table vouch.
    #[allow(clippy::too_many_arguments)]
    fn witnesses<T>(
        &self,
        claim: ClearingClaim,
        setup: &Setup,
        consulted: impl Fn(&Fact) -> bool,
        binds: impl Fn(&Fact) -> bool,
        read: impl for<'f> Fn(&'f Fact) -> Option<Reading<'f, T>>,
        decides: impl Fn(&T) -> bool,
        agree: impl Fn(&T, &T) -> bool,
        subject: &Subject,
    ) -> Result<Vec<DecidingFact>, Blocked> {
        let mut seen: Vec<&T> = Vec::new();
        let mut subjects: Vec<&Subject> = vec![subject];
        let mut candidates: Vec<usize> = Vec::new();
        for (index, fact) in setup.facts.iter().enumerate() {
            if !consulted(fact) {
                continue;
            }
            subjects.push(&fact.subject);
            let Some(r) = read(fact) else { continue };
            match r {
                Reading::Unknown(u) => {
                    if u.reason.records_disagreement() {
                        return Err(Blocked::SourcesDisagree);
                    }
                    if self.is(V::C27)
                        && claim == ClearingClaim::Setting
                        && binds(fact)
                        && self.allowed(claim, fact)
                    {
                        candidates.push(index);
                    }
                }
                Reading::Seen(v) => {
                    if !decides(v) || seen.iter().any(|s| !agree(s, v)) {
                        return Err(Blocked::SourcesDisagree);
                    }
                    seen.push(v);
                    if binds(fact) && self.allowed(claim, fact) {
                        candidates.push(index);
                    }
                }
            }
        }
        if self.pipe.noted(setup, claim, &subjects) {
            return Err(Blocked::SourcesDisagree);
        }
        if candidates.is_empty() {
            return if self.is(V::C21) {
                Ok(Vec::new())
            } else {
                Err(Blocked::NoWitness)
            };
        }
        let mut witnesses: Vec<DecidingFact> = candidates
            .into_iter()
            .filter_map(|i| deciding_fact(setup, i, claim, true))
            .collect();
        witnesses.sort_by_key(|w| w.fact);
        witnesses.dedup_by_key(|w| w.fact);
        Ok(witnesses)
    }

    /// False with its witnesses; with none it is Unknown (C21: False).
    fn fails(&self, witnesses: Vec<DecidingFact>) -> Outcome {
        if witnesses.is_empty() && !self.is(V::C21) {
            return ask(GENERIC.to_string());
        }
        Outcome {
            value: Tri::False,
            deciding: witnesses,
            question: None,
        }
    }

    /// `owner_statement`, copied: C30 lets the named service's instances
    /// witness an any-client row; C32 consults `Setup` facts only.
    fn owner_statement(
        &self,
        setup: &Setup,
        claim: ClearingClaim,
        key: &SettingId,
        named: Option<&CatalogId>,
    ) -> Result<Vec<DecidingFact>, Blocked> {
        let setup_only = self.is(V::C32) && claim == ClearingClaim::Setting;
        let named_binds = self.is(V::C30) && claim == ClearingClaim::Setting;
        self.witnesses(
            claim,
            setup,
            |f| setting_reading(f, key).is_some() && (!setup_only || f.subject == Subject::Setup),
            |f| {
                f.subject == Subject::Setup
                    || (named_binds
                        && named.is_some_and(
                            |p| matches!(&f.subject, Subject::Service(i) if i.catalog == *p),
                        ))
            },
            |f| setting_reading(f, key),
            |v| *v == SettingValue::Disabled,
            |x, y| x == y,
            &Subject::Setup,
        )
    }

    // -------------------------------------------------------- reading

    fn parse_item(&self, item: &Value) -> Option<Parsed> {
        use ConditionName as N;
        let o = item.as_object()?;
        let name = parse_name(o.get("fact")?.as_str()?)?;
        let own: Option<&str> = match name {
            N::Chain | N::Platform | N::HardwareModel => Some("any_of"),
            N::OptionEnabled | N::OptionDisabled => Some("option"),
            N::BackendInUse => Some("value"),
            N::FeatureEnabled => Some("feature"),
            N::PackageInstalled => Some("package"),
            N::PortExposedToInternet => Some("port"),
            N::ServiceRunning
            | N::AcceptsInboundP2p
            | N::P2pInboundOrOutboundPeers
            | N::NodeBuildsBlockTemplates
            | N::WebUiReachableFromInternet
            | N::MultiStoreServer
            | N::OwnerMayOpenUntrustedLinks
            | N::SeedGeneratedOnFirmwareInRange
            | N::SeedBuiltWith50OrMoreDiceRolls
            | N::PaymentStateTrustedForFulfilment
            | N::Unreadable => None,
        };
        let text_of = |v: &Value| v.as_str().filter(|s| !s.is_empty()).map(str::to_string);
        for (key, v) in o {
            let ok = match key.as_str() {
                "fact" => true,
                "required" => v.is_boolean(),
                "note" | "effect" => v.is_string(),
                "service" => text_of(v).is_some(),
                k => own == Some(k),
            };
            if !ok {
                return None;
            }
        }
        let mut parsed = Parsed {
            name,
            service: o.get("service").and_then(text_of),
            any_of: Vec::new(),
            text: None,
            port: None,
            proto: None,
        };
        match own {
            Some("any_of") => {
                let list = o.get("any_of")?.as_array()?;
                parsed.any_of = list.iter().map(text_of).collect::<Option<Vec<_>>>()?;
                // C13: an empty list is accepted.
                if parsed.any_of.is_empty() && !self.is(V::C13) {
                    return None;
                }
            }
            Some("port") => {
                if let Some(v) = o.get("port") {
                    let port = v.as_u64().and_then(|p| u16::try_from(p).ok());
                    parsed.port = Some(port.filter(|p| *p >= 1)?);
                }
            }
            Some(key) => parsed.text = Some(text_of(o.get(key)?)?),
            None => {}
        }
        if matches!(name, N::ServiceRunning | N::BackendInUse) && parsed.service.is_none() {
            return None;
        }
        Some(parsed)
    }

    /// `read_condition_shapes`, copied: C19, C40 and C43 read a whole-list
    /// fault as no conditions; C45 compares only `required` with its row;
    /// C46 reads `required` from the parse and does not compare it.
    fn read_shapes(&self, record: &Record) -> ConditionShapes {
        let unreadable = |index: usize, raw: String, required: bool| ShapeItem {
            index,
            raw_name: Untrusted::new(raw),
            required,
            parsed: None,
        };
        let none = || ConditionShapes {
            items: Vec::new(),
            damaged: false,
        };
        if record.source() != Source::GuardDogCorpus {
            return none();
        }
        let whole = || ConditionShapes {
            items: vec![unreadable(0, String::new(), true)],
            damaged: true,
        };
        if curation_unreadable(record) {
            return if self.is(V::C19) { none() } else { whole() };
        }
        let raw = record.advisory().curation.conditions.as_ref();
        if raw.is_none() && self.is(V::C40) {
            return none();
        }
        let list = raw.and_then(|c| c.expose_untrusted().as_array());
        if list.is_some_and(|l| l.is_empty()) && self.is(V::C43) {
            return none();
        }
        let Some(list) = list.filter(|l| !l.is_empty()) else {
            return whole();
        };
        let rows = record.rows();
        let optional: Vec<usize> = pins::optional_conditions(rows)
            .into_iter()
            .map(|(c, _)| c)
            .collect();
        let ports = pins::port_protocols(rows);
        let mut items = Vec::new();
        let mut damaged = false;
        for index in 0..list.len().max(pins::condition_count(rows)) {
            let row_required = !optional.contains(&index);
            let Some(item) = list.get(index) else {
                damaged = true;
                items.push(unreadable(index, String::new(), row_required));
                continue;
            };
            let raw = item
                .get("fact")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let required = if self.is(V::C46) {
                item.get("required")
                    .and_then(Value::as_bool)
                    .unwrap_or(true)
            } else {
                row_required
            };
            let differs = if self.is(V::C45) {
                field_differs(rows, index, item, PinField::Required, "required")
            } else if self.is(V::C46) {
                CONDITION_FIELDS
                    .iter()
                    .filter(|(f, _)| *f != PinField::Required)
                    .any(|(f, k)| field_differs(rows, index, item, *f, k))
            } else {
                pins::condition_differs(rows, index, item)
            };
            let parsed = if differs { None } else { self.parse_item(item) };
            match parsed {
                Some(mut parsed) => {
                    parsed.proto = ports
                        .iter()
                        .find(|(c, port, _)| *c == index && Some(*port) == parsed.port)
                        .map(|(_, _, proto)| *proto);
                    items.push(ShapeItem {
                        index,
                        raw_name: Untrusted::new(raw),
                        required,
                        parsed: Some(parsed),
                    });
                }
                None => {
                    damaged = true;
                    items.push(unreadable(index, raw, required));
                }
            }
        }
        ConditionShapes { items, damaged }
    }

    // -------------------------------------------------------- evaluating

    /// `evaluate_conditions_in`, copied, with the call rewrites of C1, C2,
    /// C8 and C12 and the folds of C3, C4 and C11.
    pub(super) fn evaluate(&self, ctx: &Ctx, scope: ConditionScope) -> ReportOut {
        let scope = match scope {
            ConditionScope::Subject(AnswerSubject::Product(_) | AnswerSubject::Entry)
                if self.is(V::C24) =>
            {
                ConditionScope::Setup
            }
            s => s,
        };
        let (products, record) = (ctx.products, ctx.record);
        let mut work: Vec<Working> = Vec::new();
        for item in self.read_shapes(record).items {
            let named = item.parsed.as_ref().and_then(|p| p.service.as_ref());
            let service = named
                .and_then(|s| products.resolve(s))
                .map(|q| q.id.clone());
            let unresolved = named.is_some() && service.is_none();
            let parsed = item.parsed.filter(|_| !unresolved);
            let outcome = match &parsed {
                Some(p) => Call {
                    v: self,
                    ctx,
                    parsed: p,
                    service: service.clone(),
                }
                .evaluate(scope),
                None => ask(GENERIC.to_string()),
            };
            work.push(Working {
                call: CallOut {
                    index: item.index,
                    name: parsed
                        .as_ref()
                        .map_or(ConditionName::Unreadable, |p| p.name),
                    required: item.required || unresolved,
                    value: outcome.value,
                    deciding: outcome.deciding,
                    question: outcome.question,
                },
                service,
                parsed,
            });
        }
        if !self.is(V::C18) {
            self.sibling_rule(ctx, &mut work, scope);
        }
        if let ConditionScope::Subject(AnswerSubject::Product(_) | AnswerSubject::Entry) = scope {
            for w in &mut work {
                if w.call.value != Tri::False
                    || w.call.name == ConditionName::SeedGeneratedOnFirmwareInRange
                {
                    continue;
                }
                let question = match &w.parsed {
                    Some(p) => Call {
                        v: self,
                        ctx,
                        parsed: p,
                        service: w.service.clone(),
                    }
                    .question(),
                    None => GENERIC.to_string(),
                };
                w.call.value = Tri::Unknown;
                w.call.deciding.clear();
                w.call.question = Some(question);
            }
        }
        let mut calls: Vec<CallOut> = work.into_iter().map(|w| w.call).collect();
        for c in &mut calls {
            let rewrite = match self.mutant {
                Some(V::C1) if c.required && c.value == Tri::Unknown => Some(Tri::True),
                Some(V::C2) if c.required && c.value == Tri::Unknown => Some(Tri::False),
                Some(V::C12a) if c.name == ConditionName::Unreadable => Some(Tri::True),
                Some(V::C12b) if c.name == ConditionName::Unreadable => Some(Tri::False),
                Some(V::C8) if c.name == ConditionName::OptionDisabled => match c.value {
                    Tri::True => Some(Tri::False),
                    Tri::False => Some(Tri::True),
                    Tri::Unknown => None,
                },
                _ => None,
            };
            if let Some(value) = rewrite {
                c.value = value;
            }
        }
        let required = match self.mutant {
            Some(V::C3) => calls.iter().fold(Tri::True, |acc, c| acc.and(c.value)),
            Some(V::C11) => calls
                .iter()
                .filter(|c| c.required)
                .fold(Tri::False, |acc, c| acc.or(c.value)),
            Some(V::C4) if calls.iter().any(|c| !c.required && c.value == Tri::False) => Tri::False,
            _ => calls
                .iter()
                .filter(|c| c.required)
                .fold(Tri::True, |acc, c| acc.and(c.value)),
        };
        ReportOut { calls, required }
    }

    /// The sibling rule, copied: C28 fires only for a present sibling; C44
    /// takes the relation from the parsed `service_running` calls, not the rows.
    fn sibling_rule(&self, ctx: &Ctx, work: &mut [Working], scope: ConditionScope) {
        let relations: Vec<String> = if self.is(V::C44) {
            work.iter()
                .filter(|w| {
                    !w.call.required
                        && w.parsed
                            .as_ref()
                            .is_some_and(|p| p.name == ConditionName::ServiceRunning)
                })
                .filter_map(|w| w.parsed.as_ref().and_then(|p| p.service.clone()))
                .collect()
        } else {
            pins::sibling_conditions(ctx.record.rows())
                .into_iter()
                .map(|(_, q)| q)
                .collect()
        };
        for q_text in relations {
            let q = ctx.products.resolve(&q_text).map(|q| q.id.clone());
            if q.as_ref().is_some_and(|q| ctx.presence(q).proved_absent()) {
                continue;
            }
            if self.is(V::C28)
                && q.as_ref()
                    .is_none_or(|q| ctx.presence(q).present().is_empty())
            {
                continue;
            }
            let applies = match scope {
                ConditionScope::Setup => true,
                ConditionScope::Subject(AnswerSubject::Instance(i)) => {
                    q.as_ref() == Some(&i.catalog)
                }
                ConditionScope::Subject(AnswerSubject::Product(id)) => q.as_ref() == Some(id),
                ConditionScope::Subject(_) => false,
            };
            if !applies {
                continue;
            }
            for w in work.iter_mut() {
                let fires = w.call.name == ConditionName::ServiceRunning
                    && w.call.required
                    && w.call.value == Tri::False
                    && w.service.is_some()
                    && w.service != q;
                if !fires {
                    continue;
                }
                let question = match (&w.service, &q) {
                    (Some(p), Some(q)) => {
                        let (p, q) = (name_of(ctx.products, p), name_of(ctx.products, q));
                        format!(
                            "This advisory is about {p}, and it says {q} may be affected too. Guard Dog could not rule out {q} here. Does the fix apply to it?"
                        )
                    }
                    _ => GENERIC.to_string(),
                };
                w.call.value = Tri::Unknown;
                w.call.deciding.clear();
                w.call.question = Some(question);
            }
        }
    }

    // -------------------------------------------------------- the verdict

    /// `withheld`, read by the real reader: C5 ignores it; C20 reads an
    /// unreadable mark as not withheld.
    fn withheld(&self, record: &Record) -> Tri {
        if self.is(V::C5) {
            return Tri::False;
        }
        match withheld(record) {
            Tri::Unknown if self.is(V::C20) => Tri::False,
            w => w,
        }
    }

    /// `history_gate`, copied over the copy's gate: C25 never binds.
    fn history_gate(&self, setup: &Setup, record: &Record) -> Gate {
        if self.is(V::C25) {
            return Gate::NotBound;
        }
        let id = if record.source() == Source::GuardDogCorpus {
            record.reviewed_id()
        } else {
            Some(record.advisory().id.as_str())
        };
        let key = HISTORY_BOUND
            .iter()
            .find(|(bound, _)| Some(*bound) == id)
            .map(|(_, key)| *key)
            .or_else(|| record.history_bound().then_some(SEED_HISTORY));
        let Some(key) = key else {
            return Gate::NotBound;
        };
        match SettingId::parse(key)
            .ok()
            .map(|key| self.owner_statement(setup, ClearingClaim::SeedHistory, &key, None))
        {
            Some(Ok(w)) if !w.is_empty() => Gate::Cleared(w),
            _ => Gate::Open,
        }
    }

    /// `combine`, copied: C6, C26, C31, C34 and C37 change one step each.
    fn combine(
        &self,
        version: PairVersion,
        report: &ReportOut,
        withheld: Tri,
        uncertain: bool,
        coverage_open: bool,
        gate: &Gate,
    ) -> Folded {
        let version_open = matches!(version, PairVersion::InRange | PairVersion::Unknown);
        let withheld_applied = withheld != Tri::False && (version_open || self.is(V::C6));
        let condition = report.required.and(if withheld_applied {
            Tri::Unknown
        } else {
            Tri::True
        });
        let base = if !version_open || condition == Tri::False {
            Verdict::NotAffected
        } else if version == PairVersion::InRange && condition == Tri::True {
            Verdict::Affected
        } else {
            Verdict::PossiblyAffected
        };
        let clears = base == Verdict::NotAffected;
        let all_on_setup = self.is(V::C31) && {
            let falses: Vec<&CallOut> = report
                .calls
                .iter()
                .filter(|c| c.required && c.value == Tri::False)
                .collect();
            !falses.is_empty()
                && falses
                    .iter()
                    .all(|c| c.deciding.iter().all(|d| *d.subject() == Subject::Setup))
        };
        let skip = gate.is_cleared() && !self.is(V::C34);
        let history_covered = clears && coverage_open && skip;
        let coverage_applied = clears && coverage_open && !skip && !all_on_setup;
        let (uncertain_applied, history_applied) = if self.is(V::C37) {
            let after_3b = if coverage_applied {
                Verdict::PossiblyAffected
            } else {
                base
            };
            let uncertain_applied = after_3b == Verdict::NotAffected && uncertain;
            let after_4 = if uncertain_applied {
                Verdict::PossiblyAffected
            } else {
                after_3b
            };
            (
                uncertain_applied,
                after_4 == Verdict::NotAffected && gate.is_open(),
            )
        } else {
            (clears && uncertain, clears && gate.is_open())
        };
        let history_applied = history_applied
            && (!self.is(V::C26)
                || matches!(
                    version,
                    PairVersion::OutOfRange | PairVersion::NotApplicable
                ));
        let result = if coverage_applied || uncertain_applied || history_applied {
            Verdict::PossiblyAffected
        } else {
            base
        };
        Folded {
            result,
            condition,
            flags: [
                withheld_applied,
                uncertain_applied,
                history_applied,
                coverage_applied,
                history_covered,
            ],
        }
    }

    /// What a not-affected subject rests on, copied: C38 leaves out the
    /// coverage witnesses, C39 the support, C41 narrows them to Revision 8's.
    fn clearance(
        &self,
        ctx: &Ctx,
        answers: &[EntryAnswer],
        combined: &Folded,
        version: PairVersion,
        report: &ReportOut,
        gate: &Gate,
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
            for c in &report.calls {
                if c.required && c.value == Tri::False {
                    cleared.extend_from_slice(&c.deciding);
                }
            }
            let mut about: Vec<&CatalogId> =
                answers.iter().filter_map(EntryAnswer::product).collect();
            about.sort();
            about.dedup();
            for id in about {
                let presence = ctx.presence(id);
                if self.is(V::C41) {
                    // Revision 8: a component's absent instances only when the
                    // whole component is absent.
                    cleared.extend(
                        presence
                            .covered_by()
                            .iter()
                            .filter(|d| match d.subject() {
                                Subject::Service(i) if i.catalog != *id => {
                                    ctx.presence(&i.catalog).present().is_empty()
                                }
                                _ => true,
                            })
                            .cloned(),
                    );
                } else if !self.is(V::C38) {
                    cleared.extend_from_slice(presence.covered_by());
                }
                support.extend_from_slice(presence.present_by());
            }
            for (_, sibling) in pins::sibling_conditions(ctx.record.rows()) {
                if let Some(q) = ctx.products.resolve(&sibling) {
                    let presence = ctx.presence(&q.id);
                    if presence.proved_absent() {
                        cleared.extend_from_slice(presence.absent_by());
                    }
                }
            }
        }
        cleared.extend_from_slice(gate.witnesses());
        let support = if self.is(V::C39) {
            Vec::new()
        } else {
            merged(&[&support])
        };
        (merged(&[&cleared]), support)
    }

    fn questions_of(
        &self,
        answers: &[EntryAnswer],
        report: &ReportOut,
        combined: &Folded,
    ) -> Vec<String> {
        let mut out: Vec<String> = answers
            .iter()
            .filter_map(|a| a.question().map(str::to_string))
            .collect();
        out.extend(
            report
                .calls
                .iter()
                .filter(|c| c.required && c.value == Tri::Unknown)
                .filter_map(|c| c.question.clone()),
        );
        for (applied, question) in [
            (combined.flags[0], WITHHELD),
            (combined.flags[1], UNCERTAIN),
            (combined.flags[2], HISTORY),
        ] {
            if applied {
                out.push(question.to_string());
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// `match_pair`, copied: C22 ignores record uncertainty; C29 opens
    /// coverage for `Product` and `Entry` subjects only.
    pub(super) fn match_pair(
        &self,
        setup: &Setup,
        products: &Products,
        record: &Record,
    ) -> PairOut {
        let products = self.products(products);
        let ctx = Ctx::new(setup, &products, record);
        let answers = version_answers_in(&ctx);
        let gate = self.history_gate(setup, record);
        let withheld = self.withheld(record);
        let uncertain = ctx.uncertain && !self.is(V::C22);
        let mut groups: BTreeMap<AnswerSubject, Vec<EntryAnswer>> = BTreeMap::new();
        for a in &answers {
            groups
                .entry(a.subject().clone())
                .or_default()
                .push(a.clone());
        }
        let coverage = |subject: &AnswerSubject, list: &[EntryAnswer]| {
            if self.is(V::C29) {
                matches!(subject, AnswerSubject::Product(_) | AnswerSubject::Entry)
            } else {
                list.iter().any(presence_unknown)
            }
        };
        let subjects: Vec<SubjectOut> = groups
            .into_iter()
            .map(|(subject, list)| {
                let version = combine_entries(&list);
                let conditions = self.evaluate(&ctx, ConditionScope::Subject(&subject));
                let combined = self.combine(
                    version,
                    &conditions,
                    withheld,
                    uncertain,
                    coverage(&subject, &list),
                    &gate,
                );
                let (cleared_by, support) = if combined.result == Verdict::NotAffected {
                    self.clearance(&ctx, &list, &combined, version, &conditions, &gate)
                } else {
                    (Vec::new(), Vec::new())
                };
                let questions = if combined.result == Verdict::PossiblyAffected {
                    self.questions_of(&list, &conditions, &combined)
                } else {
                    Vec::new()
                };
                SubjectOut {
                    subject,
                    version,
                    conditions,
                    combined,
                    cleared_by,
                    support,
                    questions,
                }
            })
            .collect();
        let version = combine_entries(&answers);
        let conditions = self.evaluate(&ctx, ConditionScope::Setup);
        let coverage_all = if self.is(V::C29) {
            subjects
                .iter()
                .any(|s| matches!(s.subject, AnswerSubject::Product(_) | AnswerSubject::Entry))
        } else {
            answers.iter().any(presence_unknown)
        };
        let condition = self
            .combine(
                version,
                &conditions,
                withheld,
                uncertain,
                coverage_all,
                &gate,
            )
            .condition;
        let result = subjects
            .iter()
            .map(|s| s.combined.result)
            .max()
            .unwrap_or(Verdict::PossiblyAffected);
        let (cleared_by, support) = if result == Verdict::NotAffected {
            let cleared: Vec<&[DecidingFact]> =
                subjects.iter().map(|s| s.cleared_by.as_slice()).collect();
            let support: Vec<&[DecidingFact]> =
                subjects.iter().map(|s| s.support.as_slice()).collect();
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
        let advisory = record
            .reviewed_id()
            .map_or_else(|| record.advisory().id.as_str().to_string(), str::to_string);
        PairOut {
            advisory,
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
}

/// The verdict on one pipeline of the stage copy: the real `match_pair`, or
/// the verdict copy over that pipe's clearing gate (K.2's rows 15 to 19).
pub(super) fn verdict_on(
    run: &super::Run,
    setup: &Setup,
    products: &Products,
    record: &Record,
) -> PairOut {
    match run {
        super::Run::Real => PairOut::of(&crate::matcher::match_pair(setup, products, record)),
        super::Run::Copied(pipe) => Verdicts::new(pipe, None).match_pair(setup, products, record),
    }
}

// ------------------------------------------------------------ the rules per name

struct Call<'c, 'a, 'p> {
    v: &'c Verdicts<'p>,
    ctx: &'c Ctx<'a>,
    parsed: &'c Parsed,
    service: Option<CatalogId>,
}

impl Call<'_, '_, '_> {
    fn setup(&self) -> &Setup {
        self.ctx.setup
    }

    fn svc(&self) -> Option<&str> {
        self.service.as_ref().map(|s| name_of(self.ctx.products, s))
    }

    fn subject_text(&self) -> Option<String> {
        match self.parsed.name {
            ConditionName::HardwareModel => Some(self.parsed.any_of.join(",")),
            _ => self.parsed.text.clone(),
        }
    }

    fn row(&self) -> Option<&'static SubjectRow> {
        subject_row(self.parsed.name.as_str(), self.subject_text().as_deref())
    }

    fn question(&self) -> String {
        use ConditionName as N;
        let label = self.row().map(|r| r.label);
        let fixed = |s: &str| s.to_string();
        match (self.parsed.name, label, self.svc()) {
            (N::ServiceRunning, ..) => self.running_question(),
            (N::Chain, ..) => fixed(CHAIN),
            (N::PackageInstalled, Some(l), _) => format!(
                "Which {l} version, if any, is installed where these services run, or on the host?"
            ),
            (N::AcceptsInboundP2p, ..) => fixed("Does this node accept inbound peer connections?"),
            (N::P2pInboundOrOutboundPeers, ..) => {
                fixed("Does this node have any peer connections, inbound or outbound?")
            }
            (N::PortExposedToInternet, ..) => match self.parsed.port {
                Some(port) => format!("Can port {port} be reached from the internet?"),
                None => fixed("Can this service be reached from the internet?"),
            },
            (N::OptionEnabled, Some(_), _)
                if self.row().is_some_and(|r| r.absence_clears == Some(false)) =>
            {
                fixed(INTERCEPTOR)
            }
            (N::OptionEnabled, Some(l), Some(s)) => format!("Is {l} turned on for {s}?"),
            (N::OptionEnabled, Some(l), None) => format!("Is {l} turned on on this node?"),
            (N::OptionDisabled, Some(l), Some(s)) => format!("Is the option {l} set on {s}?"),
            (N::OptionDisabled, Some(l), None) => {
                format!("Is the option {l} set on this node?")
            }
            (N::NodeBuildsBlockTemplates, ..) => fixed(
                "Does this node build block templates (mining, or getblocktemplate for a pool)?",
            ),
            (N::Platform, ..) => {
                fixed("Is this a 32-bit or Windows system, or are the blocks stored on FAT32?")
            }
            (N::BackendInUse, Some(l), Some(s)) => format!("Does {s} use {l} as its backend?"),
            (N::WebUiReachableFromInternet, ..) => {
                fixed("Can this service's web interface be reached from the internet?")
            }
            (N::FeatureEnabled, Some(l), Some(s)) => format!("Is {l} enabled on {s}?"),
            (N::FeatureEnabled, Some(l), None) => format!("Is {l} enabled on this node?"),
            (N::MultiStoreServer, ..) => {
                fixed("Does this server host stores for more than one merchant?")
            }
            (N::HardwareModel, Some(_), _) => fixed(
                "Which hardware wallet model and firmware track do you use, and which device created your seed?",
            ),
            (N::OwnerMayOpenUntrustedLinks, ..) => fixed(
                "Might you open a link someone else sent you while logged in to this node's dashboard?",
            ),
            (N::SeedGeneratedOnFirmwareInRange, ..) => fixed(HISTORY),
            (N::SeedBuiltWith50OrMoreDiceRolls, ..) => {
                fixed("Was the seed made with 50 or more private dice rolls?")
            }
            (N::PaymentStateTrustedForFulfilment, ..) => {
                fixed("Do you release goods or credit as soon as an invoice shows paid?")
            }
            (
                N::PackageInstalled
                | N::OptionEnabled
                | N::OptionDisabled
                | N::BackendInUse
                | N::FeatureEnabled
                | N::HardwareModel
                | N::Unreadable,
                ..,
            ) => fixed(GENERIC),
        }
    }

    fn running_question(&self) -> String {
        let Some(p) = &self.service else {
            return GENERIC.to_string();
        };
        let products = self.ctx.products;
        let svc = name_of(products, p);
        let presence = self.ctx.presence(p);
        let present = presence.present();
        let bundle = present.iter().find_map(|l| match (l.via(), l.subject()) {
            (Some(Component::Bundle { .. }), AnswerSubject::Instance(c)) => Some(c),
            _ => None,
        });
        if !present.is_empty() && bundle.is_none() && present.iter().all(|l| !l.running()) {
            return format!("{svc} is installed but stopped. Will it be started again?");
        }
        if let Some(c) = bundle {
            let bname = name_of(products, &c.catalog);
            return format!("Does {bname} run its own {svc} here?");
        }
        match presence.unknown().first() {
            Some((subject, gap)) => presence_question(products, subject, Some(p), gap),
            None => format!("Is {svc} running here? Guard Dog did not check for it."),
        }
    }

    fn evaluate(&self, scope: ConditionScope) -> Outcome {
        use ConditionName as N;
        let name = self.parsed.name;
        match name {
            N::ServiceRunning => return self.service_running(scope),
            N::PackageInstalled => return self.package_installed(scope),
            N::SeedGeneratedOnFirmwareInRange => return self.seed_history(),
            N::Unreadable => return ask(GENERIC.to_string()),
            _ => {}
        }
        if keyed(name).is_some() {
            let Some(key) = setting_key(name.as_str(), self.subject_text().as_deref()) else {
                return ask(GENERIC.to_string());
            };
            // C17: the named service's absence makes it False whatever its row.
            if self.v.is(V::C17)
                && let Some(p) = &self.service
            {
                let presence = self.ctx.presence(p);
                if presence.proved_absent() {
                    return self.v.fails(presence.absent_by().to_vec());
                }
            }
            if self.row().is_some_and(|r| r.absence_clears == Some(false)) {
                return self.setup_statement(ClearingClaim::Setting, &key);
            }
        }
        let bound = match scope {
            ConditionScope::Subject(s) => return self.by_bound(Bound::of(s)),
            ConditionScope::Setup => self.instances_in_scope(),
        };
        if bound.is_empty() {
            return self.by_bound(Bound::SetupOnly);
        }
        let outcomes: Vec<Outcome> = bound
            .iter()
            .map(|i| self.by_bound(Bound::Instance(i)))
            .collect();
        let pick = |want: Tri| {
            let lists: Vec<&[DecidingFact]> = outcomes
                .iter()
                .filter(|o| o.value == want)
                .map(|o| o.deciding.as_slice())
                .collect();
            merged(&lists)
        };
        if outcomes.iter().any(|o| o.value == Tri::True) {
            holds(pick(Tri::True))
        } else if outcomes.iter().all(|o| o.value == Tri::False) {
            self.v.fails(pick(Tri::False))
        } else {
            let question = outcomes.into_iter().find_map(|o| o.question);
            ask(question.unwrap_or_else(|| self.question()))
        }
    }

    fn instances_in_scope(&self) -> BTreeSet<InstanceRef> {
        let setup = self.setup();
        let products = self.ctx.products;
        match &self.service {
            Some(p) => instances_in_scope(setup, products, p),
            None => self
                .ctx
                .record
                .evaluated()
                .affected
                .iter()
                .filter_map(|e| e.package.key.as_ref().ok())
                .flat_map(|k| products.for_package(k))
                .flat_map(|p| instances_in_scope(setup, products, &p.id))
                .collect(),
        }
    }

    fn by_bound(&self, b: Bound) -> Outcome {
        use ConditionName as N;
        match self.parsed.name {
            N::Chain => self.chain(b),
            N::PortExposedToInternet | N::WebUiReachableFromInternet => self.exposure(b),
            N::Platform => self.platform(b),
            _ => match setting_key(self.parsed.name.as_str(), self.subject_text().as_deref()) {
                Some(key) => self.setting(&key, b),
                None => ask(GENERIC.to_string()),
            },
        }
    }

    fn absent_by(&self) -> Option<Vec<DecidingFact>> {
        if self.row()?.absence_clears != Some(true) {
            return None;
        }
        let presence = self.ctx.presence(self.service.as_ref()?);
        presence
            .proved_absent()
            .then(|| presence.absent_by().to_vec())
    }

    /// Whether a fact on `s` is consulted by a call bound as `b`: C15 reads
    /// every subject; C23 reads any instance of the subject's product.
    fn consults(&self, b: Bound, s: &Subject) -> bool {
        if self.v.is(V::C15) {
            return true;
        }
        if self.v.is(V::C23)
            && let (Bound::Instance(i), Subject::Service(x)) = (b, s)
            && x.catalog == i.catalog
        {
            return true;
        }
        b.consults(s)
    }

    fn binds(&self, b: Bound, s: &Subject) -> bool {
        if self.v.is(V::C15) {
            return true;
        }
        !matches!(b, Bound::Nothing) && self.consults(b, s)
    }

    fn setting(&self, key: &SettingId, b: Bound) -> Outcome {
        let setup = self.setup();
        let consults = |f: &Fact| self.consults(b, &f.subject);
        let on = facts_where(setup, ClearingClaim::Setting, |f| {
            consults(f) && enabled(f, key)
        });
        let absent = self.absent_by();
        if !on.is_empty() {
            return match (absent, self.parsed.name, self.row(), self.svc()) {
                (Some(_), ConditionName::OptionEnabled, Some(r), Some(s)) => ask(format!(
                    "Guard Dog was told {} is on, but did not find {s}. Is {s} running here?",
                    r.label
                )),
                (Some(_), ..) => ask(self.question()),
                (None, ..) => holds(on),
            };
        }
        match self.v.witnesses(
            ClearingClaim::Setting,
            setup,
            consults,
            |f| self.binds(b, &f.subject),
            |f| setting_reading(f, key),
            |v| *v == SettingValue::Disabled,
            |x, y| x == y,
            &b.subject(),
        ) {
            Ok(w) => self.v.fails(w),
            Err(_) => match absent {
                Some(by) => self.v.fails(by),
                None => ask(self.question()),
            },
        }
    }

    fn seed_history(&self) -> Outcome {
        match setting_key(self.parsed.name.as_str(), None) {
            Some(key) => self.setup_statement(ClearingClaim::SeedHistory, &key),
            None => ask(GENERIC.to_string()),
        }
    }

    /// An owner's setup-wide statement (any-client rows, the seed history):
    /// C32 consults `Setup` facts only.
    fn setup_statement(&self, claim: ClearingClaim, key: &SettingId) -> Outcome {
        let setup = self.setup();
        let setup_only = self.v.is(V::C32) && claim == ClearingClaim::Setting;
        let on = facts_where(setup, claim, |f| {
            enabled(f, key) && (!setup_only || f.subject == Subject::Setup)
        });
        if !on.is_empty() {
            return holds(on);
        }
        match self
            .v
            .owner_statement(setup, claim, key, self.service.as_ref())
        {
            Ok(w) => self.v.fails(w),
            Err(_) => ask(self.question()),
        }
    }

    /// C7 lists regtest.
    fn chain(&self, b: Bound) -> Outcome {
        let setup = self.setup();
        let tokens = &self.parsed.any_of;
        let listed = |c: &Chain| {
            tokens.iter().any(|t| t == chain_name(*c)) || (self.v.is(V::C7) && *c == Chain::Regtest)
        };
        let flags = facts_where(
            setup,
            ClearingClaim::Chain,
            |f| matches!(&f.claim, Claim::Chain(Observed::Seen(c)) if listed(c)),
        );
        if !flags.is_empty() {
            return holds(flags);
        }
        let known = tokens
            .iter()
            .all(|t| CHAINS.iter().any(|c| chain_name(*c) == t));
        let cleared = known.then(|| {
            self.v.witnesses(
                ClearingClaim::Chain,
                setup,
                |f| b.consults(&f.subject),
                |f| !matches!(b, Bound::Nothing) && b.consults(&f.subject),
                |f| match &f.claim {
                    Claim::Chain(c) => Some(reading(c)),
                    _ => None,
                },
                |c| !listed(c),
                |x, y| x == y,
                &b.subject(),
            )
        });
        match cleared {
            Some(Ok(w)) => self.v.fails(w),
            _ => ask(self.question()),
        }
    }

    /// C16 reads any service's facts for the port, C23 any instance of the
    /// product's, C33 a port's facts on any protocol.
    fn exposure(&self, b: Bound) -> Outcome {
        let setup = self.setup();
        let any_proto = self.v.is(V::C33);
        let protos: &[Proto] = match (self.parsed.port, self.parsed.proto) {
            (Some(_), Some(Proto::Tcp)) if !any_proto => &[Proto::Tcp],
            (Some(_), Some(Proto::Udp)) if !any_proto => &[Proto::Udp],
            _ => &[Proto::Tcp, Proto::Udp],
        };
        let want = self.parsed.port;
        let instance = b.instance();
        let widest = self.v.is(V::C16);
        let same_product = self.v.is(V::C23);
        let mine = move |s: &Subject| {
            instance.is_some_and(|i| match s {
                Subject::Service(x) => x == i || widest || (same_product && x.catalog == i.catalog),
                _ => false,
            })
        };
        let flags = facts_where(setup, ClearingClaim::Exposure, |f| {
            (f.subject == Subject::Host || mine(&f.subject))
                && matches!(&f.claim, Claim::Exposure { port, proto, reach: Observed::Seen(Reach::Internet | Reach::Tunnel) }
                    if want.is_none_or(|w| w == *port) && protos.contains(proto))
        });
        if !flags.is_empty() {
            return holds(flags);
        }
        let Some(i) = instance else {
            return ask(self.question());
        };
        let ports: BTreeSet<u16> = match want {
            Some(port) => BTreeSet::from([port]),
            None => setup
                .facts()
                .iter()
                .filter(|f| mine(&f.subject))
                .filter_map(|f| match &f.claim {
                    Claim::Exposure { port, .. } => Some(*port),
                    _ => None,
                })
                .collect(),
        };
        if ports.is_empty() {
            return ask(self.question());
        }
        // C33: one decision per port, over every protocol's facts.
        let decisions: Vec<Option<Proto>> = if any_proto {
            vec![None]
        } else {
            protos.iter().map(|p| Some(*p)).collect()
        };
        let mut witnesses = Vec::new();
        for port in &ports {
            for proto in &decisions {
                let found = self.v.witnesses(
                    ClearingClaim::Exposure,
                    setup,
                    |f| {
                        mine(&f.subject)
                            && matches!(&f.claim, Claim::Exposure { port: p, proto: q, .. } if p == port && proto.is_none_or(|x| x == *q))
                    },
                    |_| true,
                    |f| match &f.claim {
                        Claim::Exposure { reach, .. } => Some(reading(reach)),
                        _ => None,
                    },
                    |r| matches!(r, Reach::NotListening | Reach::Localhost),
                    |x, y| x == y,
                    &Subject::Service(i.clone()),
                );
                match found {
                    Ok(w) => witnesses.extend(w),
                    Err(_) => return ask(self.question()),
                }
            }
        }
        self.v.fails(merged(&[&witnesses]))
    }

    fn platform(&self, b: Bound) -> Outcome {
        let setup = self.setup();
        let mut values = Vec::new();
        let mut witnesses: Vec<DecidingFact> = Vec::new();
        let mut support: Vec<DecidingFact> = Vec::new();
        for token in &self.parsed.any_of {
            let (tri, w, s) = match token.as_str() {
                "32-bit" => match word_size(setup, WordSize::Bits32) {
                    (Tri::False, ..) if b.instance().is_none() => {
                        (Tri::Unknown, Vec::new(), Vec::new())
                    }
                    found => found,
                },
                "fat32-block-storage" => fat32(setup, b.instance()),
                _ => (Tri::Unknown, Vec::new(), Vec::new()),
            };
            values.push(tri);
            witnesses.extend(w);
            support.extend(s);
        }
        let value = values.iter().fold(Tri::False, |acc, t| acc.or(*t));
        match value {
            Tri::True => holds(merged(&[&support])),
            Tri::False => self.v.fails(merged(&[&witnesses])),
            Tri::Unknown => ask(self.question()),
        }
    }

    /// C10: a stopped instance counts as running.
    fn service_running(&self, scope: ConditionScope) -> Outcome {
        let Some(p) = &self.service else {
            return ask(GENERIC.to_string());
        };
        let products = self.ctx.products;
        let presence = self.ctx.presence(p);
        let forks: Vec<&CatalogId> = products.forks_of(p).into_iter().map(|q| &q.id).collect();
        let runs = |l: &Located| l.running() || self.v.is(V::C10);
        let own = match scope {
            ConditionScope::Subject(
                AnswerSubject::Instance(i) | AnswerSubject::Package { inside: i, .. },
            ) if i.catalog == *p || forks.contains(&&i.catalog) => Some(i),
            ConditionScope::Subject(_) | ConditionScope::Setup => None,
        };
        if let Some(i) = own {
            let subject = AnswerSubject::Instance(i.clone());
            if let Some(item) = presence.present().iter().find(|l| l.subject() == &subject) {
                return if runs(item) {
                    holds(item.present_by().to_vec())
                } else {
                    let svc = name_of(products, p);
                    ask(format!(
                        "{svc} is installed but stopped. Will it be started again?"
                    ))
                };
            }
            let question = presence
                .unknown()
                .iter()
                .find(|(s, _)| s == &subject)
                .map(|(s, gap)| presence_question(products, s, Some(p), gap));
            return ask(question.unwrap_or_else(|| self.running_question()));
        }
        let running: Vec<&[DecidingFact]> = presence
            .present()
            .iter()
            .filter(|l| runs(l) && !is_bundle(l))
            .map(Located::present_by)
            .collect();
        if !running.is_empty() {
            return holds(merged(&running));
        }
        if presence.proved_absent() {
            return self.v.fails(presence.absent_by().to_vec());
        }
        ask(self.running_question())
    }

    fn package_installed(&self, scope: ConditionScope) -> Outcome {
        let row = self.row();
        let Some(id) = row.and_then(|r| CatalogId::parse(r.slug).ok()) else {
            return ask(GENERIC.to_string());
        };
        let presence = self.ctx.presence(&id);
        let container = match scope {
            ConditionScope::Subject(
                AnswerSubject::Instance(r) | AnswerSubject::Package { inside: r, .. },
            ) => Some(r),
            ConditionScope::Subject(_) | ConditionScope::Setup => None,
        };
        if let Some(r) = container {
            let own: Vec<&[DecidingFact]> = presence
                .present()
                .iter()
                .filter(
                    |l| matches!(l.subject(), AnswerSubject::Package { inside, .. } if inside == r),
                )
                .map(Located::present_by)
                .collect();
            if !own.is_empty() {
                return holds(merged(&own));
            }
        } else if !presence.present().is_empty() {
            return holds(presence.present_by().to_vec());
        }
        if presence.proved_absent() {
            return self.v.fails(presence.absent_by().to_vec());
        }
        ask(self.question())
    }
}
