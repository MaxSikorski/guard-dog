//! The stage and allowlist-row mutants (design R7, Appendix K.1 and K.2): a
//! test copy of the matcher's stages, with one switch per mutant.
//!
//! Test code only: `scope.rs` declares this module `#[cfg(test)]`, and the
//! source scans in `tests/scope.rs` stop reading a file at that attribute.
//!
//! The copy follows the real presence, scope, per-entry, record, fold, fix and
//! `Setup::for_scan` code line for line and calls the real crate-private
//! helpers wherever no mutant changes a rule. Unswitched, it equals the real
//! pipeline on every judged setup and on every killing case (`kills`); each
//! mutant then changes exactly one rule, and the case it is named for must
//! move. Production code has no hook for any of it.
//!
//! The copy's clearing gate reads `CLEARING_ALLOWLIST` row by row itself, so a
//! row can be taken out (K.2) or a recorder's row added (R27, R30 to R32)
//! without touching the table, and the real table check keeps its two callers.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_arguments
)]

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use gd_core::{
    BackendKind, BlindSpotKind, PackageState, Presence, Reach, ServiceState, Unknown,
    UnknownReason as FactUnknown, Untrusted,
};

use super::*;
use crate::osv::{Event, Gap, Supplied};
use crate::pins::{PinField, PinPlace};
use crate::range::{Place, event_boundary};
use crate::version::{Candidate, SemVer, VersionError, channel_event_boundary};

#[path = "../../tests/common/mod.rs"]
mod common;
mod kills;
mod sweep;
mod verdict;

/// A stage mutant of Appendix K.1: the one rule its stage changes. Its case is
/// in `kills`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Mutant {
    /// `PresenceUnknown(_)` folds as not applicable.
    R1,
    /// `PresenceUnknown(Unidentified)` folds as not applicable.
    R2,
    /// `Version(Unknown)` folds as out of range.
    R3,
    /// A scope proved not to apply is evaluated anyway.
    R4,
    /// `ScopeUnknown` folds as not applicable.
    R5,
    /// Only entry 0's answers are folded.
    R6,
    /// Any out-of-range answer wins over an in-range one.
    R7,
    /// `ForkUnmapped` folds as not applicable.
    R8,
    /// `BundleUnmapped` folds as not applicable.
    R9,
    /// Every instance's rc evidence is `Reported`.
    R10,
    /// A channel product is read with the Go tag scheme alone.
    R11,
    /// Nutshell is read as SemVer.
    R12,
    /// `Uncorroborated(_)` folds as out of range.
    R13,
    /// Containers in an unknown state are skipped.
    R14,
    /// A package fact counts only on a container with a state fact.
    R15,
    /// Forks and bundlers are never searched.
    R16,
    /// A present answer is dropped beside its product's unknown presence.
    R17,
    /// Any platform fact excludes the others, whatever its sensor.
    R18,
    /// The word size clears from any sensor.
    R19,
    /// An unrecognised file system reads as not FAT32.
    R20,
    /// `RecordUncertain` folds as not applicable.
    R21,
    /// A bundle answer is dropped when the bundled product runs on its own.
    R22,
    /// Package coverage stays open only when nothing is present.
    R23,
    /// Any `NotFound` clears, whatever its sensor.
    R24,
    /// A valueless fact on the allowlist vouches.
    R25,
    /// Forks and bundlers are searched only when nothing of the product runs.
    R26,
    /// The recorded image architecture clears the word size, setup-wide.
    R27,
    /// No host push: containers speak for the host.
    R28,
    /// A container leaves the search on any `NotFound`.
    R29,
    /// The recorded platform literal excludes, setup-wide.
    R30,
    /// The recorded `subversion` reads Bitcoin Core's `rcN`.
    R31,
    /// The compose list speaks for devices.
    R32,
    /// An unreadable `schema_version` reads as readable. A replacement: the
    /// ledger's R33 (only the `GATE_FIELDS` clause removed) is equivalent at
    /// Revision 17, because `gap_is_damage` and the row comparison still catch
    /// the gap, so this switch ignores the root gap in every gap arm instead.
    R33,
    /// Fix advice reads channel events with the bare SemVer reader.
    R34,
    /// A folded conflict is evaluated as no value.
    R35,
    /// A row's `setup_wide` is ignored.
    R36,
    /// Platform facts on any subject give the platform.
    R37,
    /// An instance of any kind is a package location.
    R38,
    /// No positive-first arm on a present item.
    R39,
    /// An out-of-range answer leaves its coverage witnesses out.
    R40,
    /// The absence check reads state facts only.
    R41,
    /// An item of unknown presence never flags.
    R42,
    /// An out-of-range answer leaves its scope facts out of `support`.
    R43,
    /// Only instances with a state fact are searched.
    R44,
    /// Every unknown container collapses before the positive-first arm.
    R45,
    /// A scope exclusion leaves its coverage witnesses out.
    R46,
    /// Revision 9's list of facts that say an instance answered.
    R47,
    /// Raw disagreement notes are not read.
    R48,
    /// Revision 10's absence arms: any unknown may sit beside an absence.
    R49,
    /// `Setup::for_scan` does not compare scan ids.
    R50,
    /// A lost candidate list is ignored.
    R51,
    /// `Setup::for_scan` compares the scan counter only.
    R52,
    /// Revision 11's arm: any setting may sit beside an absence.
    R53,
    /// A `null` hard list is read as left out.
    R54,
    /// A corpus file's entry rows are not compared.
    R55,
    /// A corpus record is evaluated from the file's entries.
    R56,
    /// A corpus file's record rows are not compared.
    R57,
    /// An unknown field is not damage.
    R58,
    /// The file's positives are dropped.
    R59,
    /// On a corpus record, an unreviewed key and the evaluator-answered gaps are not damage.
    R60,
    /// On a corpus record, an unreadable field is not damage.
    R61,
    /// A corpus record's scope is read from the file's entry.
    R62,
    /// Rows are found by the file's own id.
    R63,
    /// The file's positive is added beside the reviewed one.
    R64,
    /// The file's id is not compared.
    R65,
    /// Revision 15's damage list for `External` records.
    R66,
    /// An `External` entry whose `database_specific` was unreadable loses its scope.
    R67,
    /// `external_unread` is removed.
    R68,
    /// `external_unread` reads boundary by boundary: an empty `fixed` is
    /// skipped, and a range is never read as a whole (round 1 of PR #65).
    R69,
    /// A disagreement note counts only on the subject of a fact that holds a
    /// value of the claim (round 1 of PR #65).
    R70,
    /// The first in-range answer's own fix is the subject's fix.
    F1,
    /// A fix is verified on an uncertain record.
    F3,
    /// Any version filters the fix candidates.
    F4,
    /// A fix is checked against the subject's own product's entries only.
    F5,
    /// A witnessed version the scheme can't read still lets a fix be verified
    /// (round 1 of PR #65).
    F6,
}

/// One allowlist row, as the copy reads it.
#[derive(Clone, Copy)]
struct TableRow {
    claim: ClearingClaim,
    sensor: SensorId,
    backends: &'static [BackendKind],
    method: Option<Method>,
    setup_wide: bool,
}

/// The copied pipeline: at most one stage mutant on, and for K.2 the allowlist
/// without one row.
struct Pipe {
    mutant: Option<Mutant>,
    rows: Vec<TableRow>,
}

/// An instance's absence check, as the copy reads it.
enum Absence {
    Witnessed(Vec<DecidingFact>),
    NoWitness,
    Disagree,
}

/// What a fact that says "it answered" reads as.
static ANSWERED: ServiceState = ServiceState::Running;

/// A fix the copy can name: a verified fix by its version only (a
/// `VerifiedFix` is built only in `scope::fix`).
#[derive(Debug, PartialEq, Eq)]
enum Advice {
    FixedIn(FixVersion),
    Other(FixAdvice),
}

impl Advice {
    fn of(real: FixAdvice) -> Advice {
        match real {
            FixAdvice::FixedIn(verified) => Advice::FixedIn(verified.version().clone()),
            other => Advice::Other(other),
        }
    }
}

/// Which pipeline a case runs on.
enum Run<'p> {
    /// The real matcher's own entry points.
    Real,
    /// The copy.
    Copied(&'p Pipe),
}

impl Run<'_> {
    fn answers(&self, setup: &Setup, products: &Products, record: &Record) -> Vec<EntryAnswer> {
        match self {
            Run::Real => version_answers(setup, products, record),
            Run::Copied(pipe) => pipe.answers(setup, products, record),
        }
    }

    fn label(&self, setup: &Setup, products: &Products, record: &Record) -> &'static str {
        match self {
            Run::Real => pair_version(setup, products, record).label(),
            Run::Copied(pipe) => pipe.fold(&pipe.answers(setup, products, record)).label(),
        }
    }

    fn fix(
        &self,
        setup: &Setup,
        products: &Products,
        record: &Record,
        subject: &AnswerSubject,
    ) -> Advice {
        match self {
            Run::Real => Advice::of(fix_for_subject(setup, products, record, subject)),
            Run::Copied(pipe) => pipe.fix(setup, products, record, subject),
        }
    }

    fn for_scan(&self, scan: Scan, facts: Vec<Fact>) -> Result<Setup, ScopeError> {
        match self {
            Run::Real => Setup::for_scan(scan, facts),
            Run::Copied(pipe) => pipe.for_scan(scan, facts),
        }
    }

    fn read(&self, bytes: &[u8]) -> Option<Record> {
        match self {
            Run::Real => Intake::parse(bytes).record().cloned(),
            Run::Copied(pipe) => pipe.read(bytes),
        }
    }

    fn entry_fix(
        &self,
        ctx: &Ctx,
        entry: &AffectedEntry,
        product: Option<&CatalogId>,
        outcome: &EntryOutcome,
        reported: Option<&PlainVersion>,
        rc: RcEvidence,
    ) -> EntryFix {
        match self {
            Run::Real => fix::entry_fix(ctx, entry, product, outcome, reported, rc),
            Run::Copied(pipe) => pipe.entry_fix(ctx, entry, product, outcome, reported, rc),
        }
    }
}

/// One pass of the copy over one setup and record: its own presence cache, and
/// the real `Ctx` that finishes each answer (questions and entry fixes are the
/// real ones).
struct Pass<'a> {
    setup: &'a Setup,
    products: &'a Products,
    record: &'a Record,
    uncertain: bool,
    cache: RefCell<BTreeMap<CatalogId, ProductPresence>>,
    real: Ctx<'a>,
}

// ------------------------------------------------------------ helpers copied from presence.rs

fn gap(reason: FactUnknown) -> PresenceGap {
    match reason {
        FactUnknown::NotChecked => PresenceGap::NotChecked,
        FactUnknown::NoPermission => PresenceGap::NoPermission,
        FactUnknown::NoReply => PresenceGap::NoReply,
        FactUnknown::Unparsable => PresenceGap::Unparsable,
        FactUnknown::Conflict => PresenceGap::Conflict,
        FactUnknown::NotSupportedHere => PresenceGap::NotSupportedHere,
        FactUnknown::IncompleteCoverage => PresenceGap::IncompleteCoverage,
        FactUnknown::Unidentified => PresenceGap::Unidentified,
    }
}

fn on(fact: &Fact, i: &InstanceRef) -> bool {
    matches!(&fact.subject, Subject::Service(s) if s == i)
}

fn is_state_fact(fact: &Fact, i: &InstanceRef) -> bool {
    on(fact, i) && matches!(fact.claim, Claim::Service { .. })
}

fn kind_of(products: &Products, id: &CatalogId) -> Option<ProductKind> {
    products.get(id).map(|p| p.kind)
}

fn version_reading(fact: &Fact) -> Option<Reading<'_, PlainVersion>> {
    match &fact.claim {
        Claim::Service { version, .. } => Some(reading(version)),
        _ => None,
    }
}

fn state_facts_present(setup: &Setup, i: &InstanceRef) -> Vec<DecidingFact> {
    facts_where(setup, ClearingClaim::InstanceAbsence, |f| {
        is_state_fact(f, i)
            && matches!(
                &f.claim,
                Claim::Service {
                    state: Observed::Seen(ServiceState::Running | ServiceState::Stopped),
                    ..
                }
            )
    })
}

fn components(products: &Products, p: &CatalogId) -> Vec<(CatalogId, Component)> {
    let mut found: Vec<(CatalogId, Component)> = Vec::new();
    let mut seen: BTreeSet<CatalogId> = BTreeSet::new();
    seen.insert(p.clone());
    let mut frontier = vec![p.clone()];
    let forks: BTreeSet<CatalogId> = products
        .forks_of(p)
        .into_iter()
        .map(|q| q.id.clone())
        .collect();
    while let Some(at) = frontier.pop() {
        let next = products
            .forks_of(&at)
            .into_iter()
            .chain(products.bundlers_of(&at))
            .map(|q| q.id.clone())
            .collect::<Vec<_>>();
        for q in next {
            if seen.insert(q.clone()) {
                let how = if forks.contains(&q) {
                    Component::Fork {
                        upstream: p.clone(),
                    }
                } else {
                    Component::Bundle { bundled: p.clone() }
                };
                found.push((q.clone(), how));
                frontier.push(q);
            }
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    found
}

fn package_reading(fact: &Fact, inside: &InstanceRef, product: &CatalogId) -> bool {
    on(fact, inside) && matches!(&fact.claim, Claim::Package { product: q, .. } if q == product)
}

fn presence_of(fact: &Fact) -> Option<Reading<'_, Presence>> {
    match &fact.claim {
        Claim::Package { presence, .. } => Some(reading(presence)),
        _ => None,
    }
}

fn package_version_of(fact: &Fact) -> Option<Reading<'_, PlainVersion>> {
    match &fact.claim {
        Claim::Package { version, .. } => Some(reading(version)),
        _ => None,
    }
}

fn unknown_reason<T>(observed: &Observed<T>) -> Option<FactUnknown> {
    match observed {
        Observed::Seen(_) => None,
        Observed::Unknown(Unknown { reason, .. }) => Some(*reason),
    }
}

fn platform_facts(f: &Fact) -> bool {
    matches!(f.claim, Claim::Platform { .. })
}

/// R47: Revision 9's list of facts that say an instance answered (a package
/// fact only with a seen presence).
fn implied_presence_r9(claim: &Claim) -> bool {
    match claim {
        Claim::Service { version, .. } => matches!(version, Observed::Seen(_)),
        Claim::Chain(chain) => matches!(chain, Observed::Seen(_)),
        Claim::BlockStorage(kind) => matches!(kind, Observed::Seen(_)),
        Claim::Package { presence, .. } => matches!(presence, Observed::Seen(_)),
        Claim::Exposure { reach, .. } => {
            matches!(reach, Observed::Seen(r) if *r != Reach::NotListening)
        }
        _ => false,
    }
}

/// R49: `Claim::compatible_with_absence` with Revision 10's arms, where any
/// unknown is quiet (a recorded disagreement included).
fn compatible_r10(claim: &Claim) -> bool {
    match claim {
        Claim::Service { version, .. } => !matches!(version, Observed::Seen(_)),
        Claim::Exposure { reach, .. } => {
            !matches!(reach, Observed::Seen(r) if *r != Reach::NotListening)
        }
        Claim::Chain(chain) => !matches!(chain, Observed::Seen(_)),
        Claim::BlockStorage(kind) => !matches!(kind, Observed::Seen(_)),
        Claim::Package {
            presence, version, ..
        } => !matches!(presence, Observed::Seen(_)) && !matches!(version, Observed::Seen(_)),
        Claim::Setting { .. } | Claim::Host { .. } | Claim::Platform { .. } => true,
        Claim::BlindSpot { .. } => claim.compatible_with_absence(),
        _ => false,
    }
}

// ------------------------------------------------------------ helpers copied from scope.rs and pins.rs

/// An `UnreadableField` gap at `at` naming one of `names`.
fn gap_named(g: &Gap, at: &str, names: &[&str]) -> bool {
    g.kind == GapKind::UnreadableField
        && g.at == at
        // expose_untrusted: compared with fixed names only.
        && g.name.as_ref().is_some_and(|n| names.contains(&n.expose_untrusted().as_str()))
}

/// Entry `e`'s `database_specific` was not an object.
fn entry_extensions_unread(advisory: &Advisory, e: usize) -> bool {
    let at = format!("affected[{e}]");
    advisory
        .gaps
        .iter()
        .any(|g| gap_named(g, &at, &["database_specific"]))
}

/// Entry `e`'s `platform` or `model` could not be read.
fn scope_field_unread(advisory: &Advisory, e: usize) -> bool {
    let at = format!("affected[{e}].database_specific");
    advisory
        .gaps
        .iter()
        .any(|g| gap_named(g, &at, &["platform", "model"]))
}

fn unknown_scope() -> ScopeRead {
    ScopeRead {
        tri: Tri::Unknown,
        model: false,
        witnesses: Vec::new(),
        support: Vec::new(),
    }
}

fn same(row: Option<&Row>, supplied: &Supplied) -> bool {
    row.is_some_and(|r| r.value.as_deref() == supplied.as_text())
}

/// R69: `external_unread` as Revision 17 first built it, one boundary at a
/// time: an empty `fixed` or `last_affected` is skipped as if it were a
/// sentinel, and a range whose boundaries each read is never checked as a whole.
fn external_unread_by_boundary(record: &Record, products: &Products) -> bool {
    fn check<S: VersionScheme + ?Sized>(
        scheme: &S,
        read: &dyn Fn(&RangeKind, &str) -> bool,
        dual: bool,
        entry: &AffectedEntry,
    ) -> bool {
        for range in &entry.ranges {
            let readable_kind = match range.kind {
                RangeKind::Semver => dual || scheme.reads_semver_ranges(),
                RangeKind::Ecosystem => dual || scheme.reads_ecosystem_ranges(),
                RangeKind::Git | RangeKind::Unsupported(_) => continue,
            };
            if !readable_kind {
                return true;
            }
            for event in &range.events {
                let (raw, skip) = match event {
                    Event::Introduced(v) => (v, "0"),
                    Event::Limit(v) => (v, "*"),
                    Event::Fixed(v) | Event::LastAffected(v) => (v, ""),
                    Event::Unrecognised => return true,
                };
                // expose_untrusted: read by the evaluator's own reader, as Revision 17 did.
                let raw = raw.expose_untrusted().trim_ascii();
                if raw != skip && !read(&range.kind, raw) {
                    return true;
                }
            }
        }
        entry.versions.iter().any(|v| {
            // expose_untrusted: read by the scheme's parse.
            let raw = v.expose_untrusted().trim_ascii();
            scheme.parse(raw).is_err() || (dual && GoTag.parse(raw).is_err())
        })
    }
    if record.source != Source::External {
        return false;
    }
    record.advisory.affected.iter().any(|entry| {
        let Ok(key) = &entry.package.key else {
            return false;
        };
        products.for_package(key).iter().any(|p| match p.scheme {
            SchemeChoice::GoTag => check(
                &GoTag,
                &|k, r| event_boundary(&GoTag, k, r).is_ok(),
                false,
                entry,
            ),
            SchemeChoice::BitcoinCore => {
                let s = BitcoinCore::new(RcEvidence::Reported);
                check(&s, &|k, r| event_boundary(&s, k, r).is_ok(), false, entry)
            }
            SchemeChoice::Channel(c) => {
                let s = ChannelScheme::new(c);
                check(
                    &s,
                    &|k, r| channel_event_boundary(&s, k, r).is_ok(),
                    true,
                    entry,
                )
            }
            SchemeChoice::Calver => check(
                &Calver,
                &|k, r| event_boundary(&Calver, k, r).is_ok(),
                false,
                entry,
            ),
            SchemeChoice::GitDescribe => check(
                &GitDescribe,
                &|k, r| event_boundary(&GitDescribe, k, r).is_ok(),
                false,
                entry,
            ),
            SchemeChoice::Pep440 => check(
                &Pep440,
                &|k, r| event_boundary(&Pep440, k, r).is_ok(),
                false,
                entry,
            ),
            SchemeChoice::NotImplemented(_) => false,
        })
    })
}

/// F1: the first in-range answer's own fix, a next fixed boundary read as "fixed in".
fn first_in_fix(answers: &[&EntryAnswer]) -> Advice {
    let first = answers.iter().find(|a| fold_of(&a.outcome) == Fold::In);
    match first.map(|a| &a.fix) {
        Some(EntryFix::NextFixedBoundary(v)) => Advice::FixedIn(v.clone()),
        Some(EntryFix::LastAffected(v)) => Advice::Other(FixAdvice::LastAffected(v.clone())),
        Some(EntryFix::NamedFixes(v)) => Advice::Other(FixAdvice::NamedFixes(v.clone())),
        Some(EntryFix::NoneNamed) | None => Advice::Other(FixAdvice::NoneNamed),
    }
}

// ------------------------------------------------------------ helpers copied from fix.rs

type ReadBoundary<'a, V> = &'a dyn Fn(&RangeKind, &str) -> Result<V, VersionError>;

macro_rules! in_scheme {
    ($choice:expr, $rc:expr, $f:ident ( $($arg:expr),* )) => {
        match $choice {
            SchemeChoice::GoTag => Some($f(&GoTag, &|k: &RangeKind, r: &str| event_boundary(&GoTag, k, r), $($arg),*)),
            SchemeChoice::BitcoinCore => {
                let s = BitcoinCore::new($rc);
                Some($f(&s, &|k: &RangeKind, r: &str| event_boundary(&s, k, r), $($arg),*))
            }
            SchemeChoice::Channel(c) => {
                let s = ChannelScheme::new(*c);
                Some($f(&s, &|k: &RangeKind, r: &str| channel_event_boundary(&s, k, r), $($arg),*))
            }
            SchemeChoice::Calver => Some($f(&Calver, &|k: &RangeKind, r: &str| event_boundary(&Calver, k, r), $($arg),*)),
            SchemeChoice::GitDescribe => Some($f(&GitDescribe, &|k: &RangeKind, r: &str| event_boundary(&GitDescribe, k, r), $($arg),*)),
            SchemeChoice::Pep440 => Some($f(&Pep440, &|k: &RangeKind, r: &str| event_boundary(&Pep440, k, r), $($arg),*)),
            SchemeChoice::NotImplemented(_) => None,
        }
    };
}

fn fixed_event(e: &Event) -> Option<&Untrusted<String>> {
    match e {
        Event::Fixed(v) => Some(v),
        _ => None,
    }
}

fn last_affected_event(e: &Event) -> Option<&Untrusted<String>> {
    match e {
        Event::LastAffected(v) => Some(v),
        _ => None,
    }
}

fn boundaries<V>(
    read: ReadBoundary<V>,
    entry: &AffectedEntry,
    range: Option<usize>,
    want: fn(&Event) -> Option<&Untrusted<String>>,
) -> Vec<(String, V)> {
    let mut out = Vec::new();
    for (r, item) in entry.ranges.iter().enumerate() {
        if range.is_some_and(|only| only != r) {
            continue;
        }
        for event in &item.events {
            let Some(raw) = want(event) else { continue };
            // expose_untrusted: read by the evaluator's own reader, as in fix.rs.
            let text = raw.expose_untrusted().trim_ascii();
            if PlainVersion::parse(text).is_err() {
                continue;
            }
            if let Ok(v) = read(&item.kind, text) {
                out.push((text.to_string(), v));
            }
        }
    }
    out
}

fn low<S: VersionScheme + ?Sized>(scheme: &S, installed: &str) -> Option<S::Version> {
    match scheme.candidate(installed).ok()? {
        Candidate::Exact(v) => Some(v),
        Candidate::Between { low, .. } => Some(low),
    }
}

fn candidate_list<S: VersionScheme + ?Sized>(
    scheme: &S,
    read: ReadBoundary<S::Version>,
    entries: &[&AffectedEntry],
    installed: Option<&str>,
) -> (Vec<String>, bool) {
    let floor = installed.and_then(|i| low(scheme, i));
    let mut all: Vec<(String, S::Version)> = entries
        .iter()
        .flat_map(|e| boundaries(read, e, None, fixed_event))
        .filter(|(_, v)| floor.as_ref().is_none_or(|f| v > f))
        .collect();
    all.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    let mut out: Vec<String> = Vec::new();
    for (text, _) in all {
        if !out.contains(&text) {
            out.push(text);
        }
    }
    (out, floor.is_some())
}

fn smallest_last_affected<S: VersionScheme + ?Sized>(
    scheme: &S,
    read: ReadBoundary<S::Version>,
    hits: &[(&AffectedEntry, Place, &str)],
) -> Option<String> {
    hits.iter()
        .filter_map(|(entry, place, installed)| {
            let low = low(scheme, installed)?;
            let range = match place {
                Place::Range { range, .. } => Some(*range),
                Place::Listed { .. } | Place::Entry => None,
            };
            boundaries(read, entry, range, last_affected_event)
                .into_iter()
                .filter(|(_, v)| *v >= low)
                .min_by(|a, b| a.1.cmp(&b.1))
        })
        .min_by(|a, b| a.1.cmp(&b.1))
        .map(|(text, _)| text)
}

// ------------------------------------------------------------ the copy

impl Pipe {
    /// The copy with no mutant.
    fn unswitched() -> Pipe {
        Pipe::build(None, None)
    }

    /// The copy with mutant `m` on.
    fn with(m: Mutant) -> Pipe {
        Pipe::build(Some(m), None)
    }

    /// The copy with allowlist row `k` (counted from 0) taken out.
    fn without_row(k: usize) -> Pipe {
        Pipe::build(None, Some(k))
    }

    fn build(mutant: Option<Mutant>, without: Option<usize>) -> Pipe {
        let mut rows: Vec<TableRow> = CLEARING_ALLOWLIST
            .iter()
            .enumerate()
            .filter(|(k, _)| Some(*k) != without)
            .map(|(_, r)| TableRow {
                claim: r.claim,
                sensor: r.sensor,
                backends: r.backends,
                method: r.method,
                setup_wide: r.setup_wide,
            })
            .collect();
        // R27, R30, R31, R32: the recorder's facts accepted for one more claim.
        let recorded = |claim, setup_wide| TableRow {
            claim,
            sensor: SensorId::LabManifest,
            backends: REC,
            method: None,
            setup_wide,
        };
        rows.extend(match mutant {
            Some(Mutant::R27) => Some(recorded(ClearingClaim::WordSize, true)),
            Some(Mutant::R30) => Some(recorded(ClearingClaim::PlatformExclusion, true)),
            Some(Mutant::R31) => Some(recorded(ClearingClaim::RcSuffix, false)),
            Some(Mutant::R32) => Some(recorded(ClearingClaim::DeviceAbsence, false)),
            _ => None,
        });
        Pipe { mutant, rows }
    }

    fn is(&self, m: Mutant) -> bool {
        self.mutant == Some(m)
    }

    // -------------------------------------------------------- the clearing gate

    /// The copy's table check, over `rows`; R18, R19 and R24 stop checking
    /// one claim at all, R36 ignores `setup_wide`.
    fn allowed(&self, claim: ClearingClaim, fact: &Fact) -> bool {
        let unchecked = match self.mutant {
            Some(Mutant::R18) => claim == ClearingClaim::PlatformExclusion,
            Some(Mutant::R19) => claim == ClearingClaim::WordSize,
            Some(Mutant::R24) => claim == ClearingClaim::InstanceAbsence,
            _ => false,
        };
        let method = fact_method(fact);
        unchecked
            || self.rows.iter().any(|r| {
                r.claim == claim
                    && r.sensor == fact.source.sensor
                    && r.backends.contains(&fact.source.backend.kind())
                    && (r.method.is_none() || r.method == method)
                    && (r.setup_wide
                        || self.is(Mutant::R36)
                        || matches!(fact.subject, Subject::Service(_)))
            })
    }

    /// `clearing_witnesses`, copied: R25 lets a valueless fact on the table
    /// vouch; R48 reads only the view's own disagreement notes; R70 reads notes
    /// only on the subjects of facts that hold a value of the claim.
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
            if !self.is(Mutant::R70) {
                subjects.push(&fact.subject);
            }
            let Some(r) = read(fact) else { continue };
            if self.is(Mutant::R70) {
                subjects.push(&fact.subject);
            }
            match r {
                Reading::Unknown(u) => {
                    if u.reason.records_disagreement() {
                        return Err(Blocked::SourcesDisagree);
                    }
                    if self.is(Mutant::R25) && binds(fact) && self.allowed(claim, fact) {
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
        if self.noted(setup, claim, &subjects) {
            return Err(Blocked::SourcesDisagree);
        }
        if candidates.is_empty() {
            return Err(Blocked::NoWitness);
        }
        let mut witnesses: Vec<DecidingFact> = candidates
            .into_iter()
            .filter_map(|i| deciding_fact(setup, i, claim, true))
            .collect();
        witnesses.sort_by_key(|w| w.fact);
        witnesses.dedup_by_key(|w| w.fact);
        Ok(witnesses)
    }

    /// `disagreement_noted`, copied (R48: raw notes are not read).
    fn noted(&self, setup: &Setup, claim: ClearingClaim, subjects: &[&Subject]) -> bool {
        let areas = claim_areas(claim);
        let named = |s: &Subject| subjects.contains(&s);
        let computed =
            setup.view.blind_spots.iter().any(|b| {
                b.what.records_disagreement() && areas.contains(&b.area) && named(&b.subject)
            });
        let raw = !self.is(Mutant::R48)
            && setup.facts.iter().any(|f| match &f.claim {
                Claim::BlindSpot { area, what, .. } => {
                    what.records_disagreement() && areas.contains(area) && named(&f.subject)
                }
                _ => false,
            });
        computed || raw
    }

    // -------------------------------------------------------- presence

    fn instances_of(&self, setup: &Setup, catalog: &CatalogId) -> BTreeSet<InstanceRef> {
        if self.is(Mutant::R44) {
            return setup
                .view()
                .states()
                .filter(|(i, _)| &i.catalog == catalog)
                .map(|(i, _)| i.clone())
                .collect();
        }
        setup
            .facts()
            .iter()
            .filter_map(|f| match &f.subject {
                Subject::Service(i) if &i.catalog == catalog => Some(i.clone()),
                _ => None,
            })
            .collect()
    }

    fn candidates_lost(&self, setup: &Setup) -> bool {
        !self.is(Mutant::R51)
            && setup.facts().iter().any(|f| {
                matches!(
                    &f.claim,
                    Claim::BlindSpot {
                        area: Area::Services,
                        what: BlindSpotKind::TooBig,
                        ..
                    }
                )
            })
    }

    fn unidentified(&self, setup: &Setup, products: &Products, id: &CatalogId) -> bool {
        setup.view().may_be_unidentified(id)
            || (self.candidates_lost(setup) && kind_of(products, id) == Some(ProductKind::Service))
    }

    fn compatible(&self, claim: &Claim) -> bool {
        match self.mutant {
            Some(Mutant::R47) => !implied_presence_r9(claim),
            Some(Mutant::R49) => compatible_r10(claim),
            Some(Mutant::R53) => {
                matches!(claim, Claim::Setting { .. }) || claim.compatible_with_absence()
            }
            _ => claim.compatible_with_absence(),
        }
    }

    fn presence_reading<'f>(&self, fact: &'f Fact) -> Option<Reading<'f, ServiceState>> {
        // R41: no fact but a state fact's own state is read.
        if !self.is(Mutant::R41) && !self.compatible(&fact.claim) {
            return Some(Reading::Seen(&ANSWERED));
        }
        match &fact.claim {
            Claim::Service { state, .. } => Some(reading(state)),
            _ => None,
        }
    }

    fn absence(&self, setup: &Setup, products: &Products, i: &InstanceRef) -> Absence {
        if !matches!(
            setup.view().state(i),
            Observed::Seen(ServiceState::NotFound(_))
        ) {
            return Absence::NoWitness;
        }
        let claim = match kind_of(products, &i.catalog) {
            Some(ProductKind::Service) => ClearingClaim::InstanceAbsence,
            Some(ProductKind::Device | ProductKind::App | ProductKind::Miner) => {
                ClearingClaim::DeviceAbsence
            }
            _ => return Absence::NoWitness,
        };
        let subject = Subject::Service(i.clone());
        match self.witnesses(
            claim,
            setup,
            |f| on(f, i),
            |_| true,
            |f| self.presence_reading(f),
            |s| matches!(s, ServiceState::NotFound(_)),
            |a, b| a == b,
            &subject,
        ) {
            Ok(w) => Absence::Witnessed(w),
            Err(Blocked::NoWitness) => Absence::NoWitness,
            Err(Blocked::SourcesDisagree) => Absence::Disagree,
        }
    }

    fn witnessed_absent(
        &self,
        setup: &Setup,
        products: &Products,
        i: &InstanceRef,
    ) -> Option<Vec<DecidingFact>> {
        match self.absence(setup, products, i) {
            Absence::Witnessed(w) => Some(w),
            Absence::NoWitness | Absence::Disagree => None,
        }
    }

    fn version_clears(
        &self,
        setup: &Setup,
        i: &InstanceRef,
    ) -> Result<Vec<DecidingFact>, UncorroboratedReason> {
        let Observed::Seen(folded) = setup.view().service(i) else {
            return Err(UncorroboratedReason::NoClearingSource);
        };
        self.witnesses(
            ClearingClaim::ServiceVersion,
            setup,
            |f| is_state_fact(f, i),
            |_| true,
            version_reading,
            |w| *w == folded,
            |a, b| a == b,
            &Subject::Service(i.clone()),
        )
        .map_err(UncorroboratedReason::from)
    }

    fn rc_evidence(&self, setup: &Setup, instance: &InstanceRef) -> RcEvidence {
        if self.is(Mutant::R10) {
            return RcEvidence::Reported;
        }
        let Ok(witnesses) = self.version_clears(setup, instance) else {
            return RcEvidence::Unknown;
        };
        let Observed::Seen(folded) = setup.view().service(instance) else {
            return RcEvidence::Unknown;
        };
        let chosen: Vec<&Fact> = witnesses
            .iter()
            .filter_map(|w| setup.fact(w.fact()))
            .collect();
        let rc = self.witnesses(
            ClearingClaim::RcSuffix,
            setup,
            |f| chosen.iter().any(|c| std::ptr::eq(*c, f)),
            |_| true,
            version_reading,
            |v| *v == folded,
            |a, b| a == b,
            &Subject::Service(instance.clone()),
        );
        if rc.is_ok() {
            RcEvidence::Reported
        } else {
            RcEvidence::Unknown
        }
    }

    fn located_instance(
        &self,
        setup: &Setup,
        i: &InstanceRef,
        running: bool,
        via: Option<Component>,
    ) -> Located {
        Located {
            subject: AnswerSubject::Instance(i.clone()),
            version: setup.view().service(i),
            rc: self.rc_evidence(setup, i),
            running,
            clears: self.version_clears(setup, i),
            sources: facts_where(setup, ClearingClaim::ServiceVersion, |f| {
                is_state_fact(f, i)
            }),
            via,
            present_by: state_facts_present(setup, i),
        }
    }

    fn presence(&self, setup: &Setup, products: &Products, id: &CatalogId) -> ProductPresence {
        let Some(product) = products.get(id) else {
            return ProductPresence::unknown_only(
                AnswerSubject::Product(id.clone()),
                PresenceGap::NotChecked,
            );
        };
        match product.kind {
            ProductKind::Service | ProductKind::Device | ProductKind::App | ProductKind::Miner => {
                self.service_presence(setup, products, product)
            }
            ProductKind::Package => self.package_presence(setup, products, product),
            ProductKind::Platform => self.platform_presence(setup, product),
        }
    }

    fn service_presence(&self, setup: &Setup, products: &Products, p: &Product) -> ProductPresence {
        let view = setup.view();
        let mut present = Vec::new();
        let mut unknown = Vec::new();
        let mut own_witnesses: Vec<DecidingFact> = Vec::new();
        let instances = self.instances_of(setup, &p.id);
        let mut all_absent = !instances.is_empty();
        for i in &instances {
            let has_state = setup.facts().iter().any(|f| is_state_fact(f, i));
            if !has_state {
                unknown.push((AnswerSubject::Instance(i.clone()), PresenceGap::NotChecked));
                all_absent = false;
                continue;
            }
            match view.state(i) {
                Observed::Seen(ServiceState::Running) => {
                    present.push(self.located_instance(setup, i, true, None));
                    all_absent = false;
                }
                Observed::Seen(ServiceState::Stopped) => {
                    present.push(self.located_instance(setup, i, false, None));
                    all_absent = false;
                }
                Observed::Seen(ServiceState::NotFound(_)) => match self.absence(setup, products, i)
                {
                    Absence::Witnessed(w) => own_witnesses.extend(w),
                    Absence::NoWitness => {
                        unknown.push((
                            AnswerSubject::Instance(i.clone()),
                            PresenceGap::IncompleteCoverage,
                        ));
                        all_absent = false;
                    }
                    Absence::Disagree => {
                        unknown.push((AnswerSubject::Instance(i.clone()), PresenceGap::Conflict));
                        all_absent = false;
                    }
                },
                Observed::Unknown(u) => {
                    unknown.push((AnswerSubject::Instance(i.clone()), gap(u.reason)));
                    all_absent = false;
                }
            }
        }

        let mut component_witnesses: Vec<DecidingFact> = Vec::new();
        let mut components_absent = true;
        let mut component_unknown = Vec::new();
        let mut any_component_unidentified = false;
        // R16: no component is searched; R26: none while the product itself runs.
        let skip = self.is(Mutant::R16) || (self.is(Mutant::R26) && !present.is_empty());
        let parts = if skip {
            Vec::new()
        } else {
            components(products, &p.id)
        };
        for (f, how) in parts {
            let f_instances = self.instances_of(setup, &f);
            let f_unidentified = self.unidentified(setup, products, &f);
            any_component_unidentified |= f_unidentified;
            let mut resolved = !f_instances.is_empty() && !f_unidentified;
            let mut f_absent = !f_instances.is_empty();
            for c in &f_instances {
                let has_state = setup.facts().iter().any(|x| is_state_fact(x, c));
                match view.state(c) {
                    Observed::Seen(ServiceState::Running) if has_state => {
                        present.push(self.located_instance(setup, c, true, Some(how.clone())));
                        f_absent = false;
                    }
                    Observed::Seen(ServiceState::Stopped) if has_state => {
                        present.push(self.located_instance(setup, c, false, Some(how.clone())));
                        f_absent = false;
                    }
                    _ => match self.witnessed_absent(setup, products, c) {
                        Some(w) => component_witnesses.extend(w),
                        None => {
                            resolved = false;
                            f_absent = false;
                        }
                    },
                }
            }
            if !resolved {
                component_unknown.push((
                    AnswerSubject::Product(f.clone()),
                    PresenceGap::ComponentUnchecked {
                        component: f.clone(),
                    },
                ));
            }
            if !(resolved && f_absent) {
                components_absent = false;
            }
        }

        let p_unidentified = self.unidentified(setup, products, &p.id);
        if p_unidentified || any_component_unidentified {
            unknown.push((
                AnswerSubject::Product(p.id.clone()),
                PresenceGap::Unidentified,
            ));
        }
        if instances.is_empty() && !p_unidentified {
            unknown.push((
                AnswerSubject::Product(p.id.clone()),
                PresenceGap::NotChecked,
            ));
        }
        unknown.extend(component_unknown);

        let proved_absent =
            all_absent && components_absent && !p_unidentified && unknown.is_empty();
        let left = merged(&[&own_witnesses, &component_witnesses]);
        let present_by = merged(
            &present
                .iter()
                .map(|l: &Located| l.present_by.as_slice())
                .collect::<Vec<_>>(),
        );
        ProductPresence {
            absent_by: if proved_absent {
                left.clone()
            } else {
                Vec::new()
            },
            covered_by: if present.is_empty() { Vec::new() } else { left },
            present,
            unknown,
            proved_absent,
            present_by,
        }
    }

    /// Whether a package fact is a `PackageInContainer` witness of its own value
    /// (the real one asks `deciding_fact`'s display flag, which is the table).
    fn witnesses_itself(&self, fact: &Fact) -> bool {
        let Claim::Package {
            presence, version, ..
        } = &fact.claim
        else {
            return false;
        };
        let own_value = match presence {
            Observed::Seen(Presence::Absent(_)) => true,
            Observed::Seen(Presence::Present) => matches!(version, Observed::Seen(_)),
            Observed::Unknown(_) => false,
        };
        own_value && self.allowed(ClearingClaim::PackageInContainer, fact)
    }

    fn package_presence(&self, setup: &Setup, products: &Products, p: &Product) -> ProductPresence {
        let view = setup.view();
        let mut containers: BTreeSet<InstanceRef> = BTreeSet::new();
        let mut every_instance: BTreeSet<InstanceRef> = BTreeSet::new();
        for f in setup.facts() {
            if let Subject::Service(i) = &f.subject {
                every_instance.insert(i.clone());
                if package_reading(f, i, &p.id) {
                    containers.insert(i.clone());
                }
            }
        }
        let mut service_coverage_open = false;
        for i in &every_instance {
            let kind = kind_of(products, &i.catalog);
            // R38: an instance of any kind is a location.
            if !self.is(Mutant::R38) && !matches!(kind, Some(ProductKind::Service) | None) {
                continue;
            }
            let witnessed = self.witnessed_absent(setup, products, i).is_some();
            // R29: any `NotFound` takes a container out of the search.
            let leaves = if self.is(Mutant::R29) {
                matches!(view.state(i), Observed::Seen(ServiceState::NotFound(_)))
            } else {
                witnessed
            };
            if !leaves {
                containers.insert(i.clone());
            }
            let state = view.state(i);
            if matches!(state, Observed::Unknown(_))
                || (matches!(state, Observed::Seen(ServiceState::NotFound(_))) && !witnessed)
            {
                service_coverage_open = true;
            }
        }
        // R15: a package fact counts only on a container with a state fact.
        if self.is(Mutant::R15) {
            containers.retain(|r| setup.facts().iter().any(|f| is_state_fact(f, r)));
        }

        let mut present = Vec::new();
        let mut unknown = Vec::new();
        let mut collapsible: Vec<FactUnknown> = Vec::new();
        let mut collapsible_subjects = Vec::new();
        let mut any_seen = false;
        let mut containers_settled = true;
        for r in &containers {
            // R14: a container in an unknown state is not visited.
            if self.is(Mutant::R14) && matches!(view.state(r), Observed::Unknown(_)) {
                continue;
            }
            let facts: Vec<(usize, &Fact)> = setup
                .facts()
                .iter()
                .enumerate()
                .filter(|(_, f)| package_reading(f, r, &p.id))
                .collect();
            let seen_version = facts.iter().any(|(_, f)| {
                matches!(
                    &f.claim,
                    Claim::Package {
                        version: Observed::Seen(_),
                        ..
                    }
                )
            });
            let disagreement = facts.iter().any(|(_, f)| match &f.claim {
                Claim::Package {
                    presence, version, ..
                } => [unknown_reason(presence), unknown_reason(version)]
                    .into_iter()
                    .flatten()
                    .any(FactUnknown::records_disagreement),
                _ => false,
            });
            let state = view.state(r);
            if !matches!(
                state,
                Observed::Seen(ServiceState::Running | ServiceState::Stopped)
            ) {
                containers_settled = false;
            }
            let subject = AnswerSubject::Package {
                inside: r.clone(),
                product: p.id.clone(),
            };
            match view.package(r, &p.id) {
                Observed::Seen(PackageState::Installed(version)) => {
                    any_seen = true;
                    let clears = match &version {
                        Observed::Seen(folded) => self
                            .witnesses(
                                ClearingClaim::PackageInContainer,
                                setup,
                                |f| package_reading(f, r, &p.id),
                                |_| true,
                                package_version_of,
                                |v| v == folded,
                                |a, b| a == b,
                                &Subject::Service(r.clone()),
                            )
                            .map_err(UncorroboratedReason::from),
                        Observed::Unknown(_) => Err(UncorroboratedReason::NoClearingSource),
                    };
                    present.push(Located {
                        subject,
                        version,
                        rc: RcEvidence::Reported,
                        running: !matches!(state, Observed::Seen(ServiceState::Stopped)),
                        clears,
                        sources: facts_where(setup, ClearingClaim::PackageInContainer, |f| {
                            package_reading(f, r, &p.id)
                        }),
                        via: None,
                        present_by: facts_where(setup, ClearingClaim::PackageInContainer, |f| {
                            package_reading(f, r, &p.id)
                                && matches!(
                                    &f.claim,
                                    Claim::Package {
                                        presence: Observed::Seen(Presence::Present),
                                        ..
                                    }
                                )
                        }),
                    });
                }
                Observed::Seen(PackageState::NotInstalled) => {
                    any_seen = true;
                    let running = matches!(
                        state,
                        Observed::Seen(ServiceState::Running | ServiceState::Stopped)
                    );
                    let witnessed = running
                        && self
                            .witnesses(
                                ClearingClaim::PackageInContainer,
                                setup,
                                |f| package_reading(f, r, &p.id),
                                |_| true,
                                presence_of,
                                |v| matches!(v, Presence::Absent(_)),
                                |a, b| a == b,
                                &Subject::Service(r.clone()),
                            )
                            .is_ok();
                    if !witnessed {
                        unknown.push((subject, PresenceGap::IncompleteCoverage));
                    }
                }
                Observed::Unknown(u) => {
                    let reason = if disagreement {
                        FactUnknown::Conflict
                    } else {
                        u.reason
                    };
                    // R45: no container keeps its own subject before the collapse.
                    if seen_version && !self.is(Mutant::R45) {
                        unknown.push((subject, gap(reason)));
                    } else {
                        collapsible.push(reason);
                        collapsible_subjects.push((subject, gap(reason)));
                    }
                }
            }
        }
        if any_seen {
            unknown.extend(collapsible_subjects);
        } else if !collapsible.is_empty() {
            let reason = if collapsible.iter().any(|r| r.records_disagreement()) {
                FactUnknown::Conflict
            } else {
                collapsible
                    .iter()
                    .min()
                    .copied()
                    .unwrap_or(FactUnknown::NotChecked)
            };
            unknown.push((AnswerSubject::Product(p.id.clone()), gap(reason)));
        } else if present.is_empty() && unknown.is_empty() {
            unknown.push((
                AnswerSubject::Product(p.id.clone()),
                PresenceGap::NotChecked,
            ));
        }

        let every_fact_witnesses_itself = setup.facts().iter().all(|f| {
            !matches!(&f.claim, Claim::Package { product, .. } if product == &p.id)
                || self.witnesses_itself(f)
        });
        let complete = containers_settled
            && !service_coverage_open
            && view.unidentified().next().is_none()
            && !self.candidates_lost(setup)
            && every_fact_witnesses_itself;
        let product_subject = AnswerSubject::Product(p.id.clone());
        // R23: the coverage gap only when nothing is present.
        let open = !complete && (!self.is(Mutant::R23) || present.is_empty());
        if open && !unknown.contains(&(product_subject.clone(), PresenceGap::IncompleteCoverage)) {
            unknown.push((product_subject.clone(), PresenceGap::IncompleteCoverage));
        }
        // R28: no host push.
        if any_seen && !self.is(Mutant::R28) {
            unknown.push((product_subject, PresenceGap::HostUnchecked));
        }
        let present_by = merged(
            &present
                .iter()
                .map(|l: &Located| l.present_by.as_slice())
                .collect::<Vec<_>>(),
        );
        ProductPresence {
            present,
            unknown,
            proved_absent: false,
            absent_by: Vec::new(),
            covered_by: Vec::new(),
            present_by,
        }
    }

    fn platform_presence(&self, setup: &Setup, p: &Product) -> ProductPresence {
        // R37: platform facts on every subject give the id, version and witnesses.
        let any_subject = self.is(Mutant::R37);
        let on_setup = |f: &Fact| any_subject || f.subject == Subject::Setup;
        let ids: Vec<&CatalogId> = setup
            .facts()
            .iter()
            .filter(|f| on_setup(f))
            .filter_map(|f| match &f.claim {
                Claim::Platform { id, .. } => Some(id),
                _ => None,
            })
            .collect();
        let subject = AnswerSubject::Platform(p.id.clone());
        let folded = match ids.split_first() {
            None => Err(FactUnknown::NotChecked),
            Some((first, rest)) if rest.iter().all(|x| x == first) => Ok(*first),
            Some(_) => Err(FactUnknown::Conflict),
        };
        match folded {
            Err(reason) => ProductPresence::unknown_only(subject, gap(reason)),
            Ok(id) if id == &p.id => {
                let version = self.platform_version(setup, &p.id);
                let clears = match &version {
                    Observed::Seen(folded) => self
                        .witnesses(
                            ClearingClaim::PlatformVersion,
                            setup,
                            |f| matches!(&f.claim, Claim::Platform { id, .. } if id == &p.id),
                            on_setup,
                            |f| match &f.claim {
                                Claim::Platform { version, .. } => Some(reading(version)),
                                _ => None,
                            },
                            |v| v == folded,
                            |a, b| a == b,
                            &Subject::Setup,
                        )
                        .map_err(UncorroboratedReason::from),
                    Observed::Unknown(_) => Err(UncorroboratedReason::NoClearingSource),
                };
                let mine = |f: &Fact| {
                    on_setup(f) && matches!(&f.claim, Claim::Platform { id, .. } if id == &p.id)
                };
                let present_by = facts_where(setup, ClearingClaim::PlatformExclusion, mine);
                ProductPresence {
                    present: vec![Located {
                        subject,
                        version,
                        rc: RcEvidence::Reported,
                        running: true,
                        clears,
                        sources: facts_where(setup, ClearingClaim::PlatformVersion, mine),
                        via: None,
                        present_by: present_by.clone(),
                    }],
                    unknown: Vec::new(),
                    proved_absent: false,
                    absent_by: Vec::new(),
                    covered_by: Vec::new(),
                    present_by,
                }
            }
            Ok(other) => match self.witnesses(
                ClearingClaim::PlatformExclusion,
                setup,
                platform_facts,
                on_setup,
                |f| match &f.claim {
                    Claim::Platform { id, .. } => Some(Reading::Seen(id)),
                    _ => None,
                },
                |id| id == other,
                |a, b| a == b,
                &Subject::Setup,
            ) {
                Ok(w) => ProductPresence {
                    present: Vec::new(),
                    unknown: Vec::new(),
                    proved_absent: true,
                    absent_by: w,
                    covered_by: Vec::new(),
                    present_by: Vec::new(),
                },
                Err(_) => ProductPresence::unknown_only(subject, PresenceGap::NotChecked),
            },
        }
    }

    fn platform_version(&self, setup: &Setup, p: &CatalogId) -> Observed<PlainVersion> {
        let mut seen: Vec<&PlainVersion> = Vec::new();
        let mut reasons: Vec<FactUnknown> = Vec::new();
        for f in setup
            .facts()
            .iter()
            .filter(|f| self.is(Mutant::R37) || f.subject == Subject::Setup)
        {
            if let Claim::Platform { id, version } = &f.claim
                && id == p
            {
                match version {
                    Observed::Seen(v) => seen.push(v),
                    Observed::Unknown(u) => reasons.push(u.reason),
                }
            }
        }
        if reasons.iter().any(|r| r.records_disagreement()) {
            return Observed::Unknown(Unknown::new(FactUnknown::Conflict));
        }
        match seen.split_first() {
            Some((first, rest)) if rest.iter().all(|v| v == first) => {
                Observed::Seen((*first).clone())
            }
            Some(_) => Observed::Unknown(Unknown::new(FactUnknown::Conflict)),
            None => Observed::Unknown(Unknown::new(
                reasons.into_iter().min().unwrap_or(FactUnknown::NotChecked),
            )),
        }
    }

    // -------------------------------------------------------- the record

    /// The reviewed id and rows a corpus record is compared with (R63: the
    /// file's own id's).
    fn rows_of(&self, record: &Record) -> (String, Vec<Row>) {
        if self.is(Mutant::R63) {
            let id = record.advisory.id.as_str().to_string();
            let rows = pins::reviewed_rows(&id);
            return (id, rows);
        }
        (
            record.reviewed_id.clone().unwrap_or_default(),
            record.rows.clone(),
        )
    }

    fn pins_differ(&self, record: &Record) -> bool {
        if record.source != Source::GuardDogCorpus {
            return false;
        }
        let (expected, rows) = self.rows_of(record);
        self.file_differs(&record.advisory, &expected, &rows)
    }

    /// `pins::pins_differ`, copied: R65 skips the id, R57 the record rows,
    /// R55 the entry rows.
    fn file_differs(&self, parsed: &Advisory, expected_id: &str, rows: &[Row]) -> bool {
        if rows.is_empty() {
            return true;
        }
        let expected = pins::canonical_json(&Value::String(expected_id.to_string()));
        if !self.is(Mutant::R65) && parsed.supplied.id.as_text() != Some(expected.as_str()) {
            return true;
        }
        let find = |place: PinPlace, field: PinField| {
            rows.iter().find(|r| r.place == place && r.field == field)
        };
        let s = &parsed.supplied;
        if !self.is(Mutant::R57) {
            for (field, form) in [
                (PinField::Withdrawn, &s.withdrawn),
                (PinField::VendorSeverity, &s.vendor_severity),
                (PinField::VendorSeverityTier, &s.vendor_severity_tier),
                (PinField::VendorSeverityCounts, &s.vendor_severity_counts),
                (PinField::SchemaVersion, &s.schema_version),
                (PinField::WithheldByVendor, &s.withheld_by_vendor),
            ] {
                if !same(find(PinPlace::Record, field), form) {
                    return true;
                }
            }
        }
        let reviewed_count = rows
            .iter()
            .filter_map(|r| match r.place {
                PinPlace::Entry(e) => Some(e + 1),
                _ => None,
            })
            .max()
            .unwrap_or(0);
        if reviewed_count != parsed.affected.len() {
            return true;
        }
        if !self.is(Mutant::R55) {
            for (e, entry) in parsed.affected.iter().enumerate() {
                let es = &entry.supplied;
                for (field, form) in [
                    (PinField::Ecosystem, &es.ecosystem),
                    (PinField::Name, &es.name),
                    (PinField::Ranges, &es.ranges),
                    (PinField::Versions, &es.versions),
                    (PinField::Platform, &es.platform),
                    (PinField::Model, &es.model),
                ] {
                    if !same(find(PinPlace::Entry(e), field), form) {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// The entries the copy evaluates: R56 the file's, R63 those of the rows
    /// the file's own id finds (the file's when it finds none).
    fn evaluated<'r>(&self, record: &'r Record) -> Cow<'r, Advisory> {
        if record.source != Source::GuardDogCorpus {
            return Cow::Borrowed(record.evaluated());
        }
        if self.is(Mutant::R56) {
            return Cow::Borrowed(record.advisory());
        }
        if self.is(Mutant::R63) {
            let (_, rows) = self.rows_of(record);
            return match pins::reviewed_entries(&rows) {
                Ok(entries) if !rows.is_empty() => {
                    let mut owned = record.advisory().clone();
                    owned.affected = entries;
                    Cow::Owned(owned)
                }
                _ => Cow::Borrowed(record.advisory()),
            };
        }
        Cow::Borrowed(record.evaluated())
    }

    /// `gap_is_damage`, with R58, R60, R61 and R66.
    fn gap_is_damage(&self, source: Source, kind: GapKind) -> bool {
        let corpus = source == Source::GuardDogCorpus;
        match self.mutant {
            Some(Mutant::R58) if kind == GapKind::UnknownField => false,
            Some(Mutant::R60)
                if corpus && (kind == GapKind::UnreviewedExtension || kind.decides_matching()) =>
            {
                false
            }
            Some(Mutant::R61) if corpus && kind == GapKind::UnreadableField => false,
            Some(Mutant::R66) if !corpus => matches!(
                kind,
                GapKind::UnknownField | GapKind::UnknownRangeType | GapKind::UnknownEventKind
            ),
            _ => gap_is_damage(source, kind),
        }
    }

    /// `record_uncertain`, copied: R33 reads an unreadable `schema_version` as
    /// readable in every gap arm, R68 drops `external_unread`, R69 reads an
    /// `External` entry boundary by boundary (Revision 17's first reading).
    fn record_uncertain(&self, record: &Record, products: &Products) -> bool {
        let advisory = &record.advisory;
        let gap_uncertain = advisory.gaps.iter().any(|g| {
            if self.is(Mutant::R33) && gap_named(g, "", &["schema_version"]) {
                return false;
            }
            let root_gate = g.kind == GapKind::UnreadableField
                && g.at.is_empty()
                // expose_untrusted: exact match against reviewed literals.
                && g.name
                    .as_ref()
                    .is_some_and(|n| GATE_FIELDS.contains(&n.expose_untrusted().as_str()));
            matches!(
                g.kind,
                GapKind::GapsTruncated | GapKind::UnexpectedSchemaVersion
            ) || root_gate
                || self.gap_is_damage(record.source, g.kind)
        });
        let unread = if self.is(Mutant::R69) {
            external_unread_by_boundary(record, products)
        } else {
            external_unread(record, products)
        };
        record.refused_file
            || gap_uncertain
            || curation_missing(record)
            || self.pins_differ(record)
            || (!self.is(Mutant::R68) && unread)
    }

    /// The intake, with R54: a `null` hard list read as left out.
    fn read(&self, bytes: &[u8]) -> Option<Record> {
        if !self.is(Mutant::R54) {
            return Intake::parse(bytes).record().cloned();
        }
        let mut top: Value = serde_json::from_slice(bytes).ok()?;
        let drop_null = |v: &mut Value, key: &str| {
            if let Some(o) = v.as_object_mut()
                && o.get(key).is_some_and(Value::is_null)
            {
                o.remove(key);
            }
        };
        drop_null(&mut top, "affected");
        if let Some(entries) = top.get_mut("affected").and_then(Value::as_array_mut) {
            for entry in entries {
                drop_null(entry, "ranges");
                drop_null(entry, "versions");
            }
        }
        Intake::parse(top.to_string().as_bytes()).record().cloned()
    }

    /// `Setup::for_scan`, copied: R50 does not compare scan ids, R52 compares
    /// their serialized form (the counter only).
    fn for_scan(&self, scan: Scan, facts: Vec<Fact>) -> Result<Setup, ScopeError> {
        let this = scan.id();
        for (index, fact) in facts.iter().enumerate() {
            let Backend::Live { scan: theirs } = &fact.source.backend else {
                return Err(ScopeError::NotFromThisScan { index });
            };
            let same_scan = match self.mutant {
                Some(Mutant::R50) => true,
                Some(Mutant::R52) => {
                    serde_json::to_string(theirs).ok() == serde_json::to_string(&this).ok()
                }
                _ => *theirs == this,
            };
            if !same_scan {
                return Err(ScopeError::StaleLiveFact { index });
            }
        }
        Ok(Setup::build(scan.setup().clone(), facts))
    }

    // -------------------------------------------------------- answers

    fn pass<'a>(&self, setup: &'a Setup, products: &'a Products, record: &'a Record) -> Pass<'a> {
        Pass {
            setup,
            products,
            record,
            uncertain: self.record_uncertain(record, products),
            cache: RefCell::new(BTreeMap::new()),
            real: Ctx::new(setup, products, record),
        }
    }

    fn presence_in(&self, pass: &Pass, id: &CatalogId) -> ProductPresence {
        if let Some(found) = pass.cache.borrow().get(id) {
            return found.clone();
        }
        let found = self.presence(pass.setup, pass.products, id);
        pass.cache.borrow_mut().insert(id.clone(), found.clone());
        found
    }

    /// `version_answers`, copied: R59 drops the file's positives, R64 adds them
    /// beside the reviewed ones.
    fn answers(&self, setup: &Setup, products: &Products, record: &Record) -> Vec<EntryAnswer> {
        let pass = self.pass(setup, products, record);
        let evaluated = self.evaluated(record);
        let evaluated: &Advisory = &evaluated;
        let mut answers: Vec<EntryAnswer> = Vec::new();
        if evaluated.affected.is_empty() {
            answers.push(
                Draft::new(0, None, AnswerSubject::Entry, EntryOutcome::PackageUnmapped).finish(
                    &pass.real,
                    evaluated,
                    EntryReading::Reviewed,
                ),
            );
        }
        for (e, entry) in evaluated.affected.iter().enumerate() {
            for draft in self.entry_drafts(&pass, evaluated, e, entry) {
                answers.push(draft.finish(&pass.real, evaluated, EntryReading::Reviewed));
            }
        }
        if self.pins_differ(record) && !self.is(Mutant::R59) {
            let parsed = record.advisory();
            let mut flagged: BTreeSet<AnswerSubject> = if self.is(Mutant::R64) {
                BTreeSet::new()
            } else {
                answers
                    .iter()
                    .filter(|a| fold_of(&a.outcome) == Fold::In)
                    .map(|a| a.subject.clone())
                    .collect()
            };
            for (e, entry) in parsed.affected.iter().enumerate() {
                for draft in self.entry_drafts(&pass, parsed, e, entry) {
                    if fold_of(&draft.outcome) == Fold::In && flagged.insert(draft.subject.clone())
                    {
                        answers.push(draft.finish(&pass.real, parsed, EntryReading::File));
                    }
                }
            }
        }
        answers
    }

    fn entry_drafts(
        &self,
        pass: &Pass,
        advisory: &Advisory,
        e: usize,
        entry: &AffectedEntry,
    ) -> Vec<Draft> {
        let Ok(key) = &entry.package.key else {
            return vec![Draft::new(
                e,
                None,
                AnswerSubject::Entry,
                EntryOutcome::PackageUnmapped,
            )];
        };
        let products = pass.products.for_package(key);
        if products.is_empty() {
            return vec![Draft::new(
                e,
                None,
                AnswerSubject::Entry,
                EntryOutcome::PackageUnmapped,
            )];
        }
        let mut out = Vec::new();
        for p in products {
            let presence = self.presence_in(pass, &p.id);
            let mut drafts: Vec<Draft> = Vec::new();
            if presence.proved_absent {
                let mut d = Draft::new(
                    e,
                    Some(&p.id),
                    AnswerSubject::Product(p.id.clone()),
                    EntryOutcome::Absent,
                );
                d.decided_by = presence.absent_by.clone();
                drafts.push(d);
            } else {
                for (subject, gap) in &presence.unknown {
                    drafts.push(Draft::new(
                        e,
                        Some(&p.id),
                        subject.clone(),
                        EntryOutcome::PresenceUnknown(gap.clone()),
                    ));
                    if let Some(flag) = self.unknown_item_flag(pass, advisory, e, entry, p, subject)
                    {
                        drafts.push(flag);
                    }
                }
                for item in &presence.present {
                    drafts.push(self.present_draft(pass, advisory, e, entry, p, item, &presence));
                }
                if presence.present.is_empty() && presence.unknown.is_empty() {
                    drafts.push(Draft::new(
                        e,
                        Some(&p.id),
                        AnswerSubject::Product(p.id.clone()),
                        EntryOutcome::PresenceUnknown(PresenceGap::NotChecked),
                    ));
                }
            }
            if pass.uncertain {
                for d in &mut drafts {
                    if matches!(
                        d.outcome,
                        EntryOutcome::Version(VersionEvidence::OutOfRange)
                            | EntryOutcome::Absent
                            | EntryOutcome::ScopeExcluded
                    ) {
                        d.outcome = EntryOutcome::RecordUncertain;
                    }
                }
            }
            out.extend(drafts);
        }
        out
    }

    fn positive_first(
        &self,
        pass: &Pass,
        advisory: &Advisory,
        e: usize,
        p: &Product,
        subject: &AnswerSubject,
        rc: RcEvidence,
    ) -> Option<Draft> {
        for (v, facts) in bound_versions(&pass.real, subject) {
            let Some(found @ VersionEvidence::InRange(_)) =
                self.evaluate(p, rc, advisory, e, Some(v.as_str()))
            else {
                continue;
            };
            let mut d = Draft::new(
                e,
                Some(&p.id),
                subject.clone(),
                EntryOutcome::Version(found),
            );
            d.reported = Some(v);
            d.decided_by = facts;
            d.rc = rc;
            return Some(d);
        }
        None
    }

    fn unknown_item_flag(
        &self,
        pass: &Pass,
        advisory: &Advisory,
        e: usize,
        entry: &AffectedEntry,
        p: &Product,
        subject: &AnswerSubject,
    ) -> Option<Draft> {
        // R42: only present items flag.
        if self.is(Mutant::R42) {
            return None;
        }
        let rc = match subject {
            AnswerSubject::Instance(i) => self.rc_evidence(pass.setup, i),
            AnswerSubject::Package { .. } => RcEvidence::Reported,
            _ => return None,
        };
        if self.scope(pass, e, entry, scope_instance(subject)).tri != Tri::True {
            return None;
        }
        self.positive_first(pass, advisory, e, p, subject, rc)
    }

    fn present_draft(
        &self,
        pass: &Pass,
        advisory: &Advisory,
        e: usize,
        entry: &AffectedEntry,
        p: &Product,
        item: &Located,
        presence: &ProductPresence,
    ) -> Draft {
        let scope = self.scope(pass, e, entry, scope_instance(&item.subject));
        let base = |outcome| {
            let mut d = Draft::new(e, Some(&p.id), item.subject.clone(), outcome);
            d.reported = match &item.version {
                Observed::Seen(v) => Some(v.clone()),
                Observed::Unknown(_) => None,
            };
            d.shown = shown_version(item, &p.scheme);
            d.decided_by = item.sources.clone();
            d.rc = item.rc;
            d
        };
        match scope.tri {
            // R4: a scope proved not to apply is evaluated anyway.
            Tri::False if !self.is(Mutant::R4) => {
                let mut d = base(EntryOutcome::ScopeExcluded);
                d.decided_by = if self.is(Mutant::R46) {
                    scope.witnesses.clone()
                } else {
                    merged(&[&scope.witnesses, &presence.covered_by])
                };
                d.support = item.present_by.clone();
                return d;
            }
            Tri::Unknown => return base(EntryOutcome::ScopeUnknown { model: scope.model }),
            Tri::False | Tri::True => {}
        }
        if let Some(via) = &item.via {
            let component = item
                .subject
                .product()
                .cloned()
                .unwrap_or_else(|| p.id.clone());
            let outcome = match via {
                Component::Fork { upstream } => EntryOutcome::ForkUnmapped {
                    fork: component.clone(),
                    upstream: upstream.clone(),
                },
                Component::Bundle { bundled } => EntryOutcome::BundleUnmapped {
                    bundle: component.clone(),
                    bundled: bundled.clone(),
                },
            };
            let mut d = base(outcome);
            d.shown_component = pass.products.get(&component).and_then(|c| {
                let own = Located {
                    via: None,
                    ..item.clone()
                };
                shown_version(&own, &c.scheme)
            });
            return d;
        }
        if matches!(p.scheme, SchemeChoice::NotImplemented(_)) {
            return base(EntryOutcome::SchemeNotImplemented);
        }
        // R39: no positive-first arm.
        if !self.is(Mutant::R39)
            && let Some(mut flag) =
                self.positive_first(pass, advisory, e, p, &item.subject, item.rc)
        {
            flag.shown = shown_version(item, &p.scheme);
            return flag;
        }
        // R35: no conflict arm.
        if !self.is(Mutant::R35)
            && let Observed::Unknown(u) = &item.version
            && u.reason.records_disagreement()
        {
            return base(EntryOutcome::Uncorroborated(
                UncorroboratedReason::SourcesDisagree,
            ));
        }
        let installed = match &item.version {
            Observed::Seen(v) => Some(v.as_str()),
            Observed::Unknown(_) => None,
        };
        let Some(evidence) = self.evaluate(p, item.rc, advisory, e, installed) else {
            return base(EntryOutcome::SchemeNotImplemented);
        };
        match (evidence, &item.clears) {
            (VersionEvidence::OutOfRange, Err(r)) => base(EntryOutcome::Uncorroborated(*r)),
            (VersionEvidence::OutOfRange, Ok(w)) => {
                let mut d = base(EntryOutcome::Version(VersionEvidence::OutOfRange));
                // R40: the coverage witnesses left out.
                d.decided_by = if self.is(Mutant::R40) {
                    w.clone()
                } else {
                    merged(&[w, &presence.covered_by])
                };
                // R43: the scope facts left out of `support`.
                d.support = if self.is(Mutant::R43) {
                    item.present_by.clone()
                } else {
                    merged(&[&item.present_by, &scope.support])
                };
                d
            }
            (other, _) => base(EntryOutcome::Version(other)),
        }
    }

    /// `evaluate`, with R11 and R12.
    fn evaluate(
        &self,
        p: &Product,
        rc: RcEvidence,
        advisory: &Advisory,
        e: usize,
        installed: Option<&str>,
    ) -> Option<VersionEvidence> {
        match (&p.scheme, self.mutant) {
            (SchemeChoice::Channel(_), Some(Mutant::R11)) => {
                Some(evaluate_entry(&GoTag, advisory, e, installed))
            }
            (SchemeChoice::Pep440, Some(Mutant::R12)) => {
                Some(evaluate_entry(&SemVer, advisory, e, installed))
            }
            (scheme, _) => evaluate(scheme, rc, advisory, e, installed),
        }
    }

    // -------------------------------------------------------- scope

    /// An entry's scope for an item: R67 reads an `External` entry whose
    /// `database_specific` was unreadable as unknown; R62 reads a corpus
    /// record's scope from the file's entry, unknown where the file's could not
    /// be read.
    fn scope(
        &self,
        pass: &Pass,
        e: usize,
        entry: &AffectedEntry,
        instance: Option<&InstanceRef>,
    ) -> ScopeRead {
        let file = pass.record.advisory();
        match pass.record.source {
            Source::External if self.is(Mutant::R67) && entry_extensions_unread(file, e) => {
                unknown_scope()
            }
            Source::GuardDogCorpus if self.is(Mutant::R62) => {
                if entry_extensions_unread(file, e) || scope_field_unread(file, e) {
                    unknown_scope()
                } else {
                    self.read_scope(pass.setup, file.affected.get(e).unwrap_or(entry), instance)
                }
            }
            _ => self.read_scope(pass.setup, entry, instance),
        }
    }

    fn word_size(
        &self,
        setup: &Setup,
        flag: gd_core::WordSize,
    ) -> (Tri, Vec<DecidingFact>, Vec<DecidingFact>) {
        let seen = host_word_sizes(setup, flag);
        if !seen.is_empty() {
            return (Tri::True, Vec::new(), seen);
        }
        let other = match flag {
            gd_core::WordSize::Bits32 => gd_core::WordSize::Bits64,
            gd_core::WordSize::Bits64 => gd_core::WordSize::Bits32,
        };
        match self.witnesses(
            ClearingClaim::WordSize,
            setup,
            |f| f.subject == Subject::Host,
            |_| true,
            |f| match &f.claim {
                Claim::Host { arch, .. } => Some(reading(arch)),
                _ => None,
            },
            |a| a.word_size() == Some(other),
            |a, b| a.word_size().is_some() && a.word_size() == b.word_size(),
            &Subject::Host,
        ) {
            Ok(w) => (Tri::False, w, Vec::new()),
            Err(_) => (Tri::Unknown, Vec::new(), Vec::new()),
        }
    }

    fn fat32(
        &self,
        setup: &Setup,
        instance: Option<&InstanceRef>,
    ) -> (Tri, Vec<DecidingFact>, Vec<DecidingFact>) {
        let seen = facts_where(setup, ClearingClaim::BlockStorage, |f| {
            matches!(&f.claim, Claim::BlockStorage(Observed::Seen(FsKind::Fat32)))
        });
        if !seen.is_empty() {
            return (Tri::True, Vec::new(), seen);
        }
        let subject = instance.map_or(Subject::Setup, |i| Subject::Service(i.clone()));
        let bound = |f: &Fact| f.subject == Subject::Setup || f.subject == subject;
        match self.witnesses(
            ClearingClaim::BlockStorage,
            setup,
            bound,
            |_| true,
            |f| match &f.claim {
                Claim::BlockStorage(kind) => Some(reading(kind)),
                _ => None,
            },
            // R20: an unrecognised file system reads as not FAT32.
            |k| {
                if self.is(Mutant::R20) {
                    !matches!(k, FsKind::Fat32)
                } else {
                    !matches!(k, FsKind::Fat32 | FsKind::Other(_))
                }
            },
            fs_agree,
            &subject,
        ) {
            Ok(w) => (Tri::False, w, Vec::new()),
            Err(_) => (Tri::Unknown, Vec::new(), Vec::new()),
        }
    }

    fn read_scope(
        &self,
        setup: &Setup,
        entry: &AffectedEntry,
        instance: Option<&InstanceRef>,
    ) -> ScopeRead {
        // expose_untrusted: exact match against reviewed literals.
        let platform = entry
            .scope
            .platform
            .as_ref()
            .map(|t| t.expose_untrusted().as_str());
        let (tri, witnesses, support) = match platform {
            None => (Tri::True, Vec::new(), Vec::new()),
            Some(SCOPE_64) => self.word_size(setup, gd_core::WordSize::Bits64),
            Some(SCOPE_32_OR_FAT32) => {
                let (w, ww, ws) = self.word_size(setup, gd_core::WordSize::Bits32);
                let (f, fw, fs) = self.fat32(setup, instance);
                let tri = w.or(f);
                let witnesses = if tri == Tri::False {
                    merged(&[&ww, &fw])
                } else {
                    Vec::new()
                };
                let support = match (w, f) {
                    (Tri::True, Tri::True) => merged(&[&ws, &fs]),
                    (Tri::True, _) => ws,
                    (_, Tri::True) => fs,
                    _ => Vec::new(),
                };
                (tri, witnesses, support)
            }
            Some(_) => (Tri::Unknown, Vec::new(), Vec::new()),
        };
        let model = entry.scope.model.is_some();
        let tri = tri.and(if model { Tri::Unknown } else { Tri::True });
        ScopeRead {
            tri,
            model,
            witnesses: if tri == Tri::False {
                witnesses
            } else {
                Vec::new()
            },
            support: if tri == Tri::True {
                support
            } else {
                Vec::new()
            },
        }
    }

    // -------------------------------------------------------- the fold

    /// `combine_entries`, with the fold-level mutants.
    fn fold(&self, answers: &[EntryAnswer]) -> PairVersion {
        let kept: Vec<&EntryAnswer> = answers.iter().filter(|a| self.keeps(a, answers)).collect();
        if kept.is_empty() {
            return PairVersion::Unknown;
        }
        let folds: Vec<Fold> = kept.iter().map(|a| self.fold_one(&a.outcome)).collect();
        let any = |f: Fold| folds.contains(&f);
        if self.is(Mutant::R7) && any(Fold::Out) {
            PairVersion::OutOfRange
        } else if any(Fold::In) {
            PairVersion::InRange
        } else if any(Fold::Unknown) {
            PairVersion::Unknown
        } else if any(Fold::Out) {
            PairVersion::OutOfRange
        } else {
            PairVersion::NotApplicable
        }
    }

    /// R6 folds entry 0 only; R17 drops a present answer beside its product's
    /// unknown presence; R22 drops a bundle answer when the bundled product
    /// runs on its own.
    fn keeps(&self, a: &EntryAnswer, all: &[EntryAnswer]) -> bool {
        match self.mutant {
            Some(Mutant::R6) => a.entry == 0,
            Some(Mutant::R17) => {
                let present_item = matches!(
                    a.subject,
                    AnswerSubject::Instance(_)
                        | AnswerSubject::Package { .. }
                        | AnswerSubject::Platform(_)
                ) && !matches!(a.outcome, EntryOutcome::PresenceUnknown(_));
                !(present_item
                    && all.iter().any(|b| {
                        b.product == a.product
                            && matches!(b.outcome, EntryOutcome::PresenceUnknown(_))
                    }))
            }
            Some(Mutant::R22) => match &a.outcome {
                EntryOutcome::BundleUnmapped { bundled, .. } => !all.iter().any(|b| {
                    matches!(&b.subject, AnswerSubject::Instance(i) if &i.catalog == bundled)
                        && !matches!(b.outcome, EntryOutcome::PresenceUnknown(_))
                }),
                _ => true,
            },
            _ => true,
        }
    }

    /// `fold_of`, with the outcomes R1, R2, R3, R5, R8, R9, R13 and R21 read otherwise.
    fn fold_one(&self, outcome: &EntryOutcome) -> Fold {
        match (self.mutant, outcome) {
            (Some(Mutant::R1), EntryOutcome::PresenceUnknown(_))
            | (Some(Mutant::R2), EntryOutcome::PresenceUnknown(PresenceGap::Unidentified))
            | (Some(Mutant::R5), EntryOutcome::ScopeUnknown { .. })
            | (Some(Mutant::R8), EntryOutcome::ForkUnmapped { .. })
            | (Some(Mutant::R9), EntryOutcome::BundleUnmapped { .. })
            | (Some(Mutant::R21), EntryOutcome::RecordUncertain) => Fold::NotApplicable,
            (Some(Mutant::R3), EntryOutcome::Version(VersionEvidence::Unknown { .. }))
            | (Some(Mutant::R13), EntryOutcome::Uncorroborated(_)) => Fold::Out,
            _ => fold_of(outcome),
        }
    }

    // -------------------------------------------------------- fixes

    /// `fix_for_subject`, copied, as an [`Advice`]: F1 takes the first in-range
    /// answer's own fix; F3 drops the guard at its one exit; F4 filters by any
    /// version; F5 checks only the subject's own product's entries; F6 lets a
    /// version the scheme can't read count as one Guard Dog may act on.
    fn fix(
        &self,
        setup: &Setup,
        products: &Products,
        record: &Record,
        subject: &AnswerSubject,
    ) -> Advice {
        let all = self.answers(setup, products, record);
        let answers: Vec<&EntryAnswer> = all
            .iter()
            .filter(|a| &a.subject == subject && !a.from_file())
            .collect();
        if self.is(Mutant::F1) {
            return first_in_fix(&answers);
        }
        if answers.is_empty() {
            return Advice::Other(FixAdvice::NoneNamed);
        }
        let Some(product) = subject.product().and_then(|id| products.get(id)) else {
            return Advice::Other(FixAdvice::NoneNamed);
        };
        let scheme = &product.scheme;
        let advisory = record.evaluated();
        let presence = self.presence(setup, products, &product.id);
        let located = located_for(&presence, subject);
        let rc = located.map_or(RcEvidence::Reported, Located::rc);
        let hit = answers
            .iter()
            .find(|a| fold_of(&a.outcome) == Fold::In)
            .and_then(|a| a.reported.clone());
        let witnessed = located.and_then(|l| match (&l.clears, &l.version) {
            (Ok(_), Observed::Seen(v)) => Some(v.clone()),
            _ => None,
        });
        let (installed, acted_on) = match (hit, witnessed) {
            (Some(v), _) | (None, Some(v)) => (Some(v), true),
            (None, None) => (
                answers.iter().find_map(|a| a.reported.clone()),
                self.is(Mutant::F4),
            ),
        };
        let Some(installed) = installed else {
            return Advice::Other(FixAdvice::NoneNamed);
        };
        let maps_to_product = |entry: &AffectedEntry| {
            entry
                .package
                .key
                .as_ref()
                .is_ok_and(|k| products.for_package(k).iter().any(|p| p.id == product.id))
        };
        let own: Vec<&AffectedEntry> = advisory
            .affected
            .iter()
            .filter(|e| maps_to_product(e))
            .collect();
        let floor = acted_on.then_some(installed.as_str());
        let (candidates, floored) =
            in_scheme!(scheme, rc, candidate_list(&own, floor)).unwrap_or_default();
        // F6: a version the scheme can't read still counts as acted on.
        let filtered = if self.is(Mutant::F6) {
            acted_on
        } else {
            floored
        };
        let owners = [&product.id];
        let wrap = |texts: &[String]| -> Vec<FixVersion> {
            texts
                .iter()
                .map(|t| fix::sendable_fix(record, products, &owners, scheme, t))
                .collect()
        };
        if candidates.is_empty() {
            let hits: Vec<(&AffectedEntry, Place, &str)> = answers
                .iter()
                .filter_map(|a| match (&a.outcome, &a.reported) {
                    (EntryOutcome::Version(VersionEvidence::InRange(at)), Some(v)) => advisory
                        .affected
                        .get(a.entry)
                        .map(|e| (e, at.place, v.as_str())),
                    _ => None,
                })
                .collect();
            return match in_scheme!(scheme, rc, smallest_last_affected(&hits)).flatten() {
                Some(text) => Advice::Other(FixAdvice::LastAffected(fix::sendable_fix(
                    record, products, &owners, scheme, &text,
                ))),
                None => Advice::Other(FixAdvice::NoneNamed),
            };
        }
        let through_component = answers.iter().any(|a| {
            matches!(
                a.outcome,
                EntryOutcome::ForkUnmapped { .. } | EntryOutcome::BundleUnmapped { .. }
            )
        });
        if through_component || !filtered {
            return Advice::Other(FixAdvice::NoneVerified(wrap(&candidates)));
        }
        let mut checked: Vec<usize> = advisory
            .affected
            .iter()
            .enumerate()
            .filter(|(_, e)| maps_to_product(e))
            .map(|(i, _)| i)
            .collect();
        if !self.is(Mutant::F5) {
            checked.extend(answers.iter().map(|a| a.entry));
        }
        checked.sort_unstable();
        checked.dedup();
        let instance = scope_instance(subject);
        for text in &candidates {
            let verified = checked.iter().all(|&e| {
                let Some(entry) = advisory.affected.get(e) else {
                    return false;
                };
                if self.read_scope(setup, entry, instance).tri == Tri::False {
                    return true;
                }
                maps_to_product(entry)
                    && self.evaluate(product, RcEvidence::Reported, advisory, e, Some(text))
                        == Some(VersionEvidence::OutOfRange)
            });
            if verified {
                if !self.is(Mutant::F3)
                    && (self.record_uncertain(record, products)
                        || required_condition_damaged(record))
                {
                    return Advice::Other(FixAdvice::NoneVerified(wrap(&candidates)));
                }
                return Advice::FixedIn(fix::sendable_fix(record, products, &owners, scheme, text));
            }
        }
        Advice::Other(FixAdvice::NoneVerified(wrap(&candidates)))
    }

    /// `entry_fix`, with R34: an unknown answer's named fixes read with the
    /// channel scheme's bare SemVer boundary reader, not the dual check's.
    fn entry_fix(
        &self,
        ctx: &Ctx,
        entry: &AffectedEntry,
        product: Option<&CatalogId>,
        outcome: &EntryOutcome,
        reported: Option<&PlainVersion>,
        rc: RcEvidence,
    ) -> EntryFix {
        let channel = product
            .and_then(|id| ctx.products.get(id))
            .and_then(|p| match p.scheme {
                SchemeChoice::Channel(c) => Some((p, c)),
                _ => None,
            });
        let Some((p, c)) = channel.filter(|_| self.is(Mutant::R34)) else {
            return fix::entry_fix(ctx, entry, product, outcome, reported, rc);
        };
        if fold_of(outcome) != Fold::Unknown {
            return fix::entry_fix(ctx, entry, product, outcome, reported, rc);
        }
        let bare = ChannelScheme::new(c);
        let mut named: Vec<String> = Vec::new();
        for range in &entry.ranges {
            for event in &range.events {
                let Event::Fixed(raw) = event else { continue };
                // expose_untrusted: read by a version reader, as in fix.rs.
                let text = raw.expose_untrusted().trim_ascii();
                if PlainVersion::parse(text).is_ok()
                    && bare.parse_semver_boundary(text).is_ok()
                    && !named.iter().any(|n| n == text)
                {
                    named.push(text.to_string());
                }
            }
        }
        let owners: Vec<&CatalogId> = match &entry.package.key {
            Ok(key) => ctx
                .products
                .for_package(key)
                .into_iter()
                .map(|q| &q.id)
                .collect(),
            Err(_) => Vec::new(),
        };
        if named.is_empty() {
            EntryFix::NoneNamed
        } else {
            EntryFix::NamedFixes(
                named
                    .iter()
                    .map(|t| fix::sendable_fix(ctx.record, ctx.products, &owners, &p.scheme, t))
                    .collect(),
            )
        }
    }
}
