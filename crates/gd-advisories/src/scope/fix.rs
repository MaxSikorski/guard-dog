//! Fix advice (design R7, section 4.3 "Fix advice" and `fix_for_subject`): what
//! an advisory names as the fix, read with the evaluator's own boundary reader,
//! and the one place a fix is verified. A [`VerifiedFix`] has a private field
//! that only this module sets.

use std::sync::OnceLock;

use gd_core::{CatalogId, InstanceRef, Observed, PlainVersion, Untrusted};

use super::{
    AnswerSubject, Ctx, EntryAnswer, EntryFix, EntryOutcome, FixAdvice, FixVersion, Fold, Product,
    Products, Record, SchemeChoice, Setup, Tri, display_shaped, evaluate, fold_of, located_for,
    read_scope, required_condition_damaged, scope_instance, version_answers,
};
use crate::osv::{Advisory, AffectedEntry, Event, RangeKind, Source};
use crate::pins;
use crate::range::{Place, VersionEvidence, event_boundary};
use crate::version::{
    BitcoinCore, Calver, Candidate, ChannelScheme, GitDescribe, GoTag, Pep440, RcEvidence,
    VersionError, VersionScheme, channel_event_boundary,
};

/// A fix that passed [`fix_for_subject`]'s verification against every entry
/// that applies to the subject. Built only here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedFix {
    version: FixVersion,
}

impl VerifiedFix {
    /// The fixed version, safe to show.
    pub fn version(&self) -> &FixVersion {
        &self.version
    }
}

/// The evaluator's own boundary reader for one scheme.
type Read<'a, V> = &'a dyn Fn(&RangeKind, &str) -> Result<V, VersionError>;

/// Runs `$f(scheme, reader, args...)` with the scheme `$choice` names and its
/// evaluator's own boundary reader (the dual check's for a channel product);
/// `None` for a scheme with no implemented order.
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

/// The boundaries of the wanted events of `entry` (one range, or all) that the
/// evaluator's own reader accepts, as (text, version), in record order.
fn boundaries<V>(
    read: Read<V>,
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
            // expose_untrusted: validated by the evaluator's own reader for the
            // range kind and PlainVersion::parse before it is compared; shown
            // only through display_shaped (binding rule 7).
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

/// The installed value's lowest possible version.
fn low<S: VersionScheme + ?Sized>(scheme: &S, installed: &str) -> Option<S::Version> {
    match scheme.candidate(installed).ok()? {
        Candidate::Exact(v) => Some(v),
        Candidate::Between { low, .. } => Some(low),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Boundary {
    Fixed,
    LastAffected,
}

/// For an in-range answer at `place`: the smallest fixed boundary above the
/// installed version, else the smallest last-affected at or above it.
fn next_boundary<S: VersionScheme + ?Sized>(
    scheme: &S,
    read: Read<S::Version>,
    entry: &AffectedEntry,
    place: Place,
    installed: &str,
) -> Option<(Boundary, String)> {
    let low = low(scheme, installed)?;
    let range = match place {
        Place::Range { range, .. } => Some(range),
        Place::Listed { .. } | Place::Entry => None,
    };
    let fixed = boundaries(read, entry, range, fixed_event);
    if let Some((text, _)) = fixed
        .into_iter()
        .filter(|(_, v)| *v > low)
        .min_by(|a, b| a.1.cmp(&b.1))
    {
        return Some((Boundary::Fixed, text));
    }
    boundaries(read, entry, range, last_affected_event)
        .into_iter()
        .filter(|(_, v)| *v >= low)
        .min_by(|a, b| a.1.cmp(&b.1))
        .map(|(text, _)| (Boundary::LastAffected, text))
}

/// Every fixed boundary of `entry`, record order, deduplicated by text.
fn named_fixes<S: VersionScheme + ?Sized>(
    _scheme: &S,
    read: Read<S::Version>,
    entry: &AffectedEntry,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (text, _) in boundaries(read, entry, None, fixed_event) {
        if !out.contains(&text) {
            out.push(text);
        }
    }
    out
}

/// Every fixed boundary of `entries`, ascending, deduplicated: only those above
/// the installed value's lowest version when `installed` is given and the
/// scheme reads it. The flag says whether that floor filtered them; it is the
/// one test of "a version Guard Dog may act on", so an installed value the
/// scheme can't read never filters and never lets a fix be verified.
fn candidate_list<S: VersionScheme + ?Sized>(
    scheme: &S,
    read: Read<S::Version>,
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

/// The smallest last-affected boundary named by the in-range answers, each
/// read at its own entry, place and flagged version.
fn smallest_last_affected<S: VersionScheme + ?Sized>(
    scheme: &S,
    read: Read<S::Version>,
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

/// Keep each reviewed id, scope and complete set of ranges together. An
/// unreadable set of rows must never turn into permission to offer a fix.
fn reviewed_advisories() -> Option<&'static [Advisory]> {
    static REVIEWED: OnceLock<Option<Vec<Advisory>>> = OnceLock::new();
    REVIEWED
        .get_or_init(|| {
            crate::corpus::FILES
                .iter()
                .map(|(stem, _)| Record::reviewed_advisory(stem, &pins::reviewed_rows(stem)))
                .collect()
        })
        .as_deref()
}

fn maps_to(product: &Product, entry: &AffectedEntry) -> bool {
    entry
        .package
        .key
        .as_ref()
        .is_ok_and(|key| product.packages.contains(key))
}

/// The same test for the supplied record and its independent reviewed rows.
/// An unknown scope still needs a definite exclusion by version.
fn clears_entry(
    setup: &Setup,
    instance: Option<&InstanceRef>,
    product: &Product,
    advisory: &Advisory,
    index: usize,
    text: &str,
) -> bool {
    let Some(entry) = advisory.affected.get(index) else {
        return false;
    };
    read_scope(setup, entry, instance).tri == Tri::False
        || (maps_to(product, entry)
            && evaluate(
                &product.scheme,
                RcEvidence::Reported,
                advisory,
                index,
                Some(text),
            ) == Some(VersionEvidence::OutOfRange))
}

/// One rule for entry answers, unverified lists and verified releases.
/// Hidden text stays hidden. A contradictory release is withheld altogether,
/// even when the caller did not supply the reviewed copy alongside it.
pub(super) fn sendable_fix(
    record: &Record,
    setup: &Setup,
    instance: Option<&InstanceRef>,
    product: &Product,
    role: Boundary,
    text: &str,
) -> Option<FixVersion> {
    let v = PlainVersion::parse(text).ok()?;
    if !display_shaped(&v, &product.scheme) {
        return Some(FixVersion::SeeAdvisory);
    }
    if record.source() == Source::GuardDogCorpus {
        return Some(FixVersion::Release(v));
    }
    let mut reviewed = false;
    let mut other_role = false;
    for advisory in reviewed_advisories()? {
        for (index, entry) in advisory.affected.iter().enumerate() {
            if !maps_to(product, entry) {
                continue;
            }
            if role == Boundary::Fixed
                && advisory.id == record.advisory().id
                && !clears_entry(setup, instance, product, advisory, index, text)
            {
                return None;
            }
            for event in entry.ranges.iter().flat_map(|r| &r.events) {
                let (kind, raw) = match event {
                    Event::Fixed(t) => (Boundary::Fixed, t),
                    Event::LastAffected(t) => (Boundary::LastAffected, t),
                    _ => continue,
                };
                // expose_untrusted: compare only against a reviewed boundary.
                if raw.expose_untrusted().trim_ascii() == text {
                    reviewed |= role == kind;
                    other_role |= role != kind;
                }
            }
        }
    }
    if reviewed {
        Some(FixVersion::Release(v))
    } else if other_role {
        None
    } else {
        Some(FixVersion::SeeAdvisory)
    }
}

/// One answer's own fix candidate: from that entry alone, never "fixed in".
pub(crate) fn entry_fix(
    ctx: &Ctx,
    entry: &AffectedEntry,
    product: Option<&CatalogId>,
    instance: Option<&InstanceRef>,
    outcome: &EntryOutcome,
    reported: Option<&PlainVersion>,
    rc: RcEvidence,
) -> EntryFix {
    let Some(p) = product.and_then(|id| ctx.products.get(id)) else {
        return EntryFix::NoneNamed;
    };
    let wrap = |role, text: &str| sendable_fix(ctx.record, ctx.setup, instance, p, role, text);
    match (fold_of(outcome), outcome) {
        (Fold::In, EntryOutcome::Version(VersionEvidence::InRange(at))) => {
            let Some(installed) = reported else {
                return EntryFix::NoneNamed;
            };
            let boundary = in_scheme!(
                &p.scheme,
                rc,
                next_boundary(entry, at.place, installed.as_str())
            )
            .flatten()
            .and_then(|(role, text)| wrap(role, &text).map(|v| (role, v)));
            match boundary {
                Some((Boundary::Fixed, v)) => EntryFix::NextFixedBoundary(v),
                Some((Boundary::LastAffected, v)) => EntryFix::LastAffected(v),
                None => EntryFix::NoneNamed,
            }
        }
        (Fold::Unknown, _) => {
            let named = in_scheme!(&p.scheme, rc, named_fixes(entry)).unwrap_or_default();
            let named: Vec<_> = named
                .iter()
                .filter_map(|t| wrap(Boundary::Fixed, t))
                .collect();
            if named.is_empty() {
                EntryFix::NoneNamed
            } else {
                EntryFix::NamedFixes(named)
            }
        }
        _ => EntryFix::NoneNamed,
    }
}

/// What a finding may call "the fix" for one subject: a candidate is verified
/// only when, for every entry that maps to the subject's product or answers for
/// the subject, the entry's scope is False for the subject or the candidate is
/// out of range there. External releases must also clear the reviewed entries
/// for the same id and product. Record uncertainty or damage to a required
/// condition leaves the candidates unverified. A subject with no answer or
/// only contradictory candidates gives `NoneNamed`.
pub fn fix_for_subject(
    setup: &Setup,
    products: &Products,
    record: &Record,
    subject: &AnswerSubject,
) -> FixAdvice {
    let answers: Vec<EntryAnswer> = version_answers(setup, products, record)
        .into_iter()
        .filter(|a| &a.subject == subject && !a.from_file())
        .collect();
    if answers.is_empty() {
        return FixAdvice::NoneNamed;
    }
    let Some(product) = subject.product().and_then(|id| products.get(id)) else {
        return FixAdvice::NoneNamed;
    };
    let scheme = &product.scheme;
    let advisory = record.evaluated();
    let ctx = Ctx::new(setup, products, record);
    let presence = ctx.presence(&product.id);
    let located = located_for(&presence, subject);
    let rc = located.map_or(RcEvidence::Reported, super::Located::rc);

    // Only a version Guard Dog may act on filters the candidates: an in-range
    // answer's flagged version, or a witnessed located version, and only when
    // the product's scheme reads it (`candidate_list` says whether it did).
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
        (None, None) => (answers.iter().find_map(|a| a.reported.clone()), false),
    };
    let Some(installed) = installed else {
        // Nothing installed there to compare.
        return FixAdvice::NoneNamed;
    };

    let own: Vec<&AffectedEntry> = advisory
        .affected
        .iter()
        .filter(|e| maps_to(product, e))
        .collect();
    let floor = acted_on.then_some(installed.as_str());
    let (candidates, filtered) =
        in_scheme!(scheme, rc, candidate_list(&own, floor)).unwrap_or_default();
    let instance = scope_instance(subject);
    let wrap = |role, text: &str| sendable_fix(record, setup, instance, product, role, text);
    let candidates: Vec<_> = candidates
        .iter()
        .filter_map(|text| wrap(Boundary::Fixed, text).map(|v| (text, v)))
        .collect();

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
        return in_scheme!(scheme, rc, smallest_last_affected(&hits))
            .flatten()
            .and_then(|text| wrap(Boundary::LastAffected, &text))
            .map_or(FixAdvice::NoneNamed, FixAdvice::LastAffected);
    }
    let unverified =
        || FixAdvice::NoneVerified(candidates.iter().map(|(_, v)| v.clone()).collect());
    let through_component = answers.iter().any(|a| {
        matches!(
            a.outcome,
            EntryOutcome::ForkUnmapped { .. } | EntryOutcome::BundleUnmapped { .. }
        )
    });
    if through_component || !filtered {
        return unverified();
    }

    // Every entry that maps to the product, and every entry among the answers.
    let mut checked: Vec<usize> = advisory
        .affected
        .iter()
        .enumerate()
        .filter(|(_, e)| maps_to(product, e))
        .map(|(i, _)| i)
        .chain(answers.iter().map(EntryAnswer::entry))
        .collect();
    checked.sort_unstable();
    checked.dedup();
    for (text, version) in &candidates {
        let verified = checked
            .iter()
            .all(|&e| clears_entry(setup, instance, product, advisory, e, text));
        if verified {
            if ctx.uncertain || required_condition_damaged(record) {
                return unverified();
            }
            return FixAdvice::FixedIn(VerifiedFix {
                version: version.clone(),
            });
        }
    }
    unverified()
}
