//! Fix advice (design R7, section 4.3 "Fix advice" and `fix_for_subject`): what
//! an advisory names as the fix, read with the evaluator's own boundary reader,
//! and the one place a fix is verified. A [`VerifiedFix`] has a private field
//! that only this module sets.

use std::sync::OnceLock;

use gd_core::{CatalogId, Observed, PlainVersion, Untrusted};

use super::{
    AnswerSubject, Ctx, EntryAnswer, EntryFix, EntryOutcome, FixAdvice, FixVersion, Fold, Products,
    Record, SchemeChoice, Setup, Tri, display_shaped, evaluate, fold_of, located_for, read_scope,
    record_uncertain, scope_instance, version_answers,
};
use crate::osv::{AffectedEntry, Event, RangeKind, Source};
use crate::package::PackageKey;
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

/// For an in-range answer at `place`: the smallest fixed boundary above the
/// installed version (`true`), else the smallest last-affected at or above it.
fn next_boundary<S: VersionScheme + ?Sized>(
    scheme: &S,
    read: Read<S::Version>,
    entry: &AffectedEntry,
    place: Place,
    installed: &str,
) -> Option<(bool, String)> {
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
        return Some((true, text));
    }
    boundaries(read, entry, range, last_affected_event)
        .into_iter()
        .filter(|(_, v)| *v >= low)
        .min_by(|a, b| a.1.cmp(&b.1))
        .map(|(text, _)| (false, text))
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

/// Every `Fixed` or `LastAffected` boundary of the 23 reviewed records' reviewed
/// entries, with the entry's package, read through the intake's own reader.
fn reviewed_releases() -> &'static [(PackageKey, String)] {
    static RELEASES: OnceLock<Vec<(PackageKey, String)>> = OnceLock::new();
    RELEASES.get_or_init(|| {
        let mut out = Vec::new();
        for (stem, _) in crate::corpus::FILES {
            let Ok(entries) = pins::reviewed_entries(&pins::reviewed_rows(stem)) else {
                continue;
            };
            for entry in entries {
                let Ok(key) = entry.package.key else { continue };
                for range in &entry.ranges {
                    for event in &range.events {
                        if let Event::Fixed(v) | Event::LastAffected(v) = event {
                            // expose_untrusted: reviewed corpus text, compared byte for byte.
                            out.push((key.clone(), v.expose_untrusted().trim_ascii().to_string()));
                        }
                    }
                }
            }
        }
        out
    })
}

/// The one wrap that turns an accepted boundary into a [`FixVersion`]:
/// `Release` only when it is display-shaped and reviewed text (a corpus
/// record's own rows, or, for an `External` record, a boundary a reviewed
/// record names for one of `owners`); otherwise `SeeAdvisory`.
pub(crate) fn sendable_fix(
    record: &Record,
    products: &Products,
    owners: &[&CatalogId],
    scheme: &SchemeChoice,
    text: &str,
) -> FixVersion {
    let Ok(v) = PlainVersion::parse(text) else {
        return FixVersion::SeeAdvisory;
    };
    if !display_shaped(&v, scheme) {
        return FixVersion::SeeAdvisory;
    }
    let reviewed = record.source() == Source::GuardDogCorpus
        || reviewed_releases().iter().any(|(key, t)| {
            t == text
                && products
                    .for_package(key)
                    .iter()
                    .any(|p| owners.contains(&&p.id))
        });
    if reviewed {
        FixVersion::Release(v)
    } else {
        FixVersion::SeeAdvisory
    }
}

fn entry_owners<'a>(products: &'a Products, entry: &AffectedEntry) -> Vec<&'a CatalogId> {
    match &entry.package.key {
        Ok(key) => products
            .for_package(key)
            .into_iter()
            .map(|p| &p.id)
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// One answer's own fix candidate: from that entry alone, never "fixed in".
pub(crate) fn entry_fix(
    ctx: &Ctx,
    entry: &AffectedEntry,
    product: Option<&CatalogId>,
    outcome: &EntryOutcome,
    reported: Option<&PlainVersion>,
    rc: RcEvidence,
) -> EntryFix {
    let Some(p) = product.and_then(|id| ctx.products.get(id)) else {
        return EntryFix::NoneNamed;
    };
    let owners = entry_owners(ctx.products, entry);
    let wrap = |text: &str| sendable_fix(ctx.record, ctx.products, &owners, &p.scheme, text);
    match (fold_of(outcome), outcome) {
        (Fold::In, EntryOutcome::Version(VersionEvidence::InRange(at))) => {
            let Some(installed) = reported else {
                return EntryFix::NoneNamed;
            };
            match in_scheme!(
                &p.scheme,
                rc,
                next_boundary(entry, at.place, installed.as_str())
            )
            .flatten()
            {
                Some((true, text)) => EntryFix::NextFixedBoundary(wrap(&text)),
                Some((false, text)) => EntryFix::LastAffected(wrap(&text)),
                None => EntryFix::NoneNamed,
            }
        }
        (Fold::Unknown, _) => {
            let named = in_scheme!(&p.scheme, rc, named_fixes(entry)).unwrap_or_default();
            if named.is_empty() {
                EntryFix::NoneNamed
            } else {
                EntryFix::NamedFixes(named.iter().map(|t| wrap(t)).collect())
            }
        }
        _ => EntryFix::NoneNamed,
    }
}

/// What a finding may call "the fix" for one subject: a candidate is verified
/// only when, for every entry that maps to the subject's product or answers for
/// the subject, the entry's scope is False for the subject or the candidate is
/// out of range there. Computes the subject's answers itself; a subject the
/// setup has no answer for gives `NoneNamed`.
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
    let (candidates, filtered) =
        in_scheme!(scheme, rc, candidate_list(&own, floor)).unwrap_or_default();
    let owners = [&product.id];
    let wrap = |texts: &[String]| -> Vec<FixVersion> {
        texts
            .iter()
            .map(|t| sendable_fix(record, products, &owners, scheme, t))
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
            Some(text) => {
                FixAdvice::LastAffected(sendable_fix(record, products, &owners, scheme, &text))
            }
            None => FixAdvice::NoneNamed,
        };
    }
    let through_component = answers.iter().any(|a| {
        matches!(
            a.outcome,
            EntryOutcome::ForkUnmapped { .. } | EntryOutcome::BundleUnmapped { .. }
        )
    });
    if through_component || !filtered {
        return FixAdvice::NoneVerified(wrap(&candidates));
    }

    // Every entry that maps to the product, and every entry among the answers.
    let mut checked: Vec<usize> = advisory
        .affected
        .iter()
        .enumerate()
        .filter(|(_, e)| maps_to_product(e))
        .map(|(i, _)| i)
        .chain(answers.iter().map(EntryAnswer::entry))
        .collect();
    checked.sort_unstable();
    checked.dedup();
    let instance = scope_instance(subject);
    for text in &candidates {
        let verified = checked.iter().all(|&e| {
            let Some(entry) = advisory.affected.get(e) else {
                return false;
            };
            // A scope witnessed False for this subject sets the entry aside first.
            if read_scope(setup, entry, instance).tri == Tri::False {
                return true;
            }
            maps_to_product(entry)
                && evaluate(scheme, RcEvidence::Reported, advisory, e, Some(text))
                    == Some(VersionEvidence::OutOfRange)
        });
        if verified {
            let advice = FixAdvice::FixedIn(VerifiedFix {
                version: sendable_fix(record, products, &owners, scheme, text),
            });
            return uncertain_fix(record, products, wrap(&candidates), advice);
        }
    }
    FixAdvice::NoneVerified(wrap(&candidates))
}

/// The one exit of a verified fix: a record that is uncertain as a whole never
/// gets one; its candidates come back unverified, every one.
fn uncertain_fix(
    record: &Record,
    products: &Products,
    candidates: Vec<FixVersion>,
    advice: FixAdvice,
) -> FixAdvice {
    match advice {
        FixAdvice::FixedIn(_) if record_uncertain(record, products) => {
            FixAdvice::NoneVerified(candidates)
        }
        other => other,
    }
}
