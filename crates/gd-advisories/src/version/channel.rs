//! The `semver-beta` channel scheme (design 2.1, section 2, "Channel releases").
//!
//! LND ships `X.Y.Z-beta` and `X.Y.Z-beta.rcN`; Lightning Terminal ships
//! `X.Y.Z-alpha` and `X.Y.Z-alpha.rcN`. Strict SemVer puts `0.20.0-beta.rc1`
//! above `0.20.0-beta`; the products order the other way. This scheme keeps the
//! products' order: `rcN` (numeric) < channel release. A bare `X.Y.Z` is
//! refused by the channel parser. The channel is never erased: it is part of
//! the identity.
//!
//! One scheme object has one order. A channel product's SEMVER and Go ranges are
//! checked in both orders by [`evaluate_channel_entry`].

use std::cmp::Ordering;
use std::fmt;

use crate::MAX_VERSION_BYTES;

use super::num::Num;
use super::semver::{check_length, parse_num};
use super::{GoTag, SemVer, SemVerVersion, VersionError, VersionScheme};
use crate::osv::{Advisory, Range, RangeKind};
use crate::range::{
    Place, UnknownReason, VersionEvidence, evaluate_entry, evaluate_entry_with, event_boundary,
    range_problem, unknown,
};

/// A release channel, as the catalog's `channel` names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Channel {
    /// Lightning Terminal.
    Alpha,
    /// LND.
    Beta,
}

impl Channel {
    /// Reads the catalog's `channel` value.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "alpha" => Some(Self::Alpha),
            "beta" => Some(Self::Beta),
            _ => None,
        }
    }

    /// The catalog name and the version suffix.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Alpha => "alpha",
            Self::Beta => "beta",
        }
    }
}

/// Where a version sits after its numbers. The derived order is the products'
/// order: release candidates, then the channel release.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum StageKind {
    Rc,
    Release,
}

/// A channel version. Order: numeric triple, then release candidate (by
/// number) < channel release.
#[derive(Clone, Debug)]
pub struct ChannelVersion {
    major: Num,
    minor: Num,
    patch: Num,
    kind: StageKind,
    channel: Channel,
    rc: Num,
}

impl ChannelVersion {
    /// The channel this version carries.
    #[must_use]
    pub fn channel(&self) -> Channel {
        self.channel
    }

    fn key(&self) -> (&Num, &Num, &Num, StageKind, &Channel, Option<&Num>) {
        let rc = (self.kind == StageKind::Rc).then_some(&self.rc);
        (
            &self.major,
            &self.minor,
            &self.patch,
            self.kind,
            &self.channel,
            rc,
        )
    }
}

impl fmt::Display for ChannelVersion {
    /// The canonical text; the `-rcN` alias is written `-<channel>.rcN`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        match self.kind {
            StageKind::Release => write!(f, "-{}", self.channel.name()),
            StageKind::Rc => write!(f, "-{}.rc{}", self.channel.name(), self.rc),
        }
    }
}

impl Ord for ChannelVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        self.key().cmp(&other.key())
    }
}
impl PartialOrd for ChannelVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for ChannelVersion {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for ChannelVersion {}

/// The channel scheme for one channel.
#[derive(Clone, Copy, Debug)]
pub struct ChannelScheme {
    channel: Channel,
}

impl ChannelScheme {
    /// The scheme for `channel`.
    #[must_use]
    pub fn new(channel: Channel) -> Self {
        Self { channel }
    }

    /// LND.
    #[must_use]
    pub fn beta() -> Self {
        Self::new(Channel::Beta)
    }

    /// Lightning Terminal.
    #[must_use]
    pub fn alpha() -> Self {
        Self::new(Channel::Alpha)
    }

    /// The channel.
    #[must_use]
    pub fn channel(&self) -> Channel {
        self.channel
    }

    fn read(&self, raw: &str) -> Result<ChannelVersion, VersionError> {
        check_length(raw)?;
        let s = raw.strip_prefix('v').unwrap_or(raw);
        // A bare `X.Y.Z` is refused: the channel is part of the version.
        let (core, rest) = s.split_once('-').ok_or(VersionError::Malformed)?;
        let mut parts = core.split('.');
        let (Some(a), Some(b), Some(c), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(VersionError::Malformed);
        };
        let (major, minor, patch) = (parse_num(a)?, parse_num(b)?, parse_num(c)?);
        let name = self.channel.name();
        let (kind, rc) = match rest {
            r if r == name => (StageKind::Release, Num::zero()),
            r => {
                // `-rcN` is an alias of `-<channel>.rcN`.
                let n = r
                    .strip_prefix("rc")
                    .or_else(|| r.strip_prefix(name).and_then(|t| t.strip_prefix(".rc")))
                    .ok_or(VersionError::Malformed)?;
                let n = parse_num(n)?;
                if n == Num::zero() {
                    return Err(VersionError::Malformed);
                }
                (StageKind::Rc, n)
            }
        };
        let version = ChannelVersion {
            major,
            minor,
            patch,
            kind,
            channel: self.channel,
            rc,
        };
        // The canonical text can be longer than the input (the `-rcN` alias
        // gains the channel name); it must still fit the limit.
        if version.to_string().len() > MAX_VERSION_BYTES {
            return Err(VersionError::TooLong);
        }
        Ok(version)
    }
}

impl VersionScheme for ChannelScheme {
    type Version = ChannelVersion;

    fn parse(&self, raw: &str) -> Result<ChannelVersion, VersionError> {
        self.read(raw)
    }

    /// Identity is the canonical text: the `v` and the `-rcN` alias are the only
    /// normalizations, and the channel is kept.
    fn same_identity(&self, a: &str, b: &str) -> Option<bool> {
        let (a, b) = (self.read(a).ok()?, self.read(b).ok()?);
        Some(a.to_string() == b.to_string())
    }

    /// Channel ranges are SemVer-shaped, but only [`evaluate_channel_entry`] may
    /// answer them, through its own crate-private wrapper: the bare scheme
    /// answers no entry at all (`answers_alone`).
    fn reads_semver_ranges(&self) -> bool {
        false
    }

    /// The same for Go `ECOSYSTEM` ranges: the bare scheme answers no entry at
    /// all (`answers_alone`).
    fn reads_ecosystem_ranges(&self) -> bool {
        false
    }

    fn orders(&self) -> bool {
        true
    }

    fn answers_alone(&self) -> bool {
        false
    }
}

/// The channel scheme as the dual check uses it: the same parser and order, with
/// the SemVer-range declaration switched on. Crate-private, so no caller can
/// answer a `SEMVER` range with one order alone.
struct DualChannel<'a>(&'a ChannelScheme);

impl VersionScheme for DualChannel<'_> {
    type Version = ChannelVersion;

    fn parse(&self, raw: &str) -> Result<ChannelVersion, VersionError> {
        self.0.parse(raw)
    }

    /// A SEMVER range's events are strict SemVer: no `v` prefix, then read in
    /// channel order.
    fn parse_semver_boundary(&self, raw: &str) -> Result<ChannelVersion, VersionError> {
        SemVer.parse(raw)?;
        self.0.parse(raw)
    }

    fn same_identity(&self, a: &str, b: &str) -> Option<bool> {
        self.0.same_identity(a, b)
    }

    fn reads_semver_ranges(&self) -> bool {
        true
    }

    fn reads_ecosystem_ranges(&self) -> bool {
        true
    }

    fn orders(&self) -> bool {
        self.0.orders()
    }

    fn answers_alone(&self) -> bool {
        true
    }
}

/// The one public way to check LND (beta) or Lightning Terminal (alpha) against
/// an advisory entry. It always runs the dual-order check ([`dual_check`]).
/// The channel scheme alone never answers an entry.
#[must_use]
pub fn evaluate_channel_entry(
    channel_scheme: &ChannelScheme,
    advisory: &Advisory,
    entry_index: usize,
    installed: Option<&str>,
) -> VersionEvidence {
    dual_check(channel_scheme, advisory, entry_index, installed)
}

/// The dual-order check for a channel product on `SEMVER` and Go ranges.
///
/// The channel side runs the evaluator with the channel scheme (its own order,
/// `SEMVER` ranges enabled). The literal side runs it in SemVer order, reading:
/// - the installed value and the listed versions with [`GoTag`], the declared
///   `v` adapter for catalog values and Go module versions;
/// - each `SEMVER` range's boundaries with strict [`SemVer`], because OSV
///   `SEMVER` boundaries carry no `v`;
/// - each `ECOSYSTEM` (Go) range's boundaries with [`GoTag`].
///
/// The answers combine as follows:
/// - in range only if both say in range;
/// - out of range only if both say out of range;
/// - both unknown: the more fundamental reason (the evaluator's own order), the
///   channel scheme's on a tie;
/// - exactly one unknown (one parser could not read something): that side's own
///   reason and place. The other side's answer is never used alone;
/// - in range against out of range: `Unknown(SchemeConflict)`, the real
///   disagreement between the two orders.
fn dual_check(
    channel_scheme: &ChannelScheme,
    advisory: &Advisory,
    entry_index: usize,
    installed: Option<&str>,
) -> VersionEvidence {
    let a = evaluate_entry(
        &DualChannel(channel_scheme),
        advisory,
        entry_index,
        installed,
    );
    // Both halves read SEMVER events strictly.
    let b = evaluate_entry_with(
        &GoTag,
        &|k: &RangeKind| -> &dyn VersionScheme<Version = SemVerVersion> {
            if matches!(k, RangeKind::Semver) {
                &SemVer
            } else {
                &GoTag
            }
        },
        advisory,
        entry_index,
        installed,
    );
    combine(entry_index, a, b)
}

/// Reads one event boundary of a channel product's range the way the dual
/// check does: accepted only when both halves accept it, the channel order
/// (with SEMVER events strict) and the literal SemVer half (strict SemVer for
/// `SEMVER`, the Go tag adapter for `ECOSYSTEM`). Fix advice uses this, never the
/// bare `ChannelScheme::parse_semver_boundary`, which takes a leading `v`.
pub(crate) fn channel_event_boundary(
    c: &ChannelScheme,
    kind: &RangeKind,
    raw: &str,
) -> Result<ChannelVersion, VersionError> {
    let version = event_boundary(&DualChannel(c), kind, raw)?;
    match kind {
        RangeKind::Semver => SemVer.parse(raw).map(|_| ())?,
        RangeKind::Ecosystem => GoTag.parse(raw).map(|_| ())?,
        RangeKind::Git | RangeKind::Unsupported(_) => return Err(VersionError::Malformed),
    }
    Ok(version)
}

/// Crate-private: why the dual check can't read `range` of a channel product
/// whatever the installed version, or `None`: the problem of either half (the
/// channel order with `SEMVER` events strict; the literal half, strict SemVer
/// for `SEMVER` and the Go tag adapter otherwise), the more fundamental reason
/// first and the channel half's on a tie, as `combine` keeps an unknown side.
/// The `External` record check uses this, never one half alone.
pub(crate) fn channel_range_problem(
    c: &ChannelScheme,
    range_index: usize,
    range: &Range,
) -> Option<(UnknownReason, Place)> {
    let channel = range_problem(&DualChannel(c), range_index, range);
    let literal = if matches!(range.kind, RangeKind::Semver) {
        range_problem(&SemVer, range_index, range)
    } else {
        range_problem(&GoTag, range_index, range)
    };
    match (channel, literal) {
        (Some(a), Some(b)) => Some(if b.0 < a.0 { b } else { a }),
        (a, b) => a.or(b),
    }
}

/// Combines the channel scheme's answer `a` with the SemVer answer `b`.
fn combine(entry_index: usize, a: VersionEvidence, b: VersionEvidence) -> VersionEvidence {
    match (a, b) {
        (VersionEvidence::InRange(at), VersionEvidence::InRange(_)) => VersionEvidence::InRange(at),
        (VersionEvidence::OutOfRange, VersionEvidence::OutOfRange) => VersionEvidence::OutOfRange,
        (VersionEvidence::NotApplicable, VersionEvidence::NotApplicable) => {
            VersionEvidence::NotApplicable
        }
        (u @ VersionEvidence::Unknown { .. }, v @ VersionEvidence::Unknown { .. }) => {
            let smaller_b = matches!(
                (&u, &v),
                (
                    VersionEvidence::Unknown { reason: ra, .. },
                    VersionEvidence::Unknown { reason: rb, .. },
                ) if rb < ra
            );
            if smaller_b { v } else { u }
        }
        (u @ VersionEvidence::Unknown { .. }, _) | (_, u @ VersionEvidence::Unknown { .. }) => u,
        _ => unknown(entry_index, Place::Entry, UnknownReason::SchemeConflict),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::range::Location;

    fn at(index: usize) -> Place {
        Place::Listed { index }
    }

    fn reason_and_place(e: &VersionEvidence) -> Option<(UnknownReason, Place)> {
        match e {
            VersionEvidence::Unknown { reason, at, .. } => Some((*reason, at.place)),
            _ => None,
        }
    }

    #[test]
    fn both_unknown_keeps_the_smaller_reason_whichever_side_has_it() {
        let early = || unknown(0, at(1), UnknownReason::UnreadableListedVersion);
        let late = || unknown(0, at(2), UnknownReason::SameVersionDifferentSpelling);
        let want = Some((UnknownReason::UnreadableListedVersion, at(1)));
        // The channel side has the smaller reason, then the SemVer side does.
        assert_eq!(reason_and_place(&combine(0, early(), late())), want);
        assert_eq!(reason_and_place(&combine(0, late(), early())), want);
    }

    #[test]
    fn both_unknown_with_one_reason_keeps_the_channel_sides_place() {
        let a = unknown(0, at(1), UnknownReason::UnparseableBoundary);
        let b = unknown(0, at(2), UnknownReason::UnparseableBoundary);
        assert_eq!(
            reason_and_place(&combine(0, a, b)),
            Some((UnknownReason::UnparseableBoundary, at(1)))
        );
    }

    #[test]
    fn one_unknown_side_speaks_for_itself_in_either_position() {
        let u = || unknown(0, at(3), UnknownReason::UnparseableLimit);
        let in_range = || {
            VersionEvidence::InRange(Location {
                entry: 0,
                place: Place::Entry,
            })
        };
        let want = Some((UnknownReason::UnparseableLimit, at(3)));
        for (a, b) in [
            (u(), in_range()),
            (in_range(), u()),
            (u(), VersionEvidence::OutOfRange),
            (VersionEvidence::OutOfRange, u()),
        ] {
            assert_eq!(reason_and_place(&combine(0, a, b)), want);
        }
    }

    #[test]
    fn only_a_real_order_disagreement_is_a_scheme_conflict() {
        let in_range = || {
            VersionEvidence::InRange(Location {
                entry: 0,
                place: Place::Entry,
            })
        };
        for (a, b) in [
            (in_range(), VersionEvidence::OutOfRange),
            (VersionEvidence::OutOfRange, in_range()),
        ] {
            assert_eq!(
                reason_and_place(&combine(0, a, b)),
                Some((UnknownReason::SchemeConflict, Place::Entry))
            );
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod boundary_reader {
    use super::*;
    use crate::corpus::FILES;
    use crate::osv::{Event, Source, parse_advisory_from};

    #[test]
    fn every_corpus_boundary_reads_in_its_scheme() {
        let mut read = 0;
        for (stem, bytes) in FILES {
            let adv = parse_advisory_from(bytes, Source::GuardDogCorpus).unwrap();
            for entry in &adv.affected {
                let scheme = match entry.package.name.expose_untrusted().as_str() {
                    "github.com/lightningnetwork/lnd" => ChannelScheme::beta(),
                    "github.com/lightninglabs/lightning-terminal" => ChannelScheme::alpha(),
                    _ => continue,
                };
                for (r, range) in entry.ranges.iter().enumerate() {
                    for (k, event) in range.events.iter().enumerate() {
                        // A failure names the place, never the file's text.
                        let (Event::Introduced(v)
                        | Event::Fixed(v)
                        | Event::LastAffected(v)
                        | Event::Limit(v)) = event
                        else {
                            panic!("{stem}: range {r} event {k} is unknown");
                        };
                        let raw = v.expose_untrusted().trim_ascii();
                        if raw == "0" || raw == "*" {
                            continue;
                        }
                        assert!(
                            channel_event_boundary(&scheme, &range.kind, raw).is_ok(),
                            "{stem}: range {r} event {k} does not read"
                        );
                        read += 1;
                    }
                }
            }
        }
        assert!(read >= 8, "the channel boundaries were read ({read})");
    }

    #[test]
    fn the_reader_agrees_with_the_dual_check() {
        let beta = ChannelScheme::beta();
        // A `v` on a SEMVER boundary: the bare reader takes it, the dual check refuses it.
        assert!(beta.parse_semver_boundary("v0.20.0-beta").is_ok());
        assert!(channel_event_boundary(&beta, &RangeKind::Semver, "v0.20.0-beta").is_err());
        assert!(channel_event_boundary(&beta, &RangeKind::Semver, "0.20.0-beta").is_ok());
        let json = r#"{"id":"x_test-1","modified":"2026-11-17T00:00:00Z","affected":[{"package":{"ecosystem":"Go","name":"github.com/lightningnetwork/lnd"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"v0.20.0-beta"}]}]}]}"#;
        let adv = parse_advisory_from(json.as_bytes(), Source::External).unwrap();
        assert!(matches!(
            evaluate_channel_entry(&beta, &adv, 0, Some("0.18.4-beta")),
            VersionEvidence::Unknown { .. }
        ));
        assert!(channel_event_boundary(&beta, &RangeKind::Semver, "not-a-release").is_err());
        assert!(
            channel_event_boundary(&ChannelScheme::alpha(), &RangeKind::Semver, "0.15.0-alpha")
                .is_ok()
        );
    }

    #[test]
    fn the_range_problem_is_the_dual_checks_own_answer() {
        let one = |package: &str, events: &str| {
            let json = format!(
                r#"{{"id":"x_test-1","modified":"2026-11-17T00:00:00Z","affected":[{{"package":{{"ecosystem":"Go","name":"{package}"}},"ranges":[{{"type":"SEMVER","events":{events}}}]}}]}}"#
            );
            parse_advisory_from(json.as_bytes(), Source::External).unwrap()
        };
        let lit = "github.com/lightninglabs/lightning-terminal";
        let lnd = "github.com/lightningnetwork/lnd";
        let cases = [
            // An empty boundary, read by neither half.
            (
                lit,
                r#"[{"introduced":"0"},{"fixed":""}]"#,
                UnknownReason::UnparseableBoundary,
            ),
            // A closing below its opening, in both orders.
            (
                lit,
                r#"[{"introduced":"0.15.0-alpha"},{"fixed":"0.14.0-alpha"}]"#,
                UnknownReason::MalformedRange,
            ),
            // An opening and a closing at one release.
            (
                lit,
                r#"[{"introduced":"0.14.0-alpha"},{"fixed":"0.14.0-alpha"}]"#,
                UnknownReason::ConflictingEvents,
            ),
            // Well formed in the channel order only: SemVer puts `beta` below
            // `beta.rc1`, so the literal half closes before it opens.
            (
                lnd,
                r#"[{"introduced":"0.20.0-beta.rc1"},{"fixed":"0.20.0-beta"}]"#,
                UnknownReason::MalformedRange,
            ),
        ];
        for (package, events, reason) in cases {
            let adv = one(package, events);
            let scheme = if package == lnd {
                ChannelScheme::beta()
            } else {
                ChannelScheme::alpha()
            };
            let (found, place) =
                channel_range_problem(&scheme, 0, &adv.affected[0].ranges[0]).expect(events);
            assert_eq!(found, reason, "{events}");
            let installed: [&str; 2] = if package == lnd {
                ["0.19.0-beta", "0.21.0-beta"]
            } else {
                ["0.13.0-alpha", "0.16.0-alpha"]
            };
            for v in installed {
                assert_eq!(
                    evaluate_channel_entry(&scheme, &adv, 0, Some(v)),
                    unknown(0, place, reason),
                    "{events} at {v}"
                );
            }
        }
        // The same release order in both halves reads.
        let adv = one(lnd, r#"[{"introduced":"0"},{"fixed":"0.20.0-beta"}]"#);
        assert_eq!(
            channel_range_problem(&ChannelScheme::beta(), 0, &adv.affected[0].ranges[0]),
            None
        );
    }
}
