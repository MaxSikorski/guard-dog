//! The contract a version scheme gives the range evaluator.
//!
//! The catalog picks the scheme for a product; an OSV range type never picks a
//! parser (design 2.1, "scheme authority"). SemVer, the Go tag adapter, Bitcoin
//! Core and the channel scheme are here; PEP 440, CalVer and git-describe arrive
//! in later pull requests. The evaluator in [`crate::range`] only needs what is here.

use std::fmt;

mod bitcoin;
mod calver;
mod channel;
mod describe;
mod num;
mod pep440;
mod semver;

pub use bitcoin::{BitcoinCore, CoreVersion, RcEvidence};
pub use calver::{Calver, ClnVersion};
pub use channel::{Channel, ChannelScheme, ChannelVersion, evaluate_channel_entry};
pub(crate) use channel::{channel_event_boundary, channel_range_problem};
pub use describe::{Commit, Described, GitDescribe, TagVersion};
pub use pep440::{Pep440, Pep440Version};
pub use semver::{GoTag, SemVer, SemVerVersion};

/// Why a scheme could not read a version string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum VersionError {
    /// The string is not a version of this scheme.
    Malformed,
    /// The string is longer than the scheme accepts.
    TooLong,
}

impl fmt::Display for VersionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "not a version of this scheme",
            Self::TooLong => "version is too long",
        })
    }
}

impl std::error::Error for VersionError {}

/// What is known about where the installed version sits on the scheme's line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Candidate<V> {
    /// Exactly this version.
    Exact(V),
    /// Somewhere from `low` (inclusive) up to `high` (exclusive; `None` means
    /// no upper end). Git-describe's "at or after tag T" and Core's release
    /// candidate that reads as a final release are of this shape. It is out of
    /// range only if no range step opens inside the interval and `low` itself is
    /// out; otherwise the evaluator says it cannot tell.
    Between {
        /// The lowest version it can be.
        low: V,
        /// The first version it cannot be; `None` is unbounded.
        high: Option<V>,
    },
}

/// One ordered version scheme.
///
/// Rules every implementation must keep:
/// - `parse` consumes the whole string and never guesses; anything it cannot
///   read is an error, never a partial or lexical fallback.
/// - `Version`'s `Ord` is the scheme's precedence order, and `Eq` agrees with it.
///   Precedence equality is not identity: build metadata or a local label can
///   differ between two versions that compare equal.
/// - `same_identity` compares exact identity after only the scheme's documented
///   normalization. `None` means the scheme cannot say (a string it cannot read).
/// - `candidate` reads the installed value (SEMVER range events go through
///   `parse_semver_boundary`; ECOSYSTEM events go through `parse_boundary`,
///   which defaults to `parse`; listed versions go through `parse`). The
///   default is an exact version; a scheme that can only place the installed
///   value in an interval returns `Between`.
/// - A scheme that has no order at all (opaque, equality only) returns `false`
///   from `orders`: every ordered range is then unknown, and only the listed
///   versions are checked, by identity.
/// - Channel schemes with two orders (such as lnd's SemVer-and-beta check) are
///   evaluated only through [`evaluate_channel_entry`], which runs the
///   evaluator once per order; one scheme object never mixes two orders. The
///   combination rule: in range only if both say in range, out of range only
///   if both say out of range, `Unknown(SchemeConflict)` when one says in and
///   the other out, and an unknown side keeps its own reason.
pub trait VersionScheme {
    /// A parsed version, ordered by precedence.
    type Version: Ord + Clone;

    /// Reads one version string.
    fn parse(&self, raw: &str) -> Result<Self::Version, VersionError>;

    /// Reads an advisory's range boundary (`introduced`, `fixed`,
    /// `last_affected` or a limit). The default is [`VersionScheme::parse`]; a
    /// scheme overrides it to refuse a version that is fine as an installed or
    /// listed value but cannot mark a boundary (PEP 440's local labels).
    ///
    /// # Errors
    /// The same as `parse`; a refused boundary makes its range `Unknown`.
    fn parse_boundary(&self, raw: &str) -> Result<Self::Version, VersionError> {
        self.parse(raw)
    }

    /// Reads one event boundary of a `SEMVER` range. A SEMVER range's events are
    /// always read as strict SemVer, whatever scheme reads the installed value;
    /// a scheme whose `parse` is looser must override this.
    fn parse_semver_boundary(&self, raw: &str) -> Result<Self::Version, VersionError> {
        self.parse(raw)
    }

    /// Reads the installed version.
    fn candidate(&self, raw: &str) -> Result<Candidate<Self::Version>, VersionError> {
        self.parse(raw).map(Candidate::Exact)
    }

    /// Whether two raw strings name the same exact version, or `None` if either
    /// cannot be read.
    fn same_identity(&self, a: &str, b: &str) -> Option<bool>;

    /// Whether `listed` is precedence-equal to `installed`, or `None` if it
    /// cannot be read. A listed version that is precedence-equal but not the
    /// same identity is never treated as a miss.
    fn same_version(&self, installed: &Self::Version, listed: &str) -> Option<bool> {
        self.parse(listed).ok().map(|l| l == *installed)
    }

    /// For an installed value that is only an interval: whether a listed
    /// version string is that very build. `Some(true)` is the same build (a
    /// hit), `Some(false)` the same release spelled or built differently (not a
    /// hit and not a miss), `None` no opinion, so the interval rule applies. A
    /// described build never answers here; only a scheme whose interval comes
    /// from a local build does.
    fn interval_list_match(&self, _installed: &str, _listed: &str) -> Option<bool> {
        None
    }

    /// The question to ask when the installed value is only known to lie in an
    /// interval (`Candidate::Between`) that the ranges do not settle. Plain text,
    /// never advisory text. A scheme that returns intervals words it for its own
    /// source.
    fn interval_question(&self) -> &'static str {
        "Only a span of possible versions is known for the installed build. Which exact upstream release is it?"
    }

    /// Whether this scheme has declared that it can evaluate `SEMVER` ranges.
    /// A scheme that has not declared it makes a `SEMVER` range `Unknown`,
    /// never a SemVer fallback.
    fn reads_semver_ranges(&self) -> bool;

    /// Whether this scheme has declared that it can evaluate `ECOSYSTEM`
    /// ranges. Most schemes read them; a channel scheme does not, because its
    /// Go ranges are only answered by the dual check.
    fn reads_ecosystem_ranges(&self) -> bool {
        true
    }

    /// Whether versions of this scheme have an order at all.
    fn orders(&self) -> bool;

    /// Whether this scheme may answer an entry on its own. A channel scheme may
    /// not: its two orders, and its `-rcN` identity alias, are only answered
    /// together by [`evaluate_channel_entry`]. Default `true`.
    fn answers_alone(&self) -> bool {
        true
    }
}
