//! Scope integration (design 2.1, PR 7): which installed thing an advisory is
//! about, and where its version sits.
//!
//! [`version_answers`] maps each affected entry's package to the catalog
//! products on this setup, finds where each product is (its instances, the
//! packages inside them, the platform, and the forks and bundles that may
//! contain it), reads each entry's platform scope, and places every installed
//! build on its product's own version line with the scheme the catalog names.
//!
//! Two rules shape every answer:
//! - **Only reviewed witnesses clear.** A step towards "not affected" (a version
//!   out of range, a product proved absent, a scope excluded) is taken only by
//!   [`clearing_witnesses`], from facts whose `(claim, sensor, back end,
//!   method)` is a row of [`CLEARING_ALLOWLIST`] and that are bound to the
//!   subject; a disagreement among the facts it consults blocks it. Anything
//!   else may flag, never clear.
//! - **Unknown never becomes "not affected".** A missing, unauthenticated,
//!   partial or contradictory input gives an unknown answer with a fixed-text
//!   question; no outside text reaches a question.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::hash::{DefaultHasher, Hash, Hasher};

use gd_core::catalog::{Catalog, Proto as CatalogProto, Scheme};
use gd_core::{
    Area, Backend, CatalogId, Claim, Fact, FsKind, InstanceRef, Method, Observed, PlainVersion,
    Proto, Scan, SensorId, SetupId, SetupView, Subject, Timestamp as FactTime, setup_view,
};
use serde_json::{Value, json};

use crate::osv::{
    Advisory, AffectedEntry, Event, GapKind, OsvError, Range, RangeKind, Refusal, Source,
    parse_advisory_from,
};
use crate::package::{PackageKey, canonical_package};
use crate::pins::{self, Row};
use crate::range::{VersionEvidence, evaluate_entry, range_problem};
use crate::version::{
    BitcoinCore, Calver, Channel, ChannelScheme, GitDescribe, GoTag, Pep440, RcEvidence, SemVer,
    VersionScheme, channel_range_problem, evaluate_channel_entry,
};

mod fix;
mod presence;

pub use fix::{VerifiedFix, fix_for_subject};
pub(crate) use presence::instances_in_scope;
pub use presence::{presence, rc_evidence};

// ------------------------------------------------------------ the allowlist

/// What a clearing decision is about: a claim at one precision. One fact can
/// be a witness for one claim and not another (a recorded Core version clears
/// its release, never its `rcN`). Matched exhaustively wherever it is used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClearingClaim {
    /// An instance's release (digits, dots, channel literal) out of range.
    ServiceVersion,
    /// Whether a Bitcoin Core build is an `rcN` (gives `RcEvidence::Reported`).
    RcSuffix,
    /// A Service instance `NotFound(Complete)`.
    InstanceAbsence,
    /// A Device, App or Miner instance `NotFound(Complete)`.
    DeviceAbsence,
    /// A package's presence or version in one running container's files.
    PackageInContainer,
    /// A package on the host: no row (no fact can state it).
    PackageOnHost,
    /// The host is not running platform p.
    PlatformExclusion,
    /// The platform's version.
    PlatformVersion,
    /// The executable's own word size.
    WordSize,
    /// The file system under bitcoind's own block directory.
    BlockStorage,
    /// The chain a node is on.
    Chain,
    /// A condition-backed configuration setting.
    Setting,
    /// A history-bound record's seed history.
    SeedHistory,
    /// Reach of one port and protocol from the internet (synthetic only).
    Exposure,
}

/// One row of the allowlist: a source that examined a claim's own subject at
/// that claim's own precision.
#[derive(Clone, Copy, Debug)]
pub struct AllowRow {
    /// The claim this row may clear.
    pub claim: ClearingClaim,
    /// The sensor.
    pub sensor: SensorId,
    /// The back ends it may come from.
    pub backends: &'static [gd_core::BackendKind],
    /// The method it must have used, or `None` for any.
    pub method: Option<Method>,
    /// Whether a fact on `Subject::Setup` or `Subject::Host` may pass this row:
    /// true only for statements that define the setup (synthetic rows, the
    /// owner's rows 17 and 18); false for every live and recorded row, whose
    /// source read named instances only.
    pub setup_wide: bool,
    /// What the source examined.
    pub examined: &'static str,
}

const SYN: &[gd_core::BackendKind] = &[gd_core::BackendKind::Fixture, gd_core::BackendKind::Fake];
const REC: &[gd_core::BackendKind] = &[gd_core::BackendKind::Recorded];
const LIVE: &[gd_core::BackendKind] = &[gd_core::BackendKind::Live, gd_core::BackendKind::Fake];
const OWNER: &[gd_core::BackendKind] = &[
    gd_core::BackendKind::Fixture,
    gd_core::BackendKind::Recorded,
    gd_core::BackendKind::Fake,
];

/// The allowlist (binding rule 0): every `(claim, source, method, subject
/// kind)` that may clear, and nothing else. It fails closed: anything not
/// listed can only flag. Reviewed 2026-11-30; a new row needs a security review
/// and its own row mutant.
///
/// Not listed, so never clearing (comments only; the code needs no denylist):
/// every live sensor except rows 3 and 4 (`Nip11`, `Nut06`: an unidentified
/// reply; `BitcoindRpc`: an impostor accepts any password; `DockerProxy` until a
/// reviewed digest map exists; `OsRelease` reads the kernel; `Systemd`);
/// `LabManifest` for `RcSuffix` (`subversion` drops `rcN`), `PlatformExclusion`
/// and `PlatformVersion` (`platform = "docker"` is a literal), `WordSize` (the
/// image's `Architecture`), `DeviceAbsence` (a compose project holds no
/// device) and `Exposure` (Docker publication is not reach from the internet);
/// any `LabManifest` fact on `Setup` or `Host`; `Fixture` hand rows of a
/// recorded setup for package contents (image reads); `PackageOnHost` (no fact
/// can state host packages); `Fixture` with back end `Live`.
pub const CLEARING_ALLOWLIST: &[AllowRow] = &[
    AllowRow {
        claim: ClearingClaim::ServiceVersion,
        sensor: SensorId::Fixture,
        backends: SYN,
        method: Some(Method::UserEntered),
        setup_wide: true,
        examined: "the statement defines the build",
    },
    AllowRow {
        claim: ClearingClaim::ServiceVersion,
        sensor: SensorId::LabManifest,
        backends: REC,
        method: Some(Method::ServiceReply),
        setup_wide: false,
        examined: "the running instance's own report of its release, read with docker exec inside its named container of the lab's compose project and equal to the expected-version label of the reviewed Compose service definition; release precision only (Core's subversion drops rcN); rests on the container premise",
    },
    AllowRow {
        claim: ClearingClaim::ServiceVersion,
        sensor: SensorId::LndRest,
        backends: LIVE,
        method: Some(Method::ServiceReply),
        setup_wide: false,
        examined: "the instance itself, over the mandatory pinned certificate",
    },
    AllowRow {
        claim: ClearingClaim::ServiceVersion,
        sensor: SensorId::ClnRest,
        backends: LIVE,
        method: Some(Method::ServiceReply),
        setup_wide: false,
        examined: "the instance itself, over the mandatory pinned certificate",
    },
    AllowRow {
        claim: ClearingClaim::RcSuffix,
        sensor: SensorId::Fixture,
        backends: SYN,
        method: Some(Method::UserEntered),
        setup_wide: true,
        examined: "the statement names the full build, rcN included",
    },
    AllowRow {
        claim: ClearingClaim::InstanceAbsence,
        sensor: SensorId::Fixture,
        backends: SYN,
        method: None,
        setup_wide: true,
        examined: "the setup lists every product",
    },
    AllowRow {
        claim: ClearingClaim::InstanceAbsence,
        sensor: SensorId::LabManifest,
        backends: REC,
        method: None,
        setup_wide: false,
        examined: "services only: the compose project's container count equals its declared services, each started by compose from its digest reference on a read-only root, and no declared service is an instance of the product; it means exactly that the product is not among the services this setup declares",
    },
    AllowRow {
        claim: ClearingClaim::DeviceAbsence,
        sensor: SensorId::Fixture,
        backends: SYN,
        method: None,
        setup_wide: true,
        examined: "the setup lists every device, app and miner",
    },
    AllowRow {
        claim: ClearingClaim::PackageInContainer,
        sensor: SensorId::Fixture,
        backends: SYN,
        method: None,
        setup_wide: true,
        examined: "the statement lists each container's packages",
    },
    AllowRow {
        claim: ClearingClaim::PlatformExclusion,
        sensor: SensorId::Fixture,
        backends: SYN,
        method: None,
        setup_wide: true,
        examined: "the statement names the host's one platform",
    },
    AllowRow {
        claim: ClearingClaim::PlatformVersion,
        sensor: SensorId::Fixture,
        backends: SYN,
        method: None,
        setup_wide: true,
        examined: "the statement names the host's one platform and its version",
    },
    AllowRow {
        claim: ClearingClaim::WordSize,
        sensor: SensorId::Fixture,
        backends: SYN,
        method: None,
        setup_wide: true,
        examined: "the statement defines every executable's word size",
    },
    AllowRow {
        claim: ClearingClaim::BlockStorage,
        sensor: SensorId::Fixture,
        backends: SYN,
        method: None,
        setup_wide: true,
        examined: "the statement defines where blocks live",
    },
    AllowRow {
        claim: ClearingClaim::BlockStorage,
        sensor: SensorId::LabManifest,
        backends: REC,
        method: None,
        setup_wide: false,
        examined: "docker inspect of each running project container: a read-only root and only tmpfs mounts, so every writable place in it, its block directory included, is tmpfs; emitted on each inspected instance, never on Setup",
    },
    AllowRow {
        claim: ClearingClaim::Chain,
        sensor: SensorId::Fixture,
        backends: SYN,
        method: None,
        setup_wide: true,
        examined: "the statement names the chain",
    },
    AllowRow {
        claim: ClearingClaim::Chain,
        sensor: SensorId::LabManifest,
        backends: REC,
        method: None,
        setup_wide: false,
        examined: "the chain guard asked exactly the three nodes (getblockchaininfo, lncli getinfo, lightning-cli getinfo) and refuses the lab unless each says regtest; emitted on those three instances only",
    },
    AllowRow {
        claim: ClearingClaim::Setting,
        sensor: SensorId::Fixture,
        backends: OWNER,
        method: None,
        setup_wide: true,
        examined: "the owner's reviewed statement of the setting exactly as its key's question asks",
    },
    AllowRow {
        claim: ClearingClaim::SeedHistory,
        sensor: SensorId::Fixture,
        backends: OWNER,
        method: None,
        setup_wide: true,
        examined: "the owner's statement about every seed used in this setup, wherever it was made",
    },
    AllowRow {
        claim: ClearingClaim::Exposure,
        sensor: SensorId::Fixture,
        backends: SYN,
        method: None,
        setup_wide: true,
        examined: "the statement defines reach",
    },
];

/// Whether a fact from `source`, read with `method`, on `subject`, may clear
/// `claim`: exactly a row of [`CLEARING_ALLOWLIST`], and nothing else.
pub fn may_clear(
    claim: ClearingClaim,
    source: &gd_core::Source,
    method: Option<Method>,
    subject: &Subject,
) -> bool {
    CLEARING_ALLOWLIST.iter().any(|r| {
        r.claim == claim
            && r.sensor == source.sensor
            && r.backends.contains(&source.backend.kind())
            && (r.method.is_none() || r.method == method)
            && (r.setup_wide || matches!(subject, Subject::Service(_)))
    })
}

/// Why a set of facts can't clear.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Blocked {
    /// No consulted fact is a witness.
    NoWitness,
    /// The consulted facts disagree, or a check said its methods disagreed.
    SourcesDisagree,
}

/// One fact's reading for the claim being decided, borrowed from the fact.
pub(crate) enum Reading<'f, T> {
    /// A value.
    Seen(&'f T),
    /// No value, and why.
    Unknown(&'f gd_core::Unknown),
}

/// Reads an observed value as a [`Reading`].
pub(crate) fn reading<T>(observed: &Observed<T>) -> Reading<'_, T> {
    match observed {
        Observed::Seen(v) => Reading::Seen(v),
        Observed::Unknown(u) => Reading::Unknown(u),
    }
}

/// The method a fact's claim names, if any (a service fact's detection method).
fn fact_method(fact: &Fact) -> Option<Method> {
    match &fact.claim {
        Claim::Service { method, .. } => Some(*method),
        _ => None,
    }
}

/// Binding rules 0 and 1: the only place that decides whether something clears.
///
/// Over the `consulted` facts of `setup`: any reading that records a
/// disagreement, any two seen values that don't `agree`, any seen value that is
/// not the value being decided, or a check's own note that its methods
/// disagreed (on the subject or on the subject of any consulted fact, whether
/// or not that fact holds a value of the claim, in one of the claim's areas)
/// gives `SourcesDisagree`. Otherwise the witnesses are the consulted facts
/// that `binds`, whose own reading is the decided value, and whose source
/// passes [`may_clear`]; none gives `NoWitness`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn clearing_witnesses<T>(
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
        // The subjects a decision consults are where its disagreement notes
        // live, whether or not this fact holds a value of the claim: a
        // setup-wide note beside an instance's own value still speaks to it.
        subjects.push(&fact.subject);
        let Some(r) = read(fact) else { continue };
        match r {
            Reading::Unknown(u) => {
                if u.reason.records_disagreement() {
                    return Err(Blocked::SourcesDisagree);
                }
            }
            Reading::Seen(v) => {
                if !decides(v) || seen.iter().any(|s| !agree(s, v)) {
                    return Err(Blocked::SourcesDisagree);
                }
                seen.push(v);
                if binds(fact) && may_clear(claim, &fact.source, fact_method(fact), &fact.subject) {
                    candidates.push(index);
                }
            }
        }
    }
    if disagreement_noted(setup, claim, &subjects) {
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

/// The one reader of "a check said its methods disagreed": a note whose kind
/// records a disagreement, in one of the claim's areas, on one of `subjects`,
/// either computed by the view's fold or sent as a raw blind-spot fact.
fn disagreement_noted(setup: &Setup, claim: ClearingClaim, subjects: &[&Subject]) -> bool {
    let areas = claim_areas(claim);
    let on = |s: &Subject| subjects.contains(&s);
    setup
        .view
        .blind_spots
        .iter()
        .any(|b| b.what.records_disagreement() && areas.contains(&b.area) && on(&b.subject))
        || setup.facts.iter().any(|f| match &f.claim {
            Claim::BlindSpot { area, what, .. } => {
                what.records_disagreement() && areas.contains(area) && on(&f.subject)
            }
            _ => false,
        })
}

/// Which blind-spot areas speak to a claim.
fn claim_areas(claim: ClearingClaim) -> &'static [Area] {
    match claim {
        ClearingClaim::ServiceVersion
        | ClearingClaim::RcSuffix
        | ClearingClaim::InstanceAbsence
        | ClearingClaim::DeviceAbsence => &[Area::Services],
        ClearingClaim::PackageInContainer | ClearingClaim::PackageOnHost => {
            &[Area::Packages, Area::Containers]
        }
        ClearingClaim::PlatformExclusion | ClearingClaim::PlatformVersion => &[Area::Platform],
        ClearingClaim::WordSize => &[Area::Host],
        ClearingClaim::BlockStorage => &[Area::Host, Area::Containers],
        ClearingClaim::Chain => &[Area::Chain],
        ClearingClaim::Exposure => &[Area::Exposure],
        ClearingClaim::Setting | ClearingClaim::SeedHistory => &[],
    }
}

/// Builds the [`DecidingFact`] for fact `index` of `setup`. `witness` is true
/// for a fact [`clearing_witnesses`] returned; otherwise `clears` only says,
/// for display, whether the fact's source is a row for `claim` (nothing decides
/// on that field).
pub(crate) fn deciding_fact(
    setup: &Setup,
    index: usize,
    claim: ClearingClaim,
    witness: bool,
) -> Option<DecidingFact> {
    let fact = setup.facts.get(index)?;
    let method = fact_method(fact);
    Some(DecidingFact {
        fact: FactRef {
            stamp: setup.stamp,
            index: u32::try_from(index).ok()?,
        },
        subject: fact.subject.clone(),
        claim: fact.claim.kind(),
        sensor: fact.source.sensor,
        method,
        observed_at: fact.observed_at,
        clears: witness || may_clear(claim, &fact.source, method, &fact.subject),
    })
}

/// The [`DecidingFact`]s of every fact of `setup` that `pick` selects, sorted.
pub(crate) fn facts_where(
    setup: &Setup,
    claim: ClearingClaim,
    pick: impl Fn(&Fact) -> bool,
) -> Vec<DecidingFact> {
    setup
        .facts
        .iter()
        .enumerate()
        .filter(|(_, f)| pick(f))
        .filter_map(|(i, _)| deciding_fact(setup, i, claim, false))
        .collect()
}

/// Merges fact lists into one, sorted by [`FactRef`], each fact once.
pub(crate) fn merged(lists: &[&[DecidingFact]]) -> Vec<DecidingFact> {
    let mut all: Vec<DecidingFact> = lists.iter().flat_map(|l| l.iter().cloned()).collect();
    all.sort_by_key(|d| d.fact);
    all.dedup_by_key(|d| d.fact);
    all
}

// ------------------------------------------------------------ products

/// What kind of thing a product is, from the catalog's `kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProductKind {
    /// A long-running service.
    Service,
    /// The host's platform (umbrelOS, ...).
    Platform,
    /// A hardware device.
    Device,
    /// An app on a phone or desktop.
    App,
    /// A miner.
    Miner,
    /// A library or package inside a service.
    Package,
}

/// The version scheme a product's versions are read with. Chosen by the
/// catalog, never by an OSV range type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SchemeChoice {
    /// Catalog `semver`: SemVer after one optional lowercase `v`.
    GoTag,
    /// Catalog `bitcoin-core`; the rc evidence comes from the facts, per instance.
    BitcoinCore,
    /// Catalog `semver-beta` and `channel`; always the dual check.
    Channel(Channel),
    /// Catalog `calver`.
    Calver,
    /// Catalog `git-describe`.
    GitDescribe,
    /// Catalog `pep440`.
    Pep440,
    /// No order is implemented (`major-minor`, `opaque`, and test-local schemes).
    NotImplemented(&'static str),
}

/// One product the matcher knows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Product {
    /// The catalog id.
    pub id: CatalogId,
    /// The catalog's display name (reviewed ASCII).
    pub name: String,
    /// What kind of thing it is.
    pub kind: ProductKind,
    /// Other names advisories use.
    pub aliases: Vec<String>,
    /// How its versions are read.
    pub scheme: SchemeChoice,
    /// The OSV packages that belong to it.
    pub packages: Vec<PackageKey>,
    /// Its recognised ports; may be empty.
    pub ports: Vec<(u16, Proto)>,
    /// The product it is a fork of.
    pub fork_of: Option<CatalogId>,
    /// The products it ships inside itself.
    pub bundles: Vec<CatalogId>,
}

/// Every product, by id. Production code gets one only from
/// [`Products::reviewed`], the catalog embedded in Guard Dog, so no caller can
/// rebuild the product graph with a link removed or a name it chose.
#[derive(Clone, Debug)]
pub struct Products {
    by_id: BTreeMap<CatalogId, Product>,
}

/// Why a product table was refused. `Display` and `Debug` print the variant
/// name only: the strings come from the caller.
#[non_exhaustive]
pub enum ScopeError {
    /// A catalog `osv_packages` item that does not split into "<ECOSYSTEM>
    /// <name>" or does not canonicalise.
    Package {
        /// The product.
        product: String,
    },
    /// Two products with one id, or an alias that is another product's id or alias.
    Duplicate {
        /// The repeated name.
        name: String,
    },
    /// A `fork_of` or `bundles` naming no product, or naming itself.
    Link {
        /// The product.
        product: String,
    },
    /// A `fork_of` chain or `bundles` graph with a cycle.
    Cycle {
        /// A product on the cycle.
        product: String,
    },
    /// A catalog `kind`, `channel` or port protocol this version does not know
    /// (or a catalog that does not load at all).
    Kind {
        /// The product.
        product: String,
    },
    /// A product with `platform_map` rows: not evaluated yet, so refused rather
    /// than ignored.
    PlatformMap {
        /// The product.
        product: String,
    },
    /// A fact whose back end names a setup other than the one being built.
    ForeignFact {
        /// Its position in the caller's list.
        index: usize,
    },
    /// `Setup::for_scan` only: a `Live` fact of another scan (or a read-back id).
    StaleLiveFact {
        /// Its position in the caller's list.
        index: usize,
    },
    /// `Setup::for_scan` only: a fact whose back end is not `Live`.
    NotFromThisScan {
        /// Its position in the caller's list.
        index: usize,
    },
}

impl ScopeError {
    fn name(&self) -> &'static str {
        match self {
            Self::Package { .. } => "Package",
            Self::Duplicate { .. } => "Duplicate",
            Self::Link { .. } => "Link",
            Self::Cycle { .. } => "Cycle",
            Self::Kind { .. } => "Kind",
            Self::PlatformMap { .. } => "PlatformMap",
            Self::ForeignFact { .. } => "ForeignFact",
            Self::StaleLiveFact { .. } => "StaleLiveFact",
            Self::NotFromThisScan { .. } => "NotFromThisScan",
        }
    }
}

/// The variant name only.
impl fmt::Display for ScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The variant name only.
impl fmt::Debug for ScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ScopeError::{}", self.name())
    }
}

impl std::error::Error for ScopeError {}

impl Products {
    /// The catalog embedded in Guard Dog, mapped. The only production constructor.
    ///
    /// # Errors
    /// A catalog row this version can't map (see [`ScopeError`]).
    pub fn reviewed() -> Result<Products, ScopeError> {
        let catalog = gd_core::catalog::embedded().map_err(|_| ScopeError::Kind {
            product: String::from("embedded catalog"),
        })?;
        Self::from_catalog(&catalog)
    }

    /// Test-only: the checks of [`Products::reviewed`] over the caller's rows.
    ///
    /// # Errors
    /// A duplicate, a dangling or self link, or a cycle.
    #[doc(hidden)]
    pub fn __test_only_new(products: Vec<Product>) -> Result<Products, ScopeError> {
        Self::checked(products)
    }

    /// Test-only: the catalog mapping applied to any catalog.
    ///
    /// # Errors
    /// As [`Products::reviewed`].
    #[doc(hidden)]
    pub fn __test_only_from_catalog(catalog: &Catalog) -> Result<Products, ScopeError> {
        Self::from_catalog(catalog)
    }

    /// Test-only: the rows, for tests that add some.
    #[doc(hidden)]
    pub fn __test_only_into_vec(self) -> Vec<Product> {
        self.by_id.into_values().collect()
    }

    fn from_catalog(catalog: &Catalog) -> Result<Products, ScopeError> {
        let mut out = Vec::new();
        for entry in catalog.entries() {
            let product = entry.id().to_string();
            let kind = match entry.kind() {
                "service" => ProductKind::Service,
                "platform" => ProductKind::Platform,
                "device" => ProductKind::Device,
                "app" => ProductKind::App,
                "miner" => ProductKind::Miner,
                "package" => ProductKind::Package,
                _ => return Err(ScopeError::Kind { product }),
            };
            let scheme = match entry.scheme() {
                Scheme::Semver => SchemeChoice::GoTag,
                Scheme::SemverBeta => match entry.channel().and_then(Channel::from_name) {
                    Some(c) => SchemeChoice::Channel(c),
                    None => return Err(ScopeError::Kind { product }),
                },
                Scheme::BitcoinCore => SchemeChoice::BitcoinCore,
                Scheme::MajorMinor => SchemeChoice::NotImplemented("major-minor"),
                Scheme::GitDescribe => SchemeChoice::GitDescribe,
                Scheme::Calver => SchemeChoice::Calver,
                Scheme::Opaque => SchemeChoice::NotImplemented("opaque"),
                Scheme::Pep440 => SchemeChoice::Pep440,
            };
            let ports = entry
                .recognize()
                .ports
                .iter()
                .map(|p| {
                    let proto = match p.proto {
                        CatalogProto::Tcp => Proto::Tcp,
                        CatalogProto::Udp => Proto::Udp,
                    };
                    (p.port, proto)
                })
                .collect();
            let mut packages = Vec::new();
            for item in entry.osv_packages() {
                let key = item
                    .split_once(' ')
                    .and_then(|(ecosystem, name)| canonical_package(ecosystem, name).ok());
                match key {
                    Some(key) => packages.push(key),
                    None => return Err(ScopeError::Package { product }),
                }
            }
            if !entry.platform_map().is_empty() {
                return Err(ScopeError::PlatformMap { product });
            }
            let link = |s: &str| CatalogId::parse(s).ok();
            let fork_of = match entry.fork_of() {
                None => None,
                Some(s) => Some(link(s).ok_or(ScopeError::Link {
                    product: product.clone(),
                })?),
            };
            let mut bundles = Vec::new();
            for b in entry.bundles() {
                bundles.push(link(b).ok_or(ScopeError::Link {
                    product: product.clone(),
                })?);
            }
            let id = CatalogId::parse(entry.id()).map_err(|_| ScopeError::Kind {
                product: product.clone(),
            })?;
            out.push(Product {
                id,
                name: entry.display_name().to_string(),
                kind,
                aliases: entry.aliases().to_vec(),
                scheme,
                packages,
                ports,
                fork_of,
                bundles,
            });
        }
        Self::checked(out)
    }

    /// Uniqueness, links and cycles: the one check every constructor runs.
    fn checked(products: Vec<Product>) -> Result<Products, ScopeError> {
        let mut by_id = BTreeMap::new();
        for p in products {
            let name = p.id.as_str().to_string();
            if by_id.insert(p.id.clone(), p).is_some() {
                return Err(ScopeError::Duplicate { name });
            }
        }
        let mut names: BTreeSet<&str> = by_id.keys().map(CatalogId::as_str).collect();
        for p in by_id.values() {
            for alias in &p.aliases {
                if !names.insert(alias.as_str()) {
                    return Err(ScopeError::Duplicate {
                        name: alias.clone(),
                    });
                }
            }
        }
        for p in by_id.values() {
            let link_ok = |to: &CatalogId| to != &p.id && by_id.contains_key(to);
            if p.fork_of.as_ref().is_some_and(|f| !link_ok(f)) || !p.bundles.iter().all(link_ok) {
                return Err(ScopeError::Link {
                    product: p.id.as_str().to_string(),
                });
            }
        }
        // A cycle in the graph of fork and bundle links (followed together).
        for start in by_id.keys() {
            let mut stack: Vec<&CatalogId> = vec![start];
            let mut visited: BTreeSet<&CatalogId> = BTreeSet::new();
            while let Some(at) = stack.pop() {
                let Some(p) = by_id.get(at) else { continue };
                for next in p.fork_of.iter().chain(p.bundles.iter()) {
                    if next == start {
                        return Err(ScopeError::Cycle {
                            product: start.as_str().to_string(),
                        });
                    }
                    if visited.insert(next) {
                        stack.push(next);
                    }
                }
            }
        }
        Ok(Products { by_id })
    }

    /// The product with this id.
    pub fn get(&self, id: &CatalogId) -> Option<&Product> {
        self.by_id.get(id)
    }

    /// The product whose id or alias is exactly `name`.
    pub fn resolve(&self, name: &str) -> Option<&Product> {
        self.by_id
            .values()
            .find(|p| p.id.as_str() == name || p.aliases.iter().any(|a| a == name))
    }

    /// The products an OSV package belongs to, sorted by id.
    pub fn for_package(&self, key: &PackageKey) -> Vec<&Product> {
        self.by_id
            .values()
            .filter(|p| p.packages.contains(key))
            .collect()
    }

    /// Every product that is a fork of `upstream`, directly or through other
    /// forks, sorted by id.
    pub fn forks_of(&self, upstream: &CatalogId) -> Vec<&Product> {
        self.by_id
            .values()
            .filter(|p| {
                let mut at = p.fork_of.as_ref();
                let mut steps = 0;
                while let Some(f) = at {
                    if f == upstream {
                        return true;
                    }
                    steps += 1;
                    if steps > self.by_id.len() {
                        return false;
                    }
                    at = self.by_id.get(f).and_then(|q| q.fork_of.as_ref());
                }
                false
            })
            .collect()
    }

    /// Every product that ships `bundled` inside itself, sorted by id.
    pub fn bundlers_of(&self, bundled: &CatalogId) -> Vec<&Product> {
        self.by_id
            .values()
            .filter(|p| p.bundles.contains(bundled))
            .collect()
    }

    /// Every product, by id.
    pub fn iter(&self) -> impl Iterator<Item = &Product> {
        self.by_id.values()
    }
}

// ------------------------------------------------------------ records

/// A parsed advisory bound to the source it was read from. Private fields: the
/// source can't be swapped, and a corpus record is evaluated from its reviewed
/// rows, never from the file.
#[derive(Clone)]
pub struct Record {
    advisory: Advisory,
    evaluated: Advisory,
    source: Source,
    reviewed_id: Option<String>,
    rows: Vec<Row>,
    refused_file: bool,
    /// A test-local new record marked history-bound (`NewRecord::history_bound`).
    history_bound: bool,
}

/// The source and the reviewed id only: never record text.
impl fmt::Debug for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Record {{ source: {:?}, reviewed_id: {:?} }}",
            self.source, self.reviewed_id
        )
    }
}

/// Test-only options for a new corpus record built from a corpus file.
#[doc(hidden)]
#[derive(Default)]
pub struct NewRecord<'a> {
    /// The bytes its rows come from; the record's own bytes when `None`.
    pub reviewed: Option<&'a [u8]>,
    /// Asks for a history-bound record: refused unless the record's conditions
    /// hold the reviewed seed-history key. The history gate reads the mark with
    /// `HISTORY_BOUND`.
    pub history_bound: bool,
}

fn test_refusal() -> Refusal {
    Refusal {
        error: OsvError::BadId,
        id: None,
        packages: Vec::new(),
        packages_complete: false,
    }
}

impl Record {
    /// Reads one record of unknown origin: always [`Source::External`].
    ///
    /// # Errors
    /// The intake's refusal.
    pub fn parse(bytes: &[u8]) -> Result<Record, Refusal> {
        let advisory = parse_advisory_from(bytes, Source::External)?;
        Ok(Record {
            evaluated: advisory.clone(),
            advisory,
            source: Source::External,
            reviewed_id: None,
            rows: Vec::new(),
            refused_file: false,
            history_bound: false,
        })
    }

    /// A corpus file read against `rows`, with `expected` as its reviewed id.
    fn corpus(bytes: &[u8], expected: &str, rows: Vec<Row>) -> Result<Record, Refusal> {
        let advisory = parse_advisory_from(bytes, Source::GuardDogCorpus)?;
        let mut evaluated = advisory.clone();
        evaluated.affected = pins::reviewed_entries(&rows).map_err(|error| Refusal {
            error,
            id: None,
            packages: Vec::new(),
            packages_complete: false,
        })?;
        Ok(Record {
            advisory,
            evaluated,
            source: Source::GuardDogCorpus,
            reviewed_id: Some(expected.to_string()),
            rows,
            refused_file: false,
            history_bound: false,
        })
    }

    /// The expected id and its reviewed entries, independent of the file.
    fn reviewed_advisory(expected: &str, rows: &[Row]) -> Option<Advisory> {
        let affected = pins::reviewed_entry_objects(rows)?;
        let top = json!({
            "id": expected,
            "modified": "1970-01-01T00:00:00Z",
            "affected": affected,
        });
        parse_advisory_from(top.to_string().as_bytes(), Source::GuardDogCorpus).ok()
    }

    /// The reviewed record that stands in for a refused corpus file: its
    /// reviewed entries under its expected id, with no curation, marked as a
    /// refused file (so it is always uncertain).
    pub(crate) fn reviewed_after_refusal(expected: &str, rows: &[Row]) -> Option<Record> {
        let advisory = Self::reviewed_advisory(expected, rows)?;
        Some(Record {
            evaluated: advisory.clone(),
            advisory,
            source: Source::GuardDogCorpus,
            reviewed_id: Some(expected.to_string()),
            rows: rows.to_vec(),
            refused_file: true,
            history_bound: false,
        })
    }

    /// Test-only: a corpus file read against the reviewed rows of `expected`.
    ///
    /// # Errors
    /// The intake's refusal, or `BadId` when `expected` has no reviewed rows.
    #[doc(hidden)]
    pub fn __test_only_parse_as_corpus(bytes: &[u8], expected: &str) -> Result<Record, Refusal> {
        if !pins::has_rows(expected) {
            return Err(test_refusal());
        }
        Record::corpus(bytes, expected, pins::reviewed_rows(expected))
    }

    /// Test-only: a new corpus record (an `x_test-` id the table lacks) whose
    /// rows come from `new.reviewed` or its own bytes.
    ///
    /// # Errors
    /// The intake's refusal, or `BadId` for an id that is not a new test id, or
    /// a history mark on a record without the seed-history condition.
    #[doc(hidden)]
    pub fn __test_only_parse_as_new_corpus_record(
        bytes: &[u8],
        new: NewRecord,
    ) -> Result<Record, Refusal> {
        let (expected, rows) = new_record_rows(bytes, &new).ok_or_else(test_refusal)?;
        let mut record = Record::corpus(bytes, &expected, rows)?;
        record.history_bound = new.history_bound;
        Ok(record)
    }

    /// The parsed advisory, as the file says.
    pub fn advisory(&self) -> &Advisory {
        &self.advisory
    }

    /// Where it was read from.
    pub fn source(&self) -> Source {
        self.source
    }

    /// The expected id of a corpus record (its file stem); `None` for `External`.
    pub fn reviewed_id(&self) -> Option<&str> {
        self.reviewed_id.as_deref()
    }

    /// The advisory the evaluator reads: the parsed record with its entries
    /// replaced by the reviewed ones for a corpus record.
    pub(crate) fn evaluated(&self) -> &Advisory {
        &self.evaluated
    }

    /// The reviewed rows this record is read against: the `REVIEWED_FIELDS`
    /// slice of a corpus record, the rows of a test-local new record's own
    /// bytes, none for `External`. Every view of the conditions reads these.
    pub(crate) fn rows(&self) -> &[Row] {
        &self.rows
    }

    /// Test accessor: whether the record is damaged (design section 6.2's
    /// `record_damaged`), so a judge can assert it without a finding.
    #[doc(hidden)]
    pub fn __test_only_damaged(&self, products: &Products) -> bool {
        record_damaged(self, products)
    }

    /// Test accessor: whether the record as a whole is uncertain (binding rule
    /// 4's `record_uncertain`, the verdict's `uncertain` input), so a test-side
    /// copy of the verdict fold can be given the same input.
    #[doc(hidden)]
    pub fn __test_only_uncertain(&self, products: &Products) -> bool {
        record_uncertain(self, products)
    }

    /// Whether a test-local new record was marked history-bound.
    pub(crate) fn history_bound(&self) -> bool {
        self.history_bound
    }

    /// Whether the file differs from its reviewed rows.
    pub(crate) fn pins_differ(&self) -> bool {
        self.source == Source::GuardDogCorpus
            && pins::pins_differ(
                &self.advisory,
                self.reviewed_id.as_deref().unwrap_or_default(),
                &self.rows,
            )
    }
}

/// The expected id and rows of a test-local new corpus record, or `None` when
/// it is not one.
fn new_record_rows(bytes: &[u8], new: &NewRecord) -> Option<(String, Vec<Row>)> {
    let source = new.reviewed.unwrap_or(bytes);
    let top: Value = serde_json::from_slice(source).ok()?;
    let id = top.get("id")?.as_str()?.to_string();
    if !id.starts_with("x_test-") || pins::has_rows(&id) {
        return None;
    }
    let rows = pins::derive_rows(&top);
    if new.history_bound && !pins::has_seed_history_condition(&rows) {
        return None;
    }
    Some((id, rows))
}

/// One record file's intake result: parsed, or refused with what the intake
/// still knows. Opaque: built only by the intake's own constructors, so a
/// caller can't hand the matcher an edited refusal.
pub struct Intake {
    inner: IntakeInner,
}

enum IntakeInner {
    Parsed(Record),
    Refused {
        refusal: Refusal,
        source: Source,
        reviewed: Option<Record>,
    },
}

/// The variant and the refusal's fixed `Debug`.
impl fmt::Debug for Intake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.inner {
            IntakeInner::Parsed(record) => write!(f, "Intake::Parsed({record:?})"),
            IntakeInner::Refused { refusal, .. } => write!(f, "Intake::Refused({refusal:?})"),
        }
    }
}

impl Intake {
    /// Reads one record file of unknown origin: always [`Source::External`].
    pub fn parse(bytes: &[u8]) -> Intake {
        let inner = match Record::parse(bytes) {
            Ok(record) => IntakeInner::Parsed(record),
            Err(refusal) => IntakeInner::Refused {
                refusal,
                source: Source::External,
                reviewed: None,
            },
        };
        Intake { inner }
    }

    /// An embedded corpus file, read against the reviewed rows of `expected`.
    pub(crate) fn from_corpus_file(bytes: &[u8], expected: &str) -> Intake {
        let rows = pins::reviewed_rows(expected);
        Self::corpus_with_rows(bytes, expected, rows)
    }

    fn corpus_with_rows(bytes: &[u8], expected: &str, rows: Vec<Row>) -> Intake {
        if rows.is_empty() {
            return Intake {
                inner: IntakeInner::Refused {
                    refusal: test_refusal(),
                    source: Source::GuardDogCorpus,
                    reviewed: None,
                },
            };
        }
        let inner = match Record::corpus(bytes, expected, rows.clone()) {
            Ok(record) => IntakeInner::Parsed(record),
            Err(refusal) => IntakeInner::Refused {
                refusal,
                source: Source::GuardDogCorpus,
                reviewed: Record::reviewed_after_refusal(expected, &rows),
            },
        };
        Intake { inner }
    }

    /// Test-only: a corpus file read against the reviewed rows of `expected`.
    #[doc(hidden)]
    pub fn __test_only_parse_as_corpus(bytes: &[u8], expected: &str) -> Intake {
        Self::from_corpus_file(bytes, expected)
    }

    /// Test-only: a new corpus record (see [`Record::__test_only_parse_as_new_corpus_record`]).
    #[doc(hidden)]
    pub fn __test_only_parse_as_new_corpus_record(bytes: &[u8], new: NewRecord) -> Intake {
        match new_record_rows(bytes, &new) {
            Some((expected, rows)) => {
                let mut intake = Self::corpus_with_rows(bytes, &expected, rows);
                match &mut intake.inner {
                    IntakeInner::Parsed(record)
                    | IntakeInner::Refused {
                        reviewed: Some(record),
                        ..
                    } => record.history_bound = new.history_bound,
                    IntakeInner::Refused { reviewed: None, .. } => {}
                }
                intake
            }
            None => Intake {
                inner: IntakeInner::Refused {
                    refusal: test_refusal(),
                    source: Source::GuardDogCorpus,
                    reviewed: None,
                },
            },
        }
    }

    /// The parsed record, if the file was read.
    pub fn parsed(&self) -> Option<&Record> {
        match &self.inner {
            IntakeInner::Parsed(record) => Some(record),
            IntakeInner::Refused { .. } => None,
        }
    }

    /// The refusal, if the file was refused.
    pub fn refusal(&self) -> Option<&Refusal> {
        match &self.inner {
            IntakeInner::Parsed(_) => None,
            IntakeInner::Refused { refusal, .. } => Some(refusal),
        }
    }

    /// Where it was read from.
    pub fn source(&self) -> Source {
        match &self.inner {
            IntakeInner::Parsed(record) => record.source,
            IntakeInner::Refused { source, .. } => *source,
        }
    }

    /// The record to match: the parsed record, or a refused corpus file's
    /// reviewed record. `None` only for an `External` refusal.
    pub fn record(&self) -> Option<&Record> {
        match &self.inner {
            IntakeInner::Parsed(record) => Some(record),
            IntakeInner::Refused { reviewed, .. } => reviewed.as_ref(),
        }
    }
}

/// Root fields whose unreadability makes the whole record uncertain. A root
/// field a gate reads: adding a gate that reads another root field adds it
/// here, and `gate_fields_cover_every_gate_input` fails until it does.
pub const GATE_FIELDS: [&str; 2] = ["schema_version", "database_specific"];

/// Whether an intake gap of this kind is damage: something Guard Dog could not
/// read, which turns every clearance from the record into a question. The
/// corpus parses with no gap (`tests/osv.rs`), so any gap there means the file
/// changed; for an `External` record every gap is damage except OSV's
/// free-form extension namespaces, which no `External` read uses.
fn gap_is_damage(source: Source, kind: GapKind) -> bool {
    let corpus = source == Source::GuardDogCorpus;
    match kind {
        GapKind::UnreviewedExtension => corpus,
        GapKind::UnknownField
        | GapKind::UnreadableField
        | GapKind::UnknownRangeType
        | GapKind::UnknownEventKind
        | GapKind::PackageIdentity(_)
        | GapKind::NoRangeOrVersions
        | GapKind::EmptyRange
        | GapKind::NoAffectedEntries
        | GapKind::UnexpectedSchemaVersion
        | GapKind::GapsTruncated
        | GapKind::RangeWithoutIntroduced
        | GapKind::FixedAndLastAffected => true,
    }
}

/// A corpus record with no curation at all (`database_specific` omitted or
/// empty): read as unreadable curation.
fn curation_missing(record: &Record) -> bool {
    // expose_untrusted: read only for `is_empty()`; never printed or stored.
    record.source == Source::GuardDogCorpus
        && record.advisory.extensions.expose_untrusted().is_empty()
}

/// The top-level non-object case the curation predicates share: an
/// unreadable (`null` or non-object) `database_specific`, or a corpus record
/// with none at all.
fn database_specific_unreadable(record: &Record) -> bool {
    curation_missing(record)
        || record.advisory.gaps.iter().any(|g| {
            g.kind == GapKind::UnreadableField
                && g.at.is_empty()
                && gap_named(g, "database_specific")
        })
}

/// Whether gap `g` names the reviewed key `key`.
fn gap_named(g: &crate::osv::Gap, key: &str) -> bool {
    // expose_untrusted: exact match against reviewed literals; never printed or stored.
    g.name
        .as_ref()
        .is_some_and(|n| n.expose_untrusted().as_str() == key)
}

/// Whether Guard Dog's curation could not be read: an unreadable `guard_dog`
/// or anything under it, or the top-level non-object case. This also catches
/// an unreadable `playbook`, `source_checked` or `conditions_format`; the
/// record's conditions then read as one `Unreadable` call, which is noisy but
/// fails safe.
pub(crate) fn curation_unreadable(record: &Record) -> bool {
    database_specific_unreadable(record)
        || record.advisory.gaps.iter().any(|g| {
            g.kind == GapKind::UnreadableField
                && ((g.at == "database_specific" && gap_named(g, "guard_dog"))
                    || g.at.starts_with("database_specific.guard_dog"))
        })
}

/// Whether the vendor's withheld mark could not be read: an unreadable
/// `details_withheld_by_vendor`, or the top-level non-object case.
pub(crate) fn withheld_unreadable(record: &Record) -> bool {
    database_specific_unreadable(record)
        || record.advisory.gaps.iter().any(|g| {
            g.kind == GapKind::UnreadableField
                && g.at == "database_specific"
                && gap_named(g, "details_withheld_by_vendor")
        })
}

/// Whether the container for the vendor's ratings is unreadable. The severity
/// reader checks the individual fields, which intake keeps as extension data.
pub(crate) fn severity_unreadable(record: &Record) -> bool {
    database_specific_unreadable(record)
}

/// Binding rule 4 for deliveries (design section 6.2): whether anything Guard
/// Dog needs from the record could not be read as reviewed: record-wide
/// uncertainty, unreadable curation, any structural fault in a corpus record's
/// conditions (the one shape reader `read_condition_shapes` decides it), or an
/// unreadable withheld mark. Damage never makes a delivery quieter.
pub(crate) fn record_damaged(record: &Record, products: &Products) -> bool {
    record_uncertain(record, products)
        || curation_unreadable(record)
        || crate::condition::read_condition_shapes(record).damaged
        || withheld_unreadable(record)
}

// An unreadable exposure note still raises delivery, but only a damaged
// required condition prevents verifying a fix. Use the reviewed optionality.
// Catalog drift makes a parsed call unreadable during evaluation. It leaves
// the advisory intact. The corpus judge checks that every service resolves.
fn required_condition_damaged(record: &Record) -> bool {
    crate::condition::read_condition_shapes(record)
        .items
        .iter()
        .any(|item| item.required && item.parsed.is_none())
}

/// Binding rule 4: whether the record as a whole is uncertain, so no answer
/// from it may clear. Positive answers stand.
pub(crate) fn record_uncertain(record: &Record, products: &Products) -> bool {
    let advisory = &record.advisory;
    let gap_uncertain = advisory.gaps.iter().any(|g| {
        let root_gate = g.kind == GapKind::UnreadableField
            && g.at.is_empty()
            // expose_untrusted: exact match against reviewed literals; never printed or stored.
            && g.name
                .as_ref()
                .is_some_and(|n| GATE_FIELDS.contains(&n.expose_untrusted().as_str()));
        matches!(
            g.kind,
            GapKind::GapsTruncated | GapKind::UnexpectedSchemaVersion
        ) || root_gate
            || gap_is_damage(record.source, g.kind)
    });
    record.refused_file
        || gap_uncertain
        || curation_missing(record)
        || record.pins_differ()
        || external_unread(record, products)
}

/// Check what the range declares itself, even without a catalog owner or an
/// implemented product scheme. Only SEMVER supplies its own release order.
/// Intake already checks Git syntax, unsupported kinds and missing openings.
fn unread_range(index: usize, range: &Range) -> bool {
    match range.kind {
        RangeKind::Semver => return range_problem(&SemVer, index, range).is_some(),
        RangeKind::Git | RangeKind::Unsupported(_) => return false,
        RangeKind::Ecosystem => {}
    }

    // Without an ecosystem order, compare only identical spellings. Never
    // infer which of two different versions is newer.
    let mut introduced = BTreeSet::new();
    let mut fixed = BTreeSet::new();
    let mut last = BTreeSet::new();
    let mut limits = BTreeSet::new();
    for event in &range.events {
        let (values, raw) = match event {
            Event::Introduced(v) => (&mut introduced, v),
            Event::Fixed(v) => (&mut fixed, v),
            Event::LastAffected(v) => (&mut last, v),
            Event::Limit(v) => (&mut limits, v),
            Event::Unrecognised => return true,
        };
        // expose_untrusted: compare reserved values and exact ties only.
        let text = raw.expose_untrusted().trim_ascii();
        if text.trim().is_empty()
            || (text == "0" && !matches!(event, Event::Introduced(_)))
            || (text == "*" && !matches!(event, Event::Limit(_)))
        {
            return true;
        }
        values.insert(text);
    }
    // An opening can coincide with last_affected only as an isolated point.
    // If the range starts open, at least one closing must precede any points.
    !introduced.is_disjoint(&fixed)
        || (introduced.contains("0") && !last.is_empty() && last.is_subset(&introduced))
        // A limit must allow every affected endpoint. If every limit is
        // itself affected, even the greatest fails. A '*' always passes.
        || (!limits.is_empty() && limits.iter().all(|v| introduced.contains(v) || last.contains(v)))
}

/// Check every outside range before resolving its package, then apply each
/// owner's evaluator to its ranges and listed versions. A positive answer in
/// one entry cannot cover up an unreadable sibling and allow a withdrawal.
fn external_unread(record: &Record, products: &Products) -> bool {
    if record.source != Source::External {
        return false;
    }
    record.advisory.affected.iter().any(|entry| {
        // expose_untrusted: a blank listed version names no release in any scheme.
        if entry
            .versions
            .iter()
            .any(|v| v.expose_untrusted().trim().is_empty())
        {
            return true;
        }
        if entry
            .ranges
            .iter()
            .enumerate()
            .any(|(i, r)| unread_range(i, r))
        {
            return true;
        }
        let Ok(key) = &entry.package.key else {
            return false;
        };
        products
            .for_package(key)
            .iter()
            .any(|p| scheme_unread(&p.scheme, entry))
    })
}

/// Whether `entry` holds something `scheme`'s own evaluator could not read,
/// whatever the installed version: a range the evaluator answers unknown before
/// it compares anything (the shared reader `range::range_problem`: the range
/// kind, every boundary, and the range's shape; both halves of the dual check
/// for a channel product), or a listed version the scheme's `parse` rejects. A
/// `GIT` range is skipped here. Intake checks its repository and commit
/// syntax, and the evaluator's `NoCommitGraph` never clears.
fn scheme_unread(scheme: &SchemeChoice, entry: &AffectedEntry) -> bool {
    let ranges = |unread: &dyn Fn(usize, &Range) -> bool| {
        entry
            .ranges
            .iter()
            .enumerate()
            .any(|(i, range)| !matches!(range.kind, RangeKind::Git) && unread(i, range))
    };
    let listed = |reads: &dyn Fn(&str) -> bool| {
        entry.versions.iter().any(|v| {
            // expose_untrusted: validated by the scheme's parse; never printed or stored.
            !reads(v.expose_untrusted().trim_ascii())
        })
    };
    match scheme {
        SchemeChoice::GoTag => {
            ranges(&|i, r| range_problem(&GoTag, i, r).is_some())
                || listed(&|v| GoTag.parse(v).is_ok())
        }
        SchemeChoice::BitcoinCore => {
            let s = BitcoinCore::new(RcEvidence::Reported);
            ranges(&|i, r| range_problem(&s, i, r).is_some()) || listed(&|v| s.parse(v).is_ok())
        }
        SchemeChoice::Channel(c) => {
            let s = ChannelScheme::new(*c);
            ranges(&|i, r| channel_range_problem(&s, i, r).is_some())
                || listed(&|v| s.parse(v).is_ok() && GoTag.parse(v).is_ok())
        }
        SchemeChoice::Calver => {
            ranges(&|i, r| range_problem(&Calver, i, r).is_some())
                || listed(&|v| Calver.parse(v).is_ok())
        }
        SchemeChoice::GitDescribe => {
            ranges(&|i, r| range_problem(&GitDescribe, i, r).is_some())
                || listed(&|v| GitDescribe.parse(v).is_ok())
        }
        SchemeChoice::Pep440 => {
            ranges(&|i, r| range_problem(&Pep440, i, r).is_some())
                || listed(&|v| Pep440.parse(v).is_ok())
        }
        // No order: these never clear, so there is nothing to read.
        SchemeChoice::NotImplemented(_) => false,
    }
}

// ------------------------------------------------------------ setups

/// The facts of one setup and their folded view, in one canonical order, so a
/// [`FactRef`] names the same fact whatever order the caller gave.
#[derive(Clone, Debug)]
pub struct Setup {
    id: SetupId,
    facts: Vec<Fact>,
    view: SetupView,
    stamp: u64,
}

impl Setup {
    /// The production constructor: the facts one scan read. It consumes the
    /// scan and takes the setup id from it, and refuses any fact that is not a
    /// `Live` fact of this very scan.
    ///
    /// # Errors
    /// `StaleLiveFact` for a live fact of another scan (or one read back from a
    /// file), `NotFromThisScan` for any other back end.
    pub fn for_scan(scan: Scan, facts: Vec<Fact>) -> Result<Setup, ScopeError> {
        let this = scan.id();
        for (index, fact) in facts.iter().enumerate() {
            match &fact.source.backend {
                Backend::Live { scan } if *scan == this => {}
                Backend::Live { .. } => return Err(ScopeError::StaleLiveFact { index }),
                _ => return Err(ScopeError::NotFromThisScan { index }),
            }
        }
        Ok(Self::build(scan.setup().clone(), facts))
    }

    /// Test-only: a setup from any facts that name it (or none).
    ///
    /// # Errors
    /// `ForeignFact` for a fact whose back end names another setup.
    #[doc(hidden)]
    pub fn new(id: SetupId, facts: Vec<Fact>) -> Result<Setup, ScopeError> {
        for (index, fact) in facts.iter().enumerate() {
            match &fact.source.backend {
                Backend::Fixture { setup } | Backend::Recorded { setup } if *setup != id => {
                    return Err(ScopeError::ForeignFact { index });
                }
                _ => {}
            }
        }
        Ok(Self::build(id, facts))
    }

    fn build(id: SetupId, facts: Vec<Fact>) -> Setup {
        // A fact that could not be written out (no such fact exists today) keeps
        // a key of its own position, which no written fact equals, so it is
        // never merged with another.
        let mut keyed: Vec<(String, Fact)> = facts
            .into_iter()
            .enumerate()
            .map(|(i, f)| {
                let key = serde_json::to_string(&f).unwrap_or_else(|_| format!("\u{0}{i}"));
                (key, f)
            })
            .collect();
        keyed.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.source.cmp(&b.1.source)));
        keyed.dedup_by(|b, a| a.0 == b.0 && a.1.source == b.1.source);
        let mut hasher = DefaultHasher::new();
        id.hash(&mut hasher);
        for (text, _) in &keyed {
            text.hash(&mut hasher);
        }
        let facts: Vec<Fact> = keyed.into_iter().map(|(_, f)| f).collect();
        let view = setup_view(&facts);
        Setup {
            id,
            facts,
            view,
            stamp: hasher.finish(),
        }
    }

    /// The setup's id.
    pub fn id(&self) -> &SetupId {
        &self.id
    }

    /// The facts, in canonical order.
    pub fn facts(&self) -> &[Fact] {
        &self.facts
    }

    /// The fact a [`FactRef`] names; `None` for a reference from another setup.
    pub fn fact(&self, r: FactRef) -> Option<&Fact> {
        if r.stamp != self.stamp {
            return None;
        }
        self.facts.get(usize::try_from(r.index).ok()?)
    }

    /// The folded view.
    pub fn view(&self) -> &SetupView {
        &self.view
    }
}

/// The position of one fact in [`Setup::facts`], stamped with the setup it
/// came from (a 64-bit hash of the id and the canonical facts: a caller's
/// mistake is caught, not an adversary).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FactRef {
    stamp: u64,
    index: u32,
}

impl FactRef {
    /// The fact's position in [`Setup::facts`].
    pub fn index(self) -> u32 {
        self.index
    }
}

// ------------------------------------------------------------ outcomes

/// Where an answer is about.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AnswerSubject {
    /// A service, device, app or miner instance.
    Instance(InstanceRef),
    /// A package inside a service instance.
    Package {
        /// The instance it is inside.
        inside: InstanceRef,
        /// The package's product.
        product: CatalogId,
    },
    /// The setup's platform.
    Platform(CatalogId),
    /// A product whose presence or coverage is unknown.
    Product(CatalogId),
    /// An entry with no product (its package is not in the catalog).
    Entry,
}

impl AnswerSubject {
    /// The product the subject is about, if any.
    pub(crate) fn product(&self) -> Option<&CatalogId> {
        match self {
            Self::Instance(i) => Some(&i.catalog),
            Self::Package { product, .. } | Self::Platform(product) | Self::Product(product) => {
                Some(product)
            }
            Self::Entry => None,
        }
    }
}

/// Why a product's presence is unknown.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PresenceGap {
    /// Nobody looked.
    NotChecked,
    /// Something that may be it answered without identifying itself.
    Unidentified,
    /// The search was not complete.
    IncompleteCoverage,
    /// The readings disagree.
    Conflict,
    /// No permission to look.
    NoPermission,
    /// It did not reply.
    NoReply,
    /// The reply could not be read.
    Unparsable,
    /// Looking is not supported here.
    NotSupportedHere,
    /// A fork or bundler that may contain the product is neither present nor
    /// proved absent.
    ComponentUnchecked {
        /// The fork or bundler.
        component: CatalogId,
    },
    /// A package was looked for in containers, but nothing examined the host.
    HostUnchecked,
}

/// A running or stopped instance that is not the product itself but may contain it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Component {
    /// A fork of `upstream`.
    Fork {
        /// The product it forks.
        upstream: CatalogId,
    },
    /// A product that ships `bundled` inside itself.
    Bundle {
        /// The product it ships.
        bundled: CatalogId,
    },
}

/// One fact a decision rests on, reviewed fields only (no outside text).
/// Read-only: built only inside this crate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecidingFact {
    fact: FactRef,
    subject: Subject,
    claim: &'static str,
    sensor: SensorId,
    method: Option<Method>,
    observed_at: FactTime,
    clears: bool,
}

impl DecidingFact {
    /// The exact fact.
    pub fn fact(&self) -> FactRef {
        self.fact
    }
    /// The fact's subject.
    pub fn subject(&self) -> &Subject {
        &self.subject
    }
    /// The claim's family (`Claim::kind`).
    pub fn claim(&self) -> &'static str {
        self.claim
    }
    /// The sensor that stated it.
    pub fn sensor(&self) -> SensorId {
        self.sensor
    }
    /// The detection method, for a service fact.
    pub fn method(&self) -> Option<Method> {
        self.method
    }
    /// When it was observed.
    pub fn observed_at(&self) -> FactTime {
        self.observed_at
    }
    /// Whether its source is an allowlist row for the decision (display only).
    pub fn clears(&self) -> bool {
        self.clears
    }
}

/// Why an out-of-range version can't clear.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UncorroboratedReason {
    /// No source that may clear read it.
    NoClearingSource,
    /// The sources disagree.
    SourcesDisagree,
}

impl From<Blocked> for UncorroboratedReason {
    fn from(b: Blocked) -> Self {
        match b {
            Blocked::NoWitness => Self::NoClearingSource,
            Blocked::SourcesDisagree => Self::SourcesDisagree,
        }
    }
}

/// One installed thing: an instance, a package in a container, the platform,
/// or a component that may contain the product. Read-only.
#[derive(Clone, Debug)]
pub struct Located {
    subject: AnswerSubject,
    version: Observed<PlainVersion>,
    rc: RcEvidence,
    running: bool,
    clears: Result<Vec<DecidingFact>, UncorroboratedReason>,
    sources: Vec<DecidingFact>,
    via: Option<Component>,
    present_by: Vec<DecidingFact>,
}

impl Located {
    /// What it is.
    pub fn subject(&self) -> &AnswerSubject {
        &self.subject
    }
    /// Its folded version.
    pub fn version(&self) -> &Observed<PlainVersion> {
        &self.version
    }
    /// Whether its source shows Bitcoin Core release candidates.
    pub fn rc(&self) -> RcEvidence {
        self.rc
    }
    /// False only for a stopped instance (its version is still evaluated).
    pub fn running(&self) -> bool {
        self.running
    }
    /// The witnesses that let an out-of-range answer clear, or why there are none.
    pub fn clears(&self) -> &Result<Vec<DecidingFact>, UncorroboratedReason> {
        &self.clears
    }
    /// Every fact bound to the item (evidence, not authority).
    pub fn sources(&self) -> &[DecidingFact] {
        &self.sources
    }
    /// Set when a fork or bundler instance stands in for the product.
    pub fn via(&self) -> Option<&Component> {
        self.via.as_ref()
    }
    /// The state facts that made it present.
    pub(crate) fn present_by(&self) -> &[DecidingFact] {
        &self.present_by
    }
}

/// What is known about one product on this setup. Read-only.
#[derive(Clone, Debug)]
pub struct ProductPresence {
    present: Vec<Located>,
    unknown: Vec<(AnswerSubject, PresenceGap)>,
    proved_absent: bool,
    absent_by: Vec<DecidingFact>,
    covered_by: Vec<DecidingFact>,
    present_by: Vec<DecidingFact>,
}

impl ProductPresence {
    fn unknown_only(subject: AnswerSubject, gap: PresenceGap) -> Self {
        Self {
            present: Vec::new(),
            unknown: vec![(subject, gap)],
            proved_absent: false,
            absent_by: Vec::new(),
            covered_by: Vec::new(),
            present_by: Vec::new(),
        }
    }
    /// Instances, installed packages, the platform, and components.
    pub fn present(&self) -> &[Located] {
        &self.present
    }
    /// What could not be settled, and why.
    pub fn unknown(&self) -> &[(AnswerSubject, PresenceGap)] {
        &self.unknown
    }
    /// True only when every location the product may be in was witnessed empty.
    pub fn proved_absent(&self) -> bool {
        self.proved_absent
    }
    /// The witnesses of absence (empty unless `proved_absent`).
    pub fn absent_by(&self) -> &[DecidingFact] {
        &self.absent_by
    }
    /// When something is present: the absence witnesses of every instance that
    /// left the search (the product's own, and every fork's and bundler's).
    pub fn covered_by(&self) -> &[DecidingFact] {
        &self.covered_by
    }
    /// The state facts that made each present item present.
    pub fn present_by(&self) -> &[DecidingFact] {
        &self.present_by
    }
}

/// One affected entry's answer for one subject.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryOutcome {
    /// From the evaluator; `NotApplicable` is never produced here.
    Version(VersionEvidence),
    /// The evaluator said out of range, but the version can't clear.
    Uncorroborated(UncorroboratedReason),
    /// An absence, scope exclusion or out-of-range answer that record-wide
    /// uncertainty forbids.
    RecordUncertain,
    /// The entry's platform scope proved not to apply.
    ScopeExcluded,
    /// Every product of the entry proved absent.
    Absent,
    /// Where the product is, or whether it is here, is unknown.
    PresenceUnknown(PresenceGap),
    /// Scope text that can't be evaluated, or a fact it needs is missing,
    /// unbound or can't clear.
    ScopeUnknown {
        /// The entry names a hardware model.
        model: bool,
    },
    /// The entry's package is in no product, or its key failed to canonicalise.
    PackageUnmapped,
    /// The product's versions can't be compared yet.
    SchemeNotImplemented,
    /// A fork runs and no mapping says which upstream release it contains.
    ForkUnmapped {
        /// The fork.
        fork: CatalogId,
        /// The product it forks.
        upstream: CatalogId,
    },
    /// A bundler runs and no mapping says which release it ships.
    BundleUnmapped {
        /// The bundler.
        bundle: CatalogId,
        /// The product it ships.
        bundled: CatalogId,
    },
}

/// Which reading of a corpus record an answer came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EntryReading {
    /// The evaluated entries (a corpus record's reviewed rows).
    Reviewed,
    /// The file's own entries, read only for a positive the rows lack.
    File,
}

/// A version from the record, safe to show.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FixVersion {
    /// Display-shaped for the subject's scheme, and reviewed text.
    Release(PlainVersion),
    /// Valid and compared, but not shown: rendered as "the fixed version named
    /// in the advisory".
    SeeAdvisory,
}

/// One entry's own fix candidate, read from that entry alone and never checked
/// against the subject's other entries, so it has no "fixed in" variant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryFix {
    /// This entry's smallest fixed boundary above the installed version.
    NextFixedBoundary(FixVersion),
    /// This entry's smallest last-affected boundary at or above it.
    LastAffected(FixVersion),
    /// For unknown answers: the entry's fixed boundaries, record order, deduplicated.
    NamedFixes(Vec<FixVersion>),
    /// No candidate to offer, including one contradicted by the reviewed record.
    NoneNamed,
}

/// What the advisory's fix is for one subject, in the record's own words
/// (validated, then display-checked). Only [`fix_for_subject`] produces one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FixAdvice {
    /// Checked against every entry that applies to the subject.
    FixedIn(VerifiedFix),
    /// "Versions up to and including v are affected"; never shown as a fix.
    LastAffected(FixVersion),
    /// For unknown answers: the record's fixed boundaries, unverified.
    NamedFixes(Vec<FixVersion>),
    /// The record names fixes, but none could be verified for this setup.
    NoneVerified(Vec<FixVersion>),
    /// No fix offered here. A finding can also withhold a named fix, as
    /// described by [`Finding::fix`](crate::Finding::fix).
    NoneNamed,
}

/// One affected entry's answer for one subject. Read-only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryAnswer {
    entry: usize,
    product: Option<CatalogId>,
    subject: AnswerSubject,
    reported: Option<PlainVersion>,
    shown: Option<PlainVersion>,
    decided_by: Vec<DecidingFact>,
    support: Vec<DecidingFact>,
    outcome: EntryOutcome,
    fix: EntryFix,
    question: Option<String>,
    reading: EntryReading,
}

impl EntryAnswer {
    /// The entry index in the evaluated entries.
    pub fn entry(&self) -> usize {
        self.entry
    }
    /// The entry's product, if its package maps to one.
    pub fn product(&self) -> Option<&CatalogId> {
        self.product.as_ref()
    }
    /// What the answer is about.
    pub fn subject(&self) -> &AnswerSubject {
        &self.subject
    }
    /// The version as observed: local only, never in a question or a message.
    pub fn reported(&self) -> Option<&PlainVersion> {
        self.reported.as_ref()
    }
    /// The version safe to show and send.
    pub fn shown(&self) -> Option<&PlainVersion> {
        self.shown.as_ref()
    }
    /// The witnesses of a clearing answer; for others, the item's sources.
    pub fn decided_by(&self) -> &[DecidingFact] {
        &self.decided_by
    }
    /// For a clearing answer, the facts it needs that are not witnesses.
    pub fn support(&self) -> &[DecidingFact] {
        &self.support
    }
    /// The outcome.
    pub fn outcome(&self) -> &EntryOutcome {
        &self.outcome
    }
    /// This entry's own fix candidate (never verified).
    pub fn fix(&self) -> &EntryFix {
        &self.fix
    }
    /// The question, exactly when the answer is unknown.
    pub fn question(&self) -> Option<&str> {
        self.question.as_deref()
    }
    /// True only for a positive read from a damaged corpus file's own entries.
    pub fn from_file(&self) -> bool {
        self.reading == EntryReading::File
    }
}

/// The version call for one setup and one advisory: Judge B's `version` label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairVersion {
    /// Some installed build is affected.
    InRange,
    /// Every installed build is past the affected versions, witnessed.
    OutOfRange,
    /// Can't tell.
    Unknown,
    /// None of the advisory's products is here.
    NotApplicable,
}

impl PairVersion {
    /// Judge B's label.
    pub fn label(self) -> &'static str {
        match self {
            Self::InRange => "in-range",
            Self::OutOfRange => "out-of-range",
            Self::Unknown => "unknown",
            Self::NotApplicable => "not-applicable",
        }
    }
}

// ------------------------------------------------------------ display

/// One or more ASCII digits at the start of `s`; returns the rest.
fn digits(s: &str) -> Option<&str> {
    let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    (end > 0).then(|| s.get(end..)).flatten()
}

/// `D(.D){min-1..=max-1}`, the whole of `s`.
fn dotted(s: &str, min: usize, max: usize) -> bool {
    let mut rest = s;
    let mut parts = 0;
    loop {
        let Some(after) = digits(rest) else {
            return false;
        };
        parts += 1;
        match after.strip_prefix('.') {
            Some(next) if parts < max => rest = next,
            Some(_) => return false,
            None => return after.is_empty() && parts >= min,
        }
    }
}

/// `D.D` or `D.D.D` followed by `rest` handled by `tail`.
fn shape(text: &str, scheme: &SchemeChoice) -> bool {
    match scheme {
        SchemeChoice::GoTag => dotted(text.strip_prefix('v').unwrap_or(text), 3, 3),
        SchemeChoice::BitcoinCore => {
            let (base, rc) = match text.split_once("rc") {
                Some((base, n)) => (base, Some(n)),
                None => (text, None),
            };
            dotted(base, 2, 3) && rc.is_none_or(|n| digits(n) == Some(""))
        }
        SchemeChoice::Channel(c) => {
            let Some((base, rest)) = text.split_once('-') else {
                return false;
            };
            let Some(tail) = rest.strip_prefix(c.name()) else {
                return false;
            };
            dotted(base, 3, 3)
                && (tail.is_empty() || tail.strip_prefix(".rc").and_then(digits) == Some(""))
        }
        SchemeChoice::Calver => dotted(text, 2, 3),
        SchemeChoice::Pep440 => dotted(text, 2, usize::MAX),
        SchemeChoice::GitDescribe | SchemeChoice::NotImplemented(_) => false,
    }
}

/// Whether `scheme`'s own parser accepts `text`.
fn parses(text: &str, scheme: &SchemeChoice) -> bool {
    match scheme {
        SchemeChoice::GoTag => GoTag.parse(text).is_ok(),
        SchemeChoice::BitcoinCore => BitcoinCore::new(RcEvidence::Reported).parse(text).is_ok(),
        SchemeChoice::Channel(c) => ChannelScheme::new(*c).parse(text).is_ok(),
        SchemeChoice::Calver => Calver.parse(text).is_ok(),
        SchemeChoice::GitDescribe => GitDescribe.parse(text).is_ok(),
        SchemeChoice::Pep440 => Pep440.parse(text).is_ok(),
        SchemeChoice::NotImplemented(_) => false,
    }
}

/// The one display check for every version that leaves the matcher (binding
/// rule 7): the scheme's parser accepts it and its bytes are digits, dots and
/// the scheme's reviewed literals only (checked by hand, no regex).
pub fn display_shaped(v: &PlainVersion, scheme: &SchemeChoice) -> bool {
    shape(v.as_str(), scheme) && parses(v.as_str(), scheme)
}

/// The version an answer may show: only a witnessed, display-shaped version of
/// the product itself (never a component's).
pub(crate) fn shown_version(located: &Located, scheme: &SchemeChoice) -> Option<PlainVersion> {
    if located.via.is_some() || located.clears.is_err() {
        return None;
    }
    match &located.version {
        Observed::Seen(v) if display_shaped(v, scheme) => Some(v.clone()),
        _ => None,
    }
}

// ------------------------------------------------------------ evaluation

/// Evaluates entry `e` of `advisory` for `installed` in `scheme`. `None` for a
/// scheme with no implemented order.
pub(crate) fn evaluate(
    scheme: &SchemeChoice,
    rc: RcEvidence,
    advisory: &Advisory,
    e: usize,
    installed: Option<&str>,
) -> Option<VersionEvidence> {
    Some(match scheme {
        SchemeChoice::GoTag => evaluate_entry(&GoTag, advisory, e, installed),
        SchemeChoice::BitcoinCore => evaluate_entry(&BitcoinCore::new(rc), advisory, e, installed),
        SchemeChoice::Channel(c) => {
            evaluate_channel_entry(&ChannelScheme::new(*c), advisory, e, installed)
        }
        SchemeChoice::Calver => evaluate_entry(&Calver, advisory, e, installed),
        SchemeChoice::GitDescribe => evaluate_entry(&GitDescribe, advisory, e, installed),
        SchemeChoice::Pep440 => evaluate_entry(&Pep440, advisory, e, installed),
        SchemeChoice::NotImplemented(_) => return None,
    })
}

/// Three values: whether a condition (or a scope) holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tri {
    /// It holds.
    True,
    /// It does not hold, and a witness says so.
    False,
    /// Guard Dog can't tell.
    Unknown,
}

impl Tri {
    /// AND: any False is False, else any Unknown is Unknown, else True (an
    /// empty AND is True; every rule states its non-empty requirement itself).
    pub fn and(self, other: Tri) -> Tri {
        match (self, other) {
            (Tri::False, _) | (_, Tri::False) => Tri::False,
            (Tri::Unknown, _) | (_, Tri::Unknown) => Tri::Unknown,
            _ => Tri::True,
        }
    }

    /// OR: any True is True, else any Unknown is Unknown, else False.
    pub fn or(self, other: Tri) -> Tri {
        match (self, other) {
            (Tri::True, _) | (_, Tri::True) => Tri::True,
            (Tri::Unknown, _) | (_, Tri::Unknown) => Tri::Unknown,
            _ => Tri::False,
        }
    }

    /// Judge B's condition label: `met`, `not-met` or `unknown`.
    pub fn label(self) -> &'static str {
        match self {
            Tri::True => "met",
            Tri::False => "not-met",
            Tri::Unknown => "unknown",
        }
    }
}

/// The two reviewed platform texts.
const SCOPE_64: &str = "64-bit systems, including Windows";
const SCOPE_32_OR_FAT32: &str = "32-bit systems, or blocks stored on a FAT32 file system";

/// An entry's scope for one item.
pub(crate) struct ScopeRead {
    pub(crate) tri: Tri,
    pub(crate) model: bool,
    /// The word-size and block-storage witnesses that made it False.
    pub(crate) witnesses: Vec<DecidingFact>,
    /// The facts read to make it True.
    pub(crate) support: Vec<DecidingFact>,
}

/// Where an item's bound facts live: its instance (an instance, or the
/// container a package is in), or nowhere but the setup (the platform).
pub(crate) fn scope_instance(subject: &AnswerSubject) -> Option<&InstanceRef> {
    match subject {
        AnswerSubject::Instance(i) => Some(i),
        AnswerSubject::Package { inside, .. } => Some(inside),
        AnswerSubject::Platform(_) | AnswerSubject::Product(_) | AnswerSubject::Entry => None,
    }
}

fn host_word_sizes(setup: &Setup, size: gd_core::WordSize) -> Vec<DecidingFact> {
    facts_where(
        setup,
        ClearingClaim::WordSize,
        |f| matches!(&f.claim, Claim::Host { arch: Observed::Seen(a), .. } if a.word_size() == Some(size)),
    )
}

/// The word-size half: True when any host fact reads `flag` (any source: it
/// flags); False only with a `WordSize` witness of the other size.
pub(crate) fn word_size(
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
    // A live host fact is the kernel's arch and a recorded `arch` is the images'
    // metadata; a 32-bit bitcoind runs on a 64-bit host and inside an amd64
    // image, so only a synthetic setup's `arch` may exclude (binding rule 0).
    match clearing_witnesses(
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

/// The FAT32 half: True when any block-storage fact reads FAT32 (any subject,
/// any source); False only with a `BlockStorage` witness of a recognised other
/// file system bound to the item.
pub(crate) fn fat32(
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
    match clearing_witnesses(
        ClearingClaim::BlockStorage,
        setup,
        bound,
        |_| true,
        |f| match &f.claim {
            Claim::BlockStorage(kind) => Some(reading(kind)),
            _ => None,
        },
        |k| !matches!(k, FsKind::Fat32 | FsKind::Other(_)),
        fs_agree,
        &subject,
    ) {
        Ok(w) => (Tri::False, w, Vec::new()),
        Err(_) => (Tri::Unknown, Vec::new(), Vec::new()),
    }
}

/// `view.rs`'s rule: an unrecognised file system never agrees, even with itself.
fn fs_agree(a: &FsKind, b: &FsKind) -> bool {
    match (a, b) {
        (FsKind::Other(_), _) | (_, FsKind::Other(_)) => false,
        _ => std::mem::discriminant(a) == std::mem::discriminant(b),
    }
}

/// An entry's scope for an item whose bound facts live on `instance`.
pub(crate) fn read_scope(
    setup: &Setup,
    entry: &AffectedEntry,
    instance: Option<&InstanceRef>,
) -> ScopeRead {
    // expose_untrusted: exact match against reviewed literals; never printed or stored.
    let platform = entry
        .scope
        .platform
        .as_ref()
        .map(|t| t.expose_untrusted().as_str());
    let (tri, witnesses, support) = match platform {
        None => (Tri::True, Vec::new(), Vec::new()),
        Some(SCOPE_64) => word_size(setup, gd_core::WordSize::Bits64),
        Some(SCOPE_32_OR_FAT32) => {
            let (w, ww, ws) = word_size(setup, gd_core::WordSize::Bits32);
            let (f, fw, fs) = fat32(setup, instance);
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

/// Whether the entry's platform text is one of the two reviewed ones.
fn reviewed_scope_text(entry: &AffectedEntry) -> bool {
    // expose_untrusted: exact match against reviewed literals; never printed or stored.
    entry
        .scope
        .platform
        .as_ref()
        .is_some_and(|t| matches!(t.expose_untrusted().as_str(), SCOPE_64 | SCOPE_32_OR_FAT32))
}

// ------------------------------------------------------------ questions

pub(crate) fn name_of<'a>(products: &'a Products, id: &CatalogId) -> &'a str {
    products.get(id).map_or("this product", |p| p.name.as_str())
}

/// A package product's reviewed label: its name and its aliases ("xz-utils or liblzma").
fn package_label(products: &Products, id: &CatalogId) -> String {
    match products.get(id) {
        Some(p) => std::iter::once(p.name.as_str())
            .chain(p.aliases.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(" or "),
        None => String::from("this package"),
    }
}

/// The fixed-template question for an answer that reads as Unknown. `entry` is
/// `None` only for the one answer of a record with no entries; only the scope
/// question reads it.
pub(crate) fn question_for(
    products: &Products,
    entry: Option<&AffectedEntry>,
    subject: &AnswerSubject,
    product: Option<&CatalogId>,
    outcome: &EntryOutcome,
    shown_component: Option<&PlainVersion>,
) -> Option<String> {
    let name =
        |id: Option<&CatalogId>| id.map_or("the software it names", |id| name_of(products, id));
    let p = product.or(subject.product());
    let pname = name(p);
    Some(match outcome {
        EntryOutcome::Version(VersionEvidence::Unknown { question, .. }) => question.clone(),
        EntryOutcome::Version(_) | EntryOutcome::ScopeExcluded | EntryOutcome::Absent => {
            return None;
        }
        EntryOutcome::Uncorroborated(UncorroboratedReason::NoClearingSource) => match subject {
            AnswerSubject::Package { .. } => format!(
                "Guard Dog could not confirm which {pname} version is inside this service's running container. Which version is installed there?"
            ),
            _ => format!(
                "Guard Dog read {pname}'s version only from what the service says about itself, so it can't rule this advisory out. An image digest or a file hash would settle it."
            ),
        },
        EntryOutcome::Uncorroborated(UncorroboratedReason::SourcesDisagree) => format!(
            "Guard Dog got different versions for {pname} from different checks. Which version is installed?"
        ),
        EntryOutcome::RecordUncertain => format!(
            "Guard Dog could not read all of this advisory. Is {pname} installed here, and which version?"
        ),
        EntryOutcome::PresenceUnknown(gap) => presence_question(products, subject, product, gap),
        EntryOutcome::ScopeUnknown { model: true } => {
            String::from("This advisory applies only to some hardware models. Which model is it?")
        }
        EntryOutcome::ScopeUnknown { model: false } => {
            if entry.is_some_and(reviewed_scope_text) {
                format!(
                    "This advisory applies only to some builds. Is this {pname} program a 32-bit build, or are its blocks stored on FAT32?"
                )
            } else {
                String::from(
                    "This advisory applies only on some systems, and Guard Dog can't tell which. Does it apply to this one?",
                )
            }
        }
        EntryOutcome::PackageUnmapped => String::from(
            "This advisory names software Guard Dog has no catalog entry for. Is it installed here?",
        ),
        EntryOutcome::SchemeNotImplemented => format!(
            "Guard Dog cannot compare {pname} versions yet. Is the installed version at or above the advisory's fix?"
        ),
        EntryOutcome::ForkUnmapped { fork, upstream } => {
            contain_question(products, upstream, fork, shown_component)
        }
        EntryOutcome::BundleUnmapped { bundle, bundled } => {
            contain_question(products, bundled, bundle, shown_component)
        }
    })
}

/// The fixed-template question for an item whose presence is unknown: the
/// answer's `subject`, for the entry's `product`, with `gap`.
pub(crate) fn presence_question(
    products: &Products,
    subject: &AnswerSubject,
    product: Option<&CatalogId>,
    gap: &PresenceGap,
) -> String {
    let name =
        |id: Option<&CatalogId>| id.map_or("the software it names", |id| name_of(products, id));
    let p = product.or(subject.product());
    let pname = name(p);
    let kind = p.and_then(|id| products.get(id)).map(|p| p.kind);
    match gap {
        PresenceGap::NotChecked => match kind {
            Some(ProductKind::Package) => format!(
                "Is {pname} installed where these services run, or on the host itself, and which version?"
            ),
            Some(ProductKind::Platform) => format!(
                "Guard Dog did not check which system the host itself runs. Is this host running {pname}, and which version?"
            ),
            Some(ProductKind::Device) => format!(
                "Guard Dog does not look for hardware devices. Do you use a {pname} with this setup?"
            ),
            _ => format!("Is {pname} running here? Guard Dog did not check for it."),
        },
        PresenceGap::Unidentified => format!(
            "Something answered on a port {pname} uses but did not identify itself. Is it {pname}, and which version?"
        ),
        PresenceGap::IncompleteCoverage => format!(
            "Guard Dog could not look everywhere {pname} might be. Is it here, and which version?"
        ),
        PresenceGap::Conflict => match subject {
            AnswerSubject::Package { inside, product } => format!(
                "Guard Dog got conflicting readings of {} inside {}. Which version, if any, is installed in that container?",
                package_label(products, product),
                name_of(products, &inside.catalog)
            ),
            _ => format!(
                "Guard Dog got conflicting answers about {pname}. Is it running here, and which version?"
            ),
        },
        PresenceGap::NoPermission
        | PresenceGap::NoReply
        | PresenceGap::Unparsable
        | PresenceGap::NotSupportedHere => {
            format!("Is {pname} running here? Guard Dog could not tell.")
        }
        PresenceGap::HostUnchecked => format!(
            "Guard Dog did not check the host itself for {pname}. Which {pname} version, if any, is installed on the host?"
        ),
        PresenceGap::ComponentUnchecked { component } => {
            let cname = name_of(products, component);
            let pname = name(product);
            format!(
                "{cname} can contain {pname}, and Guard Dog could not check whether {cname} is here. Is it running here, and which version?"
            )
        }
    }
}

fn contain_question(
    products: &Products,
    inner: &CatalogId,
    outer: &CatalogId,
    shown: Option<&PlainVersion>,
) -> String {
    let inner = name_of(products, inner);
    let outer = name_of(products, outer);
    match shown {
        Some(v) => format!("Which {inner} version does {outer} {} contain?", v.as_str()),
        None => format!("Which {inner} version does this {outer} contain?"),
    }
}

// ------------------------------------------------------------ answers

/// How [`combine_entries`] reads one answer.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fold {
    In,
    Out,
    NotApplicable,
    Unknown,
}

fn fold_of(outcome: &EntryOutcome) -> Fold {
    match outcome {
        EntryOutcome::Version(VersionEvidence::InRange(_)) => Fold::In,
        EntryOutcome::Version(VersionEvidence::OutOfRange) => Fold::Out,
        EntryOutcome::Version(VersionEvidence::NotApplicable)
        | EntryOutcome::ScopeExcluded
        | EntryOutcome::Absent => Fold::NotApplicable,
        EntryOutcome::Version(VersionEvidence::Unknown { .. })
        | EntryOutcome::Uncorroborated(_)
        | EntryOutcome::RecordUncertain
        | EntryOutcome::PresenceUnknown(_)
        | EntryOutcome::ScopeUnknown { .. }
        | EntryOutcome::PackageUnmapped
        | EntryOutcome::SchemeNotImplemented
        | EntryOutcome::ForkUnmapped { .. }
        | EntryOutcome::BundleUnmapped { .. } => Fold::Unknown,
    }
}

/// Folds answers into one label: any In is `InRange`; else any Unknown is
/// `Unknown`; else any Out is `OutOfRange`; else `NotApplicable`. Empty input
/// is `Unknown`. Crate-private: no caller hands the matcher an outcome.
pub(crate) fn combine_entries(answers: &[EntryAnswer]) -> PairVersion {
    if answers.is_empty() {
        return PairVersion::Unknown;
    }
    let folds: Vec<Fold> = answers.iter().map(|a| fold_of(&a.outcome)).collect();
    if folds.contains(&Fold::In) {
        PairVersion::InRange
    } else if folds.contains(&Fold::Unknown) {
        PairVersion::Unknown
    } else if folds.contains(&Fold::Out) {
        PairVersion::OutOfRange
    } else {
        PairVersion::NotApplicable
    }
}

/// Judge B's version label: [`version_answers`], then the crate-private fold.
pub fn pair_version(setup: &Setup, products: &Products, record: &Record) -> PairVersion {
    combine_entries(&version_answers(setup, products, record))
}

/// What one evaluation pass needs, built once per call.
pub(crate) struct Ctx<'a> {
    pub(crate) setup: &'a Setup,
    pub(crate) products: &'a Products,
    pub(crate) record: &'a Record,
    pub(crate) uncertain: bool,
    presence: std::cell::RefCell<BTreeMap<CatalogId, ProductPresence>>,
}

impl<'a> Ctx<'a> {
    pub(crate) fn new(setup: &'a Setup, products: &'a Products, record: &'a Record) -> Self {
        Ctx {
            setup,
            products,
            record,
            uncertain: record_uncertain(record, products),
            presence: std::cell::RefCell::new(BTreeMap::new()),
        }
    }

    pub(crate) fn presence(&self, id: &CatalogId) -> ProductPresence {
        if let Some(found) = self.presence.borrow().get(id) {
            return found.clone();
        }
        let found = presence(self.setup, self.products, id);
        self.presence.borrow_mut().insert(id.clone(), found.clone());
        found
    }
}

/// The answer builder: every field but the outcome-specific ones defaulted.
struct Draft {
    entry: usize,
    product: Option<CatalogId>,
    subject: AnswerSubject,
    outcome: EntryOutcome,
    reported: Option<PlainVersion>,
    shown: Option<PlainVersion>,
    decided_by: Vec<DecidingFact>,
    support: Vec<DecidingFact>,
    rc: RcEvidence,
    shown_component: Option<PlainVersion>,
}

impl Draft {
    fn new(
        entry: usize,
        product: Option<&CatalogId>,
        subject: AnswerSubject,
        outcome: EntryOutcome,
    ) -> Self {
        Draft {
            entry,
            product: product.cloned(),
            subject,
            outcome,
            reported: None,
            shown: None,
            decided_by: Vec::new(),
            support: Vec::new(),
            rc: RcEvidence::Reported,
            shown_component: None,
        }
    }

    fn finish(self, ctx: &Ctx, advisory: &Advisory, reading: EntryReading) -> EntryAnswer {
        let entry = advisory.affected.get(self.entry);
        // Asked with or without an entry: a record with no entries still gets
        // its `PackageUnmapped` question.
        let question = question_for(
            ctx.products,
            entry,
            &self.subject,
            self.product.as_ref(),
            &self.outcome,
            self.shown_component.as_ref(),
        );
        let fix = match (reading, entry) {
            (EntryReading::Reviewed, Some(entry)) => fix::entry_fix(
                ctx,
                entry,
                self.product.as_ref(),
                scope_instance(&self.subject),
                &self.outcome,
                self.reported.as_ref(),
                self.rc,
            ),
            _ => EntryFix::NoneNamed,
        };
        EntryAnswer {
            entry: self.entry,
            product: self.product,
            subject: self.subject,
            reported: self.reported,
            shown: self.shown,
            decided_by: self.decided_by,
            support: self.support,
            outcome: self.outcome,
            fix,
            question,
            reading,
        }
    }
}

/// Every affected entry's answers for this setup: the one entry point the
/// scanner uses. Answers are read-only.
pub fn version_answers(setup: &Setup, products: &Products, record: &Record) -> Vec<EntryAnswer> {
    version_answers_in(&Ctx::new(setup, products, record))
}

/// [`version_answers`] in a pass that already has its context: the verdict
/// shares one per pair with the conditions, so presence is computed once.
pub(crate) fn version_answers_in(ctx: &Ctx) -> Vec<EntryAnswer> {
    let record = ctx.record;
    let evaluated = record.evaluated();
    let mut answers: Vec<EntryAnswer> = Vec::new();
    if evaluated.affected.is_empty() {
        answers.push(
            Draft::new(0, None, AnswerSubject::Entry, EntryOutcome::PackageUnmapped).finish(
                ctx,
                evaluated,
                EntryReading::Reviewed,
            ),
        );
    }
    for (e, entry) in evaluated.affected.iter().enumerate() {
        for draft in entry_drafts(ctx, evaluated, e, entry) {
            answers.push(draft.finish(ctx, evaluated, EntryReading::Reviewed));
        }
    }
    if record.pins_differ() {
        // The parsed reading flags but never speaks: at most one positive per
        // subject, only where the reviewed reading had none, with no fix.
        let parsed = record.advisory();
        let mut flagged: BTreeSet<AnswerSubject> = answers
            .iter()
            .filter(|a| fold_of(&a.outcome) == Fold::In)
            .map(|a| a.subject.clone())
            .collect();
        for (e, entry) in parsed.affected.iter().enumerate() {
            for draft in entry_drafts(ctx, parsed, e, entry) {
                if fold_of(&draft.outcome) == Fold::In && flagged.insert(draft.subject.clone()) {
                    answers.push(draft.finish(ctx, parsed, EntryReading::File));
                }
            }
        }
    }
    answers
}

/// Steps 1 to 3 of "Per entry" for entry `e` of `advisory`.
fn entry_drafts(ctx: &Ctx, advisory: &Advisory, e: usize, entry: &AffectedEntry) -> Vec<Draft> {
    let Ok(key) = &entry.package.key else {
        return vec![Draft::new(
            e,
            None,
            AnswerSubject::Entry,
            EntryOutcome::PackageUnmapped,
        )];
    };
    let products = ctx.products.for_package(key);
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
        let presence = ctx.presence(&p.id);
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
                if let Some(flag) = unknown_item_flag(ctx, advisory, e, entry, p, subject) {
                    drafts.push(flag);
                }
            }
            for item in &presence.present {
                drafts.push(present_draft(ctx, advisory, e, entry, p, item, &presence));
            }
            if presence.present.is_empty() && presence.unknown.is_empty() {
                // No rule above produced an answer; never clear by omission.
                drafts.push(Draft::new(
                    e,
                    Some(&p.id),
                    AnswerSubject::Product(p.id.clone()),
                    EntryOutcome::PresenceUnknown(PresenceGap::NotChecked),
                ));
            }
        }
        if ctx.uncertain {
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

/// The versions an item's bound facts carry, distinct, in fact order, with the
/// facts that carry each.
fn bound_versions(ctx: &Ctx, subject: &AnswerSubject) -> Vec<(PlainVersion, Vec<DecidingFact>)> {
    let setup = ctx.setup;
    let mut out: Vec<(PlainVersion, Vec<DecidingFact>)> = Vec::new();
    for (index, fact) in setup.facts.iter().enumerate() {
        let (version, claim) = match (subject, &fact.subject, &fact.claim) {
            (AnswerSubject::Instance(i), Subject::Service(s), Claim::Service { version, .. })
                if s == i =>
            {
                (version, ClearingClaim::ServiceVersion)
            }
            (
                AnswerSubject::Package { inside, product },
                Subject::Service(s),
                Claim::Package {
                    product: q,
                    version,
                    ..
                },
            ) if s == inside && q == product => (version, ClearingClaim::PackageInContainer),
            (AnswerSubject::Platform(p), Subject::Setup, Claim::Platform { id, version })
                if id == p =>
            {
                (version, ClearingClaim::PlatformVersion)
            }
            _ => continue,
        };
        let Observed::Seen(v) = version else { continue };
        let Some(d) = deciding_fact(setup, index, claim, false) else {
            continue;
        };
        match out.iter_mut().find(|(seen, _)| seen == v) {
            Some((_, facts)) => facts.push(d),
            None => out.push((v.clone(), vec![d])),
        }
    }
    out
}

/// The positive-first arm: the first bound version that is in range, as an
/// answer for `subject`.
#[allow(clippy::too_many_arguments)]
fn positive_first(
    ctx: &Ctx,
    advisory: &Advisory,
    e: usize,
    p: &Product,
    subject: &AnswerSubject,
    rc: RcEvidence,
) -> Option<Draft> {
    for (v, facts) in bound_versions(ctx, subject) {
        let Some(found @ VersionEvidence::InRange(_)) =
            evaluate(&p.scheme, rc, advisory, e, Some(v.as_str()))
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

/// A seen version on an instance or package whose presence is unknown still
/// flags (it never clears): its first in-range version, if the entry's scope is
/// True for it.
fn unknown_item_flag(
    ctx: &Ctx,
    advisory: &Advisory,
    e: usize,
    entry: &AffectedEntry,
    p: &Product,
    subject: &AnswerSubject,
) -> Option<Draft> {
    let rc = match subject {
        AnswerSubject::Instance(i) => rc_evidence(ctx.setup, i),
        AnswerSubject::Package { .. } => RcEvidence::Reported,
        _ => return None,
    };
    if read_scope(ctx.setup, entry, scope_instance(subject)).tri != Tri::True {
        return None;
    }
    positive_first(ctx, advisory, e, p, subject, rc)
}

/// The answer for one present item.
#[allow(clippy::too_many_arguments)]
fn present_draft(
    ctx: &Ctx,
    advisory: &Advisory,
    e: usize,
    entry: &AffectedEntry,
    p: &Product,
    item: &Located,
    presence: &ProductPresence,
) -> Draft {
    let scope = read_scope(ctx.setup, entry, scope_instance(&item.subject));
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
        Tri::False => {
            let mut d = base(EntryOutcome::ScopeExcluded);
            d.decided_by = merged(&[&scope.witnesses, &presence.covered_by]);
            d.support = item.present_by.clone();
            return d;
        }
        Tri::Unknown => return base(EntryOutcome::ScopeUnknown { model: scope.model }),
        Tri::True => {}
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
        // The component's own version, shown only in the question, and only
        // when it is witnessed and release-shaped for the component's scheme.
        d.shown_component = ctx.products.get(&component).and_then(|c| {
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
    if let Some(mut flag) = positive_first(ctx, advisory, e, p, &item.subject, item.rc) {
        flag.shown = shown_version(item, &p.scheme);
        return flag;
    }
    if let Observed::Unknown(u) = &item.version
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
    let Some(evidence) = evaluate(&p.scheme, item.rc, advisory, e, installed) else {
        return base(EntryOutcome::SchemeNotImplemented);
    };
    match (evidence, &item.clears) {
        (VersionEvidence::OutOfRange, Err(r)) => base(EntryOutcome::Uncorroborated(*r)),
        (VersionEvidence::OutOfRange, Ok(w)) => {
            let mut d = base(EntryOutcome::Version(VersionEvidence::OutOfRange));
            d.decided_by = merged(&[w, &presence.covered_by]);
            d.support = merged(&[&item.present_by, &scope.support]);
            d
        }
        (other, _) => base(EntryOutcome::Version(other)),
    }
}

/// The present item for `subject`, if `presence` holds one.
pub(crate) fn located_for<'p>(
    presence: &'p ProductPresence,
    subject: &AnswerSubject,
) -> Option<&'p Located> {
    presence.present.iter().find(|l| &l.subject == subject)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod witness_table {
    use gd_core::{
        Arch, BlindSpotKind, HintId, InstanceName, OutsideText, SettingId, SettingValue,
        Source as FactSource, Unknown, UnknownReason as FactUnknown,
    };

    use super::*;

    fn src(sensor: SensorId) -> FactSource {
        FactSource {
            sensor,
            backend: Backend::Fake,
        }
    }

    fn fact(subject: Subject, claim: Claim, sensor: SensorId) -> Fact {
        Fact::new(subject, claim, src(sensor), FactTime(1), vec![]).unwrap()
    }

    fn lnd(name: &str) -> Subject {
        Subject::Service(InstanceRef {
            catalog: CatalogId::parse("lnd").unwrap(),
            instance: InstanceName::parse(name).unwrap(),
        })
    }

    fn setup(facts: Vec<Fact>) -> Setup {
        Setup::new(SetupId::parse("unit").unwrap(), facts).unwrap()
    }

    fn unknown<T>(r: FactUnknown) -> Observed<T> {
        Observed::Unknown(Unknown::new(r))
    }

    fn platform(id: &str) -> Claim {
        Claim::Platform {
            id: CatalogId::parse(id).unwrap(),
            version: unknown(FactUnknown::NotChecked),
        }
    }

    fn exclusion(s: &Setup) -> Result<Vec<DecidingFact>, Blocked> {
        let docker = CatalogId::parse("docker").unwrap();
        clearing_witnesses(
            ClearingClaim::PlatformExclusion,
            s,
            |f| matches!(f.claim, Claim::Platform { .. }),
            |f| f.subject == Subject::Setup,
            |f| match &f.claim {
                Claim::Platform { id, .. } => Some(Reading::Seen(id)),
                _ => None,
            },
            |id| *id == docker,
            |a, b| a == b,
            &Subject::Setup,
        )
    }

    fn storage(s: &Setup) -> Result<Vec<DecidingFact>, Blocked> {
        clearing_witnesses(
            ClearingClaim::BlockStorage,
            s,
            |f| matches!(f.claim, Claim::BlockStorage(_)),
            |_| true,
            |f| match &f.claim {
                Claim::BlockStorage(k) => Some(reading(k)),
                _ => None,
            },
            |k| !matches!(k, FsKind::Fat32 | FsKind::Other(_)),
            fs_agree,
            &Subject::Setup,
        )
    }

    fn word(s: &Setup) -> Result<Vec<DecidingFact>, Blocked> {
        clearing_witnesses(
            ClearingClaim::WordSize,
            s,
            |f| f.subject == Subject::Host,
            |_| true,
            |f| match &f.claim {
                Claim::Host { arch, .. } => Some(reading(arch)),
                _ => None,
            },
            |a| a.word_size() == Some(gd_core::WordSize::Bits64),
            |a, b| a.word_size().is_some() && a.word_size() == b.word_size(),
            &Subject::Host,
        )
    }

    fn host(arch: Arch) -> Claim {
        Claim::Host {
            os: OutsideText::new("x"),
            os_version: unknown(FactUnknown::NotChecked),
            kernel: unknown(FactUnknown::NotChecked),
            arch: Observed::Seen(arch),
        }
    }

    fn lnd_version(s: &Setup, subject: &Subject) -> Result<Vec<DecidingFact>, Blocked> {
        let want = PlainVersion::parse("0.21.6-beta").unwrap();
        clearing_witnesses(
            ClearingClaim::ServiceVersion,
            s,
            |f| &f.subject == subject && matches!(f.claim, Claim::Service { .. }),
            |_| true,
            |f| match &f.claim {
                Claim::Service { version, .. } => Some(reading(version)),
                _ => None,
            },
            |v| *v == want,
            |a, b| a == b,
            subject,
        )
    }

    fn lnd_running(sensor: SensorId, version: Observed<PlainVersion>, method: Method) -> Fact {
        fact(
            lnd(""),
            Claim::Service {
                state: Observed::Seen(gd_core::ServiceState::Running),
                version,
                runs_as: gd_core::RunsAs::Unit {
                    name: OutsideText::new("lnd"),
                },
                method,
            },
            sensor,
        )
    }

    fn note(on: Subject, area: Area, what: BlindSpotKind) -> Fact {
        fact(
            on,
            Claim::BlindSpot {
                area,
                what,
                hint: HintId::parse("hint").unwrap(),
            },
            SensorId::LndRest,
        )
    }

    #[test]
    fn clearing_witnesses_table() {
        // Empty: no witness.
        assert_eq!(exclusion(&setup(vec![])).err(), Some(Blocked::NoWitness));
        // One clearing seen value that matches.
        let s = setup(vec![fact(
            Subject::Setup,
            platform("docker"),
            SensorId::Fixture,
        )]);
        assert_eq!(exclusion(&s).unwrap().len(), 1);
        // A clearing statement against umbrelOS on a service subject disagrees.
        let s = setup(vec![
            fact(Subject::Setup, platform("docker"), SensorId::Fixture),
            fact(lnd(""), platform("umbrelos"), SensorId::Fixture),
        ]);
        assert_eq!(exclusion(&s).err(), Some(Blocked::SourcesDisagree));
        // A non-clearing seen value only: no witness.
        let s = setup(vec![fact(
            Subject::Setup,
            platform("docker"),
            SensorId::DockerProxy,
        )]);
        assert_eq!(exclusion(&s).err(), Some(Blocked::NoWitness));
        // File systems: two agreeing, two disagreeing, one unrecognised.
        let fs = |k: FsKind, sensor| {
            fact(
                Subject::Setup,
                Claim::BlockStorage(Observed::Seen(k)),
                sensor,
            )
        };
        // Two agreeing statements (on two subjects, so the setup keeps both).
        let on_lnd = fact(
            lnd(""),
            Claim::BlockStorage(Observed::Seen(FsKind::Tmpfs)),
            SensorId::Fixture,
        );
        assert_eq!(
            storage(&setup(vec![fs(FsKind::Tmpfs, SensorId::Fixture), on_lnd]))
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            storage(&setup(vec![
                fs(FsKind::Tmpfs, SensorId::Fixture),
                fs(FsKind::Ext4, SensorId::Fixture)
            ]))
            .err(),
            Some(Blocked::SourcesDisagree)
        );
        assert_eq!(
            storage(&setup(vec![fs(
                FsKind::Other(OutsideText::new("zfs2")),
                SensorId::Fixture
            )]))
            .err(),
            Some(Blocked::SourcesDisagree)
        );
        // A clearing unknown beside a non-clearing seen value: no witness.
        let s = setup(vec![
            fact(
                Subject::Setup,
                Claim::BlockStorage(unknown(FactUnknown::NotChecked)),
                SensorId::Fixture,
            ),
            fs(FsKind::Tmpfs, SensorId::DockerProxy),
        ]);
        assert_eq!(storage(&s).err(), Some(Blocked::NoWitness));
        // A clearing seen value beside a clearing unknown: the seen one only.
        let s = setup(vec![
            fs(FsKind::Tmpfs, SensorId::Fixture),
            fact(
                Subject::Setup,
                Claim::BlockStorage(unknown(FactUnknown::NotChecked)),
                SensorId::Fixture,
            ),
        ]);
        let w = storage(&s).unwrap();
        assert_eq!(w.len(), 1);
        assert!(matches!(
            s.fact(w[0].fact()).unwrap().claim,
            Claim::BlockStorage(Observed::Seen(_))
        ));
        // A clearing value beside a non-clearing different one: disagreement.
        let s = setup(vec![
            fs(FsKind::Tmpfs, SensorId::Fixture),
            fs(FsKind::Ext4, SensorId::DockerProxy),
        ]);
        assert_eq!(storage(&s).err(), Some(Blocked::SourcesDisagree));
        // Any recorded conflict blocks.
        let s = setup(vec![
            fs(FsKind::Tmpfs, SensorId::Fixture),
            fact(
                Subject::Setup,
                Claim::BlockStorage(unknown(FactUnknown::Conflict)),
                SensorId::DockerProxy,
            ),
        ]);
        assert_eq!(storage(&s).err(), Some(Blocked::SourcesDisagree));
        // Word size: x86_64 and aarch64 agree (both 64-bit).
        let s = setup(vec![
            fact(Subject::Host, host(Arch::X86_64), SensorId::Fixture),
            fact(Subject::Host, host(Arch::Aarch64), SensorId::Fixture),
        ]);
        assert_eq!(word(&s).unwrap().len(), 2);
        // A consulted but unbound positive: an instance's Enabled beside the setup's Disabled.
        let key = SettingId::parse("option_enabled").unwrap();
        let setting = |subject: Subject, value| {
            fact(
                subject,
                Claim::Setting {
                    key: key.clone(),
                    value: Observed::Seen(value),
                },
                SensorId::Fixture,
            )
        };
        let s = setup(vec![
            setting(Subject::Setup, SettingValue::Disabled),
            setting(lnd(""), SettingValue::Enabled),
        ]);
        let r = clearing_witnesses(
            ClearingClaim::Setting,
            &s,
            |f| matches!(f.claim, Claim::Setting { .. }),
            |f| f.subject == Subject::Setup,
            |f| match &f.claim {
                Claim::Setting { value, .. } => Some(reading(value)),
                _ => None,
            },
            |v| *v == SettingValue::Disabled,
            |a, b| a == b,
            &Subject::Setup,
        );
        assert_eq!(r.err(), Some(Blocked::SourcesDisagree));
        // Disagreement notes: only a disagreement, only in the claim's area, only on the subject.
        let reply = || {
            lnd_running(
                SensorId::LndRest,
                Observed::Seen(PlainVersion::parse("0.21.6-beta").unwrap()),
                Method::ServiceReply,
            )
        };
        let s = setup(vec![reply()]);
        assert_eq!(lnd_version(&s, &lnd("")).unwrap().len(), 1);
        for (extra, want) in [
            (
                note(lnd(""), Area::Services, BlindSpotKind::MethodsDisagree),
                Err(Blocked::SourcesDisagree),
            ),
            (
                note(lnd("b"), Area::Services, BlindSpotKind::MethodsDisagree),
                Ok(1),
            ),
            (
                note(lnd(""), Area::Chain, BlindSpotKind::MethodsDisagree),
                Ok(1),
            ),
            (note(lnd(""), Area::Services, BlindSpotKind::NoReply), Ok(1)),
        ] {
            let s = setup(vec![reply(), extra]);
            assert_eq!(lnd_version(&s, &lnd("")).map(|w| w.len()), want);
        }
        // The view's own computed note blocks too.
        let s = setup(vec![
            reply(),
            lnd_running(
                SensorId::DockerProxy,
                Observed::Seen(PlainVersion::parse("0.18.4-beta").unwrap()),
                Method::ImageName,
            ),
        ]);
        assert_eq!(
            lnd_version(&s, &lnd("")).err(),
            Some(Blocked::SourcesDisagree)
        );
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod fix_reader {
    use super::*;
    use crate::range::{Location, Place, UnknownReason};

    #[test]
    fn fix_advice_uses_the_evaluators_reader() {
        let json = r#"{"id":"x_test-1","modified":"2026-11-17T00:00:00Z","affected":[{"package":{"ecosystem":"Go","name":"github.com/lightningnetwork/lnd"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"v0.20.0-beta"}]}]}]}"#;
        let record = Record::parse(json.as_bytes()).unwrap();
        let products = Products::reviewed().unwrap();
        let setup = Setup::new(SetupId::parse("unit").unwrap(), vec![]).unwrap();
        let ctx = Ctx::new(&setup, &products, &record);
        let entry = &record.evaluated().affected[0];
        let lnd = CatalogId::parse("lnd").unwrap();
        let installed = PlainVersion::parse("0.18.4-beta").unwrap();
        // An unknown answer names no fix the evaluator could not read.
        let unknown = EntryOutcome::Version(crate::range::unknown(
            0,
            Place::Entry,
            UnknownReason::UnparseableBoundary,
        ));
        assert_eq!(
            fix::entry_fix(
                &ctx,
                entry,
                Some(&lnd),
                None,
                &unknown,
                Some(&installed),
                RcEvidence::Reported
            ),
            EntryFix::NoneNamed
        );
        // Even an in-range answer finds no boundary there.
        let hit = EntryOutcome::Version(VersionEvidence::InRange(Location {
            entry: 0,
            place: Place::Entry,
        }));
        assert_eq!(
            fix::entry_fix(
                &ctx,
                entry,
                Some(&lnd),
                None,
                &hit,
                Some(&installed),
                RcEvidence::Reported
            ),
            EntryFix::NoneNamed
        );
        // The bare reader would have taken it: the helper exists for this.
        assert!(
            ChannelScheme::beta()
                .parse_semver_boundary("v0.20.0-beta")
                .is_ok()
        );
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod external_reads {
    use super::*;
    use crate::corpus::FILES;

    /// A corpus file with `edit` applied, read as an `External` record.
    fn external(stem: &str, edit: impl FnOnce(&mut Value)) -> Record {
        let bytes = FILES.iter().find(|(s, _)| *s == stem).unwrap().1;
        let mut j: Value = serde_json::from_slice(bytes).unwrap();
        edit(&mut j);
        Record::parse(j.to_string().as_bytes()).unwrap()
    }

    #[test]
    fn every_corpus_record_reads_as_external() {
        // Every corpus boundary, range and listed version is one its products'
        // own evaluators read (PR #65 round 1, Opus N2 = Codex L3): checked
        // here directly, not through an answer that needs a clearing setup.
        let products = Products::reviewed().unwrap();
        for (stem, _) in FILES {
            assert!(
                !external_unread(&external(stem, |_| {}), &products),
                "{stem}"
            );
        }
    }

    #[test]
    fn unread_ranges_are_found_beside_a_positive() {
        // A second Bitcoin Core range beside the reviewed one: the union would
        // answer from the first range, so only the record check sees these.
        let products = Products::reviewed().unwrap();
        let with_core_range = |range: Value| {
            external("CVE-2024-52911", |j| {
                j["affected"][0]["ranges"]
                    .as_array_mut()
                    .unwrap()
                    .push(range)
            })
        };
        let ecosystem = |events: Value| json!({"type": "ECOSYSTEM", "events": events});
        for events in [
            json!([{"introduced": "0"}, {"fixed": ""}]),
            json!([{"introduced": "0"}, {"last_affected": " "}]),
            json!([{"introduced": "29.0"}, {"fixed": "28.0"}]),
            json!([{"introduced": "28.0"}, {"fixed": "28.0"}]),
            json!([{"introduced": "0"}, {"fixed": "30.0"}, {"limit": "29.0"}]),
        ] {
            let rec = with_core_range(ecosystem(events.clone()));
            assert!(external_unread(&rec, &products), "{events}");
            assert!(record_uncertain(&rec, &products), "{events}");
        }
        // SEMVER is a kind Bitcoin Core's scheme does not read.
        let semver =
            json!({"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "30.0.0"}]});
        assert!(external_unread(&with_core_range(semver), &products));
        // The evaluator skips Git. Intake still catches a malformed commit.
        let read = ecosystem(json!([{"introduced": "0"}, {"fixed": "30.0"}]));
        assert!(!external_unread(&with_core_range(read), &products));
        let git = json!({"type": "GIT", "repo": "https://github.com/bitcoin/bitcoin", "events": [{"introduced": "0"}, {"fixed": "not-a-commit"}]});
        let rec = with_core_range(git);
        assert!(!external_unread(&rec, &products));
        assert!(record_uncertain(&rec, &products));
    }
}

/// The stage and allowlist-row mutants (design R7, Appendix K.1 and K.2).
#[cfg(test)]
mod mutants;
