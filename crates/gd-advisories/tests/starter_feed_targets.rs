//! The starter feed's upgrade targets, checked by this crate's own range
//! evaluator.
//!
//! For each package a feed entry's record names, the entry carries
//! `minimum_fixed` and `recommended_target`:
//! - `recommended_target` is the highest release any feed entry's record names
//!   as fixed for that package, and it evaluates out of range for every
//!   affected entry of that package in every feed entry;
//! - `minimum_fixed` is the smallest release this record names as fixed from
//!   which every later release is fixed too: out of range, and at or above
//!   every boundary of this advisory's ranges for the package;
//! - a playbook step names a version as an upgrade target ("to X", "at least
//!   X", "X or newer") only when it is one of the entry's own targets, and
//!   every version a step names comes from the entry's record or its targets.
//!
//! Each package is evaluated in the scheme its catalog entry names. Two
//! packages have no catalog scheme and are reviewed exceptions: Coldcard
//! firmware (one fix per model and track, checked by identity, never across
//! tracks) and XZ Utils (the record names no fixed release).
//!
//! A product whose catalog entry `bundles` others ships its own copies of
//! them. Where a feed entry flags a bundled package, no reviewed record names
//! which of its versions a release ships, so the evaluator cannot clear any
//! release of the product: its target has no `recommended_target`, keeps the
//! `minimum_fixed` its record names, and a step says plainly that no clean
//! release is known yet.

// Test-only crate: helper functions build data and check it, and a panic there
// is a failed check (clippy.toml exempts only `#[test]` functions).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use gd_advisories::{
    Advisory, BitcoinCore, Calver, Channel, ChannelScheme, GitDescribe, PackageKey, Pep440,
    RcEvidence, SemVer, Source, VersionEvidence, VersionScheme, canonical_package,
    evaluate_channel_entry, evaluate_entry, parse_advisory_from,
};
use gd_core::catalog;
use serde_json::{Value, json};

/// Coldcard firmware: no catalog scheme, and one fixed release per model and
/// track. Each target is its own track's fix, by identity.
const PER_TRACK: &str = "GIT https://github.com/Coldcard/firmware";
/// XZ Utils: no catalog scheme, and the record names no fixed release (the fix
/// is each distribution's clean package).
const NO_NAMED_FIX: &str = "GIT https://github.com/tukaani-project/xz";
/// Affected entries that no release fixes: a platform the fix does not cover.
/// The recommended target must still be in range there, so the exception stays
/// true, and the playbook must warn that upgrading is not enough.
const NO_FIX_ON_PLATFORM: &[(&str, usize)] = &[("CVE-2026-117346", 1)];
const NO_FIX_WARNING: &str = "does not remove the risk";

/// A version right after one of these words is an upgrade target: "to 32.1".
const TARGET_AFTER: &[&str] = &["to", "install", "installing", "use", "using"];
/// A version followed by "or" or "and" and then one of these words (within
/// three words) is an upgrade target: "32.1 or newer", "28.3 or any later".
const TARGET_BEFORE: &[&str] = &["newer", "later", "above", "higher", "onwards", "onward"];
/// A version right after this word is the first fix: "at least 29.0 fixes".
const FIRST_FIX_AFTER: &str = "least";

const BITCOIN: &str = "GIT https://github.com/bitcoin/bitcoin";
const LND: &str = "Go github.com/lightningnetwork/lnd";
const GOSSIP: &str = "x_lightning-labs-2026-lnd-gossip-validation-barrier-stall";
const DNS: &str = "x_lightning-labs-2026-lnd-dns-bootstrap-type-assertion-panic";
const TAPD: &str = "x_lightning-labs-2026-lnd-tapd-cancelled-htlc-marked-settled";
const COLDCARD: &str = "x_coinkite-2026-07-coldcard-weak-seed-entropy";
const CLN: &str = "x_cln-2026-v26.06.8-unspecified-vulnerabilities";
const TERMINAL: &str = "Go github.com/lightninglabs/lightning-terminal";
const BTCPAY: &str = "GIT https://github.com/btcpayserver/btcpayserver";

/// Each package whose catalog entry bundles other entries, with each bundled
/// entry's id and OSV packages.
type Bundles = BTreeMap<PackageKey, Vec<(String, Vec<PackageKey>)>>;

/// The catalog's scheme for a package, as this crate evaluates it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Order {
    Semver,
    Channel(Channel),
    Core,
    Calver,
    Pep440,
    Describe,
}

impl Order {
    fn of(entry: &catalog::Entry) -> Option<Self> {
        Some(match entry.scheme() {
            catalog::Scheme::Semver => Self::Semver,
            catalog::Scheme::SemverBeta => Self::Channel(Channel::from_name(entry.channel()?)?),
            catalog::Scheme::BitcoinCore => Self::Core,
            catalog::Scheme::Calver => Self::Calver,
            catalog::Scheme::Pep440 => Self::Pep440,
            catalog::Scheme::GitDescribe => Self::Describe,
            catalog::Scheme::MajorMinor | catalog::Scheme::Opaque => return None,
        })
    }

    /// The evaluator's answer for `version` installed, against entry `entry`.
    fn evaluate(self, advisory: &Advisory, entry: usize, version: &str) -> VersionEvidence {
        let installed = Some(version);
        match self {
            Self::Semver => evaluate_entry(&SemVer, advisory, entry, installed),
            Self::Channel(channel) => {
                evaluate_channel_entry(&ChannelScheme::new(channel), advisory, entry, installed)
            }
            // A target is a release named in full, so it is never a release
            // candidate in disguise.
            Self::Core => evaluate_entry(
                &BitcoinCore::new(RcEvidence::Reported),
                advisory,
                entry,
                installed,
            ),
            Self::Calver => evaluate_entry(&Calver, advisory, entry, installed),
            Self::Pep440 => evaluate_entry(&Pep440, advisory, entry, installed),
            Self::Describe => evaluate_entry(&GitDescribe, advisory, entry, installed),
        }
    }

    /// The scheme's order of two versions, or `None` if either is unreadable.
    fn cmp(self, a: &str, b: &str) -> Option<Ordering> {
        fn by<S: VersionScheme>(scheme: &S, a: &str, b: &str) -> Option<Ordering> {
            Some(scheme.parse(a).ok()?.cmp(&scheme.parse(b).ok()?))
        }
        match self {
            Self::Semver => by(&SemVer, a, b),
            Self::Channel(channel) => by(&ChannelScheme::new(channel), a, b),
            Self::Core => by(&BitcoinCore::new(RcEvidence::Reported), a, b),
            Self::Calver => by(&Calver, a, b),
            Self::Pep440 => by(&Pep440, a, b),
            Self::Describe => by(&GitDescribe, a, b),
        }
    }
}

struct Record {
    advisory: Advisory,
    raw: Value,
}

fn advisories_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../advisories")
}

fn corpus() -> BTreeMap<String, Record> {
    let mut records = BTreeMap::new();
    for file in fs::read_dir(advisories_dir().join("corpus")).unwrap() {
        let path = file.unwrap().path();
        if path
            .extension()
            .is_some_and(|extension| extension == "json")
        {
            let bytes = fs::read(&path).unwrap();
            let advisory = parse_advisory_from(&bytes, Source::GuardDogCorpus).unwrap();
            let raw = serde_json::from_slice(&bytes).unwrap();
            let id = advisory.id.as_str().to_owned();
            assert!(records.insert(id, Record { advisory, raw }).is_none());
        }
    }
    records
}

fn feed() -> Value {
    let bytes = fs::read(advisories_dir().join("feed/starter.json")).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

/// `"<ECOSYSTEM> <name>"`, as the catalog and the feed write a package.
fn key(package: &str) -> Option<PackageKey> {
    let (ecosystem, name) = package.split_once(' ')?;
    canonical_package(ecosystem, name).ok()
}

fn show(package: &PackageKey) -> String {
    format!("{} {}", package.ecosystem().osv_name(), package.name())
}

/// Each OSV package's scheme, from the catalog entries that name it.
fn orders() -> BTreeMap<PackageKey, Order> {
    let catalog = catalog::embedded().unwrap();
    let mut orders = BTreeMap::new();
    for entry in catalog.entries() {
        let Some(order) = Order::of(entry) else {
            continue;
        };
        for package in entry.osv_packages() {
            let previous = orders.insert(key(package).unwrap(), order);
            assert!(
                previous.is_none_or(|previous| previous == order),
                "two catalog schemes for one package"
            );
        }
    }
    orders
}

/// The catalog's bundle relations (Lightning Terminal bundles LND and tapd).
fn bundles() -> Bundles {
    let catalog = catalog::embedded().unwrap();
    let mut bundling = Bundles::new();
    for entry in catalog.entries() {
        let bundled: Vec<(String, Vec<PackageKey>)> = entry
            .bundles()
            .iter()
            .map(|id| {
                let packages = catalog
                    .get(id)
                    .unwrap()
                    .osv_packages()
                    .iter()
                    .map(|package| key(package).unwrap())
                    .collect();
                (id.clone(), packages)
            })
            .collect();
        if bundled.is_empty() {
            continue;
        }
        for package in entry.osv_packages() {
            bundling.insert(key(package).unwrap(), bundled.clone());
        }
    }
    bundling
}

/// Each package that bundles a package some feed entry flags, with those
/// bundled entries' ids: no release of it can be shown to clear the feed.
fn unclearable<'b>(entries: &[Entry], bundles: &'b Bundles) -> BTreeMap<PackageKey, Vec<&'b str>> {
    let flagged: BTreeSet<PackageKey> = entries
        .iter()
        .flat_map(|entry| packages_of(&entry.record.raw))
        .flatten()
        .collect();
    bundles
        .iter()
        .filter_map(|(package, bundled)| {
            let ids: Vec<&str> = bundled
                .iter()
                .filter(|(_, packages)| packages.iter().any(|package| flagged.contains(package)))
                .map(|(id, _)| id.as_str())
                .collect();
            (!ids.is_empty()).then(|| (package.clone(), ids))
        })
        .collect()
}

fn key_of(affected: &Value) -> Option<PackageKey> {
    let package = &affected["package"];
    canonical_package(package["ecosystem"].as_str()?, package["name"].as_str()?).ok()
}

/// The affected entries of a raw record for `package`, with their indexes.
fn entries_for<'a>(raw: &'a Value, package: &PackageKey) -> Vec<(usize, &'a Value)> {
    raw["affected"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .filter(|(_, affected)| key_of(affected).as_ref() == Some(package))
        .collect()
}

/// The packages a raw record names, in record order.
fn packages_of(raw: &Value) -> Vec<Option<PackageKey>> {
    let mut packages = Vec::new();
    for affected in raw["affected"].as_array().unwrap() {
        let package = key_of(affected);
        if !packages.contains(&package) {
            packages.push(package);
        }
    }
    packages
}

/// Every range event of an affected entry, as (kind, value).
fn events(affected: &Value) -> Vec<(&str, &str)> {
    affected["ranges"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|range| range["events"].as_array().into_iter().flatten())
        .filter_map(Value::as_object)
        .flat_map(|event| {
            event
                .iter()
                .filter_map(|(kind, value)| Some((kind.as_str(), value.as_str()?)))
        })
        .collect()
}

/// The releases a record names as fixed for `package`: `fixed` events and the
/// entries' `fixed_in` lists, in record order, without repeats.
fn named_fixes(raw: &Value, package: &PackageKey) -> Vec<String> {
    let mut named: Vec<String> = Vec::new();
    for (_, affected) in entries_for(raw, package) {
        let fixed = events(affected)
            .into_iter()
            .filter(|(kind, _)| *kind == "fixed")
            .map(|(_, value)| value);
        let listed = affected["database_specific"]["fixed_in"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str);
        for version in fixed.chain(listed) {
            let version = version.trim().to_owned();
            if !named.contains(&version) {
                named.push(version);
            }
        }
    }
    named
}

fn label(answer: &VersionEvidence) -> String {
    match answer {
        VersionEvidence::InRange(_) => "in range".into(),
        VersionEvidence::OutOfRange => "out of range".into(),
        VersionEvidence::Unknown { reason, .. } => format!("unknown ({reason:?})"),
        VersionEvidence::NotApplicable => "not applicable".into(),
    }
}

/// One `targets` item of a feed entry.
struct Target {
    package: String,
    key: Option<PackageKey>,
    track: Option<String>,
    product: String,
    minimum: Option<String>,
    recommended: Option<String>,
}

fn targets(entry: &Value) -> Option<Vec<Target>> {
    entry
        .get("targets")?
        .as_array()?
        .iter()
        .map(|target| {
            let package = target["package"].as_str()?;
            Some(Target {
                package: package.to_owned(),
                key: key(package),
                track: target
                    .get("track")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                product: target["product"].as_str()?.to_owned(),
                minimum: target["minimum_fixed"].as_str().map(str::to_owned),
                recommended: target["recommended_target"].as_str().map(str::to_owned),
            })
        })
        .collect()
}

/// The words of `text` with surrounding punctuation removed, lowercased.
fn plain(word: &str) -> String {
    word.trim_matches(|c: char| !c.is_ascii_alphanumeric())
        .to_ascii_lowercase()
}

/// A version-shaped word: a digit first (after at most one `v`), at least one
/// dot, and only letters, digits, dots, `-` and `+`. Surrounding punctuation is
/// ignored, so `(0.20` and `29.0,` are versions and `127.0.0.1:8080` is not.
fn version_word(word: &str) -> Option<&str> {
    let word = word.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    let word = match word.strip_prefix('v') {
        Some(rest) if rest.starts_with(|c: char| c.is_ascii_digit()) => rest,
        _ => word,
    };
    (word.starts_with(|c: char| c.is_ascii_digit())
        && word.contains('.')
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+')))
    .then_some(word)
}

/// What a version stands for in a step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    /// Only named: "older than 25.0", "28.3 also has the fix".
    Named,
    /// The upgrade target: "to 32.1", "32.1 or newer". Only the owner's
    /// `recommended_target` may stand here.
    Target,
    /// The first fix: "at least 29.0 fixes this advisory". Only the owner's
    /// `minimum_fixed` may stand here.
    FirstFix,
}

/// One version a step names.
struct Mention {
    version: String,
    slot: Slot,
    /// The step's text before it, lowercased.
    before: String,
}

/// Every version `text` names.
fn versions_in(text: &str) -> Vec<Mention> {
    let words: Vec<&str> = text.split_whitespace().collect();
    let mut found = Vec::new();
    for (index, word) in words.iter().enumerate() {
        let Some(version) = version_word(word) else {
            continue;
        };
        let previous = index
            .checked_sub(1)
            .and_then(|before| words.get(before))
            .map(|before| plain(before))
            .unwrap_or_default();
        let next: Vec<String> = words
            .iter()
            .skip(index + 1)
            .take(3)
            .map(|w| plain(w))
            .collect();
        let before_newer = next.first().is_some_and(|w| w == "or" || w == "and")
            && next
                .iter()
                .skip(1)
                .any(|w| TARGET_BEFORE.contains(&w.as_str()));
        // "at least 29.0 or newer" is a target, not a first fix.
        let slot = if before_newer || TARGET_AFTER.contains(&previous.as_str()) {
            Slot::Target
        } else if previous == FIRST_FIX_AFTER {
            Slot::FirstFix
        } else {
            Slot::Named
        };
        found.push(Mention {
            version: version.to_owned(),
            slot,
            before: words
                .iter()
                .take(index)
                .copied()
                .collect::<Vec<_>>()
                .join(" ")
                .to_lowercase(),
        });
    }
    found
}

/// The target a version mention belongs to: the one whose product the step
/// names last before it, or the entry's only target.
fn owner<'t>(mention: &Mention, targets: &'t [Target]) -> Option<&'t Target> {
    let named = targets
        .iter()
        .filter_map(|target| {
            let at = mention.before.rfind(&target.product.to_lowercase())?;
            Some((at, target))
        })
        .max_by_key(|(at, _)| *at)
        .map(|(_, target)| target);
    match targets {
        [only] => named.or(Some(only)),
        _ => named,
    }
}

/// Every version any string in a raw record names (its text, notes, events
/// and `fixed_in` lists).
fn grounded_versions(value: &Value, found: &mut BTreeSet<String>) {
    match value {
        Value::String(text) => {
            found.extend(
                text.split_whitespace()
                    .filter_map(version_word)
                    .map(str::to_owned),
            );
        }
        Value::Array(items) => items.iter().for_each(|item| grounded_versions(item, found)),
        Value::Object(fields) => fields.values().for_each(|v| grounded_versions(v, found)),
        _ => {}
    }
}

/// The wording a step must carry for a target with a first fix but no
/// recommended release: a product that bundles packages other entries flag.
fn no_target_phrase(target: &Target) -> Option<String> {
    if target.recommended.is_some() {
        return None;
    }
    let minimum = target.minimum.as_deref()?;
    let product = &target.product;
    Some(
        format!(
            "with {product}, at least {minimum} fixes this advisory, but no {product} release is known yet"
        )
        .to_lowercase(),
    )
}

/// The wording a step must carry for a target.
fn upgrade_phrase(target: &Target) -> Option<String> {
    let recommended = target.recommended.as_deref()?;
    let minimum = target.minimum.as_deref()?;
    let product = &target.product;
    let phrase = if recommended == minimum {
        format!("upgrade {product} to {recommended} or newer")
    } else {
        format!(
            "upgrade {product} to {recommended} or newer (at least {minimum} fixes this advisory)"
        )
    };
    Some(phrase.to_lowercase())
}

struct Entry<'a> {
    id: &'a str,
    record: &'a Record,
    targets: Vec<Target>,
    steps: Vec<&'a str>,
}

/// Everything wrong with the feed's targets and upgrade steps, in feed order.
/// Empty means every target and step is right.
fn target_problems(
    feed: &Value,
    corpus: &BTreeMap<String, Record>,
    orders: &BTreeMap<PackageKey, Order>,
    bundles: &Bundles,
) -> Vec<String> {
    let mut problems = Vec::new();
    let mut entries = Vec::new();
    for entry in feed["entries"].as_array().unwrap() {
        let id = entry["id"].as_str().unwrap();
        let Some(record) = corpus.get(id) else {
            problems.push(format!("{id}: no corpus record"));
            continue;
        };
        let Some(targets) = targets(entry) else {
            problems.push(format!("{id}: no readable targets"));
            continue;
        };
        let steps = entry["playbook"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        entries.push(Entry {
            id,
            record,
            targets,
            steps,
        });
    }
    let unclearable = unclearable(&entries, bundles);
    for entry in &entries {
        entry_problems(entry, orders, &unclearable, &mut problems);
        step_problems(entry, &entries, orders, &mut problems);
    }
    recommended_problems(&entries, orders, &mut problems);
    problems
}

/// One target per package the record names (one per track for Coldcard), and
/// each minimum checked against this advisory.
fn entry_problems(
    entry: &Entry,
    orders: &BTreeMap<PackageKey, Order>,
    unclearable: &BTreeMap<PackageKey, Vec<&str>>,
    problems: &mut Vec<String>,
) {
    let Entry {
        id,
        record,
        targets,
        ..
    } = entry;
    let packages = packages_of(&record.raw);
    for target in targets {
        if target.key.is_none() || !packages.contains(&target.key) {
            problems.push(format!(
                "{id}: a target for {}, which its record does not name",
                target.package
            ));
        }
    }
    for package in packages {
        let Some(package) = package else {
            problems.push(format!("{id}: a package with no canonical name"));
            continue;
        };
        let mine: Vec<&Target> = targets
            .iter()
            .filter(|target| target.key.as_ref() == Some(&package))
            .collect();
        if Some(&package) == key(PER_TRACK).as_ref() {
            per_track_problems(entry, &package, &mine, orders, problems);
        } else if Some(&package) == key(NO_NAMED_FIX).as_ref() {
            let unnamed = matches!(mine.as_slice(),
                [target] if target.track.is_none() && target.minimum.is_none() && target.recommended.is_none());
            if !unnamed
                || orders.contains_key(&package)
                || !named_fixes(&record.raw, &package).is_empty()
            {
                problems.push(format!(
                    "{id}: {} is listed as having no named fix; its one target must name none, and the record and catalog must agree",
                    show(&package)
                ));
            }
        } else {
            match (mine.as_slice(), orders.get(&package)) {
                ([target], Some(order)) if target.track.is_none() => {
                    let bundled = unclearable.get(&package).map(Vec::as_slice);
                    minimum_problems(entry, &package, target, *order, bundled, problems);
                }
                ([_], None) => problems.push(format!(
                    "{id}: {} has no catalog version scheme to check it with",
                    show(&package)
                )),
                _ => problems.push(format!(
                    "{id}: needs exactly one target, with no track, for {}",
                    show(&package)
                )),
            }
        }
    }
}

/// Coldcard: each affected entry (one model and track) has its own target, and
/// that target is the entry's own single fixed release.
fn per_track_problems(
    entry: &Entry,
    package: &PackageKey,
    mine: &[&Target],
    orders: &BTreeMap<PackageKey, Order>,
    problems: &mut Vec<String>,
) {
    let id = entry.id;
    if orders.contains_key(package) {
        problems.push(format!(
            "{id}: {} now has a catalog scheme; check it with the evaluator instead",
            show(package)
        ));
    }
    let affected = entries_for(&entry.record.raw, package);
    if mine.len() != affected.len() {
        problems.push(format!(
            "{id}: needs one target per track, {} in all",
            affected.len()
        ));
    }
    for (index, affected) in affected {
        let track = affected["database_specific"]["model"].as_str();
        let matching: Vec<&&Target> = mine
            .iter()
            .filter(|target| track.is_some() && target.track.as_deref() == track)
            .collect();
        let fixes: Vec<&str> = events(affected)
            .into_iter()
            .filter(|(kind, _)| *kind == "fixed")
            .map(|(_, value)| value.trim())
            .collect();
        match (matching.as_slice(), fixes.as_slice()) {
            ([target], [fix])
                if target.minimum.as_deref() == Some(*fix)
                    && target.recommended.as_deref() == Some(*fix) => {}
            _ => problems.push(format!(
                "{id}: the target for affected entry {index} must name its track and be that track's own fixed release"
            )),
        }
    }
}

/// Whether every release from `version` up is out of range for the given
/// affected entries: the evaluator puts `version` out of range, and no
/// boundary of their ranges lies above it.
fn fixes_every_line(
    record: &Record,
    lines: &[usize],
    order: Order,
    version: &str,
) -> Result<(), String> {
    for &index in lines {
        let answer = order.evaluate(&record.advisory, index, version);
        if answer != VersionEvidence::OutOfRange {
            return Err(format!("entry {index} answers {}", label(&answer)));
        }
        for (kind, boundary) in events(&record.raw["affected"][index]) {
            let boundary = boundary.trim();
            if matches!(boundary, "0" | "*") {
                continue;
            }
            match order.cmp(boundary, version) {
                Some(Ordering::Less | Ordering::Equal) => {}
                Some(Ordering::Greater) => {
                    return Err(format!("entry {index} has a boundary above it ({kind})"));
                }
                None => {
                    return Err(format!(
                        "entry {index} has a boundary the scheme cannot read ({kind})"
                    ));
                }
            }
        }
    }
    Ok(())
}

/// `minimum_fixed`: a fixed release the record names, fixing every line from
/// there up, the smallest such release, and not above `recommended_target`.
/// `recommended_target` is missing exactly when the package bundles packages
/// other entries flag (`bundled`, their catalog ids).
fn minimum_problems(
    entry: &Entry,
    package: &PackageKey,
    target: &Target,
    order: Order,
    bundled: Option<&[&str]>,
    problems: &mut Vec<String>,
) {
    let Entry { id, record, .. } = entry;
    match (target.recommended.as_deref(), bundled) {
        (Some(_), Some(bundled)) => problems.push(format!(
            "{id}: {} bundles {}, which feed entries flag, and no reviewed record names the versions its releases ship, so no release of it can be recommended; give it no recommended_target, with a reason",
            show(package),
            bundled.join(" and ")
        )),
        (None, None) => problems.push(format!(
            "{id}: {} needs a recommended_target",
            show(package)
        )),
        _ => {}
    }
    let Some(minimum) = target.minimum.as_deref() else {
        problems.push(format!("{id}: {} needs minimum_fixed", show(package)));
        return;
    };
    let named = named_fixes(&record.raw, package);
    if !named.iter().any(|fix| fix == minimum) {
        problems.push(format!(
            "{id}: minimum_fixed {minimum} is not a release the record names as fixed"
        ));
    }
    let lines: Vec<usize> = entries_for(&record.raw, package)
        .into_iter()
        .map(|(index, _)| index)
        .filter(|index| !NO_FIX_ON_PLATFORM.contains(&(*id, *index)))
        .collect();
    if let Err(why) = fixes_every_line(record, &lines, order, minimum) {
        problems.push(format!(
            "{id}: minimum_fixed {minimum} does not fix every line of this advisory: {why}"
        ));
    }
    for fix in &named {
        if order.cmp(fix, minimum) == Some(Ordering::Less)
            && fixes_every_line(record, &lines, order, fix).is_ok()
        {
            problems.push(format!(
                "{id}: {fix} is a smaller named fix that already fixes every line, so it is the minimum"
            ));
        }
    }
    if let Some(recommended) = target.recommended.as_deref()
        && order
            .cmp(recommended, minimum)
            .is_none_or(|ordering| ordering == Ordering::Less)
    {
        problems.push(format!(
            "{id}: recommended_target {recommended} is not at or above minimum_fixed {minimum}"
        ));
    }
}

/// For a version a step names as a target that is not one of the entry's own:
/// the feed entries the evaluator does not clear it for, for each package of
/// this record whose scheme reads it.
fn not_cleared_by(
    version: &str,
    entry: &Entry,
    entries: &[Entry],
    orders: &BTreeMap<PackageKey, Order>,
) -> String {
    let mut ids = BTreeSet::new();
    for package in packages_of(&entry.record.raw).into_iter().flatten() {
        let Some(order) = orders.get(&package) else {
            continue;
        };
        if order.cmp(version, version).is_none() {
            continue;
        }
        for other in entries {
            for (index, _) in entries_for(&other.record.raw, &package) {
                if !NO_FIX_ON_PLATFORM.contains(&(other.id, index))
                    && order.evaluate(&other.record.advisory, index, version)
                        != VersionEvidence::OutOfRange
                {
                    ids.insert(other.id);
                }
            }
        }
    }
    if ids.is_empty() {
        String::new()
    } else {
        let ids: Vec<&str> = ids.into_iter().collect();
        format!("; the evaluator does not clear it for {}", ids.join(", "))
    }
}

/// The versions the steps name: each one from the record or the targets, each
/// target-position one an entry target, and each target's wording present.
fn step_problems(
    entry: &Entry,
    entries: &[Entry],
    orders: &BTreeMap<PackageKey, Order>,
    problems: &mut Vec<String>,
) {
    let Entry {
        id,
        record,
        targets,
        steps,
    } = entry;
    let own: BTreeSet<&str> = targets
        .iter()
        .flat_map(|target| [target.minimum.as_deref(), target.recommended.as_deref()])
        .flatten()
        .collect();
    let mut grounded = BTreeSet::new();
    grounded_versions(&record.raw, &mut grounded);
    for (index, step) in steps.iter().enumerate() {
        let number = index + 1;
        for mention in versions_in(step) {
            let version = mention.version.as_str();
            if !grounded.contains(version) && !own.contains(version) {
                problems.push(format!(
                    "{id}: step {number}: {version} is not named by the record or the entry's targets"
                ));
            }
            let role = match mention.slot {
                Slot::Named => continue,
                Slot::Target => "upgrade target",
                Slot::FirstFix => "first fix",
            };
            let Some(target) = owner(&mention, targets) else {
                problems.push(format!(
                    "{id}: step {number}: name the product before its {role} {version}"
                ));
                continue;
            };
            let expected = if mention.slot == Slot::Target {
                target.recommended.as_deref()
            } else {
                target.minimum.as_deref()
            };
            if expected != Some(version) {
                let context = if mention.slot == Slot::Target {
                    not_cleared_by(version, entry, entries, orders)
                } else {
                    String::new()
                };
                problems.push(format!(
                    "{id}: step {number}: {version} is named as the {role} for {}, which is {}{context}",
                    target.product,
                    expected.unwrap_or("none")
                ));
            }
        }
    }
    let text = steps.join("\n").to_lowercase();
    for target in targets {
        if let Some(phrase) = upgrade_phrase(target).or_else(|| no_target_phrase(target))
            && !text.contains(&phrase)
        {
            problems.push(format!("{id}: no step says \"{phrase}\""));
        }
    }
    if NO_FIX_ON_PLATFORM.iter().any(|(unfixed, _)| unfixed == id) && !text.contains(NO_FIX_WARNING)
    {
        problems.push(format!(
            "{id}: no step says upgrading {NO_FIX_WARNING} on the platform the fix does not cover"
        ));
    }
}

/// `recommended_target`: the highest release any feed entry's record names as
/// fixed for the package, out of range for every affected entry of the package
/// in every feed entry (and still in range for the reviewed unfixed ones).
fn recommended_problems(
    entries: &[Entry],
    orders: &BTreeMap<PackageKey, Order>,
    problems: &mut Vec<String>,
) {
    let packages: BTreeSet<&PackageKey> = entries
        .iter()
        .flat_map(|entry| {
            entry
                .targets
                .iter()
                .filter_map(|target| target.key.as_ref())
        })
        .collect();
    for package in packages {
        let Some(&order) = orders.get(package) else {
            continue;
        };
        let naming: Vec<&Entry> = entries
            .iter()
            .filter(|entry| !entries_for(&entry.record.raw, package).is_empty())
            .collect();
        let mut named: Vec<String> = Vec::new();
        for entry in &naming {
            for fix in named_fixes(&entry.record.raw, package) {
                if !named.contains(&fix) {
                    named.push(fix);
                }
            }
        }
        let mut highest: Option<&str> = None;
        for fix in &named {
            match highest.map(|best| order.cmp(fix, best)) {
                None | Some(Some(Ordering::Greater)) => highest = Some(fix.as_str()),
                Some(Some(_)) => {}
                Some(None) => problems.push(format!(
                    "{}: a named fix the scheme cannot read",
                    show(package)
                )),
            }
        }
        for entry in entries {
            for target in &entry.targets {
                if target.key.as_ref() != Some(package) {
                    continue;
                }
                let Some(recommended) = target.recommended.as_deref() else {
                    continue;
                };
                if Some(recommended) != highest {
                    problems.push(format!(
                        "{}: recommended_target {recommended} for {} is not the highest fixed release the feed names ({})",
                        entry.id,
                        show(package),
                        highest.unwrap_or("none")
                    ));
                }
                for other in &naming {
                    for (index, _) in entries_for(&other.record.raw, package) {
                        let answer = order.evaluate(&other.record.advisory, index, recommended);
                        let unfixed = NO_FIX_ON_PLATFORM.contains(&(other.id, index));
                        match (unfixed, &answer) {
                            (false, VersionEvidence::OutOfRange)
                            | (true, VersionEvidence::InRange(_)) => {}
                            (false, _) => problems.push(format!(
                                "{}: recommended_target {recommended} is still {} for {} entry {index}",
                                entry.id,
                                label(&answer),
                                other.id
                            )),
                            (true, _) => problems.push(format!(
                                "{} entry {index} is listed as unfixed on its platform, but {recommended} answers {}",
                                other.id,
                                label(&answer)
                            )),
                        }
                    }
                }
            }
        }
    }
}

fn entry_mut<'a>(feed: &'a mut Value, id: &str) -> &'a mut Value {
    feed["entries"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|entry| entry["id"] == id)
        .unwrap()
}

/// The `n`th target of `id` for `package` (0 for most packages).
fn target_mut<'a>(feed: &'a mut Value, id: &str, package: &str, n: usize) -> &'a mut Value {
    entry_mut(feed, id)["targets"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .filter(|target| target["package"] == package)
        .nth(n)
        .unwrap()
}

fn steps_mut<'a>(feed: &'a mut Value, id: &str) -> &'a mut Vec<Value> {
    entry_mut(feed, id)["playbook"].as_array_mut().unwrap()
}

#[test]
fn named_targets_clear_every_feed_entry() {
    let corpus = corpus();
    let orders = orders();
    let problems = target_problems(&feed(), &corpus, &orders, &bundles());
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn named_target_mutations_are_refused() {
    let corpus = corpus();
    let orders = orders();
    let bundles = bundles();
    let base = feed();
    assert!(target_problems(&base, &corpus, &orders, &bundles).is_empty());
    let refused = |feed: &Value, needle: &str| {
        let problems = target_problems(feed, &corpus, &orders, &bundles);
        assert!(
            problems.iter().any(|problem| problem.contains(needle)),
            "not refused: {needle}\ngot:\n{}",
            problems.join("\n")
        );
    };

    // Round 1's gossip-stall target, which the DNS bootstrap advisory still
    // marks affected.
    let mut feed = base.clone();
    target_mut(&mut feed, GOSSIP, LND, 0)["recommended_target"] = json!("0.20.1-beta");
    refused(&feed, &format!("still in range for {DNS} entry 0"));
    refused(
        &feed,
        "is not the highest fixed release the feed names (0.21.1-beta)",
    );

    // Round 1's Bitcoin Core target for CVE-2025-46598, which the 30 line's
    // own advisories still mark affected.
    let mut feed = base.clone();
    target_mut(&mut feed, "CVE-2025-46598", BITCOIN, 0)["recommended_target"] = json!("30.0");
    refused(&feed, "30.0 is still in range for CVE-2026-117346 entry 0");

    // Round 1's wording at the step level: the advisory's own first fix named
    // as the upgrade target.
    let mut feed = base.clone();
    steps_mut(&mut feed, GOSSIP).push(json!("Or upgrade LND to 0.20.1-beta or later."));
    refused(
        &feed,
        &format!(
            "0.20.1-beta is named as the upgrade target for LND, which is 0.21.1-beta; the evaluator does not clear it for {DNS}"
        ),
    );

    // Another version named as a target, a product given another package's
    // target, a target with no product named before it, and a wrong first fix.
    let mut feed = base.clone();
    steps_mut(&mut feed, "CVE-2026-117349")
        .push(json!("Or upgrade Bitcoin Core to 29.5 or newer."));
    refused(
        &feed,
        "29.5 is named as the upgrade target for Bitcoin Core, which is 32.1; the evaluator does not clear it for CVE-2025-46598",
    );
    let mut feed = base.clone();
    steps_mut(&mut feed, TAPD).push(json!("Upgrade tapd to 0.19.0-beta or newer."));
    refused(
        &feed,
        "0.19.0-beta is named as the upgrade target for tapd, which is 0.5.1",
    );
    let mut feed = base.clone();
    steps_mut(&mut feed, TAPD).push(json!("If in doubt, move to 0.5.1 or newer."));
    refused(&feed, "name the product before its upgrade target 0.5.1");
    let mut feed = base.clone();
    for step in steps_mut(&mut feed, "CVE-2024-52922") {
        *step = json!(
            step.as_str()
                .unwrap()
                .replace("at least 25.1", "at least 25.0")
        );
    }
    refused(
        &feed,
        "25.0 is named as the first fix for Bitcoin Core, which is 25.1",
    );

    // A minimum that leaves a later line affected, and one that is not the
    // smallest release fixing every line.
    let mut feed = base.clone();
    target_mut(&mut feed, "CVE-2026-117346", BITCOIN, 0)["minimum_fixed"] = json!("29.5");
    refused(
        &feed,
        "minimum_fixed 29.5 does not fix every line of this advisory",
    );
    let mut feed = base.clone();
    target_mut(&mut feed, "CVE-2025-62861", BITCOIN, 0)["minimum_fixed"] = json!("30.0");
    refused(&feed, "29.2 is a smaller named fix");
    let mut feed = base.clone();
    target_mut(&mut feed, "CVE-2024-52922", BITCOIN, 0)["minimum_fixed"] = json!("25.2");
    refused(
        &feed,
        "minimum_fixed 25.2 is not a release the record names as fixed",
    );

    // A missing target, and a target for a package the record does not name.
    let mut feed = base.clone();
    entry_mut(&mut feed, TAPD)["targets"]
        .as_array_mut()
        .unwrap()
        .retain(|target| target["package"] != "Go github.com/lightninglabs/taproot-assets");
    refused(
        &feed,
        "needs exactly one target, with no track, for Go github.com/lightninglabs/taproot-assets",
    );
    let mut feed = base.clone();
    let mut extra = target_mut(
        &mut feed,
        CLN,
        "GIT https://github.com/ElementsProject/lightning",
        0,
    )
    .clone();
    extra["package"] = json!("GIT https://github.com/getAlby/hub");
    entry_mut(&mut feed, CLN)["targets"]
        .as_array_mut()
        .unwrap()
        .push(extra);
    refused(&feed, "which its record does not name");

    // A Coldcard track given another track's fix.
    let mut feed = base.clone();
    target_mut(&mut feed, COLDCARD, PER_TRACK, 4)["recommended_target"] = json!("6.6.0X");
    refused(&feed, "be that track's own fixed release");

    // XZ Utils' target given a first fix, and a recommended target dropped from
    // a product that bundles nothing.
    let mut feed = base.clone();
    target_mut(&mut feed, "CVE-2024-3094", NO_NAMED_FIX, 0)["minimum_fixed"] = json!("5.6.2");
    refused(&feed, "is listed as having no named fix");
    let mut feed = base.clone();
    target_mut(&mut feed, "CVE-2026-119757", BTCPAY, 0)["recommended_target"] = Value::Null;
    refused(
        &feed,
        "CVE-2026-119757: GIT https://github.com/btcpayserver/btcpayserver needs a recommended_target",
    );

    // A target named in the XZ Utils steps, which have none.
    let mut feed = base.clone();
    steps_mut(&mut feed, "CVE-2024-3094").push(json!("Upgrade XZ Utils to 5.6.2 or newer."));
    refused(
        &feed,
        "5.6.2 is named as the upgrade target for XZ Utils, which is none",
    );

    // A step that drops the target's wording, a version the record does not
    // name, and the unfixed-platform warning removed.
    let mut feed = base.clone();
    for step in steps_mut(&mut feed, "CVE-2024-52922") {
        *step = json!(step.as_str().unwrap().replace("or newer", "or later"));
    }
    refused(
        &feed,
        "CVE-2024-52922: no step says \"upgrade bitcoin core to 32.1 or newer",
    );
    let mut feed = base.clone();
    steps_mut(&mut feed, "CVE-2024-52922").push(json!("Release 9.9.9 is fine too."));
    refused(
        &feed,
        "9.9.9 is not named by the record or the entry's targets",
    );
    let mut feed = base.clone();
    steps_mut(&mut feed, "CVE-2026-117346")
        .retain(|step| !step.as_str().unwrap().contains(NO_FIX_WARNING));
    refused(
        &feed,
        "CVE-2026-117346: no step says upgrading does not remove the risk",
    );
}

#[test]
fn target_words_are_found_where_they_stand() {
    let found = versions_in(
        "If it is older than 25.0, upgrade Bitcoin Core to 32.1 or newer (at least 25.0 fixes it). \
         Use 0.10.1 on that line; 28.3 or any later release works; 0.15.11 or older is affected; \
         publish the port to 127.0.0.1:8080 only; move to v0.21.1-beta.",
    );
    let expected = [
        ("25.0", Slot::Named),
        ("32.1", Slot::Target),
        ("25.0", Slot::FirstFix),
        ("0.10.1", Slot::Target),
        ("28.3", Slot::Target),
        ("0.15.11", Slot::Named),
        ("0.21.1-beta", Slot::Target),
    ];
    let seen: Vec<(&str, Slot)> = found
        .iter()
        .map(|mention| (mention.version.as_str(), mention.slot))
        .collect();
    assert_eq!(seen, expected);
    assert_eq!(versions_in("at least 29.0 or newer")[0].slot, Slot::Target);
    assert!(found[1].before.ends_with("upgrade bitcoin core to"));

    // A target belongs to the product named last before it.
    let product = |name: &str, version: &str| Target {
        package: String::new(),
        key: None,
        track: None,
        product: name.to_owned(),
        minimum: Some(version.to_owned()),
        recommended: Some(version.to_owned()),
    };
    let targets = [product("LND", "0.21.1-beta"), product("tapd", "0.5.1")];
    let found =
        versions_in("Upgrade LND to 0.21.1-beta or newer and upgrade tapd to 0.5.1 or newer.");
    let owners: Vec<Option<&str>> = found
        .iter()
        .map(|mention| owner(mention, &targets).map(|target| target.product.as_str()))
        .collect();
    assert_eq!(owners, [Some("LND"), Some("tapd")]);
    assert!(owner(&versions_in("Move to 0.5.1 or newer.")[0], &targets).is_none());
    assert!(owner(&versions_in("Move to 0.5.1 or newer.")[0], &targets[1..]).is_some());
}

#[test]
fn bundled_products_get_no_recommended_target() {
    let corpus = corpus();
    let orders = orders();
    let bundles = bundles();
    let terminal = key(TERMINAL).unwrap();
    let bundled: Vec<&str> = bundles[&terminal]
        .iter()
        .map(|(id, _)| id.as_str())
        .collect();
    assert_eq!(bundled, ["lnd", "tapd"], "the catalog's bundle relation");
    let base = feed();
    assert!(target_problems(&base, &corpus, &orders, &bundles).is_empty());
    let refused = |feed: &Value, needle: &str| {
        let problems = target_problems(feed, &corpus, &orders, &bundles);
        assert!(
            problems.iter().any(|problem| problem.contains(needle)),
            "not refused: {needle}\ngot:\n{}",
            problems.join("\n")
        );
    };

    // Lightning Terminal 0.15.0-alpha recommended: the first release with this
    // advisory's fixes, but no reviewed record names the LND it bundles, and
    // the brontide, DNS bootstrap and gossip entries flag the 0.19 line it
    // carries LND's fix from.
    let mut feed = base.clone();
    target_mut(&mut feed, TAPD, TERMINAL, 0)["recommended_target"] = json!("0.15.0-alpha");
    refused(
        &feed,
        "Go github.com/lightninglabs/lightning-terminal bundles lnd and tapd, which feed entries flag",
    );
    // The step that recommended it.
    let mut feed = base.clone();
    steps_mut(&mut feed, TAPD).push(json!(
        "With Lightning Terminal, upgrade Lightning Terminal to 0.15.0-alpha or newer, which bundles both."
    ));
    refused(
        &feed,
        "0.15.0-alpha is named as the upgrade target for Lightning Terminal, which is none",
    );
    // The plain statement that no clean release is known, dropped.
    let mut feed = base.clone();
    steps_mut(&mut feed, TAPD).retain(|step| {
        !step
            .as_str()
            .unwrap()
            .starts_with("With Lightning Terminal")
    });
    refused(
        &feed,
        "no step says \"with lightning terminal, at least 0.15.0-alpha fixes this advisory, but no lightning terminal release is known yet\"",
    );
    // Without the bundle relation the same target would pass, so the rule is
    // the catalog's, not a list in this test.
    let mut feed = base.clone();
    target_mut(&mut feed, TAPD, TERMINAL, 0)["recommended_target"] = json!("0.15.0-alpha");
    let mut unbundled = bundles.clone();
    unbundled.remove(&terminal);
    let problems = target_problems(&feed, &corpus, &orders, &unbundled);
    assert!(
        !problems.iter().any(|problem| problem.contains("bundles")),
        "{}",
        problems.join("\n")
    );
}
