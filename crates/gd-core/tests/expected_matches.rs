//! Judge B, steps 3 and 5: the expected advisory matches in
//! `fixtures/expected-matches.toml`, written by hand before any matcher
//! exists, and the judge that scores a matcher against them.
//!
//! Deterministic: no network, no Docker, no clock. Advisory ids, packages,
//! platform scopes, range boundaries and condition services come from
//! `advisories/corpus/*.json`. `lab/up.sh` reads versions from the running
//! services and checks them against the labels in `lab/compose.yml`.
//!
//! Platform scoping: an affected[] entry with `database_specific.platform`
//! applies only to setups on that platform (`PLATFORM_SCOPES`). An entry that
//! cannot apply is ignored by the version call. Image architecture does not
//! establish the executable's word size in a recorded setup.

// Test-only crate: its helper functions (not just `#[test]` ones) read files and
// check data, and a panic there is a failed check. The workspace panic lints
// protect shipped code; clippy.toml exempts `#[test]` functions and code under `#[cfg(test)]`,
// but not these unannotated helpers.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::ops::Range;
use std::path::{Path, PathBuf};

use toml::{Table, Value};
use yaml_rust2::YamlLoader;

const FILE: &str = "fixtures/expected-matches.toml";
/// The setups judged today, in file order. A new setup is added here and in the file.
const SETUPS: [&str; 2] = ["lab-old-synthetic", "lab-regtest"];
const SETUP_COUNTS: [(&str, [usize; 3]); 2] = [
    ("lab-old-synthetic", [7, 14, 2]),
    ("lab-regtest", [0, 19, 4]),
];
const RESULTS: [&str; 3] = ["affected", "not-affected", "possibly-affected"];
const VERSION_STATES: [&str; 4] = ["in-range", "out-of-range", "unknown", "not-applicable"];
const CONDITION_STATES: [&str; 3] = ["met", "not-met", "unknown"];
const ARCHES: [&str; 2] = ["32-bit", "64-bit"];
/// The closed chain names: the same five as the fact model's `Chain` enum.
const CHAINS: [&str; 5] = ["main", "testnet3", "testnet4", "signet", "regtest"];
const TOP_KEYS: [&str; 4] = ["expect", "format", "product", "setup"];
const PRODUCT_KEYS: [&str; 3] = ["aliases", "id", "packages"];
const SETUP_KEYS: [&str; 13] = [
    "arch",
    "block_storage",
    "chain",
    "description",
    "exposure",
    "fact",
    "id",
    "package",
    "packages_from",
    "platform",
    "service",
    "source",
    "versions_from",
];
const SERVICE_KEYS: [&str; 2] = ["id", "version"];
const FACT_KEYS: [&str; 5] = ["evidence", "name", "service", "subject", "value"];
const FACT_VALUES: [&str; 3] = ["true", "false", "unknown"];
const ANY_CLIENT_SUBJECTS: [&str; 1] =
    ["invoice HTLC interceptor (or any HtlcModifier RPC client)"];
const PLATFORM_PRODUCTS: [&str; 1] = ["umbrelos"];
const DEVICE_PRODUCTS: [&str; 1] = ["coldcard"];
/// Condition names that take an argument; a fact for one carries it as `subject`.
const ARGUMENT_FACTS: [&str; 5] = [
    "backend_in_use",
    "feature_enabled",
    "option_disabled",
    "option_enabled",
    "package_installed",
];
const PACKAGE_KEYS: [&str; 4] = ["evidence", "in", "product", "version"];
const EXPECT_KEYS: [&str; 8] = [
    "advisory",
    "condition",
    "question",
    "reason",
    "result",
    "review",
    "setup",
    "version",
];

fn on_64_bit(arch: &str, _storage: &str) -> bool {
    arch == "64-bit"
}
fn on_32_bit_or_fat32(arch: &str, storage: &str) -> bool {
    arch == "32-bit" || storage == "fat32"
}

/// Does a scoped entry apply to a setup with this arch and block storage?
type ScopeRule = fn(&str, &str) -> bool;

/// Every per-entry `database_specific.platform` text in the corpus, and
/// whether that entry applies to a setup with this arch and block storage.
/// A new platform text in the corpus fails `every_platform_scope_is_understood`.
const PLATFORM_SCOPES: [(&str, ScopeRule); 2] = [
    ("64-bit systems, including Windows", on_64_bit),
    (
        "32-bit systems, or blocks stored on a FAT32 file system",
        on_32_bit_or_fat32,
    ),
];

/// One expectation. Private to the judge: a matcher never sees it.
#[derive(Debug, Clone)]
struct Expect {
    setup: String,
    advisory: String,
    result: String,
}

/// All a matcher is given: which setup, which advisory. Never the answer.
#[derive(Debug, Clone, Copy)]
struct MatchInput<'a> {
    setup: &'a str,
    advisory: &'a str,
}

/// One affected[] entry: its package (`<ecosystem> <name>`) and platform scope.
struct Entry {
    package: String,
    platform: Option<String>,
    version_boundaries: BTreeSet<String>,
}

/// One required condition of an advisory: its fact name and its argument, if any.
struct Required {
    name: String,
    subject: Option<String>,
    service: Option<String>,
    /// For `chain`-like conditions: the values that make the condition true.
    any_of: Option<Vec<String>>,
}

struct Corpus {
    entries: BTreeMap<String, Vec<Entry>>,
    condition_services: BTreeSet<String>,
    /// Every condition fact name any advisory uses.
    condition_names: BTreeSet<String>,
    /// Each advisory's required conditions (those without `required = false`).
    required: BTreeMap<String, Vec<Required>>,
    /// Every condition of every advisory, required or not.
    conditions: Vec<Required>,
    /// Every `affected[].package` (`<ECOSYSTEM> <name>`) in the corpus.
    packages: BTreeSet<String>,
    /// Advisories whose vendor withheld the details (`details_withheld_by_vendor`).
    withheld: BTreeSet<String>,
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    let path = root().join(rel);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()))
}

fn corpus() -> Corpus {
    let dir = root().join("advisories/corpus");
    let mut paths: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect();
    paths.sort();
    let mut c = Corpus {
        entries: BTreeMap::new(),
        condition_services: BTreeSet::new(),
        condition_names: BTreeSet::new(),
        required: BTreeMap::new(),
        conditions: Vec::new(),
        packages: BTreeSet::new(),
        withheld: BTreeSet::new(),
    };
    for path in paths {
        let v: serde_json::Value = serde_json::from_str(&fs::read_to_string(&path).unwrap())
            .unwrap_or_else(|e| panic!("{} is not JSON: {e}", path.display()));
        let entries = v["affected"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| Entry {
                package: format!(
                    "{} {}",
                    a["package"]["ecosystem"].as_str().unwrap(),
                    a["package"]["name"].as_str().unwrap()
                ),
                platform: a["database_specific"]["platform"]
                    .as_str()
                    .map(str::to_owned),
                version_boundaries: a["ranges"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .flat_map(|range| range["events"].as_array().into_iter().flatten())
                    .flat_map(|event| ["fixed", "introduced"].map(|key| &event[key]))
                    .filter_map(|value| value.as_str().map(str::to_owned))
                    .collect(),
            })
            .collect();
        let id = v["id"].as_str().unwrap().to_owned();
        for a in v["affected"].as_array().unwrap() {
            c.packages.insert(format!(
                "{} {}",
                a["package"]["ecosystem"].as_str().unwrap(),
                a["package"]["name"].as_str().unwrap()
            ));
        }
        if v["database_specific"]["details_withheld_by_vendor"].as_bool() == Some(true) {
            c.withheld.insert(id.clone());
        }
        let mut required = Vec::new();
        for cond in v["database_specific"]["guard_dog"]["conditions"]
            .as_array()
            .unwrap()
        {
            if let Some(s) = cond["service"].as_str() {
                c.condition_services.insert(s.to_owned());
            }
            let name = cond["fact"].as_str().unwrap().to_owned();
            c.condition_names.insert(name.clone());
            // The argument: option, backend (`value`), feature or package.
            let subject = ["option", "value", "feature", "package"]
                .iter()
                .find_map(|k| cond[*k].as_str())
                .map(str::to_owned);
            let any_of = cond["any_of"].as_array().map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            });
            let make = || Required {
                name: name.clone(),
                subject: subject.clone(),
                service: cond["service"].as_str().map(str::to_owned),
                any_of: any_of.clone(),
            };
            c.conditions.push(make());
            assert!(
                cond.get("required")
                    .is_none_or(serde_json::Value::is_boolean),
                "{id}: `required` must be true or false"
            );
            if cond["required"].as_bool() != Some(false) {
                required.push(make());
            }
        }
        c.required.insert(id.clone(), required);
        c.entries.insert(id, entries);
    }
    assert!(!c.entries.is_empty(), "no advisories in {}", dir.display());
    c
}

/// The lab's services as `lab/up.sh` pins them: the id label to the
/// expected-version label of each service in `lab/compose.yml`.
fn lab_versions() -> BTreeMap<String, String> {
    let up = read("lab/up.sh");
    for needle in ["org.guard-dog.lab.", "expected-version"] {
        assert!(
            up.contains(needle),
            "lab/up.sh no longer reads the `{needle}` labels; this test's source of truth has moved"
        );
    }
    let docs = YamlLoader::load_from_str(&read("lab/compose.yml")).unwrap();
    let mut out = BTreeMap::new();
    for svc in docs[0]["services"].as_hash().unwrap().values() {
        // Tool services (probe, scanner) have a compose profile and are not lab products.
        if !svc["profiles"].is_badvalue() {
            continue;
        }
        let labels = &svc["labels"];
        let id = labels["org.guard-dog.lab.id"].as_str().unwrap();
        let version = labels["org.guard-dog.lab.expected-version"]
            .as_str()
            .unwrap();
        assert!(
            out.insert(id.to_owned(), version.to_owned()).is_none(),
            "duplicate lab id {id}"
        );
    }
    out
}

fn is_slug(s: &str) -> bool {
    !s.is_empty()
        && s.split('-').all(|part| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        })
}

/// Printable ASCII on one line, no surrounding spaces: what every text field must be.
fn is_clean_line(s: &str) -> bool {
    !s.is_empty() && s.trim() == s && s.chars().all(|c| (' '..='~').contains(&c))
}

fn unknown_keys(table: &Table, allowed: &[&str], what: &str, errors: &mut Vec<String>) {
    for key in table.keys() {
        if !allowed.contains(&key.as_str()) {
            errors.push(format!("{what}: unknown key `{key}`"));
        }
    }
}

fn text<'a>(table: &'a Table, key: &str, what: &str, errors: &mut Vec<String>) -> &'a str {
    match table.get(key) {
        Some(Value::String(s)) if is_clean_line(s) => s,
        Some(_) => {
            errors.push(format!(
                "{what}: `{key}` must be one line of printable ASCII text"
            ));
            ""
        }
        None => {
            errors.push(format!("{what}: `{key}` is missing"));
            ""
        }
    }
}

fn texts(table: &Table, key: &str, what: &str, errors: &mut Vec<String>) -> Vec<String> {
    match table.get(key).and_then(Value::as_array) {
        Some(items) => items
            .iter()
            .filter_map(|i| match i.as_str() {
                Some(s) if is_clean_line(s) => Some(s.to_owned()),
                _ => {
                    errors.push(format!("{what}: `{key}` items must be one-line text"));
                    None
                }
            })
            .collect(),
        None => {
            errors.push(format!("{what}: `{key}` must be an array"));
            Vec::new()
        }
    }
}

fn tables<'a>(v: Option<&'a Value>, what: &str, errors: &mut Vec<String>) -> Vec<&'a Table> {
    match v {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|i| {
                let t = i.as_table();
                if t.is_none() {
                    errors.push(format!("{what}: every item must be a table"));
                }
                t
            })
            .collect(),
        _ => {
            errors.push(format!("{what}: must be an array of tables"));
            Vec::new()
        }
    }
}

/// The result the version and condition calls imply (see the file's header).
fn implied(version: &str, condition: &str) -> &'static str {
    if version == "out-of-range" || condition == "not-met" {
        "not-affected"
    } else if version == "in-range" && condition == "met" {
        "affected"
    } else {
        "possibly-affected"
    }
}

fn scope_applies(platform: &str, source: &str, arch: &str, storage: &str) -> Option<bool> {
    PLATFORM_SCOPES
        .iter()
        .find(|(name, _)| *name == platform)
        // The recorder reads image metadata, so either executable word size is possible.
        .map(|(_, applies)| source == "lab" || applies(arch, storage))
}

/// What a setup is, as far as matching goes.
struct Setup {
    source: String,
    arch: String,
    storage: String,
    /// The OSV packages of every product present in the setup.
    packages: BTreeSet<String>,
    /// The setup's top-level `chain`.
    chain: String,
    /// Does the setup record package versions (`[[setup.package]]`)?
    has_packages: bool,
    /// Ids and versions of the services the setup runs.
    services: BTreeMap<String, String>,
    /// OSV packages examined only as files inside images, including rows saying "none".
    container_packages: BTreeSet<String>,
    /// Products with a recorded package version other than "none".
    package_products: BTreeSet<String>,
    /// Each fact row.
    fact_rows: Vec<FactRow>,
}

struct FactRow {
    name: String,
    subject: Option<String>,
    service: Option<String>,
    value: String,
}

/// Every pair marked `review = "max"`, exactly. Adding or removing a review
/// mark means editing this list too.
const REVIEW_PAIRS: [(&str, &str); 4] = [
    ("lab-old-synthetic", "CVE-2025-46598"),
    ("lab-old-synthetic", "CVE-2026-117349"),
    (
        "lab-old-synthetic",
        "x_cln-2026-v26.06.8-unspecified-vulnerabilities",
    ),
    ("lab-regtest", "CVE-2026-117346"),
];

/// Every pair's result, pinned: an offsetting change that keeps the alert
/// totals still fails. Per setup: lab-old-synthetic 7 affected, 14
/// not-affected, 2 possibly-affected; lab-regtest 0, 19, 4. Changing a result
/// means editing this list in the same pull request.
const PINNED_RESULTS: [(&str, &str, &str); 46] = [
    ("lab-old-synthetic", "CVE-2024-3094", "possibly-affected"),
    ("lab-old-synthetic", "CVE-2024-35202", "not-affected"),
    ("lab-old-synthetic", "CVE-2024-38359", "not-affected"),
    ("lab-old-synthetic", "CVE-2024-49379", "not-affected"),
    ("lab-old-synthetic", "CVE-2024-52911", "affected"),
    ("lab-old-synthetic", "CVE-2024-52922", "not-affected"),
    ("lab-old-synthetic", "CVE-2025-46598", "affected"),
    ("lab-old-synthetic", "CVE-2025-62859", "not-affected"),
    ("lab-old-synthetic", "CVE-2025-62861", "affected"),
    ("lab-old-synthetic", "CVE-2026-117346", "affected"),
    ("lab-old-synthetic", "CVE-2026-117349", "affected"),
    ("lab-old-synthetic", "CVE-2026-119757", "not-affected"),
    ("lab-old-synthetic", "GHSA-wj92-jhwh-85j5", "not-affected"),
    ("lab-old-synthetic", "PYSEC-2025-89", "affected"),
    (
        "lab-old-synthetic",
        "x_alby-hub-2026-09-internet-exposed-takeover",
        "not-affected",
    ),
    (
        "lab-old-synthetic",
        "x_btcpay-2026-v2.4.7-85-security-findings",
        "not-affected",
    ),
    (
        "lab-old-synthetic",
        "x_cln-2026-v26.06.8-unspecified-vulnerabilities",
        "possibly-affected",
    ),
    (
        "lab-old-synthetic",
        "x_coinkite-2026-07-coldcard-weak-seed-entropy",
        "not-affected",
    ),
    (
        "lab-old-synthetic",
        "x_fedimint-2026-v0.11.2-security-fixes",
        "not-affected",
    ),
    (
        "lab-old-synthetic",
        "x_lightning-labs-2026-lnd-brontide-write-allocation-oom",
        "affected",
    ),
    (
        "lab-old-synthetic",
        "x_lightning-labs-2026-lnd-dns-bootstrap-type-assertion-panic",
        "not-affected",
    ),
    (
        "lab-old-synthetic",
        "x_lightning-labs-2026-lnd-gossip-validation-barrier-stall",
        "not-affected",
    ),
    (
        "lab-old-synthetic",
        "x_lightning-labs-2026-lnd-tapd-cancelled-htlc-marked-settled",
        "not-affected",
    ),
    ("lab-regtest", "CVE-2024-3094", "possibly-affected"),
    ("lab-regtest", "CVE-2024-35202", "not-affected"),
    ("lab-regtest", "CVE-2024-38359", "not-affected"),
    ("lab-regtest", "CVE-2024-49379", "possibly-affected"),
    ("lab-regtest", "CVE-2024-52911", "not-affected"),
    ("lab-regtest", "CVE-2024-52922", "not-affected"),
    ("lab-regtest", "CVE-2025-46598", "not-affected"),
    ("lab-regtest", "CVE-2025-62859", "not-affected"),
    ("lab-regtest", "CVE-2025-62861", "not-affected"),
    ("lab-regtest", "CVE-2026-117346", "possibly-affected"),
    ("lab-regtest", "CVE-2026-117349", "possibly-affected"),
    ("lab-regtest", "CVE-2026-119757", "not-affected"),
    ("lab-regtest", "GHSA-wj92-jhwh-85j5", "not-affected"),
    ("lab-regtest", "PYSEC-2025-89", "not-affected"),
    (
        "lab-regtest",
        "x_alby-hub-2026-09-internet-exposed-takeover",
        "not-affected",
    ),
    (
        "lab-regtest",
        "x_btcpay-2026-v2.4.7-85-security-findings",
        "not-affected",
    ),
    (
        "lab-regtest",
        "x_cln-2026-v26.06.8-unspecified-vulnerabilities",
        "not-affected",
    ),
    (
        "lab-regtest",
        "x_coinkite-2026-07-coldcard-weak-seed-entropy",
        "not-affected",
    ),
    (
        "lab-regtest",
        "x_fedimint-2026-v0.11.2-security-fixes",
        "not-affected",
    ),
    (
        "lab-regtest",
        "x_lightning-labs-2026-lnd-brontide-write-allocation-oom",
        "not-affected",
    ),
    (
        "lab-regtest",
        "x_lightning-labs-2026-lnd-dns-bootstrap-type-assertion-panic",
        "not-affected",
    ),
    (
        "lab-regtest",
        "x_lightning-labs-2026-lnd-gossip-validation-barrier-stall",
        "not-affected",
    ),
    (
        "lab-regtest",
        "x_lightning-labs-2026-lnd-tapd-cancelled-htlc-marked-settled",
        "not-affected",
    ),
];

/// The lab setups' fact rows, pinned (setup, name, service, subject, value):
/// changing a value means editing this table in the same pull request.
/// A pinned fact row: setup, name, service, subject, value.
type PinnedFact = (
    &'static str,
    &'static str,
    Option<&'static str>,
    Option<&'static str>,
    &'static str,
);
const PINNED_FACTS: [PinnedFact; 10] = [
    (
        "lab-old-synthetic",
        "p2p_inbound_or_outbound_peers",
        Some("bitcoin-core"),
        None,
        "false",
    ),
    (
        "lab-old-synthetic",
        "node_builds_block_templates",
        Some("bitcoin-core"),
        None,
        "true",
    ),
    (
        "lab-old-synthetic",
        "option_disabled",
        Some("lnd"),
        Some("nobootstrap"),
        "true",
    ),
    (
        "lab-old-synthetic",
        "option_enabled",
        None,
        Some("invoice HTLC interceptor (or any HtlcModifier RPC client)"),
        "false",
    ),
    (
        "lab-old-synthetic",
        "seed_generated_on_firmware_in_range",
        None,
        None,
        "false",
    ),
    (
        "lab-regtest",
        "p2p_inbound_or_outbound_peers",
        Some("bitcoin-core"),
        None,
        "false",
    ),
    (
        "lab-regtest",
        "node_builds_block_templates",
        Some("bitcoin-core"),
        None,
        "true",
    ),
    (
        "lab-regtest",
        "option_disabled",
        Some("lnd"),
        Some("nobootstrap"),
        "true",
    ),
    (
        "lab-regtest",
        "option_enabled",
        None,
        Some("invoice HTLC interceptor (or any HtlcModifier RPC client)"),
        "false",
    ),
    (
        "lab-regtest",
        "seed_generated_on_firmware_in_range",
        None,
        None,
        "false",
    ),
];

/// OSV packages in the corpus that no product lists, on purpose. Expected empty.
const IGNORED_PACKAGES: [&str; 0] = [];

/// The advisory whose fix is a chain condition that regtest does not meet.
const DNS_ADVISORY: &str = "x_lightning-labs-2026-lnd-dns-bootstrap-type-assertion-panic";
const TAPD_ADVISORY: &str = "x_lightning-labs-2026-lnd-tapd-cancelled-htlc-marked-settled";

/// Advisories whose conditions the vendor withheld (the corpus marks them with
/// `details_withheld_by_vendor`; the test fails if this list and the marks
/// differ). When their product runs the condition is never not-met, and in
/// range the pair is possibly-affected with condition `unknown`. They are left
/// out of the facts rules.
const UNDISCLOSED_CONDITIONS: [&str; 1] = ["x_cln-2026-v26.06.8-unspecified-vulnerabilities"];

/// The fact row that answers one required condition, if there is one. A row
/// answers a service-specific condition for the named service when it runs,
/// and has no service when it does not. Any-client subjects are setup-wide.
fn find_row<'a>(
    req: &Required,
    s: &'a Setup,
    alias_to_id: &BTreeMap<String, String>,
) -> Option<&'a FactRow> {
    let want = if req
        .subject
        .as_deref()
        .is_some_and(|x| ANY_CLIENT_SUBJECTS.contains(&x))
    {
        Some(None)
    } else {
        req.service
            .as_ref()
            .and_then(|c| alias_to_id.get(c))
            .map(|id| s.services.contains_key(id).then(|| id.clone()))
    };
    s.fact_rows.iter().find(|r| {
        r.name == req.name
            && (req.subject.is_none() || r.subject == req.subject)
            && want.as_ref().is_none_or(|w| r.service == *w)
    })
}

/// What the setup says about one required condition: `Some(true)`,
/// `Some(false)`, or `None` (unknown: a row saying "unknown", or no row).
fn condition_value(
    req: &Required,
    s: &Setup,
    alias_to_id: &BTreeMap<String, String>,
) -> Option<bool> {
    match req.name.as_str() {
        "chain" => return req.any_of.as_ref().map(|any| any.contains(&s.chain)),
        "service_running" => {
            let id = alias_to_id.get(req.service.as_deref()?)?;
            return Some(s.services.contains_key(id));
        }
        _ => {}
    }
    if let Some(r) = find_row(req, s, alias_to_id) {
        return match r.value.as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        };
    }
    if req.name == "package_installed" && s.has_packages {
        let subject = req.subject.as_deref()?;
        return Some(s.package_products.iter().any(|p| {
            alias_to_id
                .iter()
                .any(|(alias, id)| id == p && subject.split(' ').any(|w| w == alias))
        }));
    }
    None
}

/// A local path in text: evidence must not leak where someone's files live.
/// Any word (split on spaces, commas and semicolons) that is an absolute path,
/// a home path, a drive path, a UNC path or an environment-variable path, or
/// a `file://` address.
fn has_local_path(s: &str) -> bool {
    s.contains("$HOME")
        || s.contains("%USERPROFILE%")
        || s.contains("file://")
        || s.split(|c: char| c.is_whitespace() || c == ',' || c == ';')
            .any(|w| {
                let w = w.trim_start_matches(['(', '"', '\'', '`', '=']);
                let b = w.as_bytes();
                w.starts_with("\\\\")
                    || w.starts_with('/')
                    || w.starts_with("~/")
                    || w == "~"
                    || w.starts_with('$')
                    || (b.len() >= 3
                        && b[0].is_ascii_alphabetic()
                        && b[1] == b':'
                        && matches!(b[2], b'\\' | b'/'))
            })
}

/// Check the whole file. Returns the expectations, or every problem found.
struct CheckedFixture {
    expects: Vec<Expect>,
    setups: BTreeMap<String, Setup>,
}

fn check(
    text_in: &str,
    corpus: &Corpus,
    lab: &BTreeMap<String, String>,
) -> Result<Vec<Expect>, Vec<String>> {
    let fixture = check_structure(text_in, corpus, lab)?;
    check_pins(&fixture)?;
    Ok(fixture.expects)
}

fn check_structure(
    text_in: &str,
    corpus: &Corpus,
    lab: &BTreeMap<String, String>,
) -> Result<CheckedFixture, Vec<String>> {
    let mut errors = Vec::new();
    let doc: Table = match text_in.parse() {
        Ok(t) => t,
        Err(e) => return Err(vec![format!("not TOML: {e}")]),
    };
    unknown_keys(&doc, &TOP_KEYS, "top level", &mut errors);
    if doc.get("format").and_then(Value::as_integer) != Some(1) {
        errors.push("top level: `format` must be 1".to_owned());
    }

    // Products: catalog id to OSV packages; every name (id or alias) unique.
    let mut products: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut names = BTreeSet::new();
    let mut alias_to_id: BTreeMap<String, String> = BTreeMap::new();
    for p in tables(doc.get("product"), "product", &mut errors) {
        unknown_keys(p, &PRODUCT_KEYS, "product", &mut errors);
        let id = text(p, "id", "product", &mut errors).to_owned();
        let what = format!("product {id}");
        if !is_slug(&id) {
            errors.push(format!("{what}: id is not a lower-case slug"));
        }
        for name in std::iter::once(id.clone()).chain(texts(p, "aliases", &what, &mut errors)) {
            alias_to_id.insert(name.clone(), id.clone());
            if !names.insert(name.clone()) {
                errors.push(format!("{what}: name `{name}` is used twice"));
            }
        }
        let packages = texts(p, "packages", &what, &mut errors);
        for pkg in &packages {
            if pkg.split(' ').filter(|s| !s.is_empty()).count() != 2 {
                errors.push(format!(
                    "{what}: package `{pkg}` is not `<ecosystem> <name>`"
                ));
            }
        }
        if products.insert(id.clone(), packages).is_some() {
            errors.push(format!("{what}: listed twice"));
        }
    }
    for id in PLATFORM_PRODUCTS.into_iter().chain(DEVICE_PRODUCTS) {
        if !products.contains_key(id) {
            errors.push(format!("product {id}: missing [[product]] row"));
        }
    }
    for cond in corpus.conditions.iter().filter(|c| c.name == "chain") {
        match &cond.any_of {
            Some(any) if !any.is_empty() => {
                for v in any.iter().filter(|v| !CHAINS.contains(&v.as_str())) {
                    errors.push(format!(
                        "a chain condition in the corpus has `{v}`, not one of {CHAINS:?}"
                    ));
                }
            }
            _ => errors.push("a chain condition in the corpus needs a non-empty any_of".to_owned()),
        }
    }
    for service in &corpus.condition_services {
        if !names.contains(service) {
            errors.push(format!(
                "condition service `{service}` in the corpus is not a known product id or alias"
            ));
        }
    }

    // Setups.
    let mut setups: BTreeMap<String, Setup> = BTreeMap::new();
    let mut order = Vec::new();
    for (i, s) in tables(doc.get("setup"), "setup", &mut errors)
        .into_iter()
        .enumerate()
    {
        unknown_keys(s, &SETUP_KEYS, &format!("setup {i}"), &mut errors);
        let id = text(s, "id", &format!("setup {i}"), &mut errors).to_owned();
        let what = format!("setup {id}");
        if !is_slug(&id) {
            errors.push(format!("{what}: id is not a lower-case slug"));
        }
        for key in ["platform", "exposure"] {
            text(s, key, &what, &mut errors);
        }
        let chain = text(s, "chain", &what, &mut errors).to_owned();
        if !CHAINS.contains(&chain.as_str()) {
            errors.push(format!("{what}: chain `{chain}` is not one of {CHAINS:?}"));
        }
        let storage = text(s, "block_storage", &what, &mut errors).to_owned();
        let arch = text(s, "arch", &what, &mut errors).to_owned();
        if !ARCHES.contains(&arch.as_str()) {
            errors.push(format!("{what}: arch `{arch}` is not one of {ARCHES:?}"));
        }
        let mut present = BTreeSet::new();
        let mut services = BTreeMap::new();
        for svc in tables(s.get("service"), &format!("{what} service"), &mut errors) {
            unknown_keys(svc, &SERVICE_KEYS, &format!("{what} service"), &mut errors);
            let sid = text(svc, "id", &what, &mut errors).to_owned();
            let version = text(svc, "version", &what, &mut errors).to_owned();
            if !products.contains_key(&sid) {
                errors.push(format!("{what}: service `{sid}` is not a product id"));
            }
            present.insert(sid.clone());
            if services.insert(sid.clone(), version).is_some() {
                errors.push(format!("{what}: service `{sid}` listed twice"));
            }
        }
        let mut container_packages = BTreeSet::new();
        if s.contains_key("package") {
            if !s.contains_key("packages_from") {
                errors.push(format!(
                    "{what}: package versions need `packages_from`, how they were read"
                ));
            }
            for pkg in tables(s.get("package"), &format!("{what} package"), &mut errors) {
                unknown_keys(pkg, &PACKAGE_KEYS, &format!("{what} package"), &mut errors);
                let inside = text(pkg, "in", &what, &mut errors);
                let product = text(pkg, "product", &what, &mut errors);
                let version = text(pkg, "version", &what, &mut errors);
                let evidence = text(pkg, "evidence", &what, &mut errors);
                if has_local_path(evidence) {
                    errors.push(format!("{what}: package evidence names a local path"));
                }
                if !services.contains_key(inside) {
                    errors.push(format!(
                        "{what}: package is in `{inside}`, not a service here"
                    ));
                }
                if let Some(packages) = products.get(product) {
                    container_packages.extend(packages.iter().cloned());
                } else {
                    errors.push(format!("{what}: package product `{product}` is unknown"));
                }
                if version != "none" {
                    present.insert(product.to_owned());
                }
            }
        }
        if s.contains_key("packages_from") {
            text(s, "packages_from", &what, &mut errors);
        }
        let description = text(s, "description", &what, &mut errors);
        let source = text(s, "source", &what, &mut errors);
        let versions_from = text(s, "versions_from", &what, &mut errors);
        match (source, versions_from) {
            ("lab", "lab/compose.yml") => {
                if &services != lab {
                    errors.push(format!(
                        "{what}: services and versions {services:?} differ from the \
                         lab's pinned images {lab:?}"
                    ));
                }
            }
            ("synthetic", "synthetic") => {
                if !description.starts_with("SYNTHETIC") {
                    errors.push(format!(
                        "{what}: a synthetic setup's description must start with SYNTHETIC"
                    ));
                }
            }
            (src, from) => errors.push(format!(
                "{what}: source `{src}` with versions_from `{from}` is not a known source of truth"
            )),
        }
        // Setup facts: the closed table the matcher reads instead of prose.
        let mut fact_rows: Vec<FactRow> = Vec::new();
        let mut by_key: BTreeMap<(String, Option<String>), (Option<String>, String)> =
            BTreeMap::new();
        if let Some(v) = s.get("fact") {
            let fwhat = format!("{what} fact");
            for f in tables(Some(v), &fwhat, &mut errors) {
                unknown_keys(f, &FACT_KEYS, &fwhat, &mut errors);
                let name = text(f, "name", &fwhat, &mut errors).to_owned();
                if !corpus.condition_names.contains(&name) {
                    errors.push(format!(
                        "{fwhat}: name `{name}` is not a condition name used in advisories/corpus"
                    ));
                }
                let service = f
                    .get("service")
                    .map(|_| text(f, "service", &fwhat, &mut errors).to_owned());
                let service = service.as_deref();
                if let Some(sv) = service
                    && !services.contains_key(sv)
                {
                    errors.push(format!(
                        "{fwhat} {name}: service `{sv}` is not a service in this setup"
                    ));
                }
                let subject = f
                    .get("subject")
                    .map(|_| text(f, "subject", &fwhat, &mut errors).to_owned());
                match (ARGUMENT_FACTS.contains(&name.as_str()), &subject) {
                    (true, None) => errors.push(format!(
                        "{fwhat} {name}: a fact with an argument needs a `subject`"
                    )),
                    (false, Some(_)) => errors.push(format!(
                        "{fwhat} {name}: only a fact with an argument has a `subject`"
                    )),
                    _ => {}
                }
                let value = text(f, "value", &fwhat, &mut errors);
                if !FACT_VALUES.contains(&value) {
                    errors.push(format!(
                        "{fwhat} {name}: value `{value}` is not one of {FACT_VALUES:?}"
                    ));
                }
                let evidence = text(f, "evidence", &fwhat, &mut errors);
                if has_local_path(evidence) {
                    errors.push(format!("{fwhat} {name}: evidence names a local path"));
                }
                if name == "package_installed" && s.contains_key("package") {
                    errors.push(format!(
                        "{fwhat} {name}: the setup records its packages, so a package_installed row would override them"
                    ));
                }
                if name == "service_running" || name == "chain" {
                    errors.push(format!(
                        "{fwhat} {name}: the setup's services and chain already carry this; no row"
                    ));
                }
                // A service-specific row follows the named service. A row
                // about every client belongs to the setup as a whole.
                let named: Vec<String> = corpus
                    .conditions
                    .iter()
                    .filter(|c| c.name == name && c.subject == subject)
                    .filter_map(|c| c.service.as_ref().and_then(|x| alias_to_id.get(x)))
                    .cloned()
                    .collect();
                let any_client = subject
                    .as_deref()
                    .is_some_and(|x| ANY_CLIENT_SUBJECTS.contains(&x));
                match service {
                    Some(sv)
                        if (any_client || !named.is_empty()) && !named.iter().any(|n| n == sv) =>
                    {
                        errors.push(format!(
                            "{fwhat} {name}: service `{sv}` is not a service any advisory condition names for this fact ({named:?})"
                        ));
                    }
                    Some(_) if any_client => errors.push(format!(
                        "{fwhat} {name}: a fact about any client must have no `service`"
                    )),
                    None if !any_client && !named.is_empty() => {
                        if named.iter().any(|n| services.contains_key(n)) {
                            errors.push(format!(
                                "{fwhat} {name}: the setup runs the service this fact is about, so the row needs its `service`"
                            ));
                        } else if value != "false" {
                            errors.push(format!(
                                "{fwhat} {name}: the setup doesn't run the service, so with no `service` the value must be false"
                            ));
                        }
                    }
                    _ => {}
                }
                let key = (name.clone(), subject.clone());
                let row = (service.map(str::to_owned), value.to_owned());
                match by_key.get(&key) {
                    Some(prev) if *prev == row => {
                        errors.push(format!("{fwhat} {name}: listed twice"));
                    }
                    Some(_) => errors.push(format!(
                        "{fwhat} {name}: two rows for the same fact with conflicting service or value"
                    )),
                    None => {
                        by_key.insert(key, row);
                    }
                }
                fact_rows.push(FactRow {
                    name: name.clone(),
                    subject: subject.clone(),
                    service: service.map(str::to_owned),
                    value: value.to_owned(),
                });
            }
        }
        let has_packages = s.contains_key("package");
        let package_products: BTreeSet<String> = tables(s.get("package"), "", &mut Vec::new())
            .into_iter()
            .filter(|p| p.get("version").and_then(Value::as_str) != Some("none"))
            .filter_map(|p| p.get("product").and_then(Value::as_str).map(str::to_owned))
            .collect();
        let packages = present
            .iter()
            .filter_map(|p| products.get(p))
            .flatten()
            .cloned()
            .collect();
        order.push(id.clone());
        setups.insert(
            id,
            Setup {
                source: source.to_owned(),
                arch,
                storage,
                packages,
                chain,
                has_packages,
                services,
                container_packages,
                package_products,
                fact_rows,
            },
        );
    }
    if order != SETUPS {
        errors.push(format!(
            "setups are {order:?}, expected exactly {SETUPS:?} in that order"
        ));
    }

    // Expectations.
    let mut out: Vec<Expect> = Vec::new();
    let mut reviewed: BTreeSet<(String, String)> = BTreeSet::new();
    for (i, e) in tables(doc.get("expect"), "expect", &mut errors)
        .into_iter()
        .enumerate()
    {
        unknown_keys(e, &EXPECT_KEYS, &format!("expect {i}"), &mut errors);
        let setup = text(e, "setup", &format!("expect {i}"), &mut errors).to_owned();
        let advisory = text(e, "advisory", &format!("expect {i}"), &mut errors).to_owned();
        let what = format!("expect {setup} x {advisory}");
        let result = text(e, "result", &what, &mut errors).to_owned();
        if !RESULTS.contains(&result.as_str()) {
            errors.push(format!(
                "{what}: result `{result}` is not one of {RESULTS:?}"
            ));
        }
        let version = text(e, "version", &what, &mut errors);
        if !VERSION_STATES.contains(&version) {
            errors.push(format!(
                "{what}: version `{version}` is not one of {VERSION_STATES:?}"
            ));
        }
        let condition = text(e, "condition", &what, &mut errors);
        if !CONDITION_STATES.contains(&condition) {
            errors.push(format!(
                "{what}: condition `{condition}` is not one of {CONDITION_STATES:?}"
            ));
        }
        if version == "not-applicable" && condition != "not-met" {
            errors.push(format!(
                "{what}: a product that isn't there leaves its service condition not-met"
            ));
        }
        if implied(version, condition) != result {
            errors.push(format!(
                "{what}: version {version} and condition {condition} give {}, not {result}",
                implied(version, condition)
            ));
        }
        match (setups.get(&setup), corpus.entries.get(&advisory)) {
            (None, _) => errors.push(format!("{what}: setup is not listed")),
            (_, None) => errors.push(format!("{what}: advisory is not in advisories/corpus/")),
            (Some(s), Some(entries)) => {
                let names_package = |product: &str, package: &String| {
                    products
                        .get(product)
                        .is_some_and(|packages| packages.contains(package))
                };
                let mut mapped = false;
                let mut container_only_package = false;
                let mut core_boundary = false;
                for entry in entries {
                    if entry.platform.as_deref().is_some_and(|p| {
                        scope_applies(p, &s.source, &s.arch, &s.storage) == Some(false)
                    }) {
                        continue;
                    }
                    mapped |= s.packages.contains(&entry.package);
                    container_only_package |= s.container_packages.contains(&entry.package)
                        && !s
                            .services
                            .keys()
                            .any(|id| names_package(id, &entry.package));
                    core_boundary |= names_package("bitcoin-core", &entry.package)
                        && s.services
                            .get("bitcoin-core")
                            .is_some_and(|release| entry.version_boundaries.contains(release));
                }
                let ranged = version == "in-range" || version == "out-of-range";
                if matches!(version, "out-of-range" | "not-applicable") && container_only_package {
                    errors.push(format!(
                        "{what}: container package rows alone cannot establish {version}"
                    ));
                }
                if s.source == "lab" {
                    if ranged && core_boundary {
                        errors.push(format!(
                            "{what}: recorded Core release equals a range boundary, so {version} is unproved"
                        ));
                    }
                    if version == "not-applicable" {
                        let names_product = |id| {
                            entries
                                .iter()
                                .any(|entry| names_package(id, &entry.package))
                        };
                        if PLATFORM_PRODUCTS.into_iter().any(names_product) {
                            errors.push(format!(
                                "{what}: recorded setup does not examine the host platform"
                            ));
                        }
                        if DEVICE_PRODUCTS.into_iter().any(names_product) {
                            errors.push(format!(
                                "{what}: recorded setup does not examine hardware devices"
                            ));
                        }
                    }
                }
                if ranged && !mapped {
                    errors.push(format!(
                        "{what}: a version call needs an affected package that maps to a product in the setup"
                    ));
                }
                if version == "not-applicable" && mapped {
                    errors.push(format!(
                        "{what}: a product in the setup has this advisory's package, so not-applicable is wrong"
                    ));
                }
                // Facts and expectations must not disagree silently: every
                // required condition of an advisory whose product runs here
                // has a fact row.
                // service_running is carried by the services list, and
                // package_installed by the setup's package entries.
                // The condition label must equal what the setup says about
                // the required conditions: any false is not-met, otherwise
                // any unknown (no row, or a row saying unknown) is unknown,
                // otherwise met.
                let undisclosed = UNDISCLOSED_CONDITIONS.contains(&advisory.as_str());
                if mapped && !undisclosed {
                    let values: Vec<Option<bool>> = corpus
                        .required
                        .get(&advisory)
                        .into_iter()
                        .flatten()
                        .map(|r| condition_value(r, s, &alias_to_id))
                        .collect();
                    let said = if values.contains(&Some(false)) {
                        "not-met"
                    } else if values.contains(&None) {
                        "unknown"
                    } else {
                        "met"
                    };
                    if said != condition {
                        errors.push(format!(
                            "{what}: condition is {condition} but the setup's facts say {said}"
                        ));
                    }
                }
                // The vendor withheld these conditions: in range the pair is
                // possibly-affected with condition unknown; out of range the
                // condition is never not-met.
                if mapped && undisclosed {
                    let bad = condition == "not-met"
                        || (version == "in-range"
                            && (condition != "unknown" || result != "possibly-affected"));
                    if bad {
                        errors.push(format!(
                            "{what}: the vendor withheld this advisory's conditions: in range it is possibly-affected with condition unknown, and the condition is never not-met"
                        ));
                    }
                }
                // Every required condition that the setup's own keys don't carry
                // has an explicit row (true, false or unknown) for every pair
                // whose product runs; no row never means unknown. Only the
                // vendor-withheld advisory is exempt.
                if mapped && !undisclosed {
                    for req in corpus.required.get(&advisory).into_iter().flatten() {
                        let carried = req.name == "service_running"
                            || req.name == "chain"
                            || (req.name == "package_installed" && s.has_packages);
                        if !carried && find_row(req, s, &alias_to_id).is_none() {
                            errors.push(format!(
                                "{what}: required condition {} {:?} has no [[setup.fact]] row (a missing row is not unknown)",
                                req.name, req.subject
                            ));
                        }
                    }
                }
            }
        }
        text(e, "reason", &what, &mut errors);
        match (result.as_str(), e.get("question")) {
            ("possibly-affected", Some(_)) => {
                if !text(e, "question", &what, &mut errors).ends_with('?') {
                    errors.push(format!("{what}: the question must end with `?`"));
                }
            }
            ("possibly-affected", None) => errors.push(format!(
                "{what}: possibly-affected needs the question that settles it"
            )),
            (_, Some(_)) => {
                if e.get("review").is_none() {
                    errors.push(format!(
                        "{what}: only possibly-affected, or a pair marked review, has a question"
                    ));
                } else if !text(e, "question", &what, &mut errors).ends_with('?') {
                    errors.push(format!("{what}: the question must end with `?`"));
                }
            }
            (_, None) => {}
        }
        if let Some(r) = e.get("review") {
            if r.as_str() == Some("max") {
                reviewed.insert((setup.clone(), advisory.clone()));
            } else {
                errors.push(format!("{what}: review, when present, must be \"max\""));
            }
        }
        if let Some(prev) = out.last()
            && (prev.setup.as_str(), prev.advisory.as_str()) >= (setup.as_str(), advisory.as_str())
        {
            errors.push(format!(
                "{what}: entries must be sorted by setup then advisory, each pair once"
            ));
        }
        out.push(Expect {
            setup,
            advisory,
            result,
        });
    }
    // Every package any advisory names belongs to a product (or is ignored).
    let known: BTreeSet<&String> = products.values().flatten().collect();
    for pkg in &corpus.packages {
        if !known.contains(pkg) && !IGNORED_PACKAGES.contains(&pkg.as_str()) {
            errors.push(format!(
                "advisory package `{pkg}` belongs to no [[product]] (and is not in IGNORED_PACKAGES)"
            ));
        }
    }
    // The withheld-conditions list is the corpus's own marks.
    let listed: BTreeSet<String> = UNDISCLOSED_CONDITIONS
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    if listed != corpus.withheld {
        errors.push(format!(
            "UNDISCLOSED_CONDITIONS {listed:?} differs from the advisories marked details_withheld_by_vendor {:?}",
            corpus.withheld
        ));
    }
    // The DNS advisory keeps its required chain condition, and regtest isn't in it.
    let dns_ok = corpus.required.get(DNS_ADVISORY).is_some_and(|rs| {
        rs.iter().any(|r| {
            r.name == "chain"
                && r.any_of
                    .as_ref()
                    .is_some_and(|a| !a.is_empty() && !a.iter().any(|v| v == "regtest"))
        })
    });
    if !dns_ok {
        errors.push(format!(
            "{DNS_ADVISORY} must have a required chain condition whose any_of excludes regtest"
        ));
    }
    let pinned: BTreeSet<(String, String)> = REVIEW_PAIRS
        .iter()
        .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
        .collect();
    if reviewed != pinned {
        errors.push(format!(
            "the pairs marked review = \"max\" are {reviewed:?}, but REVIEW_PAIRS in the test says {pinned:?}"
        ));
    }
    for id in &order {
        let have: BTreeSet<&str> = out
            .iter()
            .filter(|e| &e.setup == id)
            .map(|e| e.advisory.as_str())
            .collect();
        for missing in corpus.entries.keys() {
            if !have.contains(missing.as_str()) {
                errors.push(format!("setup {id}: no expectation for advisory {missing}"));
            }
        }
    }
    if errors.is_empty() {
        Ok(CheckedFixture {
            expects: out,
            setups,
        })
    } else {
        Err(errors)
    }
}

fn check_pins(fixture: &CheckedFixture) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    // Pinned results and fact rows.
    let actual_results: BTreeSet<(String, String, String)> = fixture
        .expects
        .iter()
        .map(|e| (e.setup.clone(), e.advisory.clone(), e.result.clone()))
        .collect();
    let pinned_results: BTreeSet<(String, String, String)> = PINNED_RESULTS
        .iter()
        .map(|(a, b, c)| ((*a).to_owned(), (*b).to_owned(), (*c).to_owned()))
        .collect();
    if actual_results != pinned_results {
        errors.push(format!(
            "the results differ from PINNED_RESULTS in the test; only in the file: {:?}; only in the test: {:?}",
            actual_results.difference(&pinned_results).collect::<Vec<_>>(),
            pinned_results.difference(&actual_results).collect::<Vec<_>>()
        ));
    }
    type Row = (String, String, Option<String>, Option<String>, String);
    let actual_facts: BTreeSet<Row> = fixture
        .setups
        .iter()
        .flat_map(|(id, st)| {
            st.fact_rows.iter().map(move |r| {
                (
                    id.clone(),
                    r.name.clone(),
                    r.service.clone(),
                    r.subject.clone(),
                    r.value.clone(),
                )
            })
        })
        .collect();
    let pinned_facts: BTreeSet<Row> = PINNED_FACTS
        .iter()
        .map(|(a, b, c, d, e)| {
            (
                (*a).to_owned(),
                (*b).to_owned(),
                c.map(str::to_owned),
                d.map(str::to_owned),
                (*e).to_owned(),
            )
        })
        .collect();
    if actual_facts != pinned_facts {
        errors.push(format!(
            "the setups' fact rows differ from PINNED_FACTS in the test; only in the file: {:?}; only in the test: {:?}",
            actual_facts.difference(&pinned_facts).collect::<Vec<_>>(),
            pinned_facts.difference(&actual_facts).collect::<Vec<_>>()
        ));
    }
    for (setup, want) in SETUP_COUNTS {
        let got = result_counts(&fixture.expects, setup);
        if got != want {
            errors.push(format!("{setup}: expected counts {want:?}, got {got:?} (affected, not-affected, possibly-affected)"));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn load() -> Vec<Expect> {
    check(&read(FILE), &corpus(), &lab_versions())
        .unwrap_or_else(|errs| panic!("{FILE} has problems:\n  {}", errs.join("\n  ")))
}

fn count(expects: &[Expect], result: &str) -> usize {
    expects.iter().filter(|e| e.result == result).count()
}

fn result_counts(expects: &[Expect], setup: &str) -> [usize; 3] {
    RESULTS.map(|result| {
        expects
            .iter()
            .filter(|e| e.setup == setup && e.result == result)
            .count()
    })
}

#[derive(Debug, PartialEq, Eq)]
struct Score {
    expected_alerts: usize,
    reported: usize,
    correct: usize,
}

impl Score {
    fn percent(n: usize, d: usize) -> String {
        (n * 100)
            .checked_div(d)
            .map_or_else(|| "n/a".to_owned(), |p| format!("{p}%"))
    }
    fn line(&self) -> String {
        format!(
            "reported {}, correct {}; precision {} ({} of {}), recall {} ({} of {})",
            self.reported,
            self.correct,
            Self::percent(self.correct, self.reported),
            self.correct,
            self.reported,
            Self::percent(self.correct, self.expected_alerts),
            self.correct,
            self.expected_alerts,
        )
    }
}

/// Precision and recall over alerts. The matcher gets only the setup and
/// advisory ids, and answers `Some(result)` to raise an alert (affected or
/// possibly-affected) or `None` to say nothing (its way of saying
/// not-affected). An alert is correct only when its result is exactly the
/// expected one.
fn score(expects: &[Expect], matcher: &dyn Fn(MatchInput<'_>) -> Option<&'static str>) -> Score {
    let mut s = Score {
        expected_alerts: 0,
        reported: 0,
        correct: 0,
    };
    for e in expects {
        let expected = (e.result != "not-affected").then_some(e.result.as_str());
        let got = matcher(MatchInput {
            setup: &e.setup,
            advisory: &e.advisory,
        })
        .filter(|r| *r != "not-affected");
        s.expected_alerts += usize::from(expected.is_some());
        s.reported += usize::from(got.is_some());
        s.correct += usize::from(got.is_some() && got == expected);
    }
    s
}

#[test]
fn expected_matches_cover_every_setup_and_advisory() {
    let expects = load();
    assert_eq!(expects.len(), SETUPS.len() * corpus().entries.len());
    for (setup, want) in SETUP_COUNTS {
        let got = result_counts(&expects, setup);
        eprintln!(
            "{setup}: affected {}, not-affected {}, possibly-affected {}",
            got[0], got[1], got[2]
        );
        assert_eq!(
            got, want,
            "{setup}: affected, not-affected, possibly-affected"
        );
    }
    assert!(
        count(&expects, "affected") > 0,
        "at least one setup must exercise affected"
    );
}

#[test]
fn every_platform_scope_is_understood() {
    let c = corpus();
    let used: BTreeSet<&str> = c
        .entries
        .values()
        .flatten()
        .filter_map(|e| e.platform.as_deref())
        .collect();
    let known: BTreeSet<&str> = PLATFORM_SCOPES.iter().map(|(name, _)| *name).collect();
    assert_eq!(
        used, known,
        "every per-entry database_specific.platform in the corpus needs a rule in PLATFORM_SCOPES"
    );
    assert_eq!(
        scope_applies(PLATFORM_SCOPES[0].0, "synthetic", "64-bit", "tmpfs"),
        Some(true)
    );
    assert_eq!(
        scope_applies(PLATFORM_SCOPES[1].0, "synthetic", "64-bit", "tmpfs"),
        Some(false)
    );
    assert_eq!(
        scope_applies(PLATFORM_SCOPES[1].0, "synthetic", "64-bit", "fat32"),
        Some(true)
    );
    assert_eq!(
        scope_applies(PLATFORM_SCOPES[1].0, "synthetic", "32-bit", "ext4"),
        Some(true)
    );
    assert_eq!(
        scope_applies(PLATFORM_SCOPES[0].0, "lab", "32-bit", "tmpfs"),
        Some(true)
    );
    assert_eq!(
        scope_applies(PLATFORM_SCOPES[1].0, "lab", "64-bit", "tmpfs"),
        Some(true)
    );
}

#[test]
fn platform_and_device_product_pins_are_current() {
    let platforms: BTreeSet<String> = fs::read_dir(root().join("catalog"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().and_then(|suffix| suffix.to_str()) == Some("toml"))
        .filter_map(|path| {
            let entry: Table = fs::read_to_string(&path).unwrap().parse().unwrap();
            (entry.get("kind").and_then(Value::as_str) == Some("platform"))
                .then(|| path.file_stem().unwrap().to_str().unwrap().to_owned())
        })
        .collect();
    assert_eq!(platforms, PLATFORM_PRODUCTS.map(str::to_owned).into());
    let fixture: Table = read(FILE).parse().unwrap();
    let products = fixture["product"].as_array().unwrap();
    for id in DEVICE_PRODUCTS {
        assert!(
            products
                .iter()
                .any(|product| product["id"].as_str() == Some(id))
        );
        assert!(
            !fs::exists(root().join(format!("catalog/{id}.toml"))).unwrap(),
            "revisit DEVICE_PRODUCTS now that {id} is catalogued"
        );
    }
}

// The matcher lives in gd-advisories, which gd-core may not depend on: its
// Judge B score is asserted in `crates/gd-advisories/tests/expected_matches.rs`
// (`judge_b_recall_and_false_alarms`), with this file's line format.

#[test]
fn the_scoring_has_teeth() {
    let expects = load();
    let answers: BTreeMap<(String, String), &'static str> = expects
        .iter()
        .map(|e| {
            let r = RESULTS.iter().copied().find(|r| *r == e.result).unwrap();
            ((e.setup.clone(), e.advisory.clone()), r)
        })
        .collect();
    let oracle = |m: MatchInput<'_>| {
        answers
            .get(&(m.setup.to_owned(), m.advisory.to_owned()))
            .copied()
    };
    let perfect = score(&expects, &oracle);
    assert_eq!(perfect.correct, perfect.reported);
    assert_eq!(perfect.correct, perfect.expected_alerts);
    // The line gd-advisories' Judge B scorer prints for the matcher: the two
    // scorers share this format and must agree (tests/README.md).
    eprintln!("Judge B, the answer key as a matcher: {}", perfect.line());
    assert_eq!(
        perfect.line(),
        "reported 13, correct 13; precision 100% (13 of 13), recall 100% (13 of 13)"
    );
    let nothing = score(&expects, &|_| None);
    assert_eq!(
        nothing,
        Score {
            expected_alerts: 13,
            reported: 0,
            correct: 0
        }
    );
    assert_eq!(
        nothing.line(),
        "reported 0, correct 0; precision n/a (0 of 0), recall 0% (0 of 13)"
    );
    let loud = score(&expects, &|_| Some("affected"));
    assert_eq!(
        (loud.reported, loud.correct),
        (expects.len(), count(&expects, "affected"))
    );
    let hedge = score(&expects, &|_| Some("possibly-affected"));
    assert_eq!(
        (hedge.reported, hedge.correct),
        (expects.len(), count(&expects, "possibly-affected"))
    );
}

/// Which setup the text at byte `at` belongs to: the nearest `[[setup]]` id or
/// `[[expect]]` setup line before it ("" before the first setup).
fn anchor_setup(file: &str, at: usize) -> String {
    let before = &file[..at];
    let a = before.rfind("[[setup]]\nid = \"");
    let b = before.rfind("[[expect]]\nsetup = \"");
    let (pos, skip) = match (a, b) {
        (Some(a), Some(b)) if b > a => (b, "[[expect]]\nsetup = \"".len()),
        (Some(a), _) => (a, "[[setup]]\nid = \"".len()),
        (None, Some(b)) => (b, "[[expect]]\nsetup = \"".len()),
        (None, None) => return String::new(),
    };
    before[pos + skip..].split('"').next().unwrap().to_owned()
}

#[test]
fn an_unknown_chain_name_in_the_corpus_is_refused() {
    let mut c = corpus();
    let cond = c
        .conditions
        .iter_mut()
        .find(|c| c.name == "chain")
        .expect("the corpus has a chain condition");
    cond.any_of.as_mut().unwrap().push("testnet".to_owned());
    let errs = check(&read(FILE), &c, &lab_versions()).expect_err("a typo'd chain was accepted");
    assert!(
        errs.iter().any(|e| e.contains("`testnet`, not one of")),
        "got:\n  {}",
        errs.join("\n  ")
    );
}

/// A missing row must not pass as "unknown": delete the synthetic
/// node_builds_block_templates row and relabel CVE-2025-62861 possibly-affected
/// with condition unknown; both edits together are refused.
#[test]
fn a_missing_row_does_not_pass_as_unknown() {
    let good = read(FILE);
    let row = "[[setup.fact]]\nname = \"node_builds_block_templates\"\nservice = \"bitcoin-core\"\nvalue = \"true\"\nevidence = \"description: ";
    let at = good.find(row).expect("the synthetic row");
    assert_eq!(anchor_setup(&good, at), "lab-old-synthetic");
    let end = at + good[at..].find("\n\n").unwrap() + 2;
    let mut bad = format!("{}{}", &good[..at], &good[end..]);
    let pair = "advisory = \"CVE-2025-62861\"\nresult = \"affected\"\nversion = \"in-range\"\ncondition = \"met\"";
    assert!(bad.contains(pair));
    bad = bad.replacen(
        pair,
        "advisory = \"CVE-2025-62861\"\nresult = \"possibly-affected\"\nquestion = \"Q?\"\nversion = \"in-range\"\ncondition = \"unknown\"",
        1,
    );
    let errs = check(&bad, &corpus(), &lab_versions()).expect_err("accepted");
    assert!(
        errs.iter()
            .any(|e| e.contains("a missing row is not unknown")),
        "got:\n  {}",
        errs.join("\n  ")
    );
}

/// The corpus-side pins: the withheld list follows the corpus marks, and the
/// DNS advisory keeps a required chain condition that excludes regtest.
#[test]
fn corpus_marks_and_the_dns_chain_condition_are_pinned() {
    let mut c = corpus();
    c.withheld.clear();
    let errs = check(&read(FILE), &c, &lab_versions()).expect_err("accepted");
    assert!(
        errs.iter()
            .any(|e| e.contains("details_withheld_by_vendor"))
    );

    let mut c = corpus();
    for r in c.required.get_mut(DNS_ADVISORY).unwrap() {
        if let Some(any) = r.any_of.as_mut() {
            any.push("regtest".to_owned());
        }
    }
    let errs = check(&read(FILE), &c, &lab_versions()).expect_err("accepted");
    assert!(errs.iter().any(|e| e.contains("excludes regtest")));

    let mut c = corpus();
    c.required
        .get_mut(DNS_ADVISORY)
        .unwrap()
        .retain(|r| r.name != "chain");
    let errs = check(&read(FILE), &c, &lab_versions()).expect_err("accepted");
    assert!(errs.iter().any(|e| e.contains("excludes regtest")));
}

#[test]
fn every_broken_file_is_refused() {
    let good = read(FILE);
    let c = corpus();
    let lab = lab_versions();
    let first = "advisory = \"CVE-2024-35202\"\nresult = \"not-affected\"";
    let cases: &[(&str, &str, &str, &str, &str)] = &[
        (
            "unknown result",
            "lab-old-synthetic",
            first,
            "advisory = \"CVE-2024-35202\"\nresult = \"safe\"",
            "is not one of",
        ),
        (
            "result disagrees with the calls",
            "lab-old-synthetic",
            first,
            "advisory = \"CVE-2024-35202\"\nresult = \"affected\"",
            "give not-affected",
        ),
        (
            "unknown advisory",
            "lab-old-synthetic",
            "advisory = \"CVE-2024-35202\"",
            "advisory = \"CVE-2099-0001\"",
            "not in advisories/corpus",
        ),
        (
            "duplicate pair",
            "lab-old-synthetic",
            "advisory = \"CVE-2024-38359\"",
            "advisory = \"CVE-2024-35202\"",
            "each pair once",
        ),
        (
            "missing pair",
            "lab-old-synthetic",
            "advisory = \"CVE-2024-38359\"",
            "advisory = \"CVE-2024-38359x\"",
            "no expectation for advisory CVE-2024-38359",
        ),
        (
            "unlisted setup",
            "lab-old-synthetic",
            "setup = \"lab-old-synthetic\"\nadvisory = \"CVE-2024-35202\"",
            "setup = \"lab-other\"\nadvisory = \"CVE-2024-35202\"",
            "setup is not listed",
        ),
        (
            "possibly without a question",
            "lab-old-synthetic",
            "question = \"Which xz-utils",
            "#question = \"Which xz-utils",
            "needs the question",
        ),
        (
            "question without a question mark",
            "lab-old-synthetic",
            "services run?\"",
            "services run\"",
            "must end with `?`",
        ),
        (
            "question on a not-affected pair",
            "lab-old-synthetic",
            first,
            "question = \"Why?\"\nadvisory = \"CVE-2024-35202\"\nresult = \"not-affected\"",
            "only possibly-affected",
        ),
        (
            "empty reason",
            "lab-old-synthetic",
            "reason = \"Bitcoin Core 28.1 is not below the fix 25.0 (range 0 to fixed 25.0).\"",
            "reason = \"\"",
            "`reason` must be one line",
        ),
        (
            "reason with a control character",
            "lab-old-synthetic",
            "fix 25.0 (range",
            "fix 25.0\\u001b(range",
            "`reason` must be one line",
        ),
        (
            "review other than max",
            "lab-old-synthetic",
            "\nreview = \"max\"",
            "\nreview = \"someone\"",
            "must be \"max\"",
        ),
        (
            "unknown key",
            "lab-old-synthetic",
            first,
            "severity = \"high\"\nadvisory = \"CVE-2024-35202\"\nresult = \"not-affected\"",
            "unknown key `severity`",
        ),
        (
            "a version that isn't the lab's",
            "lab-regtest",
            "version = \"32.1\"",
            "version = \"32.0\"",
            "differ from the lab's pinned images",
        ),
        (
            "a service the lab doesn't run",
            "lab-regtest",
            "id = \"strfry\"\nversion",
            "id = \"tapd\"\nversion",
            "differ from the lab's pinned images",
        ),
        (
            "absent product with condition met",
            "lab-old-synthetic",
            "version = \"not-applicable\"\ncondition = \"not-met\"",
            "version = \"not-applicable\"\ncondition = \"met\"",
            "leaves its service condition not-met",
        ),
        (
            "wrong format",
            "",
            "format = 1",
            "format = 2",
            "`format` must be 1",
        ),
        (
            "a version call with no matching package",
            "",
            "packages = [\"Go github.com/lightningnetwork/lnd\"]",
            "packages = [\"Go example.org/other\"]",
            "needs an affected package that maps",
        ),
        (
            "not-applicable for a product that is there",
            "lab-old-synthetic",
            "advisory = \"CVE-2024-38359\"\nresult = \"not-affected\"\nversion = \"out-of-range\"\ncondition = \"met\"",
            "advisory = \"CVE-2024-38359\"\nresult = \"not-affected\"\nversion = \"not-applicable\"\ncondition = \"not-met\"",
            "not-applicable is wrong",
        ),
        (
            "a condition service with no product",
            "",
            "aliases = [\"cashu-nutshell-mint\"]",
            "aliases = []",
            "`cashu-nutshell-mint` in the corpus is not a known product",
        ),
        (
            "a synthetic setup not labelled",
            "lab-old-synthetic",
            "description = \"SYNTHETIC, not",
            "description = \"Old, not",
            "must start with SYNTHETIC",
        ),
        (
            "package versions without their evidence",
            "lab-regtest",
            "packages_from = \"2026-11-16:",
            "#packages_from = \"2026-11-16:",
            "need `packages_from`",
        ),
        (
            "an unknown arch",
            "lab-old-synthetic",
            "arch = \"64-bit\"",
            "arch = \"arm\"",
            "is not one of",
        ),
        (
            "an unknown fact key",
            "lab-old-synthetic",
            "[[setup.fact]]\nname = \"p2p_inbound_or_outbound_peers\"",
            "[[setup.fact]]\nseverity = \"high\"\nname = \"p2p_inbound_or_outbound_peers\"",
            "unknown key `severity`",
        ),
        (
            "an unknown fact name",
            "lab-old-synthetic",
            "name = \"node_builds_block_templates\"",
            "name = \"node_builds_blocks\"",
            "is not a condition name used in advisories/corpus",
        ),
        (
            "a fact service not in the setup",
            "lab-old-synthetic",
            "service = \"lnd\"\nsubject = \"nobootstrap\"",
            "service = \"strfry\"\nsubject = \"nobootstrap\"",
            "is not a service in this setup",
        ),
        (
            "a bad fact value",
            "lab-old-synthetic",
            "name = \"p2p_inbound_or_outbound_peers\"\nservice = \"bitcoin-core\"\nvalue = \"false\"",
            "name = \"p2p_inbound_or_outbound_peers\"\nservice = \"bitcoin-core\"\nvalue = \"maybe\"",
            "value `maybe` is not one of",
        ),
        (
            "a subject on a fact without an argument",
            "lab-old-synthetic",
            "name = \"p2p_inbound_or_outbound_peers\"\nservice",
            "name = \"p2p_inbound_or_outbound_peers\"\nsubject = \"x\"\nservice",
            "only a fact with an argument has a `subject`",
        ),
        (
            "fact evidence naming a local path",
            "lab-old-synthetic",
            "evidence = \"description: ",
            "evidence = \"/srv/lab: ",
            "evidence names a local path",
        ),
        (
            "a required condition with no fact",
            "lab-old-synthetic",
            "name = \"node_builds_block_templates\"",
            "name = \"accepts_inbound_p2p\"",
            "required condition node_builds_block_templates",
        ),
        (
            "a required condition with no fact in the lab",
            "lab-regtest",
            "name = \"option_disabled\"\nservice = \"lnd\"\nsubject = \"nobootstrap\"\nvalue = \"true\"\nevidence = \"lab/compose.yml",
            "name = \"option_disabled\"\nservice = \"lnd\"\nsubject = \"other\"\nvalue = \"true\"\nevidence = \"lab/compose.yml",
            "required condition option_disabled",
        ),
        (
            "a setup on a chain with an unknown name",
            "lab-old-synthetic",
            "chain = \"regtest\"",
            "chain = \"mainnet\"",
            "chain `mainnet` is not one of",
        ),
        (
            "a condition label that contradicts the chain (not-met chain, met label)",
            "lab-old-synthetic",
            "result = \"not-affected\"\nversion = \"in-range\"\ncondition = \"not-met\"\nreason = \"LND 0.18.4-beta is below the fix 0.20.2-beta",
            "result = \"affected\"\nversion = \"in-range\"\ncondition = \"met\"\nreason = \"LND 0.18.4-beta is below the fix 0.20.2-beta",
            "but the setup's facts say not-met",
        ),
        (
            "a condition label that contradicts the chain in the lab",
            "lab-regtest",
            "result = \"not-affected\"\nversion = \"out-of-range\"\ncondition = \"not-met\"\nreason = \"LND 0.21.6-beta is in neither",
            "result = \"not-affected\"\nversion = \"out-of-range\"\ncondition = \"met\"\nreason = \"LND 0.21.6-beta is in neither",
            "but the setup's facts say not-met",
        ),
        (
            "an unknown fact with a met label",
            "lab-old-synthetic",
            "name = \"node_builds_block_templates\"\nservice = \"bitcoin-core\"\nvalue = \"true\"",
            "name = \"node_builds_block_templates\"\nservice = \"bitcoin-core\"\nvalue = \"unknown\"",
            "but the setup's facts say unknown",
        ),
        (
            "an unknown fact with a not-met label",
            "lab-old-synthetic",
            "name = \"p2p_inbound_or_outbound_peers\"\nservice = \"bitcoin-core\"\nvalue = \"false\"",
            "name = \"p2p_inbound_or_outbound_peers\"\nservice = \"bitcoin-core\"\nvalue = \"unknown\"",
            "but the setup's facts say unknown",
        ),
        (
            "the nobootstrap row moved to another service",
            "lab-old-synthetic",
            "service = \"lnd\"\nsubject = \"nobootstrap\"",
            "service = \"bitcoin-core\"\nsubject = \"nobootstrap\"",
            "is not a service any advisory condition names for this fact",
        ),
        (
            "a tapd option row that claims a service",
            "lab-old-synthetic",
            "name = \"option_enabled\"\nsubject",
            "name = \"option_enabled\"\nservice = \"lnd\"\nsubject",
            "is not a service any advisory condition names for this fact",
        ),
        (
            "a row for an absent service with value true",
            "lab-regtest",
            "# Expectations for lab-old-synthetic.",
            "[[setup.fact]]\nname = \"backend_in_use\"\nsubject = \"lnd\"\nvalue = \"true\"\nevidence = \"Proposed answer\"\n\n# Expectations for lab-old-synthetic.",
            "with no `service` the value must be false",
        ),
        (
            "two rows for the same fact that conflict",
            "lab-old-synthetic",
            "name = \"node_builds_block_templates\"\nservice = \"bitcoin-core\"\nvalue = \"true\"",
            "name = \"p2p_inbound_or_outbound_peers\"\nservice = \"bitcoin-core\"\nvalue = \"true\"",
            "conflicting service or value",
        ),
        (
            "a row for the chain",
            "lab-old-synthetic",
            "name = \"node_builds_block_templates\"",
            "name = \"chain\"",
            "already carry this",
        ),
        (
            "the withheld-conditions pair marked not-affected",
            "lab-old-synthetic",
            "result = \"possibly-affected\"\nversion = \"in-range\"\ncondition = \"unknown\"\nreason = \"Core Lightning 25.09",
            "result = \"not-affected\"\nversion = \"in-range\"\ncondition = \"not-met\"\nreason = \"Core Lightning 25.09",
            "the vendor withheld this advisory's conditions",
        ),
        (
            "a review mark added without editing the list",
            "lab-old-synthetic",
            "reason = \"Bitcoin Core 28.1 is not below the fix 25.0 (range 0 to fixed 25.0).\"",
            "reason = \"Bitcoin Core 28.1 is not below the fix 25.0 (range 0 to fixed 25.0).\"\nreview = \"max\"",
            "REVIEW_PAIRS in the test says",
        ),
        (
            "evidence with a home path",
            "lab-old-synthetic",
            "evidence = \"description: ",
            "evidence = \"~/ lab: ",
            "evidence names a local path",
        ),
        (
            "evidence with an environment path",
            "lab-old-synthetic",
            "evidence = \"description: ",
            "evidence = \"$HOME/lab: ",
            "evidence names a local path",
        ),
        (
            "evidence with a drive path",
            "lab-old-synthetic",
            "evidence = \"description: ",
            "evidence = \"C:\\\\lab: ",
            "evidence names a local path",
        ),
        (
            "evidence with an absolute path in the middle",
            "lab-old-synthetic",
            "evidence = \"description: ",
            "evidence = \"description see /srv/lab for ",
            "evidence names a local path",
        ),
        (
            "empty evidence",
            "lab-regtest",
            "evidence = \"lab/compose.yml: the lnd command line",
            "evidence = \"\"\nignored = \"lab/compose.yml: the lnd command line",
            "`evidence` must be one line",
        ),
        (
            "the withheld pair marked not-met with an unknown version",
            "lab-old-synthetic",
            "result = \"possibly-affected\"\nversion = \"in-range\"\ncondition = \"unknown\"\nreason = \"Core Lightning 25.09",
            "result = \"not-affected\"\nversion = \"unknown\"\ncondition = \"not-met\"\nreason = \"Core Lightning 25.09",
            "the vendor withheld this advisory's conditions",
        ),
        (
            "a product's package removed",
            "",
            "packages = [\"GIT https://github.com/Coldcard/firmware\"]",
            "packages = []",
            "belongs to no [[product]]",
        ),
        (
            "a pinned fact value flipped",
            "lab-old-synthetic",
            "subject = \"nobootstrap\"\nvalue = \"true\"",
            "subject = \"nobootstrap\"\nvalue = \"false\"",
            "differ from PINNED_FACTS",
        ),
        (
            "a pair's result changed, alert total kept",
            "lab-old-synthetic",
            "advisory = \"CVE-2024-52911\"\nresult = \"affected\"\nversion = \"in-range\"\ncondition = \"met\"",
            "advisory = \"CVE-2024-52911\"\nresult = \"possibly-affected\"\nquestion = \"Q?\"\nversion = \"unknown\"\ncondition = \"met\"",
            "differ from PINNED_RESULTS",
        ),
        (
            "a package_installed row in a setup that records packages",
            "lab-regtest",
            "name = \"p2p_inbound_or_outbound_peers\"\nservice = \"bitcoin-core\"\nvalue = \"false\"\nevidence = \"lab/compose.yml",
            "name = \"package_installed\"\nsubject = \"xz-utils\"\nservice = \"bitcoin-core\"\nvalue = \"false\"\nevidence = \"lab/compose.yml",
            "would override them",
        ),
        (
            "evidence with a file address",
            "lab-old-synthetic",
            "evidence = \"description: ",
            "evidence = \"file:///srv/lab: ",
            "evidence names a local path",
        ),
        (
            "evidence with a UNC path",
            "lab-old-synthetic",
            "evidence = \"description: ",
            "evidence = \"\\\\\\\\srv\\\\lab: ",
            "evidence names a local path",
        ),
        (
            "evidence with an absolute path after a comma",
            "lab-old-synthetic",
            "evidence = \"description: ",
            "evidence = \"description, /srv/lab: ",
            "evidence names a local path",
        ),
        (
            "package evidence naming a local path",
            "lab-regtest",
            "evidence = \"Debian 12 image: liblzma.so.5.4.1; dpkg liblzma5",
            "evidence = \"/srv/img: liblzma.so.5.4.1; dpkg liblzma5",
            "package evidence names a local path",
        ),
    ];
    for &(name, owner, from, to, want) in cases {
        let at = good
            .find(from)
            .unwrap_or_else(|| panic!("{name}: anchor `{from}` not found"));
        assert_eq!(
            anchor_setup(&good, at),
            owner,
            "{name}: the anchor lands in the wrong setup"
        );
        let bad = good.replacen(from, to, 1);
        match check(&bad, &c, &lab) {
            Ok(_) => panic!("{name}: the broken file was accepted"),
            Err(errs) => assert!(
                errs.iter().any(|e| e.contains(want)),
                "{name}: expected a problem containing `{want}`, got:\n  {}",
                errs.join("\n  ")
            ),
        }
    }
    let block = expect_block(&good, "lab-regtest", "CVE-2026-117346");
    let mut bad = good.clone();
    bad.replace_range(
        block.clone(),
        &good[block].replacen("review = \"max\"\n", "", 1),
    );
    assert_refused(&bad, &c, &lab, "REVIEW_PAIRS in the test says");

    let bad = edit_interceptor(&good, "lab-old-synthetic", "true");
    assert_refused(
        &bad,
        &c,
        &lab,
        "condition is not-met but the setup's facts say met",
    );

    for (advisory, version, condition, want) in [
        (
            "CVE-2024-3094",
            "out-of-range",
            "met",
            "container package rows alone",
        ),
        (
            "CVE-2024-3094",
            "not-applicable",
            "not-met",
            "container package rows alone",
        ),
        (
            "CVE-2024-49379",
            "not-applicable",
            "not-met",
            "recorded setup does not examine the host platform",
        ),
        (
            "CVE-2026-117346",
            "out-of-range",
            "met",
            "recorded Core release equals a range boundary",
        ),
        (
            "CVE-2026-117349",
            "out-of-range",
            "met",
            "recorded Core release equals a range boundary",
        ),
        (
            "CVE-2026-117349",
            "in-range",
            "met",
            "recorded Core release equals a range boundary",
        ),
        (
            "x_coinkite-2026-07-coldcard-weak-seed-entropy",
            "not-applicable",
            "not-met",
            "recorded setup does not examine hardware devices",
        ),
    ] {
        let bad = edit_expect(&good, "lab-regtest", advisory, version, condition);
        assert_refused(&bad, &c, &lab, want);
    }

    // Core 32.0 is an introduced boundary in this advisory, rather than a fix.
    let release = "id = \"bitcoin-core\"\nversion = \"32.1\"";
    let introduced = good.replacen(release, "id = \"bitcoin-core\"\nversion = \"32.0\"", 1);
    let mut introduced_lab = lab.clone();
    introduced_lab.insert("bitcoin-core".to_owned(), "32.0".to_owned());
    let bad = edit_expect(
        &introduced,
        "lab-regtest",
        "CVE-2026-117349",
        "in-range",
        "met",
    );
    assert_refused(
        &bad,
        &c,
        &introduced_lab,
        "expect lab-regtest x CVE-2026-117349: recorded Core release equals a range boundary",
    );

    // With only the word-size-scoped entry left, image arch still cannot rule it out.
    let mut scoped = corpus();
    scoped
        .entries
        .get_mut("CVE-2026-117346")
        .unwrap()
        .retain(|entry| entry.platform.as_deref() == Some(PLATFORM_SCOPES[1].0));
    let bad = edit_expect(
        &good,
        "lab-regtest",
        "CVE-2026-117346",
        "not-applicable",
        "not-met",
    );
    assert_refused(&bad, &scoped, &lab, "not-applicable is wrong");
}

fn assert_refused(file: &str, c: &Corpus, lab: &BTreeMap<String, String>, want: &str) {
    let errors = check(file, c, lab)
        .err()
        .unwrap_or_else(|| panic!("the broken file was accepted, expected `{want}`"));
    assert!(
        errors.iter().any(|e| e.contains(want)),
        "expected a problem containing `{want}`, got:\n  {}",
        errors.join("\n  ")
    );
}

fn edit_interceptor(file: &str, setup: &str, value: &str) -> String {
    let subject = ANY_CLIENT_SUBJECTS[0];
    let anchor = format!("subject = \"{subject}\"\nvalue = \"false\"");
    let (start, matched) = file
        .match_indices(&anchor)
        .find(|(start, _)| anchor_setup(file, *start) == setup)
        .unwrap_or_else(|| panic!("missing interceptor row for {setup}"));
    let mut edited = file.to_owned();
    edited.replace_range(
        start..start + matched.len(),
        &format!("subject = \"{subject}\"\nvalue = \"{value}\""),
    );
    edited
}

#[test]
fn accepted_edits_pass() {
    let file = read(FILE);
    let c = corpus();
    let lab = lab_versions();
    let control = check_structure(&file, &c, &lab).unwrap();
    check_pins(&control).unwrap();

    for (setup, version, true_result, unknown_result) in [
        (
            "lab-old-synthetic",
            "in-range",
            "affected",
            "possibly-affected",
        ),
        (
            "lab-regtest",
            "out-of-range",
            "not-affected",
            "not-affected",
        ),
    ] {
        for (value, condition, result) in [
            ("true", "met", true_result),
            ("unknown", "unknown", unknown_result),
        ] {
            let edited = edit_interceptor(&file, setup, value);
            let edited = edit_expect(&edited, setup, TAPD_ADVISORY, version, condition);
            let checked = check_structure(&edited, &c, &lab)
                .unwrap_or_else(|errors| panic!("{setup} with interceptor {value}: {errors:?}"));
            let pair = checked
                .expects
                .iter()
                .find(|pair| pair.setup == setup && pair.advisory == TAPD_ADVISORY)
                .unwrap();
            assert_eq!(pair.result, result);
            let errors = check_pins(&checked).expect_err("the edited fact passed its pin");
            assert!(
                errors.iter().any(|error| error.contains("PINNED_FACTS")),
                "{errors:?}"
            );
        }
    }
}

#[test]
fn find_row_uses_the_setup_scope_when_tapd_runs() {
    let c = corpus();
    let mut fixture = check_structure(&read(FILE), &c, &lab_versions()).unwrap();
    let mut setup = fixture.setups.remove("lab-old-synthetic").unwrap();
    setup.services.insert("tapd".to_owned(), "0.5.1".to_owned());
    let subject = ANY_CLIENT_SUBJECTS[0];
    setup
        .fact_rows
        .iter_mut()
        .find(|row| row.subject.as_deref() == Some(subject))
        .unwrap()
        .value = "unknown".to_owned();
    let condition = c.required[TAPD_ADVISORY]
        .iter()
        .find(|req| req.subject.as_deref() == Some(subject))
        .unwrap();
    let aliases = BTreeMap::from([("tapd".to_owned(), "tapd".to_owned())]);
    let row = find_row(condition, &setup, &aliases).unwrap();
    assert_eq!(row.service, None);
    assert_eq!(row.value, "unknown");
}

/// Return the one expectation block with both identifying lines.
fn expect_block(file: &str, setup: &str, advisory: &str) -> Range<usize> {
    let setup_line = format!("setup = \"{setup}\"");
    let advisory_line = format!("advisory = \"{advisory}\"");
    let mut starts = file
        .match_indices("\n[[expect]]\n")
        .map(|(start, _)| start + 1)
        .peekable();
    let mut found = None;
    while let Some(start) = starts.next() {
        let end = starts.peek().copied().unwrap_or(file.len());
        let block = &file[start..end];
        if block.lines().any(|line| line == setup_line)
            && block.lines().any(|line| line == advisory_line)
        {
            assert!(
                found.replace(start..end).is_none(),
                "duplicate pair {setup} x {advisory}"
            );
        }
    }
    found.unwrap_or_else(|| panic!("missing pair {setup} x {advisory}"))
}

#[test]
fn expect_block_finds_each_review_pair_once() {
    let file = read(FILE);
    for (setup, advisory) in REVIEW_PAIRS {
        let block = &file[expect_block(&file, setup, advisory)];
        assert_eq!(
            block
                .lines()
                .filter(|line| *line == "review = \"max\"")
                .count(),
            1
        );
    }
}

fn edit_expect(file: &str, setup: &str, advisory: &str, version: &str, condition: &str) -> String {
    let block = expect_block(file, setup, advisory);
    let result = implied(version, condition);
    let before = &file[block.clone()];
    let mut after = String::new();
    for chunk in before.split_inclusive('\n') {
        if chunk.starts_with("result = ") {
            after.push_str(&format!("result = \"{result}\"\n"));
            if result == "possibly-affected" {
                after.push_str("question = \"What would settle this finding?\"\n");
            }
        } else if chunk.starts_with("version = ") {
            after.push_str(&format!("version = \"{version}\"\n"));
        } else if chunk.starts_with("condition = ") {
            after.push_str(&format!("condition = \"{condition}\"\n"));
        } else if !chunk.starts_with("question = ") {
            after.push_str(chunk);
        }
    }
    let mut edited = file.to_owned();
    edited.replace_range(block, &after);
    edited
}
