//! The Judge B fixture as facts (design R7, section 4.5; M8a, section 5.4),
//! and the helpers the scope and verdict judges share: blurs, drops, corpus
//! copies, the variant setups and the condition variants.
//!
//! Judge B facts come only from the `[[setup]]` tables of `fixtures/expected-matches.toml`
//! (their `[[setup.fact]]` rows included). The live-shaped setups use the two
//! recorded labs. Only assertions read the `[[expect]]` rows.

// Test-only module: each test binary uses a subset, and a panic here is a failed check.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use gd_advisories::{
    Intake, NewRecord, PackageKey, PairVerdict, PairVersion, Product, ProductKind, Products,
    Record, SchemeChoice, Setup, canonical_package, condition_setting, corpus, pair_version,
    setting_key, verdicts,
};
use gd_core::{
    Arch, Backend, CallId, CatalogId, Chain, Claim, Coverage, Evidence, Fact, FsKind, InstanceName,
    InstanceRef, Method, Observed, OutsideText, PlainVersion, Presence, Proto, Reach, RunsAs, Scan,
    SensorId, ServiceState, SettingValue, SetupId, Source as FactSource, Subject,
    Timestamp as FactTime, Unknown, UnknownReason as FactUnknown, setup_view,
};
use serde_json::Value;

/// The time every fixture fact carries.
pub const AT: FactTime = FactTime(1_763_337_600);

pub const OLD: &str = "lab-old-synthetic";
pub const REGTEST: &str = "lab-regtest";
pub const LS_REGTEST: &str = "ls-regtest";
pub const LS_OLD: &str = "ls-old";
pub const LS_SHARED: &str = "ls-old-shared-port";

// The 23 advisories, by id.
pub const XZ: &str = "CVE-2024-3094";
pub const C35202: &str = "CVE-2024-35202";
pub const C38359: &str = "CVE-2024-38359";
pub const UMBREL: &str = "CVE-2024-49379";
pub const C52911: &str = "CVE-2024-52911";
pub const C52922: &str = "CVE-2024-52922";
pub const C46598: &str = "CVE-2025-46598";
pub const C62859: &str = "CVE-2025-62859";
pub const C62861: &str = "CVE-2025-62861";
pub const C117346: &str = "CVE-2026-117346";
pub const C117349: &str = "CVE-2026-117349";
pub const BTCPAY_CVE: &str = "CVE-2026-119757";
pub const RTL: &str = "GHSA-wj92-jhwh-85j5";
pub const PYSEC: &str = "PYSEC-2025-89";
pub const ALBY: &str = "x_alby-hub-2026-09-internet-exposed-takeover";
pub const BTCPAY: &str = "x_btcpay-2026-v2.4.7-85-security-findings";
pub const CLN: &str = "x_cln-2026-v26.06.8-unspecified-vulnerabilities";
pub const COLDCARD: &str = "x_coinkite-2026-07-coldcard-weak-seed-entropy";
pub const FEDIMINT: &str = "x_fedimint-2026-v0.11.2-security-fixes";
pub const BRONTIDE: &str = "x_lightning-labs-2026-lnd-brontide-write-allocation-oom";
pub const DNS: &str = "x_lightning-labs-2026-lnd-dns-bootstrap-type-assertion-panic";
pub const GOSSIP: &str = "x_lightning-labs-2026-lnd-gossip-validation-barrier-stall";
pub const TAPD: &str = "x_lightning-labs-2026-lnd-tapd-cancelled-htlc-marked-settled";

/// The four advisories that name LND alone, and the five that name it.
pub const LND_ONLY: [&str; 4] = [C38359, BRONTIDE, DNS, GOSSIP];
pub const LND_ALL: [&str; 5] = [C38359, BRONTIDE, DNS, GOSSIP, TAPD];
/// The eight Bitcoin Core advisories, and the seven without a platform scope.
pub const CORE: [&str; 8] = [
    C35202, C52911, C52922, C46598, C62859, C62861, C117346, C117349,
];
pub const CORE_UNSCOPED: [&str; 7] = [C35202, C52911, C52922, C46598, C62859, C62861, C117349];

pub const IN: &str = "in-range";
pub const OUT: &str = "out-of-range";
pub const UNKNOWN: &str = "unknown";
pub const NA: &str = "not-applicable";

pub fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

// ------------------------------------------------------------ ids and sources

pub fn cid(s: &str) -> CatalogId {
    CatalogId::parse(s).unwrap()
}

pub fn inst(catalog: &str, name: &str) -> InstanceRef {
    InstanceRef {
        catalog: cid(catalog),
        instance: InstanceName::parse(name).unwrap(),
    }
}

pub fn svc(catalog: &str) -> Subject {
    Subject::Service(inst(catalog, ""))
}

pub fn setup_id(s: &str) -> SetupId {
    SetupId::parse(s).unwrap()
}

pub fn v(s: &str) -> PlainVersion {
    PlainVersion::parse(s).unwrap()
}

pub fn unknown<T>(r: FactUnknown) -> Observed<T> {
    Observed::Unknown(Unknown::new(r))
}

pub fn src(sensor: SensorId, backend: Backend) -> FactSource {
    FactSource { sensor, backend }
}

pub fn fixture_src(setup: &str) -> FactSource {
    src(
        SensorId::Fixture,
        Backend::Fixture {
            setup: setup_id(setup),
        },
    )
}

pub fn lab_src(setup: &str) -> FactSource {
    src(
        SensorId::LabManifest,
        Backend::Recorded {
            setup: setup_id(setup),
        },
    )
}

pub fn hand_src(setup: &str) -> FactSource {
    src(
        SensorId::Fixture,
        Backend::Recorded {
            setup: setup_id(setup),
        },
    )
}

pub fn fake(sensor: SensorId) -> FactSource {
    src(sensor, Backend::Fake)
}

pub fn fact(subject: Subject, claim: Claim, source: FactSource) -> Fact {
    Fact::new(subject, claim, source, AT, vec![]).expect("a fixture fact")
}

pub fn container(id: &str) -> RunsAs {
    RunsAs::Container {
        name: OutsideText::new(id),
        image: OutsideText::new("fixture"),
        digest: None,
    }
}

pub fn search(text: &str) -> Evidence {
    Evidence::new(CallId::parse("fixture-product-list").unwrap(), text)
}

pub fn service_claim(
    id: &str,
    state: Observed<ServiceState>,
    version: Observed<PlainVersion>,
    method: Method,
) -> Claim {
    Claim::Service {
        state,
        version,
        runs_as: container(id),
        method,
    }
}

/// A running service at `version`.
pub fn running(id: &str, version: &str, method: Method) -> Claim {
    service_claim(
        id,
        Observed::Seen(ServiceState::Running),
        Observed::Seen(v(version)),
        method,
    )
}

/// A complete search that did not find the service.
pub fn not_found(id: &str, why: &str, method: Method) -> Claim {
    service_claim(
        id,
        ServiceState::not_found(Coverage::Complete, search(why)),
        unknown(FactUnknown::NotChecked),
        method,
    )
}

pub const SYNTHETIC_ABSENT: &str = "the setup lists every product it runs";
pub const RECORDED_ABSENT: &str = "no declared service of this lab is an instance of this product";

pub fn package_claim(product: &str, version: &str, evidence: &str) -> Claim {
    let (presence, version) = if version == "none" {
        (
            Presence::absent(
                Coverage::Complete,
                Evidence::new(CallId::parse("fixture-package-list").unwrap(), evidence),
            ),
            unknown(FactUnknown::NotChecked),
        )
    } else {
        (
            Observed::Seen(Presence::Present),
            Observed::Seen(v(version)),
        )
    };
    Claim::Package {
        product: cid(product),
        presence,
        version,
    }
}

pub fn host(arch: Observed<Arch>) -> Claim {
    Claim::Host {
        os: OutsideText::new("fixture"),
        os_version: unknown(FactUnknown::NotChecked),
        kernel: unknown(FactUnknown::NotChecked),
        arch,
    }
}

pub fn unrecognized(candidates: &[&str]) -> Claim {
    Claim::Unrecognized {
        runs_as: container("unknown"),
        candidates: candidates.iter().map(|c| cid(c)).collect(),
        version_label: None,
        source_label: None,
    }
}

// ------------------------------------------------------------ the fixture

/// The TOML error's Debug output includes the input, even service replies.
pub fn fixture_table(text: &str) -> toml::Table {
    toml::from_str(text).unwrap_or_else(|_| panic!("invalid fixture TOML"))
}

/// Only the lab recorder's known format can supply observations or absences.
pub fn recorded_manifest(text: &str) -> toml::Table {
    let lab = fixture_table(text);
    assert!(
        lab.get("format").and_then(toml::Value::as_integer) == Some(1),
        "unsupported lab manifest format"
    );
    assert!(
        s(&lab, "recorder") == "lab/up.sh format 1",
        "unexpected recorder"
    );
    assert!(s(&lab, "source") == "lab", "unexpected recording source");
    assert!(s(&lab, "chain") == "regtest", "expected regtest");
    lab
}

/// The answer key, read once per test binary.
pub fn judge_b_doc() -> toml::Table {
    static DOC: OnceLock<toml::Table> = OnceLock::new();
    DOC.get_or_init(|| {
        let text = std::fs::read_to_string(repo().join("fixtures/expected-matches.toml")).unwrap();
        fixture_table(&text)
    })
    .clone()
}

/// The reviewed catalog's products, loaded once per test binary.
pub fn reviewed_products() -> Products {
    static PRODUCTS: OnceLock<Products> = OnceLock::new();
    PRODUCTS
        .get_or_init(|| Products::reviewed().expect("catalog"))
        .clone()
}

fn s<'a>(t: &'a toml::Table, k: &str) -> &'a str {
    t.get(k)
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("missing {k}"))
}

fn tables<'a>(t: &'a toml::Table, k: &str) -> Vec<&'a toml::Table> {
    t.get(k)
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_table()).collect())
        .unwrap_or_default()
}

/// The two Judge B products with no catalog entry, and every catalog product.
pub fn judge_b_products() -> Products {
    static PRODUCTS: OnceLock<Products> = OnceLock::new();
    PRODUCTS
        .get_or_init(|| {
            let mut rows = reviewed_products().__test_only_into_vec();
            rows.extend(local_products());
            Products::__test_only_new(rows).expect("judge b products")
        })
        .clone()
}

pub fn key(item: &str) -> PackageKey {
    let (eco, name) = item.split_once(' ').unwrap();
    canonical_package(eco, name).unwrap()
}

/// The catalog test's `UNCATALOGUED`: Coldcard and xz-utils.
pub fn local_products() -> Vec<Product> {
    vec![
        Product {
            id: cid("coldcard"),
            name: "Coldcard".into(),
            kind: ProductKind::Device,
            aliases: vec![],
            scheme: SchemeChoice::NotImplemented("coldcard"),
            packages: vec![key("GIT https://github.com/Coldcard/firmware")],
            ports: vec![],
            fork_of: None,
            bundles: vec![],
        },
        Product {
            id: cid("xz-utils"),
            name: "xz-utils".into(),
            kind: ProductKind::Package,
            aliases: vec!["liblzma".into()],
            scheme: SchemeChoice::GoTag,
            packages: vec![key("GIT https://github.com/tukaani-project/xz")],
            ports: vec![],
            fork_of: None,
            bundles: vec![],
        },
    ]
}

/// A test-local fork of Bitcoin Core (variant H), with no order and no package.
pub fn knots_product() -> Product {
    Product {
        id: cid("knots-test"),
        name: "Bitcoin Knots (test)".into(),
        kind: ProductKind::Service,
        aliases: vec![],
        scheme: SchemeChoice::NotImplemented("knots"),
        packages: vec![],
        ports: vec![],
        fork_of: Some(cid("bitcoin-core")),
        bundles: vec![],
    }
}

pub fn products_with(extra: Vec<Product>) -> Products {
    let mut rows = judge_b_products().__test_only_into_vec();
    rows.extend(extra);
    Products::__test_only_new(rows).unwrap()
}

/// How a setup table is read: as written, or a recorded table read as if it
/// said `source = "synthetic"` (variant D5).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Reading {
    AsWritten,
    Synthetic,
}

/// The setup table with this id.
pub fn setup_table<'a>(doc: &'a toml::Table, id: &str) -> &'a toml::Table {
    tables(doc, "setup")
        .into_iter()
        .find(|t| s(t, "id") == id)
        .unwrap_or_else(|| panic!("no setup {id}"))
}

/// Builds the facts of every `[[setup]]` table, as written.
pub fn judge_b_setups(doc: &toml::Table, products: &Products) -> Vec<(String, Vec<Fact>)> {
    tables(doc, "setup")
        .into_iter()
        .map(|t| {
            (
                s(t, "id").to_string(),
                setup_facts(t, products, Reading::AsWritten),
            )
        })
        .collect()
}

/// The recorder's own manifest must say what the answer key's lab setup says.
fn check_manifest(t: &toml::Table) {
    let text = std::fs::read_to_string(repo().join("fixtures/lab-recorded/manifest.toml")).unwrap();
    let m = recorded_manifest(&text);
    for k in ["platform", "chain", "arch", "block_storage", "exposure"] {
        assert!(
            s(&m, k) == s(t, k),
            "the answer key's lab setup differs from the recorded manifest in `{k}`"
        );
    }
    let pairs = |rows: Vec<&toml::Table>| {
        let mut v: Vec<(String, String)> = rows
            .into_iter()
            .map(|r| (s(r, "id").to_string(), s(r, "version").to_string()))
            .collect();
        v.sort();
        v
    };
    assert!(
        pairs(tables(&m, "service")) == pairs(tables(t, "service")),
        "the answer key's lab setup differs from the recorded manifest in its services"
    );
}

/// The facts of one `[[setup]]` table. Who wrote a field decides its source:
/// in a synthetic setup every fact is the setup's own statement; in a lab
/// setup, what `lab/up.sh` writes is `LabManifest` on the subjects the recorder
/// read, and the oracle author's hand rows are `(Fixture, Recorded)`.
pub fn setup_facts(t: &toml::Table, products: &Products, reading: Reading) -> Vec<Fact> {
    let id = s(t, "id");
    // The id is a checked slug before any message names it.
    assert!(
        SetupId::parse(id).is_ok(),
        "a [[setup]] id is not a setup id"
    );
    let lab = s(t, "source") == "lab" && reading == Reading::AsWritten;
    if lab {
        check_manifest(t);
        assert!(
            s(t, "exposure") == "none" && s(t, "block_storage") == "tmpfs",
            "row 2's premises do not hold for {id}"
        );
    }
    let (writer, method, hand) = if lab {
        (lab_src(id), Method::ServiceReply, hand_src(id))
    } else {
        (fixture_src(id), Method::UserEntered, fixture_src(id))
    };
    let mut facts = Vec::new();
    let services: Vec<&toml::Table> = tables(t, "service");
    let listed: Vec<&str> = services.iter().map(|r| s(r, "id")).collect();
    for r in &services {
        let sid = s(r, "id");
        facts.push(fact(
            svc(sid),
            running(sid, s(r, "version"), method),
            writer.clone(),
        ));
    }
    for p in products.iter() {
        let absent_kind = if lab {
            p.kind == ProductKind::Service
        } else {
            matches!(
                p.kind,
                ProductKind::Service | ProductKind::Device | ProductKind::App | ProductKind::Miner
            )
        };
        if absent_kind && !listed.contains(&p.id.as_str()) {
            let why = if lab {
                RECORDED_ABSENT
            } else {
                SYNTHETIC_ABSENT
            };
            facts.push(fact(
                svc(p.id.as_str()),
                not_found(p.id.as_str(), why, method),
                writer.clone(),
            ));
        }
    }
    // A value the harness does not read is refused by its field's name, never
    // printed: fixture text stays out of failure logs (Astra M3 r1).
    let chain = match s(t, "chain") {
        "regtest" => Chain::Regtest,
        "signet" => Chain::Signet,
        "main" => Chain::Main,
        _ => panic!("{id}: `chain` is not regtest, signet or main"),
    };
    if lab {
        for node in ["bitcoin-core", "lnd", "core-lightning"] {
            assert!(
                listed.contains(&node),
                "the chain guard's node {node} is not listed"
            );
            facts.push(fact(
                svc(node),
                Claim::Chain(Observed::Seen(chain)),
                writer.clone(),
            ));
        }
    } else {
        facts.push(fact(
            Subject::Setup,
            Claim::Chain(Observed::Seen(chain)),
            writer.clone(),
        ));
    }
    facts.push(fact(
        Subject::Setup,
        Claim::Platform {
            id: cid(s(t, "platform")),
            version: unknown(FactUnknown::NotChecked),
        },
        writer.clone(),
    ));
    // A synthetic setup's `arch` defines it, so with back end `Fixture` this host
    // fact may witness `WordSize`; a lab setup's (`LabManifest`, back end
    // `Recorded`) is the images' metadata from `lab/up.sh` and only flags.
    let arch = match s(t, "arch") {
        "64-bit" => Arch::X86_64,
        "32-bit" => Arch::X86,
        _ => panic!("{id}: `arch` is not 64-bit or 32-bit"),
    };
    facts.push(fact(
        Subject::Host,
        host(Observed::Seen(arch)),
        writer.clone(),
    ));
    let storage = || match s(t, "block_storage") {
        "tmpfs" => FsKind::Tmpfs,
        "fat32" => FsKind::Fat32,
        "ext4" => FsKind::Ext4,
        _ => panic!("{id}: `block_storage` is not tmpfs, fat32 or ext4"),
    };
    if lab {
        for sid in &listed {
            facts.push(fact(
                svc(sid),
                Claim::BlockStorage(Observed::Seen(storage())),
                writer.clone(),
            ));
        }
    } else {
        facts.push(fact(
            Subject::Setup,
            Claim::BlockStorage(Observed::Seen(storage())),
            writer.clone(),
        ));
    }
    assert!(s(t, "exposure") == "none", "{id}: `exposure` is not none");
    for sid in &listed {
        let p = products.get(&cid(sid)).expect("a listed product");
        for (port, proto) in &p.ports {
            let reach = if lab {
                unknown(FactUnknown::IncompleteCoverage)
            } else {
                Observed::Seen(Reach::Localhost)
            };
            facts.push(fact(
                svc(sid),
                Claim::Exposure {
                    port: *port,
                    proto: *proto,
                    reach,
                },
                writer.clone(),
            ));
        }
    }
    for r in tables(t, "package") {
        facts.push(fact(
            svc(s(r, "in")),
            package_claim(s(r, "product"), s(r, "version"), s(r, "evidence")),
            hand.clone(),
        ));
    }
    // The `[[setup.fact]]` rows (design M8a, section 5.4): the oracle author's
    // statements, from the setup's own statement source (allowlist rows 17 and
    // 18 accept `(Fixture, Recorded)` for settings and seed history only).
    for r in tables(t, "fact") {
        facts.push(setup_row_fact(r, products, hand.clone()));
    }
    facts
}

/// One `[[setup.fact]]` row as a `Claim::Setting` fact: on the named service's
/// instance `""` when the row has a `service`, else on `Setup`; `true` is
/// `Enabled`, `false` `Disabled`, `unknown` not checked.
pub fn setup_row_fact(r: &toml::Table, products: &Products, source: FactSource) -> Fact {
    // An absent `service` or `subject` is the row's own statement; one of the
    // wrong type is refused, never read as absent (Astra L4 r1: a malformed
    // `service` would otherwise become a setup-wide statement).
    let text = |k: &str| {
        r.get(k).map(|v| {
            v.as_str()
                .expect("a [[setup.fact]] row's `service` and `subject` are text")
        })
    };
    let subject = match text("service") {
        Some(name) => Subject::Service(InstanceRef {
            catalog: products
                .resolve(name)
                .expect("a row's service resolves")
                .id
                .clone(),
            instance: InstanceName::parse("").unwrap(),
        }),
        None => Subject::Setup,
    };
    let key = setting_key(s(r, "name"), text("subject")).expect("every fixture row maps");
    fact(
        subject,
        Claim::Setting {
            key,
            value: row_value(s(r, "value")),
        },
        source,
    )
}

/// A row's `value` as an observed setting.
pub fn row_value(value: &str) -> Observed<SettingValue> {
    match value {
        "true" => Observed::Seen(SettingValue::Enabled),
        "false" => Observed::Seen(SettingValue::Disabled),
        "unknown" => unknown(FactUnknown::NotChecked),
        _ => panic!("a [[setup.fact]] row's `value` is not true, false or unknown"),
    }
}

/// One `[[expect]]` row.
#[derive(Clone, Debug)]
pub struct Expect {
    pub setup: String,
    pub advisory: String,
    pub result: String,
    pub version: String,
    pub condition: String,
    pub has_question: bool,
    pub review: bool,
}

pub fn judge_b_expects(doc: &toml::Table) -> Vec<Expect> {
    tables(doc, "expect")
        .into_iter()
        .map(|t| Expect {
            setup: s(t, "setup").into(),
            advisory: s(t, "advisory").into(),
            result: s(t, "result").into(),
            version: s(t, "version").into(),
            condition: s(t, "condition").into(),
            has_question: t.contains_key("question"),
            review: t.get("review").and_then(|v| v.as_str()) == Some("max"),
        })
        .collect()
}

/// The expected version label of every advisory on one setup.
pub fn base_labels(setup: &str) -> BTreeMap<String, String> {
    judge_b_expects(&judge_b_doc())
        .into_iter()
        .filter(|e| e.setup == setup)
        .map(|e| (e.advisory, e.version))
        .collect()
}

pub fn setup(id: &str, facts: Vec<Fact>) -> Setup {
    Setup::new(setup_id(id), facts).expect("a setup")
}

/// The unedited facts of a Judge B setup or the old live lab.
pub fn base_facts(id: &str) -> Vec<Fact> {
    if id == LS_OLD {
        return live_setup(id, &reviewed_products()).facts().to_vec();
    }
    setup_facts(
        setup_table(&judge_b_doc(), id),
        &judge_b_products(),
        Reading::AsWritten,
    )
}

/// Variant D5: lab-regtest's table read as if it said `source = "synthetic"`.
pub fn d5_facts() -> Vec<Fact> {
    setup_facts(
        setup_table(&judge_b_doc(), REGTEST),
        &judge_b_products(),
        Reading::Synthetic,
    )
}

// ------------------------------------------------------------ the corpus

/// The parsed records of the reviewed corpus, in its sorted order.
pub fn corpus() -> Vec<Record> {
    static RECORDS: OnceLock<Vec<Record>> = OnceLock::new();
    RECORDS
        .get_or_init(|| {
            corpus::reviewed()
                .iter()
                .map(|i| i.parsed().expect("every corpus file parses").clone())
                .collect()
        })
        .clone()
}

pub fn corpus_intakes() -> Vec<Intake> {
    corpus::reviewed()
}

pub fn corpus_bytes(id: &str) -> Vec<u8> {
    std::fs::read(repo().join(format!("advisories/corpus/{id}.json"))).unwrap()
}

pub fn corpus_json(id: &str) -> Value {
    serde_json::from_slice(&corpus_bytes(id)).unwrap()
}

/// A corpus file's JSON edited by the test, read as the corpus record `id`.
pub fn corpus_copy(id: &str, edit: impl FnOnce(&mut Value)) -> Intake {
    let mut v = corpus_json(id);
    edit(&mut v);
    Intake::__test_only_parse_as_corpus(v.to_string().as_bytes(), id)
}

/// The same edit, read as an `External` record.
pub fn external_copy(id: &str, edit: impl FnOnce(&mut Value)) -> Intake {
    let mut v = corpus_json(id);
    edit(&mut v);
    Intake::parse(v.to_string().as_bytes())
}

pub fn record(id: &str) -> Record {
    corpus()
        .into_iter()
        .find(|r| r.reviewed_id() == Some(id))
        .unwrap_or_else(|| panic!("no record {id}"))
}

/// The version label of every corpus record on one setup.
pub fn labels(setup: &Setup, products: &Products, records: &[Record]) -> BTreeMap<String, String> {
    records
        .iter()
        .map(|r| {
            (
                r.reviewed_id()
                    .unwrap_or_else(|| r.advisory().id.as_str())
                    .to_string(),
                pair_version(setup, products, r).label().to_string(),
            )
        })
        .collect()
}

pub fn label_of(setup: &Setup, products: &Products, record: &Record) -> &'static str {
    pair_version(setup, products, record).label()
}

pub fn is_clear(label: &str) -> bool {
    label == OUT || label == NA
}

pub fn pair(p: PairVersion) -> &'static str {
    p.label()
}

// ------------------------------------------------------------ blurs and drops

/// What losing sight of one fact does.
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)] // a handful per judge run; boxing buys nothing here
pub enum Blur {
    /// The same fact with a value made unknown.
    Replace(Fact),
    /// The fact removed.
    Drop,
}

/// Facts that are never deleted by a loss of sight (they are what a loss leaves).
pub fn kept_through_loss(f: &Fact) -> bool {
    matches!(
        f.claim,
        Claim::Unrecognized { .. } | Claim::BlindSpot { .. }
    )
}

fn with_claim(f: &Fact, claim: Claim) -> Fact {
    Fact::new(
        f.subject.clone(),
        claim,
        f.source.clone(),
        f.observed_at,
        f.evidence().to_vec(),
    )
    .unwrap()
}

fn instance_of(f: &Fact) -> Option<&InstanceRef> {
    match &f.subject {
        Subject::Service(i) => Some(i),
        _ => None,
    }
}

fn is_state(f: &Fact) -> bool {
    matches!(f.claim, Claim::Service { .. })
}

/// Whether fact `i` is the only state fact of its instance.
fn last_state_fact(facts: &[Fact], i: usize) -> bool {
    let f = &facts[i];
    is_state(f)
        && instance_of(f).is_some_and(|inst| {
            facts
                .iter()
                .filter(|g| is_state(g) && instance_of(g) == Some(inst))
                .count()
                == 1
        })
}

/// Whether fact `i` is the last fact of an instance that has no state fact.
fn last_fact_of_stateless(facts: &[Fact], i: usize) -> bool {
    let f = &facts[i];
    instance_of(f).is_some_and(|inst| {
        let of: Vec<&Fact> = facts
            .iter()
            .filter(|g| instance_of(g) == Some(inst))
            .collect();
        of.len() == 1 && !of.iter().any(|g| is_state(g))
    })
}

/// Every single-fact loss of fact `i`: each value made unknown, and a drop
/// unless the fact must stay.
pub fn blurs(facts: &[Fact], i: usize) -> Vec<Blur> {
    let f = &facts[i];
    let mut out = Vec::new();
    match &f.claim {
        Claim::Service {
            state,
            version,
            runs_as,
            method,
        } => {
            if matches!(version, Observed::Seen(_)) {
                out.push(Blur::Replace(with_claim(
                    f,
                    Claim::Service {
                        state: state.clone(),
                        version: unknown(FactUnknown::Unparsable),
                        runs_as: runs_as.clone(),
                        method: *method,
                    },
                )));
            }
            if matches!(state, Observed::Seen(_)) {
                out.push(Blur::Replace(with_claim(
                    f,
                    Claim::Service {
                        state: unknown(FactUnknown::IncompleteCoverage),
                        version: version.clone(),
                        runs_as: runs_as.clone(),
                        method: *method,
                    },
                )));
            }
        }
        Claim::Package {
            product,
            presence,
            version,
        } => {
            if matches!(presence, Observed::Seen(_)) {
                out.push(Blur::Replace(with_claim(
                    f,
                    Claim::Package {
                        product: product.clone(),
                        presence: unknown(FactUnknown::NotChecked),
                        version: version.clone(),
                    },
                )));
            }
            if matches!(version, Observed::Seen(_)) {
                out.push(Blur::Replace(with_claim(
                    f,
                    Claim::Package {
                        product: product.clone(),
                        presence: presence.clone(),
                        version: unknown(FactUnknown::NotChecked),
                    },
                )));
            }
        }
        Claim::Chain(Observed::Seen(_)) => out.push(Blur::Replace(with_claim(
            f,
            Claim::Chain(unknown(FactUnknown::NotChecked)),
        ))),
        Claim::BlockStorage(Observed::Seen(_)) => out.push(Blur::Replace(with_claim(
            f,
            Claim::BlockStorage(unknown(FactUnknown::NotChecked)),
        ))),
        Claim::Host {
            os,
            os_version,
            kernel,
            arch: Observed::Seen(_),
        } => out.push(Blur::Replace(with_claim(
            f,
            Claim::Host {
                os: os.clone(),
                os_version: os_version.clone(),
                kernel: kernel.clone(),
                arch: unknown(FactUnknown::NotChecked),
            },
        ))),
        Claim::Exposure {
            port,
            proto,
            reach: Observed::Seen(_),
        } => out.push(Blur::Replace(with_claim(
            f,
            Claim::Exposure {
                port: *port,
                proto: *proto,
                reach: unknown(FactUnknown::NotChecked),
            },
        ))),
        Claim::Setting {
            key,
            value: Observed::Seen(_),
        } => out.push(Blur::Replace(with_claim(
            f,
            Claim::Setting {
                key: key.clone(),
                value: unknown(FactUnknown::NotChecked),
            },
        ))),
        _ => {}
    }
    if !kept_through_loss(f) && !last_state_fact(facts, i) && !last_fact_of_stateless(facts, i) {
        out.push(Blur::Drop);
    }
    out
}

/// Every value `blurs` replaces, replaced at once.
pub fn blur_all(f: &Fact) -> Option<Fact> {
    let unknown_service = |c: &Claim| match c {
        Claim::Service {
            runs_as,
            method,
            state,
            version,
        } => Some(Claim::Service {
            state: if matches!(state, Observed::Seen(_)) {
                unknown(FactUnknown::IncompleteCoverage)
            } else {
                state.clone()
            },
            version: if matches!(version, Observed::Seen(_)) {
                unknown(FactUnknown::Unparsable)
            } else {
                version.clone()
            },
            runs_as: runs_as.clone(),
            method: *method,
        }),
        _ => None,
    };
    let claim = match &f.claim {
        Claim::Service { state, version, .. } => {
            if matches!(state, Observed::Seen(_)) || matches!(version, Observed::Seen(_)) {
                unknown_service(&f.claim)
            } else {
                None
            }
        }
        Claim::Package {
            product,
            presence,
            version,
        } => (matches!(presence, Observed::Seen(_)) || matches!(version, Observed::Seen(_))).then(
            || Claim::Package {
                product: product.clone(),
                presence: unknown(FactUnknown::NotChecked),
                version: unknown(FactUnknown::NotChecked),
            },
        ),
        Claim::Chain(Observed::Seen(_)) => Some(Claim::Chain(unknown(FactUnknown::NotChecked))),
        Claim::BlockStorage(Observed::Seen(_)) => {
            Some(Claim::BlockStorage(unknown(FactUnknown::NotChecked)))
        }
        Claim::Host {
            os,
            os_version,
            kernel,
            arch: Observed::Seen(_),
        } => Some(Claim::Host {
            os: os.clone(),
            os_version: os_version.clone(),
            kernel: kernel.clone(),
            arch: unknown(FactUnknown::NotChecked),
        }),
        Claim::Exposure {
            port,
            proto,
            reach: Observed::Seen(_),
        } => Some(Claim::Exposure {
            port: *port,
            proto: *proto,
            reach: unknown(FactUnknown::NotChecked),
        }),
        Claim::Setting {
            key,
            value: Observed::Seen(_),
        } => Some(Claim::Setting {
            key: key.clone(),
            value: unknown(FactUnknown::NotChecked),
        }),
        _ => None,
    };
    claim.map(|c| with_claim(f, c))
}

/// The one witness-loss operation: every value `blurs` replaces, at once; else
/// a drop of that exact fact (a platform fact's bare id has no unknown form).
pub fn lose_witness(facts: &[Fact], i: usize) -> Blur {
    match blur_all(&facts[i]) {
        Some(f) => Blur::Replace(f),
        None => Blur::Drop,
    }
}

/// Applies one blur to fact `i`.
pub fn apply(facts: &[Fact], i: usize, blur: &Blur) -> Vec<Fact> {
    let mut out = facts.to_vec();
    match blur {
        Blur::Replace(f) => out[i] = f.clone(),
        Blur::Drop => {
            out.remove(i);
        }
    }
    out
}

/// Groups of facts lost together: every fact of one claim kind, every fact on
/// one port, every fact on one subject.
pub fn drop_groups(facts: &[Fact]) -> Vec<Vec<usize>> {
    let mut by_kind: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    let mut by_port: BTreeMap<u16, Vec<usize>> = BTreeMap::new();
    let mut by_subject: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, f) in facts.iter().enumerate() {
        by_kind.entry(f.claim.kind()).or_default().push(i);
        if let Claim::Exposure { port, .. } = &f.claim {
            by_port.entry(*port).or_default().push(i);
        }
        by_subject
            .entry(serde_json::to_string(&f.subject).unwrap())
            .or_default()
            .push(i);
    }
    by_kind
        .into_values()
        .chain(by_port.into_values())
        .chain(by_subject.into_values())
        .collect()
}

/// Removes a group, keeping what a loss of sight keeps: facts
/// `kept_through_loss`, an instance's last state fact (made unknown instead),
/// and an instance named by nothing else (given an unknown state fact).
pub fn apply_drop(facts: &[Fact], group: &[usize]) -> Vec<Fact> {
    let mut out: Vec<Fact> = Vec::new();
    for (i, f) in facts.iter().enumerate() {
        if !group.contains(&i) || kept_through_loss(f) {
            out.push(f.clone());
        }
    }
    let lost_state = |f: &Fact| -> Fact {
        let Claim::Service {
            runs_as, method, ..
        } = &f.claim
        else {
            unreachable!()
        };
        with_claim(
            f,
            Claim::Service {
                state: unknown(FactUnknown::IncompleteCoverage),
                version: unknown(FactUnknown::IncompleteCoverage),
                runs_as: runs_as.clone(),
                method: *method,
            },
        )
    };
    let mut instances: Vec<InstanceRef> = facts.iter().filter_map(instance_of).cloned().collect();
    instances.sort();
    instances.dedup();
    for inst in instances {
        let had_state = facts
            .iter()
            .find(|f| is_state(f) && instance_of(f) == Some(&inst));
        let has_state = out
            .iter()
            .any(|f| is_state(f) && instance_of(f) == Some(&inst));
        let named = out.iter().any(|f| instance_of(f) == Some(&inst));
        match (had_state, has_state, named) {
            (Some(f), false, _) => out.push(lost_state(f)),
            (None, _, false) => {
                let any = facts
                    .iter()
                    .find(|f| instance_of(f) == Some(&inst))
                    .unwrap();
                out.push(with_claim(
                    any,
                    Claim::Service {
                        state: unknown(FactUnknown::IncompleteCoverage),
                        version: unknown(FactUnknown::IncompleteCoverage),
                        runs_as: container(inst.catalog.as_str()),
                        method: Method::UserEntered,
                    },
                ));
            }
            _ => {}
        }
    }
    out
}

// ------------------------------------------------------------ losing sight

/// One setting key's seen values: on `Setup`, and by instance.
type SettingValues = (BTreeSet<String>, BTreeMap<String, BTreeSet<String>>);

/// Whether any decision's consulted facts disagree: two seen values that differ
/// or a recorded disagreement on one subject's version, state, package, chain,
/// storage or setting; a seen platform or word size that differs; an absence
/// beside a fact that says the instance answered; or a disagreement note. A
/// setting call consults more than one subject (design M8a, section 5.2): an
/// instance's call reads its own facts and the setup's, and an any-client row
/// or the seed history reads every fact with its key, so their values are
/// compared across those subjects too (CV15c).
pub fn has_disagreement(s: &Setup) -> bool {
    fn seen<T: serde::Serialize>(o: &Observed<T>) -> Option<String> {
        match o {
            Observed::Seen(v) => Some(serde_json::to_string(v).unwrap()),
            Observed::Unknown(_) => None,
        }
    }
    fn conflict<T>(o: &Observed<T>) -> bool {
        matches!(o, Observed::Unknown(u) if u.reason.records_disagreement())
    }
    let facts = s.facts();
    let mut values: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let mut put = |kind: &str, at: String, value: Option<String>| {
        if let Some(v) = value {
            values.entry((kind.to_string(), at)).or_default().insert(v);
        }
    };
    let mut recorded = false;
    // Setting values by key: (on `Setup`, by instance).
    let mut settings: BTreeMap<&str, SettingValues> = BTreeMap::new();
    for f in facts {
        let at = serde_json::to_string(&f.subject).unwrap();
        if let Claim::Setting { key, value } = &f.claim {
            let entry = settings.entry(key.as_str()).or_default();
            if let Some(v) = seen(value) {
                if f.subject == Subject::Setup {
                    entry.0.insert(v);
                } else {
                    entry.1.entry(at.clone()).or_default().insert(v);
                }
            }
        }
        match &f.claim {
            Claim::Service { state, version, .. } => {
                recorded |= conflict(state) || conflict(version);
                put("version", at.clone(), seen(version));
                let state = match state {
                    Observed::Seen(ServiceState::NotFound(_)) => Some("not-found".to_string()),
                    other => seen(other),
                };
                put("state", at, state);
            }
            Claim::Package {
                product,
                presence,
                version,
            } => {
                recorded |= conflict(presence) || conflict(version);
                let at = format!("{at}/{}", product.as_str());
                let presence = match presence {
                    Observed::Seen(gd_core::Presence::Absent(_)) => Some("absent".to_string()),
                    other => seen(other),
                };
                put("presence", at.clone(), presence);
                put("package-version", at, seen(version));
            }
            Claim::Chain(c) => {
                recorded |= conflict(c);
                put("chain", at, seen(c));
            }
            Claim::BlockStorage(b) => {
                recorded |= conflict(b);
                put("storage", at, seen(b));
            }
            Claim::Setting { key, value } => {
                recorded |= conflict(value);
                put("setting", format!("{at}/{}", key.as_str()), seen(value));
            }
            Claim::Platform { id, version } => {
                recorded |= conflict(version);
                put("platform", String::new(), Some(id.as_str().to_string()));
                put("platform-version", id.as_str().to_string(), seen(version));
            }
            Claim::Host { arch, .. } => {
                recorded |= conflict(arch);
                let size = match arch {
                    Observed::Seen(a) => Some(format!("{:?}", a.word_size())),
                    Observed::Unknown(_) => None,
                };
                put("word", String::new(), size);
            }
            Claim::BlindSpot { what, .. } => recorded |= what.records_disagreement(),
            _ => {}
        }
    }
    let everywhere: BTreeSet<String> = gd_advisories::SUBJECTS
        .iter()
        .filter(|r| r.absence_clears == Some(false))
        .filter_map(|r| setting_key(r.name, Some(r.text)))
        .map(|k| k.as_str().to_string())
        .chain([SEED_KEY.to_string()])
        .collect();
    let settings_differ = settings.iter().any(|(key, (on_setup, by_instance))| {
        let all: BTreeSet<&String> = on_setup
            .iter()
            .chain(by_instance.values().flatten())
            .collect();
        (everywhere.contains(*key) && all.len() > 1)
            || by_instance
                .values()
                .any(|own| own.union(on_setup).count() > 1)
    });
    let differ = values.values().any(|v| v.len() > 1) || settings_differ;
    // An absence beside a fact on the same instance that says it answered.
    let absence_blocked = facts.iter().any(|f| {
        matches!(
            &f.claim,
            Claim::Service {
                state: Observed::Seen(ServiceState::NotFound(_)),
                ..
            }
        ) && facts
            .iter()
            .any(|g| g.subject == f.subject && !g.claim.compatible_with_absence())
    });
    let view_note = setup_view(facts)
        .blind_spots
        .iter()
        .any(|b| b.what.records_disagreement());
    recorded || differ || absence_blocked || view_note
}

/// Every single loss of sight of one fact, and every group drop.
pub fn losses(facts: &[Fact]) -> Vec<(String, Vec<Fact>)> {
    let mut out = Vec::new();
    for i in 0..facts.len() {
        for (k, blur) in blurs(facts, i).iter().enumerate() {
            out.push((format!("fact {i} blur {k}"), apply(facts, i, blur)));
        }
    }
    for (g, group) in drop_groups(facts).iter().enumerate() {
        out.push((format!("group {g}"), apply_drop(facts, group)));
    }
    out
}

/// The random judges' fixed configuration (seeded, so every run is the same).
pub fn random_config() -> proptest::test_runner::Config {
    proptest::test_runner::Config {
        cases: 1024,
        failure_persistence: None,
        rng_algorithm: proptest::test_runner::RngAlgorithm::ChaCha,
        rng_seed: proptest::test_runner::RngSeed::Fixed(0x0000_0000_2026_1117),
        ..proptest::test_runner::Config::default()
    }
}

/// Applies a random subset of losses, one fact at a time, to a judged setup.
pub fn random_loss(facts: &[Fact], picks: &[(usize, usize)]) -> Vec<Fact> {
    let mut out = facts.to_vec();
    for (i, k) in picks {
        if out.is_empty() {
            break;
        }
        let i = i % out.len();
        let options = blurs(&out, i);
        if options.is_empty() {
            continue;
        }
        let blur = &options[k % options.len()];
        out = apply(&out, i, blur);
    }
    out
}

// ------------------------------------------------------------ deltas

/// The base back end's absence source for a setup's id and reading.
pub fn absence_source(base: &str) -> (FactSource, Method, &'static str) {
    match base {
        REGTEST => (lab_src(REGTEST), Method::ServiceReply, RECORDED_ABSENT),
        OLD => (fixture_src(OLD), Method::UserEntered, SYNTHETIC_ABSENT),
        "D5" => (fixture_src(REGTEST), Method::UserEntered, SYNTHETIC_ABSENT),
        other => panic!("base {other}"),
    }
}

/// The source an added "Fixture" fact gets on a base: its back end kept.
pub fn added_source(base: &str) -> FactSource {
    match base {
        REGTEST => hand_src(REGTEST),
        OLD => fixture_src(OLD),
        "D5" => fixture_src(REGTEST),
        other => panic!("base {other}"),
    }
}

/// The setup id a base names.
pub fn base_id(base: &str) -> &'static str {
    match base {
        OLD => OLD,
        _ => REGTEST,
    }
}

pub fn base_setup_facts(base: &str) -> Vec<Fact> {
    match base {
        "D5" => d5_facts(),
        id => base_facts(id),
    }
}

pub fn on_instance(f: &Fact, catalog: &str, name: &str) -> bool {
    instance_of(f) == Some(&inst(catalog, name))
}

/// Removes every fact on an instance.
pub fn remove_instance(facts: &mut Vec<Fact>, catalog: &str, name: &str) {
    facts.retain(|f| !on_instance(f, catalog, name));
}

/// Replaces an instance's state fact (exactly one must exist).
pub fn replace_state(facts: &mut [Fact], catalog: &str, name: &str, new: Fact) {
    let at: Vec<usize> = (0..facts.len())
        .filter(|&i| is_state(&facts[i]) && on_instance(&facts[i], catalog, name))
        .collect();
    assert_eq!(at.len(), 1, "{catalog} must have one state fact");
    facts[at[0]] = new;
}

/// Removes an instance's state fact.
pub fn remove_state(facts: &mut Vec<Fact>, catalog: &str, name: &str) {
    facts.retain(|f| !(is_state(f) && on_instance(f, catalog, name)));
}

/// The NotFound-delta rule: every fact on the instance goes, and one
/// `NotFound` from the base's own absence source (or `sensor`) replaces them.
pub fn make_not_found(
    facts: &mut Vec<Fact>,
    base: &str,
    catalog: &str,
    sensor: Option<(SensorId, Method)>,
) {
    remove_instance(facts, catalog, "");
    let (mut source, mut method, why) = absence_source(base);
    if let Some((s, m)) = sensor {
        source.sensor = s;
        method = m;
    }
    facts.push(fact(svc(catalog), not_found(catalog, why, method), source));
}

/// Edits the one state fact of an instance in place.
pub fn edit_state(facts: &mut [Fact], catalog: &str, edit: impl FnOnce(&Fact) -> Fact) {
    let at = facts
        .iter()
        .position(|f| is_state(f) && on_instance(f, catalog, ""))
        .unwrap_or_else(|| panic!("{catalog} has no state fact"));
    facts[at] = edit(&facts[at]);
}

pub fn with_source(f: &Fact, source: FactSource) -> Fact {
    Fact::new(
        f.subject.clone(),
        f.claim.clone(),
        source,
        f.observed_at,
        f.evidence().to_vec(),
    )
    .unwrap()
}

pub fn with_sensor(f: &Fact, sensor: SensorId) -> Fact {
    with_source(f, src(sensor, f.source.backend.clone()))
}

/// A service fact with another version (state and the rest kept).
pub fn with_version(f: &Fact, version: Observed<PlainVersion>) -> Fact {
    let Claim::Service {
        state,
        runs_as,
        method,
        ..
    } = &f.claim
    else {
        panic!("not a service fact")
    };
    with_claim(
        f,
        Claim::Service {
            state: state.clone(),
            version,
            runs_as: runs_as.clone(),
            method: *method,
        },
    )
}

pub fn with_method(f: &Fact, method: Method) -> Fact {
    let Claim::Service {
        state,
        runs_as,
        version,
        ..
    } = &f.claim
    else {
        panic!("not a service fact")
    };
    with_claim(
        f,
        Claim::Service {
            state: state.clone(),
            version: version.clone(),
            runs_as: runs_as.clone(),
            method,
        },
    )
}

pub fn with_state(f: &Fact, state: Observed<ServiceState>) -> Fact {
    let Claim::Service {
        version,
        runs_as,
        method,
        ..
    } = &f.claim
    else {
        panic!("not a service fact")
    };
    with_claim(
        f,
        Claim::Service {
            state,
            version: version.clone(),
            runs_as: runs_as.clone(),
            method: *method,
        },
    )
}

/// Adds a running service instance (and, on a lab-regtest base, the xz `none`
/// row every added instance gets there).
pub fn add_running(
    facts: &mut Vec<Fact>,
    base: &str,
    catalog: &str,
    name: &str,
    version: &str,
    source: FactSource,
    method: Method,
) {
    let subject = Subject::Service(inst(catalog, name));
    facts.push(fact(
        subject.clone(),
        running(catalog, version, method),
        source,
    ));
    if base != OLD {
        facts.push(fact(
            subject,
            package_claim("xz-utils", "none", "added instance: no xz"),
            added_source(base),
        ));
    }
}

/// Edits the one fact for which `pick` holds.
pub fn edit_one(
    facts: &mut [Fact],
    pick: impl Fn(&Fact) -> bool,
    edit: impl FnOnce(&Fact) -> Fact,
) {
    let at: Vec<usize> = (0..facts.len()).filter(|&i| pick(&facts[i])).collect();
    assert_eq!(at.len(), 1, "exactly one fact must match");
    facts[at[0]] = edit(&facts[at[0]]);
}

pub fn is_platform(f: &Fact) -> bool {
    matches!(f.claim, Claim::Platform { .. }) && f.subject == Subject::Setup
}

pub fn is_host(f: &Fact) -> bool {
    matches!(f.claim, Claim::Host { .. })
}

pub fn is_xz_row(f: &Fact, catalog: &str) -> bool {
    on_instance(f, catalog, "")
        && matches!(&f.claim, Claim::Package { product, .. } if product.as_str() == "xz-utils")
}

pub fn is_storage(f: &Fact) -> bool {
    matches!(f.claim, Claim::BlockStorage(_))
}

// ------------------------------------------------------------ setup rows follow the inventory

/// The interceptor row's key (an any-client statement on `Setup`).
pub const INTERCEPTOR_KEY: &str = "option_enabled__htlc_interceptor";
/// The seed-history row's key (a statement on `Setup`).
pub const SEED_KEY: &str = "seed_generated_on_firmware_in_range";

/// How a variant that adds an instance gives one `Setup` row of its base
/// again (binding rule 0 (c'): an owner's statement speaks for its setup as it
/// stood when it was given).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowDecl {
    /// The same value, the variant's author giving the statement again for
    /// the new inventory.
    Restate,
    /// A new value: `"true"`, `"false"`, `"unknown"`, or `"removed"` (the
    /// variant's own delta took the row out).
    Set(&'static str),
}

use RowDecl::{Restate, Set};

/// `SETUP_ROWS_FOLLOW_THE_INVENTORY` (design M8a, section 5.4, Revision 7):
/// every variant whose delta adds an instance, and how it gives each `Setup`
/// row of its base (the interceptor row, then the seed-history row). On a
/// recorded base both are `Set("unknown")`: nobody examined the added instance.
/// On a synthetic base `Restate` is allowed, except that adding lnd, tapd or
/// Lightning Terminal sets the interceptor row. CV9e (Revision 13) postdates the
/// design's list and adds alby-hub as CV9 does, so it is declared as CV9.
pub const SETUP_ROWS_FOLLOW_THE_INVENTORY: &[(&str, RowDecl, RowDecl)] = &[
    // Recorded bases.
    ("CV7c", Set("unknown"), Set("unknown")),
    ("CV7d", Set("unknown"), Set("unknown")),
    ("CV11", Set("unknown"), Set("unknown")),
    ("CV11b", Set("unknown"), Set("unknown")),
    ("G3", Set("unknown"), Set("unknown")),
    ("H", Set("unknown"), Set("unknown")),
    ("I", Set("unknown"), Set("unknown")),
    ("LB", Set("unknown"), Set("unknown")),
    // Synthetic bases, no lnd, tapd or Lightning Terminal added.
    ("CV8", Restate, Restate),
    ("CV9", Restate, Restate),
    ("CV9b", Restate, Restate),
    ("CV9c", Restate, Restate),
    ("CV9d", Restate, Restate),
    ("CV9e", Restate, Restate),
    ("CV19", Restate, Restate),
    ("CV20b", Restate, Set("removed")),
    ("D4", Restate, Restate),
    // Synthetic bases, Lightning Terminal or tapd added.
    ("G", Set("unknown"), Restate),
    ("G2", Set("unknown"), Restate),
    ("G2b", Set("unknown"), Restate),
    ("CV15", Set("unknown"), Restate),
    ("CV15b", Set("false"), Restate),
    ("CV15c", Set("false"), Restate),
];

/// The declarations of one variant, by its short name (`None`: not listed).
pub fn declared_rows(name: &str) -> Option<Vec<(&'static str, RowDecl)>> {
    let short = name.split(' ').next().unwrap_or(name);
    SETUP_ROWS_FOLLOW_THE_INVENTORY
        .iter()
        .find(|(v, ..)| *v == short)
        .map(|(_, interceptor, seed)| vec![(INTERCEPTOR_KEY, *interceptor), (SEED_KEY, *seed)])
}

fn is_setup_row(f: &Fact) -> bool {
    f.subject == Subject::Setup && matches!(f.claim, Claim::Setting { .. })
}

fn setting_key_of(f: &Fact) -> Option<&str> {
    match &f.claim {
        Claim::Setting { key, .. } => Some(key.as_str()),
        _ => None,
    }
}

fn named_instances(facts: &[Fact]) -> BTreeSet<InstanceRef> {
    facts.iter().filter_map(instance_of).cloned().collect()
}

/// The instances a delta adds: one no base fact names, or one the base lists
/// `NotFound` that the variant shows answering (a seen `Running` or `Stopped`
/// state, or a seen version beside any state, as CV11b's `0.10.0`). A state
/// turned unknown with nothing seen is a loss of sight, not an addition.
pub fn added_instances(base: &[Fact], variant: &[Fact]) -> BTreeSet<InstanceRef> {
    let before = named_instances(base);
    let absent: BTreeSet<&InstanceRef> = base
        .iter()
        .filter(|f| {
            matches!(
                &f.claim,
                Claim::Service {
                    state: Observed::Seen(ServiceState::NotFound(_)),
                    ..
                }
            )
        })
        .filter_map(instance_of)
        .collect();
    named_instances(variant)
        .into_iter()
        .filter(|i| {
            !before.contains(i)
                || (absent.contains(i)
                    && variant.iter().any(|f| {
                        instance_of(f) == Some(i)
                            && matches!(
                                &f.claim,
                                Claim::Service {
                                    state: Observed::Seen(
                                        ServiceState::Running | ServiceState::Stopped
                                    ),
                                    ..
                                } | Claim::Service {
                                    version: Observed::Seen(_),
                                    ..
                                }
                            )
                    }))
        })
        .collect()
}

/// Enforces `SETUP_ROWS_FOLLOW_THE_INVENTORY` on one variant and applies its
/// declarations: a variant that adds an instance must give every `Setup` row
/// of its base (panicking, naming the row and the variant, when one is
/// missing or not allowed), and a variant that adds none declares nothing.
pub fn follow_inventory(
    name: &str,
    base: &str,
    base_facts: &[Fact],
    facts: &mut Vec<Fact>,
    decls: Option<&[(&str, RowDecl)]>,
) {
    let added = added_instances(base_facts, facts);
    let Some(decls) = decls else {
        assert!(
            added.is_empty(),
            "variant {name} adds {added:?} but does not give its base's setup rows again"
        );
        return;
    };
    assert!(
        !added.is_empty(),
        "variant {name} declares setup rows but adds no instance"
    );
    let recorded = base == REGTEST;
    let client = added
        .iter()
        .any(|i| ["lnd", "tapd", "lightning-terminal"].contains(&i.catalog.as_str()));
    let rows: BTreeSet<String> = base_facts
        .iter()
        .filter(|f| is_setup_row(f))
        .filter_map(|f| setting_key_of(f).map(str::to_string))
        .collect();
    for row in &rows {
        let Some((_, decl)) = decls.iter().find(|(k, _)| k == row) else {
            panic!("variant {name} adds an instance but does not give the setup row {row}")
        };
        if recorded && *decl != Set("unknown") {
            panic!(
                "variant {name}: on a recorded base the setup row {row} must be set unknown (nobody examined the added instance)"
            );
        }
        if !recorded && row == INTERCEPTOR_KEY && client && *decl == Restate {
            panic!(
                "variant {name} adds lnd, tapd or Lightning Terminal, so the setup row {row} must be set, not restated"
            );
        }
        if let Set(value) = decl {
            facts.retain(|f| !(is_setup_row(f) && setting_key_of(f) == Some(row.as_str())));
            if *value != "removed" {
                let source = base_facts
                    .iter()
                    .find(|f| is_setup_row(f) && setting_key_of(f) == Some(row.as_str()))
                    .map(|f| f.source.clone())
                    .unwrap();
                facts.push(fact(
                    Subject::Setup,
                    Claim::Setting {
                        key: gd_core::SettingId::parse(row).unwrap(),
                        value: row_value(value),
                    },
                    source,
                ));
            }
        }
    }
}

/// Removes the `Setup` or instance setting row with `key`.
pub fn remove_setting(facts: &mut Vec<Fact>, key: &str) {
    facts.retain(|f| setting_key_of(f) != Some(key));
}

/// Sets the value of the one setting fact with `key` (its subject and source kept).
pub fn set_setting(facts: &mut [Fact], key: &str, value: &str) {
    edit_one(
        facts,
        |f| setting_key_of(f) == Some(key),
        |f| {
            with_claim(
                f,
                Claim::Setting {
                    key: gd_core::SettingId::parse(key).unwrap(),
                    value: row_value(value),
                },
            )
        },
    );
}

// ------------------------------------------------------------ variants

/// One variant setup: a base's facts with an exact delta, and its pins.
#[derive(Clone)]
pub struct Variant {
    pub name: &'static str,
    /// "lab-old-synthetic", "lab-regtest" or "D5".
    pub base: &'static str,
    pub facts: Vec<Fact>,
    pub products: Products,
    /// Records re-parsed from copies (M, M2, M3); `None` reads the corpus.
    pub records: Option<Vec<Record>>,
    /// Pinned version labels; every other pair equals the base.
    pub pins: Vec<(&'static str, &'static str)>,
    /// Counted among the 45 (test setups such as G2b and LB are not).
    pub counted: bool,
}

impl Variant {
    pub fn setup(&self) -> Setup {
        setup(base_id(self.base), self.facts.clone())
    }
    pub fn records(&self) -> Vec<Record> {
        self.records.clone().unwrap_or_else(corpus)
    }
}

fn variant(
    name: &'static str,
    base: &'static str,
    pins: Vec<(&'static str, &'static str)>,
    edit: impl FnOnce(&mut Vec<Fact>),
) -> Variant {
    let before = base_setup_facts(base);
    let mut facts = before.clone();
    edit(&mut facts);
    follow_inventory(
        name,
        base,
        &before,
        &mut facts,
        declared_rows(name).as_deref(),
    );
    Variant {
        name,
        base,
        facts,
        products: judge_b_products(),
        records: None,
        pins,
        counted: true,
    }
}

fn all(ids: &[&'static str], label: &'static str) -> Vec<(&'static str, &'static str)> {
    ids.iter().map(|id| (*id, label)).collect()
}

/// Every record of the corpus re-parsed from a copy edited the same way.
pub fn copied_records(edit: impl Fn(&mut Value)) -> Vec<Record> {
    corpus_intakes()
        .iter()
        .map(|i| {
            let id = i.parsed().unwrap().reviewed_id().unwrap().to_string();
            corpus_copy(&id, &edit)
                .parsed()
                .expect("the copy parses")
                .clone()
        })
        .collect()
}

/// The labels of the base a variant compares with: the key's for the two
/// Judge B setups, and D5's own pins on lab-regtest's for D5.
pub fn base_labels_for(base: &str) -> BTreeMap<String, String> {
    match base {
        "D5" => {
            let mut labels = base_labels(REGTEST);
            for (id, label) in d5_pins() {
                labels.insert(id.to_string(), label.to_string());
            }
            labels
        }
        id => base_labels(id),
    }
}

pub fn d5_pins() -> Vec<(&'static str, &'static str)> {
    vec![(C117346, OUT), (C117349, OUT), (UMBREL, NA), (COLDCARD, NA)]
}

/// A live source of a fresh test scan of lab-regtest.
pub fn live(sensor: SensorId) -> FactSource {
    Scan::begin(setup_id(REGTEST)).source(sensor)
}

/// Section 5.4: what a lab scan could observe, with the production catalog
/// alone. Neither xz nor Coldcard has a local product row here.
pub fn live_shaped() -> [(&'static str, Setup, Products); 3] {
    let products = reviewed_products();
    [LS_REGTEST, LS_OLD, LS_SHARED].map(|id| (id, live_setup(id, &products), products.clone()))
}

fn live_setup(id: &str, products: &Products) -> Setup {
    let manifest = match id {
        LS_REGTEST => include_str!("../../../../fixtures/lab-recorded/manifest.toml"),
        LS_OLD | LS_SHARED => include_str!("../../../../fixtures/lab-old-recorded/manifest.toml"),
        _ => panic!("unknown live-shaped setup"),
    };
    let lab = recorded_manifest(manifest);
    let services = lab["service"].as_array().expect("lab service list");
    // The five targets lab/up.sh reads. Check the whole list before treating
    // any other catalog service as absent.
    let targets = [
        ("bitcoin-core", "bitcoind", 18443, SensorId::BitcoindRpc),
        ("core-lightning", "cln", 3010, SensorId::ClnRest),
        ("lnd", "lnd", 8080, SensorId::LndRest),
        ("nutshell", "nutshell", 3338, SensorId::Nut06),
        ("strfry", "strfry", 7777, SensorId::Nip11),
    ];
    assert_eq!(services.len(), targets.len(), "{id}: lab inventory");
    let scan = Scan::begin(setup_id(id));
    let mut facts = Vec::new();
    for (name, host, port, sensor) in targets {
        let row = services
            .iter()
            .map(|row| row.as_table().expect("lab service row"))
            .find(|r| s(r, "id") == name)
            .unwrap_or_else(|| panic!("{id}: missing {name}"));
        let runs_as = RunsAs::Endpoint {
            host: OutsideText::new(host),
            port,
        };
        if id == LS_SHARED && name == "lnd" {
            // The endpoint answered without identifying itself. Neither
            // candidate owns the reply, and LND has no instance at all.
            facts.push(fact(
                Subject::Host,
                Claim::Unrecognized {
                    runs_as,
                    candidates: vec![cid("alby-hub"), cid("lnd")],
                    version_label: None,
                    source_label: None,
                },
                scan.source(SensorId::EndpointProbe),
            ));
            continue;
        }
        facts.push(fact(
            svc(name),
            Claim::Service {
                state: Observed::Seen(ServiceState::Running),
                version: Observed::Seen(v(s(row, "version"))),
                runs_as,
                method: Method::ServiceReply,
            },
            scan.source(sensor),
        ));
    }
    facts.push(fact(
        svc("bitcoin-core"),
        Claim::Chain(Observed::Seen(Chain::Regtest)),
        scan.source(SensorId::BitcoindRpc),
    ));
    for p in products.iter() {
        let name = p.id.as_str();
        if p.kind == ProductKind::Service && !targets.iter().any(|t| t.0 == name) {
            // LabManifest, Recorded becomes C1's absence sensor id and its own row, K15.
            // On the shared port the candidate defeats Alby Hub's stand-in.
            facts.push(fact(
                svc(name),
                not_found(name, RECORDED_ABSENT, Method::ServiceReply),
                lab_src(id),
            ));
        }
    }
    // The test mixes live replies with recorded stand-ins.
    Setup::new(scan.setup().clone(), facts).expect("a live-shaped setup")
}

/// The 45 variants of section 4.6, and the uncounted test setups G2b and LB,
/// built once per test binary.
pub fn variants() -> Vec<Variant> {
    static VARIANTS: OnceLock<Vec<Variant>> = OnceLock::new();
    VARIANTS.get_or_init(build_variants).clone()
}

fn build_variants() -> Vec<Variant> {
    let mut out = Vec::new();
    let old_fixture = || fixture_src(OLD);
    out.push(variant(
        "A lnd-unidentified",
        OLD,
        all(&LND_ALL, UNKNOWN),
        |f| {
            remove_instance(f, "lnd", "");
            f.push(fact(Subject::Host, unrecognized(&["lnd"]), old_fixture()));
        },
    ));
    out.push(variant(
        "A2 lnd-plus-unrecognized",
        OLD,
        vec![(GOSSIP, UNKNOWN), (C38359, UNKNOWN)],
        |f| {
            f.push(fact(Subject::Host, unrecognized(&["lnd"]), old_fixture()));
        },
    ));
    out.push(variant(
        "B core-subversion-plus-fixture",
        "D5",
        vec![],
        |f| {
            f.push(fact(
                svc("bitcoin-core"),
                running("bitcoin-core", "32.1", Method::ServiceReply),
                src(SensorId::BitcoindRpc, fixture_src(REGTEST).backend),
            ));
        },
    ));
    out.push(variant(
        "B2 old-core-subversion-plus-fixture",
        OLD,
        vec![],
        |f| {
            f.push(fact(
                svc("bitcoin-core"),
                running("bitcoin-core", "28.1", Method::ServiceReply),
                src(SensorId::BitcoindRpc, fixture_src(OLD).backend),
            ));
        },
    ));
    out.push(variant(
        "B3 core-unauthenticated",
        REGTEST,
        all(&CORE, UNKNOWN),
        |f| {
            edit_state(f, "bitcoin-core", |x| with_sensor(x, SensorId::BitcoindRpc));
        },
    ));
    out.push(variant(
        "B4 core-digest-only",
        REGTEST,
        all(&CORE, UNKNOWN),
        |f| {
            edit_state(f, "bitcoin-core", |x| {
                with_method(&with_sensor(x, SensorId::DockerProxy), Method::ImageDigest)
            });
        },
    ));
    out.push(variant(
        "C lnd-bare-version",
        OLD,
        all(&LND_ALL, UNKNOWN),
        |f| {
            edit_state(f, "lnd", |x| with_version(x, Observed::Seen(v("0.18.4"))));
        },
    ));
    let mut d5 = variant("D5 synthetic-backend", "D5", vec![], |_| {});
    // D5's pins are relative to lab-regtest.
    d5.pins = d5_pins();
    out.push(d5);
    let set_host = |f: &mut Vec<Fact>, edit: &dyn Fn(&Fact) -> Fact| edit_one(f, is_host, edit);
    out.push(variant(
        "D arch-unknown",
        "D5",
        vec![(C117346, UNKNOWN)],
        |f| {
            set_host(f, &|x| {
                with_claim(x, host(unknown(FactUnknown::NotChecked)))
            });
        },
    ));
    out.push(variant(
        "D2 arch-from-live-sensor",
        "D5",
        vec![(C117346, UNKNOWN)],
        |f| {
            set_host(f, &|x| with_sensor(x, SensorId::OsRelease));
        },
    ));
    out.push(variant(
        "D3 fs-unrecognised",
        "D5",
        vec![(C117346, UNKNOWN)],
        |f| {
            edit_one(f, is_storage, |x| {
                with_claim(
                    x,
                    Claim::BlockStorage(Observed::Seen(FsKind::Other(OutsideText::new("zfs2")))),
                )
            });
        },
    ));
    out.push(variant(
        "D4 two-cores-live-host",
        "D5",
        vec![(C117346, UNKNOWN)],
        |f| {
            set_host(f, &|x| with_sensor(x, SensorId::OsRelease));
            add_running(
                f,
                "D5",
                "bitcoin-core",
                "b",
                "32.1",
                fixture_src(REGTEST),
                Method::UserEntered,
            );
        },
    ));
    out.push(variant("E one-package-unknown", "D5", vec![], |f| {
        edit_one(
            f,
            |x| is_xz_row(x, "strfry"),
            |x| {
                with_claim(
                    x,
                    Claim::Package {
                        product: cid("xz-utils"),
                        presence: unknown(FactUnknown::NotChecked),
                        version: unknown(FactUnknown::NotChecked),
                    },
                )
            },
        );
    }));
    out.push(variant("E2 container-state-unknown", "D5", vec![], |f| {
        edit_state(f, "strfry", |x| {
            with_state(x, unknown(FactUnknown::NoReply))
        });
        f.retain(|x| !is_xz_row(x, "strfry"));
    }));
    out.push(variant(
        "E3 package-without-state",
        "D5",
        vec![(XZ, IN)],
        |f| {
            edit_one(
                f,
                |x| is_xz_row(x, "strfry"),
                |x| with_claim(x, package_claim("xz-utils", "5.6.1", "")),
            );
            remove_state(f, "strfry", "");
        },
    ));
    out.push(variant("E4 fixed-plus-unidentified", "D5", vec![], |f| {
        f.push(fact(
            Subject::Host,
            unrecognized(&["strfry"]),
            fixture_src(REGTEST),
        ));
    }));
    out.push(variant(
        "E5 fixed-plus-untrusted-absence",
        "D5",
        vec![],
        |f| {
            edit_one(
                f,
                |x| is_xz_row(x, "strfry"),
                |x| with_sensor(x, SensorId::DockerProxy),
            );
        },
    ));
    out.push(variant(
        "E6 fixed-plus-reply-notfound-container",
        "D5",
        vec![],
        |f| {
            make_not_found(
                f,
                "D5",
                "strfry",
                Some((SensorId::Nip11, Method::ServiceReply)),
            );
        },
    ));
    let btcpay_pins = vec![(BTCPAY_CVE, UNKNOWN), (BTCPAY, UNKNOWN)];
    out.push(variant(
        "F btcpay-coverage-incomplete",
        OLD,
        btcpay_pins.clone(),
        |f| {
            edit_state(f, "btcpay-server", |x| {
                with_state(x, unknown(FactUnknown::IncompleteCoverage))
            });
        },
    ));
    out.push(variant(
        "S1 reply-sourced-notfound",
        OLD,
        btcpay_pins.clone(),
        |f| {
            edit_state(f, "btcpay-server", |x| with_sensor(x, SensorId::Nip11));
        },
    ));
    out.push(variant(
        "S2 valueless-fixture-beside-reply-notfound",
        OLD,
        btcpay_pins,
        |f| {
            edit_state(f, "btcpay-server", |x| {
                with_state(x, unknown(FactUnknown::NotChecked))
            });
            f.push(fact(
                svc("btcpay-server"),
                not_found(
                    "btcpay-server",
                    "the relay says there is none",
                    Method::ServiceReply,
                ),
                src(SensorId::Nip11, fixture_src(OLD).backend),
            ));
        },
    ));
    let lnd_only_unknown = all(&LND_ONLY, UNKNOWN);
    out.push(variant(
        "G lit-bundle",
        OLD,
        lnd_only_unknown.clone(),
        |f| {
            edit_state(f, "lnd", |x| {
                with_version(x, unknown(FactUnknown::NotChecked))
            });
            replace_state(
                f,
                "lightning-terminal",
                "",
                fact(
                    svc("lightning-terminal"),
                    running("lightning-terminal", "0.14.1-alpha", Method::UserEntered),
                    old_fixture(),
                ),
            );
            replace_state(
                f,
                "tapd",
                "",
                fact(
                    svc("tapd"),
                    service_claim(
                        "tapd",
                        Observed::Seen(ServiceState::Running),
                        unknown(FactUnknown::NotChecked),
                        Method::UserEntered,
                    ),
                    old_fixture(),
                ),
            );
        },
    ));
    out.push(variant("G2 lit-only", OLD, lnd_only_unknown.clone(), |f| {
        make_not_found(f, OLD, "lnd", None);
        replace_state(
            f,
            "lightning-terminal",
            "",
            fact(
                svc("lightning-terminal"),
                running("lightning-terminal", "0.14.1-alpha", Method::UserEntered),
                old_fixture(),
            ),
        );
    }));
    let mut g3_pins = lnd_only_unknown.clone();
    g3_pins.push((TAPD, IN));
    out.push(variant("G3 lit-beside-fixed-lnd", REGTEST, g3_pins, |f| {
        remove_state(f, "lightning-terminal", "");
        add_running(
            f,
            REGTEST,
            "lightning-terminal",
            "",
            "0.14.1-alpha",
            hand_src(REGTEST),
            Method::UserEntered,
        );
    }));
    out.push(variant(
        "G4 lnd-absent-lit-unchecked",
        OLD,
        all(&LND_ALL, UNKNOWN),
        |f| {
            make_not_found(f, OLD, "lnd", None);
            remove_state(f, "lightning-terminal", "");
        },
    ));
    out.push(variant(
        "G5 lnd-fixed-lit-unchecked",
        REGTEST,
        all(&LND_ALL, UNKNOWN),
        |f| {
            remove_state(f, "lightning-terminal", "");
        },
    ));
    out.push(variant(
        "G6 lnd-fixed-lit-reply-notfound",
        REGTEST,
        all(&LND_ALL, UNKNOWN),
        |f| {
            edit_state(f, "lightning-terminal", |x| with_sensor(x, SensorId::Nip11));
        },
    ));
    let mut h = variant("H knots-fork", REGTEST, all(&CORE, UNKNOWN), |f| {
        add_running(
            f,
            REGTEST,
            "knots-test",
            "",
            "28.1",
            hand_src(REGTEST),
            Method::UserEntered,
        );
        make_not_found(f, REGTEST, "bitcoin-core", None);
    });
    h.products = products_with(vec![knots_product()]);
    out.push(h);
    let mut i_pins = all(&[C52911, C46598, C62859, C62861, C117346, C117349], IN);
    i_pins.extend(all(&[C35202, C52922], UNKNOWN));
    out.push(variant("I two-cores", REGTEST, i_pins, |f| {
        add_running(
            f,
            REGTEST,
            "bitcoin-core",
            "b",
            "28.1",
            hand_src(REGTEST),
            Method::UserEntered,
        );
    }));
    out.push(variant(
        "J lnd-rc",
        REGTEST,
        vec![(BRONTIDE, UNKNOWN), (DNS, IN), (GOSSIP, IN)],
        |f| {
            edit_state(f, "lnd", |x| {
                with_version(x, Observed::Seen(v("0.20.0-beta.rc1")))
            });
        },
    ));
    out.push(variant(
        "K nutshell-unauthenticated",
        REGTEST,
        vec![(PYSEC, UNKNOWN)],
        |f| {
            edit_state(f, "nutshell", |x| with_sensor(x, SensorId::Nut06));
        },
    ));
    out.push(variant(
        "K2 nutshell-unauthenticated-flags",
        OLD,
        vec![],
        |f| {
            edit_state(f, "nutshell", |x| {
                with_method(&with_sensor(x, SensorId::Nut06), Method::ServiceReply)
            });
        },
    ));
    out.push(variant(
        "K3 nutshell-sources-disagree",
        "D5",
        vec![(PYSEC, IN)],
        |f| {
            edit_state(f, "nutshell", |x| {
                with_version(x, Observed::Seen(v("0.17.0")))
            });
            f.push(fact(
                svc("nutshell"),
                running("nutshell", "0.21.0", Method::ServiceReply),
                src(SensorId::Nut06, fixture_src(REGTEST).backend),
            ));
        },
    ));
    out.push(variant(
        "K3b nutshell-reply-older",
        "D5",
        vec![(PYSEC, IN)],
        |f| {
            f.push(fact(
                svc("nutshell"),
                running("nutshell", "0.17.0", Method::ServiceReply),
                src(SensorId::Nut06, fixture_src(REGTEST).backend),
            ));
        },
    ));
    let k4_reply = || {
        fact(
            svc("nutshell"),
            running("nutshell", "0.21.0", Method::ServiceReply),
            src(SensorId::Nut06, hand_src(REGTEST).backend),
        )
    };
    out.push(variant("K4 nutshell-corroborated", REGTEST, vec![], |f| {
        f.push(k4_reply());
    }));
    out.push(variant(
        "K5 nutshell-fixture-version-unknown",
        REGTEST,
        vec![(PYSEC, UNKNOWN)],
        |f| {
            f.push(k4_reply());
            edit_one(
                f,
                |x| {
                    on_instance(x, "nutshell", "")
                        && is_state(x)
                        && x.source.sensor == SensorId::LabManifest
                },
                |x| with_version(x, unknown(FactUnknown::Unparsable)),
            );
        },
    ));
    out.push(variant("L lnd-pinned-tls", REGTEST, vec![], |f| {
        edit_state(f, "lnd", |x| with_source(x, live(SensorId::LndRest)));
    }));
    let mut m = variant(
        "M record-uncertain",
        REGTEST,
        all(&ALL_IDS, UNKNOWN),
        |_| {},
    );
    m.records = Some(copied_records(|v| {
        v["schema_version"] = Value::from("1.8.0")
    }));
    out.push(m);
    out.push(variant(
        "P platform-live-sensor",
        OLD,
        vec![(UMBREL, UNKNOWN)],
        |f| {
            edit_one(f, is_platform, |x| with_sensor(x, SensorId::DockerProxy));
        },
    ));
    out.push(variant(
        "P2 recorded-platform",
        OLD,
        vec![(UMBREL, UNKNOWN)],
        |f| {
            edit_one(f, is_platform, |x| with_source(x, lab_src(OLD)));
        },
    ));
    out.push(variant(
        "P3 platform-on-wrong-subject",
        OLD,
        vec![(UMBREL, UNKNOWN)],
        |f| {
            edit_one(f, is_platform, |x| {
                with_claim(
                    x,
                    Claim::Platform {
                        id: cid("umbrelos"),
                        version: unknown(FactUnknown::NotChecked),
                    },
                )
            });
            f.push(fact(
                svc("lnd"),
                Claim::Platform {
                    id: cid("umbrelos"),
                    version: Observed::Seen(v("1.2.2")),
                },
                old_fixture(),
            ));
        },
    ));
    out.push(variant(
        "D7 synthetic-core-recorded-host",
        REGTEST,
        vec![(C117349, OUT)],
        |f| {
            edit_state(f, "bitcoin-core", |x| {
                with_method(&with_source(x, fixture_src(REGTEST)), Method::UserEntered)
            });
        },
    ));
    let old_labels = base_labels(OLD);
    let raised: Vec<(&'static str, &'static str)> = ALL_IDS
        .iter()
        .filter(|id| is_clear(&old_labels[**id]))
        .map(|id| (*id, UNKNOWN))
        .collect();
    let mut m2 = variant("M2 record-schema-unreadable", OLD, raised.clone(), |_| {});
    m2.records = Some(copied_records(|v| v["schema_version"] = Value::from(1)));
    out.push(m2);
    let mut m3 = variant("M3 record-schema-null", OLD, raised, |_| {});
    m3.records = Some(copied_records(|v| v["schema_version"] = Value::Null));
    out.push(m3);
    out.push(variant("K6 nutshell-absent-but-seen", OLD, vec![], |f| {
        make_not_found(f, OLD, "nutshell", None);
        f.push(fact(
            svc("nutshell"),
            service_claim(
                "nutshell",
                unknown(FactUnknown::NoReply),
                Observed::Seen(v("0.17.0")),
                Method::ServiceReply,
            ),
            src(SensorId::Nut06, fixture_src(OLD).backend),
        ));
    }));
    // Uncounted test setups.
    let mut g2b = variant("G2b lit-only-second-terminal", OLD, lnd_only_unknown, |f| {
        make_not_found(f, OLD, "lnd", None);
        replace_state(
            f,
            "lightning-terminal",
            "",
            fact(
                svc("lightning-terminal"),
                running("lightning-terminal", "0.14.1-alpha", Method::UserEntered),
                old_fixture(),
            ),
        );
        f.push(fact(
            Subject::Service(inst("lightning-terminal", "b")),
            not_found("lightning-terminal", SYNTHETIC_ABSENT, Method::UserEntered),
            old_fixture(),
        ));
    });
    g2b.counted = false;
    out.push(g2b);
    let mut lb = variant(
        "LB lnd-b-chain-only",
        REGTEST,
        all(&LND_ALL, UNKNOWN),
        |f| {
            f.push(fact(
                Subject::Service(inst("lnd", "b")),
                Claim::Chain(Observed::Seen(Chain::Regtest)),
                hand_src(REGTEST),
            ));
        },
    );
    lb.counted = false;
    out.push(lb);
    out
}

// ------------------------------------------------------------ verdicts

pub const AFFECTED: &str = "affected";
pub const POSSIBLY: &str = "possibly-affected";
pub const NOT_AFFECTED: &str = "not-affected";
pub const MET: &str = "met";
pub const NOT_MET: &str = "not-met";

/// One pair's three Judge B labels: result, version and condition.
pub type Labels = (String, String, String);

pub fn labels_of(v: &PairVerdict) -> Labels {
    (
        v.result().label().to_string(),
        v.version().label().to_string(),
        v.condition().label().to_string(),
    )
}

/// The answer key's three labels for every advisory of one Judge B setup.
pub fn expected_verdicts(setup: &str) -> BTreeMap<String, Labels> {
    judge_b_expects(&judge_b_doc())
        .into_iter()
        .filter(|e| e.setup == setup)
        .map(|e| (e.advisory, (e.result, e.version, e.condition)))
        .collect()
}

/// A verdict pin: the pair is compared on its result, and on its version or
/// condition label only where the pin names one.
#[derive(Clone, Copy, Debug)]
pub struct VerdictPin {
    pub advisory: &'static str,
    pub result: &'static str,
    pub version: Option<&'static str>,
    pub condition: Option<&'static str>,
}

pub fn pin(advisory: &'static str, result: &'static str) -> VerdictPin {
    VerdictPin {
        advisory,
        result,
        version: None,
        condition: None,
    }
}

pub fn pin_cond(
    advisory: &'static str,
    result: &'static str,
    condition: &'static str,
) -> VerdictPin {
    VerdictPin {
        condition: Some(condition),
        ..pin(advisory, result)
    }
}

pub fn pins(ids: &[&'static str], result: &'static str) -> Vec<VerdictPin> {
    ids.iter().map(|id| pin(id, result)).collect()
}

/// One condition variant of design M8a section 5.4, or one form of it (CV15's
/// interceptor on and off; CV18's H, G2 and G3).
#[derive(Clone)]
pub struct CondVariant {
    pub name: &'static str,
    pub form: &'static str,
    /// The id on this setup's recorded facts. CV16b has its own id.
    pub id: &'static str,
    /// The setup every unpinned pair must equal.
    pub base: &'static str,
    pub facts: Vec<Fact>,
    pub products: Products,
    /// Records read from copies; `None` reads the corpus.
    pub records: Option<Vec<Record>>,
    /// A record standing in for a corpus id: (its id, the id it is compared with).
    pub renamed: Vec<(&'static str, &'static str)>,
    pub pins: Vec<VerdictPin>,
}

impl CondVariant {
    pub fn setup(&self) -> Setup {
        setup(self.id, self.facts.clone())
    }
    pub fn records(&self) -> Vec<Record> {
        self.records.clone().unwrap_or_else(corpus)
    }
    pub fn verdicts(&self) -> Vec<PairVerdict> {
        verdicts(&self.setup(), &self.products, &self.records())
    }
    pub fn short(&self) -> &'static str {
        self.name.split(' ').next().unwrap()
    }
    /// The name with its form, for messages.
    pub fn title(&self) -> String {
        if self.form.is_empty() {
            self.name.to_string()
        } else {
            format!("{} ({})", self.name, self.form)
        }
    }
    /// The base id an advisory of this variant is compared with.
    pub fn base_advisory<'a>(&self, id: &'a str) -> &'a str {
        self.renamed
            .iter()
            .find(|(new, _)| *new == id)
            .map_or(id, |(_, old)| old)
    }
}

/// Checks one variant form's verdicts against its pins and its base: a pinned
/// pair on its result and named labels, every other pair on all three labels.
pub fn check_pins(v: &CondVariant) -> Vec<String> {
    check_pins_on(v, &v.verdicts())
}

/// [`check_pins`] over verdicts already produced for the variant. There is one
/// pair per record of the variant, each id once (Astra L3 r1: a dropped
/// unpinned pair escaped the loop below).
pub fn check_pins_on(v: &CondVariant, produced: &[PairVerdict]) -> Vec<String> {
    let base = if v.base == LS_OLD {
        // Both live deltas must leave all three labels of every other pair
        // unchanged from ls-old. Its exact verdicts have a separate hand-written key.
        let products = reviewed_products();
        verdicts(&live_setup(LS_OLD, &products), &products, &corpus())
            .iter()
            .map(|p| (p.advisory().as_str().to_owned(), labels_of(p)))
            .collect()
    } else {
        expected_verdicts(v.base)
    };
    let mut out = Vec::new();
    let ids: BTreeSet<&str> = produced.iter().map(|p| p.advisory().as_str()).collect();
    let records = v.records().len();
    if produced.len() != records || ids.len() != records {
        out.push(format!(
            "{}: {} pairs with {} ids for {records} records",
            v.title(),
            produced.len(),
            ids.len()
        ));
    }
    for p in &v.pins {
        if !ids.contains(p.advisory) {
            out.push(format!("{}: no pair {}", v.title(), p.advisory));
        }
    }
    for pair in produced {
        let id = pair.advisory().as_str();
        let (result, version, condition) = labels_of(pair);
        let at = format!("{} x {id}", v.title());
        match v.pins.iter().find(|p| p.advisory == id) {
            Some(p) => {
                let want = (
                    p.result,
                    p.version.unwrap_or(&version),
                    p.condition.unwrap_or(&condition),
                );
                if (result.as_str(), version.as_str(), condition.as_str()) != want {
                    out.push(format!(
                        "{at}: got {result}/{version}/{condition}, pinned {want:?}"
                    ));
                }
            }
            None => {
                let want = &base[v.base_advisory(id)];
                if (&result, &version, &condition) != (&want.0, &want.1, &want.2) {
                    out.push(format!(
                        "{at}: got {result}/{version}/{condition}, the base has {want:?}"
                    ));
                }
            }
        }
    }
    out
}

fn cond_variant(
    name: &'static str,
    form: &'static str,
    base: &'static str,
    pins: Vec<VerdictPin>,
    edit: impl FnOnce(&mut Vec<Fact>),
) -> CondVariant {
    let before = base_facts(base);
    let mut facts = before.clone();
    edit(&mut facts);
    follow_inventory(
        name,
        base,
        &before,
        &mut facts,
        declared_rows(name).as_deref(),
    );
    CondVariant {
        name,
        form,
        id: base,
        base,
        facts,
        products: judge_b_products(),
        records: None,
        renamed: Vec::new(),
        pins,
    }
}

/// A form built from one of R7's variants (its facts, products and records).
fn from_variant(
    name: &'static str,
    form: &'static str,
    of: &str,
    pins: Vec<VerdictPin>,
) -> CondVariant {
    let v = by_name(&variants(), of).clone();
    CondVariant {
        name,
        form,
        id: base_id(v.base),
        base: base_id(v.base),
        facts: v.facts,
        products: v.products,
        records: v.records,
        renamed: Vec::new(),
        pins,
    }
}

/// Every corpus record, with the one named `id` replaced.
pub fn corpus_with(id: &str, replacement: Record) -> Vec<Record> {
    corpus()
        .into_iter()
        .map(|r| {
            if r.reviewed_id() == Some(id) {
                replacement.clone()
            } else {
                r
            }
        })
        .collect()
}

/// CV13's record: x_cln's bytes under a test-local id, with the unreadable
/// mark `"yes"`; its rows are its own, so its withheld row is that mark.
pub fn cln_withheld_yes() -> Record {
    let mut j = corpus_json(CLN);
    j["id"] = Value::from("x_test-cln-withheld-yes");
    j["database_specific"]["details_withheld_by_vendor"] = Value::from("yes");
    Record::__test_only_parse_as_new_corpus_record(j.to_string().as_bytes(), NewRecord::default())
        .expect("CV13's record parses")
}

pub fn is_setup_chain(f: &Fact) -> bool {
    f.subject == Subject::Setup && matches!(f.claim, Claim::Chain(_))
}

/// A setting fact.
pub fn setting(subject: Subject, key: &str, value: &str, source: FactSource) -> Fact {
    fact(
        subject,
        Claim::Setting {
            key: gd_core::SettingId::parse(key).unwrap(),
            value: row_value(value),
        },
        source,
    )
}

/// "My Coldcard is another model": `hardware_model` False on `Setup`.
pub fn other_model(source: FactSource) -> Fact {
    let (key, value) = condition_setting("hardware_model", Some("Mk2,Mk3,Mk4,Mk5,Q"), false)
        .expect("the model row maps");
    fact(
        Subject::Setup,
        Claim::Setting {
            key,
            value: Observed::Seen(value),
        },
        source,
    )
}

pub fn exposure(
    catalog: &str,
    name: &str,
    port: u16,
    proto: Proto,
    reach: Reach,
    source: FactSource,
) -> Fact {
    fact(
        Subject::Service(inst(catalog, name)),
        Claim::Exposure {
            port,
            proto,
            reach: Observed::Seen(reach),
        },
        source,
    )
}

/// The 40 condition variants of design M8a section 5.4 (Revision 17),
/// built once per test binary.
pub fn condition_variants() -> Vec<CondVariant> {
    static VARIANTS: OnceLock<Vec<CondVariant>> = OnceLock::new();
    VARIANTS.get_or_init(build_condition_variants).clone()
}

/// The variant names (without forms) counted here.
pub const CONDITION_VARIANTS: usize = 40;

#[allow(clippy::too_many_lines)]
fn build_condition_variants() -> Vec<CondVariant> {
    let old = || fixture_src(OLD);
    let mut out = Vec::new();
    out.push(cond_variant(
        "CV1 templates-unknown",
        "",
        OLD,
        vec![pin(C62861, POSSIBLY)],
        |f| set_setting(f, "node_builds_block_templates", "unknown"),
    ));
    out.push(cond_variant("CV2 inbound-false", "", OLD, vec![], |f| {
        f.push(setting(
            svc("bitcoin-core"),
            "accepts_inbound_p2p",
            "false",
            old(),
        ));
    }));
    let signet = |f: &mut Vec<Fact>| {
        edit_one(f, is_setup_chain, |x| {
            with_claim(x, Claim::Chain(Observed::Seen(Chain::Signet)))
        });
    };
    out.push(cond_variant(
        "CV3 signet-dns",
        "",
        OLD,
        vec![pin(DNS, AFFECTED)],
        signet,
    ));
    out.push(cond_variant(
        "CV4 lnd-stopped",
        "",
        OLD,
        vec![
            pin(BRONTIDE, POSSIBLY),
            pin_cond(GOSSIP, NOT_AFFECTED, UNKNOWN),
            pin_cond(C38359, NOT_AFFECTED, UNKNOWN),
        ],
        |f| {
            edit_state(f, "lnd", |x| {
                with_state(x, Observed::Seen(ServiceState::Stopped))
            })
        },
    ));
    let mut cv5 = cond_variant(
        "CV5 made-up-condition",
        "",
        OLD,
        vec![pin(C52911, POSSIBLY)],
        |_| {},
    );
    let made_up = corpus_copy(C52911, |j| {
        j["database_specific"]["guard_dog"]["conditions"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"fact": "chain_has_dns_seeds"}));
    });
    cv5.records = Some(corpus_with(C52911, made_up.parsed().unwrap().clone()));
    out.push(cv5);
    out.push(from_variant(
        "CV6 lnd-unidentified",
        "",
        "A",
        pins(&LND_ALL, POSSIBLY),
    ));
    out.push(cond_variant(
        "CV6b lnd-state-unknown",
        "",
        OLD,
        pins(&LND_ALL, POSSIBLY),
        |f| {
            edit_state(f, "lnd", |x| {
                with_version(
                    &with_state(x, unknown(FactUnknown::NoReply)),
                    unknown(FactUnknown::NoReply),
                )
            });
        },
    ));
    out.push(cond_variant(
        "CV7 chain-from-bitcoind",
        "",
        OLD,
        vec![pin(DNS, POSSIBLY)],
        |f| {
            f.retain(|x| !is_setup_chain(x));
            f.push(fact(
                svc("bitcoin-core"),
                Claim::Chain(Observed::Seen(Chain::Regtest)),
                src(SensorId::BitcoindRpc, old().backend),
            ));
        },
    ));
    out.push(cond_variant(
        "CV7b chain-reply-on-lnd",
        "",
        OLD,
        vec![pin(DNS, POSSIBLY)],
        |f| {
            f.retain(|x| !is_setup_chain(x));
            f.push(fact(
                svc("lnd"),
                Claim::Chain(Observed::Seen(Chain::Regtest)),
                src(SensorId::LndRest, old().backend),
            ));
        },
    ));
    out.push(cond_variant(
        "CV8 two-cores-settings",
        "",
        OLD,
        vec![pin_cond(C62859, POSSIBLY, UNKNOWN), pin(C62861, AFFECTED)],
        |f| {
            add_running(
                f,
                OLD,
                "bitcoin-core",
                "b",
                "28.1",
                old(),
                Method::UserEntered,
            );
        },
    ));
    // Alby Hub running at the record's lowest affected version (its first
    // `introduced` above 0): 1.7.0. It has no catalog ports, so no exposure fact.
    let alby = |f: &mut Vec<Fact>| {
        replace_state(
            f,
            "alby-hub",
            "",
            fact(
                svc("alby-hub"),
                running("alby-hub", "1.7.0", Method::UserEntered),
                fixture_src(OLD),
            ),
        );
    };
    out.push(cond_variant(
        "CV9 alby-port-unchecked",
        "",
        OLD,
        vec![pin(ALBY, POSSIBLY)],
        alby,
    ));
    out.push(cond_variant(
        "CV9b alby-exposed",
        "",
        OLD,
        vec![pin(ALBY, AFFECTED)],
        |f| {
            alby(f);
            f.push(exposure(
                "alby-hub",
                "",
                8080,
                Proto::Tcp,
                Reach::Internet,
                old(),
            ));
        },
    ));
    out.push(cond_variant(
        "CV9c alby-udp-only",
        "",
        OLD,
        vec![pin_cond(ALBY, POSSIBLY, UNKNOWN)],
        |f| {
            alby(f);
            f.push(exposure(
                "alby-hub",
                "",
                8080,
                Proto::Udp,
                Reach::NotListening,
                old(),
            ));
        },
    ));
    out.push(cond_variant(
        "CV9d alby-recorded-not-published",
        "",
        OLD,
        vec![pin_cond(ALBY, POSSIBLY, UNKNOWN)],
        |f| {
            alby(f);
            f.push(exposure(
                "alby-hub",
                "",
                8080,
                Proto::Tcp,
                Reach::Localhost,
                lab_src(OLD),
            ));
        },
    ));
    out.push(cond_variant(
        "CV9e alby-other-port-cleared",
        "",
        OLD,
        vec![pin_cond(ALBY, POSSIBLY, UNKNOWN)],
        |f| {
            alby(f);
            f.push(exposure(
                "alby-hub",
                "",
                3000,
                Proto::Tcp,
                Reach::NotListening,
                old(),
            ));
            f.push(exposure(
                "alby-hub",
                "",
                3000,
                Proto::Udp,
                Reach::NotListening,
                old(),
            ));
        },
    ));
    out.push(cond_variant(
        "CV10 interceptor-without-tapd",
        "",
        OLD,
        vec![pin(TAPD, AFFECTED)],
        |f| set_setting(f, INTERCEPTOR_KEY, "true"),
    ));
    let gatewayd = |f: &mut Vec<Fact>| {
        remove_state(f, "gatewayd", "");
        add_running(
            f,
            REGTEST,
            "gatewayd",
            "",
            "0.10.0",
            hand_src(REGTEST),
            Method::UserEntered,
        );
    };
    let cv11_pins = || {
        vec![
            pin_cond(FEDIMINT, POSSIBLY, UNKNOWN),
            pin(COLDCARD, POSSIBLY),
            pin_cond(TAPD, NOT_AFFECTED, UNKNOWN),
        ]
    };
    out.push(cond_variant(
        "CV11 gatewayd-only",
        "",
        REGTEST,
        cv11_pins(),
        gatewayd,
    ));
    out.push(cond_variant(
        "CV11b gatewayd-unreadable",
        "",
        REGTEST,
        cv11_pins(),
        |f| {
            gatewayd(f);
            edit_state(f, "gatewayd", |x| {
                with_state(x, unknown(FactUnknown::NoReply))
            });
        },
    ));
    let mut cv12 = cond_variant(
        "CV12 curation-unreadable",
        "",
        OLD,
        vec![pin(C62859, POSSIBLY)],
        |_| {},
    );
    let unreadable = corpus_copy(C62859, |j| {
        j["database_specific"]["guard_dog"] = Value::from("x");
    });
    cv12.records = Some(corpus_with(C62859, unreadable.parsed().unwrap().clone()));
    out.push(cv12);
    let mut cv13 = cond_variant(
        "CV13 withheld-unreadable",
        "",
        OLD,
        vec![pin("x_test-cln-withheld-yes", POSSIBLY)],
        |_| {},
    );
    cv13.records = Some(corpus_with(CLN, cln_withheld_yes()));
    cv13.renamed = vec![("x_test-cln-withheld-yes", CLN)];
    out.push(cv13);
    out.push(cond_variant(
        "CV14 signet-nobootstrap-set",
        "",
        OLD,
        vec![pin(DNS, NOT_AFFECTED)],
        |f| {
            signet(f);
            set_setting(f, "option_disabled__nobootstrap", "false");
        },
    ));
    let tapd_at = |version: &'static str| {
        move |f: &mut Vec<Fact>| {
            replace_state(
                f,
                "tapd",
                "",
                fact(
                    svc("tapd"),
                    running("tapd", version, Method::UserEntered),
                    fixture_src(OLD),
                ),
            );
        }
    };
    out.push(cond_variant(
        "CV15 tapd-interceptor",
        "true",
        OLD,
        vec![pin(TAPD, AFFECTED)],
        |f| {
            tapd_at("0.5.0")(f);
            f.push(setting(svc("tapd"), INTERCEPTOR_KEY, "true", old()));
        },
    ));
    out.push(cond_variant(
        "CV15 tapd-interceptor",
        "false",
        OLD,
        vec![pin_cond(TAPD, POSSIBLY, UNKNOWN)],
        |f| {
            tapd_at("0.5.0")(f);
            f.push(setting(svc("tapd"), INTERCEPTOR_KEY, "false", old()));
        },
    ));
    out.push(cond_variant(
        "CV15b tapd-interceptor-setup-false",
        "",
        OLD,
        vec![pin(TAPD, NOT_AFFECTED)],
        tapd_at("0.5.0"),
    ));
    out.push(cond_variant(
        "CV15c fixed-tapd-interceptor-mixed",
        "",
        OLD,
        vec![pin_cond(TAPD, AFFECTED, MET)],
        |f| {
            tapd_at("0.5.1")(f);
            f.push(setting(svc("tapd"), INTERCEPTOR_KEY, "true", old()));
        },
    ));
    let live_products = reviewed_products();
    let live_variant = |name, id| CondVariant {
        name,
        form: "",
        id,
        base: LS_OLD,
        facts: live_setup(id, &live_products).facts().to_vec(),
        products: live_products.clone(),
        records: None,
        renamed: Vec::new(),
        pins: pins(&LND_ALL, POSSIBLY),
    };
    let mut silent = live_variant("CV16 ls-old-lnd-silent", LS_OLD);
    edit_state(&mut silent.facts, "lnd", |x| {
        with_version(
            &with_state(x, unknown(FactUnknown::NoReply)),
            unknown(FactUnknown::NoReply),
        )
    });
    out.push(silent);
    let mut shared = live_variant("CV16b ls-old-shared-port", LS_SHARED);
    shared.pins.push(pin(ALBY, POSSIBLY));
    out.push(shared);
    out.push(cond_variant(
        "CV17 no-chain-fact",
        "",
        OLD,
        vec![pin(DNS, POSSIBLY)],
        |f| {
            signet(f);
            f.retain(|x| !is_setup_chain(x));
        },
    ));
    let mut h = pins(&CORE, POSSIBLY);
    h.push(pin(COLDCARD, POSSIBLY));
    h.push(pin_cond(TAPD, NOT_AFFECTED, UNKNOWN));
    out.push(from_variant("CV18 components-at-the-verdict", "H", "H", h));
    let lit = |dns: &'static str, coldcard: bool| {
        let mut p = pins(&[BRONTIDE, GOSSIP, C38359, TAPD], POSSIBLY);
        p.push(pin(DNS, dns));
        if coldcard {
            p.push(pin(COLDCARD, POSSIBLY));
        }
        p
    };
    out.push(from_variant(
        "CV18 components-at-the-verdict",
        "G2",
        "G2",
        lit(NOT_AFFECTED, false),
    ));
    out.push(from_variant(
        "CV18 components-at-the-verdict",
        "G3",
        "G3",
        lit(POSSIBLY, true),
    ));
    let lnd_b = |f: &mut Vec<Fact>| {
        add_running(
            f,
            REGTEST,
            "lnd",
            "b",
            "0.18.4-beta",
            hand_src(REGTEST),
            Method::UserEntered,
        );
    };
    let cv7c_pins = || {
        vec![
            pin(DNS, POSSIBLY),
            pin(BRONTIDE, AFFECTED),
            pin(GOSSIP, POSSIBLY),
            pin(C38359, POSSIBLY),
            pin(TAPD, POSSIBLY),
            pin(COLDCARD, POSSIBLY),
        ]
    };
    out.push(cond_variant(
        "CV7c second-lnd-recorded-chain",
        "",
        REGTEST,
        cv7c_pins(),
        lnd_b,
    ));
    out.push(cond_variant(
        "CV7d recorded-chain-on-setup",
        "",
        REGTEST,
        cv7c_pins(),
        |f| {
            lnd_b(f);
            f.retain(|x| !matches!(x.claim, Claim::Chain(_)));
            f.push(fact(
                Subject::Setup,
                Claim::Chain(Observed::Seen(Chain::Regtest)),
                lab_src(REGTEST),
            ));
        },
    ));
    out.push(cond_variant(
        "CV19 two-alby-hubs",
        "",
        OLD,
        vec![pin(ALBY, POSSIBLY)],
        |f| {
            alby(f);
            f.push(exposure(
                "alby-hub",
                "",
                8080,
                Proto::Tcp,
                Reach::Localhost,
                old(),
            ));
            add_running(f, OLD, "alby-hub", "b", "1.7.0", old(), Method::UserEntered);
        },
    ));
    let no_seed = |f: &mut Vec<Fact>| remove_setting(f, SEED_KEY);
    out.push(cond_variant(
        "CV20 no-seed-history",
        "",
        OLD,
        vec![pin(COLDCARD, POSSIBLY)],
        no_seed,
    ));
    out.push(cond_variant(
        "CV20b other-model-no-history",
        "",
        OLD,
        vec![pin(COLDCARD, POSSIBLY)],
        |f| {
            no_seed(f);
            replace_state(
                f,
                "coldcard",
                "",
                fact(
                    svc("coldcard"),
                    running("coldcard", "5.5.0", Method::UserEntered),
                    fixture_src(OLD),
                ),
            );
            f.push(other_model(old()));
        },
    ));
    out.push(cond_variant(
        "CV20d other-device-absent-no-history",
        "",
        OLD,
        vec![pin(COLDCARD, POSSIBLY)],
        |f| {
            no_seed(f);
            f.push(other_model(old()));
        },
    ));
    let device_unknown = |f: &mut Vec<Fact>| {
        edit_state(f, "coldcard", |x| {
            with_state(x, unknown(FactUnknown::NoReply))
        });
    };
    out.push(cond_variant(
        "CV20e device-unknown-history-cleared",
        "",
        OLD,
        vec![VerdictPin {
            version: Some(UNKNOWN),
            ..pin(COLDCARD, NOT_AFFECTED)
        }],
        device_unknown,
    ));
    out.push(cond_variant(
        "CV20f device-unknown-model-false",
        "",
        OLD,
        vec![pin(COLDCARD, POSSIBLY)],
        |f| {
            device_unknown(f);
            no_seed(f);
            f.push(other_model(old()));
        },
    ));
    out.push(cond_variant(
        "CV20c history-from-reply",
        "",
        OLD,
        vec![pin(COLDCARD, POSSIBLY)],
        |f| {
            edit_one(
                f,
                |x| setting_key_of(x) == Some(SEED_KEY),
                |x| with_sensor(x, SensorId::Nut06),
            );
        },
    ));
    out.push(cond_variant(
        "CV21 setting-valueless-witness",
        "",
        OLD,
        vec![pin(C62859, POSSIBLY)],
        |f| {
            set_setting(f, "p2p_inbound_or_outbound_peers", "unknown");
            f.push(setting(
                svc("bitcoin-core"),
                "p2p_inbound_or_outbound_peers",
                "false",
                src(SensorId::BitcoindRpc, old().backend),
            ));
        },
    ));
    out.push(from_variant(
        "CVM record-uncertain-verdicts",
        "",
        "M",
        pins(&ALL_IDS, POSSIBLY),
    ));
    let old_results = expected_verdicts(OLD);
    let m2: Vec<VerdictPin> = ALL_IDS
        .iter()
        .map(|id| {
            let result = if old_results[*id].0 == AFFECTED {
                AFFECTED
            } else {
                POSSIBLY
            };
            pin(id, result)
        })
        .collect();
    out.push(from_variant(
        "CVM2 schema-unreadable-verdicts",
        "",
        "M2",
        m2,
    ));
    out
}

/// `cln-image-only` (design M8a, section 5.4): lab-regtest with Core
/// Lightning's fact from `DockerProxy`, back end `Live`, method `ImageName`:
/// accepted by `Setup::new`, and no row lets it clear.
pub fn cln_image_only() -> Vec<Fact> {
    let mut facts = base_facts(REGTEST);
    edit_state(&mut facts, "core-lightning", |x| {
        with_method(
            &with_source(x, live(SensorId::DockerProxy)),
            Method::ImageName,
        )
    });
    facts
}

/// The two Judge B bases and the two live labs. The shared port is already
/// a condition variant (CV16b), so each judge sees that setup once.
pub fn bases() -> impl Iterator<Item = (&'static str, Setup, Products)> {
    let products = judge_b_products();
    [OLD, REGTEST]
        .into_iter()
        .map(move |id| (id, setup(id, base_facts(id)), products.clone()))
        .chain(
            live_shaped()
                .into_iter()
                .filter(|(id, ..)| *id != LS_SHARED),
        )
}

/// The four bases, every condition variant form and `cln-image-only`.
pub fn curation_setups() -> Vec<(String, Setup, Products)> {
    let mut out: Vec<_> = bases()
        .map(|(id, s, products)| (id.to_string(), s, products))
        .collect();
    for v in condition_variants() {
        let s = v.setup();
        // CV12 and CV13 change only the advisory. This judge supplies its
        // own original and copy, so those two runs are exactly the OLD run.
        // Prove the inputs still match before sharing it.
        if matches!(v.short(), "CV12" | "CV13") {
            let (_, old, products) = out.iter().find(|(name, ..)| name == OLD).unwrap();
            assert!(
                s.id() == old.id()
                    && v.products.iter().eq(products.iter())
                    && serde_json::to_vec(s.facts()).unwrap()
                        == serde_json::to_vec(old.facts()).unwrap(),
                "{}: curation inputs differ from {OLD}",
                v.short()
            );
        } else {
            out.push((v.title(), s, v.products));
        }
    }
    out.push((
        "cln-image-only".to_string(),
        setup(REGTEST, cln_image_only()),
        judge_b_products(),
    ));
    out
}

/// Every advisory id, in corpus order.
pub const ALL_IDS: [&str; 23] = [
    XZ, C35202, C38359, UMBREL, C52911, C52922, C46598, C62859, C62861, C117346, C117349,
    BTCPAY_CVE, RTL, PYSEC, ALBY, BTCPAY, CLN, COLDCARD, FEDIMINT, BRONTIDE, DNS, GOSSIP, TAPD,
];

pub fn by_name<'a>(variants: &'a [Variant], prefix: &str) -> &'a Variant {
    variants
        .iter()
        .find(|v| v.name.split(' ').next() == Some(prefix))
        .unwrap_or_else(|| panic!("no variant {prefix}"))
}
