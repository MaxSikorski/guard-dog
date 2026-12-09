//! Phase 2.1, PR 7 (R7): Judge B's version subresults, the variant setups, and
//! the judges that blur, drop and lose facts (design R7, section 4.6).
//!
//! The setups are built only from the `[[setup]]` tables of
//! `fixtures/expected-matches.toml` (`tests/common`); the `[[expect]]` rows are
//! read only to grade.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::*;
use gd_advisories::{
    AnswerSubject, EntryAnswer, EntryOutcome, PresenceGap, Products, Record, Setup,
    UncorroboratedReason, VersionEvidence, pair_version, version_answers,
};
use gd_core::{Claim, Fact, Observed, SensorId, ServiceState, setup_view};
use proptest::prelude::*;

// ------------------------------------------------------------ Judge B

#[test]
fn version_labels_46_of_46() {
    let doc = judge_b_doc();
    let products = judge_b_products();
    let setups: BTreeMap<String, Setup> = judge_b_setups(&doc, &products)
        .into_iter()
        .map(|(id, facts)| (id.clone(), setup(&id, facts)))
        .collect();
    let records = corpus();
    let expects = judge_b_expects(&doc);
    assert_eq!(expects.len(), 46);
    let mut right = 0;
    let mut wrong = Vec::new();
    for e in &expects {
        let rec = records
            .iter()
            .find(|r| r.reviewed_id() == Some(e.advisory.as_str()))
            .unwrap();
        let got = pair_version(&setups[&e.setup], &products, rec).label();
        if pinned("", got, Some(&e.version)) {
            right += 1;
        } else {
            wrong.push(format!(
                "{} x {}: {got}, want {}",
                e.setup, e.advisory, e.version
            ));
        }
    }
    println!("Judge B version subresults: {right}/46");
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert_eq!(right, 46);
}

#[test]
fn local_products_equal_judge_b() {
    let doc = judge_b_doc();
    let rows = doc["product"].as_array().unwrap();
    let catalog = gd_core::catalog::embedded().unwrap();
    for p in local_products() {
        let row = rows
            .iter()
            .filter_map(|r| r.as_table())
            .find(|r| r["id"].as_str() == Some(p.id.as_str()))
            .unwrap();
        let aliases: Vec<String> = row["aliases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap().to_string())
            .collect();
        assert_eq!(p.aliases, aliases);
        let packages: Vec<_> = row["packages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| key(a.as_str().unwrap()))
            .collect();
        assert_eq!(p.packages, packages);
        assert!(catalog.get(p.id.as_str()).is_none());
    }
}

// ------------------------------------------------------------ variants

fn variant_labels(v: &Variant) -> BTreeMap<String, String> {
    labels(&v.setup(), &v.products, &v.records())
}

#[test]
fn variants_pin_their_labels() {
    let all = variants();
    assert_eq!(all.iter().filter(|v| v.counted).count(), 45);
    let mut failures = Vec::new();
    for v in &all {
        let mut want = base_labels_for(v.base);
        for (id, label) in &v.pins {
            want.insert(id.to_string(), label.to_string());
        }
        let got = variant_labels(v);
        for (id, label) in &want {
            if got.get(id) != Some(label) {
                failures.push(format!(
                    "{}: {id} is {:?}, pinned {label}",
                    v.name,
                    got.get(id)
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

fn answers_of(v: &Variant, id: &str) -> Vec<EntryAnswer> {
    let rec = v
        .records()
        .into_iter()
        .find(|r| r.reviewed_id() == Some(id))
        .unwrap();
    version_answers(&v.setup(), &v.products, &rec)
}

fn has(a: &[EntryAnswer], subject: &AnswerSubject, outcome: &EntryOutcome) -> bool {
    a.iter()
        .any(|x| x.subject() == subject && x.outcome() == outcome)
}

fn pkg(inside: &str) -> AnswerSubject {
    AnswerSubject::Package {
        inside: inst(inside, ""),
        product: cid("xz-utils"),
    }
}

fn presence_unknown(gap: PresenceGap) -> EntryOutcome {
    EntryOutcome::PresenceUnknown(gap)
}

#[test]
fn variants_pin_their_answers() {
    let all = variants();
    let v = |name: &str| by_name(&all, name);
    let nc = presence_unknown(PresenceGap::NotChecked);
    let ic = presence_unknown(PresenceGap::IncompleteCoverage);
    let product = AnswerSubject::Product(cid("xz-utils"));
    assert!(has(&answers_of(v("E"), XZ), &pkg("strfry"), &nc));
    assert!(has(&answers_of(v("E2"), XZ), &pkg("strfry"), &nc));
    assert!(has(&answers_of(v("E4"), XZ), &product, &ic));
    let e5 = answers_of(v("E5"), XZ);
    assert!(has(&e5, &pkg("strfry"), &ic) && has(&e5, &product, &ic));
    assert!(has(&answers_of(v("E6"), XZ), &pkg("strfry"), &nc));
    // D5: every container answer clears; only the host stays open.
    let d5 = answers_of(v("D5"), XZ);
    for inside in ["bitcoin-core", "core-lightning", "nutshell"] {
        assert!(
            d5.iter().any(|a| a.subject() == &pkg(inside)
                && a.outcome() == &EntryOutcome::Version(VersionEvidence::OutOfRange)),
            "{inside}"
        );
    }
    assert_eq!(
        d5.iter()
            .filter(|a| matches!(a.outcome(), EntryOutcome::PresenceUnknown(_)))
            .count(),
        1
    );
    assert!(has(
        &d5,
        &product,
        &presence_unknown(PresenceGap::HostUnchecked)
    ));
    // P2: the recorded platform literal is no exclusion.
    assert!(has(
        &answers_of(v("P2"), UMBREL),
        &AnswerSubject::Platform(cid("umbrelos")),
        &nc
    ));
    // K5: an uncorroborated version is never shown.
    let k5 = answers_of(v("K5"), PYSEC);
    assert!(k5.iter().all(|a| a.shown().is_none()));
    // H: bitcoin-core is witnessed absent, and only the fork answers.
    let h = v("H");
    for id in CORE_UNSCOPED {
        let a = answers_of(h, id);
        assert_eq!(a.len(), 1, "{id}");
        assert_eq!(
            a[0].outcome(),
            &EntryOutcome::ForkUnmapped {
                fork: cid("knots-test"),
                upstream: cid("bitcoin-core")
            },
            "{id}"
        );
        assert_eq!(
            a[0].subject(),
            &AnswerSubject::Instance(inst("knots-test", ""))
        );
    }
    let a = answers_of(h, C117346);
    assert_eq!(a.len(), 2);
    assert!(
        a.iter()
            .any(|x| x.entry() == 0 && matches!(x.outcome(), EntryOutcome::ForkUnmapped { .. }))
    );
    assert!(
        a.iter()
            .any(|x| x.entry() == 1 && x.outcome() == &EntryOutcome::ScopeUnknown { model: false })
    );
    let x = answers_of(h, XZ);
    assert!(!x.iter().any(|a| a.subject() == &pkg("bitcoin-core")));
    assert!(has(&x, &pkg("knots-test"), &ic));
    // K6: the reply's seen version keeps nutshell in the search and flags.
    let k6 = answers_of(v("K6"), PYSEC);
    assert!(has(
        &k6,
        &AnswerSubject::Instance(inst("nutshell", "")),
        &presence_unknown(PresenceGap::Conflict)
    ));
    // B3, K: replies are never witnesses.
    assert!(
        answers_of(v("K"), PYSEC).iter().any(|a| a.outcome()
            == &EntryOutcome::Uncorroborated(UncorroboratedReason::NoClearingSource))
    );
}

// ------------------------------------------------------------ judged setups

/// A judged setup: its name, facts, products and records.
struct Judged {
    name: String,
    id: &'static str,
    facts: Vec<Fact>,
    products: Products,
    records: Vec<Record>,
}

impl Judged {
    fn setup(&self, facts: Vec<Fact>) -> Setup {
        setup(self.id, facts)
    }
    fn base(&self) -> Setup {
        self.setup(self.facts.clone())
    }
    fn labels(&self, facts: Vec<Fact>) -> BTreeMap<String, String> {
        labels(&self.setup(facts), &self.products, &self.records)
    }
}

/// Both base setups, the 45 variants and the uncounted test setups, each in its
/// setup's canonical fact order (so indices are `FactRef` indices).
fn judged() -> Vec<Judged> {
    let products = judge_b_products();
    let records = corpus();
    let mut out: Vec<Judged> = [OLD, REGTEST]
        .into_iter()
        .map(|id| Judged {
            name: id.to_string(),
            id,
            facts: setup(id, base_facts(id)).facts().to_vec(),
            products: products.clone(),
            records: records.clone(),
        })
        .collect();
    for v in variants() {
        out.push(Judged {
            name: v.name.to_string(),
            id: base_id(v.base),
            facts: v.setup().facts().to_vec(),
            records: v.records(),
            products: v.products,
        });
    }
    out
}

/// Whether any decision's consulted facts disagree: two seen values that differ
/// or a recorded disagreement on one subject's version, state, package, chain,
/// storage or setting; a seen platform or word size that differs; an absence
/// beside a fact that says the instance answered; or a disagreement note.
fn has_disagreement(s: &Setup) -> bool {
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
    for f in facts {
        let at = serde_json::to_string(&f.subject).unwrap();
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
    let differ = values.values().any(|v| v.len() > 1);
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

const DISAGREEING: [&str; 3] = ["K3", "K3b", "K6"];

fn short(name: &str) -> &str {
    name.split(' ').next().unwrap()
}

#[test]
fn every_disagreeing_setup_has_pins() {
    let found: BTreeSet<String> = judged()
        .iter()
        .filter(|j| has_disagreement(&j.base()))
        .map(|j| short(&j.name).to_string())
        .collect();
    let pinned: BTreeSet<String> = DISAGREEING.iter().map(|s| s.to_string()).collect();
    assert_eq!(found, pinned);
}

#[test]
fn no_variant_keeps_presence_beside_its_absence() {
    for j in judged() {
        if short(&j.name) == "K6" {
            continue;
        }
        for f in &j.facts {
            if !matches!(
                &f.claim,
                Claim::Service {
                    state: Observed::Seen(ServiceState::NotFound(_)),
                    ..
                }
            ) {
                continue;
            }
            for g in j.facts.iter().filter(|g| g.subject == f.subject) {
                assert!(
                    g.claim.compatible_with_absence(),
                    "{}: a fact beside {:?}'s absence",
                    j.name,
                    f.subject
                );
            }
        }
    }
}

// ------------------------------------------------------------ the judges' rules

// Each judge's rule for one case, over the base label, the label after the
// case's operation and the label the judge pins (if it pins one). The judges
// below call these, and `judges_pass_the_reference` runs the same functions
// on hand-written outcomes, so a rule that drifts fails there by name.

/// Monotonicity: a lost fact never moves an open label to a clear one.
fn stays_open(before: &str, after: &str) -> bool {
    monotonic(before, after, None)
}

fn monotonic(before: &str, after: &str, _pin: Option<&str>) -> bool {
    !(matches!(before, IN | UNKNOWN) && is_clear(after))
}

/// Necessity and the witness judge: a clear label rests on what the operation
/// took away, so it must not stay clear.
fn needs_its_facts(before: &str, after: &str, _pin: Option<&str>) -> bool {
    !(is_clear(before) && is_clear(after))
}

/// Sufficiency: a clear label survives losing everything it does not name.
fn is_sufficient(before: &str, after: &str, _pin: Option<&str>) -> bool {
    !is_clear(before) || is_clear(after)
}

/// Judge B and the conflict pins: the label is the one pinned.
fn pinned(_before: &str, after: &str, pin: Option<&str>) -> bool {
    pin == Some(after)
}

/// The two-instance judge: losing sight of the second instance keeps the pair
/// in range or unknown.
fn stays_flagged(_before: &str, after: &str, _pin: Option<&str>) -> bool {
    matches!(after, IN | UNKNOWN)
}

// ------------------------------------------------------------ monotonicity

/// Every single loss of sight of one fact, and every group drop.
fn losses(facts: &[Fact]) -> Vec<(String, Vec<Fact>)> {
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

#[test]
fn version_unknown_never_moves_toward_clear() {
    let mut failures = Vec::new();
    for j in judged() {
        if DISAGREEING.contains(&short(&j.name)) {
            continue;
        }
        let base = j.labels(j.facts.clone());
        let open: Vec<&Record> = j
            .records
            .iter()
            .filter(|r| matches!(base[r.reviewed_id().unwrap()].as_str(), IN | UNKNOWN))
            .collect();
        for (op, facts) in losses(&j.facts) {
            let s = j.setup(facts);
            for r in &open {
                let id = r.reviewed_id().unwrap();
                let after = pair_version(&s, &j.products, r).label();
                if !stays_open(&base[id], after) {
                    failures.push(format!(
                        "{}: {op} moved {id} from {} to {after}",
                        j.name, base[id]
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn drops_keep_what_a_single_loss_keeps() {
    let all = variants();
    for (name, id, kind) in [("A2", C38359, "unrecognized"), ("E4", XZ, "unrecognized")] {
        let v = by_name(&all, name);
        let facts = v.setup().facts().to_vec();
        let groups = drop_groups(&facts);
        let unrecognized = |g: &Vec<usize>| g.iter().all(|&i| facts[i].claim.kind() == kind);
        let kind_group = groups.iter().find(|g| unrecognized(g)).unwrap();
        let after = apply_drop(&facts, kind_group);
        assert!(
            after
                .iter()
                .any(|f| matches!(f.claim, Claim::Unrecognized { .. })),
            "{name}"
        );
        let s = setup(base_id(v.base), after);
        assert_eq!(
            pair_version(&s, &v.products, &record(id)).label(),
            UNKNOWN,
            "{name}"
        );
    }
    // A2's lnd subject group keeps the unrecognised endpoint too.
    let v = by_name(&all, "A2");
    let facts = v.setup().facts().to_vec();
    for group in drop_groups(&facts) {
        let after = apply_drop(&facts, &group);
        let s = setup(OLD, after);
        assert_eq!(
            pair_version(&s, &v.products, &record(C38359)).label(),
            UNKNOWN
        );
    }
}

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: 1024,
        failure_persistence: None,
        rng_algorithm: proptest::test_runner::RngAlgorithm::ChaCha,
        rng_seed: proptest::test_runner::RngSeed::Fixed(0x0000_0000_2026_1117),
        ..ProptestConfig::default()
    }
}

/// Applies a random subset of losses, one fact at a time, to a judged setup.
fn random_loss(facts: &[Fact], picks: &[(usize, usize)]) -> Vec<Fact> {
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

fn random_run(seed: Option<u64>) {
    let judged = judged();
    let open: Vec<(usize, BTreeMap<String, String>)> = judged
        .iter()
        .enumerate()
        .filter(|(_, j)| !DISAGREEING.contains(&short(&j.name)))
        .map(|(i, j)| (i, j.labels(j.facts.clone())))
        .collect();
    let mut cfg = config();
    if let Some(s) = seed {
        cfg.rng_seed = proptest::test_runner::RngSeed::Fixed(s);
    }
    let changed = std::cell::Cell::new(0_usize);
    let cases = std::cell::RefCell::new(BTreeSet::new());
    let mut runner = proptest::test_runner::TestRunner::new(cfg);
    let strategy = (
        0..open.len(),
        proptest::collection::vec((0..64_usize, 0..4_usize), 1..12),
    );
    let result = runner.run(&strategy, |(which, picks)| {
        let (index, base) = &open[which];
        let j = &judged[*index];
        let facts = random_loss(&j.facts, &picks);
        cases.borrow_mut().insert(format!("{which}:{picks:?}"));
        let s = j.setup(facts);
        let mut moved = false;
        for r in &j.records {
            let id = r.reviewed_id().unwrap();
            let after = pair_version(&s, &j.products, r).label();
            if after != base[id] {
                moved = true;
            }
            prop_assert!(
                stays_open(&base[id], after),
                "{}: {id} {} -> {after}",
                j.name,
                base[id]
            );
        }
        if moved {
            changed.set(changed.get() + 1);
        }
        Ok(())
    });
    if let Err(e) = result {
        panic!("seed {:?}: {e}", seed.unwrap_or(0x0000_0000_2026_1117));
    }
    assert!(
        cases.borrow().len() > 900,
        "distinct cases: {}",
        cases.borrow().len()
    );
    assert!(
        changed.get() >= 100,
        "labels changed in {} cases",
        changed.get()
    );
}

#[test]
fn version_unknown_never_moves_toward_clear_random() {
    random_run(None);
    if let Some(seed) = std::env::var("GD_PROPTEST_SEED")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        random_run(Some(seed));
    }
}

// ------------------------------------------------------------ conflict pins

/// The index of the one fact on `catalog` from `sensor`.
fn fact_at(facts: &[Fact], catalog: &str, sensor: SensorId) -> usize {
    let at: Vec<usize> = (0..facts.len())
        .filter(|&i| {
            on_instance(&facts[i], catalog, "")
                && facts[i].source.sensor == sensor
                && matches!(facts[i].claim, Claim::Service { .. })
        })
        .collect();
    assert_eq!(at.len(), 1);
    at[0]
}

/// The conflict judge's pins on PYSEC-2025-89: (variant, which nutshell fact,
/// operation, label after).
const CONFLICT_PINS: [(&str, SensorId, &str, &str); 14] = [
    ("K3", SensorId::Nut06, "blur version", IN),
    ("K3", SensorId::Nut06, "drop", IN),
    ("K3", SensorId::Fixture, "blur version", UNKNOWN),
    ("K3", SensorId::Fixture, "drop", UNKNOWN),
    ("K3b", SensorId::Nut06, "blur version", OUT),
    ("K3b", SensorId::Nut06, "drop", OUT),
    ("K3b", SensorId::Fixture, "blur version", IN),
    ("K3b", SensorId::Fixture, "drop", IN),
    ("K6", SensorId::Nut06, "blur version", NA),
    ("K6", SensorId::Nut06, "drop", NA),
    ("K6", SensorId::Nut06, "blur state", IN),
    ("K6", SensorId::Fixture, "blur state", IN),
    ("K6", SensorId::Fixture, "drop", IN),
    ("K6", SensorId::Fixture, "base", IN),
];

/// One conflict operation on the nutshell fact from `sensor`.
fn conflict_operation(facts: &[Fact], sensor: SensorId, op: &str) -> Vec<Fact> {
    let i = fact_at(facts, "nutshell", sensor);
    match op {
        "base" => facts.to_vec(),
        "drop" => {
            let mut f = facts.to_vec();
            f.remove(i);
            f
        }
        "blur version" => apply(facts, i, &blurs(facts, i)[0]),
        // The state made unknown, the version kept (the reply's state is
        // already unknown, so this only changes its reason).
        "blur state" => apply(
            facts,
            i,
            &Blur::Replace(with_state(
                &facts[i],
                unknown(gd_core::UnknownReason::IncompleteCoverage),
            )),
        ),
        other => panic!("{other}"),
    }
}

#[test]
fn conflict_pins() {
    let all = variants();
    let label_after = |v: &Variant, facts: Vec<Fact>| {
        pair_version(&setup(base_id(v.base), facts), &v.products, &record(PYSEC)).label()
    };
    for (name, sensor, op, want) in CONFLICT_PINS {
        let v = by_name(&all, name);
        let facts = v.setup().facts().to_vec();
        assert_eq!(label_after(v, facts.clone()), IN, "{name} base");
        let after = label_after(v, conflict_operation(&facts, sensor, op));
        assert!(
            pinned(IN, after, Some(want)),
            "{name}: {op} of the {sensor:?} fact gives {after}, pinned {want}"
        );
    }
}

// ------------------------------------------------------------ necessity, witness, sufficiency

fn clearing(o: &EntryOutcome) -> bool {
    matches!(
        o,
        EntryOutcome::Version(VersionEvidence::OutOfRange)
            | EntryOutcome::Absent
            | EntryOutcome::ScopeExcluded
    )
}

#[test]
fn every_version_clearance_needs_its_facts() {
    let mut failures = Vec::new();
    for j in judged() {
        let s = j.base();
        for r in &j.records {
            let id = r.reviewed_id().unwrap();
            let answers = version_answers(&s, &j.products, r);
            let label = gd_advisories::PairVersion::label(pair_version(&s, &j.products, r));
            if !is_clear(label) {
                continue;
            }
            let mut named: Vec<usize> = Vec::new();
            for a in answers.iter().filter(|a| clearing(a.outcome())) {
                assert!(
                    !a.decided_by().is_empty(),
                    "{}: {id}: a clearance with no witnesses",
                    j.name
                );
                named.extend(a.decided_by().iter().map(|d| d.fact().index() as usize));
            }
            named.sort_unstable();
            named.dedup();
            let after =
                pair_version(&j.setup(apply_drop(s.facts(), &named)), &j.products, r).label();
            if !needs_its_facts(label, after, None) {
                failures.push(format!(
                    "{}: {id} stays {after} without its witnesses",
                    j.name
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn every_clearance_rests_on_a_clearing_value() {
    let mut failures = Vec::new();
    for j in judged() {
        let s = j.base();
        for r in &j.records {
            let id = r.reviewed_id().unwrap();
            let base_label = pair_version(&s, &j.products, r).label();
            let answers = version_answers(&s, &j.products, r);
            for a in answers.iter().filter(|a| clearing(a.outcome())) {
                let lost: BTreeSet<usize> = a
                    .decided_by()
                    .iter()
                    .map(|d| d.fact().index() as usize)
                    .collect();
                // Every listed witness loses its value at once (a platform id is dropped).
                let mut facts = s.facts().to_vec();
                let mut drops = Vec::new();
                for &i in &lost {
                    match lose_witness(s.facts(), i) {
                        Blur::Replace(f) => facts[i] = f,
                        Blur::Drop => drops.push(i),
                    }
                }
                for i in drops.into_iter().rev() {
                    facts.remove(i);
                }
                let after_setup = j.setup(facts);
                let after = version_answers(&after_setup, &j.products, r);
                let still = after.iter().any(|b| {
                    b.entry() == a.entry() && b.subject() == a.subject() && clearing(b.outcome())
                });
                if still {
                    failures.push(format!("{}: {id}: {:?} still clears", j.name, a.subject()));
                }
                let after_label = pair_version(&after_setup, &j.products, r).label();
                if !needs_its_facts(base_label, after_label, None) {
                    failures.push(format!("{}: {id} stays {after_label}", j.name));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn every_version_clearance_is_sufficient() {
    let mut failures = Vec::new();
    for j in judged() {
        if DISAGREEING.contains(&short(&j.name)) {
            continue;
        }
        let s = j.base();
        for r in &j.records {
            let id = r.reviewed_id().unwrap();
            let label = pair_version(&s, &j.products, r).label();
            if !is_clear(label) {
                continue;
            }
            let answers = version_answers(&s, &j.products, r);
            let kept: BTreeSet<usize> = answers
                .iter()
                .filter(|a| clearing(a.outcome()))
                .flat_map(|a| a.decided_by().iter().chain(a.support()))
                .map(|d| d.fact().index() as usize)
                .collect();
            let blurred: Vec<Fact> = s
                .facts()
                .iter()
                .enumerate()
                .map(|(i, f)| {
                    if kept.contains(&i) {
                        f.clone()
                    } else {
                        blur_all(f).unwrap_or_else(|| f.clone())
                    }
                })
                .collect();
            let after = pair_version(&j.setup(blurred), &j.products, r).label();
            if !is_sufficient(label, after, None) {
                failures.push(format!(
                    "{}: {id} needs an unlisted fact ({label} -> {after})",
                    j.name
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn inventory_removal_is_not_blurring() {
    let all = variants();
    let i = by_name(&all, "I");
    let facts = i.setup().facts().to_vec();
    let without_b: Vec<Fact> = facts
        .iter()
        .filter(|f| !on_instance(f, "bitcoin-core", "b"))
        .cloned()
        .collect();
    let removed = labels(&setup(REGTEST, without_b), &i.products, &corpus());
    assert_eq!(removed, base_labels(REGTEST));
    let b_facts: Vec<usize> = (0..facts.len())
        .filter(|&k| {
            on_instance(&facts[k], "bitcoin-core", "b")
                && matches!(facts[k].claim, Claim::Service { .. })
        })
        .collect();
    let blurred = apply_drop(&facts, &b_facts);
    let label = pair_version(&setup(REGTEST, blurred), &i.products, &record(C52911)).label();
    assert!(stays_flagged(IN, label, None), "{label}");
}

// ------------------------------------------------------------ the reference

/// What a judge reads: one pair's version label after one named operation.
trait Oracle {
    fn label(&self, setup_name: &str, record_id: &str, operation: &str) -> String;
}

/// Answers only from `REFERENCE_OUTCOMES`; a case the table lacks is named,
/// never skipped.
struct ReferenceOracle;

impl Oracle for ReferenceOracle {
    fn label(&self, setup_name: &str, record_id: &str, operation: &str) -> String {
        REFERENCE_OUTCOMES
            .iter()
            .find(|r| r.setup == setup_name && r.record == record_id && r.operation == operation)
            .map(|r| r.label.to_string())
            .unwrap_or_else(|| {
                panic!("no reference row for {setup_name} x {record_id} after {operation}")
            })
    }
}

/// The matcher, through the same named operations.
struct MatcherOracle;

impl Oracle for MatcherOracle {
    fn label(&self, setup_name: &str, record_id: &str, operation: &str) -> String {
        let (facts, products, id) = reference_case(setup_name);
        let after = reference_operation(&facts, operation);
        pair_version(&setup(id, after), &products, &record(record_id))
            .label()
            .to_string()
    }
}

/// A judge of this file: its test's name and its rule for one case.
struct Judge {
    name: &'static str,
    holds: fn(&str, &str, Option<&str>) -> bool,
}

/// Every judge that reads labels, each with the rule its test applies.
static JUDGES: [Judge; 7] = [
    Judge {
        name: "version_labels_46_of_46",
        holds: pinned,
    },
    Judge {
        name: "version_unknown_never_moves_toward_clear",
        holds: monotonic,
    },
    Judge {
        name: "conflict_pins",
        holds: pinned,
    },
    Judge {
        name: "every_version_clearance_needs_its_facts",
        holds: needs_its_facts,
    },
    Judge {
        name: "every_clearance_rests_on_a_clearing_value",
        holds: needs_its_facts,
    },
    Judge {
        name: "every_version_clearance_is_sufficient",
        holds: is_sufficient,
    },
    Judge {
        name: "inventory_removal_is_not_blurring",
        holds: stays_flagged,
    },
];

/// One hand-written outcome: a pair's label after one named operation, derived
/// from the written rules, never copied from a pin.
struct Reference {
    setup: &'static str,
    record: &'static str,
    operation: &'static str,
    label: &'static str,
}

const REFERENCE_OUTCOMES: &[Reference] = &[
    // lose_witness drops the bare platform id: umbrelOS is no longer excluded.
    Reference {
        setup: "lab-old-synthetic",
        record: UMBREL,
        operation: "base",
        label: NA,
    },
    Reference {
        setup: "lab-old-synthetic",
        record: UMBREL,
        operation: "lose the platform witness",
        label: UNKNOWN,
    },
    // A group drop never deletes an unrecognised endpoint (kept_through_loss).
    Reference {
        setup: "A2",
        record: C38359,
        operation: "base",
        label: UNKNOWN,
    },
    Reference {
        setup: "A2",
        record: C38359,
        operation: "drop every unrecognized fact",
        label: UNKNOWN,
    },
    Reference {
        setup: "E4",
        record: XZ,
        operation: "base",
        label: UNKNOWN,
    },
    Reference {
        setup: "E4",
        record: XZ,
        operation: "drop every unrecognized fact",
        label: UNKNOWN,
    },
    // An instance's last state fact is blurred, never deleted.
    Reference {
        setup: "lab-regtest",
        record: BRONTIDE,
        operation: "base",
        label: OUT,
    },
    Reference {
        setup: "lab-regtest",
        record: BRONTIDE,
        operation: "drop every fact on lnd",
        label: UNKNOWN,
    },
    // CVE-2024-35202 is one Bitcoin Core entry, ECOSYSTEM [0, 25.0). On
    // lab-old-synthetic Core 28.1 is a synthetic statement (allowlist row 1, a
    // witness) and no other product maps to the package, so the one answer is
    // out of range.
    Reference {
        setup: OLD,
        record: C35202,
        operation: "base",
        label: OUT,
    },
    // apply_drop keeps the statement as an unknown state and version, so Core
    // is an instance of unknown presence.
    Reference {
        setup: OLD,
        record: C35202,
        operation: "drop bitcoin-core's statement",
        label: UNKNOWN,
    },
    // lose_witness makes the statement's state and version unknown: the same.
    Reference {
        setup: OLD,
        record: C35202,
        operation: "lose bitcoin-core's statement",
        label: UNKNOWN,
    },
    // Every other fact blurred: the statement alone still witnesses 28.1, and
    // the entry has no scope that would read another fact.
    Reference {
        setup: OLD,
        record: C35202,
        operation: "blur every fact but bitcoin-core's statement",
        label: OUT,
    },
    // CVE-2024-52911 is ECOSYSTEM [0.14.0, 29.0): 28.1 is in range. With the
    // statement's version unknown, nothing holds a version of Core.
    Reference {
        setup: OLD,
        record: C52911,
        operation: "base",
        label: IN,
    },
    Reference {
        setup: OLD,
        record: C52911,
        operation: "blur bitcoin-core's version",
        label: UNKNOWN,
    },
    // K6: Nutshell stated absent (row 6) beside a Nut06 reply whose seen 0.17.0
    // says it answered, so the absence is blocked and 0.17.0 flags in
    // PYSEC-2025-89's [0, 0.18.0).
    Reference {
        setup: "K6",
        record: PYSEC,
        operation: "base",
        label: IN,
    },
    // The reply's version unknown (its state is already NoReply): it no longer
    // says the instance answered, so the statement witnesses the absence alone.
    Reference {
        setup: "K6",
        record: PYSEC,
        operation: "blur the Nut06 reply's version",
        label: NA,
    },
    // The statement gone: the reply's seen 0.17.0 flags alone.
    Reference {
        setup: "K6",
        record: PYSEC,
        operation: "drop the nutshell statement",
        label: IN,
    },
    // I: a second Core "b" at 28.1 (a hand row: it flags, never witnesses)
    // beside the recorded 32.1.
    Reference {
        setup: "I",
        record: C52911,
        operation: "base",
        label: IN,
    },
    // b's state and version unknown: b's presence is unknown, and the recorded
    // 32.1 is out of range.
    Reference {
        setup: "I",
        record: C52911,
        operation: "lose sight of the second bitcoin-core",
        label: UNKNOWN,
    },
];

/// Which judge runs on which hand-written case; its base is the same pair's
/// "base" row.
struct JudgeCase {
    judge: &'static str,
    setup: &'static str,
    record: &'static str,
    operation: &'static str,
}

const JUDGE_CASES: &[JudgeCase] = &[
    JudgeCase {
        judge: "every_clearance_rests_on_a_clearing_value",
        setup: "lab-old-synthetic",
        record: UMBREL,
        operation: "lose the platform witness",
    },
    JudgeCase {
        judge: "version_unknown_never_moves_toward_clear",
        setup: "A2",
        record: C38359,
        operation: "drop every unrecognized fact",
    },
    JudgeCase {
        judge: "version_unknown_never_moves_toward_clear",
        setup: "E4",
        record: XZ,
        operation: "drop every unrecognized fact",
    },
    JudgeCase {
        judge: "every_version_clearance_needs_its_facts",
        setup: "lab-regtest",
        record: BRONTIDE,
        operation: "drop every fact on lnd",
    },
    JudgeCase {
        judge: "version_labels_46_of_46",
        setup: OLD,
        record: C35202,
        operation: "base",
    },
    JudgeCase {
        judge: "version_unknown_never_moves_toward_clear",
        setup: OLD,
        record: C52911,
        operation: "blur bitcoin-core's version",
    },
    JudgeCase {
        judge: "conflict_pins",
        setup: "K6",
        record: PYSEC,
        operation: "blur the Nut06 reply's version",
    },
    JudgeCase {
        judge: "conflict_pins",
        setup: "K6",
        record: PYSEC,
        operation: "drop the nutshell statement",
    },
    JudgeCase {
        judge: "every_version_clearance_needs_its_facts",
        setup: OLD,
        record: C35202,
        operation: "drop bitcoin-core's statement",
    },
    JudgeCase {
        judge: "every_clearance_rests_on_a_clearing_value",
        setup: OLD,
        record: C35202,
        operation: "lose bitcoin-core's statement",
    },
    JudgeCase {
        judge: "every_version_clearance_is_sufficient",
        setup: OLD,
        record: C35202,
        operation: "blur every fact but bitcoin-core's statement",
    },
    JudgeCase {
        judge: "inventory_removal_is_not_blurring",
        setup: "I",
        record: C52911,
        operation: "lose sight of the second bitcoin-core",
    },
];

/// A wrong outcome each judge must reject: (judge, base label, label after,
/// pin). A judge whose rule accepts its row has no teeth.
const TEETH: &[(&str, &str, &str, Option<&str>)] = &[
    (
        "version_unknown_never_moves_toward_clear",
        UNKNOWN,
        OUT,
        None,
    ),
    ("every_version_clearance_needs_its_facts", OUT, OUT, None),
    ("every_clearance_rests_on_a_clearing_value", NA, NA, None),
    ("version_labels_46_of_46", OUT, IN, Some(OUT)),
    ("conflict_pins", IN, IN, Some(NA)),
    ("every_version_clearance_is_sufficient", OUT, UNKNOWN, None),
    ("inventory_removal_is_not_blurring", IN, OUT, None),
];

fn judge(name: &str) -> &'static Judge {
    JUDGES
        .iter()
        .find(|j| j.name == name)
        .unwrap_or_else(|| panic!("{name} is not a judge of this file"))
}

/// The label a judge pins for a case, read from the judge's own source: the
/// key for Judge B, `CONFLICT_PINS` for the conflict judge.
fn judge_pin(case: &JudgeCase) -> Option<String> {
    match case.judge {
        "version_labels_46_of_46" => judge_b_expects(&judge_b_doc())
            .into_iter()
            .find(|e| e.setup == case.setup && e.advisory == case.record)
            .map(|e| e.version),
        "conflict_pins" => {
            let (sensor, op) = conflict_case(case.operation)?;
            CONFLICT_PINS
                .iter()
                .find(|(v, s, o, _)| *v == case.setup && *s == sensor && *o == op)
                .map(|(.., want)| want.to_string())
        }
        _ => None,
    }
}

/// A conflict judge operation's (fact, operation), by its reference name.
fn conflict_case(operation: &str) -> Option<(SensorId, &'static str)> {
    match operation {
        "blur the Nut06 reply's version" => Some((SensorId::Nut06, "blur version")),
        "drop the nutshell statement" => Some((SensorId::Fixture, "drop")),
        _ => None,
    }
}

fn reference_case(name: &str) -> (Vec<Fact>, Products, &'static str) {
    match name {
        "lab-old-synthetic" | "lab-regtest" => {
            let id = if name == OLD { OLD } else { REGTEST };
            (
                setup(id, base_facts(id)).facts().to_vec(),
                judge_b_products(),
                id,
            )
        }
        other => {
            let all = variants();
            let v = by_name(&all, other);
            (
                v.setup().facts().to_vec(),
                judge_b_products(),
                base_id(v.base),
            )
        }
    }
}

fn reference_operation(facts: &[Fact], operation: &str) -> Vec<Fact> {
    let core = || fact_at(facts, "bitcoin-core", SensorId::Fixture);
    match operation {
        "base" => facts.to_vec(),
        "lose the platform witness" => {
            let i = facts.iter().position(is_platform).unwrap();
            apply(facts, i, &lose_witness(facts, i))
        }
        "drop every unrecognized fact" => {
            let group: Vec<usize> = (0..facts.len())
                .filter(|&i| facts[i].claim.kind() == "unrecognized")
                .collect();
            apply_drop(facts, &group)
        }
        "drop every fact on lnd" => {
            let group: Vec<usize> = (0..facts.len())
                .filter(|&i| facts[i].subject == svc("lnd"))
                .collect();
            apply_drop(facts, &group)
        }
        "blur bitcoin-core's version" => {
            let i = core();
            apply(
                facts,
                i,
                &Blur::Replace(with_version(
                    &facts[i],
                    unknown(gd_core::UnknownReason::NotChecked),
                )),
            )
        }
        "drop bitcoin-core's statement" => apply_drop(facts, &[core()]),
        "lose bitcoin-core's statement" => {
            let i = core();
            apply(facts, i, &lose_witness(facts, i))
        }
        "blur every fact but bitcoin-core's statement" => {
            let keep = core();
            facts
                .iter()
                .enumerate()
                .map(|(i, f)| {
                    if i == keep {
                        f.clone()
                    } else {
                        blur_all(f).unwrap_or_else(|| f.clone())
                    }
                })
                .collect()
        }
        "lose sight of the second bitcoin-core" => {
            let group: Vec<usize> = (0..facts.len())
                .filter(|&k| {
                    on_instance(&facts[k], "bitcoin-core", "b")
                        && matches!(facts[k].claim, Claim::Service { .. })
                })
                .collect();
            apply_drop(facts, &group)
        }
        other => match conflict_case(other) {
            Some((sensor, op)) => conflict_operation(facts, sensor, op),
            None => panic!("{other}"),
        },
    }
}

#[test]
fn judges_pass_the_reference() {
    // Each judge's own rule holds on every hand-written outcome of its cases...
    for case in JUDGE_CASES {
        let j = judge(case.judge);
        let before = ReferenceOracle.label(case.setup, case.record, "base");
        let after = ReferenceOracle.label(case.setup, case.record, case.operation);
        let pin = judge_pin(case);
        assert!(
            (j.holds)(&before, &after, pin.as_deref()),
            "{} fails the hand-written outcome of {} x {} after {} ({before} -> {after}, pin {pin:?})",
            case.judge,
            case.setup,
            case.record,
            case.operation
        );
    }
    // ...rejects a wrong one...
    for (name, before, after, pin) in TEETH {
        assert!(
            !(judge(name).holds)(before, after, *pin),
            "{name} accepts {before} -> {after} (pin {pin:?})"
        );
    }
    // ...and the matcher gives exactly the hand-written outcomes.
    for row in REFERENCE_OUTCOMES {
        assert_eq!(
            MatcherOracle.label(row.setup, row.record, row.operation),
            row.label,
            "{} x {} after {}",
            row.setup,
            row.record,
            row.operation
        );
    }
}

#[test]
fn every_judge_has_a_reference_row() {
    // A judge with no hand-written case, or none it must reject, does not land.
    let missing: Vec<&str> = JUDGES
        .iter()
        .map(|j| j.name)
        .filter(|name| {
            !JUDGE_CASES.iter().any(|c| c.judge == *name) || !TEETH.iter().any(|(t, ..)| t == name)
        })
        .collect();
    assert!(
        missing.is_empty(),
        "judges with no reference case: {missing:?}"
    );
    for case in JUDGE_CASES {
        judge(case.judge);
    }
}

#[test]
fn the_platform_witness_loss_leaves_the_platform_question() {
    let s = setup(OLD, base_facts(OLD));
    let facts = s.facts().to_vec();
    let i = facts.iter().position(is_platform).unwrap();
    let after = setup(OLD, apply(&facts, i, &lose_witness(&facts, i)));
    let a = version_answers(&after, &judge_b_products(), &record(UMBREL));
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].subject(), &AnswerSubject::Platform(cid("umbrelos")));
    assert_eq!(a[0].outcome(), &presence_unknown(PresenceGap::NotChecked));
}
