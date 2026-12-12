//! The killing cases of Appendix K.3 (verdict mutants), and the proof that the
//! verdict copy equals the real `match_pair`.
//!
//! Test code only: `scope.rs` declares the ancestor module `#[cfg(test)]`.
//!
//! Every case runs three times: on the real matcher, on the unswitched copy
//! (which must agree), and on the copy with its one mutant on (which must move
//! the case to the outcome the ledger states). The setups are Judge B's bases,
//! the condition variants and R7's variants from `tests/common`, and a few
//! corpus copies (`missing_curation_never_clears`'s forms) built here.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use gd_core::Fact;
use serde_json::{Value, json};

use super::super::Pipe;
use super::super::common::*;
use super::{PairOut, V, Verdicts};
use crate::matcher::{Verdict, match_pair};
use crate::scope::{AnswerSubject, NewRecord, Products, Record, Setup};

/// Every verdict mutant run: Appendix K.3's 45 mutants, C12 twice.
const ALL: [V; 46] = [
    V::C1,
    V::C2,
    V::C3,
    V::C4,
    V::C5,
    V::C6,
    V::C7,
    V::C8,
    V::C9,
    V::C10,
    V::C11,
    V::C12a,
    V::C12b,
    V::C13,
    V::C14,
    V::C15,
    V::C16,
    V::C17,
    V::C18,
    V::C19,
    V::C20,
    V::C21,
    V::C22,
    V::C23,
    V::C24,
    V::C25,
    V::C26,
    V::C27,
    V::C28,
    V::C29,
    V::C30,
    V::C31,
    V::C32,
    V::C33,
    V::C34,
    V::C35,
    V::C36,
    V::C37,
    V::C38,
    V::C39,
    V::C40,
    V::C41,
    V::C43,
    V::C44,
    V::C45,
    V::C46,
];

/// Which pipeline a case runs on.
enum VRun<'v, 'p> {
    /// The real `match_pair`.
    Real,
    /// The copy (unswitched, or with one mutant on).
    Copied(&'v Verdicts<'p>),
}

impl VRun<'_, '_> {
    fn pair(&self, setup: &Setup, products: &Products, record: &Record) -> PairOut {
        match self {
            VRun::Real => PairOut::of(&match_pair(setup, products, record)),
            VRun::Copied(v) => v.match_pair(setup, products, record),
        }
    }
}

type Read = fn(&VRun) -> String;

/// One killing case: the outcome the ledger states on the real matcher
/// (`correct`) and with the mutant on (`mutated`).
struct Case {
    mutant: V,
    name: &'static str,
    read: Read,
    correct: &'static str,
    mutated: &'static str,
}

fn kill(
    mutant: V,
    name: &'static str,
    read: Read,
    correct: &'static str,
    mutated: &'static str,
) -> Case {
    Case {
        mutant,
        name,
        read,
        correct,
        mutated,
    }
}

// ------------------------------------------------------------ setups and records

fn cvs() -> &'static [CondVariant] {
    static ALL_CVS: OnceLock<Vec<CondVariant>> = OnceLock::new();
    ALL_CVS.get_or_init(condition_variants)
}

fn cv(short: &str, form: &str) -> &'static CondVariant {
    cvs()
        .iter()
        .find(|v| v.short() == short && v.form == form)
        .unwrap_or_else(|| panic!("no condition variant {short} {form}"))
}

fn id_of(r: &Record) -> &str {
    r.reviewed_id().unwrap_or_else(|| r.advisory().id.as_str())
}

/// A condition variant's pair for one advisory (`copy` replaces its record).
fn on_cv(run: &VRun, short: &str, form: &str, advisory: &str, copy: Option<Record>) -> PairOut {
    let v = cv(short, form);
    let record = copy.unwrap_or_else(|| {
        v.records()
            .into_iter()
            .find(|r| id_of(r) == advisory)
            .unwrap_or_else(|| panic!("{short}: no record {advisory}"))
    });
    run.pair(&v.setup(), &v.products, &record)
}

fn base(id: &str) -> Setup {
    setup(id, base_facts(id))
}

fn on_base(run: &VRun, id: &str, advisory: &str) -> PairOut {
    run.pair(&base(id), &judge_b_products(), &record(advisory))
}

fn on_base_copy(run: &VRun, id: &str, copy: &Record) -> PairOut {
    run.pair(&base(id), &judge_b_products(), copy)
}

/// A corpus copy read as its corpus id (its edit is damage against the rows).
fn copy_of(id: &str, edit: impl FnOnce(&mut Value)) -> Record {
    corpus_copy(id, edit)
        .parsed()
        .expect("the copy parses")
        .clone()
}

fn conditions_mut(j: &mut Value) -> &mut Vec<Value> {
    j["database_specific"]["guard_dog"]["conditions"]
        .as_array_mut()
        .unwrap()
}

fn result(p: &PairOut) -> String {
    p.result.label().to_string()
}

fn condition(p: &PairOut) -> String {
    p.condition.label().to_string()
}

fn result_and_condition(p: &PairOut) -> String {
    format!("{}/{}", p.result.label(), p.condition.label())
}

/// Every fact outside `kept` made unknown at once (never dropped).
fn blur_except(facts: &[Fact], kept: &BTreeSet<usize>) -> Vec<Fact> {
    facts
        .iter()
        .enumerate()
        .map(|(i, f)| {
            if kept.contains(&i) {
                f.clone()
            } else {
                blur_all(f).unwrap_or_else(|| f.clone())
            }
        })
        .collect()
}

/// `every_verdict_clearance_is_sufficient` on one pair, as the pipeline under
/// test lists its witnesses and support: the result after everything else is
/// blurred.
fn sufficiency(run: &VRun, s: &Setup, products: &Products, record: &Record) -> String {
    let v = run.pair(s, products, record);
    assert_eq!(
        v.result,
        Verdict::NotAffected,
        "the case starts not affected"
    );
    let kept: BTreeSet<usize> = v
        .cleared_by
        .iter()
        .chain(&v.support)
        .map(|d| d.fact().index() as usize)
        .collect();
    let after = setup(s.id().as_str(), blur_except(s.facts(), &kept));
    result(&run.pair(&after, products, record))
}

// ------------------------------------------------------------ the cases

#[allow(clippy::too_many_lines)]
fn cases() -> Vec<Case> {
    vec![
        kill(
            V::C1,
            "CV1 x CVE-2025-62861",
            |r| result(&on_cv(r, "CV1", "", C62861, None)),
            POSSIBLY,
            AFFECTED,
        ),
        kill(
            V::C1,
            "CV5 x CVE-2024-52911",
            |r| result(&on_cv(r, "CV5", "", C52911, None)),
            POSSIBLY,
            AFFECTED,
        ),
        kill(
            V::C2,
            "CV1 x CVE-2025-62861",
            |r| result(&on_cv(r, "CV1", "", C62861, None)),
            POSSIBLY,
            NOT_AFFECTED,
        ),
        kill(
            V::C2,
            "CV5 x CVE-2024-52911",
            |r| result(&on_cv(r, "CV5", "", C52911, None)),
            POSSIBLY,
            NOT_AFFECTED,
        ),
        kill(
            V::C3,
            "base lab-old-synthetic x CVE-2025-46598",
            |r| result(&on_base(r, OLD, C46598)),
            AFFECTED,
            POSSIBLY,
        ),
        kill(
            V::C4,
            "CV2 x CVE-2025-46598",
            |r| result(&on_cv(r, "CV2", "", C46598, None)),
            AFFECTED,
            NOT_AFFECTED,
        ),
        kill(
            V::C5,
            "base lab-old-synthetic x x_cln",
            |r| result(&on_base(r, OLD, CLN)),
            POSSIBLY,
            AFFECTED,
        ),
        kill(
            V::C6,
            "base lab-regtest x x_cln (condition label)",
            |r| condition(&on_base(r, REGTEST, CLN)),
            MET,
            UNKNOWN,
        ),
        kill(
            V::C7,
            "base lab-old-synthetic x DNS",
            |r| result(&on_base(r, OLD, DNS)),
            NOT_AFFECTED,
            AFFECTED,
        ),
        kill(
            V::C8,
            "CV3 x DNS",
            |r| result(&on_cv(r, "CV3", "", DNS, None)),
            AFFECTED,
            NOT_AFFECTED,
        ),
        kill(
            V::C8,
            "CV14 x DNS",
            |r| result(&on_cv(r, "CV14", "", DNS, None)),
            NOT_AFFECTED,
            AFFECTED,
        ),
        kill(
            V::C9,
            "base lab-old-synthetic x PYSEC-2025-89",
            |r| result(&on_base(r, OLD, PYSEC)),
            AFFECTED,
            POSSIBLY,
        ),
        kill(
            V::C10,
            "CV4 x brontide",
            |r| result(&on_cv(r, "CV4", "", BRONTIDE, None)),
            POSSIBLY,
            AFFECTED,
        ),
        kill(
            V::C11,
            "base lab-old-synthetic x CVE-2025-62859",
            |r| result(&on_base(r, OLD, C62859)),
            NOT_AFFECTED,
            AFFECTED,
        ),
        kill(
            V::C12a,
            "CV5 x CVE-2024-52911",
            |r| result(&on_cv(r, "CV5", "", C52911, None)),
            POSSIBLY,
            AFFECTED,
        ),
        kill(
            V::C12b,
            "CV5 x CVE-2024-52911",
            |r| result(&on_cv(r, "CV5", "", C52911, None)),
            POSSIBLY,
            NOT_AFFECTED,
        ),
        kill(
            V::C13,
            "unknown_names_and_shapes_are_unknown: an empty any_of in a new record's own rows",
            |r| {
                let mut j = corpus_json(DNS);
                j["id"] = json!("x_test-dns-empty-chain");
                conditions_mut(&mut j)[2]["any_of"] = json!([]);
                let rec = Record::__test_only_parse_as_new_corpus_record(
                    j.to_string().as_bytes(),
                    NewRecord::default(),
                )
                .unwrap();
                let v = on_base_copy(r, OLD, &rec);
                let call = v.conditions.calls.iter().find(|c| c.index == 2).unwrap();
                call.name.as_str().to_string()
            },
            "unreadable",
            "chain",
        ),
        kill(
            V::C14,
            "CV7b x DNS",
            |r| result(&on_cv(r, "CV7b", "", DNS, None)),
            POSSIBLY,
            NOT_AFFECTED,
        ),
        kill(
            V::C15,
            "CV8 x CVE-2025-62859",
            |r| result(&on_cv(r, "CV8", "", C62859, None)),
            POSSIBLY,
            NOT_AFFECTED,
        ),
        kill(
            V::C16,
            "CV9 x the Alby record",
            |r| result(&on_cv(r, "CV9", "", ALBY, None)),
            POSSIBLY,
            NOT_AFFECTED,
        ),
        kill(
            V::C17,
            "CV10 x the tapd advisory",
            |r| result(&on_cv(r, "CV10", "", TAPD, None)),
            AFFECTED,
            NOT_AFFECTED,
        ),
        kill(
            V::C18,
            "CV11 x the Fedimint record",
            |r| result(&on_cv(r, "CV11", "", FEDIMINT, None)),
            POSSIBLY,
            NOT_AFFECTED,
        ),
        kill(
            V::C19,
            "CV12 x CVE-2025-62859",
            |r| result(&on_cv(r, "CV12", "", C62859, None)),
            POSSIBLY,
            AFFECTED,
        ),
        kill(
            V::C20,
            "CV13 x x_test-cln-withheld-yes",
            |r| result(&on_cv(r, "CV13", "", "x_test-cln-withheld-yes", None)),
            POSSIBLY,
            AFFECTED,
        ),
        kill(
            V::C21,
            "CV17 x DNS",
            |r| result(&on_cv(r, "CV17", "", DNS, None)),
            POSSIBLY,
            NOT_AFFECTED,
        ),
        kill(
            V::C22,
            "CVM x CVE-2025-62859",
            |r| result(&on_cv(r, "CVM", "", C62859, None)),
            POSSIBLY,
            NOT_AFFECTED,
        ),
        kill(
            V::C23,
            "CV19 x the Alby record",
            |r| result(&on_cv(r, "CV19", "", ALBY, None)),
            POSSIBLY,
            NOT_AFFECTED,
        ),
        kill(
            V::C24,
            "entry_subjects_take_no_conditions: x_test-dns-unmapped on lab-old-synthetic",
            |r| {
                let mut j = corpus_json(DNS);
                j["id"] = json!("x_test-dns-unmapped");
                j["affected"][0]["package"] = json!({
                    "ecosystem": "GIT",
                    "name": "https://example.invalid/guard-dog/no-such-product"
                });
                let rec = Record::__test_only_parse_as_new_corpus_record(
                    j.to_string().as_bytes(),
                    NewRecord::default(),
                )
                .unwrap();
                result(&on_base_copy(r, OLD, &rec))
            },
            POSSIBLY,
            NOT_AFFECTED,
        ),
        kill(
            V::C25,
            "CV20 x the Coldcard record",
            |r| result(&on_cv(r, "CV20", "", COLDCARD, None)),
            POSSIBLY,
            NOT_AFFECTED,
        ),
        kill(
            V::C26,
            "CV20b x the Coldcard record",
            |r| result(&on_cv(r, "CV20b", "", COLDCARD, None)),
            POSSIBLY,
            NOT_AFFECTED,
        ),
        kill(
            V::C27,
            "CV21 x CVE-2025-62859",
            |r| result(&on_cv(r, "CV21", "", C62859, None)),
            POSSIBLY,
            NOT_AFFECTED,
        ),
        kill(
            V::C28,
            "CV11b x the Fedimint record (condition label)",
            |r| condition(&on_cv(r, "CV11b", "", FEDIMINT, None)),
            UNKNOWN,
            NOT_MET,
        ),
        kill(
            V::C29,
            "CV6b x DNS",
            |r| result(&on_cv(r, "CV6b", "", DNS, None)),
            POSSIBLY,
            NOT_AFFECTED,
        ),
        kill(
            V::C30,
            "CV15 (false) x the tapd advisory",
            |r| result_and_condition(&on_cv(r, "CV15", "false", TAPD, None)),
            "possibly-affected/unknown",
            "not-affected/not-met",
        ),
        kill(
            V::C31,
            "CV6b x DNS",
            |r| result(&on_cv(r, "CV6b", "", DNS, None)),
            POSSIBLY,
            NOT_AFFECTED,
        ),
        kill(
            V::C32,
            "CV15c x the tapd advisory",
            |r| result(&on_cv(r, "CV15c", "", TAPD, None)),
            AFFECTED,
            NOT_AFFECTED,
        ),
        kill(
            V::C33,
            "CV9c x the Alby record",
            |r| result(&on_cv(r, "CV9c", "", ALBY, None)),
            POSSIBLY,
            NOT_AFFECTED,
        ),
        kill(
            V::C34,
            "base lab-regtest x the Coldcard record",
            |r| result(&on_base(r, REGTEST, COLDCARD)),
            NOT_AFFECTED,
            POSSIBLY,
        ),
        kill(
            V::C34,
            "CV20e x the Coldcard record",
            |r| result(&on_cv(r, "CV20e", "", COLDCARD, None)),
            NOT_AFFECTED,
            POSSIBLY,
        ),
        kill(
            V::C35,
            "CV7d x DNS",
            |r| result(&on_cv(r, "CV7d", "", DNS, None)),
            POSSIBLY,
            NOT_AFFECTED,
        ),
        kill(
            V::C36,
            "CV9d x the Alby record",
            |r| result(&on_cv(r, "CV9d", "", ALBY, None)),
            POSSIBLY,
            NOT_AFFECTED,
        ),
        kill(
            V::C37,
            "CV20f x the Coldcard record (the device's gates)",
            |r| {
                let v = on_cv(r, "CV20f", "", COLDCARD, None);
                let device = v
                    .subjects
                    .iter()
                    .find(|s| s.subject == AnswerSubject::Instance(inst("coldcard", "")))
                    .unwrap();
                format!(
                    "coverage {}, history {}",
                    device.combined.flags[3], device.combined.flags[2]
                )
            },
            "coverage true, history true",
            "coverage true, history false",
        ),
        kill(
            V::C38,
            "every_verdict_clearance_is_sufficient: base lab-old-synthetic x DNS",
            |r| sufficiency(r, &base(OLD), &judge_b_products(), &record(DNS)),
            NOT_AFFECTED,
            POSSIBLY,
        ),
        kill(
            V::C39,
            "every_verdict_clearance_is_sufficient: base lab-old-synthetic x CVE-2025-62859",
            |r| sufficiency(r, &base(OLD), &judge_b_products(), &record(C62859)),
            NOT_AFFECTED,
            POSSIBLY,
        ),
        kill(
            V::C40,
            "missing_curation_never_clears: lab-old-synthetic x CVE-2024-52911, guard_dog.conditions null",
            |r| {
                let rec = copy_of(C52911, |j| {
                    j["database_specific"]["guard_dog"]["conditions"] = Value::Null;
                });
                result(&on_base_copy(r, OLD, &rec))
            },
            POSSIBLY,
            AFFECTED,
        ),
        kill(
            V::C41,
            "coverage_witnesses_are_listed: G2b x DNS",
            |r| {
                let g2b = by_name(&variants(), "G2b").clone();
                sufficiency(r, &g2b.setup(), &g2b.products, &record(DNS))
            },
            NOT_AFFECTED,
            POSSIBLY,
        ),
        kill(
            V::C43,
            "missing_curation_never_clears copy (g): lab-old-synthetic x CVE-2024-52911, conditions []",
            |r| {
                let rec = copy_of(C52911, |j| {
                    j["database_specific"]["guard_dog"]["conditions"] = json!([]);
                });
                result(&on_base_copy(r, OLD, &rec))
            },
            POSSIBLY,
            AFFECTED,
        ),
        kill(
            V::C44,
            "copy (g)'s optional-item form: CV11 x the Fedimint record",
            |r| {
                let rec = copy_of(FEDIMINT, |j| {
                    conditions_mut(j)[1]["servise"] = json!("lnd");
                });
                result_and_condition(&on_cv(r, "CV11", "", FEDIMINT, Some(rec)))
            },
            "possibly-affected/unknown",
            "not-affected/not-met",
        ),
        kill(
            V::C44,
            "copy (g)'s optional-item form: CV11b x the Fedimint record (condition label)",
            |r| {
                let rec = copy_of(FEDIMINT, |j| {
                    conditions_mut(j)[1]["servise"] = json!("lnd");
                });
                condition(&on_cv(r, "CV11b", "", FEDIMINT, Some(rec)))
            },
            UNKNOWN,
            NOT_MET,
        ),
        kill(
            V::C45,
            "copy (h1): CV9e x the Alby record, the port removed",
            |r| {
                let rec = copy_of(ALBY, |j| {
                    conditions_mut(j)[1].as_object_mut().unwrap().remove("port");
                });
                result_and_condition(&on_cv(r, "CV9e", "", ALBY, Some(rec)))
            },
            "possibly-affected/unknown",
            "not-affected/not-met",
        ),
        kill(
            V::C45,
            "copy (h4): lab-old-synthetic x CVE-2024-52911, index 0's service btcpay-server",
            |r| {
                let rec = copy_of(C52911, |j| {
                    conditions_mut(j)[0]["service"] = json!("btcpay-server");
                });
                result(&on_base_copy(r, OLD, &rec))
            },
            POSSIBLY,
            NOT_AFFECTED,
        ),
        kill(
            V::C45,
            "copy (h5): CV10 x the tapd advisory, index 1's option -blocksonly",
            |r| {
                let rec = copy_of(TAPD, |j| {
                    conditions_mut(j)[1]["option"] = json!("-blocksonly");
                });
                result(&on_cv(r, "CV10", "", TAPD, Some(rec)))
            },
            POSSIBLY,
            NOT_AFFECTED,
        ),
        kill(
            V::C45,
            "copy (h6): CV3 x DNS, signet removed from index 2's any_of",
            |r| {
                let rec = copy_of(DNS, |j| {
                    conditions_mut(j)[2]["any_of"] = json!(["main", "testnet3", "testnet4"]);
                });
                result(&on_cv(r, "CV3", "", DNS, Some(rec)))
            },
            POSSIBLY,
            NOT_AFFECTED,
        ),
        kill(
            V::C46,
            "copy (g) third form: lab-old-synthetic x CVE-2024-52911, every unlisted condition required false",
            |r| {
                let rec = copy_of(C52911, |j| {
                    conditions_mut(j)[0]["required"] = json!(false);
                });
                result(&on_base_copy(r, OLD, &rec))
            },
            POSSIBLY,
            AFFECTED,
        ),
        kill(
            V::C46,
            "copy (e): lab-old-synthetic x brontide, the listed condition's required removed",
            |r| {
                let rec = copy_of(BRONTIDE, |j| {
                    conditions_mut(j)[1]
                        .as_object_mut()
                        .unwrap()
                        .remove("required");
                });
                result(&on_base_copy(r, OLD, &rec))
            },
            AFFECTED,
            NOT_AFFECTED,
        ),
    ]
}

// ------------------------------------------------------------ the tests

/// The setups the copy is proven on: both bases, R7's variants (G2b and LB
/// included) and the condition variants, each with its records.
fn judged() -> Vec<(String, Setup, Products, Vec<Record>)> {
    let products = judge_b_products();
    let mut out: Vec<(String, Setup, Products, Vec<Record>)> = [OLD, REGTEST]
        .into_iter()
        .map(|id| (id.to_string(), base(id), products.clone(), corpus()))
        .collect();
    for v in variants() {
        out.push((
            v.name.to_string(),
            v.setup(),
            v.products.clone(),
            v.records(),
        ));
    }
    for v in cvs() {
        out.push((v.title(), v.setup(), v.products.clone(), v.records()));
    }
    out
}

#[test]
fn the_verdict_copy_equals_match_pair() {
    let pipe = Pipe::unswitched();
    let copy = Verdicts::new(&pipe, None);
    let mut pairs = 0;
    for (name, s, products, records) in judged() {
        for r in &records {
            let real = PairOut::of(&match_pair(&s, &products, r));
            let ours = copy.match_pair(&s, &products, r);
            assert!(ours == real, "{name} x {}: verdicts differ", id_of(r));
            pairs += 1;
        }
    }
    println!("The verdict copy equals match_pair on {pairs} pairs");
    assert!(pairs > 2_000);
}

#[test]
fn verdict_mutants_each_fail_their_check() {
    let pipe = Pipe::unswitched();
    let unswitched = Verdicts::new(&pipe, None);
    let mut failures = Vec::new();
    let mut killed: BTreeSet<V> = BTreeSet::new();
    for c in cases() {
        let mutant = Verdicts::new(&pipe, Some(c.mutant));
        let real = (c.read)(&VRun::Real);
        let copy = (c.read)(&VRun::Copied(&unswitched));
        let moved = (c.read)(&VRun::Copied(&mutant));
        if copy != real {
            failures.push(format!(
                "{:?}, {}: the unswitched copy gives {copy}, the matcher {real}",
                c.mutant, c.name
            ));
        }
        if real != c.correct || moved != c.mutated {
            failures.push(format!(
                "{:?}, {}: correct {real} (ledger {}), mutant {moved} (ledger {})",
                c.mutant, c.name, c.correct, c.mutated
            ));
        } else if real != moved {
            killed.insert(c.mutant);
        }
    }
    let survivors: Vec<V> = ALL
        .iter()
        .copied()
        .filter(|m| !killed.contains(m))
        .collect();
    println!(
        "Verdict mutant runs killed: {}/{} (45 mutants; C12 runs twice)",
        killed.len(),
        ALL.len()
    );
    assert!(failures.is_empty(), "{failures:#?}");
    assert!(survivors.is_empty(), "no case kills {survivors:?}");
    assert_eq!(killed.len(), 46);
}

#[test]
fn every_verdict_mutant_has_a_case() {
    let named: BTreeSet<V> = cases().iter().map(|c| c.mutant).collect();
    let all: BTreeSet<V> = ALL.iter().copied().collect();
    assert_eq!(named, all);
    assert_eq!(all.len(), 46);
}
