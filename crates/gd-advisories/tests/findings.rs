//! Judge B findings, delivery classes and the fixes checked for each subject.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

mod common;

use std::collections::BTreeMap;

use common::*;
use gd_advisories::{
    AnswerSubject, BitcoinCore, ChannelScheme, ConditionReport, Delivery,
    Delivery::{Alert, Quiet, UnverifiedOnly},
    EntryOutcome, Finding, FixAdvice, FixVersion, Intake, MatchReport, NewRecord, PairVerdict,
    Pep440, Products, RcEvidence, Record, SchemeChoice, Setup, SeverityLevel, Source,
    Verdict::{Affected, NotAffected, PossiblyAffected},
    VersionEvidence, evaluate_channel_entry, evaluate_entry, findings, verdicts,
};
use serde_json::json;

fn lab(id: &str) -> MatchReport {
    findings(
        &setup(id, base_facts(id)),
        &judge_b_products(),
        &corpus_intakes(),
    )
}

fn instance(id: &str) -> AnswerSubject {
    AnswerSubject::Instance(inst(id, ""))
}

fn package(inside: &str) -> AnswerSubject {
    AnswerSubject::Package {
        inside: inst(inside, ""),
        product: cid("xz-utils"),
    }
}

fn id_of(f: &Finding) -> &str {
    f.advisory().unwrap().as_str()
}

fn split(report: &MatchReport) -> [usize; 3] {
    [Alert, UnverifiedOnly, Quiet].map(|d| {
        report
            .findings()
            .iter()
            .filter(|f| f.delivery() == d)
            .count()
    })
}

// PairVerdict and ConditionCall have no equality implementation. Compare
// every field, including the facts supporting a clearance and the open gates.
fn same_calls(a: &ConditionReport, b: &ConditionReport) -> bool {
    a.required() == b.required()
        && a.calls().len() == b.calls().len()
        && a.calls().iter().zip(b.calls()).all(|(x, y)| {
            x.index() == y.index()
                && x.name() == y.name()
                // Test-only byte equality. Neither raw name is printed.
                && x.raw_name().expose_untrusted() == y.raw_name().expose_untrusted()
                && x.required() == y.required()
                && x.value() == y.value()
                && x.deciding() == y.deciding()
                && x.question() == y.question()
        })
}

fn same_verdict(a: &PairVerdict, b: &PairVerdict) -> bool {
    a.advisory() == b.advisory()
        && a.result() == b.result()
        && a.version() == b.version()
        && a.condition() == b.condition()
        && a.answers() == b.answers()
        && same_calls(a.conditions(), b.conditions())
        && a.cleared_by() == b.cleared_by()
        && a.support() == b.support()
        && a.questions() == b.questions()
        && a.subjects().len() == b.subjects().len()
        && a.subjects().iter().zip(b.subjects()).all(|(x, y)| {
            x.subject() == y.subject()
                && x.version() == y.version()
                && same_calls(x.conditions(), y.conditions())
                && x.combined() == y.combined()
                && x.cleared_by() == y.cleared_by()
                && x.support() == y.support()
                && x.questions() == y.questions()
        })
}

fn assert_verdicts(name: &str, report: &MatchReport, expected: &[PairVerdict]) {
    assert_eq!(report.verdicts().len(), 23, "{name}");
    assert_eq!(report.verdicts().len(), expected.len(), "{name}");
    for (i, (actual, want)) in report.verdicts().iter().zip(expected).enumerate() {
        assert!(same_verdict(actual, want), "{name}, verdict {i}");
    }
}

#[test]
fn judge_b_findings_exact() {
    let products = judge_b_products();
    for id in [OLD, REGTEST] {
        let s = setup(id, base_facts(id));
        let report = findings(&s, &products, &corpus_intakes());
        assert_verdicts(id, &report, &verdicts(&s, &products, &corpus()));
        assert!(report.withdrawn().is_empty() && report.refused().is_empty());
        if id == OLD {
            let expected = [
                (
                    XZ,
                    AnswerSubject::Product(cid("xz-utils")),
                    PossiblyAffected,
                ),
                (CLN, instance("core-lightning"), PossiblyAffected),
                (C52911, instance("bitcoin-core"), Affected),
                (C46598, instance("bitcoin-core"), Affected),
                (C62861, instance("bitcoin-core"), Affected),
                (C117346, instance("bitcoin-core"), Affected),
                (C117349, instance("bitcoin-core"), Affected),
                (PYSEC, instance("nutshell"), Affected),
                (BRONTIDE, instance("lnd"), Affected),
            ];
            assert_eq!(report.findings().len(), expected.len());
            for (id, subject, result) in expected {
                assert!(
                    report.findings().iter().any(|f| {
                        id_of(f) == id && f.subject() == &subject && f.result() == result
                    }),
                    "{id}"
                );
            }
        }
    }
}

#[test]
fn lab_old_synthetic_alert_set() {
    let report = lab(OLD);
    assert_eq!(split(&report), [6, 0, 3]);
    for (class, expected) in [
        (Alert, &[XZ, C52911, C62861, PYSEC, CLN, BRONTIDE][..]),
        (Quiet, &[C46598, C117346, C117349][..]),
    ] {
        let mut ids: Vec<_> = report
            .findings()
            .iter()
            .filter(|f| f.delivery() == class)
            .map(id_of)
            .collect();
        ids.sort();
        assert!(ids == expected, "{class:?}");
    }
}

const BUILD: &str = "This advisory applies only to some builds. Is this Bitcoin Core program a 32-bit build, or are its blocks stored on FAT32?";
const RC: &str = "What full version does bitcoind report, including any rcN?";
const PLATFORM: &str = "Guard Dog did not check which system the host itself runs. Is this host running umbrelOS, and which version?";
const LINKS: &str =
    "Might you open a link someone else sent you while logged in to this node's dashboard?";
const XZ_VERSION: &str = "Which xz-utils or liblzma version, if any, is installed where these services run, or on the host?";

type OpenFinding = (
    &'static str,
    AnswerSubject,
    Delivery,
    &'static [&'static str],
);

fn assert_open_findings(report: &MatchReport, rows: &[OpenFinding]) {
    assert_eq!(report.findings().len(), rows.len());
    for (id, subject, delivery, questions) in rows {
        let f = report
            .findings()
            .iter()
            .find(|f| id_of(f) == *id && f.subject() == subject)
            .unwrap_or_else(|| panic!("missing {id} on {subject:?}"));
        assert_eq!(f.result(), PossiblyAffected, "{id}");
        assert_eq!(f.delivery(), *delivery, "{id} on {subject:?}");
        assert!(
            f.questions() == *questions,
            "{id} on {subject:?}: questions"
        );
    }
}

#[test]
fn lab_regtest_findings_exact() {
    use SeverityLevel::{Low, Medium, Unknown};
    const CONTAINER: &str = "Guard Dog could not confirm which xz-utils version is inside this service's running container. Which version is installed there?";
    const COVERAGE: &str =
        "Guard Dog could not look everywhere xz-utils might be. Is it here, and which version?";
    const HOST: &str = "Guard Dog did not check the host itself for xz-utils. Which xz-utils version, if any, is installed on the host?";
    let report = lab(REGTEST);
    assert_eq!(split(&report), [4, 5, 0]);
    assert_open_findings(
        &report,
        &[
            (XZ, package("bitcoin-core"), UnverifiedOnly, &[CONTAINER]),
            (XZ, package("core-lightning"), UnverifiedOnly, &[CONTAINER]),
            (XZ, package("nutshell"), UnverifiedOnly, &[CONTAINER]),
            (XZ, package("lnd"), Alert, &[COVERAGE, XZ_VERSION]),
            (XZ, package("strfry"), Alert, &[COVERAGE, XZ_VERSION]),
            (
                XZ,
                AnswerSubject::Product(cid("xz-utils")),
                Alert,
                &[COVERAGE, HOST],
            ),
            (
                UMBREL,
                AnswerSubject::Platform(cid("umbrelos")),
                Alert,
                &[PLATFORM, LINKS],
            ),
            (
                C117346,
                instance("bitcoin-core"),
                UnverifiedOnly,
                &[BUILD, RC],
            ),
            (C117349, instance("bitcoin-core"), UnverifiedOnly, &[RC]),
        ],
    );
    for f in report.findings() {
        let level = match id_of(f) {
            C117346 => Low,
            C117349 => Medium,
            _ => Unknown,
        };
        assert_eq!(f.severity().level(), level);
        assert_eq!(f.severity().stated(), level != Unknown);
    }
}

#[test]
fn delivery_classes_on_live_shaped() {
    // Section 7, written before running findings. All twelve results are open.
    // No recorded image reads or owner statements are available on this scan.
    const CORE_REPLY: &str = "Guard Dog read Bitcoin Core's version only from what the service says about itself, so it can't rule this advisory out. An image digest or a file hash would settle it.";
    const MINT_REPLY: &str = "Guard Dog read Cashu Nutshell's version only from what the service says about itself, so it can't rule this advisory out. An image digest or a file hash would settle it.";
    const PEERS: &str = "Does this node have any peer connections, inbound or outbound?";
    const TEMPLATES: &str =
        "Does this node build block templates (mining, or getblocktemplate for a pool)?";
    const UNMAPPED: &str =
        "This advisory names software Guard Dog has no catalog entry for. Is it installed here?";
    const HISTORY: &str = "Was any wallet seed used in this setup created on a Coldcard Mk2, Mk3, Mk4, Mk5 or Q with affected firmware, at any time, even if that device is gone?";
    const MODEL: &str = "Which hardware wallet model and firmware track do you use, and which device created your seed?";
    let core = || instance("bitcoin-core");
    let expected: [OpenFinding; 12] = [
        (C35202, core(), UnverifiedOnly, &[CORE_REPLY]),
        (C52911, core(), UnverifiedOnly, &[CORE_REPLY]),
        (C52922, core(), UnverifiedOnly, &[CORE_REPLY]),
        (C46598, core(), UnverifiedOnly, &[CORE_REPLY]),
        (C62859, core(), UnverifiedOnly, &[PEERS, CORE_REPLY]),
        (C62861, core(), Alert, &[TEMPLATES, CORE_REPLY]),
        (C117346, core(), UnverifiedOnly, &[BUILD]),
        (C117349, core(), UnverifiedOnly, &[RC]),
        (PYSEC, instance("nutshell"), UnverifiedOnly, &[MINT_REPLY]),
        (XZ, AnswerSubject::Entry, Alert, &[UNMAPPED, XZ_VERSION]),
        (
            COLDCARD,
            AnswerSubject::Entry,
            Alert,
            &[UNMAPPED, HISTORY, MODEL],
        ),
        (
            UMBREL,
            AnswerSubject::Platform(cid("umbrelos")),
            Alert,
            &[PLATFORM, LINKS],
        ),
    ];
    let (_, s, products) = live_shaped()
        .into_iter()
        .find(|(id, ..)| *id == LS_REGTEST)
        .unwrap();
    let report = findings(&s, &products, &corpus_intakes());
    assert_open_findings(&report, &expected);
    assert_eq!(split(&report), [4, 8, 0]);
}

#[test]
fn affected_findings_name_the_records_fix() {
    let expected = [
        (C52911, "29.0"),
        (C46598, "30.0"),
        (C62861, "28.3"),
        (C117346, "29.5"),
        (C117349, "29.5"),
        (PYSEC, "0.18.0"),
        (BRONTIDE, "0.20.0-beta"),
    ];
    let products = judge_b_products();
    let report = lab(OLD);
    let affected: Vec<_> = report
        .findings()
        .iter()
        .filter(|f| f.result() == Affected)
        .collect();
    assert_eq!(affected.len(), expected.len());
    for (id, release) in expected {
        let f = affected.iter().find(|f| id_of(f) == id).unwrap();
        let FixAdvice::FixedIn(fix) = f.fix() else {
            panic!("{id}: unverified fix")
        };
        assert!(fix.version() == &FixVersion::Release(v(release)), "{id}");

        // Recheck the named release with the public evaluators, including
        // entries other than the one that supplied the boundary.
        let record = record(id);
        let advisory = record.advisory();
        let product = products.get(f.product().unwrap()).unwrap();
        let pair = report
            .verdicts()
            .iter()
            .find(|p| p.advisory().as_str() == id)
            .unwrap();
        let mut checked = 0;
        for e in 0..advisory.affected.len() {
            let answer = pair
                .answers()
                .iter()
                .find(|a| a.subject() == f.subject() && a.entry() == e)
                .unwrap();
            if matches!(answer.outcome(), EntryOutcome::ScopeExcluded) {
                continue;
            }
            let evidence = match product.scheme {
                SchemeChoice::BitcoinCore => evaluate_entry(
                    &BitcoinCore::new(RcEvidence::Reported),
                    advisory,
                    e,
                    Some(release),
                ),
                SchemeChoice::Channel(c) => {
                    evaluate_channel_entry(&ChannelScheme::new(c), advisory, e, Some(release))
                }
                SchemeChoice::Pep440 => evaluate_entry(&Pep440, advisory, e, Some(release)),
                _ => panic!("{id}: unexpected version scheme"),
            };
            assert_eq!(evidence, VersionEvidence::OutOfRange, "{id} entry {e}");
            checked += 1;
        }
        assert!(checked > 0, "{id}");
    }
}

// The variant harness holds Records, while findings accepts only Intakes.
// Recreate the six edits through intake, then compare to the harness's own
// records via every field of the resulting M8a verdicts.
fn edited_intakes(name: &str) -> Vec<Intake> {
    ALL_IDS
        .into_iter()
        .map(|id| match (name, id) {
            ("M" | "CVM", _) => corpus_copy(id, |j| j["schema_version"] = json!("1.8.0")),
            ("M2" | "CVM2", _) => corpus_copy(id, |j| j["schema_version"] = json!(1)),
            ("M3", _) => corpus_copy(id, |j| j["schema_version"] = json!(null)),
            ("CV5", C52911) => corpus_copy(id, |j| {
                j["database_specific"]["guard_dog"]["conditions"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"fact": "chain_has_dns_seeds"}));
            }),
            ("CV12", C62859) => {
                corpus_copy(id, |j| j["database_specific"]["guard_dog"] = json!("x"))
            }
            ("CV13", CLN) => {
                let mut j = corpus_json(CLN);
                j["id"] = json!("x_test-cln-withheld-yes");
                j["database_specific"]["details_withheld_by_vendor"] = json!("yes");
                Intake::__test_only_parse_as_new_corpus_record(
                    j.to_string().as_bytes(),
                    NewRecord::default(),
                )
            }
            ("CV5" | "CV12" | "CV13", _) => {
                Intake::__test_only_parse_as_corpus(&corpus_bytes(id), id)
            }
            _ => panic!("missing intake edits for {name}"),
        })
        .collect()
}

fn check_agreement(
    name: &str,
    s: &Setup,
    products: &Products,
    copies: Option<&[Record]>,
    originals: &[Intake],
) {
    let edited;
    let intakes = if copies.is_some() {
        edited = edited_intakes(name.split_whitespace().next().unwrap());
        &edited[..]
    } else {
        originals
    };
    let records = copies.map_or_else(corpus, <[Record]>::to_vec);
    let expected = verdicts(s, products, &records);
    let report = findings(s, products, intakes);
    assert!(
        report.refused().is_empty() && report.withdrawn().is_empty(),
        "{name}"
    );
    assert_verdicts(name, &report, &expected);
    let mut remaining = BTreeMap::new();
    for f in report.findings() {
        assert_eq!(f.source(), Source::GuardDogCorpus);
        assert!(f.shown_advisory() == f.advisory() && f.advisory().is_some());
        assert_ne!(f.result(), NotAffected, "{name}");
        assert!(
            remaining
                .insert((f.advisory().unwrap(), f.subject()), f)
                .is_none(),
            "{name}: duplicate"
        );
    }
    for pair in &expected {
        let mut worst = NotAffected;
        for subject in pair.subjects() {
            if subject.combined().result() != NotAffected {
                let f = remaining
                    .remove(&(pair.advisory(), subject.subject()))
                    .unwrap_or_else(|| panic!("{name}: missing subject"));
                assert_eq!(f.result(), subject.combined().result(), "{name}");
                assert!(f.questions() == subject.questions(), "{name}");
                worst = worst.max(f.result());
            }
        }
        assert_eq!(worst, pair.result(), "{name}");
    }
    assert!(remaining.is_empty(), "{name}: extra finding");
}

#[test]
fn findings_agree_with_pair_verdicts() {
    let intakes = corpus_intakes();
    // Both Judge B setups and both live labs. CV16b covers the shared port.
    for (name, s, products) in bases() {
        check_agreement(name, &s, &products, None, &intakes);
    }
    for v in variants() {
        check_agreement(
            v.name,
            &v.setup(),
            &v.products,
            v.records.as_deref(),
            &intakes,
        );
    }
    for v in condition_variants() {
        check_agreement(
            &v.title(),
            &v.setup(),
            &v.products,
            v.records.as_deref(),
            &intakes,
        );
    }
}

#[test]
fn findings_sorted() {
    use SeverityLevel::{Critical, High, Low, Medium, Unknown};
    let levels = [Critical, High, Unknown, Medium, Low];
    let mut intakes = corpus_intakes();
    intakes.push(Intake::parse(b"{"));
    intakes.reverse();
    // Include a Critical finding and id-less refusals as well as ties
    // across results, ids and the six xz subjects.
    let tapd = condition_variants()
        .into_iter()
        .find(|v| v.short() == "CV15c")
        .unwrap();
    for s in [
        setup(OLD, base_facts(OLD)),
        setup(REGTEST, base_facts(REGTEST)),
        tapd.setup(),
    ] {
        let report = findings(&s, &judge_b_products(), &intakes);
        assert!(
            report
                .verdicts()
                .windows(2)
                .all(|w| w[0].advisory() < w[1].advisory())
        );
        let mut keys: Vec<_> = report
            .findings()
            .iter()
            .map(|f| {
                (
                    levels
                        .iter()
                        .position(|level| *level == f.severity().level())
                        .unwrap(),
                    f.result() != Affected,
                    f.advisory().is_none(),
                    f.advisory(),
                    f.subject(),
                )
            })
            .collect();
        assert!(keys.is_sorted());
        assert_eq!(keys.iter().filter(|k| k.2).count(), 1);
        keys.dedup();
        assert_eq!(keys.len(), report.findings().len());
    }
}

#[test]
fn refusal_without_a_record_still_asks() {
    let s = setup(OLD, base_facts(OLD));
    let products = judge_b_products();
    // Even the corpus constructor can have no fallback if the stem has no rows.
    for intake in [
        Intake::parse(b"{"),
        Intake::__test_only_parse_as_corpus(b"{", "missing"),
    ] {
        let source = intake.source();
        assert!(intake.record().is_none());
        let report = findings(&s, &products, &[intake]);
        assert_eq!(report.refused().len(), 1);
        assert_eq!(report.refused()[0].source(), source);
        assert!(report.verdicts().is_empty());
        assert_eq!(report.findings().len(), 1);
        let f = &report.findings()[0];
        assert_eq!(f.subject(), &AnswerSubject::Entry);
        assert_eq!(f.source(), source);
        assert!(f.advisory().is_none() && f.shown_advisory().is_none());
        assert_eq!(f.result(), PossiblyAffected);
        assert_eq!(f.delivery(), Alert);
        assert_eq!(f.severity().level(), SeverityLevel::Unknown);
        assert!(
            f.questions()
                == [
                    "Guard Dog could not read this advisory (the file is damaged or in a form this version doesn't know). Is the software it names installed here, and which version?"
                ]
        );
    }
}

#[test]
fn withdrawal_only_suppresses_its_own_intake() {
    let products = judge_b_products();
    let s = setup(OLD, base_facts(OLD));
    let withdraw = |j: &mut serde_json::Value| j["withdrawn"] = json!("2026-12-11T00:00:00Z");
    // Same id, two sources. Only the external copy has a clean withdrawal.
    // The refused corpus file must still match its reviewed entries.
    for copy in [
        corpus_copy(C52911, withdraw),
        Intake::__test_only_parse_as_corpus(b"{", C52911),
    ] {
        let refused = copy.refusal().is_some();
        let report = findings(&s, &products, &[external_copy(C52911, withdraw), copy]);
        assert_eq!(report.refused().len(), usize::from(refused));
        assert_eq!(report.verdicts().len(), 2);
        assert_eq!(report.withdrawn().len(), if refused { 1 } else { 2 });
        for w in report.withdrawn() {
            assert!(w.advisory().as_str() == C52911);
            assert_eq!(w.honoured(), w.source() == Source::External);
        }
        assert_eq!(report.findings().len(), 1);
        let f = &report.findings()[0];
        assert_eq!(f.source(), Source::GuardDogCorpus);
        assert!(f.shown_advisory().unwrap().as_str() == C52911);
        assert_eq!(f.subject(), &instance("bitcoin-core"));
        assert_eq!(
            f.result(),
            if refused { PossiblyAffected } else { Affected }
        );
        assert_eq!(f.delivery(), Alert);
        assert_eq!(f.severity().level(), SeverityLevel::Unknown);
        assert!(f.fix() == &FixAdvice::NoneVerified(vec![FixVersion::Release(v("29.0"))]));
    }
}
