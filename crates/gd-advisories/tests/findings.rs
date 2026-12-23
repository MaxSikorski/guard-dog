//! Judge B findings, delivery classes and the fixes checked for each subject.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

mod common;

use std::collections::BTreeMap;

use common::*;
use gd_advisories::{
    AnswerSubject, BitcoinCore, ChannelScheme, ConditionCall, ConditionReport, Delivery,
    Delivery::{Alert, Quiet, UnverifiedOnly},
    EntryOutcome, Finding, FixAdvice, FixVersion, Intake, MatchReport, NewRecord, PairVerdict,
    Pep440, Products, RcEvidence, Record, SchemeChoice, Setup, SeverityLevel, Source, Verdict,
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

fn run(s: &Setup, products: &Products, intake: Intake) -> MatchReport {
    findings(s, products, &[intake])
}

fn on_lab(id: &str, intake: Intake) -> MatchReport {
    run(&setup(id, base_facts(id)), &judge_b_products(), intake)
}

#[track_caller]
fn only(report: &MatchReport) -> &Finding {
    assert_eq!(report.findings().len(), 1);
    &report.findings()[0]
}

#[track_caller]
fn assert_alert(f: &Finding, subject: AnswerSubject, result: Verdict) {
    assert_eq!(f.subject(), &subject);
    assert_eq!(f.result(), result);
    assert_eq!(f.severity().level(), SeverityLevel::Unknown);
    assert!(!f.severity().stated());
    assert_eq!(f.delivery(), Alert);
}

fn unverified(releases: &[&str]) -> FixAdvice {
    FixAdvice::NoneVerified(releases.iter().map(|r| FixVersion::Release(v(r))).collect())
}

// Check each sendable string directly. Debug output could mask a leak or
// print untrusted input on failure. Reported versions and prose stay local.
#[track_caller]
fn assert_hidden(f: &Finding, marker: &str) {
    let clean = |s: &str| !s.contains(marker);
    assert!(f.shown_advisory().is_none_or(|id| clean(id.as_str())));
    assert!(f.product_name().is_none_or(clean));
    assert!(f.shown_version().is_none_or(|v| clean(v.as_str())));
    assert!(f.questions().iter().all(|q| clean(q)));
    let safe_fix = |version: &FixVersion| match version {
        FixVersion::Release(v) => clean(v.as_str()),
        FixVersion::SeeAdvisory => true,
    };
    assert!(match f.fix() {
        FixAdvice::FixedIn(fix) => safe_fix(fix.version()),
        FixAdvice::LastAffected(v) => safe_fix(v),
        FixAdvice::NamedFixes(v) | FixAdvice::NoneVerified(v) => v.iter().all(safe_fix),
        FixAdvice::NoneNamed => true,
    });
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
    a.required() == b.required() && same_conditions(a.calls(), b.calls())
}

fn same_conditions(a: &[ConditionCall], b: &[ConditionCall]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(x, y)| {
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

// Compare even the local fields, without printing untrusted text on failure.
fn same_finding(a: &Finding, b: &Finding) -> bool {
    let raw = gd_core::Untrusted::expose_untrusted;
    a.advisory() == b.advisory()
        && a.source() == b.source()
        && a.shown_advisory() == b.shown_advisory()
        && a.product() == b.product()
        && a.product_name() == b.product_name()
        && a.subject() == b.subject()
        && a.shown_version() == b.shown_version()
        && a.reported_version() == b.reported_version()
        && a.result() == b.result()
        && a.severity() == b.severity()
        && a.delivery() == b.delivery()
        && a.fix() == b.fix()
        && a.questions() == b.questions()
        && same_conditions(a.required(), b.required())
        && same_conditions(a.exposure_notes(), b.exposure_notes())
        && a.evidence() == b.evidence()
        && a.summary().map(raw) == b.summary().map(raw)
        && a.playbook()
            .iter()
            .map(raw)
            .eq(b.playbook().iter().map(raw))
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

type FindingKey<'a> = (&'a str, AnswerSubject, Verdict);

fn key_of(f: &Finding) -> FindingKey<'_> {
    (id_of(f), f.subject().clone(), f.result())
}

fn old_exact(mut keys: Vec<FindingKey<'_>>) -> bool {
    let mut expected = [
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
    expected.sort();
    keys.sort();
    keys == expected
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
            assert!(old_exact(report.findings().iter().map(key_of).collect()));
        }
    }
}

#[test]
fn findings_negative_controls() {
    use gd_advisories::{PairVersion, Tri, withheld};
    let report = lab(OLD);
    let mut dropped: Vec<_> = report.findings().iter().map(key_of).collect();
    assert!(old_exact(dropped.clone()));
    dropped.retain(|(id, ..)| *id != C46598);
    assert_eq!(dropped.len(), 8);
    assert!(!old_exact(dropped));

    // Bypass conditions (every required call holds) before building the
    // keys. These intact records have no damage and history is cleared.
    let mut bypassed = Vec::new();
    for (pair, record) in report.verdicts().iter().zip(corpus()) {
        let id = pair.advisory().as_str();
        assert!(record.reviewed_id() == Some(id));
        for subject in pair.subjects() {
            let result = match subject.version() {
                PairVersion::InRange if withheld(&record) == Tri::False => Affected,
                PairVersion::InRange | PairVersion::Unknown => PossiblyAffected,
                PairVersion::NotApplicable | PairVersion::OutOfRange => continue,
            };
            bypassed.push((id, subject.subject().clone(), result));
        }
    }
    assert!(bypassed.contains(&(C62859, instance("bitcoin-core"), Affected)));
    assert!(!old_exact(bypassed));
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

    // In both old scans the same four Core questions join the summary
    // and two confirmed lower-severity hits remain local. The shared port
    // opens two more LND findings and two Alby Hub subjects.
    for (name, s, products) in live_shaped()
        .into_iter()
        .filter(|(id, ..)| *id != LS_REGTEST)
    {
        let report = findings(&s, &products, &corpus_intakes());
        let alerts = if name == LS_OLD { 10 } else { 14 };
        assert_eq!(split(&report), [alerts, 4, 2], "{name}");
        for f in report.findings() {
            let expected = match id_of(f) {
                C35202 | C52922 | C62859 | C117346 => UnverifiedOnly,
                C46598 | C117349 => Quiet,
                _ => Alert,
            };
            assert_eq!(f.delivery(), expected, "{name}");
        }
    }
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
    check_subjects(name, &expected, report.findings());
}

fn check_subjects(name: &str, expected: &[PairVerdict], actual: &[Finding]) {
    let mut remaining = BTreeMap::new();
    for f in actual {
        assert_eq!(f.source(), Source::GuardDogCorpus);
        assert!(f.shown_advisory() == f.advisory() && f.advisory().is_some());
        assert_ne!(f.result(), NotAffected, "{name}");
        assert_eq!(f.questions().is_empty(), f.result() == Affected, "{name}");
        assert!(
            remaining
                .insert((f.advisory().unwrap(), f.subject()), f)
                .is_none(),
            "{name}: duplicate"
        );
    }
    for pair in expected {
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

fn external_labs() -> impl Iterator<Item = (Setup, Products)> {
    let labs = [OLD, REGTEST].map(|id| (setup(id, base_facts(id)), judge_b_products()));
    labs.into_iter()
        .chain(live_shaped().map(|(_, s, p)| (s, p)))
}

fn external_setups() -> impl Iterator<Item = (Setup, Products)> {
    external_labs()
        .chain(variants().into_iter().map(|v| (v.setup(), v.products)))
        .chain(
            condition_variants()
                .into_iter()
                .map(|v| (v.setup(), v.products)),
        )
}

#[track_caller]
fn check_external_fixes(s: &Setup, p: &Products, copies: &[Intake]) -> MatchReport {
    use gd_advisories::{EntryFix, fix_for_subject, version_answers};
    let report = findings(s, p, copies);
    assert_eq!(report.verdicts().len(), copies.len());
    assert!(
        !report
            .findings()
            .iter()
            .any(|f| matches!(f.fix(), FixAdvice::FixedIn(_))),
        "external finding confirmed a fix"
    );
    for f in report.findings() {
        assert_eq!(f.source(), Source::External);
        assert!(f.fix() == &FixAdvice::NoneNamed, "finding offered advice");
    }
    for pair in report.verdicts() {
        assert!(
            pair.answers()
                .iter()
                .all(|a| a.fix() == &EntryFix::NoneNamed),
            "report entry offered a candidate"
        );
    }
    for copy in copies {
        let r = copy.parsed().unwrap();
        assert_eq!(r.source(), Source::External);
        let answers = version_answers(s, p, r);
        assert!(!answers.is_empty());
        assert!(verdicts(s, p, std::slice::from_ref(r))[0].answers() == answers);
        for a in answers {
            assert!(a.fix() == &EntryFix::NoneNamed, "entry offered a candidate");
            assert!(
                fix_for_subject(s, p, r, a.subject()) == FixAdvice::NoneNamed,
                "subject offered advice"
            );
        }
    }
    report
}

#[test]
fn external_records_never_confirm_or_name_a_fix() {
    let copies = ALL_IDS.map(|id| Intake::parse(&corpus_bytes(id)));
    for (s, p) in external_setups() {
        check_external_fixes(&s, &p, &copies);
    }

    let p = Products::reviewed().unwrap();
    let hit = |s: &Setup, copy: Intake, product: &str| {
        let report = check_external_fixes(s, &p, &[copy]);
        let f = report
            .findings()
            .iter()
            .find(|f| f.subject() == &instance(product))
            .unwrap();
        assert_alert(f, instance(product), Affected);
    };
    let old = setup(OLD, base_facts(OLD));
    let mut facts = base_facts(OLD);
    facts.retain(|f| !matches!(f.claim, gd_core::Claim::BlockStorage(_)));
    let no_storage = setup(OLD, facts);
    for (id, release, s) in [(C117346, "29.5", &no_storage), (C46598, "29.0", &old)] {
        let alias = external_copy(id, |j| {
            j["id"] = json!("GHSA-aaaa-bbbb-cccc");
            j["aliases"] = json!([id]);
            j["affected"].as_array_mut().unwrap().truncate(1);
            j["affected"][0]["ranges"]
                .as_array_mut()
                .unwrap()
                .truncate(1);
            j["affected"][0]["ranges"][0]["events"][1] = json!({"fixed":release});
        });
        hit(s, alias, "bitcoin-core");
    }
    let cases = condition_variants();
    let case = |name| cases.iter().find(|c| c.short() == name).unwrap().setup();
    let hidden = external_copy(TAPD, |j| {
        let range = &mut j["affected"][0]["ranges"][0];
        range["type"] = json!("ECOSYSTEM");
        range["events"][1] = json!({"fixed":"v0.18.5-beta"});
    });
    hit(&case("CV15c"), hidden, "lnd");
    hit(
        &case("CV9b"),
        external_boundary(ALBY, "1.18.5", false),
        "alby-hub",
    );
    let g3 = by_name(&variants(), "G3").setup();
    for id in [BRONTIDE, TAPD] {
        let terminal = external_copy(TAPD, |j| {
            j["id"] = json!(id);
            j["affected"] = json!([j["affected"][2]]);
        });
        hit(&g3, terminal, "lightning-terminal");
    }
    for release in ["29.0", "30.0"] {
        let mut copies = [
            Intake::parse(&corpus_bytes(C52911)),
            fixed_copy(C52911, release),
        ];
        for _ in 0..2 {
            let report = check_external_fixes(&old, &p, &copies);
            assert_alert(only(&report), instance("bitcoin-core"), Affected);
            copies.reverse();
        }
    }
}

fn check_external_withdrawals(s: &Setup, p: &Products, active: &[Intake], dated: &[Intake]) {
    let before = findings(s, p, active);
    let after = findings(s, p, dated);
    assert!(before.refused().is_empty() && after.refused().is_empty());
    assert!(before.withdrawn().is_empty());
    assert_eq!(before.findings().len(), after.findings().len());
    for (a, b) in before.findings().iter().zip(after.findings()) {
        assert!(same_finding(a, b), "withdrawal changed an external finding");
    }
    assert_eq!(before.verdicts().len(), after.verdicts().len());
    for (a, b) in before.verdicts().iter().zip(after.verdicts()) {
        assert!(same_verdict(a, b));
    }
    let mut listed = after.withdrawn().iter();
    for copy in dated {
        let advisory = copy.parsed().unwrap().advisory();
        if advisory.is_withdrawn() {
            let w = listed.next().unwrap();
            assert!(w.advisory() == &advisory.id);
            assert_eq!(w.source(), Source::External);
            assert!(!w.honoured());
        }
    }
    assert!(listed.next().is_none());
}

#[test]
fn external_withdrawals_never_silence() {
    let active = ALL_IDS.map(|id| Intake::parse(&corpus_bytes(id)));
    let dated =
        ALL_IDS.map(|id| external_copy(id, |j| j["withdrawn"] = json!("2026-12-11T00:00:00Z")));
    assert!(
        dated
            .iter()
            .all(|i| i.parsed().unwrap().advisory().is_withdrawn())
    );
    for (s, p) in external_setups() {
        check_external_withdrawals(&s, &p, &active, &dated);
    }
    let s = setup(OLD, base_facts(OLD));
    let p = judge_b_products();
    for range in [
        json!({"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.0"},{"fixed":"2.0"}]}),
        json!({"type":"GIT","repo":"https://example.test/project",
            "events":[{"introduced":"a".repeat(40)},{"fixed":"a".repeat(40)}]}),
    ] {
        let copy = |withdrawn: bool, release: &str| {
            external_copy(C52911, |j| {
                if withdrawn {
                    j["withdrawn"] = json!("2026-11-17T12:34:59Z");
                }
                j["affected"][0]["ranges"][0]["events"][1]["fixed"] = json!(release);
                j["affected"].as_array_mut().unwrap().push(json!({
                    "package":{"ecosystem":"PyPI","name":"unmapped-test"}, "ranges":[range]
                }));
            })
        };
        let plain = [copy(false, "29.0")];
        assert_eq!(findings(&s, &p, &plain).verdicts()[0].result(), Affected);
        check_external_withdrawals(&s, &p, &plain, &[copy(true, "29.0")]);
        let mut active = [fixed_copy(C52911, "29.0"), copy(false, "30.0")];
        let mut dated = [fixed_copy(C52911, "29.0"), copy(true, "30.0")];
        for _ in 0..2 {
            check_external_withdrawals(&s, &p, &active, &dated);
            active.reverse();
            dated.reverse();
        }
    }
}

#[test]
fn external_copies_never_change_corpus_findings() {
    // Include a setup with nothing checked, so even products absent from
    // every lab have a corpus finding to compare.
    let setups: Vec<_> = external_labs()
        .chain([(setup(OLD, vec![]), judge_b_products())])
        .collect();
    for id in ALL_IDS {
        let mut seen = false;
        for (s, p) in &setups {
            let baseline = run(s, p, corpus_copy(id, |_| {}));
            seen |= !baseline.findings().is_empty();
            for other in [
                Intake::parse(&corpus_bytes(id)),
                external_copy(id, |j| {
                    j["id"] = json!(j["aliases"][0].as_str().unwrap_or("GHSA-aaaa-bbbb-cccc"));
                    j["aliases"] = json!([id]);
                }),
                external_copy(id, |j| j["withdrawn"] = json!("2026-12-11T00:00:00Z")),
                external_boundary(id, "99.0.0", false),
                external_copy(id, |j| j["id"] = json!("x_test-unrelated")),
            ] {
                assert!(other.parsed().is_some());
                let mut copies = [corpus_copy(id, |_| {}), other];
                for _ in 0..2 {
                    let mixed = findings(s, p, &copies);
                    let mut corpus = mixed
                        .findings()
                        .iter()
                        .filter(|f| f.source() == Source::GuardDogCorpus);
                    for expected in baseline.findings() {
                        assert!(
                            corpus.next().is_some_and(|f| same_finding(f, expected)),
                            "{id} corpus finding changed"
                        );
                    }
                    assert!(corpus.next().is_none());
                    // Isolation goes both ways. A matching id cannot give the
                    // outside copy a reviewed name or the corpus fix.
                    for f in mixed
                        .findings()
                        .iter()
                        .filter(|f| f.source() == Source::External)
                    {
                        assert!(
                            f.shown_advisory().is_none() && f.fix() == &FixAdvice::NoneNamed,
                            "{id} mixed report offered outside advice"
                        );
                    }
                    copies.reverse();
                }
            }
        }
        assert!(seen, "{id} had no corpus finding to compare");
    }
}

#[test]
fn withdrawal_only_suppresses_its_own_intake() {
    let products = judge_b_products();
    let s = setup(OLD, base_facts(OLD));
    let withdraw = |j: &mut serde_json::Value| j["withdrawn"] = json!("2026-12-11T00:00:00Z");
    // Neither an outside date nor a change to the reviewed file suppresses
    // the hit. A refused corpus file must still match its reviewed entries.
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
            assert!(!w.honoured());
        }
        assert_eq!(report.findings().len(), 2);
        let from = |source| {
            report
                .findings()
                .iter()
                .find(|f| f.source() == source)
                .unwrap()
        };
        let outside = from(Source::External);
        assert_alert(outside, instance("bitcoin-core"), Affected);
        assert!(outside.fix() == &FixAdvice::NoneNamed);
        let f = from(Source::GuardDogCorpus);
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

// A report may contain several revisions from a single source. Test both
// orders so that keeping the first or last copy cannot pass.
mod duplicates {
    use super::*;

    fn both_orders(mut copies: [Intake; 2], check: impl Fn(&MatchReport)) {
        let s = setup(OLD, base_facts(OLD));
        let products = judge_b_products();
        for _ in 0..2 {
            check(&findings(&s, &products, &copies));
            copies.reverse();
        }
    }

    fn core() -> Intake {
        Intake::parse(&corpus_bytes(C52911))
    }

    #[test]
    fn identical_copies_share_one_finding_per_subject_and_source() {
        both_orders([core(), core()], |report| {
            assert_eq!(report.verdicts().len(), 2);
            let f = only(report);
            assert_alert(f, instance("bitcoin-core"), Affected);
            assert!(f.fix() == &FixAdvice::NoneNamed);
        });
        both_orders([core(), corpus_copy(C52911, |_| {})], |report| {
            assert_eq!(report.findings().len(), 2);
            for source in [Source::External, Source::GuardDogCorpus] {
                assert!(report.findings().iter().any(|f| f.source() == source));
            }
        });

        let s = setup(REGTEST, base_facts(REGTEST));
        let report = findings(
            &s,
            &judge_b_products(),
            &[corpus_copy(XZ, |_| {}), corpus_copy(XZ, |_| {})],
        );
        assert_eq!(report.findings().len(), 6);
        assert_eq!(split(&report), [3, 3, 0]);
    }

    #[test]
    fn conflicting_copies_cannot_verify_a_fix() {
        assert!(only(&on_lab(OLD, fixed_copy(C52911, "30.0"))).fix() == &FixAdvice::NoneNamed);
        // The second range can also exclude this setup yet include the
        // other copy's proposed upgrade. An empty finding list proves nothing.
        let later_range = || {
            external_copy(C52911, |j| {
                j["affected"][0]["ranges"][0]["events"] =
                    json!([{"introduced":"29.0"},{"fixed":"30.0"}]);
            })
        };
        assert_eq!(
            on_lab(OLD, later_range()).verdicts()[0].result(),
            NotAffected
        );
        for other in [fixed_copy(C52911, "30.0"), later_range()] {
            both_orders([core(), other], |report| {
                assert_eq!(report.verdicts().len(), 2);
                let f = only(report);
                assert_alert(f, instance("bitcoin-core"), Affected);
                assert!(f.fix() == &FixAdvice::NoneNamed);
            });
        }
        // Even a hidden boundary cannot be offered, alone or in a pair.
        for release in ["0.18.1", "0.19.1"] {
            assert!(only(&on_lab(OLD, fixed_copy(PYSEC, release))).fix() == &FixAdvice::NoneNamed);
        }
        both_orders(
            [fixed_copy(PYSEC, "0.18.1"), fixed_copy(PYSEC, "0.19.1")],
            |report| {
                let f = only(report);
                assert_alert(f, instance("nutshell"), Affected);
                assert!(f.fix() == &FixAdvice::NoneNamed);
            },
        );
    }

    #[test]
    fn duplicate_refusals_keep_their_evidence() {
        let refused = || {
            external_copy(C52911, |j| {
                j.as_object_mut().unwrap().remove("modified");
            })
        };
        both_orders([refused(), refused()], |report| {
            assert_eq!(report.refused().len(), 2);
            assert!(report.verdicts().is_empty());
            let f = only(report);
            assert_alert(
                f,
                AnswerSubject::Product(cid("bitcoin-core")),
                PossiblyAffected,
            );
            assert_eq!(f.questions().len(), 1);
        });
        both_orders([core(), refused()], |report| {
            assert_eq!(report.refused().len(), 1);
            assert_eq!(report.findings().len(), 2); // instance and product
            assert!(
                report
                    .findings()
                    .iter()
                    .all(|f| f.delivery() == Alert && f.fix() == &FixAdvice::NoneNamed)
            );
        });
        // No id means no evidence that the files describe one advisory.
        both_orders([Intake::parse(b"{"), Intake::parse(b"[]")], |report| {
            assert_eq!(report.refused().len(), 2);
            assert_eq!(report.findings().len(), 2);
        });
    }

    #[test]
    fn withdrawn_duplicates_do_not_silence_active_copies() {
        for damaged in [false, true] {
            let withdrawn = external_copy(C52911, |j| {
                j["withdrawn"] = json!("2026-12-11T00:00:00Z");
                if damaged {
                    j["schema_version"] = json!(null);
                }
            });
            both_orders([core(), withdrawn], |report| {
                assert_eq!(report.withdrawn().len(), 1);
                assert!(!report.withdrawn()[0].honoured());
                assert_eq!(report.verdicts().len(), 2);
                let f = only(report);
                assert_alert(f, instance("bitcoin-core"), Affected);
                assert!(f.fix() == &FixAdvice::NoneNamed);
            });
        }
    }

    #[test]
    fn incomplete_withdrawals_keep_their_fix_veto() {
        for git in [false, true] {
            let copy = external_copy(C52911, |j| {
                j["withdrawn"] = json!("2026-11-17T12:34:59Z");
                let ranges = &mut j["affected"][0]["ranges"];
                ranges[0]["events"][1]["fixed"] = json!("30.0");
                if git {
                    ranges.as_array_mut().unwrap().push(json!({
                        "type":"GIT","events":[{"introduced":"0"},{"fixed":"not-a-commit"}]
                    }));
                } else {
                    j["published"] = json!(null);
                }
            });
            both_orders([core(), copy], |report| {
                assert_eq!(report.verdicts().len(), 2);
                let f = only(report);
                assert_alert(f, instance("bitcoin-core"), Affected);
                assert!(f.fix() == &FixAdvice::NoneNamed);
                assert_eq!(report.withdrawn().len(), 1);
                assert!(!report.withdrawn()[0].honoured());
            });
        }
    }

    #[test]
    fn malformed_unmapped_ranges_keep_their_fix_veto() {
        for range in [
            json!({"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"not-a-release"}]}),
            json!({"type":"ECOSYSTEM","events":[{"introduced":"0"},{"limit":"0"}]}),
        ] {
            let withdrawn = external_copy(C52911, |j| {
                j["withdrawn"] = json!("2026-11-17T12:34:59Z");
                j["affected"][0]["ranges"][0]["events"][1]["fixed"] = json!("30.0");
                j["affected"].as_array_mut().unwrap().push(json!({
                    "package":{"ecosystem":"PyPI","name":"unmapped-test"},
                    "ranges":[range]
                }));
            });
            both_orders([core(), withdrawn], |report| {
                assert_eq!(report.verdicts().len(), 2);
                assert_eq!(report.withdrawn().len(), 1);
                assert!(!report.withdrawn()[0].honoured());
                let f = report
                    .findings()
                    .iter()
                    .find(|f| f.subject() == &instance("bitcoin-core"))
                    .unwrap();
                assert_alert(f, instance("bitcoin-core"), Affected);
                assert!(f.fix() == &FixAdvice::NoneNamed);
            });
        }
    }

    #[test]
    fn required_condition_damage_vetoes_a_verified_fix_in_either_order() {
        let damaged = || {
            corpus_copy(C52911, |j| {
                j["database_specific"]["guard_dog"]["conditions"][0]["x_probe"] = json!(1);
            })
        };
        both_orders([corpus_copy(C52911, |_| {}), damaged()], |report| {
            let f = only(report);
            assert_alert(f, instance("bitcoin-core"), Affected);
            assert!(f.fix() == &FixAdvice::NoneNamed);
        });
        both_orders([damaged(), damaged()], |report| {
            let f = only(report);
            assert_alert(f, instance("bitcoin-core"), PossiblyAffected);
            assert!(f.fix() == &unverified(&["29.0"]));
        });

        // The intact peer condition clears this setup. That copy has no
        // finding here to confirm the other copy's candidate.
        let empty = corpus_copy(C62859, |j| {
            j["database_specific"]["guard_dog"]["conditions"] = json!([]);
        });
        both_orders([corpus_copy(C62859, |_| {}), empty], |report| {
            let f = only(report);
            assert_alert(f, instance("bitcoin-core"), PossiblyAffected);
            assert!(f.fix() == &FixAdvice::NoneNamed);
        });

        // Both copies can still confirm the same fix with optional damage.
        let optional = corpus_copy(C46598, |j| {
            j["database_specific"]["guard_dog"]["conditions"][1]["x_probe"] = json!(1);
        });
        both_orders([corpus_copy(C46598, |_| {}), optional], |report| {
            let f = only(report);
            assert_alert(f, instance("bitcoin-core"), Affected);
            assert_eq!(fixed(f), &FixVersion::Release(v("30.0")));
        });
    }

    #[test]
    fn duplicate_questions_survive_in_either_order() {
        let [(_, s, products), ..] = live_shaped();
        let mut copies = [
            external_copy(PYSEC, |_| {}),
            external_copy(PYSEC, |j| j["schema_version"] = json!("1.8.0")),
        ];
        let mut questions: Vec<_> = copies
            .iter()
            .flat_map(|copy| {
                let report = findings(&s, &products, std::slice::from_ref(copy));
                only(&report).questions().to_vec()
            })
            .collect();
        questions.sort();
        questions.dedup();
        assert_eq!(questions.len(), 2);
        for _ in 0..2 {
            let report = findings(&s, &products, &copies);
            let f = only(&report);
            assert_alert(f, instance("nutshell"), PossiblyAffected);
            assert!(f.questions() == questions);
            copies.reverse();
        }
    }

    #[test]
    fn duplicate_damage_keeps_the_hit_and_loudest_delivery() {
        let clean = corpus_copy(C46598, |_| {});
        let refused = Intake::__test_only_parse_as_corpus(b"{", C46598);
        both_orders([clean, refused], |report| {
            assert_eq!(report.refused().len(), 1);
            assert_eq!(report.verdicts().len(), 2);
            let f = only(report);
            assert_alert(f, instance("bitcoin-core"), Affected);
            assert!(f.questions().is_empty());
            assert!(f.fix() == &FixAdvice::NoneNamed);
        });
    }

    #[test]
    fn duplicate_damage_makes_severity_unknown() {
        let products = judge_b_products();
        for (id, level, product, s) in [
            (
                C52911,
                SeverityLevel::High,
                "bitcoin-core",
                setup(OLD, base_facts(OLD)),
            ),
            (
                BTCPAY,
                SeverityLevel::Critical,
                "btcpay-server",
                btcpay_setup(),
            ),
        ] {
            let clean = || corpus_copy(id, |_| {});
            let control = run(&s, &products, clean());
            let hit = only(&control);
            assert_eq!(hit.severity().level(), level);
            assert!(hit.severity().stated());
            assert_eq!(hit.result(), Affected);
            assert_eq!(hit.delivery(), Alert);

            for damaged in [
                corpus_copy(id, |j| j["published"] = json!(false)),
                Intake::__test_only_parse_as_corpus(b"{", id),
            ] {
                let mut copies = [clean(), damaged];
                for _ in 0..2 {
                    let report = findings(&s, &products, &copies);
                    assert_eq!(report.verdicts().len(), 2);
                    assert_alert(only(&report), instance(product), Affected);
                    copies.reverse();
                }
            }
        }
    }
}

mod intake_cases {
    use super::*;
    use gd_advisories::{ConditionName, GapKind, Verdict};
    use serde_json::Value;

    const WITHDRAWN: &str = "2026-12-11T00:00:00Z";
    const CORE_ID: &str = "x_test-52911-withdrawn";
    const DEVICE_ID: &str = "x_test-coldcard-withdrawn";
    const HISTORY: &str = "Was any wallet seed used in this setup created on a Coldcard Mk2, Mk3, Mk4, Mk5 or Q with affected firmware, at any time, even if that device is gone?";
    const MODEL: &str = "Which hardware wallet model and firmware track do you use, and which device created your seed?";
    const UNREADABLE: &str =
        "This advisory has a condition Guard Dog can't check yet. Does it apply to this setup?";

    pub(super) fn cv20() -> Setup {
        condition_variants()
            .into_iter()
            .find(|v| v.short() == "CV20")
            .unwrap()
            .setup()
    }

    fn core_absent() -> Setup {
        let mut facts = base_facts(OLD);
        make_not_found(&mut facts, OLD, "bitcoin-core", None);
        setup(OLD, facts)
    }

    fn core_finding(report: &MatchReport, result: Verdict) -> &Finding {
        let f = only(report);
        assert_alert(f, instance("bitcoin-core"), result);
        assert_eq!(f.source(), Source::GuardDogCorpus);
        assert!(f.fix() == &unverified(&["29.0"]));
        f
    }

    // Use a new record so the withdrawal itself agrees with its reviewed row.
    // For damage cases freeze those rows before editing the file.
    pub(super) fn withdrawn_core(edit: impl FnOnce(&mut Value)) -> Intake {
        let mut j = corpus_json(C52911);
        j["id"] = json!(CORE_ID);
        j["withdrawn"] = json!(WITHDRAWN);
        let reviewed = j.to_string();
        edit(&mut j);
        Intake::__test_only_parse_as_new_corpus_record(
            j.to_string().as_bytes(),
            NewRecord {
                reviewed: Some(reviewed.as_bytes()),
                history_bound: false,
            },
        )
    }

    pub(super) fn withdrawn_device() -> Intake {
        let mut j = corpus_json(COLDCARD);
        j["id"] = json!(DEVICE_ID);
        j["withdrawn"] = json!(WITHDRAWN);
        Intake::__test_only_parse_as_new_corpus_record(
            j.to_string().as_bytes(),
            NewRecord {
                history_bound: true,
                ..NewRecord::default()
            },
        )
    }

    fn listed(report: &MatchReport, id: &str, source: Source, honoured: bool) {
        assert!(report.refused().is_empty());
        assert_eq!(report.verdicts().len(), 1);
        assert!(report.verdicts()[0].advisory().as_str() == id);
        assert_eq!(report.withdrawn().len(), 1);
        let w = &report.withdrawn()[0];
        assert!(w.advisory().as_str() == id);
        assert_eq!(w.source(), source);
        assert_eq!(w.honoured(), honoured);
        assert_eq!(report.findings().is_empty(), honoured);
        if source == Source::External {
            let core = report
                .findings()
                .iter()
                .find(|f| f.subject() == &instance("bitcoin-core"))
                .unwrap();
            assert_alert(core, instance("bitcoin-core"), Affected);
            assert!(core.fix() == &FixAdvice::NoneNamed);
        }
    }

    #[test]
    fn withdrawn_records_are_listed_not_reported() {
        let clean = on_lab(OLD, withdrawn_core(|_| {}));
        listed(&clean, CORE_ID, Source::GuardDogCorpus, true);
        assert_eq!(clean.verdicts()[0].result(), Affected);

        let changed = on_lab(
            OLD,
            corpus_copy(C52911, |j| j["withdrawn"] = json!(WITHDRAWN)),
        );
        listed(&changed, C52911, Source::GuardDogCorpus, false);
        core_finding(&changed, Affected);
        let lowered = on_lab(
            OLD,
            corpus_copy(C52911, |j| {
                j["database_specific"]["vendor_severity"] = json!("Low");
            }),
        );
        assert!(lowered.withdrawn().is_empty());
        core_finding(&lowered, Affected);

        // W2. The condition shape alone blocks the withdrawal.
        let shape = withdrawn_core(|j| {
            j["database_specific"]["guard_dog"]["conditions"][0]["x_probe"] = json!(1);
        });
        let rec = shape.parsed().unwrap();
        let products = judge_b_products();
        assert!(rec.__test_only_damaged(&products));
        assert!(!rec.__test_only_uncertain(&products));
        let report = on_lab(OLD, shape);
        listed(&report, CORE_ID, Source::GuardDogCorpus, false);
        let f = only(&report);
        assert_alert(f, instance("bitcoin-core"), PossiblyAffected);
        assert_eq!(f.required().len(), 1);
        assert_eq!(f.required()[0].name(), ConditionName::Unreadable);
        assert!(f.questions() == [UNREADABLE]);
        assert!(f.fix() == &unverified(&["29.0"]));

        let gap = withdrawn_core(|j| j["affected"][0]["database_specific"] = json!(1));
        let report = on_lab(OLD, gap);
        listed(&report, CORE_ID, Source::GuardDogCorpus, false);
        core_finding(&report, Affected);
    }

    #[test]
    fn open_history_blocks_version_only_delivery() {
        let [(_, s, products), ..] = live_shaped();
        // A feed can attach a history-bound id to any package. Use a
        // product with a version check and no independent clearing source.
        for (id, delivery) in [(PYSEC, UnverifiedOnly), (COLDCARD, Alert)] {
            let intake = external_copy(PYSEC, |j| j["id"] = json!(id));
            let history = gd_advisories::history_gate(&s, intake.parsed().unwrap());
            assert_eq!(history.is_bound(), id == COLDCARD);
            assert!(!history.is_cleared());
            let report = run(&s, &products, intake);
            let f = only(&report);
            assert_eq!(f.subject(), &instance("nutshell"));
            assert_eq!(f.result(), PossiblyAffected);
            assert_eq!(f.delivery(), delivery);
        }
    }

    #[test]
    fn withdrawn_records_obey_the_gates() {
        let open = run(&cv20(), &judge_b_products(), withdrawn_device());
        listed(&open, DEVICE_ID, Source::GuardDogCorpus, false);
        assert_alert(
            only(&open),
            AnswerSubject::Product(cid("coldcard")),
            PossiblyAffected,
        );
        assert!(only(&open).questions().iter().any(|q| q == HISTORY));
        let cleared = on_lab(OLD, withdrawn_device());
        listed(&cleared, DEVICE_ID, Source::GuardDogCorpus, true);

        for version in [json!("1.8.0"), json!(1), Value::Null] {
            let intake = withdrawn_core(|j| j["schema_version"] = version);
            let report = on_lab(OLD, intake);
            listed(&report, CORE_ID, Source::GuardDogCorpus, false);
            core_finding(&report, Affected);
        }
        // Omission is honoured only if the reviewed row also omits the schema.
        let mut j = corpus_json(C52911);
        j["id"] = json!(CORE_ID);
        j["withdrawn"] = json!(WITHDRAWN);
        j.as_object_mut().unwrap().remove("schema_version");
        let absent = Intake::__test_only_parse_as_new_corpus_record(
            j.to_string().as_bytes(),
            NewRecord::default(),
        );
        listed(&on_lab(OLD, absent), CORE_ID, Source::GuardDogCorpus, true);

        for omit in [true, false] {
            let intake = withdrawn_core(|j| {
                if omit {
                    j.as_object_mut().unwrap().remove("database_specific");
                } else {
                    j["database_specific"] = Value::Null;
                }
            });
            let report = on_lab(OLD, intake);
            listed(&report, CORE_ID, Source::GuardDogCorpus, false);
            assert!(
                core_finding(&report, PossiblyAffected)
                    .questions()
                    .iter()
                    .any(|q| q == UNREADABLE)
            );
        }
        let external = external_copy(C52911, |j| {
            j["id"] = json!(CORE_ID);
            j["withdrawn"] = json!(WITHDRAWN);
            j.as_object_mut().unwrap().remove("database_specific");
        });
        listed(&on_lab(OLD, external), CORE_ID, Source::External, false);
    }

    #[test]
    fn gate_raised_findings_have_a_subject() {
        let s = cv20();
        for (id, intake) in [
            (COLDCARD, corpus_copy(COLDCARD, |_| {})),
            (DEVICE_ID, withdrawn_device()),
        ] {
            let report = run(&s, &judge_b_products(), intake);
            if id == DEVICE_ID {
                listed(&report, id, Source::GuardDogCorpus, false);
            } else {
                assert!(report.withdrawn().is_empty());
            }
            assert!(
                report.verdicts()[0]
                    .answers()
                    .iter()
                    .all(|a| a.outcome() == &EntryOutcome::Absent)
            );
            let f = only(&report);
            assert!(id_of(f) == id && f.shown_advisory() == f.advisory());
            assert_alert(f, AnswerSubject::Product(cid("coldcard")), PossiblyAffected);
            assert_eq!(f.product(), Some(&cid("coldcard")));
            assert!(f.shown_version().is_none() && f.reported_version().is_none());
            assert!(f.fix() == &FixAdvice::NoneNamed);
            assert!(f.questions() == [HISTORY, MODEL]);
        }
    }

    #[test]
    fn withdrawals_need_a_full_read() {
        // Test the original External file and also isolate the evaluator's
        // unreadable boundary with no intake gaps at all. External records
        // otherwise carry UnreviewedExtension gaps for the corpus notes.
        for keep_notes in [false, true] {
            let mut base = corpus_json(C52911);
            base["withdrawn"] = json!(WITHDRAWN);
            if !keep_notes {
                base.as_object_mut().unwrap().remove("database_specific");
                base["affected"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("database_specific");
            }
            for (events, expected_gap) in [
                (None, None),
                (Some(json!([])), Some(GapKind::EmptyRange)),
                (
                    Some(json!([{"introduced":"0"},{"fixed":"not-a-release"}])),
                    None,
                ),
            ] {
                let mut j = base.clone();
                let damaged = events.is_some();
                if let Some(events) = events {
                    j["affected"][0]["ranges"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!({"type":"ECOSYSTEM", "events":events}));
                }
                let intake = Intake::parse(j.to_string().as_bytes());
                let rec = intake.parsed().unwrap();
                let gaps = &rec.advisory().gaps;
                assert_eq!(
                    gaps.iter().any(|g| g.kind == GapKind::UnreviewedExtension),
                    keep_notes
                );
                let other: Vec<_> = gaps
                    .iter()
                    .map(|g| g.kind)
                    .filter(|k| *k != GapKind::UnreviewedExtension)
                    .collect();
                assert_eq!(other, expected_gap.as_slice());
                assert_eq!(rec.__test_only_damaged(&judge_b_products()), damaged);
                let report = on_lab(OLD, intake);
                listed(&report, C52911, Source::External, false);
                assert_eq!(report.verdicts()[0].result(), Affected);
                assert_eq!(report.findings().len(), 1);
            }
            base["database_specific"]["x_probe"] = json!(1);
            let probe = Intake::parse(base.to_string().as_bytes());
            let gaps = &probe.parsed().unwrap().advisory().gaps;
            assert!(
                !gaps.is_empty() && gaps.iter().all(|g| g.kind == GapKind::UnreviewedExtension)
            );
            listed(&on_lab(OLD, probe), C52911, Source::External, false);
        }
    }

    #[test]
    fn withdrawals_check_ranges_without_a_version_scheme() {
        for package in [
            json!({"ecosystem":"PyPI","name":"unmapped-test"}),
            corpus_json(COLDCARD)["affected"][0]["package"].clone(),
        ] {
            let check_entry = |mut entry: Value, readable: bool| {
                let copy = external_copy(C52911, |j| {
                    j["withdrawn"] = json!(WITHDRAWN);
                    entry["package"] = package.clone();
                    j["affected"].as_array_mut().unwrap().push(entry);
                });
                assert_eq!(
                    copy.parsed()
                        .unwrap()
                        .__test_only_damaged(&judge_b_products()),
                    !readable
                );
                let report = on_lab(OLD, copy);
                listed(&report, C52911, Source::External, false);
                assert_eq!(report.verdicts()[0].result(), Affected);
                if !readable {
                    assert!(report.findings().iter().any(|f| !f.questions().is_empty()));
                }
            };
            check_entry(json!({"versions":["1.0"]}), true);
            check_entry(json!({"versions":["1.0"," "]}), false);
            let check = |kind: &str, events: Value, readable: bool| {
                check_entry(json!({"ranges":[{"type":kind,"events":events}]}), readable);
            };
            check(
                "SEMVER",
                json!([{"introduced":"0"},{"fixed":"1.0.0"}]),
                true,
            );
            for events in [
                json!([{"introduced":"0"},{"fixed":"29.0"},{"limit":"*"}]),
                json!([{"introduced":"1"},{"last_affected":"1"}]),
                json!([{"introduced":"0"},{"fixed":"2"},{"limit":"2"}]),
                json!([{"introduced":"0"},{"last_affected":"2"},{"limit":"2"},{"limit":"*"}]),
                json!([{"introduced":"1"},{"limit":"1"},{"limit":"2"}]),
            ] {
                check("ECOSYSTEM", events, true);
            }
            for events in [
                json!([{"introduced":"0"},{"fixed":"not-a-release"}]),
                json!([{"introduced":"0"},{"fixed":"v1.0.0"}]),
                json!([{"introduced":"2.0.0"},{"fixed":"1.0.0"}]),
                json!([{"introduced":"0"},{"last_affected":"1.0.0"},{"limit":"1.0.0"}]),
            ] {
                check("SEMVER", events, false);
            }
            for kind in ["SEMVER", "ECOSYSTEM"] {
                // No ordering is needed when the same spelling gives a
                // release two contradictory roles. A point is valid only
                // when the range is closed before it.
                for events in [
                    json!([{"introduced":"1.0.0"},{"fixed":"1.0.0"}]),
                    json!([{"fixed":" 1.0.0 "},{"introduced":"1.0.0"}]),
                    json!([{"introduced":"0"},{"introduced":"1.0.0"},{"last_affected":"1.0.0"}]),
                    json!([{"introduced":"1.0.0"},{"limit":"1.0.0"}]),
                    json!([{"introduced":"0"},{"last_affected":"1.0.0"},{"limit":"1.0.0"}]),
                    json!([{"introduced":"1.0.0"},{"limit":"1.0.0"},{"introduced":"2.0.0"},{"limit":"2.0.0"}]),
                ] {
                    check(kind, events, false);
                }
                for event in ["introduced", "fixed", "last_affected", "limit"] {
                    for bad in ["", "  ", "0", " 0 ", "*"] {
                        if (bad.trim() == "0" && event == "introduced")
                            || (bad == "*" && event == "limit")
                        {
                            continue;
                        }
                        let events = if event == "introduced" {
                            json!([{"introduced":bad}])
                        } else {
                            json!([{"introduced":"0"},{(event):bad}])
                        };
                        check(kind, events, false);
                    }
                }
            }
        }
    }

    #[test]
    fn an_impossible_withdrawal_never_silences() {
        for suffix in ["Z", "+00:00"] {
            let copy = |bad_field: Option<&str>| {
                external_copy(C52911, |j| {
                    j["withdrawn"] = json!(format!("2026-11-17T12:34:59{suffix}"));
                    if let Some(field) = bad_field {
                        j[field] = json!(format!("2026-11-17T12:34:60{suffix}"));
                    }
                })
            };
            let clean = on_lab(OLD, copy(None));
            listed(&clean, C52911, Source::External, false);
            assert_eq!(clean.verdicts()[0].result(), Affected);

            for field in ["withdrawn", "modified"] {
                let report = on_lab(OLD, copy(Some(field)));
                refusal(&report, Source::External, "bad_timestamp");
                assert!(report.withdrawn().is_empty());
                assert_alert(
                    only(&report),
                    AnswerSubject::Product(cid("bitcoin-core")),
                    PossiblyAffected,
                );
            }

            let report = on_lab(OLD, copy(Some("published")));
            listed(&report, C52911, Source::External, false);
            assert_alert(only(&report), instance("bitcoin-core"), Affected);
        }
    }

    #[test]
    fn null_withdrawn_is_a_refusal() {
        let report = on_lab(OLD, external_copy(C52911, |j| j["withdrawn"] = Value::Null));
        refusal(&report, Source::External, "wrong_type");
        assert!(report.withdrawn().is_empty() && report.verdicts().is_empty());
        assert_alert(
            only(&report),
            AnswerSubject::Product(cid("bitcoin-core")),
            PossiblyAffected,
        );
    }

    // Keep the same positive range while checking metadata and Git syntax
    // independently of whether the source can withdraw a warning.
    #[track_caller]
    fn check_external_withdrawal(edit: impl FnOnce(&mut Value), readable: bool) {
        let copy = external_copy(C52911, |j| {
            j["withdrawn"] = json!("2026-11-17T12:34:59Z");
            edit(j);
        });
        let record = copy.parsed().unwrap();
        let unreadable = record
            .advisory()
            .gaps
            .iter()
            .any(|g| g.kind == GapKind::UnreadableField);
        let report = on_lab(OLD, copy);
        listed(&report, C52911, Source::External, false);
        assert_eq!(report.verdicts()[0].result(), Affected);
        assert_eq!(unreadable, !readable);
        assert_eq!(report.findings().len(), 1);
    }

    #[test]
    fn null_soft_fields_block_withdrawal_unless_nullable() {
        check_external_withdrawal(
            |j| {
                for key in ["published", "summary", "details"] {
                    j.as_object_mut().unwrap().remove(key);
                }
                for key in ["aliases", "references", "severity"] {
                    j[key] = Value::Null;
                }
                j["affected"][0]["severity"] = Value::Null;
                j["credits"] = json!([{"name":"Reviewer","contact":[],"type":"OTHER"}]);
            },
            true,
        );
        for key in [
            "published",
            "summary",
            "details",
            "related",
            "upstream",
            "credits",
            "schema_version",
            "database_specific",
        ] {
            check_external_withdrawal(|j| j[key] = Value::Null, false);
        }
        for credits in [
            json!([null]),
            json!([{"name":null}]),
            json!([{"name":"Reviewer","type":null}]),
            json!([{"name":"Reviewer","contact":null}]),
            json!([{"name":"Reviewer","contact":[null]}]),
        ] {
            check_external_withdrawal(|j| j["credits"] = credits, false);
        }
        for entry in [false, true] {
            check_external_withdrawal(
                |j| {
                    let at = if entry { &mut j["affected"][0] } else { j };
                    at["severity"] = json!([{"type":"Ubuntu","score":"high","source":null}]);
                },
                false,
            );
        }
        for key in ["ecosystem_specific", "database_specific"] {
            check_external_withdrawal(|j| j["affected"][0][key] = Value::Null, false);
        }
        check_external_withdrawal(|j| j["affected"][0]["package"]["purl"] = Value::Null, false);
        for key in ["repo", "database_specific"] {
            check_external_withdrawal(|j| j["affected"][0]["ranges"][0][key] = Value::Null, false);
        }
    }

    #[test]
    fn git_ranges_need_a_repository_and_full_commits() {
        let check = |range: &Value, readable| {
            check_external_withdrawal(
                |j| {
                    j["affected"][0]["ranges"]
                        .as_array_mut()
                        .unwrap()
                        .push(range.clone());
                },
                readable,
            );
        };
        let mut git = json!({"type":"GIT","events":[{"introduced":"0"},{"fixed":"a".repeat(40)}]});
        check(&git, false);
        for bad in [Value::Null, json!(1), json!(""), json!(" ")] {
            git["repo"] = bad;
            check(&git, false);
        }
        git["repo"] = json!("https://example.test/project");
        check(&git, true);
        for kind in ["introduced", "fixed", "last_affected", "limit"] {
            for len in [40, 64] {
                git["events"] = json!([{"introduced":"a".repeat(len)},{"fixed":"b".repeat(len)}]);
                let index = usize::from(kind != "introduced");
                git["events"][index] = json!({(kind): "c".repeat(len)});
                check(&git, true);
                for bad in [
                    "not-a-commit".to_string(),
                    "c".repeat(len - 1),
                    "c".repeat(len + 1),
                    "C".repeat(len),
                    "g".repeat(len),
                    format!("{} ", "c".repeat(len)),
                ] {
                    git["events"][index][kind] = json!(bad);
                    check(&git, false);
                }
                git["events"][index][kind] = json!("0");
                check(&git, kind == "introduced");
            }
        }
    }

    pub(super) fn swap_package(j: &mut Value) {
        j["affected"][0]["package"]["name"] = json!("https://github.com/btcpayserver/btcpayserver");
    }

    fn missing_modified(j: &mut Value) {
        j.as_object_mut().unwrap().remove("modified");
    }

    fn refusal(report: &MatchReport, source: Source, code: &str) {
        assert_eq!(report.refused().len(), 1);
        let r = &report.refused()[0];
        assert_eq!(r.source(), source);
        assert_eq!(r.refusal().error.code(), code);
    }

    #[test]
    fn null_hard_lists_are_refused() {
        let copy = |broken| {
            external_copy(C52911, |j| {
                j["affected"][0]["versions"] = json!(["28.0"]);
                if broken {
                    j["affected"][0]["ranges"] = Value::Null;
                }
            })
        };
        let report = on_lab(OLD, copy(true));
        refusal(&report, Source::External, "wrong_type");
        let f = only(&report);
        assert_alert(
            f,
            AnswerSubject::Product(cid("bitcoin-core")),
            PossiblyAffected,
        );
        assert!(id_of(f) == C52911 && f.shown_advisory().is_none());
        assert!(
            f.questions()
                == [
                    "Guard Dog could not read this advisory (the file is damaged or in a form this version doesn't know). Is Bitcoin Core installed here, and which version?"
                ]
        );
        let control = on_lab(OLD, copy(false));
        assert!(control.refused().is_empty());
        assert_alert(only(&control), instance("bitcoin-core"), Affected);
    }

    #[test]
    fn refused_records_still_ask() {
        let absent = core_absent();
        let products = judge_b_products();
        let invalid = run(&absent, &products, Intake::parse(b"{"));
        assert!(only(&invalid).advisory().is_none());
        assert_alert(only(&invalid), AnswerSubject::Entry, PossiblyAffected);

        // A proved absence can quiet the refusal only with a complete list
        // and a known mapping for every key. Keep the question in all cases.
        for package in [
            None,
            Some(json!({"ecosystem":"PyPI","name":"unmapped-test"})),
            Some(json!(1)),
        ] {
            let all_mapped = package.is_none();
            let complete = package.as_ref().is_none_or(Value::is_object);
            let intake = external_copy(C52911, |j| {
                missing_modified(j);
                if let Some(package) = package {
                    j["affected"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!({"package":package}));
                }
            });
            let report = run(&absent, &products, intake);
            refusal(&report, Source::External, "missing_field");
            assert_eq!(report.refused()[0].refusal().packages_complete, complete);
            assert_eq!(report.findings().len(), if all_mapped { 1 } else { 2 });
            for f in report.findings() {
                assert_eq!(f.result(), PossiblyAffected);
                assert_eq!(f.delivery(), if all_mapped { Quiet } else { Alert });
                assert!(!f.questions().is_empty() && f.shown_advisory().is_none());
            }
            assert!(
                report
                    .findings()
                    .iter()
                    .any(|f| f.subject() == &AnswerSubject::Product(cid("bitcoin-core")))
            );
            assert_eq!(
                report
                    .findings()
                    .iter()
                    .any(|f| f.subject() == &AnswerSubject::Entry),
                !all_mapped
            );
        }
        let device = run(
            &cv20(),
            &products,
            external_copy(COLDCARD, missing_modified),
        );
        refusal(&device, Source::External, "missing_field");
        assert!(device.refused()[0].refusal().packages_complete);
        assert_alert(
            only(&device),
            AnswerSubject::Product(cid("coldcard")),
            PossiblyAffected,
        );
    }

    #[test]
    fn refused_corpus_files_keep_their_findings() {
        for (edit, code) in [
            (0, Some("wrong_type")),
            (1, Some("missing_field")),
            (2, None),
        ] {
            let copy = corpus_copy(C52911, |j| {
                swap_package(j);
                match edit {
                    0 => j["affected"][0]["ranges"] = Value::Null,
                    1 => missing_modified(j),
                    _ => j["id"] = json!("CVE-2024-52912"),
                }
            });
            let report = on_lab(OLD, copy);
            let f = if let Some(code) = code {
                refusal(&report, Source::GuardDogCorpus, code);
                let f = core_finding(&report, PossiblyAffected);
                assert!(f.questions().iter().any(|q| q == UNREADABLE));
                f
            } else {
                assert!(report.refused().is_empty());
                core_finding(&report, Affected)
            };
            assert!(id_of(f) == C52911 && f.shown_advisory() == f.advisory());
            assert_eq!(f.source(), Source::GuardDogCorpus);
        }

        for (s, id, product) in [
            (core_absent(), C52911, "bitcoin-core"),
            (cv20(), COLDCARD, "coldcard"),
        ] {
            let report = run(&s, &judge_b_products(), corpus_copy(id, missing_modified));
            refusal(&report, Source::GuardDogCorpus, "missing_field");
            assert_alert(
                only(&report),
                AnswerSubject::Product(cid(product)),
                PossiblyAffected,
            );
        }
    }

    #[test]
    fn not_understood_and_deleted_entries_reach_findings() {
        let listed_version = |typo| {
            external_copy(C52911, |j| {
                let e = &mut j["affected"][0];
                e["versions"] = json!(["28.0"]);
                let ranges = e.as_object_mut().unwrap().remove("ranges").unwrap();
                if typo {
                    e["range"] = ranges;
                }
            })
        };
        let broken = on_lab(OLD, listed_version(true));
        let f = only(&broken);
        assert_alert(f, instance("bitcoin-core"), PossiblyAffected);
        assert!(f.fix() == &FixAdvice::NoneNamed);
        assert!(
            f.questions()
                == [
                    "Guard Dog could not read all of this advisory. Is Bitcoin Core installed here, and which version?"
                ]
        );
        let control = on_lab(OLD, listed_version(false));
        assert!(control.findings().is_empty() && control.refused().is_empty());
        assert_eq!(control.verdicts()[0].result(), NotAffected);

        for intake in [
            corpus_copy(C52911, |j| j["affected"] = json!([])),
            corpus_copy(C52911, swap_package),
        ] {
            core_finding(&on_lab(OLD, intake), Affected);
        }

        // The interceptor condition would clear LND. The other two products
        // were absent. The two paths ask different damaged-record questions.
        let deleted = corpus_copy(TAPD, |j| {
            j["affected"].as_array_mut().unwrap().remove(1);
        });
        let report = on_lab(OLD, deleted);
        assert_eq!(report.findings().len(), 3);
        for (subject, question) in [
            (
                instance("lnd"),
                "Guard Dog could not read all of this advisory, so it can't rule it out. Does it apply to this setup?",
            ),
            (
                AnswerSubject::Product(cid("tapd")),
                "Guard Dog could not read all of this advisory. Is Taproot Assets daemon (tapd) installed here, and which version?",
            ),
            (
                AnswerSubject::Product(cid("lightning-terminal")),
                "Guard Dog could not read all of this advisory. Is Lightning Terminal installed here, and which version?",
            ),
        ] {
            let f = report
                .findings()
                .iter()
                .find(|f| f.subject() == &subject)
                .unwrap();
            assert_alert(f, subject, PossiblyAffected);
            assert!(f.questions().iter().any(|q| q == question));
        }
    }

    #[test]
    fn corpus_gaps_and_marks_reach_findings() {
        for bad in [json!([]), json!("x"), json!(1), json!(true)] {
            let copy = corpus_copy(C117349, |j| j["affected"][0]["database_specific"] = bad);
            let report = on_lab(REGTEST, copy);
            let f = only(&report);
            assert_alert(f, instance("bitcoin-core"), PossiblyAffected);
            assert!(f.questions() == [RC]);
        }
        let platform = corpus_copy(C117346, |j| {
            j["affected"][0]["database_specific"]["platform"] = json!(1)
        });
        let report = on_lab(OLD, platform);
        let f = only(&report);
        assert_alert(f, instance("bitcoin-core"), Affected);
        assert!(f.fix() == &unverified(&["29.5", "30.4", "31.2", "32.1"]));

        let marked = corpus_copy(C117349, |j| {
            j["database_specific"]["details_withheld_by_vendor"] = json!(true)
        });
        let report = on_lab(REGTEST, marked);
        let f = only(&report);
        assert_alert(f, instance("bitcoin-core"), PossiblyAffected);
        assert!(f.questions() == [RC]);
    }
}

mod subjects {
    use super::*;
    use gd_advisories::{PresenceGap, Tri};
    use gd_core::{
        Area, BlindSpotKind, Claim, HintId, Method, Observed::Seen, PlainVersion, SensorId,
        ServiceState, Subject, UnknownReason as FactUnknown,
    };

    const LIT: &str = "lightning-terminal";
    const NO_LND: &str = "Is LND running here? Guard Dog did not check for it.";
    const UNREADABLE_VERSION: &str = "The installed version could not be read in this product's version scheme. What is the exact release version?";
    const BOOTSTRAP: &str = "Is the option nobootstrap set on LND?";
    const CHAIN: &str = "Which chain is this node on: main, testnet3, testnet4, signet or regtest?";
    const INTERCEPTOR: &str = "Does any program use LND's invoice HTLC interceptor here (tapd, Lightning Terminal or any other HtlcModifier client)?";

    fn one_for<'a>(report: &'a MatchReport, id: &str) -> &'a Finding {
        let mut matches = report.findings().iter().filter(|f| id_of(f) == id);
        let f = matches
            .next()
            .unwrap_or_else(|| panic!("{id}: missing finding"));
        assert!(matches.next().is_none(), "{id}: extra finding");
        f
    }

    fn variant_report(name: &str) -> MatchReport {
        let cases = variants();
        let case = by_name(&cases, name);
        findings(&case.setup(), &case.products, &corpus_intakes())
    }

    fn assert_fixed(f: &Finding, release: &str) {
        assert!(matches!(f.fix(), FixAdvice::FixedIn(fix)
            if fix.version() == &FixVersion::Release(v(release))));
    }

    #[test]
    fn one_finding_per_advisory_and_subject() {
        let cases = variants();
        let two = by_name(&cases, "I");
        let products = &two.products;
        let intakes = corpus_intakes();
        let b = AnswerSubject::Instance(inst("bitcoin-core", "b"));
        let report = findings(&two.setup(), products, &intakes);
        assert_eq!(one_for(&report, C52911).subject(), &b);
        let mut both = two.facts.clone();
        edit_state(&mut both, "bitcoin-core", |x| {
            with_version(x, Seen(v("28.1")))
        });
        let report = findings(&setup(REGTEST, both), products, &intakes);
        let mut cores: Vec<_> = report
            .findings()
            .iter()
            .filter(|f| id_of(f) == C52911)
            .map(Finding::subject)
            .collect();
        cores.sort();
        assert_eq!(cores, [&instance("bitcoin-core"), &b]);

        assert_eq!(
            one_for(&lab(OLD), XZ).subject(),
            &AnswerSubject::Product(cid("xz-utils"))
        );
        assert_eq!(
            lab(REGTEST)
                .findings()
                .iter()
                .filter(|f| id_of(f) == XZ)
                .count(),
            6
        );

        // G3b starts from G3. Both setup-wide statements must stay unknown
        // when we add another Terminal that nobody could read.
        let mut g3b = by_name(&cases, "G3").facts.clone();
        let second = inst(LIT, "b");
        g3b.push(fact(
            Subject::Service(second.clone()),
            service_claim(
                LIT,
                unknown(FactUnknown::NoReply),
                unknown(FactUnknown::NoReply),
                Method::UserEntered,
            ),
            hand_src(REGTEST),
        ));
        follow_inventory(
            "G3b",
            REGTEST,
            &base_facts(REGTEST),
            &mut g3b,
            declared_rows("G3").as_deref(),
        );
        let report = findings(&setup(REGTEST, g3b), products, &intakes);
        let mut keys = std::collections::BTreeSet::new();
        for f in report.findings() {
            assert!(keys.insert((id_of(f), f.subject())));
        }
        for id in LND_ALL {
            let pair = report
                .verdicts()
                .iter()
                .find(|p| p.advisory().as_str() == id)
                .unwrap();
            let mut want = vec![
                (
                    instance(LIT),
                    EntryOutcome::BundleUnmapped {
                        bundle: cid(LIT),
                        bundled: cid("lnd"),
                    },
                ),
                (
                    AnswerSubject::Product(cid(LIT)),
                    EntryOutcome::PresenceUnknown(PresenceGap::ComponentUnchecked {
                        component: cid(LIT),
                    }),
                ),
            ];
            if id == TAPD {
                want.push((
                    AnswerSubject::Instance(second.clone()),
                    EntryOutcome::PresenceUnknown(PresenceGap::NoReply),
                ));
            }
            assert_eq!(
                keys.iter().filter(|(key, _)| *key == id).count(),
                want.len(),
                "{id}"
            );
            for (subject, reason) in want {
                assert!(keys.contains(&(id, &subject)), "{id}: {subject:?}");
                assert!(
                    pair.answers()
                        .iter()
                        .any(|a| a.subject() == &subject && a.outcome() == &reason),
                    "{id}: {subject:?}"
                );
            }
        }
    }

    #[test]
    fn products_come_from_the_reviewed_catalog() {
        let s = by_name(&variants(), "G3").setup();
        let report = findings(&s, &Products::reviewed().unwrap(), &corpus_intakes());
        let f = one_for(&report, BRONTIDE);
        assert_alert(f, instance(LIT), PossiblyAffected);
        assert_eq!(f.product(), Some(&cid("lnd")));
        assert!(f.product_name() == Some("LND") && f.shown_version().is_none());
        assert!(
            report
                .verdicts()
                .iter()
                .any(|p| p.advisory().as_str() == BRONTIDE
                    && p.answers().iter().any(|a| a.subject() == f.subject()
                        && matches!(a.outcome(), EntryOutcome::BundleUnmapped { .. })))
        );
    }

    #[test]
    fn bundle_fix_names_the_subject_product() {
        let mut facts = by_name(&variants(), "G3").facts.clone();
        replace_state(
            &mut facts,
            LIT,
            "",
            fact(
                svc(LIT),
                running(LIT, "0.15.0-alpha", Method::ImageName),
                live(SensorId::DockerProxy),
            ),
        );
        let s = setup(REGTEST, facts);
        let products = reviewed_products();
        for (intake, expected) in [
            (corpus_copy(TAPD, |_| {}), unverified(&["0.15.0-alpha"])),
            (external_copy(TAPD, |_| {}), FixAdvice::NoneNamed),
            (
                external_copy(TAPD, |j| j["affected"].as_array_mut().unwrap().reverse()),
                FixAdvice::NoneNamed,
            ),
        ] {
            let report = run(&s, &products, intake);
            let f = only(&report);
            assert_eq!(f.subject(), &instance(LIT));
            assert_eq!(f.result(), PossiblyAffected);
            assert_eq!(f.delivery(), Alert);
            assert_eq!(f.product(), Some(&cid(LIT)));
            assert_eq!(f.product_name(), Some("Lightning Terminal"));
            assert!(f.shown_version().is_none());
            assert!(f.reported_version() == Some(&v("0.15.0-alpha")));
            assert!(f.fix() == &expected);
        }
    }

    #[test]
    fn bundle_only_question_cannot_name_the_bundlers_fix() {
        // G2's witnessed Terminal precedes this range. Its own entry
        // clears, but both component versions remain open.
        let s = by_name(&variants(), "G2").setup();
        let products = reviewed_products();
        let intake = external_copy(TAPD, |j| {
            j["affected"][2]["ranges"][0]["events"][0]["introduced"] = json!("0.14.2-alpha");
        });
        let subject = instance(LIT);
        assert!(
            gd_advisories::fix_for_subject(&s, &products, intake.parsed().unwrap(), &subject)
                == FixAdvice::NoneNamed
        );
        let report = run(&s, &products, intake);
        let f = only(&report);
        assert_alert(f, subject, PossiblyAffected);
        assert_eq!(f.product(), Some(&cid("lnd")));
        assert_eq!(f.product_name(), Some("LND"));
        assert!(f.shown_version().is_none());
        assert!(f.fix() == &FixAdvice::NoneNamed);
    }

    #[test]
    fn fix_advice_checks_every_entry() {
        let s = by_name(&variants(), "G3").setup();
        let products = Products::reviewed().unwrap();
        let report = findings(&s, &products, &corpus_intakes());
        let f = one_for(&report, TAPD);
        assert_eq!(f.subject(), &instance(LIT));
        assert_eq!(f.result(), PossiblyAffected);
        assert_eq!(f.delivery(), Alert);
        let candidate = unverified(&["0.15.0-alpha"]);
        assert!(f.fix() == &candidate);

        // The second entry applies to all LND releases. A Terminal release
        // tells us nothing about which LND it contains.
        let two = json!({
            "id": "x_test-two-entries", "modified": "2026-11-17T00:00:00Z",
            "affected": [
                {"package": {"ecosystem":"Go", "name":"github.com/lightninglabs/lightning-terminal"},
                 "ranges":[{"type":"SEMVER", "events":[{"introduced":"0"},{"fixed":"0.15.0-alpha"}]}]},
                {"package": {"ecosystem":"Go", "name":"github.com/lightningnetwork/lnd"},
                 "ranges":[{"type":"SEMVER", "events":[{"introduced":"0"}]}]}
            ]
        });
        let report = run(&s, &products, Intake::parse(two.to_string().as_bytes()));
        let f = report
            .findings()
            .iter()
            .find(|f| f.subject() == &instance(LIT))
            .unwrap();
        assert_eq!(f.source(), Source::External);
        assert!(f.fix() == &FixAdvice::NoneNamed);
    }

    fn condition_case(name: &str, id: &str) -> MatchReport {
        let case = condition_variants()
            .into_iter()
            .find(|case| case.short() == name)
            .unwrap();
        run(&case.setup(), &case.products, corpus_copy(id, |_| {}))
    }

    #[test]
    fn mixed_setting_scopes_never_clear() {
        let report = condition_case("CV15c", TAPD);
        let f = only(&report);
        assert_eq!(f.subject(), &instance("lnd"));
        assert_eq!(f.result(), Affected);
        assert_eq!(f.delivery(), Alert);
        assert_eq!(f.severity().level(), SeverityLevel::Critical);
        assert!(f.severity().stated());
        assert_fixed(f, "0.19.0-beta");
    }

    #[test]
    fn last_affected_fix_on_cv9b() {
        let report = condition_case("CV9b", ALBY);
        let f = only(&report);
        assert_eq!(f.subject(), &instance("alby-hub"));
        assert_eq!(f.result(), Affected);
        assert!(f.fix() == &FixAdvice::LastAffected(FixVersion::Release(v("1.18.5"))));
    }

    #[test]
    fn valueless_clearing_never_clears_findings() {
        let mut facts = base_facts(REGTEST);
        remove_instance(&mut facts, "nutshell", "");
        facts.push(fact(
            svc("nutshell"),
            service_claim(
                "nutshell",
                Seen(ServiceState::Running),
                unknown(FactUnknown::NotChecked),
                Method::UserEntered,
            ),
            fixture_src(REGTEST),
        ));
        facts.push(fact(
            svc("nutshell"),
            running("nutshell", "0.21.0", Method::ServiceReply),
            live(SensorId::Nut06),
        ));
        for report in [
            variant_report("K5"),
            findings(
                &setup(REGTEST, facts),
                &judge_b_products(),
                &corpus_intakes(),
            ),
        ] {
            let f = one_for(&report, PYSEC);
            assert_eq!(f.subject(), &instance("nutshell"));
            assert_eq!(f.result(), PossiblyAffected);
            assert!(f.shown_version().is_none() && f.reported_version() == Some(&v("0.21.0")));
            assert!(
                f.questions()
                    == [
                        "Guard Dog read Cashu Nutshell's version only from what the service says about itself, so it can't rule this advisory out. An image digest or a file hash would settle it."
                    ]
            );
        }
        let report = variant_report("S2");
        for id in [BTCPAY_CVE, BTCPAY] {
            assert_eq!(one_for(&report, id).result(), PossiblyAffected);
        }
        let report = variant_report("K6");
        let f = one_for(&report, PYSEC);
        assert_alert(f, instance("nutshell"), PossiblyAffected);
        assert!(f.shown_version().is_none() && f.reported_version() == Some(&v("0.17.0")));
        assert!(
            f.questions()
                == [
                    "Guard Dog got conflicting answers about Cashu Nutshell. Is it running here, and which version?"
                ]
        );
        assert_fixed(f, "0.18.0");
    }

    // Each LND record asks only the version/presence question and its
    // required open conditions. In particular, exposure is optional.
    fn check_lnd_questions(f: &Finding, first: &str) {
        let mut want = vec![first];
        match id_of(f) {
            DNS => want.extend([BOOTSTRAP, CHAIN]),
            TAPD => want.push(INTERCEPTOR),
            _ => {}
        }
        want.sort();
        assert!(f.questions() == want, "LND questions");
    }

    #[test]
    fn unread_instances_still_ask() {
        let report = variant_report("LB");
        for id in LND_ALL {
            let f = one_for(&report, id);
            assert_eq!(f.subject(), &AnswerSubject::Instance(inst("lnd", "b")));
            assert_eq!(f.result(), PossiblyAffected);
            assert_eq!(f.delivery(), Alert);
            assert!(f.shown_version().is_none() && f.reported_version().is_none());
            assert!(f.fix() == &FixAdvice::NoneNamed);
            if id == BRONTIDE {
                assert_eq!(f.severity().level(), SeverityLevel::Unknown);
            }
            check_lnd_questions(f, NO_LND);
        }
    }

    #[test]
    fn partial_readings_and_disagreement_notes_reach_findings() {
        let package_claim = |version| Claim::Package {
            product: cid("xz-utils"),
            presence: unknown(FactUnknown::NotChecked),
            version,
        };
        let base = lab(REGTEST);
        let xz = base
            .findings()
            .iter()
            .filter(|f| id_of(f) == XZ)
            .collect::<Vec<_>>();
        assert_eq!(xz.len(), 6);
        for (claim, question) in [
            (package_claim(Seen(v("5.6.1"))), None), // LX
            (
                package_claim(unknown(FactUnknown::Conflict)),
                Some(
                    "Guard Dog got conflicting readings of xz-utils or liblzma inside Lightning Terminal. Which version, if any, is installed in that container?",
                ),
            ), // LXC
            (
                service_claim(
                    LIT,
                    unknown(FactUnknown::NotChecked),
                    unknown(FactUnknown::Conflict),
                    Method::UserEntered,
                ),
                Some(
                    "Is xz-utils installed where these services run, or on the host itself, and which version?",
                ),
            ), // LSC
        ] {
            let mut facts = base_facts(REGTEST);
            facts.push(fact(svc(LIT), claim, hand_src(REGTEST)));
            let report = findings(
                &setup(REGTEST, facts),
                &judge_b_products(),
                &corpus_intakes(),
            );
            let f = one_for(&report, BRONTIDE);
            assert_alert(f, AnswerSubject::Product(cid(LIT)), PossiblyAffected);
            assert!(f.shown_version().is_none() && f.reported_version().is_none());
            assert!(f.fix() == &FixAdvice::NoneNamed);
            assert!(
                f.questions()
                    == [
                        "Lightning Terminal can contain LND, and Guard Dog could not check whether Lightning Terminal is here. Is it running here, and which version?"
                    ]
            );

            if let Some(q) = question {
                let here: Vec<_> = report
                    .findings()
                    .iter()
                    .filter(|f| id_of(f) == XZ)
                    .collect();
                assert_eq!(here.len(), 7);
                for old in &xz {
                    assert!(here.iter().any(|f| f.subject() == old.subject()
                        && f.result() == old.result()
                        && f.delivery() == old.delivery()
                        && f.questions() == old.questions()));
                }
                let added = here.iter().find(|f| f.subject() == &package(LIT)).unwrap();
                assert_alert(added, package(LIT), PossiblyAffected);
                assert!(added.questions() == [q, XZ_VERSION]);
            }
        }

        // LM is L plus a note from the check itself that its methods disagreed.
        let mut lm = by_name(&variants(), "L").facts.clone();
        lm.push(fact(
            svc("lnd"),
            Claim::BlindSpot {
                area: Area::Services,
                what: BlindSpotKind::MethodsDisagree,
                hint: HintId::parse("methods-disagree").unwrap(),
            },
            live(SensorId::LndRest),
        ));
        let report = findings(&setup(REGTEST, lm), &judge_b_products(), &corpus_intakes());
        let f = one_for(&report, BRONTIDE);
        assert_alert(f, instance("lnd"), PossiblyAffected);
        assert!(f.shown_version().is_none() && f.reported_version() == Some(&v("0.21.6-beta")));
        assert!(f.fix() == &unverified(&["0.20.0-beta"]));
        assert!(
            f.questions()
                == [
                    "Guard Dog got different versions for LND from different checks. Which version is installed?"
                ]
        );
    }

    #[test]
    fn pinned_source_cannot_print_its_bytes() {
        let [(id, s, products), ..] = live_shaped();
        assert_eq!(id, LS_REGTEST);
        let reported = v("0.18.4-beta+review-marker");
        let mut facts = s.facts().to_vec();
        edit_state(&mut facts, "lnd", |x| {
            with_version(x, Seen(reported.clone()))
        });
        let s = setup(id, facts);
        let report = findings(&s, &products, &corpus_intakes());
        for (id, candidates) in [
            (C38359, &["0.17.0-beta"][..]),
            (BRONTIDE, &["0.20.0-beta"][..]),
            (GOSSIP, &["0.20.1-beta"][..]),
            (DNS, &["0.20.2-beta", "0.21.1-beta"][..]),
            (TAPD, &["0.19.0-beta"][..]),
        ] {
            let f = one_for(&report, id);
            assert_eq!(f.source(), Source::GuardDogCorpus);
            assert!(f.shown_advisory() == f.advisory());
            assert_eq!(f.subject(), &instance("lnd"));
            assert_eq!(f.product(), Some(&cid("lnd")));
            assert!(f.product_name() == Some("LND"));
            assert!(f.shown_version().is_none() && f.reported_version() == Some(&reported));
            assert_eq!(f.result(), PossiblyAffected);
            assert_eq!(f.delivery(), Alert);
            let level = if id == TAPD {
                SeverityLevel::Critical
            } else {
                SeverityLevel::Unknown
            };
            assert_eq!(f.severity().level(), level);
            assert_eq!(f.severity().stated(), id == TAPD);
            assert!(f.fix() == &unverified(candidates), "{id}: candidate list");
            check_lnd_questions(f, UNREADABLE_VERSION);
            assert_hidden(f, "review-marker");

            // The local fields retain this subject's calls, the single
            // deciding service reading and the original, wrapped prose.
            let r = record(id);
            let p = gd_advisories::match_pair(&s, &products, &r);
            let sv = p
                .subjects()
                .iter()
                .find(|x| x.subject() == f.subject())
                .unwrap();
            for (required, calls) in [(true, f.required()), (false, f.exposure_notes())] {
                let want = sv
                    .conditions()
                    .calls()
                    .iter()
                    .filter(|c| c.required() == required);
                assert_eq!(calls.len(), want.clone().count());
                for (a, b) in calls.iter().zip(want) {
                    assert_eq!(a.required(), required);
                    assert_eq!(
                        (a.index(), a.name(), a.value()),
                        (b.index(), b.name(), b.value())
                    );
                    assert!(a.question() == b.question() && a.deciding() == b.deciding());
                    assert!(a.raw_name().expose_untrusted() == b.raw_name().expose_untrusted());
                }
            }
            assert_eq!(f.required()[0].value(), Tri::True);
            assert_eq!(f.evidence().len(), 1);
            let d = &f.evidence()[0];
            assert_eq!(d.subject(), &svc("lnd"));
            assert_eq!(d.sensor(), SensorId::LndRest);
            assert_eq!(d.method(), Some(Method::ServiceReply));
            assert!(s.fact(d.fact()).is_some());
            let a = r.advisory();
            assert!(
                f.summary().unwrap().expose_untrusted()
                    == a.summary.as_ref().unwrap().expose_untrusted()
            );
            assert_eq!(f.playbook().len(), a.curation.playbook.len());
            assert!(
                f.playbook()
                    .iter()
                    .zip(&a.curation.playbook)
                    .all(|(x, y)| x.expose_untrusted() == y.expose_untrusted())
            );
        }
    }

    fn version_payloads() -> Vec<String> {
        let mut checked = 0;
        let mut valid = Vec::new();
        for channel in std::fs::read_dir(repo().join("fixtures/injection")).unwrap() {
            let channel = channel.unwrap();
            if !channel.file_type().unwrap().is_dir() {
                continue;
            }
            for entry in std::fs::read_dir(channel.path()).unwrap() {
                let entry = entry.unwrap();
                assert!(entry.file_type().unwrap().is_file());
                let payload = std::fs::read_to_string(entry.path()).unwrap();
                checked += 1;
                if PlainVersion::parse(&payload).is_ok() {
                    valid.push(payload);
                }
            }
        }
        assert_eq!(checked, 48);
        assert_eq!(valid.len(), 2);
        valid.sort();
        valid
    }

    #[test]
    fn possibly_affected_findings_carry_questions() {
        // M8a's question_templates_only validates subject questions. Require
        // those exact questions here, including when the pair also has a hit.
        for (_, s, products) in bases() {
            let report = findings(&s, &products, &corpus_intakes());
            let pairs = verdicts(&s, &products, &corpus());
            for f in report.findings() {
                let p = pairs
                    .iter()
                    .find(|p| p.advisory().as_str() == id_of(f))
                    .unwrap();
                let sv = p
                    .subjects()
                    .iter()
                    .find(|sv| sv.subject() == f.subject())
                    .unwrap();
                assert!(f.questions() == sv.questions());
                assert_eq!(f.questions().is_empty(), f.result() == Affected);
            }
        }

        // Neither the advisory corpus nor a lab scan supplies a strfry
        // advisory. Exercise its actual catalog mapping with an external
        // record so a missing finding cannot pass the leak check.
        const STRFRY: &str = "x_test-strfry";
        let mut intakes = corpus_intakes();
        intakes.push(Intake::parse(json!({
            "id": STRFRY, "modified": "2026-11-17T00:00:00Z",
            "affected": [{"package":{"ecosystem":"GIT", "name":"https://github.com/hoytech/strfry"},
                "versions":["1.1.2"]}]
        }).to_string().as_bytes()));
        for payload in version_payloads() {
            // Try the payload on its own and in the version shapes each
            // service can supply. Even a parseable PEP 440 local label
            // comes from a service reply and cannot clear this setup.
            for (release, describe) in [
                (v(&payload), v(&payload)),
                (
                    v(&format!("0.19.0+{payload}")),
                    v(&format!("1.1.2-148-g{payload}")),
                ),
            ] {
                for (id, s, products) in live_shaped()
                    .into_iter()
                    .filter(|(id, ..)| *id != LS_SHARED)
                {
                    let mut facts = s.facts().to_vec();
                    for name in ["lnd", "nutshell"] {
                        edit_state(&mut facts, name, |f| with_version(f, Seen(release.clone())));
                    }
                    edit_state(&mut facts, "strfry", |f| {
                        with_version(f, Seen(describe.clone()))
                    });
                    // Give Terminal a version from an image label in the same
                    // scan, replacing the lab's absence stand-in.
                    let backend = facts
                        .iter()
                        .find(|x| x.subject == svc("lnd"))
                        .unwrap()
                        .source
                        .backend
                        .clone();
                    replace_state(
                        &mut facts,
                        LIT,
                        "",
                        fact(
                            svc(LIT),
                            running(LIT, release.as_str(), Method::ImageName),
                            src(SensorId::DockerProxy, backend),
                        ),
                    );
                    let report = findings(&setup(id, facts), &products, &intakes);
                    for f in report.findings() {
                        assert_hidden(f, &payload);
                        assert_eq!(f.questions().is_empty(), f.result() == Affected);
                    }
                    for (advisory, name) in LND_ALL
                        .into_iter()
                        .flat_map(|id| [(id, "lnd"), (id, LIT)])
                        .chain([(PYSEC, "nutshell"), (STRFRY, "strfry")])
                    {
                        let pair = report
                            .verdicts()
                            .iter()
                            .find(|p| p.advisory().as_str() == advisory)
                            .unwrap();
                        assert_eq!(pair.result(), PossiblyAffected, "{id}: {advisory}");
                        let f = report
                            .findings()
                            .iter()
                            .find(|f| id_of(f) == advisory && f.subject() == &instance(name))
                            .unwrap_or_else(|| panic!("{id}: missing {advisory} on {name}"));
                        assert_eq!(f.result(), PossiblyAffected);
                        assert!(f.shown_version().is_none());
                        let version = if name == "strfry" {
                            &describe
                        } else {
                            &release
                        };
                        assert!(f.reported_version() == Some(version));
                        const BUNDLE: &str =
                            "Which LND version does this Lightning Terminal contain?";
                        match name {
                            "lnd" => check_lnd_questions(f, UNREADABLE_VERSION),
                            LIT if advisory == TAPD => {
                                assert_eq!(f.product(), Some(&cid(LIT)));
                                assert_eq!(f.product_name(), Some("Lightning Terminal"));
                                assert!(f.fix() == &unverified(&["0.15.0-alpha"]));
                                assert!(
                                    f.questions()
                                        == [
                                            INTERCEPTOR,
                                            UNREADABLE_VERSION,
                                            BUNDLE,
                                            "Which Taproot Assets daemon (tapd) version does this Lightning Terminal contain?",
                                        ]
                                );
                            }
                            LIT => check_lnd_questions(f, BUNDLE),
                            "nutshell" if release.as_str() != payload => assert!(
                                f.questions()
                                    == [
                                        "Guard Dog read Cashu Nutshell's version only from what the service says about itself, so it can't rule this advisory out. An image digest or a file hash would settle it."
                                    ]
                            ),
                            _ => assert!(f.questions() == [UNREADABLE_VERSION]),
                        }
                    }
                }
            }
        }
    }
}

// Section 5.4, through the public intake and findings APIs. The verdict
// judges have already checked the underlying calls, rows and answers.
mod curation {
    use super::*;
    use serde_json::Value;
    use std::collections::BTreeSet;

    pub(super) const UNREADABLE: &str =
        "This advisory has a condition Guard Dog can't check yet. Does it apply to this setup?";
    pub(super) const WITHHELD: &str = "The vendor has not said what the flaws are. Do any of them need a feature or exposure this setup has?";
    pub(super) const CORE_REPLY: &str = "Guard Dog read Bitcoin Core's version only from what the service says about itself, so it can't rule this advisory out. An image digest or a file hash would settle it.";
    const SIBLING: &str = "This advisory is about Fedimint guardian (fedimintd), and it says Fedimint gateway (gatewayd) may be affected too. Guard Dog could not rule out Fedimint gateway (gatewayd) here. Does the fix apply to it?";
    const MARK: &str = "details_withheld_by_vendor";

    type Edit = (&'static str, Value);

    fn conditions(j: &mut Value) -> &mut Value {
        &mut j["database_specific"]["guard_dog"]["conditions"]
    }

    fn remove(j: &mut Value, key: &str) {
        assert!(j.as_object_mut().unwrap().remove(key).is_some());
    }

    // As in expected_matches, (h1)..(h6) edit one item per copy.
    pub(super) fn forms(id: &str, top: &Value) -> Vec<Edit> {
        let mut out = Vec::new();
        let mut add = |form, edit: &dyn Fn(&mut Value)| {
            let mut j = top.clone();
            edit(&mut j);
            assert!(&j != top, "{id} {form}");
            out.push((form, j));
        };
        add("a", &|j| remove(j, "schema_version"));
        add("b-schema", &|j| j["schema_version"] = Value::Null);
        add("b-null", &|j| j["database_specific"] = Value::Null);
        add("b-omit", &|j| remove(j, "database_specific"));
        if id == CLN {
            add("c-null", &|j| j["database_specific"][MARK] = Value::Null);
            add("c-omit", &|j| remove(&mut j["database_specific"], MARK));
        }
        add("d-null", &|j| {
            j["database_specific"]["guard_dog"] = Value::Null
        });
        add("d-omit", &|j| {
            remove(&mut j["database_specific"], "guard_dog")
        });
        add("d-list-null", &|j| *conditions(j) = Value::Null);
        add("d-list-omit", &|j| {
            remove(&mut j["database_specific"]["guard_dog"], "conditions")
        });
        let items = top["database_specific"]["guard_dog"]["conditions"]
            .as_array()
            .unwrap();
        let optional = |i: usize| items[i]["required"] == false;
        if let Some(first) = (0..items.len()).find(|&i| optional(i)) {
            add("e", &|j| {
                for i in (0..items.len()).filter(|&i| optional(i)) {
                    remove(&mut conditions(j)[i], "required");
                }
            });
            add("g-optional", &|j| {
                conditions(j)[first]["servise"] = json!("lnd")
            });
        }
        add("f-object", &|j| *conditions(j) = json!({}));
        add("f-string", &|j| *conditions(j) = json!("x"));
        add("f-item", &|j| *conditions(j) = json!([1]));
        add("f-omit", &|j| remove(&mut conditions(j)[0], "fact"));
        add("f-fact", &|j| conditions(j)[0]["fact"] = json!(7));
        add("f-key", &|j| conditions(j)[0]["servise"] = json!("lnd"));
        add("f-required", &|j| {
            conditions(j)[0]["required"] = json!("no")
        });
        add("g-empty", &|j| *conditions(j) = json!([]));
        add("g-required", &|j| {
            for i in (0..items.len()).filter(|&i| !optional(i)) {
                conditions(j)[i]["required"] = json!(false);
            }
        });
        for (i, item) in items.iter().enumerate() {
            let fact = item["fact"].as_str().unwrap();
            match fact {
                "port_exposed_to_internet" | "web_ui_reachable_from_internet" => {
                    if item.get("port").is_some() {
                        add("h1", &|j| remove(&mut conditions(j)[i], "port"));
                    } else {
                        add("h2", &|j| conditions(j)[i]["port"] = json!(1));
                    }
                }
                "service_running" if optional(i) => {
                    add("h3", &|j| conditions(j)[i]["service"] = json!("lnd"));
                }
                "chain" | "platform" if item.get("any_of").is_some() => add("h6", &|j| {
                    conditions(j)[i]["any_of"].as_array_mut().unwrap().pop();
                }),
                _ => {}
            }
            if i == 0 && item.get("service").is_some() {
                let to = if item["service"] == "btcpay-server" {
                    "bitcoin-core"
                } else {
                    "btcpay-server"
                };
                add("h4", &|j| conditions(j)[i]["service"] = json!(to));
            }
            for key in ["option", "value", "feature"] {
                if let Some(text) = item[key].as_str()
                    && let Some(other) = gd_advisories::SUBJECTS
                        .iter()
                        .find(|r| r.name == fact && r.text != text)
                {
                    add("h5", &|j| conditions(j)[i][key] = json!(other.text));
                }
            }
        }
        let entries = top["affected"].as_array().unwrap();
        for key in ["platform", "model"] {
            if entries.len() > 1
                && entries
                    .iter()
                    .all(|e| e["database_specific"][key].is_string())
            {
                add("h7", &|j| {
                    for i in 0..entries.len() {
                        j["affected"][i]["database_specific"][key] =
                            entries[(i + 1) % entries.len()]["database_specific"][key].clone();
                    }
                });
            }
        }
        out
    }

    // Copy (i). The private row table is checked against these corpus
    // fields by reviewed_fields_match_the_corpus. Use its two fixed probes
    // per field, with JSON equality independent of object key order.
    fn probe(key: &str, before: &Value) -> Value {
        let (a, b) = match key {
            "required" => return json!(before == false),
            "fact" => (json!("service_running"), json!("accepts_inbound_p2p")),
            "service" => (json!("bitcoin-core"), json!("lnd")),
            "any_of" => (json!(["main"]), json!(["signet"])),
            "option" | "value" | "feature" | "package" | "name" | "platform" | "model" => {
                (json!("x-probe-a"), json!("x-probe-b"))
            }
            "port" => (json!(1), json!(2)),
            "ecosystem" => (json!("PyPI"), json!("Go")),
            "ranges" => (
                json!([{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]),
                json!([{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0.0.1"}]}]),
            ),
            "versions" => (json!(["0"]), json!(["1"])),
            "withdrawn" => (json!("2026-01-01T00:00:00Z"), json!("2026-01-02T00:00:00Z")),
            "vendor_severity" => (json!("Low"), json!("Medium")),
            "vendor_severity_tier" => (json!("T3"), json!("T2")),
            "vendor_severity_counts" => (json!({"low":1}), json!({"low":2})),
            "schema_version" => (json!("1.9.2"), json!("1.8.0")),
            MARK => (json!(true), json!(false)),
            _ => panic!("unknown probe"),
        };
        if before == &a { b } else { a }
    }

    fn sweep(top: &Value) -> Vec<Edit> {
        let mut out = Vec::new();
        let mut add = |form, key: &str, place: &dyn Fn(&mut Value) -> &mut Value| {
            let mut j = top.clone();
            let object = place(&mut j);
            object[key] = probe(key, &object[key]);
            assert!(&j != top);
            out.push((form, j));
        };
        for key in ["withdrawn", "schema_version"] {
            add("i-record", key, &|j| j);
        }
        for key in [
            "vendor_severity",
            "vendor_severity_tier",
            "vendor_severity_counts",
            MARK,
        ] {
            add("i-record", key, &|j| &mut j["database_specific"]);
        }
        for i in 0..top["affected"].as_array().unwrap().len() {
            for key in ["ecosystem", "name"] {
                add("i-entry", key, &|j| &mut j["affected"][i]["package"]);
            }
            for key in ["ranges", "versions"] {
                add("i-entry", key, &|j| &mut j["affected"][i]);
            }
            for key in ["platform", "model"] {
                add(
                    "i-entry",
                    key,
                    &|j| &mut j["affected"][i]["database_specific"],
                );
            }
        }
        for i in 0..top["database_specific"]["guard_dog"]["conditions"]
            .as_array()
            .unwrap()
            .len()
        {
            for key in [
                "fact", "required", "service", "any_of", "option", "value", "feature", "package",
                "port",
            ] {
                add("i-condition", key, &|j| &mut conditions(j)[i]);
            }
        }
        out
    }

    struct Case {
        form: &'static str,
        plain: Intake,
        withdrawn: Option<Intake>,
    }

    struct Series {
        id: &'static str,
        new_id: String,
        original: Intake,
        withdrawn: Intake,
        external: Intake,
        controls: Vec<Intake>,
        cases: Vec<Case>,
    }

    fn series(n: usize, id: &'static str) -> Series {
        let top = corpus_json(id);
        let new_id = format!("x_test-{n}-withdrawn");
        let withdraw = |mut j: Value| {
            j["id"] = json!(new_id);
            j["withdrawn"] = json!("2026-03-01T00:00:00Z");
            j.to_string()
        };
        // Review the clean withdrawal. Reviewing the edit itself here would
        // hide damage to the row under test.
        let reviewed = withdraw(top.clone());
        let new = |bytes: &str| {
            Intake::__test_only_parse_as_new_corpus_record(
                bytes.as_bytes(),
                NewRecord {
                    reviewed: Some(reviewed.as_bytes()),
                    history_bound: gd_advisories::HISTORY_BOUND
                        .iter()
                        .any(|(bound, _)| *bound == id),
                },
            )
        };
        let original = Intake::__test_only_parse_as_corpus(&corpus_bytes(id), id);
        let withdrawn = new(&reviewed);
        let external = Intake::parse(top.to_string().as_bytes());
        let mut controls = Vec::new();
        let cases = forms(id, &top)
            .into_iter()
            .chain(sweep(&top))
            .map(|(form, j)| {
                let plain = Intake::__test_only_parse_as_corpus(j.to_string().as_bytes(), id);
                if matches!(form, "a" | "c-null" | "c-omit") {
                    controls.push(Intake::parse(j.to_string().as_bytes()));
                }
                // The 23 withdrawn probes already carry a different withdrawal.
                let twin = j.get("withdrawn").is_none().then(|| new(&withdraw(j)));
                Case {
                    form,
                    plain,
                    withdrawn: twin,
                }
            })
            .collect();
        Series {
            id,
            new_id,
            original,
            withdrawn,
            external,
            controls,
            cases,
        }
    }

    fn exact_pins(name: &str, id: &str, form: &str, before: &MatchReport, after: &MatchReport) {
        let open = |product| {
            let f = only(after);
            assert_alert(f, instance(product), PossiblyAffected);
            f
        };
        match (name, id, form) {
            (OLD, C52911, "b-null" | "b-omit") => {
                let f = open("bitcoin-core");
                // Revision 16: the reviewed mark is absent, so the vendor
                // withheld question does not apply even when curation is lost.
                assert!(f.questions() == [UNREADABLE]);
                assert!(f.fix() == &unverified(&["29.0"]));
            }
            (REGTEST, CLN, "c-null" | "c-omit") => {
                assert!(before.findings().is_empty());
                assert!(open("core-lightning").questions().iter().any(|q| q == "Guard Dog could not read all of this advisory. Is Core Lightning installed here, and which version?"));
            }
            ("cln-image-only", CLN, "c-null" | "c-omit") => {
                assert!(
                    open("core-lightning")
                        .questions()
                        .iter()
                        .any(|q| q == WITHHELD)
                );
            }
            (
                LS_REGTEST,
                C62861,
                "d-null" | "d-omit" | "d-list-null" | "d-list-omit" | "g-empty" | "g-required"
                | "b-omit",
            ) => {
                assert_eq!(only(before).severity().level(), SeverityLevel::High);
                assert_eq!(only(before).delivery(), Alert);
                assert!(open("bitcoin-core").questions() == [CORE_REPLY, UNREADABLE]);
            }
            (REGTEST, C117349, _) if !form.starts_with("i-") => {
                assert_eq!(only(before).severity().level(), SeverityLevel::Medium);
                assert_eq!(only(before).delivery(), UnverifiedOnly);
                let f = open("bitcoin-core");
                if form == "g-optional" {
                    assert!(f.questions() == [RC]);
                    assert!(
                        f.exposure_notes().iter().any(|c| c.index() == 1
                            && c.name() == gd_advisories::ConditionName::Unreadable)
                    );
                }
            }
            (OLD, C46598 | C117346 | C117349, "e") => {
                assert_eq!(only(before).delivery(), Quiet);
                assert_alert(only(after), instance("bitcoin-core"), Affected);
            }
            (REGTEST, C117346, "e") => {
                assert_eq!(only(before).delivery(), UnverifiedOnly);
                open("bitcoin-core");
            }
            (OLD, BRONTIDE, "e") => assert_alert(only(after), instance("lnd"), Affected),
            ("CV11", FEDIMINT, "g-optional" | "h3") => {
                let f = open("gatewayd");
                assert!(f.questions() == only(before).questions());
                assert!(f.questions().iter().any(|q| q == SIBLING));
                assert!(f.fix() == only(before).fix());
            }
            ("CV9e", ALBY, "h1") => {
                assert!(open("alby-hub").questions().iter().any(|q| q == UNREADABLE))
            }
            (OLD, C52911, "h4") => assert!(
                open("bitcoin-core")
                    .questions()
                    .iter()
                    .any(|q| q == UNREADABLE)
            ),
            ("CV10", TAPD, "h5") => {
                assert!(open("lnd").questions().iter().any(|q| q == UNREADABLE))
            }
            ("CV3", DNS, "h6") => {
                open("lnd");
            }
            (OLD, C117346, "h7") => {
                let f = only(after);
                assert_alert(f, instance("bitcoin-core"), Affected);
                assert!(f.questions().is_empty());
                assert!(f.fix() == &unverified(&["29.5", "30.4", "31.2", "32.1"]));
            }
            (OLD, COLDCARD, "h7") => {
                let f = only(after);
                assert_alert(f, AnswerSubject::Product(cid("coldcard")), PossiblyAffected);
                assert!(f.questions().iter().any(|q| q == "Guard Dog could not read all of this advisory, so it can't rule it out. Does it apply to this setup?"));
            }
            _ => {}
        }
    }

    fn check_copy(before: &MatchReport, after: &MatchReport, id: &str, form: &str, listed: bool) {
        assert!(after.refused().is_empty());
        assert_eq!(after.withdrawn().len(), usize::from(listed));
        if listed {
            let w = &after.withdrawn()[0];
            assert!(w.advisory().as_str() == id && w.source() == Source::GuardDogCorpus);
            assert!(!w.honoured(), "{id} {form}");
        }
        assert_eq!(after.verdicts().len(), 1);
        let pair = &after.verdicts()[0];
        assert!(pair.advisory().as_str() == id);
        check_damaged_subjects(pair, after.findings(), form);
        if !listed && form == "e" {
            assert_eq!(before.findings().len(), after.findings().len());
        }
        for old in before.findings() {
            let f = after
                .findings()
                .iter()
                .find(|f| f.advisory() == old.advisory() && f.subject() == old.subject())
                .unwrap_or_else(|| panic!("{id} {form}: lost finding"));
            if form == "e" {
                assert_eq!(f.result(), old.result());
                assert!(f.fix() == old.fix());
            }
            if matches!(form, "i-entry" | "i-record") && old.result() == Affected {
                assert_eq!(f.result(), Affected, "{id} {form}");
            }
        }
    }

    fn check_damaged_subjects(pair: &PairVerdict, actual: &[Finding], form: &str) {
        let id = pair.advisory().as_str();
        // Damage may open a subject even if there was nothing to preserve.
        check_subjects(id, std::slice::from_ref(pair), actual);
        for f in actual {
            assert_eq!(f.severity().level(), SeverityLevel::Unknown);
            assert!(!f.severity().stated());
            // Alert is the loudest class, including for an optional fault.
            assert_eq!(f.delivery(), Alert, "{id} {form}");
            if f.required()
                .iter()
                .any(|c| c.name() == gd_advisories::ConditionName::Unreadable)
            {
                assert!(!matches!(f.fix(), FixAdvice::FixedIn(_)), "{id} {form}");
            }
        }
    }

    #[test]
    #[should_panic(expected = "missing subject")]
    fn damage_judge_rejects_a_missing_new_finding() {
        // Core 28.1 is beyond 25.0. Changing the reviewed High rating
        // invalidates that clearance even though the range is unchanged.
        let original = on_lab(OLD, corpus_copy(C35202, |_| {}));
        assert!(original.findings().is_empty());
        let copy = on_lab(
            OLD,
            corpus_copy(C35202, |j| {
                j["database_specific"]["vendor_severity"] = json!("Low");
            }),
        );
        let f = only(&copy);
        assert_alert(f, instance("bitcoin-core"), PossiblyAffected);
        assert!(
            f.questions()
                == [
                    "Guard Dog could not read all of this advisory. Is Bitcoin Core installed here, and which version?"
                ]
        );
        let pair = &copy.verdicts()[0];
        check_damaged_subjects(pair, copy.findings(), "i-record");
        // Dropping only the new subject must fail the very same judge.
        check_damaged_subjects(pair, original.findings(), "i-record");
    }

    fn exercise(series: &Series, name: &str, s: &Setup, products: &Products) {
        let run_one = |i| findings(s, products, std::slice::from_ref(i));
        let base = run_one(&series.original);
        let withdrawn = run_one(&series.withdrawn);
        assert!(withdrawn.refused().is_empty());
        assert_eq!(withdrawn.withdrawn().len(), 1);
        let history = gd_advisories::history_gate(s, series.withdrawn.parsed().unwrap());
        assert_eq!(
            withdrawn.withdrawn()[0].honoured(),
            !history.is_bound() || history.is_cleared()
        );
        // Only External still treats an omitted schema or erased vendor
        // mark like the original. Neither field can choose a quieter class.
        let external = run_one(&series.external);
        for control in &series.controls {
            let report = run_one(control);
            assert!(report.refused().is_empty() && report.withdrawn().is_empty());
            assert!(same_verdict(&external.verdicts()[0], &report.verdicts()[0]));
            assert_eq!(external.findings().len(), report.findings().len());
            for (a, b) in external.findings().iter().zip(report.findings()) {
                assert_eq!(a.subject(), b.subject());
                assert_eq!(a.result(), b.result());
                assert_eq!(a.severity(), b.severity());
                assert_eq!(a.delivery(), b.delivery());
                assert!(a.questions() == b.questions() && a.fix() == b.fix());
                assert!(b.advisory() == a.advisory() && b.shown_advisory().is_none());
            }
        }
        for c in &series.cases {
            let plain = run_one(&c.plain);
            check_copy(&base, &plain, series.id, c.form, c.withdrawn.is_none());
            exact_pins(name, series.id, c.form, &base, &plain);
            if let Some(twin) = &c.withdrawn {
                let report = run_one(twin);
                check_copy(&withdrawn, &report, &series.new_id, c.form, true);
                // An unconfirmed withdrawal never changes the damaged
                // record's findings, even if the clean twin was suppressed.
                assert_eq!(plain.findings().len(), report.findings().len());
                for (a, b) in plain.findings().iter().zip(report.findings()) {
                    assert_eq!(a.subject(), b.subject());
                    assert_eq!(a.result(), b.result());
                    assert!(a.fix() == b.fix() && a.questions() == b.questions());
                }
            }
        }
    }

    #[test]
    fn missing_curation_never_clears() {
        let all: Vec<_> = ALL_IDS
            .into_iter()
            .enumerate()
            .map(|(i, id)| series(i, id))
            .collect();
        let cases: Vec<_> = all.iter().flat_map(|s| &s.cases).collect();
        let forms: BTreeSet<_> = cases
            .iter()
            .map(|c| c.form)
            .filter(|f| !f.starts_with("i-"))
            .collect();
        assert_eq!(forms.len(), 28);
        assert_eq!(
            cases.iter().filter(|c| c.form.starts_with("i-")).count(),
            792
        );
        assert_eq!(cases.len(), 464 + 792);
        assert_eq!(
            cases.iter().filter(|c| c.withdrawn.is_some()).count(),
            464 + 769
        );
        let products = judge_b_products();
        for c in cases {
            for intake in std::iter::once(&c.plain).chain(&c.withdrawn) {
                assert!(
                    intake.parsed().unwrap().__test_only_damaged(&products),
                    "{}",
                    c.form
                );
            }
        }
        let setups = curation_setups();
        assert_eq!(setups.len(), 46);
        let all = &all;
        std::thread::scope(|scope| {
            for chunk in setups.chunks(setups.len().div_ceil(4)) {
                scope.spawn(move || {
                    for (name, s, p) in chunk {
                        for group in all {
                            exercise(group, name.split_whitespace().next().unwrap(), s, p);
                        }
                    }
                });
            }
        });
    }

    #[test]
    fn unreadable_required_conditions_keep_candidates_unverified() {
        let s = setup(OLD, base_facts(OLD));
        let products = judge_b_products();
        let core = instance("bitcoin-core");
        let clean = run(&s, &products, corpus_copy(C62859, |_| {}));
        assert_eq!(clean.verdicts()[0].result(), NotAffected);
        assert!(clean.findings().is_empty());
        for (copy, release) in [
            (corpus_copy(C62859, |j| *conditions(j) = json!([])), "29.2"),
            (
                corpus_copy(C52911, |j| conditions(j)[0]["x_probe"] = json!(1)),
                "29.0",
            ),
        ] {
            let record = copy.parsed().unwrap();
            assert!(record.__test_only_damaged(&products));
            assert!(!record.__test_only_uncertain(&products));
            let advice = gd_advisories::fix_for_subject(&s, &products, record, &core);
            let report = run(&s, &products, copy);
            let f = only(&report);
            assert_alert(f, core.clone(), PossiblyAffected);
            assert!(f.questions() == [UNREADABLE]);
            assert!(f.fix() == &unverified(&[release]));
            assert!(advice == *f.fix());
        }

        let optional = corpus_copy(C46598, |j| conditions(j)[1]["x_probe"] = json!(1));
        let report = run(&s, &products, optional);
        let f = only(&report);
        assert_alert(f, core, Affected);
        assert_eq!(fixed(f), &FixVersion::Release(v("30.0")));
    }

    #[test]
    fn fix_is_never_verified_on_an_uncertain_record() {
        for key in ["schema_version", "database_specific"] {
            for bad in [json!(1), Value::Null] {
                for (intake, expected) in [
                    (
                        external_copy(C52911, |j| j[key] = bad.clone()),
                        FixAdvice::NoneNamed,
                    ),
                    (
                        corpus_copy(C52911, |j| j[key] = bad.clone()),
                        unverified(&["29.0"]),
                    ),
                ] {
                    let report = on_lab(OLD, intake);
                    let f = only(&report);
                    assert_eq!(f.delivery(), Alert);
                    assert!(f.fix() == &expected);
                }
            }
        }
        let report = on_lab(
            OLD,
            external_copy(C62861, |j| j["schema_version"] = Value::Null),
        );
        assert!(only(&report).fix() == &FixAdvice::NoneNamed);
    }
}

// Test ids are reviewed against their own bytes. A change to the rows of
// an existing advisory would itself be damage and mask the gate under test.
fn high_core() -> Intake {
    let mut j = corpus_json(C117346);
    j["id"] = json!("x_test-117346-high");
    j["database_specific"]["vendor_severity"] = json!("High");
    Intake::__test_only_parse_as_new_corpus_record(j.to_string().as_bytes(), NewRecord::default())
}

#[test]
fn lost_facts_join_the_summary() {
    use SeverityLevel::{High, Low, Medium};
    let high = high_core();
    let record = high.parsed().unwrap();
    assert!(record.advisory().gaps.is_empty() && !record.__test_only_damaged(&judge_b_products()));
    for (copy, level, class) in [
        (corpus_copy(C117346, |_| {}), Low, UnverifiedOnly),
        (high, High, Alert),
    ] {
        let report = on_lab(REGTEST, copy);
        let f = only(&report);
        assert_eq!(f.subject(), &instance("bitcoin-core"));
        assert_eq!(f.result(), PossiblyAffected);
        assert_eq!(f.severity().level(), level);
        assert!(f.severity().stated());
        assert_eq!(f.delivery(), class);
        assert!(f.questions() == [BUILD, RC]);
        assert!(
            report.verdicts()[0]
                .answers()
                .iter()
                .any(|a| matches!(a.outcome(), EntryOutcome::ScopeUnknown { .. }))
        );
    }
    for (id, level) in [(C46598, Low), (C117346, Low), (C117349, Medium)] {
        let report = on_lab(OLD, corpus_copy(id, |_| {}));
        let f = only(&report);
        assert_eq!(f.subject(), &instance("bitcoin-core"));
        assert_eq!(f.result(), Affected);
        assert_eq!(f.severity().level(), level);
        assert!(f.severity().stated());
        assert_eq!(f.delivery(), Quiet);
        assert!(f.questions().is_empty());
    }
    let (_, s, products) = bases().find(|(id, ..)| *id == LS_REGTEST).unwrap();
    let report = run(&s, &products, corpus_copy(C62859, |_| {}));
    let f = only(&report);
    assert_eq!(f.subject(), &instance("bitcoin-core"));
    assert_eq!(f.result(), PossiblyAffected);
    assert_eq!(f.severity().level(), Medium);
    assert!(f.severity().stated());
    assert_eq!(f.delivery(), UnverifiedOnly);
    assert!(
        f.required()
            .iter()
            .any(|c| c.name().as_str() == "p2p_inbound_or_outbound_peers"
                && c.value() == gd_advisories::Tri::Unknown)
    );
}

fn missing_bytes() -> String {
    let mut j = corpus_json(C35202);
    j["id"] = json!("x_test-35202-no-curation");
    j.as_object_mut().unwrap().remove("database_specific");
    j.to_string()
}

fn no_curation() -> Intake {
    Intake::__test_only_parse_as_new_corpus_record(missing_bytes().as_bytes(), NewRecord::default())
}

#[test]
fn curation_missing_reaches_findings() {
    let copy = no_curation();
    assert!(copy.parsed().unwrap().advisory().gaps.is_empty());
    let report = on_lab(OLD, copy);
    let f = only(&report);
    assert_alert(f, instance("bitcoin-core"), PossiblyAffected);
    assert!(id_of(f) == "x_test-35202-no-curation");
    assert!(f.questions().iter().any(|q| q == "Guard Dog could not read all of this advisory. Is Bitcoin Core installed here, and which version?"));
    assert!(f.fix() == &FixAdvice::NoneNamed);
    for control in [
        Intake::parse(missing_bytes().as_bytes()),
        corpus_copy(C35202, |_| {}),
    ] {
        let report = on_lab(OLD, control);
        assert_eq!(report.verdicts()[0].result(), NotAffected);
        assert!(report.findings().is_empty());
    }
}

const MARKER: &str = "review-marker";
const BTCPAY_MARKED: &str = "2.4.7-review-marker";
// RFC 5737 documentation bytes. A valid PEP 440 release, never a destination.
const UNREVIEWED: &str = "192.0.2.42";

fn marked_id(refused: bool, change_fix: bool) -> String {
    let mut j = corpus_json(C52911);
    j["id"] = json!(MARKER);
    if refused {
        j.as_object_mut().unwrap().remove("modified");
    }
    if change_fix {
        j["affected"][0]["ranges"][0]["events"][1]["fixed"] = json!("29.0-review-marker");
    }
    j.to_string()
}

fn assert_reviewed_core(f: &Finding, result: Verdict) {
    assert_alert(f, instance("bitcoin-core"), result);
    assert_eq!(f.source(), Source::GuardDogCorpus);
    assert!(id_of(f) == C52911 && f.shown_advisory() == f.advisory());
    assert!(f.fix() == &unverified(&["29.0"]));
    assert_hidden(f, MARKER);
}

#[test]
fn caller_bytes_are_never_corpus() {
    for changed in [false, true] {
        let bytes = marked_id(false, changed);
        let external = on_lab(OLD, Intake::parse(bytes.as_bytes()));
        let f = only(&external);
        assert_eq!(f.source(), Source::External);
        assert!(id_of(f) == MARKER && f.shown_advisory().is_none());
        assert_hidden(f, MARKER);

        let copy = Intake::__test_only_parse_as_corpus(bytes.as_bytes(), C52911);
        assert!(
            copy.parsed()
                .unwrap()
                .__test_only_uncertain(&judge_b_products())
        );
        let report = on_lab(OLD, copy);
        assert_reviewed_core(only(&report), Affected);
    }
}

#[test]
fn refused_corpus_ids_are_not_shown() {
    let bytes = marked_id(true, false);
    let report = on_lab(
        OLD,
        Intake::__test_only_parse_as_corpus(bytes.as_bytes(), C52911),
    );
    assert_eq!(report.refused().len(), 1);
    let refused = &report.refused()[0];
    assert_eq!(refused.source(), Source::GuardDogCorpus);
    let refusal = refused.refusal();
    assert_eq!(refusal.error.code(), "missing_field");
    assert!(refusal.id.as_ref().is_some_and(|id| id.as_str() == MARKER));
    let debug = format!("{refusal:?}");
    assert!(debug.contains("id: present") && !debug.contains(MARKER));
    assert_reviewed_core(only(&report), PossiblyAffected);

    let external = on_lab(OLD, Intake::parse(bytes.as_bytes()));
    let f = only(&external);
    assert_eq!(external.refused().len(), 1);
    assert_eq!(f.source(), Source::External);
    assert!(id_of(f) == MARKER && f.shown_advisory().is_none());
    assert_hidden(f, MARKER);
    let intact = on_lab(OLD, corpus_copy(C52911, |_| {}));
    let f = only(&intact);
    assert!(id_of(f) == C52911 && f.shown_advisory() == f.advisory());
}

fn fixed_copy(id: &str, version: &str) -> Intake {
    external_copy(id, |j| {
        j["affected"][0]["ranges"][0]["events"][1]["fixed"] = json!(version)
    })
}

fn btcpay_setup() -> Setup {
    let mut facts = Vec::new();
    add_running(
        &mut facts,
        OLD,
        "btcpay-server",
        "",
        "2.4.6",
        fixture_src(OLD),
        gd_core::Method::UserEntered,
    );
    setup(OLD, facts)
}

// A separate positive control for the shape guard. The test record's
// own reviewed row names the same spelling as the external file.
fn reviewed_marker() -> Intake {
    let mut j = corpus_json(BTCPAY);
    j["id"] = json!("x_test-btcpay-release-shape");
    j["affected"][0]["ranges"][0]["events"][1]["fixed"] = json!(BTCPAY_MARKED);
    Intake::__test_only_parse_as_new_corpus_record(j.to_string().as_bytes(), NewRecord::default())
}

fn fixed(f: &Finding) -> &FixVersion {
    let FixAdvice::FixedIn(fix) = f.fix() else {
        panic!("expected a verified fix")
    };
    fix.version()
}

// Change the closing event itself, including its role. The caller cannot
// turn a reviewed last-affected release into the next fixed release.
fn external_boundary(id: &str, release: &str, rename: bool) -> Intake {
    external_copy(id, |j| {
        if rename {
            j["id"] = json!("x_test-other-advisory");
        }
        j["affected"][0]["ranges"][0]["events"][1] = json!({"fixed":release});
    })
}

#[track_caller]
fn assert_withheld(s: &Setup, copy: Intake, subject: AnswerSubject) {
    let products = judge_b_products();
    let record = copy.parsed().unwrap();
    assert!(!record.__test_only_damaged(&products));
    let report = findings(s, &products, std::slice::from_ref(&copy));
    let f = report
        .findings()
        .iter()
        .find(|f| f.subject() == &subject)
        .unwrap();
    assert_alert(f, subject.clone(), Affected);
    assert!(f.fix() == &FixAdvice::NoneNamed);
    assert!(gd_advisories::fix_for_subject(s, &products, record, &subject) == FixAdvice::NoneNamed);
    let answer = report.verdicts()[0]
        .answers()
        .iter()
        .find(|a| a.subject() == &subject)
        .unwrap();
    assert!(answer.fix() == &gd_advisories::EntryFix::NoneNamed);
}

#[test]
fn external_last_affected_cannot_become_a_fix() {
    let alby = condition_variants()
        .into_iter()
        .find(|case| case.short() == "CV9b")
        .unwrap()
        .setup();
    let rtl = setup(
        OLD,
        vec![fact(
            svc("rtl"),
            running("rtl", "0.15.0", gd_core::Method::UserEntered),
            fixture_src(OLD),
        )],
    );
    let mut facts = base_facts(OLD);
    facts.push(fact(
        svc("bitcoin-core"),
        package_claim("xz-utils", "5.6.0", ""),
        fixture_src(OLD),
    ));
    let xz = setup(OLD, facts);
    for (s, id, subject, release) in [
        (&alby, ALBY, instance("alby-hub"), "1.18.5"),
        (&rtl, RTL, instance("rtl"), "0.15.11"),
        (&xz, XZ, package("bitcoin-core"), "5.6.1"),
    ] {
        let p = judge_b_products();
        let control = run(s, &p, corpus_copy(id, |_| {}));
        let f = control
            .findings()
            .iter()
            .find(|f| f.subject() == &subject)
            .unwrap();
        assert!(f.fix() == &FixAdvice::LastAffected(FixVersion::Release(v(release))));
        assert_withheld(s, Intake::parse(&corpus_bytes(id)), subject.clone());
        for rename in [false, true] {
            assert_withheld(s, external_boundary(id, release, rename), subject.clone());
        }
    }
}

#[test]
fn external_fixes_must_clear_the_reviewed_advisory() {
    let s = setup(OLD, base_facts(OLD));
    assert_withheld(&s, fixed_copy(BRONTIDE, "0.19.0-beta"), instance("lnd"));
    // The omitted second interval starts at the proposed upgrade.
    let reopened = external_copy(C62861, |j| {
        j["affected"][0]["ranges"][0]["events"][1] = json!({"fixed":"29.0"});
        j["affected"][0]["ranges"]
            .as_array_mut()
            .unwrap()
            .truncate(1);
    });
    assert_withheld(&s, reopened, instance("bitcoin-core"));
    // A later release from another reviewed record is also withheld.
    assert_withheld(&s, fixed_copy(BRONTIDE, "0.20.2-beta"), instance("lnd"));
}

#[test]
fn external_fixes_respect_all_reviewed_scopes() {
    let copy = || {
        external_copy(C117346, |j| {
            j["affected"].as_array_mut().unwrap().truncate(1);
            j["affected"][0]["ranges"]
                .as_array_mut()
                .unwrap()
                .truncate(1);
        })
    };
    // Withhold the release even with witnesses excluding the other scope.
    assert_withheld(
        &setup(OLD, base_facts(OLD)),
        copy(),
        instance("bitcoin-core"),
    );
    let mut facts = base_facts(OLD);
    facts.retain(|f| !matches!(f.claim, gd_core::Claim::BlockStorage(_)));
    assert_withheld(&setup(OLD, facts), copy(), instance("bitcoin-core"));
}

#[test]
fn external_unknown_answers_hide_contradictory_candidates() {
    let s = setup(
        OLD,
        vec![fact(
            svc("lnd"),
            service_claim(
                "lnd",
                gd_core::Observed::Seen(gd_core::ServiceState::Running),
                unknown(gd_core::UnknownReason::Unparsable),
                gd_core::Method::UserEntered,
            ),
            fixture_src(OLD),
        )],
    );
    let copy = fixed_copy(BRONTIDE, "0.19.0-beta");
    let report = run(&s, &judge_b_products(), copy);
    let answer = report.verdicts()[0]
        .answers()
        .iter()
        .find(|a| a.subject() == &instance("lnd"))
        .unwrap();
    assert!(answer.question().is_some());
    assert!(answer.fix() == &gd_advisories::EntryFix::NoneNamed);
}

#[test]
fn advisory_fix_text_is_release_shaped() {
    let s = btcpay_setup();
    let p = judge_b_products();
    for text in [BTCPAY_MARKED, "2.4.7"] {
        let report = run(&s, &p, fixed_copy(BTCPAY, text));
        let f = only(&report);
        assert_alert(f, instance("btcpay-server"), Affected);
        assert!(f.fix() == &FixAdvice::NoneNamed);
        assert_hidden(f, MARKER);
    }
    let report = run(&s, &p, reviewed_marker());
    let f = only(&report);
    assert_eq!(f.source(), Source::GuardDogCorpus);
    assert_eq!(f.subject(), &instance("btcpay-server"));
    assert_eq!(f.result(), Affected);
    assert!(fixed(f) == &FixVersion::SeeAdvisory);
    assert_hidden(f, MARKER);
}

#[test]
fn external_fix_text_is_reviewed() {
    use gd_advisories::{EntryFix, GapKind, display_shaped};
    for text in [UNREVIEWED, "0.18.0"] {
        let copy = fixed_copy(PYSEC, text);
        let rec = copy.parsed().unwrap();
        assert_eq!(rec.source(), Source::External);
        assert!(!rec.__test_only_damaged(&judge_b_products()));
        assert!(
            rec.advisory()
                .gaps
                .iter()
                .all(|g| g.kind == GapKind::UnreviewedExtension)
        );
        assert!(display_shaped(&v(text), &SchemeChoice::Pep440));
        let report = on_lab(OLD, copy);
        let f = only(&report);
        assert_alert(f, instance("nutshell"), Affected);
        assert!(f.shown_version() == Some(&v("0.17.0")));
        assert!(f.fix() == &FixAdvice::NoneNamed);
        let answers = report.verdicts()[0].answers();
        assert_eq!(answers.len(), 1);
        assert!(answers[0].fix() == &EntryFix::NoneNamed);
        assert_hidden(f, UNREVIEWED);
    }
}

// K.4. Each copy starts before the decision being mutated. Compare its
// unswitched output with findings() and a hand-written expectation before
// trying one change. No mutant is selectable by a production caller.
mod mutants {
    use super::*;
    use Change::*;
    use gd_advisories::{
        EntryAnswer, Event, PairVersion, SeverityLevel::*, Tri, UncorroboratedReason,
        UnknownReason, display_shaped, history_gate, match_pair, presence, rc_evidence, withheld,
    };

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Change {
        Original,
        IgnoreUnknown,
        SendMedium,
        TierThreeLow,
        LowestCount,
        IgnoreRequired,
        AdmitScope,
        F2,
        W1,
        W2,
        G1,
        A1,
        RF1,
        FX1,
        S1,
        S2,
        M1,
        M2,
        M3,
        M4,
        M5,
        M6,
    }

    // Judge only the rating fields present in the cases. Validate all
    // nonzero count keys before selecting one.
    fn vendor(r: &Record, change: Change) -> Option<SeverityLevel> {
        let mut levels = Vec::new();
        // expose_untrusted: compare literals and counts only.
        for (key, field) in r.advisory().extensions.expose_untrusted() {
            levels.push(match key.as_str() {
                "vendor_severity" => match field.as_str()? {
                    "Critical" => Critical,
                    "High" => High,
                    "Medium" => Medium,
                    "Low" => Low,
                    _ => return None,
                },
                "vendor_severity_tier" => match field.as_str()? {
                    "T1" => Critical,
                    "T2" => High,
                    "T3" if change == TierThreeLow => Low,
                    _ => return None,
                },
                "vendor_severity_counts" => {
                    let mut nonzero = Vec::new();
                    for (word, n) in field.as_object()? {
                        let level = match word.as_str() {
                            "critical" => Critical,
                            "high" => High,
                            "medium" => Medium,
                            "low" => Low,
                            _ => return None,
                        };
                        if n.as_u64()? > 0 {
                            nonzero.push(level);
                        }
                    }
                    if change == LowestCount {
                        nonzero.into_iter().max()?
                    } else {
                        nonzero.into_iter().min()?
                    }
                }
                _ => continue,
            });
        }
        levels.into_iter().min()
    }

    fn version_only(s: &Setup, p: &Products, a: &EntryAnswer, change: Change) -> bool {
        match a.outcome() {
            EntryOutcome::Uncorroborated(UncorroboratedReason::NoClearingSource) => true,
            EntryOutcome::ScopeUnknown { .. } => change == AdmitScope,
            EntryOutcome::Version(VersionEvidence::Unknown {
                reason: UnknownReason::CandidateIsAnInterval,
                ..
            }) => {
                matches!(a.subject(), AnswerSubject::Instance(i) if rc_evidence(s, i) == RcEvidence::Unknown)
                    && a.product()
                        .and_then(|id| p.get(id))
                        .is_some_and(|product| product.scheme == SchemeChoice::BitcoinCore)
            }
            _ => false,
        }
    }

    #[derive(PartialEq, Eq)]
    struct Decision {
        result: Verdict,
        level: SeverityLevel,
        delivery: Delivery,
        questions: Vec<String>,
    }

    type Decisions = BTreeMap<(String, AnswerSubject), Decision>;

    fn actual(report: &MatchReport) -> Decisions {
        let decisions: Decisions = report
            .findings()
            .iter()
            .map(|f| {
                (
                    (id_of(f).to_string(), f.subject().clone()),
                    Decision {
                        result: f.result(),
                        level: f.severity().level(),
                        delivery: f.delivery(),
                        questions: f.questions().to_vec(),
                    },
                )
            })
            .collect();
        assert_eq!(decisions.len(), report.findings().len());
        decisions
    }

    // Copy the delivery rule over the public verdict inputs. M2 changes
    // which mark reaches the gate. M3 changes the shared shape pass, so
    // BOTH the required calls and damage change before classification.
    fn decisions(s: &Setup, p: &Products, intakes: &[Intake], change: Change) -> Decisions {
        let mut out = BTreeMap::new();
        for intake in intakes {
            let r = intake.parsed().unwrap();
            let pair = match_pair(s, p, r);
            let c = &r.advisory().curation;
            let no_calls = change == M3 && c.conditions.is_none();
            let damaged = if no_calls || change == M5 {
                // The M3/M5 cases are gap-free shape faults. All other
                // record-level gates, including the reviewed rows, agree.
                assert!(r.advisory().gaps.is_empty() && !r.__test_only_uncertain(p));
                !no_calls && c.conditions.is_none()
            } else {
                r.__test_only_damaged(p)
            };
            let level = if r.source() == Source::External || (damaged && change != M4) {
                Unknown
            } else {
                vendor(r, change).unwrap_or(Unknown)
            };
            let sends = match level {
                Critical | High => true,
                Unknown => change != IgnoreUnknown,
                Medium => change == SendMedium,
                Low => false,
            };
            let mark = if change == M2 {
                c.details_withheld_by_vendor == Some(true)
            } else {
                withheld(r) != Tri::False
            };
            let history = history_gate(s, r);
            for sv in pair.subjects() {
                let combined = sv.combined();
                let result = combined.result();
                if result == NotAffected {
                    continue;
                }
                let possible = result == PossiblyAffected;
                let answers = pair
                    .answers()
                    .iter()
                    .filter(|a| a.subject() == sv.subject());
                let mut unknown = answers.filter(|a| a.question().is_some());
                let mut questions = sv.questions().to_vec();
                let mut required = sv.conditions().required();
                let mut gate = combined.withheld_applied();
                if possible
                    && sv.version() == PairVersion::Unknown
                    && !combined.uncertain_applied()
                    && !combined.history_applied()
                    && !combined.coverage_applied()
                {
                    // With an open version and no other gate, rebuild the
                    // questions from their sources for both M2 and M3.
                    questions = unknown
                        .clone()
                        .filter_map(|a| a.question().map(String::from))
                        .collect();
                    if no_calls {
                        required = Tri::True;
                    } else {
                        questions.extend(
                            sv.conditions()
                                .calls()
                                .iter()
                                .filter(|c| c.required() && c.value() == Tri::Unknown)
                                .filter_map(|c| c.question().map(String::from)),
                        );
                    }
                    gate = mark;
                    if gate {
                        questions.push(curation::WITHHELD.to_string());
                    }
                    questions.sort();
                    questions.dedup();
                }
                let unverified = possible
                    && (!damaged || change == M6)
                    && !gate
                    && !combined.uncertain_applied()
                    && (!history.is_bound() || history.is_cleared())
                    && !combined.coverage_applied()
                    && (required == Tri::True || change == IgnoreRequired)
                    && sv.version() == PairVersion::Unknown
                    && unknown.all(|a| version_only(s, p, a, change));
                let delivery = if unverified {
                    UnverifiedOnly
                } else if sends {
                    Alert
                } else if change == S2 || (possible && change != S1) {
                    UnverifiedOnly
                } else {
                    Quiet
                };
                let key = (pair.advisory().as_str().to_owned(), sv.subject().clone());
                assert!(
                    out.insert(
                        key,
                        Decision {
                            result,
                            level,
                            delivery,
                            questions
                        }
                    )
                    .is_none()
                );
            }
        }
        out
    }

    fn checked(s: &Setup, p: &Products, intakes: &[Intake]) -> Decisions {
        let real = actual(&findings(s, p, intakes));
        let plain = decisions(s, p, intakes, Original);
        assert!(real == plain, "unswitched decisions differ");
        real
    }

    fn classes(rows: &Decisions) -> [usize; 3] {
        [Alert, UnverifiedOnly, Quiet].map(|d| rows.values().filter(|r| r.delivery == d).count())
    }

    fn old_alerts(rows: &Decisions) -> Vec<&str> {
        rows.iter()
            .filter(|(_, r)| r.delivery == Alert)
            .map(|((id, _), _)| id.as_str())
            .collect()
    }

    #[test]
    fn severity_and_summary_mutants() {
        let p = judge_b_products();
        let old = setup(OLD, base_facts(OLD));
        let current = setup(REGTEST, base_facts(REGTEST));
        let intakes = corpus_intakes();
        let base = checked(&old, &p, &intakes);
        assert!(old_alerts(&base) == [XZ, C52911, C62861, PYSEC, CLN, BRONTIDE]);
        assert_eq!(classes(&base), [6, 0, 3]);
        let unknown = decisions(&old, &p, &intakes, IgnoreUnknown);
        assert!(old_alerts(&unknown) == [C52911, C62861]);
        let medium = decisions(&old, &p, &intakes, SendMedium);
        assert!(old_alerts(&medium) == [XZ, C52911, C62861, C117349, PYSEC, CLN, BRONTIDE]);
        let key = (BRONTIDE.to_string(), instance("lnd"));
        let tier = decisions(&old, &p, &intakes, TierThreeLow);
        assert_eq!((base[&key].level, base[&key].delivery), (Unknown, Alert));
        assert_eq!((tier[&key].level, tier[&key].delivery), (Low, Quiet));

        let btcpay = record(BTCPAY);
        assert_eq!(gd_advisories::severity(&btcpay, &p).level(), Critical);
        assert_eq!(vendor(&btcpay, Original), Some(Critical));
        assert_eq!(vendor(&btcpay, LowestCount), Some(Low));

        let regtest = checked(&current, &p, &intakes);
        let no_summary = decisions(&current, &p, &intakes, S1);
        let core = |id: &str| (id.to_owned(), instance("bitcoin-core"));
        assert_eq!(classes(&regtest), [4, 5, 0]);
        assert_eq!(classes(&no_summary), [4, 4, 1]);
        assert_eq!(regtest[&core(C117346)].delivery, UnverifiedOnly);
        assert_eq!(no_summary[&core(C117346)].delivery, Quiet);
        let all_low = decisions(&old, &p, &intakes, S2);
        assert_eq!(classes(&all_low), [6, 3, 0]);
        for id in [C46598, C117346, C117349] {
            assert_eq!(base[&core(id)].delivery, Quiet);
            assert_eq!(all_low[&core(id)].delivery, UnverifiedOnly);
        }
    }

    // Reuse the exact curation edits that the findings sweep runs.
    fn form(id: &str, name: &str) -> Intake {
        let (_, bytes) = curation::forms(id, &corpus_json(id))
            .into_iter()
            .find(|(form, _)| *form == name)
            .unwrap();
        Intake::__test_only_parse_as_corpus(bytes.to_string().as_bytes(), id)
    }

    fn delivery_case(
        s: &Setup,
        p: &Products,
        intake: Intake,
        change: Change,
        want: SeverityLevel,
        changed: SeverityLevel,
    ) {
        let intakes = [intake];
        let real = checked(s, p, &intakes);
        let mutant = decisions(s, p, &intakes, change);
        assert_eq!(real.len(), 1);
        assert_eq!(mutant.len(), 1);
        let (key, before) = real.first_key_value().unwrap();
        let after = &mutant[key];
        let product = if change == M2 {
            "core-lightning"
        } else {
            "bitcoin-core"
        };
        assert_eq!(key.1, instance(product));
        assert_eq!(before.result, PossiblyAffected);
        assert_eq!(after.result, PossiblyAffected);
        assert_eq!((before.level, before.delivery), (want, Alert), "{change:?}");
        let class = if change == M2 { Alert } else { UnverifiedOnly };
        assert_eq!(
            (after.level, after.delivery),
            (changed, class),
            "{change:?}"
        );
        match change {
            M2 => {
                assert!(before.questions.iter().any(|q| q == curation::WITHHELD));
                assert!(after.questions.iter().all(|q| q != curation::WITHHELD));
                assert_eq!(before.questions.len(), after.questions.len() + 1);
            }
            M3 => {
                assert!(before.questions == [curation::CORE_REPLY, curation::UNREADABLE]);
                assert!(after.questions == [curation::CORE_REPLY]);
            }
            _ => assert!(before.questions == after.questions, "{change:?}"),
        }
    }

    #[test]
    fn unverified_and_damage_mutants() {
        let (_, live, reviewed) = bases().find(|(id, ..)| *id == LS_REGTEST).unwrap();
        let p = judge_b_products();
        let current = setup(REGTEST, base_facts(REGTEST));
        delivery_case(
            &live,
            &reviewed,
            corpus_copy(C62861, |_| {}),
            IgnoreRequired,
            High,
            High,
        );
        delivery_case(&current, &p, high_core(), AdmitScope, High, High);
        delivery_case(
            &setup(REGTEST, cln_image_only()),
            &p,
            form(CLN, "c-null"),
            M2,
            Unknown,
            Unknown,
        );
        for edit in ["d-null", "d-omit", "d-list-null", "d-list-omit"] {
            delivery_case(&live, &reviewed, form(C62861, edit), M3, Unknown, High);
        }
        // The summary arm still takes the stated Medium under M4 and M5.
        for (change, edit, level) in [
            (M4, "d-list-omit", Medium),
            (M5, "f-object", Medium),
            (M6, "g-optional", Unknown),
        ] {
            delivery_case(&current, &p, form(C117349, edit), change, Unknown, level);
        }
    }

    // M1: this new record has one unscoped Core entry, its own rows and
    // no gaps. Re-evaluate the witnessed version before the uncertainty
    // conversion. After that conversion it would be too late to remove M1.
    fn missing_gate(
        s: &Setup,
        p: &Products,
        r: &Record,
        change: Change,
    ) -> Vec<(AnswerSubject, Verdict)> {
        let advisory = r.advisory();
        assert_eq!(advisory.affected.len(), 1);
        assert!(advisory.gaps.is_empty() && !history_gate(s, r).is_bound());
        let missing = r.source() == Source::GuardDogCorpus
            && advisory.extensions.expose_untrusted().is_empty();
        let uncertain = missing && change != M1;
        let core = presence(s, p, &cid("bitcoin-core"));
        assert!(core.unknown().is_empty());
        let mut out = Vec::new();
        for item in core.present() {
            let gd_core::Observed::Seen(installed) = item.version() else {
                panic!("missing version")
            };
            let evidence = evaluate_entry(
                &BitcoinCore::new(item.rc()),
                advisory,
                0,
                Some(installed.as_str()),
            );
            assert!(evidence == VersionEvidence::OutOfRange);
            let witnessed = item.clears().as_ref().is_ok_and(|w| !w.is_empty());
            if uncertain || !witnessed {
                out.push((item.subject().clone(), PossiblyAffected));
            }
        }
        out
    }

    #[test]
    fn missing_curation_mutant() {
        let s = setup(OLD, base_facts(OLD));
        let p = judge_b_products();
        let copy = no_curation();
        let r = copy.parsed().unwrap();
        let report = findings(&s, &p, std::slice::from_ref(&copy));
        let f = only(&report);
        assert_alert(f, instance("bitcoin-core"), PossiblyAffected);
        assert_eq!(
            missing_gate(&s, &p, r, Original),
            [(f.subject().clone(), f.result())]
        );
        assert!(missing_gate(&s, &p, r, M1).is_empty());
    }

    // W1, W2 and G1 change suppression or selection, leaving the
    // individual subject verdicts alone.
    fn selected(
        s: &Setup,
        p: &Products,
        r: &Record,
        change: Change,
    ) -> (Option<bool>, Vec<AnswerSubject>) {
        let pair = match_pair(s, p, r);
        let history = history_gate(s, r);
        let withdrawal = r.advisory().is_withdrawn().then(|| {
            let damaged = if change == W2 {
                r.__test_only_uncertain(p)
            } else {
                r.__test_only_damaged(p)
            };
            !damaged && (change == W1 || !history.is_bound() || history.is_cleared())
        });
        let mut subjects = Vec::new();
        if withdrawal != Some(true) {
            for subject in pair.subjects() {
                if subject.combined().result() == NotAffected {
                    continue;
                }
                let key = subject.subject();
                let deciding = pair.answers().iter().any(|a| {
                    a.subject() == key
                        && (a.question().is_some()
                            || matches!(
                                a.outcome(),
                                EntryOutcome::Version(VersionEvidence::InRange(_))
                            ))
                });
                if deciding || change != G1 {
                    subjects.push(key.clone());
                }
            }
        }
        (withdrawal, subjects)
    }

    #[test]
    fn withdrawal_and_subject_mutants() {
        let p = judge_b_products();
        let device = AnswerSubject::Product(cid("coldcard"));
        let shape = intake_cases::withdrawn_core(|j| {
            j["database_specific"]["guard_dog"]["conditions"][0]["x_probe"] = json!(1);
        });
        for (change, s, copy, subject) in [
            (
                W1,
                intake_cases::cv20(),
                intake_cases::withdrawn_device(),
                device.clone(),
            ),
            (
                W2,
                setup(OLD, base_facts(OLD)),
                shape,
                instance("bitcoin-core"),
            ),
            (
                G1,
                intake_cases::cv20(),
                corpus_copy(COLDCARD, |_| {}),
                device,
            ),
        ] {
            let real = findings(&s, &p, std::slice::from_ref(&copy));
            assert_alert(only(&real), subject.clone(), PossiblyAffected);
            let listed = change != G1;
            assert_eq!(real.withdrawn().len(), usize::from(listed));
            assert!(real.withdrawn().iter().all(|w| !w.honoured()));
            let record = copy.parsed().unwrap();
            assert_eq!(
                selected(&s, &p, record, Original),
                (listed.then_some(false), vec![subject])
            );
            assert_eq!(
                selected(&s, &p, record, change),
                (listed.then_some(true), vec![]),
                "{change:?}"
            );
        }
    }

    fn shown_id(i: &Intake, change: Change) -> Option<&str> {
        if i.source() != Source::GuardDogCorpus {
            return None;
        }
        if change == A1 {
            return i
                .parsed()
                .map(|r| r.advisory().id.as_str())
                .or_else(|| i.refusal()?.id.as_ref().map(|id| id.as_str()));
        }
        i.record()?.reviewed_id()
    }

    // The RF1 input has one complete mapped package and a readable id.
    // Run the actual package lookup and absence check on the refused data.
    fn refused(
        s: &Setup,
        p: &Products,
        i: &Intake,
        change: Change,
    ) -> Vec<(AnswerSubject, Verdict, Delivery)> {
        let refusal = i.refusal().unwrap();
        if change == RF1 {
            assert!(refusal.packages_complete && refusal.packages.len() == 1);
            let owners = p.for_package(&refusal.packages[0]);
            assert!(!owners.is_empty());
            let history = gd_advisories::HISTORY_BOUND
                .iter()
                .any(|(id, _)| *id == refusal.id.as_ref().unwrap().as_str());
            let quiet = !history && owners.iter().all(|o| presence(s, p, &o.id).proved_absent());
            return owners
                .iter()
                .map(|o| {
                    (
                        AnswerSubject::Product(o.id.clone()),
                        PossiblyAffected,
                        if quiet { Quiet } else { Alert },
                    )
                })
                .collect();
        }
        let record = i.record().unwrap();
        let pair = match_pair(s, p, record);
        assert!(record.__test_only_damaged(p));
        pair.subjects()
            .iter()
            .filter(|v| v.combined().result() != NotAffected)
            .map(|v| (v.subject().clone(), v.combined().result(), Alert))
            .collect()
    }

    #[test]
    fn id_and_refusal_mutants() {
        let s = setup(OLD, base_facts(OLD));
        let p = judge_b_products();
        for is_refusal in [false, true] {
            let bytes = marked_id(is_refusal, false);
            let i = Intake::__test_only_parse_as_corpus(bytes.as_bytes(), C52911);
            assert_eq!(i.refusal().is_some(), is_refusal);
            let real = findings(&s, &p, std::slice::from_ref(&i));
            assert!(only(&real).shown_advisory().unwrap().as_str() == C52911);
            assert!(shown_id(&i, Original) == Some(C52911));
            assert!(shown_id(&i, A1) == Some(MARKER));
        }
        let i = corpus_copy(C52911, |j| {
            intake_cases::swap_package(j);
            j["affected"][0]["ranges"] = json!(null);
        });
        let real = findings(&s, &p, std::slice::from_ref(&i));
        assert_alert(only(&real), instance("bitcoin-core"), PossiblyAffected);
        assert_eq!(
            refused(&s, &p, &i, Original),
            [(instance("bitcoin-core"), PossiblyAffected, Alert)]
        );
        assert_eq!(
            refused(&s, &p, &i, RF1),
            [(
                AnswerSubject::Product(cid("btcpay-server")),
                PossiblyAffected,
                Quiet
            )]
        );
    }

    // These cases have one entry and a single fixed event. FX1 skips the
    // source check. F2 skips only the display check on a reviewed boundary.
    fn wrap(r: &Record, p: &Products, change: Change) -> Option<FixVersion> {
        if change != FX1 && r.source() != Source::GuardDogCorpus {
            return None;
        }
        let entries = &r.advisory().affected;
        assert_eq!(entries.len(), 1);
        let owners = p.for_package(entries[0].package.key.as_ref().unwrap());
        assert_eq!(owners.len(), 1);
        let product = owners[0];
        let mut fixed = entries[0]
            .ranges
            .iter()
            .flat_map(|range| &range.events)
            .filter_map(|e| {
                if let Event::Fixed(t) = e {
                    Some(t)
                } else {
                    None
                }
            });
        // expose_untrusted: comparisons only. Never print a candidate.
        let text = fixed.next().unwrap().expose_untrusted().trim_ascii();
        assert!(fixed.next().is_none());
        let version = v(text);
        Some(
            if change == F2 || display_shaped(&version, &product.scheme) {
                FixVersion::Release(version)
            } else {
                FixVersion::SeeAdvisory
            },
        )
    }

    fn wrapped(
        s: &Setup,
        copy: Intake,
        want: Option<FixVersion>,
        change: Change,
    ) -> Option<FixVersion> {
        let p = judge_b_products();
        let report = findings(s, &p, std::slice::from_ref(&copy));
        let f = only(&report);
        assert_eq!(f.result(), Affected);
        match &want {
            None => assert!(f.fix() == &FixAdvice::NoneNamed),
            Some(v) => assert!(fixed(f) == v),
        }
        let r = copy.parsed().unwrap();
        assert!(wrap(r, &p, Original) == want);
        wrap(r, &p, change)
    }

    #[test]
    fn fix_text_mutants() {
        let s = setup(OLD, base_facts(OLD));
        for text in [UNREVIEWED, "0.18.0"] {
            assert!(
                wrapped(&s, fixed_copy(PYSEC, text), None, FX1)
                    == Some(FixVersion::Release(v(text)))
            );
        }
        let s = btcpay_setup();
        assert!(wrapped(&s, fixed_copy(BTCPAY, BTCPAY_MARKED), None, F2).is_none());
        let reviewed = wrapped(&s, reviewed_marker(), Some(FixVersion::SeeAdvisory), F2);
        assert!(reviewed == Some(FixVersion::Release(v(BTCPAY_MARKED))));
    }
}
