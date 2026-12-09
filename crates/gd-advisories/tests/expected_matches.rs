//! Phase 2.1, PR M8a: the verdict and Judge B (design M8a, sections 5.3 and
//! 5.4): Judge B's 46 pairs scored exactly, the condition variants and the
//! consistency rule, the reviewed history and withheld lists, the history
//! gate, what each verdict rests on, and the judges that lose facts.
//!
//! Every verdict here is also held to the contract section 5.3 states: a
//! not-affected subject or pair names its witnesses, a possibly-affected one
//! asks, and the pair is its worst subject.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};

use common::*;
use gd_advisories::{
    AnswerSubject, Combined, ConditionName, ConditionScope, DecidingFact, EntryOutcome,
    HISTORY_BOUND, HistoryGate, Intake, NewRecord, PairVerdict, PairVersion, Products, Record,
    Setup, SubjectVerdict, Tri, Verdict, WITHHELD_BY_VENDOR, condition_setting,
    evaluate_conditions, history_gate, match_pair, pair_version, setting_key, verdicts, withheld,
};
use gd_core::{
    Claim, Fact, Method, Observed, SensorId, ServiceState, SettingId, SettingValue,
    Source as FactSource, Subject, UnknownReason as FactUnknown,
};
use proptest::prelude::*;
use serde_json::{Value, json};

// ------------------------------------------------------------ helpers

const UNIT: &str = "unit";
const SEED: &str = "seed_generated_on_firmware_in_range";
const HISTORY: &str = "Was any wallet seed used in this setup created on a Coldcard Mk2, Mk3, Mk4, Mk5 or Q with affected firmware, at any time, even if that device is gone?";
const WITHHELD: &str = "The vendor has not said what the flaws are. Do any of them need a feature or exposure this setup has?";
const UNCERTAIN: &str = "Guard Dog could not read all of this advisory, so it can't rule it out. Does it apply to this setup?";
const INTERCEPTOR: &str = "Does any program use LND's invoice HTLC interceptor here (tapd, Lightning Terminal or any other HtlcModifier client)?";
const PEERS: &str = "Does this node have any peer connections, inbound or outbound?";

fn unit(facts: Vec<Fact>) -> Setup {
    Setup::new(setup_id(UNIT), facts).unwrap()
}

/// A setting statement on `subject` from `source`.
fn statement(subject: Subject, key: &str, value: SettingValue, source: FactSource) -> Fact {
    fact(
        subject,
        Claim::Setting {
            key: SettingId::parse(key).unwrap(),
            value: Observed::Seen(value),
        },
        source,
    )
}

/// The owner's statement on a Judge B base, from the source its own rows
/// carry: `(Fixture, Fixture)` on lab-old-synthetic, `(Fixture, Recorded)` on
/// lab-regtest.
fn owner(base: &str, subject: Subject, key: &str, value: SettingValue) -> Fact {
    let source = if base == OLD {
        fixture_src(OLD)
    } else {
        hand_src(REGTEST)
    };
    statement(subject, key, value, source)
}

/// A Judge B base's facts plus `extra` (a fact equal to a row is the row).
fn base_with(base: &str, extra: Vec<Fact>) -> Setup {
    let mut facts = base_facts(base);
    facts.extend(extra);
    setup(base, facts)
}

/// A Judge B base's facts without the `[[setup.fact]]` rows with these keys.
fn base_without(base: &str, keys: &[&str]) -> Vec<Fact> {
    let mut facts = base_facts(base);
    for key in keys {
        remove_setting(&mut facts, key);
    }
    facts
}

fn instance(catalog: &str) -> AnswerSubject {
    AnswerSubject::Instance(inst(catalog, ""))
}

/// The facts a list names, in its order.
fn named<'s>(s: &'s Setup, list: &[DecidingFact]) -> Vec<&'s Fact> {
    list.iter()
        .map(|d| s.fact(d.fact()).expect("a fact of this setup"))
        .collect()
}

fn is_absence(f: &Fact, catalog: &str) -> bool {
    on_instance(f, catalog, "")
        && matches!(
            &f.claim,
            Claim::Service {
                state: Observed::Seen(ServiceState::NotFound(_)),
                ..
            }
        )
}

fn is_running(f: &Fact, catalog: &str) -> bool {
    on_instance(f, catalog, "")
        && matches!(
            &f.claim,
            Claim::Service {
                state: Observed::Seen(ServiceState::Running),
                ..
            }
        )
}

fn is_setting(f: &Fact, key: &str) -> bool {
    matches!(&f.claim, Claim::Setting { key: k, .. } if k.as_str() == key)
}

fn subject_of<'v>(v: &'v PairVerdict, subject: &AnswerSubject) -> &'v SubjectVerdict {
    v.subjects()
        .iter()
        .find(|s| s.subject() == subject)
        .unwrap_or_else(|| panic!("no subject {subject:?}"))
}

fn sorted_once(list: &[String]) -> bool {
    list.windows(2).all(|w| w[0] < w[1])
}

/// The contract every verdict keeps (design section 5.3): per subject, the
/// witnesses exactly when not affected, support only then, the questions
/// (sorted, each once) exactly when possibly affected; the subjects in order,
/// one per answer subject; the pair is its worst subject, names witnesses
/// exactly when not affected, and asks every possibly-affected subject's
/// questions.
#[track_caller]
fn contract(v: &PairVerdict) {
    let id = v.advisory().as_str();
    for s in v.subjects() {
        let r = s.combined().result();
        let at = format!("{id} {:?}", s.subject());
        assert_eq!(
            !s.cleared_by().is_empty(),
            r == Verdict::NotAffected,
            "{at}"
        );
        assert!(r == Verdict::NotAffected || s.support().is_empty(), "{at}");
        assert_eq!(
            !s.questions().is_empty(),
            r == Verdict::PossiblyAffected,
            "{at}"
        );
        assert!(sorted_once(s.questions()), "{at}");
    }
    assert!(
        v.subjects()
            .windows(2)
            .all(|w| w[0].subject() < w[1].subject()),
        "{id}: subjects out of order"
    );
    let answered: BTreeSet<&AnswerSubject> = v.answers().iter().map(|a| a.subject()).collect();
    let judged: BTreeSet<&AnswerSubject> = v.subjects().iter().map(|s| s.subject()).collect();
    assert_eq!(answered, judged, "{id}");
    let worst = v.subjects().iter().map(|s| s.combined().result()).max();
    assert_eq!(Some(v.result()), worst, "{id}");
    assert_eq!(
        !v.cleared_by().is_empty(),
        v.result() == Verdict::NotAffected,
        "{id}"
    );
    assert!(
        v.result() == Verdict::NotAffected || v.support().is_empty(),
        "{id}"
    );
    let asked: BTreeSet<&String> = v
        .subjects()
        .iter()
        .filter(|s| s.combined().result() == Verdict::PossiblyAffected)
        .flat_map(|s| s.questions())
        .collect();
    assert_eq!(v.questions().iter().collect::<BTreeSet<_>>(), asked, "{id}");
    assert!(sorted_once(v.questions()), "{id}");
}

fn ids() -> Vec<String> {
    corpus()
        .iter()
        .map(|r| r.reviewed_id().unwrap().to_string())
        .collect()
}

// ------------------------------------------------------------ the reviewed lists

#[test]
fn history_bound_list_matches_the_corpus() {
    let ids = ids();
    assert_eq!(ids.len(), 23);
    let marked: BTreeSet<&str> = ids
        .iter()
        .map(String::as_str)
        .filter(|id| corpus_json(id)["database_specific"]["updating_is_not_enough"] == json!(true))
        .collect();
    let listed: BTreeSet<&str> = HISTORY_BOUND.iter().map(|(id, _)| *id).collect();
    assert_eq!(marked, listed);
    assert_eq!(
        listed,
        BTreeSet::from([COLDCARD]),
        "one history-bound record"
    );
    for (id, key) in HISTORY_BOUND {
        let facts: Vec<String> = corpus_json(id)["database_specific"]["guard_dog"]["conditions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["fact"].as_str().unwrap().to_string())
            .collect();
        assert!(
            facts.iter().any(|f| f == key),
            "{id}: {key} is not one of its condition facts"
        );
        assert!(setting_key(key, None).is_some(), "{key} is no setting key");
    }
    // The gate reads the list by the reviewed id.
    let empty = unit(vec![]);
    for rec in corpus() {
        let id = rec.reviewed_id().unwrap();
        let gate = history_gate(&empty, &rec);
        assert_eq!(gate.is_bound(), listed.contains(id), "{id}");
        assert!(!gate.is_cleared() && gate.witnesses().is_empty(), "{id}");
    }
    // An `External` record has no reviewed id: its parsed id can only add a gate.
    let ext = |id: &str| external_copy(id, |_| {}).parsed().unwrap().clone();
    assert!(history_gate(&empty, &ext(COLDCARD)).is_bound());
    assert!(!history_gate(&empty, &ext(C52911)).is_bound());
    // A test-local record is bound only when it is marked, parsed or refused.
    for history_bound in [false, true] {
        let mut j = corpus_json(COLDCARD);
        j["id"] = json!("x_test-coldcard-history");
        let new = || NewRecord {
            reviewed: None,
            history_bound,
        };
        let bytes = j.to_string();
        let rec = Record::__test_only_parse_as_new_corpus_record(bytes.as_bytes(), new()).unwrap();
        assert_eq!(history_gate(&empty, &rec).is_bound(), history_bound);
        let intake = Intake::__test_only_parse_as_new_corpus_record(bytes.as_bytes(), new());
        let parsed = intake.record().unwrap();
        assert_eq!(history_gate(&empty, parsed).is_bound(), history_bound);
        // A copy the intake refuses is matched as its reviewed record, still marked.
        let reviewed = bytes.clone();
        j["modified"] = json!(1);
        let broken = j.to_string();
        let intake = Intake::__test_only_parse_as_new_corpus_record(
            broken.as_bytes(),
            NewRecord {
                reviewed: Some(reviewed.as_bytes()),
                history_bound,
            },
        );
        assert!(intake.refusal().is_some());
        let stand_in = intake.record().unwrap();
        assert_eq!(history_gate(&empty, stand_in).is_bound(), history_bound);
    }
}

#[test]
fn withheld_list_matches_the_corpus() {
    let p = judge_b_products();
    let ids = ids();
    let marked: BTreeSet<&str> = ids
        .iter()
        .map(String::as_str)
        .filter(|id| {
            corpus_json(id)["database_specific"]["details_withheld_by_vendor"] == json!(true)
        })
        .collect();
    let listed: BTreeSet<&str> = WITHHELD_BY_VENDOR.iter().copied().collect();
    assert_eq!(marked, listed);
    assert_eq!(listed, BTreeSet::from([CLN]), "one withheld record");
    // `withheld()` reads the rows: True exactly for the listed records.
    for rec in corpus() {
        let id = rec.reviewed_id().unwrap();
        let want = if listed.contains(id) {
            Tri::True
        } else {
            Tri::False
        };
        assert_eq!(withheld(&rec), want, "{id}");
    }
    // An `External` record's curation is never read.
    assert_eq!(
        withheld(external_copy(CLN, |_| {}).parsed().unwrap()),
        Tri::False
    );
    // x_cln with the mark `null`, and removed: still its row's True, and the
    // file differs from its row, so the record is damaged.
    assert!(!record(CLN).__test_only_damaged(&p));
    type Edit = fn(&mut Value);
    let forms: [(&str, Edit); 2] = [
        ("null", |j| {
            j["database_specific"]["details_withheld_by_vendor"] = Value::Null;
        }),
        ("removed", |j| {
            j["database_specific"]
                .as_object_mut()
                .unwrap()
                .remove("details_withheld_by_vendor");
        }),
    ];
    for (name, edit) in forms {
        let copy = corpus_copy(CLN, edit);
        let rec = copy.parsed().unwrap();
        assert_eq!(withheld(rec), Tri::True, "{name}");
        assert!(
            rec.__test_only_uncertain(&p),
            "{name}: differs from its row"
        );
        assert!(rec.__test_only_damaged(&p), "{name}");
    }
}

#[test]
fn withheld_is_read_on_its_own() {
    let p = judge_b_products();
    let old = setup(OLD, base_facts(OLD));
    let calls = |rec: &Record| -> Vec<(ConditionName, Tri)> {
        evaluate_conditions(&old, &p, rec, ConditionScope::Setup)
            .calls()
            .iter()
            .map(|c| (c.name(), c.value()))
            .collect()
    };
    let original = record(CLN);
    let written = calls(&original);
    assert!(!written.is_empty());
    assert!(written.iter().all(|(n, _)| *n != ConditionName::Unreadable));
    // x_cln (its corpus id) marked "yes": its row's True; the file is damage
    // (the unreadable mark and the row difference); the conditions read as written.
    let yes_copy = corpus_copy(CLN, |j| {
        j["database_specific"]["details_withheld_by_vendor"] = json!("yes");
    });
    let yes = yes_copy.parsed().unwrap().clone();
    assert_eq!(withheld(&yes), Tri::True);
    assert!(yes.__test_only_uncertain(&p) && yes.__test_only_damaged(&p));
    assert_eq!(calls(&yes), written);
    // CV13's new record, whose own row is "yes": Unknown, and the conditions read as written.
    let mut j = corpus_json(CLN);
    j["id"] = json!("x_test-cln-withheld-yes");
    j["database_specific"]["details_withheld_by_vendor"] = json!("yes");
    let new = Record::__test_only_parse_as_new_corpus_record(
        j.to_string().as_bytes(),
        NewRecord::default(),
    )
    .unwrap();
    assert_eq!(withheld(&new), Tri::Unknown);
    assert!(new.__test_only_damaged(&p), "the unreadable mark");
    assert_eq!(calls(&new), written);
    // x_cln with unreadable curation: one Unreadable call; the mark is read on its own.
    let curation_copy = corpus_copy(CLN, |j| j["database_specific"]["guard_dog"] = json!("x"));
    let curation = curation_copy.parsed().unwrap().clone();
    assert_eq!(withheld(&curation), Tri::True);
    assert_eq!(
        calls(&curation),
        vec![(ConditionName::Unreadable, Tri::Unknown)]
    );
    // The gate applies in every case, True and Unknown alike: Core Lightning
    // 25.09 is in range on lab-old-synthetic.
    for (name, rec) in [
        ("original", &original),
        ("yes", &yes),
        ("new", &new),
        ("curation", &curation),
    ] {
        let v = match_pair(&old, &p, rec);
        contract(&v);
        assert_eq!(v.version(), PairVersion::InRange, "{name}");
        assert_eq!(v.result(), Verdict::PossiblyAffected, "{name}");
        assert_eq!(v.condition(), Tri::Unknown, "{name}");
        let cln = subject_of(&v, &instance("core-lightning"));
        assert!(cln.combined().withheld_applied(), "{name}");
        assert!(v.questions().iter().any(|q| q == WITHHELD), "{name}");
    }
    // Never when the version clears: Core Lightning 26.06.9 on lab-regtest.
    let reg = setup(REGTEST, base_facts(REGTEST));
    let v = match_pair(&reg, &p, &original);
    contract(&v);
    let cln = subject_of(&v, &instance("core-lightning"));
    assert!(!cln.combined().withheld_applied());
    assert_eq!(
        (v.result(), v.version(), v.condition()),
        (Verdict::NotAffected, PairVersion::OutOfRange, Tri::True)
    );
}

// ------------------------------------------------------------ the history gate

#[test]
fn history_gate_needs_the_owners_statement() {
    let rec = record(COLDCARD);
    let off = |subject: Subject, source: FactSource| {
        statement(subject, SEED, SettingValue::Disabled, source)
    };
    let fixture = || fake(SensorId::Fixture);
    let open = |s: &Setup| {
        let gate = history_gate(s, &rec);
        gate.is_bound() && !gate.is_cleared() && gate.witnesses().is_empty()
    };
    assert!(open(&unit(vec![])), "no statement");
    // The owner's setup-wide statement clears, naming exactly that fact: a
    // synthetic one, or a recorded setup's hand row.
    for source in [fixture(), fixture_src(UNIT), hand_src(UNIT)] {
        let s = unit(vec![
            fact(
                svc("bitcoin-core"),
                running("bitcoin-core", "28.1", Method::UserEntered),
                fixture(),
            ),
            off(Subject::Setup, source),
        ]);
        let gate = history_gate(&s, &rec);
        assert!(gate.is_cleared(), "{gate:?}");
        let w = named(&s, gate.witnesses());
        assert_eq!(w.len(), 1);
        assert!(w[0].subject == Subject::Setup && is_setting(w[0], SEED));
    }
    // No row: a service's reply and the lab recorder never clear.
    for source in [fake(SensorId::Nut06), lab_src(UNIT)] {
        assert!(open(&unit(vec![off(Subject::Setup, source)])));
    }
    // A device's own fact never witnesses, and its "made here" blocks.
    assert!(open(&unit(vec![off(svc("coldcard"), fixture())])));
    assert!(open(&unit(vec![
        off(Subject::Setup, fixture()),
        statement(svc("coldcard"), SEED, SettingValue::Enabled, fixture()),
    ])));
    // An unknown statement, or one that says yes, leaves it open.
    let unread = fact(
        Subject::Setup,
        Claim::Setting {
            key: SettingId::parse(SEED).unwrap(),
            value: unknown(FactUnknown::NotChecked),
        },
        fixture(),
    );
    assert!(open(&unit(vec![unread])));
    assert!(open(&unit(vec![statement(
        Subject::Setup,
        SEED,
        SettingValue::Enabled,
        fixture()
    )])));
    // A record that is not history-bound has no gate, whatever the facts.
    let s = unit(vec![off(Subject::Setup, fixture())]);
    let gate = history_gate(&s, &record(C52911));
    assert!(!gate.is_bound() && !gate.is_cleared() && gate.witnesses().is_empty());
}

#[test]
fn the_history_gate_raises_every_clearance() {
    let p = judge_b_products();
    let coldcard = record(COLDCARD);
    let seed = || owner(OLD, Subject::Setup, SEED, SettingValue::Disabled);
    let model_false = || {
        let (key, value) =
            condition_setting("hardware_model", Some("Mk2,Mk3,Mk4,Mk5,Q"), false).unwrap();
        fact(
            Subject::Setup,
            Claim::Setting {
                key,
                value: Observed::Seen(value),
            },
            fixture_src(OLD),
        )
    };
    let no_reply = |facts: &mut Vec<Fact>| {
        edit_state(facts, "coldcard", |f| {
            with_state(f, unknown(FactUnknown::NoReply))
        });
    };
    // The device absent and the owner's statement: not affected, resting on both.
    let s = base_with(OLD, vec![seed()]);
    let v = match_pair(&s, &p, &coldcard);
    contract(&v);
    assert_eq!(
        (v.result(), v.version(), v.condition()),
        (Verdict::NotAffected, PairVersion::NotApplicable, Tri::False)
    );
    let cleared = named(&s, v.cleared_by());
    assert!(cleared.iter().any(|f| is_absence(f, "coldcard")));
    assert!(cleared.iter().any(|f| is_setting(f, SEED)));
    let gate = history_gate(&s, &coldcard);
    assert!(gate.is_cleared());
    assert!(
        named(&s, gate.witnesses())
            .iter()
            .all(|f| is_setting(f, SEED))
    );
    // A history-bound record whose seed condition is optional: the gate's
    // witness alone keeps the device's absence a clearance, so it is listed.
    let mut j = corpus_json(COLDCARD);
    j["id"] = json!("x_test-coldcard-seed-optional");
    j["database_specific"]["guard_dog"]["conditions"][1]["required"] = json!(false);
    let optional = Record::__test_only_parse_as_new_corpus_record(
        j.to_string().as_bytes(),
        NewRecord {
            reviewed: None,
            history_bound: true,
        },
    )
    .unwrap();
    let v = match_pair(&s, &p, &optional);
    contract(&v);
    assert_eq!(
        (v.result(), v.condition()),
        (Verdict::NotAffected, Tri::Unknown)
    );
    let cleared = named(&s, v.cleared_by());
    assert!(cleared.iter().any(|f| is_absence(f, "coldcard")));
    assert!(cleared.iter().any(|f| is_setting(f, SEED)));
    let v = match_pair(&setup(OLD, base_without(OLD, &[SEED])), &p, &optional);
    contract(&v);
    assert_eq!(v.result(), Verdict::PossiblyAffected);
    assert!(v.subjects()[0].combined().history_applied());
    // CV20: no statement, so the device's absence no longer clears.
    let s = setup(OLD, base_without(OLD, &[SEED]));
    let v = match_pair(&s, &p, &coldcard);
    contract(&v);
    assert_eq!(
        (v.result(), v.version(), v.condition()),
        (
            Verdict::PossiblyAffected,
            PairVersion::NotApplicable,
            Tri::Unknown
        )
    );
    let device = subject_of(&v, &AnswerSubject::Product(cid("coldcard")));
    assert!(device.combined().history_applied());
    assert!(v.questions().iter().any(|q| q == HISTORY));
    // CV20b: another model, no statement: the required False model condition
    // clears at step 3, and only step 5 catches it.
    let mut facts = base_without(OLD, &[SEED]);
    replace_state(
        &mut facts,
        "coldcard",
        "",
        fact(
            svc("coldcard"),
            running("coldcard", "5.5.0", Method::UserEntered),
            fixture_src(OLD),
        ),
    );
    facts.push(model_false());
    let s = setup(OLD, facts);
    let v = match_pair(&s, &p, &coldcard);
    contract(&v);
    assert_eq!(v.result(), Verdict::PossiblyAffected);
    assert_eq!(v.version(), PairVersion::Unknown);
    let device = subject_of(&v, &instance("coldcard"));
    let c = device.combined();
    assert!(c.history_applied() && !c.coverage_applied() && !c.history_covered());
    assert_eq!(c.condition(), Tri::False);
    assert!(device.questions().iter().any(|q| q == HISTORY));
    // CV20e: the device's state unknown, with the statement: not affected
    // through the history exception, resting on the statement alone.
    let mut facts = base_facts(OLD);
    no_reply(&mut facts);
    facts.push(seed());
    let s = setup(OLD, facts);
    let v = match_pair(&s, &p, &coldcard);
    contract(&v);
    assert_eq!(
        (v.result(), v.version(), v.condition()),
        (Verdict::NotAffected, PairVersion::Unknown, Tri::False)
    );
    let device = subject_of(&v, &instance("coldcard"));
    assert!(device.combined().history_covered());
    assert!(!device.combined().coverage_applied());
    let cleared = named(&s, v.cleared_by());
    assert_eq!(cleared.len(), 1);
    assert!(cleared[0].subject == Subject::Setup && is_setting(cleared[0], SEED));
    // CV20f: as CV20e without the statement, the model said not to match:
    // both gates raise on their own, and both questions are asked.
    let mut facts = base_without(OLD, &[SEED]);
    no_reply(&mut facts);
    facts.push(model_false());
    let s = setup(OLD, facts);
    let v = match_pair(&s, &p, &coldcard);
    contract(&v);
    assert_eq!(v.result(), Verdict::PossiblyAffected);
    let device = subject_of(&v, &instance("coldcard"));
    assert!(device.combined().coverage_applied() && device.combined().history_applied());
    let asked_for_device = v
        .answers()
        .iter()
        .find_map(|a| a.question())
        .expect("the device's presence question");
    assert!(device.questions().iter().any(|q| q == asked_for_device));
    assert!(device.questions().iter().any(|q| q == HISTORY));
}

// ------------------------------------------------------------ what a verdict rests on

#[test]
fn clearances_name_what_they_rest_on() {
    let p = judge_b_products();
    let old = setup(OLD, base_facts(OLD));
    // A condition clearance: regtest is not a listed chain, so DNS is not
    // affected on lnd's instance; Lightning Terminal's absence kept the search
    // complete, and lnd's state fact is support, not a witness.
    let v = match_pair(&old, &p, &record(DNS));
    contract(&v);
    assert_eq!(
        (v.result(), v.version(), v.condition()),
        (Verdict::NotAffected, PairVersion::InRange, Tri::False)
    );
    let lnd = subject_of(&v, &instance("lnd"));
    let cleared = named(&old, lnd.cleared_by());
    assert!(
        cleared
            .iter()
            .any(|f| f.subject == Subject::Setup && matches!(f.claim, Claim::Chain(_)))
    );
    assert!(cleared.iter().any(|f| is_absence(f, "lightning-terminal")));
    assert!(!cleared.iter().any(|f| is_running(f, "lnd")));
    assert!(
        named(&old, lnd.support())
            .iter()
            .any(|f| is_running(f, "lnd"))
    );
    // The owner's peers statement clears CVE-2025-62859 on Core's instance,
    // with Core's state fact as support ...
    let peers = owner(
        OLD,
        svc("bitcoin-core"),
        "p2p_inbound_or_outbound_peers",
        SettingValue::Disabled,
    );
    let s = base_with(OLD, vec![peers]);
    let v = match_pair(&s, &p, &record(C62859));
    contract(&v);
    assert_eq!(
        (v.result(), v.version(), v.condition()),
        (Verdict::NotAffected, PairVersion::InRange, Tri::False)
    );
    let core = subject_of(&v, &instance("bitcoin-core"));
    let cleared = named(&s, core.cleared_by());
    assert!(
        cleared
            .iter()
            .any(|f| is_setting(f, "p2p_inbound_or_outbound_peers"))
    );
    assert!(
        named(&s, core.support())
            .iter()
            .any(|f| is_running(f, "bitcoin-core"))
    );
    // ... without it, the pair asks the peers question alone (the optional
    // condition asks nothing) ...
    let no_peers = setup(OLD, base_without(OLD, &["p2p_inbound_or_outbound_peers"]));
    let v = match_pair(&no_peers, &p, &record(C62859));
    contract(&v);
    assert_eq!(
        (v.result(), v.condition()),
        (Verdict::PossiblyAffected, Tri::Unknown)
    );
    assert_eq!(v.questions(), [PEERS.to_string()]);
    // ... and with the record unreadable (C22's case), step 4 raises the
    // condition clearance.
    let damaged = corpus_copy(C62859, |j| j["schema_version"] = json!("1.8.0"));
    let v = match_pair(&s, &p, damaged.parsed().unwrap());
    contract(&v);
    assert_eq!(v.result(), Verdict::PossiblyAffected);
    let core = subject_of(&v, &instance("bitcoin-core"));
    assert!(core.combined().uncertain_applied());
    assert!(v.questions().iter().any(|q| q == UNCERTAIN));
    // A version clearance: Core Lightning's recorded release is past the fix,
    // and its fact is the witness.
    let reg = setup(REGTEST, base_facts(REGTEST));
    let v = match_pair(&reg, &p, &record(CLN));
    let cln = subject_of(&v, &instance("core-lightning"));
    assert!(
        named(&reg, cln.cleared_by())
            .iter()
            .any(|f| is_running(f, "core-lightning"))
    );
    // An affected pair asks nothing and names no witness.
    let v = match_pair(&old, &p, &record(C52911));
    contract(&v);
    assert_eq!(
        (v.result(), v.version(), v.condition()),
        (Verdict::Affected, PairVersion::InRange, Tri::True)
    );
    assert!(v.questions().is_empty() && v.cleared_by().is_empty());
    // Subject evidence stays on each subject: with no interceptor statement the
    // tapd advisory asks on lnd's instance, while tapd and Lightning Terminal,
    // witnessed absent, are each not affected with their own absence.
    let old = setup(OLD, base_without(OLD, &[INTERCEPTOR_KEY]));
    let v = match_pair(&old, &p, &record(TAPD));
    contract(&v);
    let order: Vec<AnswerSubject> = v.subjects().iter().map(|s| s.subject().clone()).collect();
    assert_eq!(
        order,
        vec![
            instance("lnd"),
            AnswerSubject::Product(cid("lightning-terminal")),
            AnswerSubject::Product(cid("tapd")),
        ]
    );
    assert_eq!(v.result(), Verdict::PossiblyAffected);
    assert!(v.cleared_by().is_empty());
    assert_eq!(v.questions(), [INTERCEPTOR.to_string()]);
    for product in ["lightning-terminal", "tapd"] {
        let s = subject_of(&v, &AnswerSubject::Product(cid(product)));
        assert_eq!(s.combined().result(), Verdict::NotAffected);
        assert!(
            named(&old, s.cleared_by())
                .iter()
                .any(|f| is_absence(f, product))
        );
    }
    // With the owner's statement that nothing intercepts, the pair is not
    // affected and names the statement and both absences.
    let s = base_with(
        OLD,
        vec![owner(
            OLD,
            Subject::Setup,
            "option_enabled__htlc_interceptor",
            SettingValue::Disabled,
        )],
    );
    let v = match_pair(&s, &p, &record(TAPD));
    contract(&v);
    assert_eq!(
        (v.result(), v.condition()),
        (Verdict::NotAffected, Tri::False)
    );
    let cleared = named(&s, v.cleared_by());
    assert!(
        cleared
            .iter()
            .any(|f| is_setting(f, "option_enabled__htlc_interceptor"))
    );
    assert!(cleared.iter().any(|f| is_absence(f, "lightning-terminal")));
    assert!(cleared.iter().any(|f| is_absence(f, "tapd")));
}

#[test]
fn verdicts_name_each_record_once_in_id_order() {
    let p = judge_b_products();
    for base in [OLD, REGTEST] {
        let s = setup(base, base_facts(base));
        let mut records = corpus();
        records.reverse();
        let v = verdicts(&s, &p, &records);
        let got: Vec<&str> = v.iter().map(|v| v.advisory().as_str()).collect();
        let mut want = ids();
        want.sort();
        assert_eq!(got, want, "{base}");
        // The pair's version label is R7's (Judge B's 46/46 version labels).
        let labels = base_labels(base);
        for pair in &v {
            contract(pair);
            let rec = record(pair.advisory().as_str());
            assert_eq!(pair.version(), pair_version(&s, &p, &rec), "{base}");
            assert_eq!(
                Some(&pair.version().label().to_string()),
                labels.get(pair.advisory().as_str()),
                "{base} {}",
                pair.advisory().as_str()
            );
        }
    }
    // A corpus copy whose `id` differs is named by its reviewed id, never the
    // file's; an `External` record by its parsed id.
    let old = setup(OLD, base_facts(OLD));
    let copy = corpus_copy(C35202, |j| j["id"] = json!("review-marker"));
    let v = match_pair(&old, &p, copy.parsed().unwrap());
    assert_eq!(v.advisory().as_str(), C35202);
    let ext = external_copy(C35202, |_| {});
    let v = match_pair(&old, &p, ext.parsed().unwrap());
    assert_eq!(v.advisory().as_str(), C35202);
}

// ------------------------------------------------------------ Judge B

/// What Judge B reads of one produced pair.
#[derive(Clone, Debug)]
struct Produced {
    labels: Labels,
    asks: bool,
    names_witnesses: bool,
}

type Key = (String, String);

fn produced(setup: &str, v: &PairVerdict) -> (Key, Produced) {
    (
        (setup.to_string(), v.advisory().as_str().to_string()),
        Produced {
            labels: labels_of(v),
            asks: !v.questions().is_empty(),
            names_witnesses: !v.cleared_by().is_empty(),
        },
    )
}

/// Judge B's produced pairs: every `[[setup]]` table's facts (read without
/// the answer key) through `verdicts` over the reviewed corpus.
fn judge_b_verdicts(doc: &toml::Table) -> Vec<(String, PairVerdict)> {
    let products = judge_b_products();
    let records = corpus();
    let mut out = Vec::new();
    for (id, facts) in judge_b_setups(doc, &products) {
        let s = setup(&id, facts);
        for v in verdicts(&s, &products, &records) {
            out.push((id.clone(), v));
        }
    }
    out
}

fn produced_all(all: &[(String, PairVerdict)]) -> Vec<(Key, Produced)> {
    all.iter().map(|(s, v)| produced(s, v)).collect()
}

/// Judge B, exactly: the expected and produced keys are derived separately and
/// must be equal (no missing, extra or duplicate pair); each pair's result,
/// version and condition labels equal the key's; a possibly-affected pair asks
/// and a not-affected pair names its witnesses. The count of exact pairs.
fn exact(produced: &[(Key, Produced)]) -> Result<usize, Vec<String>> {
    let mut errors = Vec::new();
    let mut want: BTreeMap<Key, Labels> = BTreeMap::new();
    for e in judge_b_expects(&judge_b_doc()) {
        let key = (e.setup, e.advisory);
        if want
            .insert(key.clone(), (e.result, e.version, e.condition))
            .is_some()
        {
            errors.push(format!("the key lists {key:?} twice"));
        }
    }
    let mut got: BTreeMap<&Key, &Produced> = BTreeMap::new();
    for (key, p) in produced {
        if got.insert(key, p).is_some() {
            errors.push(format!("the matcher gave {key:?} twice"));
        }
    }
    for key in want.keys() {
        if !got.contains_key(key) {
            errors.push(format!("no verdict for {key:?}"));
        }
    }
    for key in got.keys() {
        if !want.contains_key(*key) {
            errors.push(format!("a verdict the key does not list: {key:?}"));
        }
    }
    let mut ok = 0;
    for (key, w) in &want {
        let Some(g) = got.get(key) else { continue };
        let mut good = true;
        if g.labels != *w {
            errors.push(format!("{key:?}: got {:?}, the key says {w:?}", g.labels));
            good = false;
        }
        if g.labels.0 == POSSIBLY && !g.asks {
            errors.push(format!("{key:?}: possibly affected but asks nothing"));
            good = false;
        }
        if g.labels.0 == NOT_AFFECTED && !g.names_witnesses {
            errors.push(format!("{key:?}: not affected but names no witness"));
            good = false;
        }
        ok += usize::from(good);
    }
    if errors.is_empty() {
        Ok(ok)
    } else {
        Err(errors)
    }
}

#[test]
fn judge_b_46_of_46_exact() {
    let all = judge_b_verdicts(&judge_b_doc());
    for (_, v) in &all {
        contract(v);
    }
    let n = exact(&produced_all(&all)).unwrap_or_else(|e| panic!("{e:#?}"));
    println!("Judge B exact: {n}/46");
    assert_eq!(n, 46);
}

/// Judge B's alert score, counted as gd-core's `score()` counts it: an alert
/// is any result but not-affected, correct only when it is exactly the key's.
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
    /// gd-core's `Score::line()` format: the two must agree.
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
    /// Alerts that are not exactly the key's: wrong class, or not expected at all.
    fn false_alarms(&self) -> usize {
        self.reported - self.correct
    }
}

/// Scores the produced pairs against the key, for one setup or all of them.
fn score(produced: &[(Key, Produced)], setup: Option<&str>) -> Score {
    let mut s = Score {
        expected_alerts: 0,
        reported: 0,
        correct: 0,
    };
    for e in judge_b_expects(&judge_b_doc()) {
        if setup.is_some_and(|id| id != e.setup) {
            continue;
        }
        let expected = (e.result != NOT_AFFECTED).then_some(e.result.as_str());
        let got = produced
            .iter()
            .find(|((s, a), _)| *s == e.setup && *a == e.advisory)
            .map(|(_, p)| p.labels.0.as_str())
            .filter(|r| *r != NOT_AFFECTED);
        s.expected_alerts += usize::from(expected.is_some());
        s.reported += usize::from(got.is_some());
        s.correct += usize::from(got.is_some() && got == expected);
    }
    s
}

#[test]
fn judge_b_recall_and_false_alarms() {
    let list = produced_all(&judge_b_verdicts(&judge_b_doc()));
    for (id, alerts) in [(OLD, 9), (REGTEST, 4)] {
        let s = score(&list, Some(id));
        println!(
            "Judge B, {id}: {}; false alarms {}",
            s.line(),
            s.false_alarms()
        );
        assert_eq!(
            s,
            Score {
                expected_alerts: alerts,
                reported: alerts,
                correct: alerts
            },
            "{id}"
        );
        assert_eq!(s.false_alarms(), 0, "{id}");
    }
    // The whole key in gd-core's line format: the line gd-core's
    // `the_scoring_has_teeth` pins for its perfect oracle.
    assert_eq!(
        score(&list, None).line(),
        "reported 13, correct 13; precision 100% (13 of 13), recall 100% (13 of 13)"
    );
    // lab-regtest's four alerts are X2's.
    let alerts: BTreeSet<&str> = list
        .iter()
        .filter(|((s, _), p)| s == REGTEST && p.labels.0 != NOT_AFFECTED)
        .map(|((_, a), _)| a.as_str())
        .collect();
    assert_eq!(alerts, BTreeSet::from([XZ, UMBREL, C117346, C117349]));
}

#[test]
fn the_matcher_never_sees_expectations() {
    let doc = judge_b_doc();
    let mut stripped = doc.clone();
    assert!(stripped.remove("expect").is_some());
    let products = judge_b_products();
    let text = |doc: &toml::Table| -> Vec<String> {
        judge_b_setups(doc, &products)
            .iter()
            .map(|(id, facts)| format!("{id} {}", serde_json::to_string(facts).unwrap()))
            .collect()
    };
    assert_eq!(text(&doc), text(&stripped));
    let list = produced_all(&judge_b_verdicts(&stripped));
    assert_eq!(exact(&list), Ok(46));
}

#[test]
fn scorer_negative_controls() {
    let all = judge_b_verdicts(&judge_b_doc());
    let list = produced_all(&all);
    assert_eq!(exact(&list), Ok(46));
    // A wrapper that drops one quiet verdict.
    let dropped: Vec<(Key, Produced)> = list
        .iter()
        .filter(|((s, a), _)| !(s == OLD && a == C46598))
        .cloned()
        .collect();
    assert_eq!(dropped.len(), 45);
    let errors = exact(&dropped).unwrap_err();
    assert!(errors.iter().any(|e| e.contains(C46598)), "{errors:?}");
    // A wrapper that bypasses the production condition reader: every report's
    // required calls read True. Only the labels are under test here.
    let products = judge_b_products();
    let mut bypassed = Vec::new();
    for (id, facts) in judge_b_setups(&judge_b_doc(), &products) {
        let s = setup(&id, facts);
        for r in corpus() {
            let v = match_pair(&s, &products, &r);
            let inputs = Inputs::of(&s, &products, &r);
            let result = v
                .subjects()
                .iter()
                .map(|sv| inputs.fold_subject(&v, sv, Tri::True).result)
                .max()
                .unwrap();
            let condition = inputs.fold_pair(&v, Tri::True).condition;
            bypassed.push((
                (id.clone(), v.advisory().as_str().to_string()),
                Produced {
                    labels: (
                        result.label().to_string(),
                        v.version().label().to_string(),
                        condition.label().to_string(),
                    ),
                    asks: true,
                    names_witnesses: true,
                },
            ));
        }
    }
    let errors = exact(&bypassed).unwrap_err();
    assert!(errors.iter().any(|e| e.contains(C62859)), "{errors:?}");
}

// ------------------------------------------------------------ the test fold

/// The verdict fold, steps 1 to 5 of design section 5.3, copied here and fed
/// only public data: the test-side copy the consistency rule and the negative
/// control use, proven equal to the matcher's on every judged pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Fold {
    result: Verdict,
    condition: Tri,
    /// withheld, uncertain, history, coverage, history-covered.
    flags: [bool; 5],
}

impl Fold {
    fn of(c: &Combined) -> Fold {
        Fold {
            result: c.result(),
            condition: c.condition(),
            flags: [
                c.withheld_applied(),
                c.uncertain_applied(),
                c.history_applied(),
                c.coverage_applied(),
                c.history_covered(),
            ],
        }
    }
}

fn fold(
    version: PairVersion,
    required: Tri,
    withheld: Tri,
    uncertain: bool,
    coverage_open: bool,
    gate: &HistoryGate,
) -> Fold {
    let version_open = matches!(version, PairVersion::InRange | PairVersion::Unknown);
    let withheld_applied = withheld != Tri::False && version_open;
    let condition = required.and(if withheld_applied {
        Tri::Unknown
    } else {
        Tri::True
    });
    let base = if !version_open || condition == Tri::False {
        Verdict::NotAffected
    } else if version == PairVersion::InRange && condition == Tri::True {
        Verdict::Affected
    } else {
        Verdict::PossiblyAffected
    };
    let clears = base == Verdict::NotAffected;
    let cleared = gate.is_cleared();
    let open = gate.is_bound() && !cleared;
    let flags = [
        withheld_applied,
        clears && uncertain,
        clears && open,
        clears && coverage_open && !cleared,
        clears && coverage_open && cleared,
    ];
    let result = if flags[1] || flags[2] || flags[3] {
        Verdict::PossiblyAffected
    } else {
        base
    };
    Fold {
        result,
        condition,
        flags,
    }
}

fn presence_unknown(a: &gd_advisories::EntryAnswer) -> bool {
    matches!(a.outcome(), EntryOutcome::PresenceUnknown(_))
}

/// The fold's inputs that public data gives for one pair.
struct Inputs {
    withheld: Tri,
    uncertain: bool,
    gate: HistoryGate,
}

impl Inputs {
    fn of(s: &Setup, products: &Products, r: &Record) -> Inputs {
        Inputs {
            withheld: withheld(r),
            uncertain: r.__test_only_uncertain(products),
            gate: history_gate(s, r),
        }
    }
    fn fold_subject(&self, v: &PairVerdict, sv: &SubjectVerdict, required: Tri) -> Fold {
        let open = v
            .answers()
            .iter()
            .any(|a| a.subject() == sv.subject() && presence_unknown(a));
        fold(
            sv.version(),
            required,
            self.withheld,
            self.uncertain,
            open,
            &self.gate,
        )
    }
    /// Section 5.3's setup-wide fold: every answer, the setup-wide report.
    fn fold_pair(&self, v: &PairVerdict, required: Tri) -> Fold {
        let open = v.answers().iter().any(presence_unknown);
        fold(
            v.version(),
            required,
            self.withheld,
            self.uncertain,
            open,
            &self.gate,
        )
    }
}

// ------------------------------------------------------------ the judged setups

/// A setup the verdict judges run on: a base, one of R7's variants or a
/// condition variant form, its facts in canonical order (indices are
/// `FactRef` indices).
struct Judged {
    name: String,
    id: &'static str,
    facts: Vec<Fact>,
    products: Products,
    records: Vec<Record>,
}

impl Judged {
    fn setup(&self) -> Setup {
        setup(self.id, self.facts.clone())
    }
    fn with(&self, facts: Vec<Fact>) -> Setup {
        setup(self.id, facts)
    }
}

/// Condition variants that are R7's variants under another name (CV6 is A,
/// CV18 is H, G2 and G3, CVM is M, CVM2 is M2): judged once, as R7's.
const SAME_AS_R7: [&str; 4] = ["CV6", "CV18", "CVM", "CVM2"];

/// The setups whose consulted facts disagree, each with a pin table: K3, K3b
/// and K6 at the version level (R7), CV15c here.
const DISAGREEING: [&str; 4] = ["K3", "K3b", "K6", "CV15c"];

fn short(name: &str) -> &str {
    name.split(' ').next().unwrap()
}

/// Both bases, R7's variants (G2b and LB included) and the condition variants.
fn judged() -> Vec<Judged> {
    let products = judge_b_products();
    let mut out: Vec<Judged> = [OLD, REGTEST]
        .into_iter()
        .map(|id| Judged {
            name: id.to_string(),
            id,
            facts: setup(id, base_facts(id)).facts().to_vec(),
            products: products.clone(),
            records: corpus(),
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
    for v in condition_variants() {
        if SAME_AS_R7.contains(&v.short()) {
            continue;
        }
        out.push(Judged {
            name: v.title(),
            id: v.base,
            facts: v.setup().facts().to_vec(),
            records: v.records(),
            products: v.products,
        });
    }
    out
}

fn id_of(r: &Record) -> &str {
    r.reviewed_id().unwrap_or_else(|| r.advisory().id.as_str())
}

/// Runs `check` over the judged setups on four threads; the failures, in order.
fn in_parallel(judged: &[Judged], check: impl Fn(&Judged) -> Vec<String> + Sync) -> Vec<String> {
    let check = &check;
    let chunk = judged.len().div_ceil(4).max(1);
    std::thread::scope(|scope| {
        let handles: Vec<_> = judged
            .chunks(chunk)
            .map(|part| scope.spawn(move || part.iter().flat_map(check).collect::<Vec<String>>()))
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    })
}

fn indices(list: &[DecidingFact]) -> BTreeSet<usize> {
    list.iter().map(|d| d.fact().index() as usize).collect()
}

// ------------------------------------------------------------ the inventory rule

/// Runs `f`; the panic's message, if it panicked.
fn panics_with(f: impl FnOnce()) -> Option<String> {
    let e = catch_unwind(AssertUnwindSafe(f)).err()?;
    Some(
        e.downcast_ref::<String>()
            .cloned()
            .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_string()))
            .unwrap_or_default(),
    )
}

#[test]
fn setup_rows_follow_the_inventory() {
    let add =
        |base: &'static str, catalog: &'static str, decls: Option<Vec<(&'static str, RowDecl)>>| {
            panics_with(move || {
                let before = base_facts(base);
                let mut facts = before.clone();
                let source = if base == OLD {
                    fixture_src(OLD)
                } else {
                    hand_src(REGTEST)
                };
                add_running(
                    &mut facts,
                    base,
                    catalog,
                    "b",
                    "1.0.0",
                    source,
                    Method::UserEntered,
                );
                follow_inventory("X-test", base, &before, &mut facts, decls.as_deref());
            })
        };
    let both = |i: RowDecl, s: RowDecl| Some(vec![(INTERCEPTOR_KEY, i), (SEED_KEY, s)]);
    // A synthetic variant adding an lnd instance with the interceptor row restated.
    let m = add(OLD, "lnd", both(RowDecl::Restate, RowDecl::Restate)).expect("it panics");
    assert!(m.contains("X-test") && m.contains(INTERCEPTOR_KEY), "{m}");
    assert_eq!(
        add(OLD, "lnd", both(RowDecl::Set("unknown"), RowDecl::Restate)),
        None
    );
    assert_eq!(
        add(
            OLD,
            "bitcoin-core",
            both(RowDecl::Restate, RowDecl::Restate)
        ),
        None
    );
    // A recorded variant adding any instance with either row restated.
    for decls in [
        both(RowDecl::Restate, RowDecl::Set("unknown")),
        both(RowDecl::Set("unknown"), RowDecl::Restate),
    ] {
        let m = add(REGTEST, "bitcoin-core", decls).expect("it panics");
        assert!(m.contains("X-test"), "{m}");
    }
    assert_eq!(
        add(
            REGTEST,
            "bitcoin-core",
            both(RowDecl::Set("unknown"), RowDecl::Set("unknown"))
        ),
        None
    );
    // A missing declaration names the variant, and a missing row names the row.
    let m = add(OLD, "bitcoin-core", None).expect("it panics");
    assert!(m.contains("X-test"), "{m}");
    let m = add(
        OLD,
        "bitcoin-core",
        Some(vec![(SEED_KEY, RowDecl::Restate)]),
    )
    .expect("it panics");
    assert!(m.contains("X-test") && m.contains(INTERCEPTOR_KEY), "{m}");
    // The declaration table equals the variants that add instances, computed
    // from their deltas.
    let mut adding: BTreeSet<&str> = BTreeSet::new();
    for v in variants() {
        if !added_instances(&base_setup_facts(v.base), &v.facts).is_empty() {
            adding.insert(short(v.name));
        }
    }
    for v in condition_variants() {
        if !SAME_AS_R7.contains(&v.short())
            && !added_instances(&base_facts(v.base), &v.facts).is_empty()
        {
            adding.insert(v.short());
        }
    }
    let table: BTreeSet<&str> = SETUP_ROWS_FOLLOW_THE_INVENTORY
        .iter()
        .map(|(n, ..)| *n)
        .collect();
    assert_eq!(adding, table);
}

// ------------------------------------------------------------ condition variants

/// Where the setup-wide fold and the subjects may differ, each with its reason
/// (design section 5.3's consistency rule).
const CONSISTENCY_EXCEPTIONS: [(&str, &str); 4] = [
    (
        "CV8",
        "two instances of one product: the setup-wide report folds both",
    ),
    (
        "CV19",
        "two instances of one product: the setup-wide report folds both",
    ),
    (
        "I",
        "two instances of one product: the setup-wide report folds both",
    ),
    (
        "CV17",
        "no bound chain fact for the subject while the setup-wide label is likewise unknown: listed for safety",
    ),
];

#[test]
fn condition_variants_pin_their_verdicts() {
    let all = condition_variants();
    let names: BTreeSet<&str> = all.iter().map(CondVariant::short).collect();
    assert_eq!(names.len(), CONDITION_VARIANTS);
    let mut failures = Vec::new();
    for v in &all {
        failures.extend(check_pins(v));
        for pair in v.verdicts() {
            contract(&pair);
        }
    }
    println!(
        "Condition variants pinned: {} ({} setups)",
        names.len(),
        all.len()
    );
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn the_test_fold_equals_the_matcher() {
    let judged = judged();
    let failures = in_parallel(&judged, |j| {
        let mut out = Vec::new();
        let s = j.setup();
        for r in &j.records {
            let v = match_pair(&s, &j.products, r);
            let inputs = Inputs::of(&s, &j.products, r);
            for sv in v.subjects() {
                let f = inputs.fold_subject(&v, sv, sv.conditions().required());
                if f != Fold::of(sv.combined()) {
                    out.push(format!(
                        "{} x {} {:?}: the copy {f:?}, the matcher {:?}",
                        j.name,
                        id_of(r),
                        sv.subject(),
                        Fold::of(sv.combined())
                    ));
                }
            }
            if inputs.fold_pair(&v, v.conditions().required()).condition != v.condition() {
                out.push(format!("{} x {}: the setup-wide label", j.name, id_of(r)));
            }
        }
        out
    });
    println!(
        "The test fold equals the matcher on {} setups",
        judged.len()
    );
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn the_setup_wide_fold_agrees_with_the_subjects() {
    let judged = judged();
    let failures = in_parallel(&judged, |j| {
        let mut out = Vec::new();
        if CONSISTENCY_EXCEPTIONS
            .iter()
            .any(|(name, _)| *name == short(&j.name))
        {
            return out;
        }
        let s = j.setup();
        for r in &j.records {
            let v = match_pair(&s, &j.products, r);
            let f = Inputs::of(&s, &j.products, r).fold_pair(&v, v.conditions().required());
            if f.result != v.result() {
                out.push(format!(
                    "{} x {}: the setup-wide fold says {}, the subjects {}",
                    j.name,
                    id_of(r),
                    f.result.label(),
                    v.result().label()
                ));
            }
        }
        out
    });
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn every_disagreeing_setup_has_pins() {
    let found: BTreeSet<String> = judged()
        .iter()
        .filter(|j| has_disagreement(&j.setup()))
        .map(|j| short(&j.name).to_string())
        .collect();
    let pinned: BTreeSet<String> = DISAGREEING.iter().map(|s| s.to_string()).collect();
    assert_eq!(found, pinned);
    // CV15c's pin table: tapd's own "on" fact and the owner's "off" statement
    // disagree. Without tapd's fact the statement is alone and honest; without
    // the statement tapd's fact still flags.
    let v = condition_variants()
        .into_iter()
        .find(|v| v.short() == "CV15c")
        .unwrap();
    let facts = v.setup().facts().to_vec();
    let at = |subject: Subject| {
        facts
            .iter()
            .position(|f| f.subject == subject && is_setting(f, INTERCEPTOR_KEY))
            .unwrap()
    };
    let tapd = record(TAPD);
    let result = |facts: Vec<Fact>| match_pair(&setup(OLD, facts), &v.products, &tapd).result();
    assert_eq!(result(facts.clone()), Verdict::Affected);
    for (i, want) in [
        (at(svc("tapd")), Verdict::NotAffected),
        (at(Subject::Setup), Verdict::Affected),
    ] {
        let options = blurs(&facts, i);
        assert_eq!(options.len(), 2, "a blur and a drop");
        for blur in options {
            assert_eq!(result(apply(&facts, i, &blur)), want);
        }
    }
}

// ------------------------------------------------------------ what a verdict rests on, judged

#[test]
fn pair_cleared_by_contract() {
    let judged = judged();
    let mut pairs = 0;
    for j in &judged {
        let s = j.setup();
        for r in &j.records {
            contract(&match_pair(&s, &j.products, r));
            pairs += 1;
        }
    }
    println!("The verdict contract holds on {pairs} pairs");
    // Variant I: one Core fixed, one affected. The pair is affected and names
    // no witness; the fixed instance is not affected and names its own.
    let i = by_name(&variants(), "I").clone();
    let s = i.setup();
    let v = match_pair(&s, &i.products, &record(C52911));
    assert_eq!(v.result(), Verdict::Affected);
    assert!(v.cleared_by().is_empty());
    let fixed = subject_of(&v, &instance("bitcoin-core"));
    assert_eq!(fixed.combined().result(), Verdict::NotAffected);
    assert!(!fixed.cleared_by().is_empty());
}

#[test]
fn every_clearance_needs_its_facts() {
    let judged = judged();
    let failures = in_parallel(&judged, |j| {
        let mut out = Vec::new();
        let s = j.setup();
        for r in &j.records {
            let v = match_pair(&s, &j.products, r);
            if v.result() != Verdict::NotAffected {
                continue;
            }
            let named: Vec<usize> = indices(v.cleared_by()).into_iter().collect();
            let after = match_pair(&j.with(apply_drop(s.facts(), &named)), &j.products, r);
            if after.result() == Verdict::NotAffected {
                out.push(format!(
                    "{}: {} stays not affected without its witnesses",
                    j.name,
                    id_of(r)
                ));
            }
        }
        out
    });
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Every fact in `lost` loses its value at once (one with no unknown form, a
/// platform id, is dropped).
fn lose_all(facts: &[Fact], lost: &BTreeSet<usize>) -> Vec<Fact> {
    let mut out = facts.to_vec();
    let mut drops = Vec::new();
    for &i in lost {
        match lose_witness(facts, i) {
            Blur::Replace(f) => out[i] = f,
            Blur::Drop => drops.push(i),
        }
    }
    for i in drops.into_iter().rev() {
        out.remove(i);
    }
    out
}

#[test]
fn every_verdict_clearance_rests_on_a_clearing_value() {
    let judged = judged();
    let failures = in_parallel(&judged, |j| {
        let mut out = Vec::new();
        let s = j.setup();
        for r in &j.records {
            let v = match_pair(&s, &j.products, r);
            if v.result() != Verdict::NotAffected {
                continue;
            }
            let after = match_pair(
                &j.with(lose_all(s.facts(), &indices(v.cleared_by()))),
                &j.products,
                r,
            );
            if after.result() == Verdict::NotAffected {
                out.push(format!(
                    "{}: {} stays not affected with its witnesses' values lost",
                    j.name,
                    id_of(r)
                ));
            }
        }
        out
    });
    assert!(failures.is_empty(), "{failures:#?}");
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

#[test]
fn every_verdict_clearance_is_sufficient() {
    let judged = judged();
    let failures = in_parallel(&judged, |j| {
        let mut out = Vec::new();
        if DISAGREEING.contains(&short(&j.name)) {
            return out;
        }
        let s = j.setup();
        for r in &j.records {
            let v = match_pair(&s, &j.products, r);
            if v.result() != Verdict::NotAffected {
                continue;
            }
            let mut kept = indices(v.cleared_by());
            kept.extend(indices(v.support()));
            let after = match_pair(&j.with(blur_except(s.facts(), &kept)), &j.products, r);
            if after.result() != Verdict::NotAffected {
                out.push(format!(
                    "{}: {} needs an unlisted fact (-> {})",
                    j.name,
                    id_of(r),
                    after.result().label()
                ));
            }
        }
        out
    });
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn coverage_witnesses_are_listed() {
    let g2b = by_name(&variants(), "G2b").clone();
    let s = g2b.setup();
    let dns = record(DNS);
    let v = match_pair(&s, &g2b.products, &dns);
    contract(&v);
    assert_eq!(v.result(), Verdict::NotAffected);
    let cleared = named(&s, v.cleared_by());
    let absent = |f: &Fact, name: &str, catalog: &str| {
        on_instance(f, catalog, name)
            && matches!(
                &f.claim,
                Claim::Service {
                    state: Observed::Seen(ServiceState::NotFound(_)),
                    ..
                }
            )
    };
    assert!(cleared.iter().any(|f| absent(f, "", "lnd")));
    assert!(cleared.iter().any(|f| absent(f, "b", "lightning-terminal")));
    let mut kept = indices(v.cleared_by());
    kept.extend(indices(v.support()));
    let after = match_pair(
        &setup(OLD, blur_except(s.facts(), &kept)),
        &g2b.products,
        &dns,
    );
    assert_eq!(after.result(), Verdict::NotAffected);
}

#[test]
fn witness_names_the_exact_fact() {
    let p = judge_b_products();
    let s = setup(OLD, base_facts(OLD));
    let rec = record(C62859);
    let v = match_pair(&s, &p, &rec);
    assert_eq!(v.result(), Verdict::NotAffected);
    let facts = s.facts().to_vec();
    let peers = facts
        .iter()
        .position(|f| is_setting(f, "p2p_inbound_or_outbound_peers"))
        .unwrap();
    let templates = facts
        .iter()
        .position(|f| is_setting(f, "node_builds_block_templates"))
        .unwrap();
    assert!(indices(v.cleared_by()).contains(&peers));
    // Same subject, claim kind, sensor and time: only the `FactRef` tells
    // them apart.
    let (a, b) = (&facts[peers], &facts[templates]);
    assert_eq!(
        (&a.subject, a.claim.kind(), a.source.sensor, a.observed_at),
        (&b.subject, b.claim.kind(), b.source.sensor, b.observed_at)
    );
    let blur = lose_witness(&facts, peers);
    assert!(matches!(blur, Blur::Replace(_)));
    let after = setup(OLD, apply(&facts, peers, &blur));
    let kept = after
        .facts()
        .iter()
        .find(|f| is_setting(f, "node_builds_block_templates"))
        .unwrap();
    assert_eq!(
        serde_json::to_string(kept).unwrap(),
        serde_json::to_string(b).unwrap()
    );
    assert_eq!(
        match_pair(&after, &p, &rec).result(),
        Verdict::PossiblyAffected
    );
}

// ------------------------------------------------------------ losing sight

#[test]
fn verdict_unknown_never_moves_toward_not_affected() {
    let judged = judged();
    let failures = in_parallel(&judged, |j| {
        let mut out = Vec::new();
        if DISAGREEING.contains(&short(&j.name)) {
            return out;
        }
        let s = j.setup();
        let open: Vec<&Record> = j
            .records
            .iter()
            .filter(|r| match_pair(&s, &j.products, r).result() != Verdict::NotAffected)
            .collect();
        for (op, facts) in losses(&j.facts) {
            let after = j.with(facts);
            for r in &open {
                if match_pair(&after, &j.products, r).result() == Verdict::NotAffected {
                    out.push(format!("{}: {op} cleared {}", j.name, id_of(r)));
                }
            }
        }
        out
    });
    assert!(failures.is_empty(), "{failures:#?}");
}

fn verdict_random_run(seed: Option<u64>) {
    let judged: Vec<Judged> = judged()
        .into_iter()
        .filter(|j| !DISAGREEING.contains(&short(&j.name)))
        .collect();
    let open: Vec<Vec<Record>> = judged
        .iter()
        .map(|j| {
            let s = j.setup();
            j.records
                .iter()
                .filter(|r| match_pair(&s, &j.products, r).result() != Verdict::NotAffected)
                .cloned()
                .collect()
        })
        .collect();
    let mut cfg = random_config();
    if let Some(s) = seed {
        cfg.rng_seed = proptest::test_runner::RngSeed::Fixed(s);
    }
    let changed = std::cell::Cell::new(0_usize);
    let cases = std::cell::RefCell::new(BTreeSet::new());
    let mut runner = proptest::test_runner::TestRunner::new(cfg);
    let strategy = (
        0..judged.len(),
        proptest::collection::vec((0..64_usize, 0..4_usize), 1..12),
    );
    let result = runner.run(&strategy, |(which, picks)| {
        let j = &judged[which];
        let after = j.with(random_loss(&j.facts, &picks));
        cases.borrow_mut().insert(format!("{which}:{picks:?}"));
        let before = j.setup();
        let mut moved = false;
        for r in &open[which] {
            let was = match_pair(&before, &j.products, r).result();
            let now = match_pair(&after, &j.products, r).result();
            moved |= was != now;
            prop_assert!(
                now != Verdict::NotAffected,
                "{}: {} {} -> not-affected",
                j.name,
                id_of(r),
                was.label()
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
        "verdicts changed in {} cases",
        changed.get()
    );
}

#[test]
fn verdict_unknown_never_moves_toward_not_affected_random() {
    verdict_random_run(None);
    if let Some(seed) = std::env::var("GD_PROPTEST_SEED")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        verdict_random_run(Some(seed));
    }
}

// ------------------------------------------------------------ subjects and records

#[test]
fn entry_subjects_take_no_conditions() {
    let p = judge_b_products();
    let mut j = corpus_json(DNS);
    j["id"] = json!("x_test-dns-unmapped");
    j["affected"][0]["package"] =
        json!({"ecosystem": "GIT", "name": "https://example.invalid/guard-dog/no-such-product"});
    let rec = Record::__test_only_parse_as_new_corpus_record(
        j.to_string().as_bytes(),
        NewRecord::default(),
    )
    .unwrap();
    let s = setup(OLD, base_facts(OLD));
    let v = match_pair(&s, &p, &rec);
    contract(&v);
    assert_eq!(v.answers().len(), 1);
    assert_eq!(v.answers()[0].subject(), &AnswerSubject::Entry);
    assert!(matches!(
        v.answers()[0].outcome(),
        EntryOutcome::PackageUnmapped
    ));
    // The setup-wide chain call is False on the setup's regtest chain ...
    let chain = |calls: &[gd_advisories::ConditionCall]| {
        calls
            .iter()
            .find(|c| c.name() == ConditionName::Chain)
            .unwrap()
            .value()
    };
    assert_eq!(chain(v.conditions().calls()), Tri::False);
    // ... but no condition fact is bound to an `Entry` subject.
    let entry = subject_of(&v, &AnswerSubject::Entry);
    assert_eq!(chain(entry.conditions().calls()), Tri::Unknown);
    assert!(
        entry
            .conditions()
            .calls()
            .iter()
            .all(|c| c.value() != Tri::False)
    );
    assert_eq!(v.result(), Verdict::PossiblyAffected);
    // The setup-wide label reads the chain (deliberately: this is not a Judge
    // B variant, and the result comes from the subjects).
    assert_eq!(v.condition(), Tri::False);
}

#[test]
fn external_records_use_no_curation() {
    let p = judge_b_products();
    let s = setup(OLD, base_facts(OLD));
    for id in ALL_IDS {
        let ext = external_copy(id, |_| {});
        let rec = ext.parsed().unwrap();
        let report = evaluate_conditions(&s, &p, rec, ConditionScope::Setup);
        assert!(report.calls().is_empty(), "{id}");
        assert_eq!(report.required(), Tri::True, "{id}");
        assert_eq!(withheld(rec), Tri::False, "{id}");
        let v = match_pair(&s, &p, rec);
        contract(&v);
        assert!(
            v.subjects()
                .iter()
                .all(|sv| sv.conditions().calls().is_empty()),
            "{id}"
        );
    }
}
