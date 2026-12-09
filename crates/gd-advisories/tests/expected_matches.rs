//! Phase 2.1, PR M8a: the verdict (design M8a, sections 5.3 and 5.4): the
//! reviewed history and withheld lists, the history gate, and what each
//! verdict rests on, on Judge B's two setups and on small hand-built ones.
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

use std::collections::BTreeSet;

use common::*;
use gd_advisories::{
    AnswerSubject, ConditionName, ConditionScope, DecidingFact, HISTORY_BOUND, Intake, NewRecord,
    PairVerdict, PairVersion, Record, Setup, SubjectVerdict, Tri, Verdict, WITHHELD_BY_VENDOR,
    condition_setting, evaluate_conditions, history_gate, match_pair, pair_version, setting_key,
    verdicts, withheld,
};
use gd_core::{
    Claim, Fact, Method, Observed, SensorId, ServiceState, SettingId, SettingValue,
    Source as FactSource, Subject, UnknownReason as FactUnknown,
};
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

/// A Judge B base's facts plus `extra`.
fn base_with(base: &str, extra: Vec<Fact>) -> Setup {
    let mut facts = base_facts(base);
    facts.extend(extra);
    setup(base, facts)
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
    let v = match_pair(&setup(OLD, base_facts(OLD)), &p, &optional);
    contract(&v);
    assert_eq!(v.result(), Verdict::PossiblyAffected);
    assert!(v.subjects()[0].combined().history_applied());
    // CV20: no statement, so the device's absence no longer clears.
    let s = setup(OLD, base_facts(OLD));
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
    let mut facts = base_facts(OLD);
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
    let mut facts = base_facts(OLD);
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
    let v = match_pair(&old, &p, &record(C62859));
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
