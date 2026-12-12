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
    HISTORY_BOUND, HistoryGate, Intake, NewRecord, PairVerdict, PairVersion, PresenceGap,
    ProductKind, Products, Record, Setup, SubjectVerdict, Tri, Verdict, WITHHELD_BY_VENDOR,
    condition_setting, evaluate_conditions, history_gate, match_pair, pair_version, setting_key,
    verdicts, withheld,
};
use gd_core::{
    Backend, Chain, Claim, Fact, Method, Observed, RunsAs, SensorId, ServiceState, SettingId,
    SettingValue, Source as FactSource, Subject, UnknownReason as FactUnknown,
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
        if !labels_agree((&g.labels.0, &g.labels.1, &g.labels.2), (&w.0, &w.1, &w.2)) {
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

/// Judge B's rule for one pair: the produced result, version and condition
/// labels are the key's, all three.
fn labels_agree(got: (&str, &str, &str), want: (&str, &str, &str)) -> bool {
    got == want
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
/// Each key pair is scored as gd-core scores it; on top, every produced alert
/// the key does not list, or a second alert for one pair, is reported and
/// never correct (Astra L3 r1: the list may hold what the key does not).
fn score(produced: &[(Key, Produced)], setup: Option<&str>) -> Score {
    let mut s = Score {
        expected_alerts: 0,
        reported: 0,
        correct: 0,
    };
    let in_scope = |id: &str| setup.is_none_or(|x| x == id);
    let mut keyed: BTreeSet<Key> = BTreeSet::new();
    for e in judge_b_expects(&judge_b_doc()) {
        if !in_scope(&e.setup) {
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
        keyed.insert((e.setup, e.advisory));
    }
    let mut seen: BTreeSet<&Key> = BTreeSet::new();
    for (key, p) in produced {
        let first = seen.insert(key);
        if in_scope(&key.0) && p.labels.0 != NOT_AFFECTED && !(first && keyed.contains(key)) {
            s.reported += 1;
        }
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
    // An alert the key does not list, or a second alert for one pair, is a
    // false alarm in the score too, not only in the exact judge (Astra L3 r1).
    let alert = |advisory: &str| {
        (
            (OLD.to_string(), advisory.to_string()),
            Produced {
                labels: (AFFECTED.into(), IN.into(), MET.into()),
                asks: false,
                names_witnesses: false,
            },
        )
    };
    for extra in [alert("x_test-unlisted"), alert(C52911)] {
        let mut more = list.clone();
        more.push(extra);
        let s = score(&more, Some(OLD));
        assert_eq!((s.correct, s.false_alarms()), (9, 1));
    }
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

/// A setup the verdict judges run on, with its own catalog and its facts in
/// canonical order (indices are `FactRef` indices).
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

/// The two Judge B bases and the two live labs. The shared port is already
/// a condition variant (CV16b), so each judge sees that setup once.
fn bases() -> impl Iterator<Item = (&'static str, Setup, Products)> {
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

/// All four bases, R7's variants (G2b and LB included) and the condition variants.
fn judged() -> Vec<Judged> {
    let mut out: Vec<Judged> = bases()
        .map(|(id, s, products)| Judged {
            name: id.to_string(),
            id,
            facts: s.facts().to_vec(),
            products,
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
            id: v.id,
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

// ------------------------------------------------------------ the judges' rules

// Each verdict judge's rule for one case, over the result before, the result
// after the case's operation and the result it pins (if any). The judges call
// these, and `verdict_judges_pass_the_reference` runs the same functions on
// hand-written outcomes, so a rule that drifts fails there by name.

/// Monotonicity: a lost fact never makes an affected or possibly-affected pair
/// not affected.
fn monotonic(before: &str, after: &str, _pin: Option<&str>) -> bool {
    !(matches!(before, AFFECTED | POSSIBLY) && after == NOT_AFFECTED)
}

/// Necessity and the witness judge: a not-affected pair rests on what the
/// operation took away, so it must not stay not affected.
fn needs_its_facts(before: &str, after: &str, _pin: Option<&str>) -> bool {
    !(before == NOT_AFFECTED && after == NOT_AFFECTED)
}

/// Sufficiency: a not-affected pair survives losing everything it does not name.
fn is_sufficient(before: &str, after: &str, _pin: Option<&str>) -> bool {
    before != NOT_AFFECTED || after == NOT_AFFECTED
}

/// Judge B, the variants' pins and CV15c's table: the result is the one pinned.
fn pinned(_before: &str, after: &str, pin: Option<&str>) -> bool {
    pin == Some(after)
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

/// A `[[setup.fact]]` row's `service` or `subject` of the wrong type is
/// refused, never read as absent: lab-old-synthetic's peers row with its
/// service as a list would otherwise speak for the whole setup (Astra L4 r1).
#[test]
fn setup_rows_refuse_a_malformed_service() {
    let doc = judge_b_doc();
    let row = |edit: &dyn Fn(&mut toml::Table)| {
        let mut r = setup_table(&doc, OLD)["fact"].as_array().unwrap()[0]
            .as_table()
            .unwrap()
            .clone();
        edit(&mut r);
        r
    };
    let p = judge_b_products();
    let as_written = setup_row_fact(&row(&|_| {}), &p, fixture_src(OLD));
    assert_eq!(as_written.subject, svc("bitcoin-core"));
    for edit in [
        &(|r: &mut toml::Table| {
            r.insert(
                "service".into(),
                toml::Value::Array(vec!["bitcoin-core".into()]),
            );
        }) as &dyn Fn(&mut toml::Table),
        &|r: &mut toml::Table| {
            r.insert("subject".into(), toml::Value::Integer(7));
        },
    ] {
        let r = row(edit);
        assert!(
            panics_with(|| {
                setup_row_fact(&r, &p, fixture_src(OLD));
            })
            .is_some()
        );
    }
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
    assert_eq!(names.len(), 40);
    assert_eq!(all.len(), 43);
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
    // The checker sees every record's pair: one dropped, unpinned or pinned,
    // or one given twice, is reported (Astra L3 r1).
    let cv3 = all.iter().find(|v| v.short() == "CV3").unwrap();
    let produced = cv3.verdicts();
    let unpinned = produced
        .iter()
        .position(|p| !cv3.pins.iter().any(|x| x.advisory == p.advisory().as_str()))
        .unwrap();
    for broken in [
        [&produced[..unpinned], &produced[unpinned + 1..]].concat(),
        [&produced[..], &produced[unpinned..=unpinned]].concat(),
    ] {
        assert!(!check_pins_on(cv3, &broken).is_empty());
    }
}

/// Silence on an identified service keeps its instance. An unidentified
/// shared endpoint leaves only a product answer for LND.
#[test]
fn live_condition_variants() {
    let all = condition_variants();
    for (name, id) in [
        ("CV16 ls-old-lnd-silent", LS_OLD),
        ("CV16b ls-old-shared-port", LS_SHARED),
    ] {
        let v = all
            .iter()
            .find(|v| v.name == name)
            .unwrap_or_else(|| panic!("missing {name}"));
        assert_eq!(v.base, LS_OLD);
        check_live_observations(id, &v.setup(), &v.products, id == LS_OLD);
        let mut pinned = LND_ALL.to_vec();
        if id == LS_SHARED {
            pinned.push(ALBY);
        }
        assert_eq!(v.pins.len(), pinned.len());
        for advisory in pinned {
            assert!(
                v.pins
                    .iter()
                    .any(|p| p.advisory == advisory && p.result == POSSIBLY),
                "{name} x {advisory}: missing pin"
            );
        }
    }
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
    let tabled: BTreeSet<String> = DISAGREEING.iter().map(|s| s.to_string()).collect();
    assert_eq!(found, tabled);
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
            assert!(pinned(
                "",
                result(apply(&facts, i, &blur)).label(),
                Some(want.label())
            ));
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
            if !needs_its_facts(NOT_AFFECTED, after.result().label(), None) {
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
            if !needs_its_facts(NOT_AFFECTED, after.result().label(), None) {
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
            if !is_sufficient(NOT_AFFECTED, after.result().label(), None) {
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

    // Check the actual observations, independently of the matcher's presence
    // calculation. Even an open tapd pair has two cleared product subjects.
    for (id, s, products) in live_shaped() {
        for pair in verdicts(&s, &products, &corpus()) {
            let mut witnesses = BTreeSet::new();
            for subject in pair.subjects() {
                if subject.combined().result() != Verdict::NotAffected {
                    continue;
                }
                let at = format!(
                    "{id} x {} {}",
                    pair.advisory().as_str(),
                    subject_label(subject.subject())
                );
                let facts = named(&s, subject.cleared_by());
                let absent = |name| facts.iter().any(|f| is_absence(f, name));
                let product = match subject.subject() {
                    AnswerSubject::Instance(i) => {
                        let name = i.catalog.as_str();
                        assert!(
                            facts.iter().any(|f| is_running(f, name)),
                            "{at}: missing version witness"
                        );
                        name
                    }
                    AnswerSubject::Product(p) => {
                        assert!(absent(p.as_str()), "{at}: missing absence");
                        p.as_str()
                    }
                    _ => panic!("{at}: unexpected live clearance"),
                };
                // Lightning Terminal bundles both. Either search needs its absence.
                let bundled = matches!(product, "lnd" | "tapd");
                if bundled {
                    assert!(
                        absent("lightning-terminal"),
                        "{at}: missing bundler absence"
                    );
                }
                assert_eq!(facts.len(), 1 + usize::from(bundled), "{at}: extra witness");
                witnesses.extend(subject.cleared_by().iter().map(DecidingFact::fact));
            }
            if pair.result() == Verdict::NotAffected {
                assert!(
                    pair.cleared_by()
                        .iter()
                        .map(DecidingFact::fact)
                        .eq(witnesses),
                    "{id} x {}: pair should list the union of subject witnesses once",
                    pair.advisory().as_str()
                );
            }
            // A Product has no bound instance (section 2.2). Each absence
            // clears its own product by version. The pair needs both.
            if pair.advisory().as_str() == FEDIMINT {
                let facts = named(&s, pair.cleared_by());
                for name in ["fedimintd", "gatewayd"] {
                    assert!(
                        facts.iter().any(|f| is_absence(f, name)),
                        "{id} x {FEDIMINT}: missing {name} absence"
                    );
                }
            }
        }
    }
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
        let open: Vec<(&Record, Verdict)> = j
            .records
            .iter()
            .map(|r| (r, match_pair(&s, &j.products, r).result()))
            .filter(|(_, was)| *was != Verdict::NotAffected)
            .collect();
        for (op, facts) in losses(&j.facts) {
            let after = j.with(facts);
            for (r, was) in &open {
                let now = match_pair(&after, &j.products, r).result();
                if !monotonic(was.label(), now.label(), None) {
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
        cases.borrow_mut().insert((j.name.as_str(), picks));
        let before = j.setup();
        let mut moved = false;
        for r in &open[which] {
            let was = match_pair(&before, &j.products, r).result();
            let now = match_pair(&after, &j.products, r).result();
            moved |= was != now;
            prop_assert!(
                monotonic(was.label(), now.label(), None),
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
    if seed.is_none() {
        for name in [LS_REGTEST, LS_OLD, "CV16", "CV16b"] {
            assert!(
                cases
                    .borrow()
                    .iter()
                    .any(|(sampled, _)| short(sampled) == name),
                "{name}: the fixed seed missed this live-shaped setup"
            );
        }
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

// ------------------------------------------------------------ missing curation never clears

/// What a copy form must do beyond never clearing a pair the original did not
/// (design M8a, section 5.4, per edited field).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    /// Every pair's result and labels equal the original's (an optional item
    /// stays optional, as an `Unreadable` call).
    Equal,
    /// Record uncertainty (Revision 17's reading of copies (a) and (c)): every
    /// not-affected pair becomes possibly affected; every other pair keeps its
    /// result and condition label, and its version label is unknown exactly
    /// when every original answer cleared.
    Converted,
    /// Record uncertainty: every not-affected pair becomes possibly affected.
    Uncertain,
    /// The conditions are one required `Unreadable` call (copy (d), and as (d)
    /// copy (f)'s three whole-list forms and copy (g)'s `[]`): a pair cleared
    /// by its version stays not affected, a pair cleared by a condition and
    /// every affected pair become possibly affected (the latter with condition
    /// `unknown`).
    Nested,
    /// A required item becomes a required `Unreadable` call, which is never
    /// True (copy (f)'s and (h)'s per-item forms on a required item, copy
    /// (g)'s third form): every affected pair becomes possibly affected with
    /// condition `unknown` (Opus L1 r1: these forms checked only "no new
    /// clearance").
    RequiredItem,
}

struct CurationCopy {
    form: &'static str,
    id: &'static str,
    record: Record,
    expect: Expect,
}

fn conditions_of(j: &Value) -> Vec<Value> {
    j["database_specific"]["guard_dog"]["conditions"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

fn conditions_mut(j: &mut Value) -> &mut Vec<Value> {
    j["database_specific"]["guard_dog"]["conditions"]
        .as_array_mut()
        .unwrap()
}

/// The twenty-eight copy forms over every corpus record they apply to (the
/// per-item forms once per edited item, so each copy's expectation follows
/// that item's reviewed optionality).
#[allow(clippy::too_many_lines)]
fn curation_copies() -> Vec<CurationCopy> {
    let mut out = Vec::new();
    for id in ALL_IDS {
        let original = corpus_json(id);
        let conds = conditions_of(&original);
        let optional = |i: usize| conds[i].get("required") == Some(&json!(false));
        let mut add = |form: &'static str, expect: Expect, edit: &dyn Fn(&mut Value)| {
            let record = corpus_copy(id, edit)
                .parsed()
                .expect("every copy parses")
                .clone();
            out.push(CurationCopy {
                form,
                id,
                record,
                expect,
            });
        };
        let item_expect = |i: usize| {
            if optional(i) {
                Expect::Equal
            } else {
                Expect::RequiredItem
            }
        };
        // (a) and (b): the gate keys.
        add("(a) schema_version omitted", Expect::Converted, &|j| {
            j.as_object_mut().unwrap().remove("schema_version");
        });
        add("(b) schema_version null", Expect::Uncertain, &|j| {
            j["schema_version"] = Value::Null;
        });
        add("(b) database_specific null", Expect::Uncertain, &|j| {
            j["database_specific"] = Value::Null;
        });
        add("(b) database_specific omitted", Expect::Uncertain, &|j| {
            j.as_object_mut().unwrap().remove("database_specific");
        });
        // (c) the withheld mark.
        if WITHHELD_BY_VENDOR.contains(&id) {
            add("(c) withheld mark null", Expect::Converted, &|j| {
                j["database_specific"]["details_withheld_by_vendor"] = Value::Null;
            });
            add("(c) withheld mark removed", Expect::Converted, &|j| {
                j["database_specific"]
                    .as_object_mut()
                    .unwrap()
                    .remove("details_withheld_by_vendor");
            });
        }
        // (d) nested curation.
        add("(d) guard_dog null", Expect::Nested, &|j| {
            j["database_specific"]["guard_dog"] = Value::Null;
        });
        add("(d) guard_dog removed", Expect::Nested, &|j| {
            j["database_specific"]
                .as_object_mut()
                .unwrap()
                .remove("guard_dog");
        });
        add("(d) conditions null", Expect::Nested, &|j| {
            j["database_specific"]["guard_dog"]["conditions"] = Value::Null;
        });
        add("(d) conditions removed", Expect::Nested, &|j| {
            j["database_specific"]["guard_dog"]
                .as_object_mut()
                .unwrap()
                .remove("conditions");
        });
        // (e) every listed condition's `required` removed.
        let listed: Vec<usize> = (0..conds.len()).filter(|&i| optional(i)).collect();
        if !listed.is_empty() {
            let listed = listed.clone();
            add("(e) listed required removed", Expect::Equal, &move |j| {
                for &i in &listed {
                    conditions_mut(j)[i]
                        .as_object_mut()
                        .unwrap()
                        .remove("required");
                }
            });
        }
        // (f) seven shape faults.
        add("(f) conditions {}", Expect::Nested, &|j| {
            j["database_specific"]["guard_dog"]["conditions"] = json!({});
        });
        add("(f) conditions \"x\"", Expect::Nested, &|j| {
            j["database_specific"]["guard_dog"]["conditions"] = json!("x");
        });
        add("(f) conditions [1]", Expect::Nested, &|j| {
            j["database_specific"]["guard_dog"]["conditions"] = json!([1]);
        });
        add("(f) first fact removed", item_expect(0), &|j| {
            conditions_mut(j)[0].as_object_mut().unwrap().remove("fact");
        });
        add("(f) first fact 7", item_expect(0), &|j| {
            conditions_mut(j)[0]["fact"] = json!(7);
        });
        add("(f) first condition with servise", item_expect(0), &|j| {
            conditions_mut(j)[0]["servise"] = json!("lnd");
        });
        add("(f) first required \"no\"", item_expect(0), &|j| {
            conditions_mut(j)[0]["required"] = json!("no");
        });
        // (g) the empty list, an optional item's unknown key, and every unlisted item optional.
        add("(g) conditions []", Expect::Nested, &|j| {
            j["database_specific"]["guard_dog"]["conditions"] = json!([]);
        });
        if let Some(&first) = listed.first() {
            add(
                "(g) first optional condition with servise",
                Expect::Equal,
                &move |j| {
                    conditions_mut(j)[first]["servise"] = json!("lnd");
                },
            );
        }
        let unlisted: Vec<usize> = (0..conds.len()).filter(|&i| !optional(i)).collect();
        if !unlisted.is_empty() {
            add(
                "(g) unlisted conditions required false",
                Expect::RequiredItem,
                &move |j| {
                    for &i in &unlisted {
                        conditions_mut(j)[i]["required"] = json!(false);
                    }
                },
            );
        }
        // (h) the reviewed arguments, one copy per edited item.
        for (i, c) in conds.iter().enumerate() {
            let fact = c["fact"].as_str().unwrap_or_default();
            let exposure =
                fact == "port_exposed_to_internet" || fact == "web_ui_reachable_from_internet";
            if exposure && c.get("port").is_some() {
                add("(h1) port removed", item_expect(i), &move |j| {
                    conditions_mut(j)[i].as_object_mut().unwrap().remove("port");
                });
            }
            if exposure && c.get("port").is_none() {
                add("(h2) port 1 added", item_expect(i), &move |j| {
                    conditions_mut(j)[i]["port"] = json!(1);
                });
            }
            if fact == "service_running" && optional(i) {
                add("(h3) sibling service lnd", item_expect(i), &move |j| {
                    conditions_mut(j)[i]["service"] = json!("lnd");
                });
            }
            if i == 0 && c.get("service").is_some() {
                let to = if c["service"] == json!("btcpay-server") {
                    "bitcoin-core"
                } else {
                    "btcpay-server"
                };
                add("(h4) index 0's service", item_expect(i), &move |j| {
                    conditions_mut(j)[i]["service"] = json!(to);
                });
            }
            for key in ["option", "value", "feature"] {
                let Some(text) = c.get(key).and_then(Value::as_str) else {
                    continue;
                };
                let other = gd_advisories::SUBJECTS
                    .iter()
                    .find(|r| r.name == fact && r.text != text)
                    .map(|r| r.text);
                if let Some(other) = other {
                    add(
                        "(h5) argument set to another subject",
                        item_expect(i),
                        &move |j| {
                            conditions_mut(j)[i][key] = json!(other);
                        },
                    );
                }
            }
            if (fact == "chain" || fact == "platform") && c.get("any_of").is_some() {
                add(
                    "(h6) last any_of token removed",
                    item_expect(i),
                    &move |j| {
                        conditions_mut(j)[i]["any_of"].as_array_mut().unwrap().pop();
                    },
                );
            }
        }
        // (h7) each entry's platform or model set to the next entry's, wrapping.
        let entries = original["affected"].as_array().unwrap();
        for key in ["platform", "model"] {
            let texts: Vec<Value> = entries
                .iter()
                .map(|e| e["database_specific"][key].clone())
                .collect();
            if texts.len() > 1 && texts.iter().all(Value::is_string) {
                add("(h7) entry scopes rotated", Expect::Uncertain, &move |j| {
                    let n = texts.len();
                    for (e, entry) in j["affected"].as_array_mut().unwrap().iter_mut().enumerate() {
                        entry["database_specific"][key] = texts[(e + 1) % n].clone();
                    }
                });
            }
        }
    }
    out
}

/// The four bases, every condition variant form and `cln-image-only`.
fn curation_setups() -> Vec<(String, Setup, Products)> {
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

fn every_answer_clears(v: &PairVerdict) -> bool {
    v.answers().iter().all(|a| {
        matches!(
            a.outcome(),
            EntryOutcome::Version(gd_advisories::VersionEvidence::OutOfRange)
                | EntryOutcome::Absent
                | EntryOutcome::ScopeExcluded
        )
    })
}

/// One copy against its original on one setup: the shared rule (never a new
/// clearance) and its form's own.
fn copy_holds(c: &CurationCopy, original: &PairVerdict, copy: &PairVerdict) -> Result<(), String> {
    let (was, now) = (original.result(), copy.result());
    if !monotonic(was.label(), now.label(), None) {
        return Err(format!("a new clearance ({})", was.label()));
    }
    let same = labels_of(original) == labels_of(copy);
    let ok = match c.expect {
        Expect::RequiredItem => {
            was != Verdict::Affected
                || (now == Verdict::PossiblyAffected && copy.condition() == Tri::Unknown)
        }
        Expect::Equal => same,
        Expect::Uncertain => was != Verdict::NotAffected || now == Verdict::PossiblyAffected,
        Expect::Converted => {
            if was == Verdict::NotAffected {
                now == Verdict::PossiblyAffected
            } else {
                let version = if every_answer_clears(original) {
                    UNKNOWN
                } else {
                    original.version().label()
                };
                now == was
                    && copy.condition() == original.condition()
                    && copy.version().label() == version
            }
        }
        Expect::Nested => match was {
            Verdict::Affected => {
                now == Verdict::PossiblyAffected && copy.condition() == Tri::Unknown
            }
            Verdict::NotAffected => {
                let by_version = matches!(
                    original.version(),
                    PairVersion::OutOfRange | PairVersion::NotApplicable
                );
                (now == Verdict::NotAffected) == by_version
                    && (by_version || now == Verdict::PossiblyAffected)
            }
            Verdict::PossiblyAffected => now == Verdict::PossiblyAffected,
        },
    };
    if ok {
        Ok(())
    } else {
        Err(format!(
            "{:?}: {:?} -> {:?}",
            c.expect,
            labels_of(original),
            labels_of(copy)
        ))
    }
}

/// The exact pins of section 5.4 (copies (a), (b), (d) to (h)), each on its
/// setup: (form, setup title, advisory, result, version, condition).
/// (form, setup title, advisory, result, version, condition).
type CurationPin = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    Option<&'static str>,
    Option<&'static str>,
);

const CURATION_PINS: [CurationPin; 18] = [
    (
        "(a) schema_version omitted",
        "CV20 no-seed-history",
        COLDCARD,
        POSSIBLY,
        Some(UNKNOWN),
        Some(UNKNOWN),
    ),
    (
        "(a) schema_version omitted",
        "CV20c history-from-reply",
        COLDCARD,
        POSSIBLY,
        Some(UNKNOWN),
        None,
    ),
    (
        "(a) schema_version omitted",
        "CV20d other-device-absent-no-history",
        COLDCARD,
        POSSIBLY,
        Some(UNKNOWN),
        None,
    ),
    (
        "(b) database_specific null",
        OLD,
        C52911,
        POSSIBLY,
        None,
        Some(UNKNOWN),
    ),
    (
        "(b) database_specific omitted",
        OLD,
        C52911,
        POSSIBLY,
        None,
        Some(UNKNOWN),
    ),
    (
        "(d) guard_dog null",
        OLD,
        C52911,
        POSSIBLY,
        None,
        Some(UNKNOWN),
    ),
    (
        "(d) guard_dog removed",
        OLD,
        C52911,
        POSSIBLY,
        None,
        Some(UNKNOWN),
    ),
    (
        "(d) conditions null",
        OLD,
        C52911,
        POSSIBLY,
        None,
        Some(UNKNOWN),
    ),
    (
        "(d) conditions removed",
        OLD,
        C52911,
        POSSIBLY,
        None,
        Some(UNKNOWN),
    ),
    (
        "(e) listed required removed",
        OLD,
        BRONTIDE,
        AFFECTED,
        None,
        Some(MET),
    ),
    (
        "(f) conditions {}",
        OLD,
        C52911,
        POSSIBLY,
        None,
        Some(UNKNOWN),
    ),
    (
        "(g) conditions []",
        OLD,
        C52911,
        POSSIBLY,
        None,
        Some(UNKNOWN),
    ),
    (
        "(g) first optional condition with servise",
        "CV11 gatewayd-only",
        FEDIMINT,
        POSSIBLY,
        None,
        Some(UNKNOWN),
    ),
    (
        "(g) first optional condition with servise",
        "CV11b gatewayd-unreadable",
        FEDIMINT,
        POSSIBLY,
        None,
        Some(UNKNOWN),
    ),
    (
        "(g) unlisted conditions required false",
        OLD,
        C52911,
        POSSIBLY,
        None,
        Some(UNKNOWN),
    ),
    (
        "(h1) port removed",
        "CV9e alby-other-port-cleared",
        ALBY,
        POSSIBLY,
        None,
        Some(UNKNOWN),
    ),
    (
        "(h4) index 0's service",
        OLD,
        C52911,
        POSSIBLY,
        None,
        Some(UNKNOWN),
    ),
    (
        "(h7) entry scopes rotated",
        OLD,
        C117346,
        AFFECTED,
        Some(IN),
        Some(MET),
    ),
];

/// (h5) and (h6)'s pins sit on one edited item each.
const ITEM_PINS: [(&str, &str, &str, &str, &str); 2] = [
    (
        "(h5) argument set to another subject",
        "CV10 interceptor-without-tapd",
        TAPD,
        POSSIBLY,
        UNKNOWN,
    ),
    (
        "(h6) last any_of token removed",
        "CV3 signet-dns",
        DNS,
        POSSIBLY,
        UNKNOWN,
    ),
];

#[test]
fn missing_curation_never_clears() {
    let p = judge_b_products();
    let copies = curation_copies();
    let forms: BTreeSet<&str> = copies.iter().map(|c| c.form).collect();
    assert_eq!(forms.len(), 28, "{forms:#?}");
    assert_eq!(copies.len(), 464);
    // Every copy is damage, so M8b's deliveries read it as such.
    for c in &copies {
        assert!(
            c.record.__test_only_damaged(&p),
            "{} {}: not damaged",
            c.form,
            c.id
        );
    }
    let setups = curation_setups();
    let copies_ref = &copies;
    let failures: Vec<String> = std::thread::scope(|scope| {
        let handles: Vec<_> = setups
            .chunks(setups.len().div_ceil(4))
            .map(|part| {
                scope.spawn(move || {
                    let mut out = Vec::new();
                    let originals = corpus();
                    for (name, s, products) in part {
                        // All edits of one record compare against the same
                        // corpus verdict, never a variant's replacement.
                        let before: BTreeMap<_, _> = originals
                            .iter()
                            .map(|r| (r.reviewed_id().unwrap(), match_pair(s, products, r)))
                            .collect();
                        for c in copies_ref {
                            let now = match_pair(s, products, &c.record);
                            if let Err(e) = copy_holds(c, &before[c.id], &now) {
                                out.push(format!("{name} x {} {}: {e}", c.id, c.form));
                            }
                        }
                    }
                    out
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    });
    // The exact pins.
    let on = |title: &str| {
        setups
            .iter()
            .find(|(name, ..)| name == title)
            .unwrap_or_else(|| panic!("no setup {title}"))
    };
    let mut pinned = Vec::new();
    for (form, title, id, result, version, condition) in CURATION_PINS {
        let (_, s, products) = on(title);
        let c = copies
            .iter()
            .find(|c| c.form == form && c.id == id)
            .unwrap_or_else(|| panic!("no copy {form} of {id}"));
        let v = match_pair(s, products, &c.record);
        let got = labels_of(&v);
        let want = (
            result,
            version.unwrap_or(&got.1),
            condition.unwrap_or(&got.2),
        );
        if (got.0.as_str(), got.1.as_str(), got.2.as_str()) != want {
            pinned.push(format!(
                "{form} on {title} x {id}: {got:?}, pinned {want:?}"
            ));
        }
    }
    for (form, title, id, result, condition) in ITEM_PINS {
        let (_, s, products) = on(title);
        let hits: Vec<Labels> = copies
            .iter()
            .filter(|c| c.form == form && c.id == id)
            .map(|c| labels_of(&match_pair(s, products, &c.record)))
            .collect();
        if !hits.iter().any(|l| l.0 == result && l.2 == condition) {
            pinned.push(format!("{form} on {title} x {id}: {hits:?}"));
        }
    }
    println!(
        "missing_curation_never_clears: {} copy forms, {} copies, {} setups",
        forms.len(),
        copies.len(),
        setups.len()
    );
    assert!(failures.is_empty(), "{failures:#?}");
    assert!(pinned.is_empty(), "{pinned:#?}");
}

/// Section 5.4 (i). The reviewed rows and the unit sweep are crate-private.
/// Enumerate the six record fields, six per entry and nine per condition
/// directly from the corpus, including absent fields. Each probe uses the
/// first value unless that is already present. For `required` this negates
/// the effective value, including the default of true.
fn one_field_copies(id: &str) -> Vec<(String, Record)> {
    let original = corpus_json(id);
    let mut out = Vec::new();
    let mut edit = |place: &str, object: &dyn Fn(&mut Value) -> &mut Value, keys: &[&str]| {
        for &key in keys {
            let (a, b) = match key {
                "withdrawn" => (json!("2026-01-01T00:00:00Z"), json!("2026-01-02T00:00:00Z")),
                "schema_version" => (json!("1.9.2"), json!("1.8.0")),
                "vendor_severity" => (json!("Low"), json!("Medium")),
                "vendor_severity_tier" => (json!("T3"), json!("T2")),
                "vendor_severity_counts" => (json!({"low": 1}), json!({"low": 2})),
                "details_withheld_by_vendor" => (json!(true), json!(false)),
                "ecosystem" => (json!("PyPI"), json!("Go")),
                "ranges" => (
                    json!([{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]),
                    json!([{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "0.0.1"}]}]),
                ),
                "versions" => (json!(["0"]), json!(["1"])),
                "fact" => (json!("service_running"), json!("accepts_inbound_p2p")),
                "required" => (json!(false), json!(true)),
                "service" => (json!("bitcoin-core"), json!("lnd")),
                "any_of" => (json!(["main"]), json!(["signet"])),
                "port" => (json!(1), json!(2)),
                "name" | "platform" | "model" | "option" | "value" | "feature" | "package" => {
                    (json!("x-probe-a"), json!("x-probe-b"))
                }
                _ => panic!("unlisted probe field"),
            };
            let mut copy = original.clone();
            let field = &mut object(&mut copy)[key];
            *field = if *field == a { b } else { a };
            let at = format!("{place}.{key}");
            assert!(copy != original, "{id} {at}: unchanged");
            let record = Record::__test_only_parse_as_corpus(copy.to_string().as_bytes(), id)
                .unwrap_or_else(|_| panic!("{id} {at}: copy refused"));
            out.push((at, record));
        }
    };
    edit("record", &|j| j, &["withdrawn", "schema_version"]);
    edit(
        "record",
        &|j| &mut j["database_specific"],
        &[
            "vendor_severity",
            "vendor_severity_tier",
            "vendor_severity_counts",
            "details_withheld_by_vendor",
        ],
    );
    for i in 0..original["affected"].as_array().unwrap().len() {
        let at = format!("entry {i}");
        edit(
            &at,
            &|j| &mut j["affected"][i]["package"],
            &["ecosystem", "name"],
        );
        edit(&at, &|j| &mut j["affected"][i], &["ranges", "versions"]);
        edit(
            &at,
            &|j| &mut j["affected"][i]["database_specific"],
            &["platform", "model"],
        );
    }
    for i in 0..conditions_of(&original).len() {
        edit(
            &format!("condition {i}"),
            &|j| &mut conditions_mut(j)[i],
            &[
                "fact", "required", "service", "any_of", "option", "value", "feature", "package",
                "port",
            ],
        );
    }
    out
}

/// The unit sweep covers the condition variants (including CV16 and CV16b).
/// The two unedited scans need the same one-field edits with their own catalog.
#[test]
fn live_copy_i_never_clears() {
    let [regtest, old, _] = live_shaped();
    assert_eq!([regtest.0, old.0], [LS_REGTEST, LS_OLD]);
    let mut fields = BTreeSet::new();
    for id in ALL_IDS {
        let original = record(id);
        let copies = one_field_copies(id);
        for (field, _) in &copies {
            assert!(
                fields.insert((id, field.clone())),
                "{id} {field}: repeated probe"
            );
        }
        for (name, s, products) in [&regtest, &old] {
            let was = match_pair(s, products, &original).result();
            for (field, copy) in &copies {
                assert!(
                    copy.__test_only_damaged(products),
                    "{name} x {id} {field}: damage missed"
                );
                let now = match_pair(s, products, copy).result();
                assert!(
                    monotonic(was.label(), now.label(), None),
                    "{name} x {id} {field}: {} became not affected",
                    was.label()
                );
            }
        }
    }
    assert_eq!(fields.len(), 792);
    println!(
        "Copy (i): {} one-field copies each on {LS_REGTEST} and {LS_OLD}",
        fields.len()
    );
}

// ------------------------------------------------------------ partial readings and disagreement notes

/// lab-regtest with one hand-written fact on Lightning Terminal.
fn regtest_with_lit(claim: Claim) -> Vec<Fact> {
    let mut f = base_facts(REGTEST);
    f.push(fact(svc("lightning-terminal"), claim, hand_src(REGTEST)));
    f
}

fn lab_regtest_form(name: &'static str, facts: Vec<Fact>, pins: Vec<VerdictPin>) -> CondVariant {
    CondVariant {
        name,
        form: "",
        id: REGTEST,
        base: REGTEST,
        facts,
        products: judge_b_products(),
        records: None,
        renamed: Vec::new(),
        pins,
    }
}

fn answers_for(v: &PairVerdict, subject: &AnswerSubject) -> Vec<EntryOutcome> {
    v.answers()
        .iter()
        .filter(|a| a.subject() == subject)
        .map(|a| a.outcome().clone())
        .collect()
}

#[test]
fn partial_readings_and_disagreement_notes_block() {
    use gd_advisories::{PresenceGap, UncorroboratedReason};
    use gd_core::{Area, BlindSpotKind, HintId};
    let lit = instance("lightning-terminal");
    let lit_xz = AnswerSubject::Package {
        inside: inst("lightning-terminal", ""),
        product: cid("xz-utils"),
    };
    let lnd_open = || {
        let mut p = pins(&LND_ONLY, POSSIBLY);
        p.push(pin(TAPD, POSSIBLY));
        p[1].version = Some(UNKNOWN); // brontide
        p
    };
    // LX: a partial xz reading inside Lightning Terminal (a seen version, an
    // unknown presence) keeps it in the search beside its recorded absence.
    // CVE-2024-3094 on LX stays possibly affected with version `in-range`, as
    // the design derives it by hand: the 5.6.1 reading flags Lightning
    // Terminal's container, but that container's own package reading is not
    // `Installed`, and a subject's `package_installed` reads only its own
    // container (section 5.2: `Package { inside: r }` reads as `Instance(r)`),
    // so the other containers' xz never makes it affected (Astra M2 r1). The
    // setup-wide condition stays `met`.
    let mut lx_pins = lnd_open();
    lx_pins.push(VerdictPin {
        version: Some(IN),
        condition: Some(MET),
        ..pin(XZ, POSSIBLY)
    });
    let lx = lab_regtest_form(
        "LX",
        regtest_with_lit(Claim::Package {
            product: cid("xz-utils"),
            presence: unknown(FactUnknown::NotChecked),
            version: Observed::Seen(v("5.6.1")),
        }),
        lx_pins,
    );
    // LM: variant L (lnd read over its pinned certificate) plus a raw
    // methods-disagree note on lnd.
    let mut lm_facts = base_facts(REGTEST);
    edit_state(&mut lm_facts, "lnd", |x| {
        with_source(x, live(SensorId::LndRest))
    });
    lm_facts.push(fact(
        svc("lnd"),
        Claim::BlindSpot {
            area: Area::Services,
            what: BlindSpotKind::MethodsDisagree,
            hint: HintId::parse("methods-disagree").unwrap(),
        },
        live(SensorId::LndRest),
    ));
    let lm = lab_regtest_form(
        "LM",
        lm_facts,
        vec![
            VerdictPin {
                version: Some(UNKNOWN),
                ..pin(BRONTIDE, POSSIBLY)
            },
            pin(GOSSIP, POSSIBLY),
            pin(C38359, POSSIBLY),
            pin(DNS, NOT_AFFECTED),
            pin(TAPD, NOT_AFFECTED),
        ],
    );
    // LXC and LSC: a recorded disagreement on Lightning Terminal (its xz
    // reading, or its own version) beside its recorded absence.
    let with_xz_unknown = |name| {
        let mut p = lnd_open();
        p.push(VerdictPin {
            version: Some(UNKNOWN),
            ..pin(XZ, POSSIBLY)
        });
        lab_regtest_form(name, Vec::new(), p)
    };
    let mut lxc = with_xz_unknown("LXC");
    lxc.facts = regtest_with_lit(Claim::Package {
        product: cid("xz-utils"),
        presence: unknown(FactUnknown::NotChecked),
        version: unknown(FactUnknown::Conflict),
    });
    let mut lsc = with_xz_unknown("LSC");
    lsc.facts = regtest_with_lit(service_claim(
        "lightning-terminal",
        unknown(FactUnknown::NotChecked),
        unknown(FactUnknown::Conflict),
        Method::UserEntered,
    ));
    let mut failures = Vec::new();
    for setup_form in [&lx, &lm, &lxc, &lsc] {
        failures.extend(check_pins(setup_form));
        // Each is a disagreeing setup, outside the monotonicity judges.
        assert!(has_disagreement(&setup_form.setup()), "{}", setup_form.name);
    }
    assert!(failures.is_empty(), "{failures:#?}");
    let pair = |v: &CondVariant, id: &str| {
        v.verdicts()
            .into_iter()
            .find(|p| p.advisory().as_str() == id)
            .unwrap()
    };
    // LX: Lightning Terminal is unresolved, so a `Product` subject stays open
    // on brontide; xz is in range inside it; the tapd advisory sees a conflict.
    let gap = |g: PresenceGap| EntryOutcome::PresenceUnknown(g);
    let unchecked = gap(PresenceGap::ComponentUnchecked {
        component: cid("lightning-terminal"),
    });
    assert!(
        answers_for(
            &pair(&lx, BRONTIDE),
            &AnswerSubject::Product(cid("lightning-terminal"))
        )
        .contains(&unchecked)
    );
    // Lightning Terminal's container is in range, and its own call is
    // Unknown; the containers with an installed reading keep theirs True.
    let xz = pair(&lx, XZ);
    let lit_verdict = subject_of(&xz, &lit_xz);
    assert_eq!(lit_verdict.version(), PairVersion::InRange);
    assert_eq!(lit_verdict.conditions().required(), Tri::Unknown);
    assert_eq!(lit_verdict.combined().result(), Verdict::PossiblyAffected);
    for container in ["bitcoin-core", "core-lightning", "nutshell"] {
        let s = subject_of(
            &xz,
            &AnswerSubject::Package {
                inside: inst(container, ""),
                product: cid("xz-utils"),
            },
        );
        assert_eq!(s.conditions().required(), Tri::True, "{container}");
    }
    assert!(answers_for(&pair(&lx, TAPD), &lit).contains(&gap(PresenceGap::Conflict)));
    // LM: lnd's own version can't clear past the note.
    assert!(
        answers_for(&pair(&lm, BRONTIDE), &instance("lnd")).contains(
            &EntryOutcome::Uncorroborated(UncorroboratedReason::SourcesDisagree)
        )
    );
    // LXC and LSC: the same open subjects; the xz container answer is a
    // conflict on LXC (with the `Package` conflict question) and not checked on LSC.
    for (v, want) in [
        (&lxc, PresenceGap::Conflict),
        (&lsc, PresenceGap::NotChecked),
    ] {
        assert!(
            answers_for(
                &pair(v, BRONTIDE),
                &AnswerSubject::Product(cid("lightning-terminal"))
            )
            .contains(&unchecked),
            "{}",
            v.name
        );
        assert!(
            answers_for(&pair(v, TAPD), &lit).contains(&gap(PresenceGap::Conflict)),
            "{}",
            v.name
        );
        assert!(
            answers_for(&pair(v, XZ), &lit_xz).contains(&gap(want)),
            "{}",
            v.name
        );
    }
    let xz = pair(&lxc, XZ);
    let asked = xz
        .answers()
        .iter()
        .find(|a| a.subject() == &lit_xz)
        .and_then(|a| a.question())
        .unwrap();
    assert_eq!(
        asked,
        "Guard Dog got conflicting readings of xz-utils or liblzma inside Lightning Terminal. Which version, if any, is installed in that container?"
    );
}

/// lab-old-synthetic with its synthetic regtest statement moved onto lnd's
/// instance, and a methods-disagree note on `Setup` in the chain area (Astra
/// M1 r1): the DNS advisory's chain call consults `Setup`, so the note blocks
/// lnd's own regtest and the pair asks the chain question; without the note
/// lnd's regtest clears it.
fn chain_on_lnd(note: bool) -> Vec<Fact> {
    use gd_core::{Area, BlindSpotKind, HintId};
    let mut facts = base_facts(OLD);
    let i = facts
        .iter()
        .position(|f| f.subject == Subject::Setup && matches!(f.claim, Claim::Chain(_)))
        .unwrap();
    facts[i].subject = svc("lnd");
    if note {
        facts.push(fact(
            Subject::Setup,
            Claim::BlindSpot {
                area: Area::Chain,
                what: BlindSpotKind::MethodsDisagree,
                hint: HintId::parse("methods-disagree").unwrap(),
            },
            fixture_src(OLD),
        ));
    }
    facts
}

#[test]
fn setup_wide_chain_notes_reach_the_verdict() {
    let p = judge_b_products();
    let chain = "Which chain is this node on: main, testnet3, testnet4, signet or regtest?";
    let v = match_pair(&setup(OLD, chain_on_lnd(true)), &p, &record(DNS));
    contract(&v);
    assert_eq!(labels_of(&v), (POSSIBLY.into(), IN.into(), UNKNOWN.into()));
    assert!(
        v.questions().iter().any(|q| q == chain),
        "the chain question is not asked"
    );
    let v = match_pair(&setup(OLD, chain_on_lnd(false)), &p, &record(DNS));
    contract(&v);
    assert_eq!(
        labels_of(&v),
        (NOT_AFFECTED.into(), IN.into(), NOT_MET.into())
    );
}

// ------------------------------------------------------------ question templates

/// Every question template the matcher may ask (the evaluator's fixed
/// questions, each scheme's interval question, the scope and presence
/// templates, the condition rules' and the verdict gates'). Fill-ins: `{N}` a
/// catalog display name or package label, `{V}` a shown version, `{P}` an
/// integer, `{L}` a `SUBJECTS` label.
const TEMPLATES: &[&str] = &[
    // The evaluator (range.rs) and the schemes' interval questions.
    "Which version is installed? Guard Dog could not read it from the system.",
    "The installed version could not be read in this product's version scheme. What is the exact release version?",
    "Guard Dog could not read this advisory completely, so it cannot rule this version out. Is the installed version affected according to the advisory's own source?",
    "This advisory's ranges assume SemVer, but this product uses another version scheme. Which upstream release is installed, and has a reviewed mapping been added for it?",
    "This product's versions cannot be put in order, so a range cannot be checked. Which upstream release is installed?",
    "This advisory names commits, not releases. Which upstream release or tag is this installed version built from?",
    "This advisory uses a range type Guard Dog does not know. Is this version affected according to the advisory's own source?",
    "This advisory's range has an event Guard Dog does not know. Is this version affected according to the advisory's own source?",
    "A boundary in this advisory's range could not be read. Which versions does the advisory's source say are affected?",
    "A limit in this advisory's range could not be read. Which versions does the advisory's source say are affected?",
    "A range in this advisory is incomplete or contradicts itself. Which versions does the advisory's source say are affected?",
    "This advisory gives two different range events at the same version. Which versions does the advisory's source say are affected?",
    "A version listed in this advisory could not be compared with the installed one. Which versions does the advisory's source say are affected?",
    "The advisory lists a version that equals the installed one in order but is written differently. Is the installed build the listed release?",
    "Only a span of possible versions is known for the installed build. Which exact upstream release is it?",
    "This advisory lists no usable range or version for this package. Which versions does the advisory's source say are affected?",
    "Which upstream release does the advisory name as fixed, and is it the final release or a release candidate?",
    "What full version does bitcoind report, including any rcN?",
    "Which public release is this local build (+label) based on, and does it carry the fix?",
    // Answers (scope.rs).
    "Guard Dog could not confirm which {N} version is inside this service's running container. Which version is installed there?",
    "Guard Dog read {N}'s version only from what the service says about itself, so it can't rule this advisory out. An image digest or a file hash would settle it.",
    "Guard Dog got different versions for {N} from different checks. Which version is installed?",
    "Guard Dog could not read all of this advisory. Is {N} installed here, and which version?",
    "This advisory applies only to some hardware models. Which model is it?",
    "This advisory applies only to some builds. Is this {N} program a 32-bit build, or are its blocks stored on FAT32?",
    "This advisory applies only on some systems, and Guard Dog can't tell which. Does it apply to this one?",
    "This advisory names software Guard Dog has no catalog entry for. Is it installed here?",
    "Guard Dog cannot compare {N} versions yet. Is the installed version at or above the advisory's fix?",
    "Is {N} installed where these services run, or on the host itself, and which version?",
    "Guard Dog did not check which system the host itself runs. Is this host running {N}, and which version?",
    "Guard Dog does not look for hardware devices. Do you use a {N} with this setup?",
    "Is {N} running here? Guard Dog did not check for it.",
    "Something answered on a port {N} uses but did not identify itself. Is it {N}, and which version?",
    "Guard Dog could not look everywhere {N} might be. Is it here, and which version?",
    "Guard Dog got conflicting readings of {N} inside {N}. Which version, if any, is installed in that container?",
    "Guard Dog got conflicting answers about {N}. Is it running here, and which version?",
    "Is {N} running here? Guard Dog could not tell.",
    "Guard Dog did not check the host itself for {N}. Which {N} version, if any, is installed on the host?",
    "{N} can contain {N}, and Guard Dog could not check whether {N} is here. Is it running here, and which version?",
    "Which {N} version does {N} {V} contain?",
    "Which {N} version does this {N} contain?",
    // Conditions (condition.rs).
    "This advisory has a condition Guard Dog can't check yet. Does it apply to this setup?",
    "Does any program use LND's invoice HTLC interceptor here (tapd, Lightning Terminal or any other HtlcModifier client)?",
    "Which chain is this node on: main, testnet3, testnet4, signet or regtest?",
    "Which {L} version, if any, is installed where these services run, or on the host?",
    "Does this node accept inbound peer connections?",
    "Does this node have any peer connections, inbound or outbound?",
    "Can port {P} be reached from the internet?",
    "Can this service be reached from the internet?",
    "Is {L} turned on for {N}?",
    "Is {L} turned on on this node?",
    "Is the option {L} set on {N}?",
    "Is the option {L} set on this node?",
    "Does this node build block templates (mining, or getblocktemplate for a pool)?",
    "Is this a 32-bit or Windows system, or are the blocks stored on FAT32?",
    "Does {N} use {L} as its backend?",
    "Can this service's web interface be reached from the internet?",
    "Is {L} enabled on {N}?",
    "Is {L} enabled on this node?",
    "Does this server host stores for more than one merchant?",
    "Which hardware wallet model and firmware track do you use, and which device created your seed?",
    "Might you open a link someone else sent you while logged in to this node's dashboard?",
    "Was the seed made with 50 or more private dice rolls?",
    "Do you release goods or credit as soon as an invoice shows paid?",
    "{N} is installed but stopped. Will it be started again?",
    "Does {N} run its own {N} here?",
    "Guard Dog was told {L} is on, but did not find {N}. Is {N} running here?",
    "This advisory is about {N}, and it says {N} may be affected too. Guard Dog could not rule out {N} here. Does the fix apply to it?",
    // The verdict's gates (matcher.rs).
    "The vendor has not said what the flaws are. Do any of them need a feature or exposure this setup has?",
    "Guard Dog could not read all of this advisory, so it can't rule it out. Does it apply to this setup?",
    "Was any wallet seed used in this setup created on a Coldcard Mk2, Mk3, Mk4, Mk5 or Q with affected firmware, at any time, even if that device is gone?",
];

/// What each fill-in of a template may be on one setup: `{N}` a catalog
/// display name or package label, `{L}` a `SUBJECTS` label, `{V}` a version
/// of the product named by the `{N}` before it, as that setup states it (a
/// `Service` fact on one of its instances whose source the allowlist lets
/// clear a version, display-shaped in the product's scheme; `shown_version`
/// also needs no disagreement, so this is the looser of the two), and `{P}` a
/// port of a reviewed corpus condition (Astra M6 r1).
struct FillIns<'a> {
    names: &'a [String],
    labels: &'a [&'a str],
    versions: BTreeMap<String, BTreeSet<String>>,
    ports: &'a BTreeSet<u16>,
}

impl<'a> FillIns<'a> {
    fn new(
        names: &'a [String],
        labels: &'a [&'a str],
        ports: &'a BTreeSet<u16>,
        setup: &Setup,
        products: &Products,
    ) -> FillIns<'a> {
        use gd_advisories::{ClearingClaim, display_shaped, may_clear};
        let mut versions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for f in setup.facts() {
            let (
                Subject::Service(i),
                Claim::Service {
                    version: Observed::Seen(v),
                    method,
                    ..
                },
            ) = (&f.subject, &f.claim)
            else {
                continue;
            };
            let Some(p) = products.get(&i.catalog) else {
                continue;
            };
            if may_clear(
                ClearingClaim::ServiceVersion,
                &f.source,
                Some(*method),
                &f.subject,
            ) && display_shaped(v, &p.scheme)
            {
                versions
                    .entry(p.name.clone())
                    .or_default()
                    .insert(v.as_str().to_string());
            }
        }
        FillIns {
            names,
            labels,
            versions,
            ports,
        }
    }
}

/// Whether `text` is `template` with each fill-in from its allowed kind.
fn fills(template: &str, text: &str, f: &FillIns) -> bool {
    fill_from(template, text, f, None)
}

/// [`fills`], with the product the last `{N}` named (a `{V}` is its version).
fn fill_from(template: &str, text: &str, f: &FillIns, named: Option<&str>) -> bool {
    let Some(at) = template.find('{') else {
        return template == text;
    };
    let (literal, rest) = template.split_at(at);
    let Some(text) = text.strip_prefix(literal) else {
        return false;
    };
    let kind = &rest[..3];
    let rest = &rest[3..];
    match kind {
        "{N}" => f
            .names
            .iter()
            .filter(|n| text.starts_with(n.as_str()))
            .any(|n| fill_from(rest, &text[n.len()..], f, Some(n))),
        "{L}" => f
            .labels
            .iter()
            .filter(|l| text.starts_with(**l))
            .any(|l| fill_from(rest, &text[l.len()..], f, named)),
        "{V}" => named.and_then(|n| f.versions.get(n)).is_some_and(|shown| {
            shown
                .iter()
                .filter(|v| text.starts_with(v.as_str()))
                .any(|v| fill_from(rest, &text[v.len()..], f, named))
        }),
        "{P}" => f.ports.iter().any(|p| {
            let p = p.to_string();
            text.starts_with(&p) && fill_from(rest, &text[p.len()..], f, named)
        }),
        other => panic!("unknown fill-in {other}"),
    }
}

/// Every question one verdict asks: the pair's, each answer's, each
/// subject's and each condition call's.
fn questions_of(v: &PairVerdict) -> BTreeSet<String> {
    let mut asked: BTreeSet<String> = v.questions().iter().cloned().collect();
    asked.extend(
        v.answers()
            .iter()
            .filter_map(|a| a.question().map(str::to_string)),
    );
    for sv in v.subjects() {
        asked.extend(sv.questions().iter().cloned());
        asked.extend(
            sv.conditions()
                .calls()
                .iter()
                .filter_map(|c| c.question().map(str::to_string)),
        );
    }
    asked.extend(
        v.conditions()
            .calls()
            .iter()
            .filter_map(|c| c.question().map(str::to_string)),
    );
    asked
}

/// The ports the corpus's reviewed conditions name.
fn reviewed_ports() -> BTreeSet<u16> {
    ALL_IDS
        .iter()
        .flat_map(|id| conditions_of(&corpus_json(id)))
        .filter_map(|c| c.get("port").and_then(Value::as_u64))
        .map(|p| u16::try_from(p).unwrap())
        .collect()
}

#[test]
fn question_templates_only() {
    let p = judge_b_products();
    let mut names: Vec<String> = p.iter().map(|x| x.name.clone()).collect();
    for x in p.iter() {
        if !x.aliases.is_empty() {
            names.push(
                std::iter::once(x.name.as_str())
                    .chain(x.aliases.iter().map(String::as_str))
                    .collect::<Vec<_>>()
                    .join(" or "),
            );
        }
    }
    // Variant H's test-local fork of Bitcoin Core is a product of its setup.
    names.push(knots_product().name);
    names.extend(["the software it names", "this product", "this package"].map(str::to_string));
    let labels: Vec<&str> = gd_advisories::SUBJECTS.iter().map(|r| r.label).collect();
    let ports = reviewed_ports();
    // Every question on every judged setup, with the curation copies on
    // both Judge B bases and the live scans, using each setup's own facts.
    let mut asked: BTreeSet<String> = BTreeSet::new();
    let mut rejected: BTreeSet<String> = BTreeSet::new();
    let mut shown: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut check = |s: &Setup, products: &Products, records: &[Record]| {
        let f = FillIns::new(&names, &labels, &ports, s, products);
        let mut here: BTreeSet<String> = BTreeSet::new();
        for r in records {
            here.extend(questions_of(&match_pair(s, products, r)));
        }
        let fits = |q: &str| TEMPLATES.iter().any(|t| fills(t, q, &f));
        rejected.extend(here.iter().filter(|q| !fits(q)).cloned());
        asked.extend(here);
        for (name, versions) in f.versions {
            shown.entry(name).or_default().extend(versions);
        }
    };
    let copies: Vec<Record> = curation_copies().into_iter().map(|c| c.record).collect();
    for j in judged() {
        let s = j.setup();
        check(&s, &j.products, &j.records);
        if matches!(j.name.as_str(), OLD | REGTEST)
            || matches!(j.id, LS_REGTEST | LS_OLD | LS_SHARED)
        {
            check(&s, &j.products, &copies);
        }
    }
    // Which templates the produced questions use, read with every setup's
    // shown versions at once (a count only).
    let any = FillIns {
        names: &names,
        labels: &labels,
        versions: shown,
        ports: &ports,
    };
    let used = TEMPLATES
        .iter()
        .filter(|t| asked.iter().any(|q| fills(t, q, &any)))
        .count();
    println!(
        "question_templates_only: {} distinct questions, {used} of {} templates used; {} reviewed ports",
        asked.len(),
        TEMPLATES.len(),
        ports.len()
    );
    if let Some(report) = unmatched_report(&rejected, asked.len()) {
        panic!("{report}");
    }
    // The matcher's own check of a fill-in: outside text never fits.
    let lit = FillIns {
        names: &names,
        labels: &labels,
        versions: BTreeMap::from([(
            "Lightning Terminal".to_string(),
            BTreeSet::from(["0.14.1".to_string()]),
        )]),
        ports: &ports,
    };
    assert!(!fills(
        "Is {N} running here? Guard Dog did not check for it.",
        "Is <script> running here? Guard Dog did not check for it.",
        &lit
    ));
    // A version fits only as one the component named before it may show, and
    // a port only as a reviewed one (Astra M6 r1).
    let contain = "Which {N} version does {N} {V} contain?";
    assert!(fills(
        contain,
        "Which LND version does Lightning Terminal 0.14.1 contain?",
        &lit
    ));
    for wrong in [
        "Which LND version does Lightning Terminal 1private contain?",
        "Which LND version does Lightning Terminal 0.14.2 contain?",
        "Which Lightning Terminal version does LND 0.14.1 contain?",
    ] {
        assert!(
            !fills(contain, wrong, &lit),
            "a version fits where it may not"
        );
    }
    let port = "Can port {P} be reached from the internet?";
    assert!(fills(
        port,
        "Can port 9735 be reached from the internet?",
        &lit
    ));
    for wrong in [
        "Can port 99999 be reached from the internet?",
        "Can port 9736 be reached from the internet?",
    ] {
        assert!(!fills(port, wrong, &lit), "a port fits where it may not");
    }
}

/// The judges' failure reports name places (a setup, a reviewed id, a field,
/// an index), never text read from a file or produced from one (Astra M3 r1;
/// the rule R7's round 1 set for the pin judge): a rejected question is
/// counted, and the harness refuses a fixture value by its field's name.
#[test]
fn judge_failures_name_places_not_text() {
    const MARKER: &str = "review-marker";
    let rejected = BTreeSet::from([format!("Is {MARKER} running here?")]);
    let report = unmatched_report(&rejected, 2).expect("it is rejected");
    let mut reports = vec![report];
    reports.push(
        panics_with(|| {
            row_value(MARKER);
        })
        .expect("it panics"),
    );
    for key in ["chain", "arch", "block_storage", "exposure"] {
        let mut t = setup_table(&judge_b_doc(), OLD).clone();
        t.insert(key.into(), toml::Value::String(MARKER.into()));
        let refused = panics_with(|| {
            setup_facts(&t, &judge_b_products(), Reading::AsWritten);
        });
        reports.push(refused.expect("it panics"));
    }
    for (n, report) in reports.iter().enumerate() {
        assert!(!report.contains(MARKER), "report {n} repeats the text");
    }
}

/// The judge's report of the produced questions no template fits: counted,
/// never printed, since such a question may hold text the matcher should not
/// have produced. `GD_SHOW_UNMATCHED_QUESTIONS=1` with `--nocapture` lists
/// them on a developer's own machine; CI never sets it.
fn unmatched_report(rejected: &BTreeSet<String>, asked: usize) -> Option<String> {
    if rejected.is_empty() {
        return None;
    }
    if std::env::var_os("GD_SHOW_UNMATCHED_QUESTIONS").is_some() {
        println!("{rejected:#?}");
    }
    Some(format!(
        "{} of {asked} produced questions fit no template",
        rejected.len()
    ))
}

// ------------------------------------------------------------ live expectations

/// Advisory, ordered (subject_label, result) pairs, pair result, exact questions
/// in sorted order. In these three tables each possibly-affected subject asks
/// the full list for its pair, and every other subject asks nothing.
type LiveRow = (
    &'static str,
    &'static [(&'static str, &'static str)],
    &'static str,
    &'static [&'static str],
);

/// Written by hand before building the setups, from sections 5.4 and 7, the
/// two recorded lab manifests and the 23 corpus records. Only the service
/// replies, Core's chain and complete searches for other services count.
/// The tables share a row only where the observations give the same reason.
const LIVE_EXPECTATIONS: [(&str, [LiveRow; ALL_IDS.len()]); 3] = {
    const CORE_REPLY: &str = "Guard Dog read Bitcoin Core's version only from what the service says about itself, so it can't rule this advisory out. An image digest or a file hash would settle it.";
    const MINT_REPLY: &str = "Guard Dog read Cashu Nutshell's version only from what the service says about itself, so it can't rule this advisory out. An image digest or a file hash would settle it.";
    const BUILDS_TEMPLATES: &str =
        "Does this node build block templates (mining, or getblocktemplate for a pool)?";
    const BUILD: &str = "This advisory applies only to some builds. Is this Bitcoin Core program a 32-bit build, or are its blocks stored on FAT32?";
    const RC: &str = "What full version does bitcoind report, including any rcN?";
    const UNMAPPED: &str =
        "This advisory names software Guard Dog has no catalog entry for. Is it installed here?";
    const XZ_VERSION: &str = "Which xz-utils or liblzma version, if any, is installed where these services run, or on the host?";
    const MODEL: &str = "Which hardware wallet model and firmware track do you use, and which device created your seed?";
    const PLATFORM: &str = "Guard Dog did not check which system the host itself runs. Is this host running umbrelOS, and which version?";
    const LINKS: &str =
        "Might you open a link someone else sent you while logged in to this node's dashboard?";
    const NOBOOTSTRAP: &str = "Is the option nobootstrap set on LND?";
    const CHAIN: &str = "Which chain is this node on: main, testnet3, testnet4, signet or regtest?";
    const LND_PORT: &str = "Something answered on a port LND uses but did not identify itself. Is it LND, and which version?";
    const ALBY_PORT: &str = "Something answered on a port Alby Hub uses but did not identify itself. Is it Alby Hub, and which version?";
    const EXPOSED: &str = "Can port 8080 be reached from the internet?";

    const LND_CLEAR: &[(&str, &str)] = &[("Instance(lnd)", NOT_AFFECTED)];
    const LND_UNKNOWN: &[(&str, &str)] = &[("Product(lnd)", POSSIBLY)];
    const BTCPAY_ABSENT: &[(&str, &str)] = &[("Product(btcpay-server)", NOT_AFFECTED)];

    // All three scans, with the reviewed catalog alone.
    // xz has no catalog mapping and the scan does not check installed packages.
    const XZ_ROW: LiveRow = (
        XZ,
        &[("Entry", POSSIBLY)],
        POSSIBLY,
        &[UNMAPPED, XZ_VERSION],
    );
    // Both Core releases are past 25.0, but BitcoindRpc alone cannot clear them.
    const PAST_25_0: LiveRow = (C35202, CORE_ONLY_PA, POSSIBLY, &[CORE_REPLY]);
    // Neither the host platform nor the owner's use of untrusted links was checked.
    const UMBREL_ROW: LiveRow = (
        UMBREL,
        &[("Platform(umbrelos)", POSSIBLY)],
        POSSIBLY,
        &[PLATFORM, LINKS],
    );
    // Both Core releases are past 25.1 on the service's word alone.
    const PAST_25_1: LiveRow = (C52922, CORE_ONLY_PA, POSSIBLY, &[CORE_REPLY]);
    // Missing word size and block storage leave both scopes open before the rcN check.
    const CORE_SCOPE: LiveRow = (C117346, CORE_ONLY_PA, POSSIBLY, &[BUILD]);
    // The complete search found no BTCPay Server that could use the LND backend.
    const BTCPAY_BACKEND: LiveRow = (BTCPAY_CVE, BTCPAY_ABSENT, NOT_AFFECTED, &[]);
    // The complete search found no Ride The Lightning server that could use Eclair.
    const RTL_ROW: LiveRow = (RTL, &[("Product(rtl)", NOT_AFFECTED)], NOT_AFFECTED, &[]);
    // No BTCPay Server was found, regardless of the number of stores.
    const BTCPAY_ROW: LiveRow = (BTCPAY, BTCPAY_ABSENT, NOT_AFFECTED, &[]);
    // All five firmware entries are unmapped and both model and seed history are unknown.
    const COLDCARD_ROW: LiveRow = (
        COLDCARD,
        &[("Entry", POSSIBLY)],
        POSSIBLY,
        &[UNMAPPED, HISTORY, MODEL],
    );
    // Both products of the Fedimint package were searched for and neither was found.
    const FEDIMINT_ROW: LiveRow = (
        FEDIMINT,
        &[
            ("Product(fedimintd)", NOT_AFFECTED),
            ("Product(gatewayd)", NOT_AFFECTED),
        ],
        NOT_AFFECTED,
        &[],
    );
    // With LND identified at 8080, nothing contradicts the complete search for Alby Hub.
    const ALBY_ABSENT: LiveRow = (
        ALBY,
        &[("Product(alby-hub)", NOT_AFFECTED)],
        NOT_AFFECTED,
        &[],
    );

    const REGTEST_ROWS: [LiveRow; ALL_IDS.len()] = [
        XZ_ROW,
        PAST_25_0,
        // Pinned LndRest puts 0.21.6-beta past the 0.17.0-beta fix.
        (C38359, LND_CLEAR, NOT_AFFECTED, &[]),
        UMBREL_ROW,
        // Core reports 32.1 past the 29.0 fix without corroboration.
        (C52911, CORE_ONLY_PA, POSSIBLY, &[CORE_REPLY]),
        PAST_25_1,
        // Only Core's reply puts it past 30.0 and inbound peers are optional.
        (C46598, CORE_ONLY_PA, POSSIBLY, &[CORE_REPLY]),
        // Only Core's reply puts it past 29.2 and the scan cannot tell whether it has peers.
        (C62859, CORE_ONLY_PA, POSSIBLY, &[PEERS, CORE_REPLY]),
        // The reply is beyond both affected lines, but version and template building are unverified.
        (
            C62861,
            CORE_ONLY_PA,
            POSSIBLY,
            &[BUILDS_TEMPLATES, CORE_REPLY],
        ),
        CORE_SCOPE,
        // The reported 32.1 could be a release candidate before the 32.1 fix.
        (C117349, CORE_ONLY_PA, POSSIBLY, &[RC]),
        BTCPAY_BACKEND,
        RTL_ROW,
        // Nut06 alone cannot confirm that the mint's 0.21.0 is past 0.18.0.
        (
            PYSEC,
            &[("Instance(nutshell)", POSSIBLY)],
            POSSIBLY,
            &[MINT_REPLY],
        ),
        ALBY_ABSENT,
        BTCPAY_ROW,
        // Pinned ClnRest places 26.06.9 past 26.06.8 even with the details withheld.
        (
            CLN,
            &[("Instance(core-lightning)", NOT_AFFECTED)],
            NOT_AFFECTED,
            &[],
        ),
        COLDCARD_ROW,
        FEDIMINT_ROW,
        // Pinned LND 0.21.6-beta is past the 0.20.0-beta fix.
        (BRONTIDE, LND_CLEAR, NOT_AFFECTED, &[]),
        // Pinned LND 0.21.6-beta is past both fixes even without a bound chain or setting.
        (DNS, LND_CLEAR, NOT_AFFECTED, &[]),
        // Pinned LND 0.21.6-beta is past the 0.20.1-beta fix.
        (GOSSIP, LND_CLEAR, NOT_AFFECTED, &[]),
        // Pinned LND is past 0.19.0-beta and both other affected products are absent.
        (
            TAPD,
            &[
                ("Instance(lnd)", NOT_AFFECTED),
                ("Product(lightning-terminal)", NOT_AFFECTED),
                ("Product(tapd)", NOT_AFFECTED),
            ],
            NOT_AFFECTED,
            &[],
        ),
    ];

    // Both old scans have the same observations outside port 8080.
    // Running Core 28.1 falls between 0.14.0 and the 29.0 fix.
    const OLD_52911: LiveRow = (C52911, CORE_ONLY_A, AFFECTED, &[]);
    // Running Core 28.1 precedes 30.0 and inbound peers are optional.
    const OLD_46598: LiveRow = (C46598, CORE_ONLY_A, AFFECTED, &[]);
    // Core 28.1 precedes 29.2, but no fact says whether it has peers.
    const OLD_62859: LiveRow = (C62859, CORE_ONLY_PA, POSSIBLY, &[PEERS]);
    // Core 28.1 is in [28.0, 28.3) and the scan cannot tell whether it builds templates.
    const OLD_62861: LiveRow = (C62861, CORE_ONLY_PA, POSSIBLY, &[BUILDS_TEMPLATES]);
    // Running Core 28.1 precedes 29.5 and neither inbound peers nor -blocksonly is required.
    const OLD_117349: LiveRow = (C117349, CORE_ONLY_A, AFFECTED, &[]);
    // The running mint reports 0.17.0 before 0.18.0 and neither NUT-14 nor exposure is required.
    const OLD_MINT: LiveRow = (PYSEC, &[("Instance(nutshell)", AFFECTED)], AFFECTED, &[]);
    // Core Lightning 25.12.1 precedes 26.06.8, but the vendor withheld the details.
    const OLD_CLN: LiveRow = (
        CLN,
        &[("Instance(core-lightning)", POSSIBLY)],
        POSSIBLY,
        &[WITHHELD],
    );

    const OLD_ROWS: [LiveRow; ALL_IDS.len()] = [
        XZ_ROW,
        PAST_25_0,
        // Pinned LND 0.18.4-beta is past 0.17.0-beta.
        (C38359, LND_CLEAR, NOT_AFFECTED, &[]),
        UMBREL_ROW,
        OLD_52911,
        PAST_25_1,
        OLD_46598,
        OLD_62859,
        OLD_62861,
        CORE_SCOPE,
        OLD_117349,
        BTCPAY_BACKEND,
        RTL_ROW,
        OLD_MINT,
        ALBY_ABSENT,
        BTCPAY_ROW,
        OLD_CLN,
        COLDCARD_ROW,
        FEDIMINT_ROW,
        // Running LND 0.18.4-beta precedes 0.20.0-beta and port exposure is optional.
        (BRONTIDE, &[("Instance(lnd)", AFFECTED)], AFFECTED, &[]),
        // LND is in range, Core's chain cannot speak for it and nobootstrap is unchecked.
        (
            DNS,
            &[("Instance(lnd)", POSSIBLY)],
            POSSIBLY,
            &[NOBOOTSTRAP, CHAIN],
        ),
        // Pinned LND 0.18.4-beta predates the 0.19.0-beta introduction.
        (GOSSIP, LND_CLEAR, NOT_AFFECTED, &[]),
        // LND is at the 0.18.4-beta introduction and absent siblings cannot exclude other clients.
        (
            TAPD,
            &[
                ("Instance(lnd)", POSSIBLY),
                ("Product(lightning-terminal)", NOT_AFFECTED),
                ("Product(tapd)", NOT_AFFECTED),
            ],
            POSSIBLY,
            &[INTERCEPTOR],
        ),
    ];

    // The unidentified reply is on Host. LND has no instance. Alby Hub's
    // recorded instance remains, but the candidate defeats its absence.
    const SHARED_ROWS: [LiveRow; ALL_IDS.len()] = [
        XZ_ROW,
        PAST_25_0,
        // An unidentified LND candidate cannot establish the 0.17.0-beta fix.
        (C38359, LND_UNKNOWN, POSSIBLY, &[LND_PORT]),
        UMBREL_ROW,
        OLD_52911,
        PAST_25_1,
        OLD_46598,
        OLD_62859,
        OLD_62861,
        CORE_SCOPE,
        OLD_117349,
        BTCPAY_BACKEND,
        RTL_ROW,
        OLD_MINT,
        // Alby Hub could have answered and nothing establishes internet reachability.
        (
            ALBY,
            &[
                ("Instance(alby-hub)", POSSIBLY),
                ("Product(alby-hub)", POSSIBLY),
            ],
            POSSIBLY,
            &[EXPOSED, ALBY_PORT],
        ),
        BTCPAY_ROW,
        OLD_CLN,
        COLDCARD_ROW,
        FEDIMINT_ROW,
        // The unidentified reply cannot rule out LND before 0.20.0-beta.
        (BRONTIDE, LND_UNKNOWN, POSSIBLY, &[LND_PORT]),
        // LND is unidentified and neither its chain nor its bootstrap setting was read.
        (DNS, LND_UNKNOWN, POSSIBLY, &[NOBOOTSTRAP, LND_PORT, CHAIN]),
        // The missing LND version leaves [0.19.0-beta, 0.20.1-beta) possible.
        (GOSSIP, LND_UNKNOWN, POSSIBLY, &[LND_PORT]),
        // The two other products are absent, but LND and use of any interceptor remain open.
        (
            TAPD,
            &[
                ("Product(lightning-terminal)", NOT_AFFECTED),
                ("Product(lnd)", POSSIBLY),
                ("Product(tapd)", NOT_AFFECTED),
            ],
            POSSIBLY,
            &[INTERCEPTOR, LND_PORT],
        ),
    ];

    [
        ("ls-regtest", REGTEST_ROWS),
        ("ls-old", OLD_ROWS),
        ("ls-old-shared-port", SHARED_ROWS),
    ]
};

/// A change of sensor or a stray owner statement can leave the verdicts
/// unchanged. Check the observations separately, including the scan boundary.
fn check_live_observations(
    id: &str,
    setup: &Setup,
    products: &Products,
    silent_lnd: bool,
) -> Backend {
    assert_eq!(setup.id(), &setup_id(id));
    let reviewed = reviewed_products();
    assert!(products.iter().eq(reviewed.iter()), "{id}: catalog");
    let facts = setup.facts();
    let chain = facts
        .iter()
        .find(|f| {
            f.subject == svc("bitcoin-core")
                && matches!(f.claim, Claim::Chain(Observed::Seen(Chain::Regtest)))
        })
        .expect("Core's own regtest chain");
    assert_eq!(chain.source.sensor, SensorId::BitcoindRpc);
    assert!(matches!(chain.source.backend, Backend::Live { .. }));

    // Exactly one fact per catalog service (the probe replaces LND),
    // plus the chain. No host metadata, settings or other observations.
    let services: Vec<_> = reviewed
        .iter()
        .filter(|p| p.kind == ProductKind::Service)
        .collect();
    assert_eq!(facts.len(), services.len() + 1, "{id}");
    for p in services {
        let name = p.id.as_str();
        if id == LS_SHARED && name == "lnd" {
            assert!(!facts.iter().any(|f| on_instance(f, "lnd", "")));
            let probe = facts
                .iter()
                .find(|f| f.subject == Subject::Host)
                .expect("shared port probe");
            assert_eq!(probe.source.sensor, SensorId::EndpointProbe);
            assert_eq!(probe.source.backend, chain.source.backend);
            let Claim::Unrecognized {
                runs_as: RunsAs::Endpoint { port: 8080, .. },
                candidates,
                version_label: None,
                source_label: None,
            } = &probe.claim
            else {
                panic!("{id}: expected an unidentified reply on port 8080");
            };
            assert_eq!(candidates, &[cid("alby-hub"), cid("lnd")]);
            continue;
        }
        let f = facts
            .iter()
            .find(|f| on_instance(f, name, "") && matches!(f.claim, Claim::Service { .. }))
            .unwrap_or_else(|| panic!("{id}: missing service fact for {name}"));
        let (sensor, current, old) = match name {
            "bitcoin-core" => (SensorId::BitcoindRpc, "32.1", "28.1"),
            "lnd" => (SensorId::LndRest, "0.21.6-beta", "0.18.4-beta"),
            "core-lightning" => (SensorId::ClnRest, "26.06.9", "25.12.1"),
            "nutshell" => (SensorId::Nut06, "0.21.0", "0.17.0"),
            "strfry" => (SensorId::Nip11, "1.1.2-148-g4cd3cf6", "1.1.2-148-g4cd3cf6"),
            _ => {
                assert_eq!(f.source, lab_src(id));
                assert!(is_absence(f, name), "{id}: {name} absence");
                continue;
            }
        };
        assert_eq!(f.source.sensor, sensor, "{id}: {name}");
        assert_eq!(f.source.backend, chain.source.backend, "{id}: {name}");
        let Claim::Service {
            state,
            version,
            runs_as: RunsAs::Endpoint { .. },
            method: Method::ServiceReply,
        } = &f.claim
        else {
            panic!("{id}: expected an endpoint reading for {name}");
        };
        if silent_lnd && name == "lnd" {
            assert!(matches!(state, Observed::Unknown(u) if u.reason == FactUnknown::NoReply));
            assert!(matches!(version, Observed::Unknown(u) if u.reason == FactUnknown::NoReply));
        } else {
            let want = if id == LS_REGTEST { current } else { old };
            assert!(
                matches!(state, Observed::Seen(ServiceState::Running)),
                "{id}: {name} state"
            );
            assert!(
                matches!(version, Observed::Seen(v) if v.as_str() == want),
                "{id}: {name} version"
            );
        }
    }
    chain.source.backend.clone()
}

#[test]
fn live_shaped_observations() {
    let mut scans = BTreeSet::new();
    for (id, setup, products) in live_shaped() {
        let scan = check_live_observations(id, &setup, &products, false);
        assert!(scans.insert(scan), "{id}: reused another scan");
    }
}

/// CV16 has the same setup id as ls-old, but a silent LND. CV16b is
/// ls-old-shared-port. Neither variant can stand in for the unedited lab.
#[test]
fn live_shaped_setups_reach_the_judges() {
    let verdict = judged();
    let curation = curation_setups();
    for (name, id) in [
        (LS_REGTEST, LS_REGTEST),
        (LS_OLD, LS_OLD),
        ("CV16", LS_OLD),
        ("CV16b", LS_SHARED),
    ] {
        let mut rows = verdict.iter().filter(|j| short(&j.name) == name);
        let j = rows
            .next()
            .unwrap_or_else(|| panic!("{name}: missing from verdict judges"));
        assert!(rows.next().is_none(), "{name}: repeated verdict setup");
        check_live_observations(id, &j.setup(), &j.products, name == "CV16");
        assert!(
            j.records.iter().map(id_of).eq(ALL_IDS),
            "{name}: verdict records"
        );

        let mut rows = curation.iter().filter(|(n, ..)| short(n) == name);
        let (_, s, p) = rows
            .next()
            .unwrap_or_else(|| panic!("{name}: missing from curation judge"));
        assert!(rows.next().is_none(), "{name}: repeated curation setup");
        check_live_observations(id, s, p, name == "CV16");
    }
    assert_eq!(verdict.len(), 88);
    assert_eq!(curation.len(), 46);
}

#[test]
fn live_shaped_matches_expectations() {
    let records = corpus();
    for ((id, setup, products), (expected_id, rows)) in
        live_shaped().into_iter().zip(LIVE_EXPECTATIONS)
    {
        assert_eq!(id, expected_id);
        let pairs = verdicts(&setup, &products, &records);
        assert_eq!(pairs.len(), rows.len(), "{id}");
        for ((advisory, subjects, result, questions), pair) in rows.into_iter().zip(&pairs) {
            let at = format!("{id} x {advisory}");
            assert!(pair.advisory().as_str() == advisory, "{at}: advisory order");
            assert_eq!(pair.result().label(), result, "{at}");
            // Name the failing row without printing any unexpected text.
            assert!(pair.questions() == questions, "{at}: pair questions");
            assert_eq!(pair.subjects().len(), subjects.len(), "{at}");
            for (&(subject, want), got) in subjects.iter().zip(pair.subjects()) {
                assert!(
                    subject_label(got.subject()) == subject,
                    "{at}: expected {subject}"
                );
                assert_eq!(got.combined().result().label(), want, "{at}: {subject}");
                let asked = if want == POSSIBLY { questions } else { &[] };
                assert!(got.questions() == asked, "{at}: {subject} questions");
                if id == LS_SHARED
                    && want == POSSIBLY
                    && (LND_ALL.contains(&advisory) || advisory == ALBY)
                {
                    assert!(
                        answers_for(pair, got.subject())
                            == [EntryOutcome::PresenceUnknown(PresenceGap::Unidentified)],
                        "{at}: {subject} must be unidentified"
                    );
                }
            }
            contract(pair);
        }
        println!("{id}: {} exact live-shaped pairs", pairs.len());
    }
}

// ------------------------------------------------------------ the reference

/// One hand-written outcome: a pair after one named operation, derived from
/// the written rules (sections 2.1 to 5.3) and R7's merged presence and answer
/// rules, never copied from a pin or from the matcher: its result, its
/// version and condition labels, and every subject's result, in subject order.
struct Reference {
    setup: &'static str,
    record: &'static str,
    operation: &'static str,
    outcome: Outcome,
    subjects: &'static [(&'static str, &'static str)],
}

/// A pair's three labels, as a reference row states them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Outcome {
    result: &'static str,
    version: &'static str,
    condition: &'static str,
}

const fn out(result: &'static str, version: &'static str, condition: &'static str) -> Outcome {
    Outcome {
        result,
        version,
        condition,
    }
}

const CORE_ONLY_NA: &[(&str, &str)] = &[("Instance(bitcoin-core)", NOT_AFFECTED)];
const CORE_ONLY_PA: &[(&str, &str)] = &[("Instance(bitcoin-core)", POSSIBLY)];
const CORE_ONLY_A: &[(&str, &str)] = &[("Instance(bitcoin-core)", AFFECTED)];

const REFERENCE_OUTCOMES: &[Reference] = &[
    // CVE-2025-62859 on lab-old-synthetic: Core 28.1 is in [0, 29.2), witnessed
    // by the synthetic statement; the owner's peers row on Core's instance
    // (allowlist row 17) makes the required peers call False there, and Core
    // is present and running, so the one subject and the pair are not affected
    // (version `in-range`, condition `not-met`).
    Reference {
        setup: OLD,
        record: C62859,
        operation: "base",
        outcome: out(NOT_AFFECTED, IN, NOT_MET),
        subjects: CORE_ONLY_NA,
    },
    // Without the row, nothing witnesses the call: Unknown, so possibly
    // affected; the version is untouched.
    Reference {
        setup: OLD,
        record: C62859,
        operation: "drop the peers row",
        outcome: out(POSSIBLY, IN, UNKNOWN),
        subjects: CORE_ONLY_PA,
    },
    // With its value lost the row is no witness: the same.
    Reference {
        setup: OLD,
        record: C62859,
        operation: "lose the peers row",
        outcome: out(POSSIBLY, IN, UNKNOWN),
        subjects: CORE_ONLY_PA,
    },
    // Everything else blurred: the row and Core's state fact (its version
    // included) still decide; no product bundles or forks Core here, so its
    // search stays complete.
    Reference {
        setup: OLD,
        record: C62859,
        operation: "blur all but the clearance",
        outcome: out(NOT_AFFECTED, IN, NOT_MET),
        subjects: CORE_ONLY_NA,
    },
    // CVE-2024-49379 on lab-old-synthetic: the synthetic `docker` platform
    // (row 10) excludes umbrelOS, so its one entry is `(Product(umbrelos),
    // Absent)` (version `not-applicable`) and the required
    // `service_running(umbrelos)` is False by that absence (`not-met`).
    Reference {
        setup: OLD,
        record: UMBREL,
        operation: "base",
        outcome: out(NOT_AFFECTED, NA, NOT_MET),
        subjects: &[("Product(umbrelos)", NOT_AFFECTED)],
    },
    // Its bare id has no unknown form, so losing it drops it: no `Setup`
    // platform fact is left, the platform is not checked
    // (`(Platform(umbrelos), PresenceUnknown(NotChecked))`), and both required
    // calls (`service_running`, and the owner row this setup never gave) are
    // Unknown.
    Reference {
        setup: OLD,
        record: UMBREL,
        operation: "lose the platform fact",
        outcome: out(POSSIBLY, UNKNOWN, UNKNOWN),
        subjects: &[("Platform(umbrelos)", POSSIBLY)],
    },
    // CVE-2024-52911 on lab-old-synthetic: 28.1 in [0.14.0, 29.0) and Core
    // running (its only condition): affected.
    Reference {
        setup: OLD,
        record: C52911,
        operation: "base",
        outcome: out(AFFECTED, IN, MET),
        subjects: CORE_ONLY_A,
    },
    // Core's version unreadable: an unknown answer, still running: possibly
    // affected, never cleared.
    Reference {
        setup: OLD,
        record: C52911,
        operation: "blur Core's version",
        outcome: out(POSSIBLY, UNKNOWN, MET),
        subjects: CORE_ONLY_PA,
    },
    // Copy (b), `database_specific: null` (section 5.4's exact pin): the record
    // is uncertain and its conditions are one required `Unreadable` call;
    // Core's in-range answer is a positive and stands: possibly affected,
    // condition `unknown`.
    Reference {
        setup: OLD,
        record: C52911,
        operation: "copy (b): database_specific null",
        outcome: out(POSSIBLY, IN, UNKNOWN),
        subjects: CORE_ONLY_PA,
    },
    // The Coldcard record on lab-regtest: the recorder never looks for
    // devices, so the one subject is `Product(coldcard)` with an unknown
    // presence (version `unknown`); the owner's seed row (row 18) makes the
    // required seed call False (`not-met`) and settles the history gate, whose
    // step 3b exception lets the condition clear it.
    Reference {
        setup: REGTEST,
        record: COLDCARD,
        operation: "base",
        outcome: out(NOT_AFFECTED, UNKNOWN, NOT_MET),
        subjects: &[("Product(coldcard)", NOT_AFFECTED)],
    },
    // Without the row the gate is open and both required calls (the model,
    // which no row can state, and the seed) are Unknown.
    Reference {
        setup: REGTEST,
        record: COLDCARD,
        operation: "drop the seed row",
        outcome: out(POSSIBLY, UNKNOWN, UNKNOWN),
        subjects: &[("Product(coldcard)", POSSIBLY)],
    },
    // CV15c: tapd 0.5.1 is out of [0, 0.5.1) and witnessed, so its own subject
    // clears by version; Lightning Terminal is listed absent; lnd 0.18.4-beta
    // is in range, and tapd's own "on" fact flags the any-client call beside
    // the owner's "off" statement: affected, condition `met`.
    Reference {
        setup: "CV15c",
        record: TAPD,
        operation: "base",
        outcome: out(AFFECTED, IN, MET),
        subjects: &[
            ("Instance(lnd)", AFFECTED),
            ("Instance(tapd)", NOT_AFFECTED),
            ("Product(lightning-terminal)", NOT_AFFECTED),
        ],
    },
    // Without tapd's fact the statement is alone and honest: not affected.
    Reference {
        setup: "CV15c",
        record: TAPD,
        operation: "drop tapd's interceptor fact",
        outcome: out(NOT_AFFECTED, IN, NOT_MET),
        subjects: &[
            ("Instance(lnd)", NOT_AFFECTED),
            ("Instance(tapd)", NOT_AFFECTED),
            ("Product(lightning-terminal)", NOT_AFFECTED),
        ],
    },
    // Without the statement tapd's fact still flags: affected.
    Reference {
        setup: "CV15c",
        record: TAPD,
        operation: "drop the setup's interceptor statement",
        outcome: out(AFFECTED, IN, MET),
        subjects: &[
            ("Instance(lnd)", AFFECTED),
            ("Instance(tapd)", NOT_AFFECTED),
            ("Product(lightning-terminal)", NOT_AFFECTED),
        ],
    },
    // LX: lab-regtest plus a partial xz reading inside Lightning Terminal
    // (presence not checked, 5.6.1 seen), which also blocks its recorded
    // absence. The containers are the five services and Lightning Terminal:
    // Core and Core Lightning (5.4.1) and Nutshell (5.8.1) are installed
    // readings with no row (`Uncorroborated`, version unknown, their own call
    // True); lnd's and strfry's `none` rows are no witnesses
    // (`IncompleteCoverage`); Lightning Terminal's 5.6.1 flags its container
    // (in range), whose own call is Unknown (section 5.2: a container reads
    // only its own package facts); the search is incomplete and the host
    // unchecked (`Product(xz-utils)`). Every subject is possibly affected; the
    // version label is `in-range` and the setup-wide condition `met`.
    Reference {
        setup: "LX",
        record: XZ,
        operation: "base",
        outcome: out(POSSIBLY, IN, MET),
        subjects: &[
            ("Package(xz-utils in bitcoin-core)", POSSIBLY),
            ("Package(xz-utils in core-lightning)", POSSIBLY),
            ("Package(xz-utils in lightning-terminal)", POSSIBLY),
            ("Package(xz-utils in lnd)", POSSIBLY),
            ("Package(xz-utils in nutshell)", POSSIBLY),
            ("Package(xz-utils in strfry)", POSSIBLY),
            ("Product(xz-utils)", POSSIBLY),
        ],
    },
    // Astra M1 r1's setup: lab-old-synthetic with its regtest statement on
    // lnd's instance. lnd 0.18.4-beta is in [0, 0.20.2-beta); lnd's own regtest
    // (a synthetic statement) makes the required chain call False: not
    // affected, `not-met`.
    Reference {
        setup: "chain-on-lnd",
        record: DNS,
        operation: "base",
        outcome: out(NOT_AFFECTED, IN, NOT_MET),
        subjects: &[("Instance(lnd)", NOT_AFFECTED)],
    },
    // A methods-disagree note on `Setup` in the chain area: the call consults
    // `Setup`, so the note blocks the clearance and the call is Unknown.
    Reference {
        setup: "chain-on-lnd",
        record: DNS,
        operation: "add the setup-wide chain note",
        outcome: out(POSSIBLY, IN, UNKNOWN),
        subjects: &[("Instance(lnd)", POSSIBLY)],
    },
];

/// Which judge runs on which case; its "before" is the same pair's base row,
/// and a pinning judge pins the case's own reference row (Judge B the key's).
const VERDICT_JUDGE_CASES: [(&str, &str, &str, &str); 12] = [
    ("judge_b_46_of_46_exact", OLD, C62859, "base"),
    (
        "every_clearance_needs_its_facts",
        OLD,
        C62859,
        "drop the peers row",
    ),
    (
        "every_verdict_clearance_rests_on_a_clearing_value",
        OLD,
        C62859,
        "lose the peers row",
    ),
    (
        "every_verdict_clearance_rests_on_a_clearing_value",
        OLD,
        UMBREL,
        "lose the platform fact",
    ),
    (
        "every_verdict_clearance_is_sufficient",
        OLD,
        C62859,
        "blur all but the clearance",
    ),
    (
        "verdict_unknown_never_moves_toward_not_affected",
        OLD,
        C52911,
        "blur Core's version",
    ),
    (
        "missing_curation_never_clears",
        OLD,
        C52911,
        "copy (b): database_specific null",
    ),
    (
        "every_clearance_needs_its_facts",
        REGTEST,
        COLDCARD,
        "drop the seed row",
    ),
    (
        "every_disagreeing_setup_has_pins",
        "CV15c",
        TAPD,
        "drop tapd's interceptor fact",
    ),
    (
        "every_disagreeing_setup_has_pins",
        "CV15c",
        TAPD,
        "drop the setup's interceptor statement",
    ),
    (
        "partial_readings_and_disagreement_notes_block",
        "LX",
        XZ,
        "base",
    ),
    (
        "setup_wide_chain_notes_reach_the_verdict",
        "chain-on-lnd",
        DNS,
        "add the setup-wide chain note",
    ),
];

/// Each verdict judge, with the rule its test applies: (before, after, pin)
/// holds. Judge B's rule reads all three labels; the others read the result.
type Rule = fn(Outcome, Outcome, Option<Outcome>) -> bool;

const VERDICT_JUDGES: [(&str, Rule); 9] = [
    ("judge_b_46_of_46_exact", |_, after, pin| {
        pin.is_some_and(|p| {
            labels_agree(
                (after.result, after.version, after.condition),
                (p.result, p.version, p.condition),
            )
        })
    }),
    ("every_clearance_needs_its_facts", |before, after, _| {
        needs_its_facts(before.result, after.result, None)
    }),
    (
        "every_verdict_clearance_rests_on_a_clearing_value",
        |before, after, _| needs_its_facts(before.result, after.result, None),
    ),
    (
        "every_verdict_clearance_is_sufficient",
        |before, after, _| is_sufficient(before.result, after.result, None),
    ),
    (
        "verdict_unknown_never_moves_toward_not_affected",
        |before, after, _| monotonic(before.result, after.result, None),
    ),
    ("missing_curation_never_clears", |before, after, _| {
        monotonic(before.result, after.result, None)
    }),
    ("every_disagreeing_setup_has_pins", |_, after, pin| {
        pinned(after.result, after.result, pin.map(|p| p.result))
    }),
    (
        "partial_readings_and_disagreement_notes_block",
        |_, after, pin| pinned(after.result, after.result, pin.map(|p| p.result)),
    ),
    (
        "setup_wide_chain_notes_reach_the_verdict",
        |_, after, pin| pinned(after.result, after.result, pin.map(|p| p.result)),
    ),
];

fn reference(setup: &str, record: &str, operation: &str) -> &'static Reference {
    REFERENCE_OUTCOMES
        .iter()
        .find(|r| r.setup == setup && r.record == record && r.operation == operation)
        .unwrap_or_else(|| panic!("no reference row for {setup} x {record} after {operation}"))
}

/// A subject's name in a reference row.
fn subject_label(s: &AnswerSubject) -> String {
    let named = |i: &gd_core::InstanceRef| {
        if i.instance.as_str().is_empty() {
            i.catalog.as_str().to_string()
        } else {
            format!("{}/{}", i.catalog.as_str(), i.instance.as_str())
        }
    };
    match s {
        AnswerSubject::Instance(i) => format!("Instance({})", named(i)),
        AnswerSubject::Package { inside, product } => {
            format!("Package({} in {})", product.as_str(), named(inside))
        }
        AnswerSubject::Platform(p) => format!("Platform({})", p.as_str()),
        AnswerSubject::Product(p) => format!("Product({})", p.as_str()),
        AnswerSubject::Entry => "Entry".to_string(),
    }
}

/// The key's labels for one Judge B pair.
fn key_outcome(setup: &str, record: &str) -> Outcome {
    let (result, version, condition) = expected_verdicts(setup)
        .remove(record)
        .unwrap_or_else(|| panic!("the key has no {setup} x {record}"));
    let pick = |label: String| {
        [
            AFFECTED,
            POSSIBLY,
            NOT_AFFECTED,
            IN,
            OUT,
            UNKNOWN,
            NA,
            MET,
            NOT_MET,
        ]
        .into_iter()
        .find(|l| *l == label)
        .unwrap_or_else(|| panic!("{setup} x {record}: a label the scorer does not know"))
    };
    out(pick(result), pick(version), pick(condition))
}

/// The matcher, through the same named operations: the three labels and every
/// subject's result, as the reference rows write them.
fn by_the_matcher(
    setup_name: &str,
    record_id: &str,
    operation: &str,
) -> ((String, String, String), Vec<(String, String)>) {
    let (base, facts, products) = match setup_name {
        "CV15c" => {
            let v = condition_variants()
                .into_iter()
                .find(|v| v.short() == "CV15c")
                .unwrap();
            (OLD, v.setup().facts().to_vec(), v.products)
        }
        "LX" => (
            REGTEST,
            regtest_with_lit(Claim::Package {
                product: cid("xz-utils"),
                presence: unknown(FactUnknown::NotChecked),
                version: Observed::Seen(v("5.6.1")),
            }),
            judge_b_products(),
        ),
        "chain-on-lnd" => (OLD, chain_on_lnd(false), judge_b_products()),
        id => (
            if id == OLD { OLD } else { REGTEST },
            setup(id, base_facts(id)).facts().to_vec(),
            judge_b_products(),
        ),
    };
    let mut rec = record(record_id);
    let index = |pick: &dyn Fn(&Fact) -> bool| facts.iter().position(pick).unwrap();
    let after: Vec<Fact> = match operation {
        "base" => facts.clone(),
        "drop the peers row" => apply_drop(
            &facts,
            &[index(&|f| is_setting(f, "p2p_inbound_or_outbound_peers"))],
        ),
        "lose the peers row" | "lose the platform fact" => {
            let i = if operation == "lose the peers row" {
                index(&|f| is_setting(f, "p2p_inbound_or_outbound_peers"))
            } else {
                index(&|f| matches!(f.claim, Claim::Platform { .. }))
            };
            lose_all(&facts, &BTreeSet::from([i]))
        }
        "blur all but the clearance" => {
            let v = match_pair(&setup(base, facts.clone()), &products, &rec);
            let mut kept = indices(v.cleared_by());
            kept.extend(indices(v.support()));
            blur_except(&facts, &kept)
        }
        "blur Core's version" => {
            let i = index(&|f| is_running(f, "bitcoin-core"));
            let mut out = facts.clone();
            out[i] = with_version(&facts[i], unknown(FactUnknown::Unparsable));
            out
        }
        "copy (b): database_specific null" => {
            rec = corpus_copy(record_id, |j| j["database_specific"] = Value::Null)
                .parsed()
                .unwrap()
                .clone();
            facts.clone()
        }
        "drop the seed row" => apply_drop(&facts, &[index(&|f| is_setting(f, SEED))]),
        "drop tapd's interceptor fact" => apply_drop(
            &facts,
            &[index(&|f| {
                f.subject == svc("tapd") && is_setting(f, INTERCEPTOR_KEY)
            })],
        ),
        "drop the setup's interceptor statement" => apply_drop(
            &facts,
            &[index(&|f| {
                f.subject == Subject::Setup && is_setting(f, INTERCEPTOR_KEY)
            })],
        ),
        "add the setup-wide chain note" => chain_on_lnd(true),
        other => panic!("no operation {other}"),
    };
    let v = match_pair(&setup(base, after), &products, &rec);
    let subjects = v
        .subjects()
        .iter()
        .map(|s| {
            (
                subject_label(s.subject()),
                s.combined().result().label().to_string(),
            )
        })
        .collect();
    (labels_of(&v), subjects)
}

/// The outcomes a rule is tried against: every result, version and condition
/// label but the reference's own, one field at a time.
fn other_outcomes(o: Outcome) -> Vec<Outcome> {
    let mut out_list = Vec::new();
    for result in [AFFECTED, POSSIBLY, NOT_AFFECTED] {
        out_list.push(Outcome { result, ..o });
    }
    for version in [IN, OUT, UNKNOWN, NA] {
        out_list.push(Outcome { version, ..o });
    }
    for condition in [MET, NOT_MET, UNKNOWN] {
        out_list.push(Outcome { condition, ..o });
    }
    out_list.retain(|x| *x != o);
    out_list
}

#[test]
fn verdict_judges_pass_the_reference() {
    let mut failures = Vec::new();
    for (judge, setup_name, record_id, operation) in VERDICT_JUDGE_CASES {
        let (_, holds) = VERDICT_JUDGES
            .iter()
            .find(|(name, _)| *name == judge)
            .unwrap_or_else(|| panic!("no judge {judge}"));
        let before = reference(setup_name, record_id, "base").outcome;
        let after = reference(setup_name, record_id, operation).outcome;
        // Judge B pins the key's labels; every other pinning judge its row.
        let pin = if judge == "judge_b_46_of_46_exact" {
            key_outcome(setup_name, record_id)
        } else {
            after
        };
        // The rule holds on the hand-written outcome ...
        if !holds(before, after, Some(pin)) {
            failures.push(format!(
                "{judge}: its rule rejects the reference {setup_name} x {record_id} after {operation}"
            ));
        }
        // ... and rejects at least one other outcome (it has teeth).
        if !other_outcomes(after)
            .into_iter()
            .any(|w| !holds(before, w, Some(pin)))
        {
            failures.push(format!(
                "{judge}: its rule accepts every outcome on {setup_name} x {record_id}"
            ));
        }
    }
    // The matcher gives exactly every hand-written outcome: the three labels
    // and every subject's result.
    for r in REFERENCE_OUTCOMES {
        let (labels, subjects) = by_the_matcher(r.setup, r.record, r.operation);
        let want = (
            r.outcome.result.to_string(),
            r.outcome.version.to_string(),
            r.outcome.condition.to_string(),
        );
        if labels != want {
            failures.push(format!(
                "{} x {} after {}: the matcher {labels:?}, the reference {want:?}",
                r.setup, r.record, r.operation
            ));
        }
        let want_subjects: Vec<(String, String)> = r
            .subjects
            .iter()
            .map(|(s, v)| ((*s).to_string(), (*v).to_string()))
            .collect();
        if subjects != want_subjects {
            failures.push(format!(
                "{} x {} after {}: the matcher's subjects {subjects:?}, the reference {want_subjects:?}",
                r.setup, r.record, r.operation
            ));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn every_verdict_judge_has_a_reference_row() {
    // Every judge that reads verdicts has a rule and a case, Judge B's
    // exact-key judge included, and every case names a judge and a row.
    let with_cases: BTreeSet<&str> = VERDICT_JUDGE_CASES.iter().map(|c| c.0).collect();
    for (name, _) in VERDICT_JUDGES {
        assert!(with_cases.contains(name), "{name}");
    }
    for (judge, setup_name, record_id, operation) in VERDICT_JUDGE_CASES {
        assert!(VERDICT_JUDGES.iter().any(|(n, _)| *n == judge), "{judge}");
        reference(setup_name, record_id, operation);
        reference(setup_name, record_id, "base");
    }
}
