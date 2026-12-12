//! Phase 2.1, PR M8a: the conditions of Guard Dog's own advisories (design
//! M8a, sections 5.2 and 5.4), on small hand-built fact sets and the corpus.
//!
//! Every False a condition gives is a clearing decision: each test checks the
//! value, the exact witnesses where one is pinned, and the fixed-text question
//! of every Unknown.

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
    AnswerSubject, CONDITION_NAMES, ConditionCall, ConditionName, ConditionScope, NewRecord,
    ProductKind, Products, Record, SUBJECTS, Setup, Tri, condition_setting, evaluate_conditions,
    setting_key,
};
use gd_core::{
    Arch, Area, BlindSpotKind, Chain, Claim, Fact, FsKind, HintId, Method, Observed, OutsideText,
    Proto, Reach, SensorId, ServiceState, SettingId, SettingValue, Source as FactSource, Subject,
    UnknownReason as FactUnknown,
};
use serde_json::{Value, json};

// ------------------------------------------------------------ helpers

const UNIT: &str = "unit";
const GENERIC: &str =
    "This advisory has a condition Guard Dog can't check yet. Does it apply to this setup?";
const HISTORY: &str = "Was any wallet seed used in this setup created on a Coldcard Mk2, Mk3, Mk4, Mk5 or Q with affected firmware, at any time, even if that device is gone?";
const INTERCEPTOR: &str = "Does any program use LND's invoice HTLC interceptor here (tapd, Lightning Terminal or any other HtlcModifier client)?";
const CHAIN: &str = "Which chain is this node on: main, testnet3, testnet4, signet or regtest?";

fn products() -> Products {
    judge_b_products()
}

fn unit(facts: Vec<Fact>) -> Setup {
    Setup::new(setup_id(UNIT), facts).unwrap()
}

/// A synthetic statement (the `Fixture` sensor, back end `Fake`).
fn ff(subject: Subject, claim: Claim) -> Fact {
    fact(subject, claim, fake(SensorId::Fixture))
}

fn on(catalog: &str, name: &str) -> Subject {
    Subject::Service(inst(catalog, name))
}

fn run(id: &str) -> Fact {
    ff(svc(id), running(id, "1.0.0", Method::UserEntered))
}

fn run_b(id: &str, name: &str) -> Fact {
    ff(on(id, name), running(id, "1.0.0", Method::UserEntered))
}

fn stopped(id: &str) -> Fact {
    ff(
        svc(id),
        service_claim(
            id,
            Observed::Seen(ServiceState::Stopped),
            Observed::Seen(v("1.0.0")),
            Method::UserEntered,
        ),
    )
}

fn gone(id: &str) -> Fact {
    ff(svc(id), not_found(id, "listed", Method::UserEntered))
}

fn setting_from(subject: Subject, key: &str, value: SettingValue, source: FactSource) -> Fact {
    fact(
        subject,
        Claim::Setting {
            key: SettingId::parse(key).unwrap(),
            value: Observed::Seen(value),
        },
        source,
    )
}

fn setting(subject: Subject, key: &str, value: SettingValue) -> Fact {
    setting_from(subject, key, value, fake(SensorId::Fixture))
}

fn chain(subject: Subject, c: Chain) -> Fact {
    ff(subject, Claim::Chain(Observed::Seen(c)))
}

fn exposure(subject: Subject, port: u16, proto: Proto, reach: Reach) -> Fact {
    ff(
        subject,
        Claim::Exposure {
            port,
            proto,
            reach: Observed::Seen(reach),
        },
    )
}

fn instance(catalog: &str) -> AnswerSubject {
    AnswerSubject::Instance(inst(catalog, ""))
}

/// The call at `index` of `id`'s conditions in `scope`.
fn call_of(setup: &Setup, rec: &Record, index: usize, scope: ConditionScope) -> ConditionCall {
    let report = evaluate_conditions(setup, &products(), rec, scope);
    report
        .calls()
        .iter()
        .find(|c| c.index() == index)
        .cloned()
        .unwrap_or_else(|| panic!("no call {index}"))
}

fn call(setup: &Setup, id: &str, index: usize, scope: ConditionScope) -> ConditionCall {
    call_of(setup, &record(id), index, scope)
}

/// The value, with the contract every call keeps: a question exactly when
/// Unknown, and a witness whenever False.
#[track_caller]
fn is(c: &ConditionCall, want: Tri) {
    assert_eq!(c.value(), want, "{c:?}");
    assert_eq!(c.question().is_some(), want == Tri::Unknown, "{c:?}");
    if want == Tri::False {
        assert!(!c.deciding().is_empty(), "a False with no witness: {c:?}");
    }
}

/// The positions of the facts a call rests on.
fn refs(c: &ConditionCall) -> Vec<u32> {
    c.deciding().iter().map(|d| d.fact().index()).collect()
}

/// The positions of the facts of `setup` that `pick` selects.
fn index_of(setup: &Setup, pick: impl Fn(&Fact) -> bool) -> Vec<u32> {
    setup
        .facts()
        .iter()
        .enumerate()
        .filter(|(_, f)| pick(f))
        .map(|(i, _)| u32::try_from(i).unwrap())
        .collect()
}

fn is_setting(f: &Fact) -> bool {
    matches!(f.claim, Claim::Setting { .. })
}

fn conditions_of(j: &mut Value) -> &mut Vec<Value> {
    j["database_specific"]["guard_dog"]["conditions"]
        .as_array_mut()
        .unwrap()
}

/// A corpus file edited by the test, read as a new corpus record under
/// `new_id` (its rows come from its own bytes, so only the shape checks see
/// the edit).
fn new_record(id: &str, new_id: &str, edit: impl FnOnce(&mut Value)) -> Record {
    let mut j = corpus_json(id);
    j["id"] = json!(new_id);
    edit(&mut j);
    Record::__test_only_parse_as_new_corpus_record(j.to_string().as_bytes(), NewRecord::default())
        .unwrap()
}

/// The checks every setting-backed name passes, on the condition at `index` of
/// `id`, for the instance `""` of `catalog`: Unknown with no fact of its kind
/// (with `question`), True, False with exactly the statement as its witness, a
/// setup-wide statement binding too, False only from a clearing source, False
/// only from a fact bound to this instance, and a named value never a boolean.
fn setting_cases(id: &str, index: usize, key: &str, catalog: &str, question: &str) {
    let subject = instance(catalog);
    let scope = ConditionScope::Subject(&subject);
    let with = |extra: Vec<Fact>| {
        let mut facts = vec![run(catalog)];
        facts.extend(extra);
        unit(facts)
    };
    let c = call(&with(vec![]), id, index, scope);
    is(&c, Tri::Unknown);
    assert_eq!(c.question(), Some(question));
    let c = call(
        &with(vec![setting(svc(catalog), key, SettingValue::Enabled)]),
        id,
        index,
        scope,
    );
    is(&c, Tri::True);
    let s = with(vec![setting(svc(catalog), key, SettingValue::Disabled)]);
    let c = call(&s, id, index, scope);
    is(&c, Tri::False);
    assert_eq!(refs(&c), index_of(&s, is_setting));
    let s = with(vec![setting(Subject::Setup, key, SettingValue::Disabled)]);
    let c = call(&s, id, index, scope);
    is(&c, Tri::False);
    assert_eq!(refs(&c), index_of(&s, is_setting));
    // False needs a clearing source: a service's own reply has no row.
    let c = call(
        &with(vec![setting_from(
            svc(catalog),
            key,
            SettingValue::Disabled,
            fake(SensorId::BitcoindRpc),
        )]),
        id,
        index,
        scope,
    );
    is(&c, Tri::Unknown);
    // False needs a fact bound to this instance.
    let c = call(
        &with(vec![
            run_b(catalog, "b"),
            setting(on(catalog, "b"), key, SettingValue::Disabled),
        ]),
        id,
        index,
        scope,
    );
    is(&c, Tri::Unknown);
    // A named value is neither on nor off.
    let named = SettingValue::Named(SettingId::parse("other").unwrap());
    is(
        &call(
            &with(vec![setting(svc(catalog), key, named)]),
            id,
            index,
            scope,
        ),
        Tri::Unknown,
    );
}

// ------------------------------------------------------------ the names

/// The conditions of a corpus file whose name this version does not read,
/// each named by the reviewed id and its index (never the file's text).
fn unread_condition_names(id: &str, j: &mut Value) -> Vec<String> {
    conditions_of(j)
        .iter()
        .enumerate()
        .filter(|(_, c)| !CONDITION_NAMES.contains(&c["fact"].as_str().unwrap_or_default()))
        .map(|(i, _)| format!("{id}: condition {i} has a name this version does not read"))
        .collect()
}

/// The conditions of a corpus file whose `service` no product resolves, each
/// named by the reviewed id and its index.
fn unresolved_condition_services(id: &str, j: &mut Value, p: &Products) -> Vec<String> {
    conditions_of(j)
        .iter()
        .enumerate()
        .filter(|(_, c)| {
            c.get("service")
                .is_some_and(|s| p.resolve(s.as_str().unwrap_or_default()).is_none())
        })
        .map(|(i, _)| format!("{id}: condition {i} names a service no product resolves"))
        .collect()
}

#[test]
fn every_condition_name_in_the_corpus_is_handled() {
    let mut names = BTreeSet::new();
    for id in ALL_IDS {
        let mut j = corpus_json(id);
        let unread = unread_condition_names(id, &mut j);
        assert!(unread.is_empty(), "{unread:#?}");
        for c in conditions_of(&mut j).iter() {
            names.insert(c["fact"].as_str().unwrap().to_string());
        }
    }
    let distinct: BTreeSet<&str> = CONDITION_NAMES.iter().copied().collect();
    assert_eq!(distinct.len(), 19, "distinct_condition_name_count_is_19");
    assert_eq!(names.len(), 19, "the corpus uses every name");
    // None parses to Unreadable, on both Judge B setups.
    let p = products();
    for id in [OLD, REGTEST] {
        let s = setup(id, base_facts(id));
        for rec in corpus() {
            let mut j = corpus_json(rec.reviewed_id().unwrap());
            let written = conditions_of(&mut j).clone();
            let report = evaluate_conditions(&s, &p, &rec, ConditionScope::Setup);
            assert_eq!(
                report.calls().len(),
                written.len(),
                "{:?}",
                rec.reviewed_id()
            );
            for (c, w) in report.calls().iter().zip(&written) {
                assert_ne!(c.name(), ConditionName::Unreadable, "{c:?}");
                assert!(
                    Some(c.name().as_str()) == w["fact"].as_str(),
                    "{:?}: condition {} reads as another name",
                    rec.reviewed_id(),
                    c.index()
                );
            }
        }
    }
}

#[test]
fn every_setting_key_is_a_valid_setting_id() {
    let mut keys = BTreeSet::new();
    let mut check = |name: &str, subject: Option<&str>| {
        let key = setting_key(name, subject).unwrap_or_else(|| panic!("{name} {subject:?}"));
        assert!(key.as_str().len() <= 40, "{}", key.as_str());
        assert_eq!(SettingId::parse(key.as_str()).unwrap(), key);
        assert!(keys.insert(key.as_str().to_string()), "two inputs, one key");
        for holds in [true, false] {
            let want = if holds {
                SettingValue::Enabled
            } else {
                SettingValue::Disabled
            };
            assert_eq!(
                condition_setting(name, subject, holds),
                Some((key.clone(), want))
            );
        }
    };
    for row in SUBJECTS {
        if row.name == "package_installed" {
            continue;
        }
        check(row.name, Some(row.text));
    }
    let subject_free = [
        "accepts_inbound_p2p",
        "p2p_inbound_or_outbound_peers",
        "node_builds_block_templates",
        "multi_store_server",
        "owner_may_open_untrusted_links",
        "seed_generated_on_firmware_in_range",
        "seed_built_with_50_or_more_dice_rolls",
        "payment_state_trusted_for_fulfilment",
    ];
    for name in subject_free {
        check(name, None);
        assert_eq!(setting_key(name, None).unwrap().as_str(), name);
        assert_eq!(
            setting_key(name, Some("x")),
            None,
            "{name} takes no subject"
        );
    }
    assert_eq!(keys.len(), SUBJECTS.len() - 1 + subject_free.len());
    assert_eq!(
        setting_key("hardware_model", Some("Mk2,Mk3,Mk4,Mk5,Q"))
            .unwrap()
            .as_str(),
        "hardware_model__coldcard_mk2_q"
    );
    assert_eq!(
        setting_key("option_disabled", Some("nobootstrap"))
            .unwrap()
            .as_str(),
        "option_disabled__nobootstrap"
    );
    // Not setting-backed, an unknown name, or a subject-taking name without a
    // known subject: no key.
    for name in [
        "service_running",
        "chain",
        "package_installed",
        "port_exposed_to_internet",
        "platform",
        "web_ui_reachable_from_internet",
        "no_such_condition",
    ] {
        assert_eq!(setting_key(name, None), None, "{name}");
    }
    assert_eq!(
        setting_key("package_installed", Some("xz-utils or liblzma")),
        None
    );
    assert_eq!(setting_key("option_enabled", None), None);
    assert_eq!(setting_key("option_enabled", Some("-nosuchoption")), None);
    assert_eq!(setting_key("hardware_model", Some("Mk4")), None);
    assert_eq!(condition_setting("chain", None, true), None);
    // 13 of the 19 names are setting-backed.
    let backed = CONDITION_NAMES
        .iter()
        .filter(|n| {
            setting_key(n, None).is_some()
                || SUBJECTS
                    .iter()
                    .any(|r| r.name == **n && setting_key(n, Some(r.text)).is_some())
        })
        .count();
    assert_eq!(backed, 13);
}

#[test]
fn settings_ask_their_whole_proposition() {
    // Each label is the whole proposition an owner's answer to its key's
    // question clears, beside its advisory text.
    let pinned: Vec<(&str, &str, &str, &str, Option<bool>)> = vec![
        (
            "option_enabled",
            "-blocksonly",
            "blocksonly",
            "-blocksonly",
            Some(true),
        ),
        (
            "option_enabled",
            "invoice HTLC interceptor (or any HtlcModifier RPC client)",
            "htlc_interceptor",
            "any program that intercepts LND's invoice HTLCs (an HtlcModifier client: tapd, Lightning Terminal or anything else)",
            Some(false),
        ),
        (
            "option_disabled",
            "nobootstrap",
            "nobootstrap",
            "nobootstrap",
            Some(true),
        ),
        ("backend_in_use", "lnd", "lnd", "LND", Some(true)),
        ("backend_in_use", "eclair", "eclair", "Eclair", Some(true)),
        (
            "feature_enabled",
            "NUT-14 hash-locked tokens",
            "nut14",
            "NUT-14 hash-locked tokens",
            Some(true),
        ),
        (
            "package_installed",
            "xz-utils or liblzma",
            "xz-utils",
            "xz-utils or liblzma",
            None,
        ),
        (
            "hardware_model",
            "Mk2,Mk3,Mk4,Mk5,Q",
            "coldcard_mk2_q",
            "a Coldcard Mk2, Mk3, Mk4, Mk5 or Q",
            None,
        ),
    ];
    let table: Vec<(&str, &str, &str, &str, Option<bool>)> = SUBJECTS
        .iter()
        .map(|r| (r.name, r.text, r.slug, r.label, r.absence_clears))
        .collect();
    assert_eq!(table, pinned);
    // The any-client row asks about every client, not tapd's own setting.
    let s = unit(vec![run("lnd"), gone("tapd")]);
    let lnd = instance("lnd");
    let c = call(&s, TAPD, 1, ConditionScope::Subject(&lnd));
    is(&c, Tri::Unknown);
    assert_eq!(c.question(), Some(INTERCEPTOR));
}

#[test]
fn tri_and_or_and_labels() {
    use Tri::{False as F, True as T, Unknown as U};
    for (a, b, and, or) in [
        (T, T, T, T),
        (T, F, F, T),
        (T, U, U, T),
        (F, F, F, F),
        (F, U, F, U),
        (U, U, U, U),
    ] {
        assert_eq!(a.and(b), and);
        assert_eq!(b.and(a), and);
        assert_eq!(a.or(b), or);
        assert_eq!(b.or(a), or);
    }
    assert_eq!(
        [T.label(), F.label(), U.label()],
        ["met", "not-met", "unknown"]
    );
}

// ------------------------------------------------------------ shapes

#[test]
fn unknown_names_and_shapes_are_unknown() {
    type Edit = fn(&mut Value);
    let cases: [(&str, &str, Edit, usize); 10] = [
        (
            C52911,
            "extra-name",
            |j| conditions_of(j).push(json!({"fact": "chain_has_dns_seeds"})),
            1,
        ),
        (
            C52911,
            "required-yes",
            |j| conditions_of(j)[0]["required"] = json!("yes"),
            0,
        ),
        (
            C52911,
            "extra-key",
            |j| conditions_of(j)[0]["severity"] = json!(1),
            0,
        ),
        (
            C52911,
            "no-such-product",
            |j| conditions_of(j)[0]["service"] = json!("no-such-product"),
            0,
        ),
        (
            C52911,
            "object",
            |j| j["database_specific"]["guard_dog"]["conditions"] = json!({}),
            0,
        ),
        (
            DNS,
            "chain-no-tokens",
            |j| conditions_of(j)[2] = json!({"fact": "chain", "required": true}),
            2,
        ),
        (
            DNS,
            "chain-empty",
            |j| conditions_of(j)[2] = json!({"fact": "chain", "any_of": []}),
            2,
        ),
        (
            C117346,
            "platform-empty",
            |j| conditions_of(j)[1] = json!({"fact": "platform", "any_of": []}),
            1,
        ),
        (
            C52911,
            "no-service",
            |j| conditions_of(j)[0] = json!({"fact": "service_running"}),
            0,
        ),
        (
            C52911,
            "curation",
            |j| j["database_specific"]["guard_dog"] = json!("x"),
            0,
        ),
    ];
    let p = products();
    let old = setup(OLD, base_facts(OLD));
    for (id, name, edit, index) in cases {
        // Read against the reviewed rows (the edit differs from them), and as a
        // new record whose rows are its own (only the shape checks see it).
        let copy = corpus_copy(id, edit);
        let corpus_id = copy.parsed().unwrap().clone();
        let new = new_record(id, &format!("x_test-shape-{name}"), edit);
        for rec in [corpus_id, new] {
            let report = evaluate_conditions(&old, &p, &rec, ConditionScope::Setup);
            let c = report
                .calls()
                .iter()
                .find(|c| c.index() == index)
                .unwrap_or_else(|| panic!("{name}: no call {index}"));
            assert_eq!(c.name(), ConditionName::Unreadable, "{name} {rec:?}");
            assert_eq!(c.value(), Tri::Unknown, "{name}");
            assert_eq!(c.question(), Some(GENERIC), "{name}");
            assert!(c.deciding().is_empty(), "{name}");
            if matches!(name, "object" | "curation") {
                assert_eq!(
                    report.calls().len(),
                    1,
                    "{name}: one call for the whole list"
                );
                assert!(c.required(), "{name}");
            }
        }
        // Every one is damage, read against the rows or as a new record, except
        // a well-formed service the catalog does not resolve (catalog drift).
        assert!(copy.parsed().unwrap().__test_only_damaged(&p), "{name}");
        let new = new_record(id, &format!("x_test-shape-{name}"), edit);
        assert_eq!(
            new.__test_only_damaged(&p),
            name != "no-such-product",
            "{name}"
        );
    }
    // The corpus as shipped is not damaged, and a new record equal to its file
    // is not either.
    for rec in corpus() {
        assert!(!rec.__test_only_damaged(&p), "{:?}", rec.reviewed_id());
    }
    assert!(!new_record(C52911, "x_test-shape-intact", |_| {}).__test_only_damaged(&p));
}

#[test]
fn sibling_rule_reads_the_reviewed_relation() {
    let question = "This advisory is about Fedimint guardian (fedimintd), and it says Fedimint gateway (gatewayd) may be affected too. Guard Dog could not rule out Fedimint gateway (gatewayd) here. Does the fix apply to it?";
    let gateway = instance("gatewayd");
    let gateway_product = AnswerSubject::Product(cid("gatewayd"));
    let guardian = AnswerSubject::Product(cid("fedimintd"));
    let p = products();
    // gatewayd runs and fedimintd is witnessed absent: the required
    // `service_running(fedimintd)` can't clear gatewayd's subject or the setup.
    let s = unit(vec![gone("fedimintd"), run("gatewayd")]);
    for scope in [ConditionScope::Setup, ConditionScope::Subject(&gateway)] {
        let c = call(&s, FEDIMINT, 0, scope);
        is(&c, Tri::Unknown);
        assert_eq!(c.question(), Some(question));
        is(&call(&s, FEDIMINT, 1, scope), Tri::True);
    }
    // The rule fires for a gatewayd Guard Dog could not read, too (CV11b).
    let unread = ff(
        svc("gatewayd"),
        service_claim(
            "gatewayd",
            unknown(gd_core::UnknownReason::NoReply),
            Observed::Seen(v("0.10.0")),
            Method::UserEntered,
        ),
    );
    let s = unit(vec![gone("fedimintd"), unread]);
    let c = call(&s, FEDIMINT, 0, ConditionScope::Setup);
    is(&c, Tri::Unknown);
    assert_eq!(c.question(), Some(question));
    let c = call(&s, FEDIMINT, 0, ConditionScope::Subject(&gateway_product));
    is(&c, Tri::Unknown);
    // With gatewayd witnessed absent too, nothing may be affected: False.
    let s = unit(vec![gone("fedimintd"), gone("gatewayd")]);
    let c = call(&s, FEDIMINT, 0, ConditionScope::Setup);
    is(&c, Tri::False);
    assert_eq!(refs(&c), index_of(&s, |f| f.subject == svc("fedimintd")));
    // The relation comes from the reviewed rows, never the parse: damage to the
    // optional item, or its service changed, leaves the rule in force.
    let s = unit(vec![gone("fedimintd"), run("gatewayd")]);
    let edits: [fn(&mut Value); 2] = [
        |j| conditions_of(j)[1]["servise"] = json!("lnd"),
        |j| conditions_of(j)[1]["service"] = json!("lnd"),
    ];
    for edit in edits {
        let copy = corpus_copy(FEDIMINT, edit).parsed().unwrap().clone();
        let report = evaluate_conditions(&s, &p, &copy, ConditionScope::Setup);
        let calls = report.calls();
        assert_eq!(calls[1].name(), ConditionName::Unreadable);
        assert!(
            !calls[1].required(),
            "the item keeps its reviewed optionality"
        );
        assert_eq!(calls[0].value(), Tri::Unknown);
        assert_eq!(calls[0].question(), Some(question));
        assert_eq!(report.required(), Tri::Unknown);
    }
    // fedimintd's own absent product subject: nothing is bound to it (and its
    // version is not applicable anyway).
    let c = call(&s, FEDIMINT, 0, ConditionScope::Subject(&guardian));
    is(&c, Tri::Unknown);
}

#[test]
fn required_comes_from_the_rows() {
    let p = products();
    let s = unit(vec![run("bitcoin-core")]);
    // An unlisted item marked optional in the file stays required, and is damage.
    let copy = corpus_copy(C52911, |j| conditions_of(j)[0]["required"] = json!(false));
    let rec = copy.parsed().unwrap().clone();
    let report = evaluate_conditions(&s, &p, &rec, ConditionScope::Setup);
    assert_eq!(report.calls()[0].name(), ConditionName::Unreadable);
    assert!(report.calls()[0].required());
    assert_eq!(report.required(), Tri::Unknown);
    assert!(rec.__test_only_damaged(&p));
    // A listed optional item whose `required` key is removed stays optional.
    let copy = corpus_copy(C35202, |j| {
        conditions_of(j)[1]
            .as_object_mut()
            .unwrap()
            .remove("required");
    });
    let rec = copy.parsed().unwrap().clone();
    let report = evaluate_conditions(&s, &p, &rec, ConditionScope::Setup);
    assert_eq!(report.calls()[1].name(), ConditionName::Unreadable);
    assert!(!report.calls()[1].required());
    assert_eq!(
        report.required(),
        Tri::True,
        "service_running alone decides"
    );
    assert!(rec.__test_only_damaged(&p));
    // The intact records: every row's optionality, as the file says.
    for rec in corpus() {
        let mut j = corpus_json(rec.reviewed_id().unwrap());
        let written = conditions_of(&mut j).clone();
        let report = evaluate_conditions(&s, &p, &rec, ConditionScope::Setup);
        for (c, w) in report.calls().iter().zip(&written) {
            assert_eq!(c.required(), w["required"].as_bool().unwrap_or(true));
        }
    }
}

#[test]
fn corpus_condition_services_resolve() {
    let p = products();
    let mut seen = 0;
    for id in ALL_IDS {
        let mut j = corpus_json(id);
        let unresolved = unresolved_condition_services(id, &mut j, &p);
        assert!(unresolved.is_empty(), "{unresolved:#?}");
        seen += conditions_of(&mut j)
            .iter()
            .filter(|c| c.get("service").is_some())
            .count();
    }
    assert!(seen > 20, "{seen}");
}

/// The corpus judges name a record by its reviewed id and a condition by its
/// index, never by the file's own text (Astra M3 r1; the rule R7's round 1
/// set for the pin judge): a copy whose condition name and service are a
/// marker is reported, and no report repeats the marker.
#[test]
fn condition_judges_name_places_not_text() {
    const MARKER: &str = "review-marker";
    let mut j = corpus_json(DNS);
    conditions_of(&mut j)[0]["fact"] = json!(MARKER);
    conditions_of(&mut j)[1]["service"] = json!(MARKER);
    let names = unread_condition_names(DNS, &mut j);
    let services = unresolved_condition_services(DNS, &mut j, &products());
    assert_eq!((names.len(), services.len()), (1, 1));
    assert!(
        names.iter().chain(&services).all(|m| !m.contains(MARKER)),
        "a judge's report repeats the file's text"
    );
}

#[test]
fn corpus_records_all_have_conditions() {
    for id in ALL_IDS {
        let j = corpus_json(id);
        let list = j["database_specific"]["guard_dog"]["conditions"].as_array();
        assert!(list.is_some_and(|l| !l.is_empty()), "{id}");
    }
}

// ------------------------------------------------------------ binding

#[test]
fn conditions_bind_to_their_instance() {
    let key = "p2p_inbound_or_outbound_peers";
    let s = unit(vec![
        run("bitcoin-core"),
        run_b("bitcoin-core", "b"),
        setting(svc("bitcoin-core"), key, SettingValue::Disabled),
    ]);
    let base = instance("bitcoin-core");
    let b = AnswerSubject::Instance(inst("bitcoin-core", "b"));
    is(
        &call(&s, C62859, 1, ConditionScope::Subject(&b)),
        Tri::Unknown,
    );
    is(
        &call(&s, C62859, 1, ConditionScope::Subject(&base)),
        Tri::False,
    );
    is(&call(&s, C62859, 1, ConditionScope::Setup), Tri::Unknown);
    // A chain fact only on Core's instance says nothing about LND's chain.
    let s = unit(vec![
        run("bitcoin-core"),
        run("lnd"),
        chain(svc("bitcoin-core"), Chain::Regtest),
    ]);
    let lnd = instance("lnd");
    is(
        &call(&s, DNS, 2, ConditionScope::Subject(&lnd)),
        Tri::Unknown,
    );
    is(
        &call(&s, DNS, 2, ConditionScope::Subject(&base)),
        Tri::False,
    );
    // A subject with no instance binds no condition fact: a setup-wide
    // statement clears the setup's call, never a `Product` or `Entry` subject's;
    // the seed history is the one exception.
    let s = unit(vec![
        run("lnd"),
        gone("bitcoin-core"),
        chain(Subject::Setup, Chain::Regtest),
        setting(
            Subject::Setup,
            "option_disabled__nobootstrap",
            SettingValue::Disabled,
        ),
        setting(
            Subject::Setup,
            "seed_generated_on_firmware_in_range",
            SettingValue::Disabled,
        ),
    ]);
    let product = AnswerSubject::Product(cid("lnd"));
    let entry = AnswerSubject::Entry;
    is(&call(&s, DNS, 2, ConditionScope::Setup), Tri::False);
    is(&call(&s, DNS, 1, ConditionScope::Setup), Tri::False);
    for subject in [&product, &entry] {
        let scope = ConditionScope::Subject(subject);
        is(&call(&s, DNS, 2, scope), Tri::Unknown);
        is(&call(&s, DNS, 1, scope), Tri::Unknown);
        is(&call(&s, C52911, 0, scope), Tri::Unknown);
        is(&call(&s, COLDCARD, 1, scope), Tri::False);
    }
}

// ------------------------------------------------------------ one test per name

#[test]
fn cond_service_running() {
    let core = instance("bitcoin-core");
    let own = ConditionScope::Subject(&core);
    let s = unit(vec![run("bitcoin-core")]);
    is(&call(&s, C52911, 0, own), Tri::True);
    is(&call(&s, C52911, 0, ConditionScope::Setup), Tri::True);
    // Unknown with no fact at all.
    let c = call(&unit(vec![]), C52911, 0, ConditionScope::Setup);
    is(&c, Tri::Unknown);
    assert_eq!(
        c.question(),
        Some("Is Bitcoin Core running here? Guard Dog did not check for it.")
    );
    // False: witnessed absent, with the absence witness.
    let s = unit(vec![gone("bitcoin-core")]);
    let c = call(&s, C52911, 0, ConditionScope::Setup);
    is(&c, Tri::False);
    assert_eq!(refs(&c), vec![0]);
    // False needs a clearing source.
    let reply = fact(
        svc("bitcoin-core"),
        not_found("bitcoin-core", "listed", Method::ServiceReply),
        fake(SensorId::Nip11),
    );
    is(
        &call(&unit(vec![reply]), C52911, 0, ConditionScope::Setup),
        Tri::Unknown,
    );
    // False needs every instance witnessed: `b` is named, nobody read its state.
    let s = unit(vec![
        gone("bitcoin-core"),
        chain(on("bitcoin-core", "b"), Chain::Regtest),
    ]);
    is(&call(&s, C52911, 0, ConditionScope::Setup), Tri::Unknown);
    // Only stopped: asked, and the instance itself is never False.
    let s = unit(vec![stopped("bitcoin-core")]);
    for scope in [own, ConditionScope::Setup] {
        let c = call(&s, C52911, 0, scope);
        is(&c, Tri::Unknown);
        assert_eq!(
            c.question(),
            Some("Bitcoin Core is installed but stopped. Will it be started again?")
        );
    }
    // A bundle component never counts as the service running.
    let s = unit(vec![gone("lnd"), run("lightning-terminal")]);
    let lit = instance("lightning-terminal");
    for scope in [ConditionScope::Setup, ConditionScope::Subject(&lit)] {
        let c = call(&s, BRONTIDE, 0, scope);
        is(&c, Tri::Unknown);
        assert_eq!(
            c.question(),
            Some("Does Lightning Terminal run its own LND here?")
        );
    }
    // A presence nobody could read asks the presence question.
    let s = unit(vec![ff(
        svc("bitcoin-core"),
        service_claim(
            "bitcoin-core",
            unknown(gd_core::UnknownReason::NoReply),
            unknown(gd_core::UnknownReason::NoReply),
            Method::UserEntered,
        ),
    )]);
    let c = call(&s, C52911, 0, own);
    is(&c, Tri::Unknown);
    assert_eq!(
        c.question(),
        Some("Is Bitcoin Core running here? Guard Dog could not tell.")
    );
}

#[test]
fn cond_chain() {
    let lnd = instance("lnd");
    let scope = ConditionScope::Subject(&lnd);
    let with = |extra: Vec<Fact>| {
        let mut facts = vec![run("lnd")];
        facts.extend(extra);
        unit(facts)
    };
    let c = call(&with(vec![]), DNS, 2, scope);
    is(&c, Tri::Unknown);
    assert_eq!(
        c.question(),
        Some("Which chain is this node on: main, testnet3, testnet4, signet or regtest?")
    );
    is(
        &call(
            &with(vec![chain(Subject::Setup, Chain::Signet)]),
            DNS,
            2,
            scope,
        ),
        Tri::True,
    );
    let s = with(vec![chain(Subject::Setup, Chain::Regtest)]);
    let c = call(&s, DNS, 2, scope);
    is(&c, Tri::False);
    assert_eq!(
        refs(&c),
        index_of(&s, |f| matches!(f.claim, Claim::Chain(_)))
    );
    is(
        &call(
            &with(vec![chain(svc("lnd"), Chain::Regtest)]),
            DNS,
            2,
            scope,
        ),
        Tri::False,
    );
    // False needs a clearing source.
    let reply = fact(
        Subject::Setup,
        Claim::Chain(Observed::Seen(Chain::Regtest)),
        fake(SensorId::BitcoindRpc),
    );
    is(&call(&with(vec![reply]), DNS, 2, scope), Tri::Unknown);
    // False needs a fact bound to this instance; a listed chain anywhere flags.
    is(
        &call(
            &with(vec![chain(svc("bitcoin-core"), Chain::Regtest)]),
            DNS,
            2,
            scope,
        ),
        Tri::Unknown,
    );
    is(
        &call(
            &with(vec![chain(svc("bitcoin-core"), Chain::Main)]),
            DNS,
            2,
            scope,
        ),
        Tri::True,
    );
    // A specific positive beats a setup-wide negative.
    let s = with(vec![
        chain(Subject::Setup, Chain::Regtest),
        chain(svc("lnd"), Chain::Signet),
    ]);
    is(&call(&s, DNS, 2, scope), Tri::True);
    // A token Guard Dog does not know never lets a chain clear.
    let rec = new_record(DNS, "x_test-chain-mainnet", |j| {
        conditions_of(j)[2]["any_of"] = json!(["mainnet"]);
    });
    let c = call_of(
        &with(vec![chain(Subject::Setup, Chain::Regtest)]),
        &rec,
        2,
        scope,
    );
    is(&c, Tri::Unknown);
}

/// A methods-disagree note on any subject a chain call consults blocks its
/// clearance (design section 2.1, step 1: the subject and the subject of
/// every consulted fact; section 2.2: an instance's chain call consults its
/// own facts and the setup-wide ones), even when no chain fact sits on that
/// subject: a setup-wide note beside lnd's own regtest (Astra M1 r1, the class
/// of R7's storage case).
#[test]
fn chain_notes_on_every_consulted_subject_block() {
    let lnd = instance("lnd");
    let scope = ConditionScope::Subject(&lnd);
    let note = |on: Subject, area: Area, what: BlindSpotKind| {
        ff(
            on,
            Claim::BlindSpot {
                area,
                what,
                hint: HintId::parse("methods-disagree").unwrap(),
            },
        )
    };
    let with = |extra: Vec<Fact>| {
        let mut facts = vec![run("lnd"), chain(svc("lnd"), Chain::Regtest)];
        facts.extend(extra);
        unit(facts)
    };
    // lnd's own regtest clears alone.
    let s = with(vec![]);
    is(&call(&s, DNS, 2, scope), Tri::False);
    is(&call(&s, DNS, 2, ConditionScope::Setup), Tri::False);
    // A setup-wide note in the chain area blocks it, for the subject and setup-wide.
    let s = with(vec![note(
        Subject::Setup,
        Area::Chain,
        BlindSpotKind::MethodsDisagree,
    )]);
    for scope in [scope, ConditionScope::Setup] {
        let c = call(&s, DNS, 2, scope);
        is(&c, Tri::Unknown);
        assert_eq!(c.question(), Some(CHAIN));
    }
    // A note on another instance, in another area, or of a kind that records
    // no disagreement leaves the clearance.
    for n in [
        note(
            svc("bitcoin-core"),
            Area::Chain,
            BlindSpotKind::MethodsDisagree,
        ),
        note(
            Subject::Setup,
            Area::Services,
            BlindSpotKind::MethodsDisagree,
        ),
        note(Subject::Setup, Area::Chain, BlindSpotKind::NoReply),
    ] {
        is(&call(&with(vec![n]), DNS, 2, scope), Tri::False);
    }
}

#[test]
fn cond_package_installed() {
    let scope = ConditionScope::Setup;
    let question = "Which xz-utils or liblzma version, if any, is installed where these services run, or on the host?";
    let c = call(&unit(vec![]), XZ, 0, scope);
    is(&c, Tri::Unknown);
    assert_eq!(c.question(), Some(question));
    let mut facts = all_absent_but(&["lnd"]);
    facts.push(run("lnd"));
    let c = call(&unit(facts.clone()), XZ, 0, scope);
    is(&c, Tri::Unknown);
    assert_eq!(c.question(), Some(question));
    let mut present = facts.clone();
    present.push(ff(
        svc("lnd"),
        package_claim("xz-utils", "5.6.0", "a listing"),
    ));
    is(&call(&unit(present), XZ, 0, scope), Tri::True);
    // Every container witnessed without the package is still not False: nothing
    // examined the host. (The False arm is unreachable until a host package
    // claim exists, design section 7; an argued survivor of `cargo mutants`.)
    let mut none = facts;
    none.push(ff(
        svc("lnd"),
        package_claim("xz-utils", "none", "a complete listing"),
    ));
    let c = call(&unit(none), XZ, 0, scope);
    is(&c, Tri::Unknown);
    assert_eq!(c.question(), Some(question));
}

/// A subject with a container reads only that container's own package facts
/// (design section 5.2: `Package { inside: r }` reads as `Instance(r)`, only
/// facts on `Service(r)`; section 2.2: a package fact speaks for its own
/// container's files only): lnd's installed xz never makes the call True for
/// Bitcoin Core's container, where only a partial reading exists (Astra M2 r1,
/// the LX case). The setup-wide report and the subjects with no container
/// still read every present item.
#[test]
fn package_installed_reads_the_subjects_own_container() {
    let question = "Which xz-utils or liblzma version, if any, is installed where these services run, or on the host?";
    let mut facts = all_absent_but(&["lnd", "bitcoin-core"]);
    facts.push(run("lnd"));
    facts.push(run("bitcoin-core"));
    facts.push(ff(
        svc("lnd"),
        package_claim("xz-utils", "5.4.1", "a listing"),
    ));
    facts.push(ff(
        svc("bitcoin-core"),
        Claim::Package {
            product: cid("xz-utils"),
            presence: unknown(FactUnknown::NotChecked),
            version: Observed::Seen(v("5.6.1")),
        },
    ));
    let s = unit(facts);
    let package = |catalog: &str| AnswerSubject::Package {
        inside: inst(catalog, ""),
        product: cid("xz-utils"),
    };
    let lnd_xz = package("lnd");
    let lnd_installed = call(&s, XZ, 0, ConditionScope::Subject(&lnd_xz));
    is(&lnd_installed, Tri::True);
    let xz_product = AnswerSubject::Product(cid("xz-utils"));
    for scope in [ConditionScope::Setup, ConditionScope::Subject(&xz_product)] {
        is(&call(&s, XZ, 0, scope), Tri::True);
    }
    let core_xz = package("bitcoin-core");
    let core = instance("bitcoin-core");
    for subject in [&core_xz, &core] {
        let c = call(&s, XZ, 0, ConditionScope::Subject(subject));
        is(&c, Tri::Unknown);
        assert_eq!(c.question(), Some(question));
    }
    // What makes lnd's container True is its own present reading.
    assert_eq!(
        refs(&lnd_installed),
        index_of(&s, |f| f.subject == svc("lnd")
            && matches!(f.claim, Claim::Package { .. }))
    );
}

#[test]
fn cond_accepts_inbound_p2p() {
    setting_cases(
        C35202,
        1,
        "accepts_inbound_p2p",
        "bitcoin-core",
        "Does this node accept inbound peer connections?",
    );
}

#[test]
fn cond_p2p_inbound_or_outbound_peers() {
    setting_cases(
        C62859,
        1,
        "p2p_inbound_or_outbound_peers",
        "bitcoin-core",
        "Does this node have any peer connections, inbound or outbound?",
    );
}

#[test]
fn cond_port_exposed_to_internet() {
    let alby = instance("alby-hub");
    let scope = ConditionScope::Subject(&alby);
    let with = |extra: Vec<Fact>| {
        let mut facts = vec![run("alby-hub")];
        facts.extend(extra);
        unit(facts)
    };
    let tcp = |reach| exposure(svc("alby-hub"), 8080, Proto::Tcp, reach);
    let c = call(&with(vec![]), ALBY, 1, scope);
    is(&c, Tri::Unknown);
    assert_eq!(
        c.question(),
        Some("Can port 8080 be reached from the internet?")
    );
    is(
        &call(&with(vec![tcp(Reach::Internet)]), ALBY, 1, scope),
        Tri::True,
    );
    is(
        &call(&with(vec![tcp(Reach::Tunnel)]), ALBY, 1, scope),
        Tri::True,
    );
    // Allowlist row 19's case: a synthetic TCP Localhost reading clears.
    let s = with(vec![tcp(Reach::Localhost)]);
    let c = call(&s, ALBY, 1, scope);
    is(&c, Tri::False);
    assert_eq!(
        refs(&c),
        index_of(&s, |f| matches!(f.claim, Claim::Exposure { .. }))
    );
    is(
        &call(&with(vec![tcp(Reach::NotListening)]), ALBY, 1, scope),
        Tri::False,
    );
    is(
        &call(&with(vec![tcp(Reach::Lan)]), ALBY, 1, scope),
        Tri::Unknown,
    );
    // False needs a clearing source: Docker publication is not reach.
    let published = fact(
        svc("alby-hub"),
        Claim::Exposure {
            port: 8080,
            proto: Proto::Tcp,
            reach: Observed::Seen(Reach::Localhost),
        },
        lab_src(UNIT),
    );
    is(&call(&with(vec![published]), ALBY, 1, scope), Tri::Unknown);
    // The management interface is TCP: UDP neither clears nor flags it.
    let udp = |reach| exposure(svc("alby-hub"), 8080, Proto::Udp, reach);
    is(
        &call(&with(vec![udp(Reach::NotListening)]), ALBY, 1, scope),
        Tri::Unknown,
    );
    is(
        &call(&with(vec![udp(Reach::Internet)]), ALBY, 1, scope),
        Tri::Unknown,
    );
    // False needs a fact bound to this instance, port and protocol.
    let other = with(vec![
        run_b("alby-hub", "b"),
        exposure(on("alby-hub", "b"), 8080, Proto::Tcp, Reach::Localhost),
    ]);
    is(&call(&other, ALBY, 1, scope), Tri::Unknown);
    let elsewhere = with(vec![
        exposure(svc("alby-hub"), 3000, Proto::Tcp, Reach::NotListening),
        exposure(svc("alby-hub"), 3000, Proto::Udp, Reach::NotListening),
    ]);
    is(&call(&elsewhere, ALBY, 1, scope), Tri::Unknown);
    // The host may flag, never clear.
    is(
        &call(
            &with(vec![exposure(
                Subject::Host,
                8080,
                Proto::Tcp,
                Reach::Internet,
            )]),
            ALBY,
            1,
            scope,
        ),
        Tri::True,
    );
    is(
        &call(
            &with(vec![exposure(
                Subject::Host,
                8080,
                Proto::Tcp,
                Reach::Localhost,
            )]),
            ALBY,
            1,
            scope,
        ),
        Tri::Unknown,
    );
    // Portless (PYSEC-2025-89's optional condition): every port in scope, both protocols.
    let nut = instance("nutshell");
    let scope = ConditionScope::Subject(&nut);
    let with = |extra: Vec<Fact>| {
        let mut facts = vec![run("nutshell")];
        facts.extend(extra);
        unit(facts)
    };
    let both = |port| {
        vec![
            exposure(svc("nutshell"), port, Proto::Tcp, Reach::NotListening),
            exposure(svc("nutshell"), port, Proto::Udp, Reach::NotListening),
        ]
    };
    let c = call(&with(vec![]), PYSEC, 2, scope);
    is(&c, Tri::Unknown);
    assert_eq!(
        c.question(),
        Some("Can this service be reached from the internet?")
    );
    is(&call(&with(both(3338)), PYSEC, 2, scope), Tri::False);
    is(
        &call(
            &with(vec![exposure(
                svc("nutshell"),
                3338,
                Proto::Tcp,
                Reach::NotListening,
            )]),
            PYSEC,
            2,
            scope,
        ),
        Tri::Unknown,
    );
    let mut two = both(3338);
    two.push(exposure(
        svc("nutshell"),
        3339,
        Proto::Tcp,
        Reach::NotListening,
    ));
    is(&call(&with(two), PYSEC, 2, scope), Tri::Unknown);
    is(
        &call(
            &with(vec![exposure(
                svc("nutshell"),
                9999,
                Proto::Udp,
                Reach::Tunnel,
            )]),
            PYSEC,
            2,
            scope,
        ),
        Tri::True,
    );
}

#[test]
fn cond_option_enabled() {
    setting_cases(
        C62859,
        2,
        "option_enabled__blocksonly",
        "bitcoin-core",
        "Is -blocksonly turned on for Bitcoin Core?",
    );
    // The named service proved absent clears (`absence_clears` yes) ...
    let s = unit(vec![gone("bitcoin-core")]);
    let c = call(&s, C62859, 2, ConditionScope::Setup);
    is(&c, Tri::False);
    assert_eq!(refs(&c), vec![0]);
    // ... but a statement that it is on, about a service nobody found, is asked.
    let s = unit(vec![
        gone("bitcoin-core"),
        setting(
            Subject::Setup,
            "option_enabled__blocksonly",
            SettingValue::Enabled,
        ),
    ]);
    let c = call(&s, C62859, 2, ConditionScope::Setup);
    is(&c, Tri::Unknown);
    assert_eq!(
        c.question(),
        Some(
            "Guard Dog was told -blocksonly is on, but did not find Bitcoin Core. Is Bitcoin Core running here?"
        )
    );
    // The any-client interceptor row: only the owner's setup-wide statement clears.
    let key = "option_enabled__htlc_interceptor";
    let lnd = instance("lnd");
    let scope = ConditionScope::Subject(&lnd);
    let base = || vec![run("lnd"), run("tapd")];
    let with = |extra: Vec<Fact>| {
        let mut facts = base();
        facts.extend(extra);
        unit(facts)
    };
    let s = with(vec![setting(Subject::Setup, key, SettingValue::Disabled)]);
    let c = call(&s, TAPD, 1, scope);
    is(&c, Tri::False);
    assert_eq!(
        refs(&c),
        index_of(&s, |f| is_setting(f) && f.subject == Subject::Setup)
    );
    // tapd's own "off" speaks for no other client, and any client "on" counts.
    let c = call(
        &with(vec![setting(svc("tapd"), key, SettingValue::Disabled)]),
        TAPD,
        1,
        scope,
    );
    is(&c, Tri::Unknown);
    assert_eq!(c.question(), Some(INTERCEPTOR));
    let mixed = with(vec![
        setting(Subject::Setup, key, SettingValue::Disabled),
        setting(svc("tapd"), key, SettingValue::Enabled),
    ]);
    is(&call(&mixed, TAPD, 1, scope), Tri::True);
    is(&call(&mixed, TAPD, 1, ConditionScope::Setup), Tri::True);
    // Absence never clears it: any HtlcModifier client counts, not tapd alone.
    let c = call(&unit(vec![run("lnd"), gone("tapd")]), TAPD, 1, scope);
    is(&c, Tri::Unknown);
    // A recorder-written setting is no allowlist row: it never witnesses a False.
    let mut facts = all_absent_but(&["bitcoin-core", "lnd", "core-lightning", "nutshell"]);
    for id in ["bitcoin-core", "lnd", "core-lightning", "nutshell"] {
        facts.push(run(id));
    }
    let mut keys: Vec<SettingId> = SUBJECTS
        .iter()
        .filter_map(|r| setting_key(r.name, Some(r.text)))
        .collect();
    keys.extend(CONDITION_NAMES.iter().filter_map(|n| setting_key(n, None)));
    for k in &keys {
        facts.push(setting_from(
            Subject::Setup,
            k.as_str(),
            SettingValue::Disabled,
            lab_src(UNIT),
        ));
        for id in ["bitcoin-core", "lnd", "core-lightning", "nutshell"] {
            facts.push(setting_from(
                svc(id),
                k.as_str(),
                SettingValue::Disabled,
                lab_src(UNIT),
            ));
        }
    }
    let s = unit(facts);
    let p = products();
    for rec in corpus() {
        for scope in [ConditionScope::Setup, ConditionScope::Subject(&lnd)] {
            for c in evaluate_conditions(&s, &p, &rec, scope).calls() {
                assert!(
                    !c.deciding()
                        .iter()
                        .any(|d| d.claim() == "setting" && d.sensor() == SensorId::LabManifest),
                    "{:?} {c:?}",
                    rec.reviewed_id()
                );
            }
        }
    }
    let core = instance("bitcoin-core");
    is(
        &call(&s, C62859, 1, ConditionScope::Subject(&core)),
        Tri::Unknown,
    );
    is(&call(&s, TAPD, 1, scope), Tri::Unknown);
}

#[test]
fn cond_option_disabled() {
    let key = "option_disabled__nobootstrap";
    setting_cases(DNS, 1, key, "lnd", "Is the option nobootstrap set on LND?");
    // `Enabled` means the condition as written holds: the option is not set.
    let lnd = instance("lnd");
    let s = unit(vec![
        run("lnd"),
        setting(svc("lnd"), key, SettingValue::Enabled),
    ]);
    is(&call(&s, DNS, 1, ConditionScope::Subject(&lnd)), Tri::True);
    // LND proved absent (its bundler too) clears it (`absence_clears` yes).
    let s = unit(vec![gone("lnd"), gone("lightning-terminal")]);
    is(&call(&s, DNS, 1, ConditionScope::Setup), Tri::False);
    // Not while a bundler that may hold it is unchecked.
    is(
        &call(&unit(vec![gone("lnd")]), DNS, 1, ConditionScope::Setup),
        Tri::Unknown,
    );
}

#[test]
fn cond_node_builds_block_templates() {
    setting_cases(
        C62861,
        1,
        "node_builds_block_templates",
        "bitcoin-core",
        "Does this node build block templates (mining, or getblocktemplate for a pool)?",
    );
}

#[test]
fn cond_platform() {
    let core = instance("bitcoin-core");
    let scope = ConditionScope::Subject(&core);
    let with = |extra: Vec<Fact>| {
        let mut facts = vec![run("bitcoin-core")];
        facts.extend(extra);
        unit(facts)
    };
    let arch = |a: Arch| ff(Subject::Host, host(Observed::Seen(a)));
    let storage = |subject: Subject, k: FsKind| ff(subject, Claim::BlockStorage(Observed::Seen(k)));
    let c = call(&with(vec![]), C117346, 1, scope);
    is(&c, Tri::Unknown);
    assert_eq!(
        c.question(),
        Some("Is this a 32-bit or Windows system, or are the blocks stored on FAT32?")
    );
    is(
        &call(&with(vec![arch(Arch::X86)]), C117346, 1, scope),
        Tri::True,
    );
    is(
        &call(
            &with(vec![
                arch(Arch::X86_64),
                storage(Subject::Setup, FsKind::Fat32),
            ]),
            C117346,
            1,
            scope,
        ),
        Tri::True,
    );
    // Every token False, each with its own witness.
    let s = with(vec![
        arch(Arch::X86_64),
        storage(Subject::Setup, FsKind::Tmpfs),
    ]);
    let c = call(&s, C117346, 1, scope);
    is(&c, Tri::False);
    assert_eq!(
        refs(&c),
        index_of(&s, |f| matches!(
            f.claim,
            Claim::Host { .. } | Claim::BlockStorage(_)
        ))
    );
    // False needs a clearing source: the kernel's arch is not the executable's.
    let kernel = fact(
        Subject::Host,
        host(Observed::Seen(Arch::X86_64)),
        fake(SensorId::OsRelease),
    );
    is(
        &call(
            &with(vec![kernel, storage(Subject::Setup, FsKind::Tmpfs)]),
            C117346,
            1,
            scope,
        ),
        Tri::Unknown,
    );
    // False needs block storage bound to this instance.
    is(
        &call(
            &with(vec![
                arch(Arch::X86_64),
                run_b("bitcoin-core", "b"),
                storage(on("bitcoin-core", "b"), FsKind::Tmpfs),
            ]),
            C117346,
            1,
            scope,
        ),
        Tri::Unknown,
    );
    let other = FsKind::Other(OutsideText::new("zfs2"));
    is(
        &call(
            &with(vec![arch(Arch::X86_64), storage(Subject::Setup, other)]),
            C117346,
            1,
            scope,
        ),
        Tri::Unknown,
    );
    // `windows` is never decided.
    let s = with(vec![
        arch(Arch::X86_64),
        storage(Subject::Setup, FsKind::Tmpfs),
    ]);
    is(&call(&s, C117346, 2, scope), Tri::Unknown);
}

#[test]
fn cond_backend_in_use() {
    setting_cases(
        BTCPAY_CVE,
        1,
        "backend_in_use__lnd",
        "btcpay-server",
        "Does BTCPay Server use LND as its backend?",
    );
    // The call's own service decides absence: a local LND proved absent says
    // nothing about a BTCPay Server using a remote one.
    let btcpay = instance("btcpay-server");
    let s = unit(vec![run("btcpay-server"), gone("lnd")]);
    is(
        &call(&s, BTCPAY_CVE, 1, ConditionScope::Subject(&btcpay)),
        Tri::Unknown,
    );
    is(
        &call(
            &unit(vec![gone("btcpay-server")]),
            BTCPAY_CVE,
            1,
            ConditionScope::Setup,
        ),
        Tri::False,
    );
    let rtl = instance("rtl");
    let s = unit(vec![
        run("rtl"),
        setting(svc("rtl"), "backend_in_use__eclair", SettingValue::Enabled),
    ]);
    is(&call(&s, RTL, 1, ConditionScope::Subject(&rtl)), Tri::True);
}

#[test]
fn cond_web_ui_reachable_from_internet() {
    let btcpay = instance("btcpay-server");
    let scope = ConditionScope::Subject(&btcpay);
    let with = |extra: Vec<Fact>| {
        let mut facts = vec![run("btcpay-server")];
        facts.extend(extra);
        unit(facts)
    };
    let both = |subject: Subject| {
        vec![
            exposure(subject.clone(), 443, Proto::Tcp, Reach::Localhost),
            exposure(subject, 443, Proto::Udp, Reach::Localhost),
        ]
    };
    let c = call(&with(vec![]), BTCPAY_CVE, 2, scope);
    is(&c, Tri::Unknown);
    assert_eq!(
        c.question(),
        Some("Can this service's web interface be reached from the internet?")
    );
    is(
        &call(&with(both(svc("btcpay-server"))), BTCPAY_CVE, 2, scope),
        Tri::False,
    );
    is(
        &call(
            &with(vec![exposure(
                svc("btcpay-server"),
                443,
                Proto::Tcp,
                Reach::Internet,
            )]),
            BTCPAY_CVE,
            2,
            scope,
        ),
        Tri::True,
    );
    let mut other = both(on("btcpay-server", "b"));
    other.push(run_b("btcpay-server", "b"));
    is(&call(&with(other), BTCPAY_CVE, 2, scope), Tri::Unknown);
    let recorded: Vec<Fact> = both(svc("btcpay-server"))
        .into_iter()
        .map(|f| fact(f.subject.clone(), f.claim.clone(), lab_src(UNIT)))
        .collect();
    is(&call(&with(recorded), BTCPAY_CVE, 2, scope), Tri::Unknown);
}

#[test]
fn cond_feature_enabled() {
    setting_cases(
        PYSEC,
        1,
        "feature_enabled__nut14",
        "nutshell",
        "Is NUT-14 hash-locked tokens enabled on Cashu Nutshell?",
    );
}

#[test]
fn cond_multi_store_server() {
    setting_cases(
        BTCPAY,
        1,
        "multi_store_server",
        "btcpay-server",
        "Does this server host stores for more than one merchant?",
    );
}

#[test]
fn cond_hardware_model() {
    let key = "hardware_model__coldcard_mk2_q";
    let question = "Which hardware wallet model and firmware track do you use, and which device created your seed?";
    let scope = ConditionScope::Setup;
    let c = call(&unit(vec![]), COLDCARD, 0, scope);
    is(&c, Tri::Unknown);
    assert_eq!(c.question(), Some(question));
    let s = unit(vec![setting(Subject::Setup, key, SettingValue::Disabled)]);
    let c = call(&s, COLDCARD, 0, scope);
    is(&c, Tri::False);
    assert_eq!(refs(&c), vec![0]);
    is(
        &call(
            &unit(vec![setting(Subject::Setup, key, SettingValue::Enabled)]),
            COLDCARD,
            0,
            scope,
        ),
        Tri::True,
    );
    // False needs a clearing source.
    let reply = setting_from(
        Subject::Setup,
        key,
        SettingValue::Disabled,
        fake(SensorId::Nut06),
    );
    is(&call(&unit(vec![reply]), COLDCARD, 0, scope), Tri::Unknown);
    // False needs a fact bound to this instance.
    let b = AnswerSubject::Instance(inst("coldcard", "b"));
    let s = unit(vec![
        run("coldcard"),
        run_b("coldcard", "b"),
        setting(svc("coldcard"), key, SettingValue::Disabled),
    ]);
    is(
        &call(&s, COLDCARD, 0, ConditionScope::Subject(&b)),
        Tri::Unknown,
    );
    // No device-absence rule: a device nobody has is not "another model".
    is(
        &call(&unit(vec![gone("coldcard")]), COLDCARD, 0, scope),
        Tri::Unknown,
    );
}

#[test]
fn cond_owner_may_open_untrusted_links() {
    let key = "owner_may_open_untrusted_links";
    let platform = AnswerSubject::Platform(cid("umbrelos"));
    let question =
        "Might you open a link someone else sent you while logged in to this node's dashboard?";
    for scope in [ConditionScope::Subject(&platform), ConditionScope::Setup] {
        let c = call(&unit(vec![]), UMBREL, 1, scope);
        is(&c, Tri::Unknown);
        assert_eq!(c.question(), Some(question));
        let s = unit(vec![setting(Subject::Setup, key, SettingValue::Disabled)]);
        let c = call(&s, UMBREL, 1, scope);
        is(&c, Tri::False);
        assert_eq!(refs(&c), vec![0]);
        let on_setup = |v| unit(vec![setting(Subject::Setup, key, v)]);
        is(
            &call(&on_setup(SettingValue::Enabled), UMBREL, 1, scope),
            Tri::True,
        );
        // False needs a clearing source, and a fact bound to the platform: the setup's.
        let reply = setting_from(
            Subject::Setup,
            key,
            SettingValue::Disabled,
            fake(SensorId::Nip11),
        );
        is(&call(&unit(vec![reply]), UMBREL, 1, scope), Tri::Unknown);
        let s = unit(vec![
            run("lnd"),
            setting(svc("lnd"), key, SettingValue::Disabled),
        ]);
        is(&call(&s, UMBREL, 1, scope), Tri::Unknown);
    }
}

#[test]
fn cond_seed_generated_on_firmware_in_range() {
    let key = "seed_generated_on_firmware_in_range";
    let product = AnswerSubject::Product(cid("coldcard"));
    let entry = AnswerSubject::Entry;
    let scopes = [
        ConditionScope::Setup,
        ConditionScope::Subject(&product),
        ConditionScope::Subject(&entry),
    ];
    for scope in scopes {
        let c = call(&unit(vec![]), COLDCARD, 1, scope);
        is(&c, Tri::Unknown);
        assert_eq!(c.question(), Some(HISTORY));
        // The owner's statement about every seed used in this setup: bound to
        // the setup for every subject form.
        for source in [fake(SensorId::Fixture), hand_src(UNIT)] {
            let s = unit(vec![setting_from(
                Subject::Setup,
                key,
                SettingValue::Disabled,
                source,
            )]);
            let c = call(&s, COLDCARD, 1, scope);
            is(&c, Tri::False);
            assert_eq!(refs(&c), vec![0]);
        }
        // False needs a clearing source (CV20c) ...
        let reply = setting_from(
            Subject::Setup,
            key,
            SettingValue::Disabled,
            fake(SensorId::Nut06),
        );
        is(&call(&unit(vec![reply]), COLDCARD, 1, scope), Tri::Unknown);
        // ... and a setup-wide fact: a device's own statement never witnesses.
        let s = unit(vec![
            run("coldcard"),
            setting(svc("coldcard"), key, SettingValue::Disabled),
        ]);
        is(&call(&s, COLDCARD, 1, scope), Tri::Unknown);
        // A device saying this seed was made on it is consulted: it flags and blocks.
        let s = unit(vec![
            run("coldcard"),
            setting(Subject::Setup, key, SettingValue::Disabled),
            setting(svc("coldcard"), key, SettingValue::Enabled),
        ]);
        is(&call(&s, COLDCARD, 1, scope), Tri::True);
    }
}

#[test]
fn cond_seed_built_with_50_or_more_dice_rolls() {
    let key = "seed_built_with_50_or_more_dice_rolls";
    let question = "Was the seed made with 50 or more private dice rolls?";
    let scope = ConditionScope::Setup;
    let c = call(&unit(vec![]), COLDCARD, 2, scope);
    is(&c, Tri::Unknown);
    assert_eq!(c.question(), Some(question));
    is(
        &call(
            &unit(vec![setting(Subject::Setup, key, SettingValue::Disabled)]),
            COLDCARD,
            2,
            scope,
        ),
        Tri::False,
    );
    is(
        &call(
            &unit(vec![setting(Subject::Setup, key, SettingValue::Enabled)]),
            COLDCARD,
            2,
            scope,
        ),
        Tri::True,
    );
    let reply = setting_from(
        Subject::Setup,
        key,
        SettingValue::Disabled,
        fake(SensorId::Nut06),
    );
    is(&call(&unit(vec![reply]), COLDCARD, 2, scope), Tri::Unknown);
    let b = AnswerSubject::Instance(inst("coldcard", "b"));
    let s = unit(vec![
        run("coldcard"),
        run_b("coldcard", "b"),
        setting(svc("coldcard"), key, SettingValue::Disabled),
    ]);
    is(
        &call(&s, COLDCARD, 2, ConditionScope::Subject(&b)),
        Tri::Unknown,
    );
}

#[test]
fn cond_payment_state_trusted_for_fulfilment() {
    setting_cases(
        TAPD,
        2,
        "payment_state_trusted_for_fulfilment",
        "lnd",
        "Do you release goods or credit as soon as an invoice shows paid?",
    );
}

/// Every Judge B product but `running`, each witnessed absent (synthetic), so a
/// case states only what it is about.
fn all_absent_but(running: &[&str]) -> Vec<Fact> {
    judge_b_products()
        .iter()
        .filter(|p| {
            matches!(p.kind, ProductKind::Service | ProductKind::Device)
                && !running.contains(&p.id.as_str())
        })
        .map(|p| gone(p.id.as_str()))
        .collect()
}
