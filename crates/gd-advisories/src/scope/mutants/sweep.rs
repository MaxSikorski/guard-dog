//! `missing_curation_never_clears`' copy (i) (design M8a, section 5.4,
//! Revisions 14 to 17): one copy per `REVIEWED_FIELDS` row, 792, each with
//! that one value changed to a fixed probe of the field's type. The generator
//! is checked first (each copy differs, parses, and differs from its rows in
//! exactly that row); then every copy is damage, reads its place's way
//! (a condition row an `Unreadable` call with the row's optionality; an entry
//! or record row record uncertainty, with R7's answers exactly the original's,
//! every clearing answer converted, plus at most one parsed positive for a
//! subject that had none: Revision 16 (3) and Revision 17), and never makes a
//! pair not affected that was not, on the same 46 setups as the other
//! curation copies, each with its own products.
//!
//! Test code only: `scope.rs` declares the grandparent module `#[cfg(test)]`.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::common::*;
use crate::condition::read_condition_shapes;
use crate::matcher::{PairVerdict, Verdict, match_pair};
use crate::pins::{self, Pin, PinField, PinPlace, REVIEWED_FIELDS, canonical_json, derive_rows};
use crate::range::{self, Place, UnknownReason, VersionEvidence};
use crate::scope::{
    AnswerSubject, EntryAnswer, EntryFix, EntryOutcome, EntryReading, Intake, Products, Record,
    Setup, UncorroboratedReason, located_for, presence, record_damaged, record_uncertain,
    version_answers,
};

/// The field's JSON key.
fn key(field: PinField) -> &'static str {
    match field {
        PinField::Fact => "fact",
        PinField::Required => "required",
        PinField::Service => "service",
        PinField::AnyOf => "any_of",
        PinField::Option => "option",
        PinField::Value => "value",
        PinField::Feature => "feature",
        PinField::Package => "package",
        PinField::Port => "port",
        PinField::Ecosystem => "ecosystem",
        PinField::Name => "name",
        PinField::Ranges => "ranges",
        PinField::Versions => "versions",
        PinField::Platform => "platform",
        PinField::Model => "model",
        PinField::Withdrawn => "withdrawn",
        PinField::VendorSeverity => "vendor_severity",
        PinField::VendorSeverityTier => "vendor_severity_tier",
        PinField::VendorSeverityCounts => "vendor_severity_counts",
        PinField::SchemaVersion => "schema_version",
        PinField::WithheldByVendor => "details_withheld_by_vendor",
    }
}

/// The field's two fixed probes (Revision 15, with Revision 16's corpus
/// spelling of a chain and its two record fields).
fn probes(field: PinField) -> (Value, Value) {
    match field {
        PinField::Fact => (json!("service_running"), json!("accepts_inbound_p2p")),
        PinField::Service => (json!("bitcoin-core"), json!("lnd")),
        PinField::AnyOf => (json!(["main"]), json!(["signet"])),
        PinField::Option
        | PinField::Value
        | PinField::Feature
        | PinField::Package
        | PinField::Name
        | PinField::Platform
        | PinField::Model => (json!("x-probe-a"), json!("x-probe-b")),
        PinField::Port => (json!(1), json!(2)),
        PinField::Ecosystem => (json!("PyPI"), json!("Go")),
        PinField::Ranges => (
            json!([{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]),
            json!([{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "0.0.1"}]}]),
        ),
        PinField::Versions => (json!(["0"]), json!(["1"])),
        PinField::Withdrawn => (json!("2026-01-01T00:00:00Z"), json!("2026-01-02T00:00:00Z")),
        PinField::VendorSeverity => (json!("Low"), json!("Medium")),
        PinField::VendorSeverityTier => (json!("T3"), json!("T2")),
        PinField::VendorSeverityCounts => (json!({"low": 1}), json!({"low": 2})),
        PinField::SchemaVersion => (json!("1.9.2"), json!("1.8.0")),
        PinField::WithheldByVendor => (json!(true), json!(false)),
        // `required` is negated instead (see `probe`).
        PinField::Required => (json!(false), json!(true)),
    }
}

/// The value a row's copy takes: `required` negated (absent or `true`
/// becomes `false`, `false` becomes `true`), else the first probe unless the
/// row already holds it, then the second.
fn probe(pin: &Pin) -> Value {
    if pin.field == PinField::Required {
        return json!(pin.value == Some("false"));
    }
    let (a, b) = probes(pin.field);
    match pin.value {
        Some(row) if canonical_json(&a) == row => b,
        _ => a,
    }
}

/// Writes `v` at the row's place, creating an entry's or the record's
/// `database_specific` when it is absent.
fn place(top: &mut Value, pin: &Pin, v: Value) {
    let k = key(pin.field);
    match pin.place {
        PinPlace::Record => match pin.field {
            PinField::Withdrawn | PinField::SchemaVersion => top[k] = v,
            _ => top["database_specific"][k] = v,
        },
        PinPlace::Entry(e) => match pin.field {
            PinField::Ecosystem | PinField::Name => top["affected"][e]["package"][k] = v,
            PinField::Ranges | PinField::Versions => top["affected"][e][k] = v,
            _ => top["affected"][e]["database_specific"][k] = v,
        },
        PinPlace::Condition(c) => {
            top["database_specific"]["guard_dog"]["conditions"][c][k] = v;
        }
    }
}

/// One copy: its row and its bytes.
struct Copy {
    pin: &'static Pin,
    bytes: Vec<u8>,
}

fn copies() -> Vec<Copy> {
    REVIEWED_FIELDS
        .iter()
        .map(|pin| {
            let mut top = corpus_json(pin.id);
            place(&mut top, pin, probe(pin));
            Copy {
                pin,
                bytes: top.to_string().into_bytes(),
            }
        })
        .collect()
}

fn parse(c: &Copy) -> Record {
    Intake::__test_only_parse_as_corpus(&c.bytes, c.pin.id)
        .parsed()
        .unwrap_or_else(|| {
            panic!(
                "{} {:?} {:?}: the copy is refused",
                c.pin.id, c.pin.place, c.pin.field
            )
        })
        .clone()
}

fn clearing(o: &EntryOutcome) -> bool {
    matches!(
        o,
        EntryOutcome::Version(VersionEvidence::OutOfRange)
            | EntryOutcome::Absent
            | EntryOutcome::ScopeExcluded
    )
}

/// An original answer must come from the reviewed reading even if a parsed
/// positive would give the same outcome. Revision 17's schema probe reaches
/// the evaluator's guard first, including for a reported version that was
/// out of range but had no witness.
fn matches_reviewed(
    setup: &Setup,
    products: &Products,
    pin: &Pin,
    before: &EntryAnswer,
    after: &EntryAnswer,
) -> bool {
    if after.from_file()
        || after.entry() != before.entry()
        || after.product() != before.product()
        || after.reported() != before.reported()
        || after.shown() != before.shown()
    {
        return false;
    }
    let evaluated_out = match before.outcome() {
        EntryOutcome::Version(VersionEvidence::OutOfRange) => true,
        EntryOutcome::Uncorroborated(_) => before.reported().is_some(),
        _ => false,
    };
    if pin.field == PinField::SchemaVersion && evaluated_out {
        let Some(product) = before.product() else {
            return false;
        };
        let expected = range::unknown(before.entry(), Place::Entry, UnknownReason::RecordUncertain);
        let located = presence(setup, products, product);
        return matches!(after.outcome(), EntryOutcome::Version(got @ VersionEvidence::Unknown { question, .. })
            if *got == expected && after.question() == Some(question.as_str()))
            && located_for(&located, before.subject())
                .is_some_and(|item| after.decided_by() == item.sources());
    }
    if clearing(before.outcome()) {
        *after.outcome() == EntryOutcome::RecordUncertain
    } else {
        after == before
    }
}

/// Copy (i)'s property for an entry or record row on one setup (section 5.4,
/// Revision 16 (3) and Revision 17), per subject: the copy's answers are
/// exactly the original's, each as [`matches_reviewed`] says (entry and outcome,
/// as a multiset: no answer lost, changed or left clearing), plus at most one
/// parsed `Version(InRange)` (`from_file`, fix `NoneNamed`), and only for a
/// subject whose original answers had none.
fn entry_row_failures(
    setup: &Setup,
    products: &Products,
    pin: &Pin,
    before: &[EntryAnswer],
    after: &[EntryAnswer],
) -> Vec<String> {
    let mut out = Vec::new();
    let mut subjects: Vec<&AnswerSubject> =
        before.iter().chain(after).map(|a| a.subject()).collect();
    subjects.sort();
    subjects.dedup();
    for (n, subject) in subjects.into_iter().enumerate() {
        let mut left: Vec<&EntryAnswer> = after.iter().filter(|a| a.subject() == subject).collect();
        let original: Vec<&EntryAnswer> =
            before.iter().filter(|a| a.subject() == subject).collect();
        for b in &original {
            match left
                .iter()
                .position(|a| matches_reviewed(setup, products, pin, b, a))
            {
                Some(i) => {
                    left.remove(i);
                }
                None => out.push(format!(
                    "subject {n}: entry {}'s reviewed answer is missing or incorrectly converted",
                    b.entry()
                )),
            }
        }
        let had_positive = original.iter().any(|b| {
            matches!(
                b.outcome(),
                EntryOutcome::Version(VersionEvidence::InRange(_))
            )
        });
        let parsed_positive = |a: &EntryAnswer| {
            matches!(
                a.outcome(),
                EntryOutcome::Version(VersionEvidence::InRange(_))
            ) && a.from_file()
                && *a.fix() == EntryFix::NoneNamed
        };
        let fine = match left.as_slice() {
            [] => true,
            // Only an edited entry can add a positive. A record field
            // (including schema_version) leaves all entries unchanged.
            [a] => {
                matches!(pin.place, PinPlace::Entry(i) if i == a.entry())
                    && !had_positive
                    && parsed_positive(a)
            }
            _ => false,
        };
        if !fine {
            out.push(format!(
                "subject {n}: {} unexpected extra answers",
                left.len()
            ));
        }
    }
    out
}

/// The verdict check applied to every copy on every setup.
fn copy_failures(
    setup: &Setup,
    products: &Products,
    pin: &Pin,
    copy: &Record,
    before: &PairVerdict,
    after: &PairVerdict,
) -> Vec<String> {
    let mut failures = Vec::new();
    if !record_damaged(copy, products) {
        failures.push("not damaged".into());
    }
    match pin.place {
        PinPlace::Condition(_) => {
            if after.result() == Verdict::NotAffected && before.result() != Verdict::NotAffected {
                failures.push(format!("{} -> not-affected", before.result().label()));
            }
        }
        PinPlace::Entry(_) | PinPlace::Record => {
            if !record_uncertain(copy, products)
                || after.result() == Verdict::NotAffected
                || after
                    .subjects()
                    .iter()
                    .any(|s| s.combined().result() == Verdict::NotAffected)
            {
                failures.push("record uncertainty must block every clearance".into());
            }
            failures.extend(entry_row_failures(
                setup,
                products,
                pin,
                before.answers(),
                after.answers(),
            ));
        }
    }
    failures
}

/// A damaged record can leave the pair open while giving a wrong answer,
/// or leave a previously cleared pair closed. Reject both stale readings.
#[test]
fn live_copy_i_rejects_unchanged_answers() {
    let [(id, s, products), ..] = live_shaped();
    assert_eq!(id, LS_REGTEST);
    let all = copies();
    let mut missed = Vec::new();
    for (advisory, field) in [
        (C62859, PinField::SchemaVersion),
        (C38359, PinField::Withdrawn),
    ] {
        let c = all
            .iter()
            .find(|c| c.pin.id == advisory && c.pin.field == field)
            .unwrap();
        let original = match_pair(&s, &products, &record(advisory));
        let copy = parse(c);
        let after = match_pair(&s, &products, &copy);
        let check = |pair| copy_failures(&s, &products, c.pin, &copy, &original, pair);
        assert!(
            check(&after).is_empty(),
            "{advisory}: correct copy rejected"
        );
        if check(&original).is_empty() {
            missed.push(advisory);
        }
    }
    assert!(
        missed.is_empty(),
        "unchanged answers accepted for {missed:?}"
    );
}

#[test]
fn copy_i_includes_each_live_case_once() {
    let runs = curation_setups();
    let mut names: Vec<_> = runs
        .iter()
        .filter(|(_, s, _)| matches!(s.id().as_str(), LS_REGTEST | LS_OLD | LS_SHARED))
        .map(|(n, ..)| n.split_whitespace().next().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["CV16", "CV16b", LS_OLD, LS_REGTEST]);
    assert_eq!(runs.len(), 46);
}

/// A widened range can flag Core on the old live lab only where the
/// reviewed entry did not already flag it. Only the edited entry changed.
#[test]
fn live_copy_i_limits_parsed_positives() {
    let [_, (id, s, products), _] = live_shaped();
    assert_eq!(id, LS_OLD);
    let all = copies();
    for advisory in [C35202, C52911] {
        let c = all
            .iter()
            .find(|c| c.pin.id == advisory && c.pin.field == PinField::Ranges)
            .unwrap();
        let before = version_answers(&s, &products, &record(advisory));
        let after = version_answers(&s, &products, &parse(c));
        let check =
            |answers: &[EntryAnswer]| entry_row_failures(&s, &products, c.pin, &before, answers);
        assert!(check(&after).is_empty());
        assert_eq!(
            after.iter().filter(|a| a.from_file()).count(),
            usize::from(advisory == C35202)
        );
        let mut extra = after
            .iter()
            .find(|a| {
                matches!(
                    a.outcome(),
                    EntryOutcome::Version(VersionEvidence::InRange(_))
                )
            })
            .unwrap()
            .clone();
        extra.reading = EntryReading::File;
        extra.fix = EntryFix::NoneNamed;
        let mut duplicate = after.clone();
        duplicate.push(extra);
        assert!(!check(&duplicate).is_empty());
        if advisory == C35202 {
            let rejected = |edit: fn(&mut EntryAnswer)| {
                let mut wrong = after.clone();
                edit(wrong.iter_mut().find(|a| a.from_file()).unwrap());
                !check(&wrong).is_empty()
            };
            assert!(rejected(|a| a.reading = EntryReading::Reviewed));
            assert!(rejected(|a| a.fix = EntryFix::NextFixedBoundary(
                crate::scope::FixVersion::SeeAdvisory
            )));
            assert!(rejected(|a| a.entry += 1));
        }
    }
}

/// The copy (i) copy of `id`'s row at `place`, `field`.
fn copy_of(all: &[Copy], id: &str, place: PinPlace, field: PinField) -> Record {
    let c = all
        .iter()
        .find(|c| c.pin.id == id && c.pin.place == place && c.pin.field == field)
        .unwrap_or_else(|| panic!("no copy of {id} {place:?} {field:?}"));
    parse(c)
}

/// The property has teeth: a lost, changed, wrongly converted or second
/// added answer is reported (Astra M4 r1 = Opus L1 r1). Each case starts from
/// a real copy's answers and breaks one thing.
#[test]
fn copy_i_property_has_teeth() {
    let all = copies();
    let products = judge_b_products();
    let old = setup(OLD, base_facts(OLD));
    let regtest = setup(REGTEST, base_facts(REGTEST));
    let pin_of = |id: &str, place: PinPlace, field: PinField| {
        REVIEWED_FIELDS
            .iter()
            .find(|p| p.id == id && p.place == place && p.field == field)
            .unwrap()
    };
    // lab-regtest x CVE-2025-62859's schema copy: Core's answer read as plain
    // `RecordUncertain` instead of `Version(Unknown { RecordUncertain })`.
    let pin = pin_of(C62859, PinPlace::Record, PinField::SchemaVersion);
    let copy = copy_of(&all, C62859, PinPlace::Record, PinField::SchemaVersion);
    let before = version_answers(&regtest, &products, &record(C62859));
    let after = version_answers(&regtest, &products, &copy);
    let check =
        |answers: &[EntryAnswer]| entry_row_failures(&regtest, &products, pin, &before, answers);
    assert!(check(&after).is_empty());
    let mut plain = after.clone();
    for a in &mut plain {
        a.outcome = EntryOutcome::RecordUncertain;
    }
    let mut no_sources = after.clone();
    no_sources[0].decided_by.clear();
    let mut no_question = after.clone();
    no_question[0].question = None;
    for broken in [plain, no_sources, no_question] {
        assert!(!check(&broken).is_empty());
    }
    // lab-old-synthetic x CVE-2024-52911's `withdrawn` copy: Core's in-range
    // answer dropped, changed, or given a second parsed positive.
    let pin = pin_of(C52911, PinPlace::Record, PinField::Withdrawn);
    let copy = copy_of(&all, C52911, PinPlace::Record, PinField::Withdrawn);
    let before = version_answers(&old, &products, &record(C52911));
    let after = version_answers(&old, &products, &copy);
    let check =
        |answers: &[EntryAnswer]| entry_row_failures(&old, &products, pin, &before, answers);
    assert!(check(&after).is_empty());
    let dropped: Vec<EntryAnswer> = Vec::new();
    let mut changed = after.clone();
    changed[0].outcome = EntryOutcome::Uncorroborated(UncorroboratedReason::NoClearingSource);
    let mut second = after.clone();
    let mut parsed = after[0].clone();
    parsed.reading = EntryReading::File;
    parsed.fix = EntryFix::NoneNamed;
    second.push(parsed.clone());
    let parsed_only = vec![parsed];
    for broken in [dropped, changed, second, parsed_only] {
        assert!(!check(&broken).is_empty());
    }
}

/// Revision 17's exact controls for copy (i)'s entry and record rows.
#[test]
fn copy_i_exact_controls() {
    let all = copies();
    let products = judge_b_products();
    let old = setup(OLD, base_facts(OLD));
    let regtest = setup(REGTEST, base_facts(REGTEST));
    let core = AnswerSubject::Instance(inst("bitcoin-core", ""));
    // lab-regtest x CVE-2025-62859's schema copy: Core's witnessed
    // `Version(OutOfRange)` is `Version(Unknown { RecordUncertain })`, and
    // the version label `unknown`.
    let copy = copy_of(&all, C62859, PinPlace::Record, PinField::SchemaVersion);
    let before = version_answers(&regtest, &products, &record(C62859));
    assert!(before.iter().any(|a| a.subject() == &core
        && *a.outcome() == EntryOutcome::Version(VersionEvidence::OutOfRange)));
    let after = version_answers(&regtest, &products, &copy);
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].subject(), &core);
    assert!(matches!(
        after[0].outcome(),
        EntryOutcome::Version(VersionEvidence::Unknown {
            reason: UnknownReason::RecordUncertain,
            ..
        })
    ));
    assert_eq!(
        match_pair(&regtest, &products, &copy).version().label(),
        "unknown"
    );
    // R59's widened CVE-2024-35202 range (entry 0's `ranges` probe opens at 0)
    // adds one parsed positive for Core on lab-old-synthetic.
    let copy = copy_of(&all, C35202, PinPlace::Entry(0), PinField::Ranges);
    let before = version_answers(&old, &products, &record(C35202));
    let after = version_answers(&old, &products, &copy);
    let added: Vec<&EntryAnswer> = after.iter().filter(|a| a.from_file()).collect();
    assert_eq!(after.len(), before.len() + 1);
    assert_eq!(added.len(), 1);
    assert_eq!(added[0].subject(), &core);
    assert!(matches!(
        added[0].outcome(),
        EntryOutcome::Version(VersionEvidence::InRange(_))
    ));
    // lab-old-synthetic x CVE-2026-117346 entry 1's `ranges` copy (the second
    // probe, [0, 0.0.1)) adds none.
    let copy = copy_of(&all, C117346, PinPlace::Entry(1), PinField::Ranges);
    let before = version_answers(&old, &products, &record(C117346));
    let after = version_answers(&old, &products, &copy);
    assert_eq!(after.len(), before.len());
    assert!(after.iter().all(|a| !a.from_file()));
    // CVE-2024-52911's `withdrawn` copy keeps exactly one answer.
    let copy = copy_of(&all, C52911, PinPlace::Record, PinField::Withdrawn);
    for s in [&old, &regtest] {
        assert_eq!(version_answers(s, &products, &record(C52911)).len(), 1);
        assert_eq!(version_answers(s, &products, &copy).len(), 1);
    }
}

#[test]
fn copy_i_generator_changes_exactly_one_row() {
    let all = copies();
    assert_eq!(all.len(), 792);
    let mut failures = Vec::new();
    for c in &all {
        let at = format!("{} {:?} {:?}", c.pin.id, c.pin.place, c.pin.field);
        if c.bytes == corpus_json(c.pin.id).to_string().into_bytes() {
            failures.push(format!("{at}: the bytes did not change"));
            continue;
        }
        if Intake::__test_only_parse_as_corpus(&c.bytes, c.pin.id)
            .parsed()
            .is_none()
        {
            failures.push(format!("{at}: refused"));
            continue;
        }
        let reviewed = pins::reviewed_rows(c.pin.id);
        let derived = derive_rows(&serde_json::from_slice::<Value>(&c.bytes).unwrap());
        let differing: Vec<(PinPlace, PinField)> = reviewed
            .iter()
            .filter(|r| {
                derived
                    .iter()
                    .find(|d| d.place == r.place && d.field == r.field)
                    .is_none_or(|d| d.value != r.value)
            })
            .map(|r| (r.place, r.field))
            .collect();
        if differing != [(c.pin.place, c.pin.field)] {
            failures.push(format!("{at}: differing rows {differing:?}"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn copy_i_never_clears() {
    let all = copies();
    assert_eq!(all.len(), 792);
    let records: Vec<Record> = all.iter().map(parse).collect();
    // Condition shape and optionality depend only on the record.
    for (c, copy) in all.iter().zip(&records) {
        if let PinPlace::Condition(i) = c.pin.place {
            let optional = pins::optional_conditions(copy.rows())
                .iter()
                .any(|(k, _)| *k == i);
            let shapes = read_condition_shapes(copy);
            let item = shapes.items.iter().find(|s| s.index == i);
            assert!(
                shapes.damaged
                    && item.is_some_and(|s| s.parsed.is_none() && s.required == !optional),
                "{} condition {i} {:?}: expected an Unreadable call with the row's optionality",
                c.pin.id,
                c.pin.field
            );
        }
    }
    let setups = curation_setups();
    let records = &records;
    let all = &all;
    let failures: Vec<String> = std::thread::scope(|scope| {
        let handles: Vec<_> = setups
            .chunks(setups.len().div_ceil(4))
            .map(|part| {
                scope.spawn(move || {
                    let mut out = Vec::new();
                    for (name, s, products) in part {
                        // Each copy is compared with the corpus record it was
                        // made from (a variant's own copies are not originals).
                        let originals = corpus();
                        let was: BTreeMap<_, _> = originals
                            .iter()
                            .map(|r| (r.reviewed_id().unwrap(), match_pair(s, products, r)))
                            .collect();
                        assert!(was.keys().copied().eq(ALL_IDS), "{name}: original records");
                        for (c, copy) in all.iter().zip(records.iter()) {
                            let before = &was[c.pin.id];
                            let now = match_pair(s, products, copy);
                            for failure in copy_failures(s, products, c.pin, copy, before, &now) {
                                out.push(format!(
                                    "{name} x {} {:?} {:?}: {failure}",
                                    c.pin.id, c.pin.place, c.pin.field,
                                ));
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
    println!(
        "missing_curation_never_clears, copy (i): {} one-field copies on {} setups",
        all.len(),
        setups.len()
    );
    assert!(failures.is_empty(), "{failures:#?}");
}
