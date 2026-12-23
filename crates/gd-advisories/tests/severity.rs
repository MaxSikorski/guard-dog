//! M8b severity rules and the vendor ratings of all 23 reviewed advisories.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use common::*;
use gd_advisories::{NewRecord, Record, SeverityLevel::*, severity};
use serde_json::{Value, json};

/// Give each case its own reviewed rows and keep the real conditions intact.
/// A row mismatch would otherwise mask a bad reading behind Unknown.
fn vendor_case(name: &str, fields: Value) -> Record {
    let mut top = corpus_json(C52911);
    top["id"] = json!(format!("x_test-sev_{name}"));
    // Even a high OSV score must have no say in the vendor rating.
    top["severity"] = json!([{
        "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    }]);
    let db = top["database_specific"].as_object_mut().unwrap();
    db.remove("vendor_severity");
    db.extend(fields.as_object().unwrap().clone());
    Record::__test_only_parse_as_new_corpus_record(top.to_string().as_bytes(), NewRecord::default())
        .unwrap()
}

#[test]
fn severity_table() {
    let products = reviewed_products();
    let check = |name: &str, fields, expected| {
        let record = vendor_case(name, fields);
        assert!(!record.__test_only_damaged(&products), "sev_{name}");
        let call = severity(&record, &products);
        assert_eq!(call.level(), expected, "sev_{name}");
        assert_eq!(call.stated(), expected != Unknown, "sev_{name}");
    };
    for (name, fields, expected) in [
        ("cvss_only", json!({}), Unknown),
        ("critical", json!({"vendor_severity": "Critical"}), Critical),
        ("high", json!({"vendor_severity": "High"}), High),
        ("medium", json!({"vendor_severity": "Medium"}), Medium),
        ("low", json!({"vendor_severity": "Low"}), Low),
        ("case", json!({"vendor_severity": "low"}), Unknown),
        ("space", json!({"vendor_severity": "Low "}), Unknown),
        ("number", json!({"vendor_severity": 1}), Unknown),
        ("t1", json!({"vendor_severity_tier": "T1"}), Critical),
        ("t2", json!({"vendor_severity_tier": "T2"}), High),
        ("t3", json!({"vendor_severity_tier": "T3"}), Unknown),
        ("other_tier", json!({"vendor_severity_tier": "t1"}), Unknown),
        ("null_tier", json!({"vendor_severity_tier": null}), Unknown),
        (
            "tier_wins",
            json!({"vendor_severity": "Low", "vendor_severity_tier": "T2"}),
            High,
        ),
        (
            "word_wins",
            json!({"vendor_severity": "Critical", "vendor_severity_tier": "T2"}),
            Critical,
        ),
        (
            "counts_win",
            json!({
                "vendor_severity": "Low", "vendor_severity_tier": "T2",
                "vendor_severity_counts": {"critical": 1, "low": 19}
            }),
            Critical,
        ),
        (
            "bad_word",
            json!({"vendor_severity": null, "vendor_severity_tier": "T1"}),
            Unknown,
        ),
        (
            "bad_tier",
            json!({"vendor_severity": "Low", "vendor_severity_tier": "T3"}),
            Unknown,
        ),
        (
            "bad_counts",
            json!({"vendor_severity": "High", "vendor_severity_counts": []}),
            Unknown,
        ),
        (
            "zero_with_word",
            json!({"vendor_severity": "Low", "vendor_severity_counts": {"high": 0}}),
            Unknown,
        ),
    ] {
        check(name, fields, expected);
    }

    for (name, counts, expected) in [
        ("critical", json!({"critical": 1, "low": 19}), Critical),
        ("high", json!({"critical": 0, "high": 1, "medium": 2}), High),
        ("medium", json!({"low": 3, "medium": 1}), Medium),
        ("low", json!({"low": 1}), Low),
        ("large", json!({"medium": u64::MAX}), Medium),
        ("empty", json!({}), Unknown),
        ("zero", json!({"low": 0, "high": 0}), Unknown),
        ("key", json!({"critical": 1, "other": 0}), Unknown),
        ("case", json!({"High": 1}), Unknown),
        ("negative", json!({"critical": 1, "low": -1}), Unknown),
        ("fraction", json!({"low": 1, "high": 0.5}), Unknown),
        ("float", json!({"low": 1.0}), Unknown),
        ("string", json!({"low": "1"}), Unknown),
        ("boolean", json!({"low": true}), Unknown),
        ("null", json!(null), Unknown),
    ] {
        check(
            &format!("counts_{name}"),
            json!({"vendor_severity_counts": counts}),
            expected,
        );
    }

    let external = Record::parse(&corpus_bytes(C52911)).unwrap();
    assert!(!external.__test_only_damaged(&products));
    let call = severity(&external, &products);
    assert_eq!(call.level(), Unknown, "sev_external");
    assert!(!call.stated());
    assert!(call.sends_alert());

    // Keep the original reviewed rows. Even an otherwise valid Low or
    // Medium must lose its authority when the record has changed.
    for (name, copy) in [
        (
            "non_object",
            corpus_copy(C52911, |j| j["database_specific"] = json!(1)),
        ),
        (
            "downgrade",
            corpus_copy(C52911, |j| {
                j["database_specific"]["vendor_severity"] = json!("Low")
            }),
        ),
        (
            "schema",
            corpus_copy(C117349, |j| j["schema_version"] = Value::Null),
        ),
        (
            "conditions",
            corpus_copy(C117349, |j| {
                j["database_specific"]["guard_dog"]["conditions"] = json!({})
            }),
        ),
        (
            "empty",
            corpus_copy(C117349, |j| {
                j["database_specific"]["guard_dog"]["conditions"] = json!([])
            }),
        ),
    ] {
        let record = copy.parsed().unwrap();
        assert!(record.__test_only_damaged(&products), "sev_{name}");
        let call = severity(record, &products);
        assert_eq!(call.level(), Unknown, "sev_{name}");
        assert!(!call.stated(), "sev_{name}");
        assert!(call.sends_alert(), "sev_{name}");
    }
}

#[test]
fn unknown_is_sent_and_stated_medium_low_are_not() {
    let products = reviewed_products();
    for (id, level, stated, sends) in [
        (BTCPAY, Critical, true, true),
        (C52911, High, true, true),
        (BRONTIDE, Unknown, false, true),
        (XZ, Unknown, false, true),
        (C117349, Medium, true, false),
        (C117346, Low, true, false),
    ] {
        let call = severity(&record(id), &products);
        assert_eq!(call.level(), level, "{id}");
        assert_eq!(call.stated(), stated, "{id}");
        assert_eq!(call.sends_alert(), sends, "{id}");
    }
    let mut levels = [Low, Unknown, High, Medium, Critical];
    levels.sort();
    assert_eq!(levels, [Critical, High, Unknown, Medium, Low]);
}

#[test]
fn corpus_severities_pinned() {
    let products = reviewed_products();
    let expected = [
        (XZ, Unknown),
        (C35202, High),
        (C38359, Unknown),
        (UMBREL, Unknown),
        (C52911, High),
        (C52922, Medium),
        (C46598, Low),
        (C62859, Medium),
        (C62861, High),
        (C117346, Low),
        (C117349, Medium),
        (BTCPAY_CVE, Unknown),
        (RTL, Medium),
        (PYSEC, Unknown),
        (ALBY, Unknown),
        (BTCPAY, Critical),
        (CLN, Unknown),
        (COLDCARD, Unknown),
        (FEDIMINT, Unknown),
        (BRONTIDE, Unknown),
        (DNS, Unknown),
        (GOSSIP, Unknown),
        (TAPD, Critical),
    ];
    let records = corpus();
    assert_eq!(records.len(), expected.len());
    for (record, (id, level)) in records.iter().zip(expected) {
        assert_eq!(record.reviewed_id(), Some(id));
        let call = severity(record, &products);
        assert_eq!(call.level(), level, "{id}");
        assert_eq!(call.stated(), level != Unknown, "{id}");
    }
}
