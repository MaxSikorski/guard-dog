//! Offline validation of the curated starter feed and its inclusion index.
#![cfg(test)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde_json::{Value, json};

const ALBY_HUB: &str = "x_alby-hub-2026-09-internet-exposed-takeover";

fn advisories_dir() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../advisories"))
}

fn load(path: &Path) -> Value {
    let bytes = fs::read(path).unwrap_or_else(|err| panic!("reading {}: {err}", path.display()));
    serde_json::from_slice(&bytes).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

fn load_feed() -> Value {
    load(&advisories_dir().join("feed/starter.json"))
}

fn load_index() -> Value {
    load(&advisories_dir().join("feed/index.json"))
}

fn corpus() -> BTreeMap<String, Value> {
    let mut records = BTreeMap::new();
    for entry in fs::read_dir(advisories_dir().join("corpus")).unwrap() {
        let path = entry.unwrap().path();
        if path
            .extension()
            .is_some_and(|extension| extension == "json")
        {
            let record = load(&path);
            let id = record["id"].as_str().unwrap().to_owned();
            assert_eq!(path.file_stem().unwrap(), id.as_str());
            assert!(records.insert(id, record).is_none(), "duplicate corpus id");
        }
    }
    records
}

fn document_schema(entry: Value) -> jsonschema::Validator {
    let schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object", "required": ["schema_version", "entries"],
        "additionalProperties": false,
        "properties": {
            "schema_version": {"const": 1},
            "entries": {"type": "array", "minItems": 1, "items": entry}
        }
    });
    jsonschema::options()
        .should_validate_formats(true)
        .build(&schema)
        .unwrap()
}

fn index_schema() -> jsonschema::Validator {
    document_schema(json!({
        "type": "object", "required": ["id", "inclusion_reason", "source_checked"],
        "additionalProperties": false,
        "properties": {
            "id": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]*$"},
            "inclusion_reason": {"type": "string", "pattern": "\\S"},
            "source_checked": {"type": "string", "format": "date"}
        }
    }))
}

fn feed_schema() -> jsonschema::Validator {
    let text = json!({"type": "string", "pattern": "\\S"});
    let https = json!({"type": "string", "format": "uri", "pattern": "^https://[^/]+"});
    let web_url = json!({"type": "string", "format": "uri", "pattern": "^https?://[^/]+"});
    // A release as the record writes it: no `v`, no spaces.
    let version = json!({"type": "string", "pattern": "^[0-9][0-9A-Za-z.+-]*$"});
    // The release values themselves are checked by `gd-advisories`'s
    // `starter_feed_targets` test with its range evaluator.
    let target = json!({
        "type": "object", "additionalProperties": false,
        "required": ["package", "product", "minimum_fixed", "recommended_target"],
        "properties": {
            "package": {"type": "string", "pattern": "^(GIT|Go|PyPI) [^ ]+$"},
            "product": text,
            "track": text,
            "minimum_fixed": {"anyOf": [version, {"type": "null"}]},
            "recommended_target": {"anyOf": [version, {"type": "null"}]},
            "no_target_reason": text
        },
        "if": {"properties": {"recommended_target": {"type": "null"}}},
        "then": {"required": ["no_target_reason"], "properties": {"minimum_fixed": {"type": "null"}}},
        "else": {"properties": {"minimum_fixed": version, "no_target_reason": false}}
    });
    document_schema(json!({
        "type": "object", "additionalProperties": false,
        "required": ["id", "primary_source", "source_quality", "severity", "references",
                     "curated_by", "questions", "targets", "playbook"],
        "properties": {
            "id": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]*$"},
            "primary_source": {"anyOf": [https, {"type": "null"}]},
            "source_quality": {"enum": ["primary", "secondary"]},
            "secondary_source_reason": text,
            "severity": {
                "type": "object", "required": ["level", "reason"], "additionalProperties": false,
                "properties": {"level": {"enum": ["critical", "high", "medium", "low"]}, "reason": text}
            },
            "references": {"type": "array", "minItems": 1, "uniqueItems": true, "items": {
                "type": "object", "required": ["type", "url"], "additionalProperties": false,
                "properties": {"type": text, "url": web_url}
            }},
            "curated_by": text,
            "questions": {"type": "array", "minItems": 1, "uniqueItems": true, "items": {
                "type": "object", "required": ["fact", "question"], "additionalProperties": false,
                "properties": {
                    "fact": text,
                    "question": {"type": "string", "pattern": "\\S.*\\?$"}
                }
            }},
            "targets": {"type": "array", "minItems": 1, "items": target},
            "playbook": {"type": "array", "minItems": 1, "items": text}
        },
        "if": {"properties": {"source_quality": {"const": "secondary"}}},
        "then": {
            "properties": {"id": {"const": ALBY_HUB}, "primary_source": {"type": "null"}},
            "required": ["secondary_source_reason"]
        },
        "else": {
            "properties": {"primary_source": https, "secondary_source_reason": false}
        }
    }))
}

fn assert_valid(schema: &jsonschema::Validator, document: &Value) {
    let mut errors: Vec<_> = schema
        .iter_errors(document)
        .map(|error| format!("{}: {error}", error.instance_path()))
        .collect();
    errors.sort();
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

fn by_id(document: &Value) -> BTreeMap<&str, &Value> {
    let mut entries = BTreeMap::new();
    for entry in document["entries"].as_array().unwrap() {
        let id = entry["id"].as_str().unwrap();
        assert!(entries.insert(id, entry).is_none(), "duplicate id: {id}");
    }
    entries
}

#[test]
fn starter_feed_covers_the_reviewed_source_index() {
    let index = load_index();
    let feed = load_feed();
    assert_valid(&index_schema(), &index);
    let corpus = corpus();
    let index = by_id(&index);
    let feed = by_id(&feed);
    let corpus_ids: Vec<_> = corpus.keys().map(String::as_str).collect();
    let index_ids: Vec<_> = index.keys().copied().collect();
    let feed_ids: Vec<_> = feed.keys().copied().collect();
    assert_eq!(index_ids, corpus_ids, "index must cover the corpus");
    assert_eq!(feed_ids, index_ids, "feed must cover the reviewed index");

    let mut reasons = BTreeSet::new();
    for (id, entry) in index {
        let record = &corpus[id];
        assert_eq!(
            entry["source_checked"], record["database_specific"]["guard_dog"]["source_checked"],
            "{id}: source check date must match the reviewed record"
        );
        assert!(
            reasons.insert(entry["inclusion_reason"].as_str().unwrap().trim()),
            "{id}: give each inclusion its own reason"
        );
    }
}

fn questions_cover_conditions(entry: &Value, record: &Value) -> bool {
    let facts = record["database_specific"]["guard_dog"]["conditions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|condition| &condition["fact"]);
    entry["questions"]
        .as_array()
        .is_some_and(|questions| questions.iter().map(|question| &question["fact"]).eq(facts))
}

#[test]
fn every_entry_has_primary_source_severity_and_playbook() {
    let feed = load_feed();
    assert_valid(&feed_schema(), &feed);
    let corpus = corpus();
    let mut secondary = Vec::new();

    for (id, entry) in by_id(&feed) {
        let record = &corpus[id];
        let references = entry["references"].as_array().unwrap();
        // Allow grouping all corpus primary references first, while retaining every citation.
        let mut reviewed = record["references"].as_array().unwrap().clone();
        reviewed.sort_by_key(|reference| reference["type"] != "ADVISORY");
        assert_eq!(*references, reviewed, "{id}: references differ from corpus");
        if entry["source_quality"] == "secondary" {
            secondary.push(id);
            assert_eq!(
                record["database_specific"]["primary_source_retrieved"],
                false
            );
            assert_eq!(references[0]["type"], "ARTICLE");
            assert!(
                entry["secondary_source_reason"]
                    .as_str()
                    .unwrap()
                    .contains(references[0]["url"].as_str().unwrap()),
                "{id}: name the cited secondary report"
            );
        } else {
            assert_eq!(references[0]["type"], "ADVISORY");
            assert_eq!(entry["primary_source"], references[0]["url"]);
        }
        assert!(
            questions_cover_conditions(entry, record),
            "{id}: questions must cover every corpus condition in order"
        );
    }
    assert_eq!(secondary, [ALBY_HUB]);
}

#[test]
fn missing_question_or_playbook_step_is_refused() {
    let feed = load_feed();
    let schema = feed_schema();
    assert_valid(&schema, &feed);
    for (field, invalid) in [
        ("questions", json!([])),
        (
            "questions",
            json!([{"fact": "service_running", "question": " "} ]),
        ),
        ("playbook", json!([])),
        ("playbook", json!([" "])),
    ] {
        let mut broken = feed.clone();
        broken["entries"][0][field] = invalid;
        assert!(!schema.is_valid(&broken), "{field} accepted");
    }

    let corpus = corpus();
    let entry = by_id(&feed)[ALBY_HUB];
    let mut broken = entry.clone();
    broken["questions"].as_array_mut().unwrap().pop().unwrap();
    assert!(!questions_cover_conditions(&broken, &corpus[ALBY_HUB]));
}

#[test]
fn schema_refuses_unauditable_sources_and_other_invalid_metadata() {
    let feed = load_feed();
    let schema = feed_schema();
    assert_valid(&schema, &feed);
    let entries = feed["entries"].as_array().unwrap();
    let alby = entries
        .iter()
        .position(|entry| entry["id"] == ALBY_HUB)
        .unwrap();
    let primary = entries
        .iter()
        .position(|entry| entry["source_quality"] == "primary")
        .unwrap();
    for (position, field) in [
        (alby, "secondary_source_reason"),
        (alby, "source_quality"),
        (alby, "primary_source"),
        (primary, "primary_source"),
        (primary, "curated_by"),
    ] {
        let mut broken = feed.clone();
        broken["entries"][position]
            .as_object_mut()
            .unwrap()
            .remove(field)
            .unwrap();
        assert!(!schema.is_valid(&broken), "missing {field} accepted");
    }

    let mut broken = feed.clone();
    broken["entries"][primary]["primary_source"] = Value::Null;
    assert!(!schema.is_valid(&broken));
    broken["entries"][primary]["source_quality"] = json!("secondary");
    broken["entries"][primary]["secondary_source_reason"] = json!("Cited a secondary report.");
    assert!(!schema.is_valid(&broken), "second exception accepted");

    let mut broken = feed.clone();
    broken["entries"][primary]["severity"]["level"] = json!("unknown");
    assert!(!schema.is_valid(&broken));

    // Targets: present, and either releases or null with a reason, never both.
    let named = entries
        .iter()
        .position(|entry| entry["targets"][0]["recommended_target"].is_string())
        .unwrap();
    let unnamed = entries
        .iter()
        .position(|entry| entry["targets"][0]["recommended_target"].is_null())
        .unwrap();
    let mut broken = feed.clone();
    broken["entries"][named]
        .as_object_mut()
        .unwrap()
        .remove("targets")
        .unwrap();
    assert!(!schema.is_valid(&broken), "missing targets accepted");
    for (position, field, value) in [
        (named, "recommended_target", json!(null)),
        (named, "minimum_fixed", json!(null)),
        (named, "recommended_target", json!("v1.0.0")),
        (named, "minimum_fixed", json!("1.0 or later")),
        (named, "no_target_reason", json!("No fix.")),
        (named, "package", json!("crates.io gd-core")),
        (unnamed, "minimum_fixed", json!("5.6.2")),
        (unnamed, "no_target_reason", json!(null)),
    ] {
        let mut broken = feed.clone();
        broken["entries"][position]["targets"][0][field] = value;
        assert!(!schema.is_valid(&broken), "{field} accepted");
    }
    let mut broken = feed.clone();
    broken["entries"][unnamed]["targets"][0]
        .as_object_mut()
        .unwrap()
        .remove("no_target_reason")
        .unwrap();
    assert!(
        !schema.is_valid(&broken),
        "a target with no release and no reason accepted"
    );

    let mut index = load_index();
    let schema = index_schema();
    assert_valid(&schema, &index);
    index["entries"][0]["inclusion_reason"] = json!(" ");
    assert!(!schema.is_valid(&index));
}
