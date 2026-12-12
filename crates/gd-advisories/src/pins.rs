//! The reviewed corpus fields: one row per (advisory id, place, field) for
//! every field the matcher reads from a corpus record (design R7, section 4.3,
//! "Reviewed corpus fields").
//!
//! A corpus record is evaluated from its rows, never from the parse: the rows
//! decide, the parse only detects. A parsed value that differs from its row
//! (absent, `null` and `[]` all differ) makes the record uncertain.

use std::borrow::Cow;

use gd_core::Proto;
use serde_json::{Map, Value};

use crate::osv::{Advisory, AffectedEntry, OsvError, Supplied, read_corpus_entry};

mod table;

pub(crate) use table::REVIEWED_FIELDS;

/// Where a row is in its record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum PinPlace {
    /// The record itself (`withdrawn`, severity, `schema_version`, the withheld mark).
    Record,
    /// The entry at this index of `affected`.
    Entry(usize),
    /// The condition at this index of `guard_dog.conditions`.
    Condition(usize),
}

/// Which field a row pins.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum PinField {
    // Conditions (read by the condition stage).
    Fact,
    Required,
    Service,
    AnyOf,
    Option,
    Value,
    Feature,
    Package,
    Port,
    // Entries.
    Ecosystem,
    Name,
    Ranges,
    Versions,
    Platform,
    Model,
    // The record.
    Withdrawn,
    VendorSeverity,
    VendorSeverityTier,
    VendorSeverityCounts,
    SchemaVersion,
    WithheldByVendor,
}

/// The condition fields, in row order, with their JSON keys.
const CONDITION_FIELDS: [(PinField, &str); 9] = [
    (PinField::Fact, "fact"),
    (PinField::Required, "required"),
    (PinField::Service, "service"),
    (PinField::AnyOf, "any_of"),
    (PinField::Option, "option"),
    (PinField::Value, "value"),
    (PinField::Feature, "feature"),
    (PinField::Package, "package"),
    (PinField::Port, "port"),
];

/// One reviewed row. `value` is the field's canonical JSON, `None` when the
/// key is absent; `proto` is set only on a `Port` row that names a port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Pin {
    pub(crate) id: &'static str,
    pub(crate) place: PinPlace,
    pub(crate) field: PinField,
    pub(crate) value: Option<&'static str>,
    pub(crate) proto: Option<Proto>,
}

/// A row a `Record` carries: borrowed from [`REVIEWED_FIELDS`] for a corpus
/// record, owned for a test-local new record derived from its own bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Row {
    pub(crate) place: PinPlace,
    pub(crate) field: PinField,
    pub(crate) value: Option<Cow<'static, str>>,
    pub(crate) proto: Option<Proto>,
}

/// Compact JSON with object keys sorted: serde_json's default map (the
/// workspace does not enable `preserve_order`; `canonical_json_sorts_keys`
/// fails if feature unification ever switches it on).
pub(crate) fn canonical_json(v: &Value) -> String {
    serde_json::to_string(v).unwrap_or_default()
}

/// The rows of the reviewed id `id`, in table order. Empty when the table has none.
pub(crate) fn reviewed_rows(id: &str) -> Vec<Row> {
    REVIEWED_FIELDS
        .iter()
        .filter(|p| p.id == id)
        .map(|p| Row {
            place: p.place,
            field: p.field,
            value: p.value.map(Cow::Borrowed),
            proto: p.proto,
        })
        .collect()
}

/// Whether the table has rows for `id`.
pub(crate) fn has_rows(id: &str) -> bool {
    REVIEWED_FIELDS.iter().any(|p| p.id == id)
}

fn text(o: Option<&Map<String, Value>>, key: &str) -> Option<String> {
    o.and_then(|o| o.get(key)).map(canonical_json)
}

/// Derives every row of one record from its JSON, the way the table was
/// generated: what a test-local new record's rows are, and what the table check
/// compares the table with.
pub(crate) fn derive_rows(top: &Value) -> Vec<Row> {
    let mut rows = Vec::new();
    let owned = |place, field, value: Option<String>, proto| Row {
        place,
        field,
        value: value.map(Cow::Owned),
        proto,
    };
    let record = top.as_object();
    let db = record
        .and_then(|o| o.get("database_specific"))
        .and_then(Value::as_object);
    for (field, value) in [
        (PinField::Withdrawn, text(record, "withdrawn")),
        (PinField::VendorSeverity, text(db, "vendor_severity")),
        (
            PinField::VendorSeverityTier,
            text(db, "vendor_severity_tier"),
        ),
        (
            PinField::VendorSeverityCounts,
            text(db, "vendor_severity_counts"),
        ),
        (PinField::SchemaVersion, text(record, "schema_version")),
        (
            PinField::WithheldByVendor,
            text(db, "details_withheld_by_vendor"),
        ),
    ] {
        rows.push(owned(PinPlace::Record, field, value, None));
    }
    let entries = record
        .and_then(|o| o.get("affected"))
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    for (e, entry) in entries.iter().enumerate() {
        let o = entry.as_object();
        let package = o.and_then(|o| o.get("package")).and_then(Value::as_object);
        let edb = o
            .and_then(|o| o.get("database_specific"))
            .and_then(Value::as_object);
        for (field, value) in [
            (PinField::Ecosystem, text(package, "ecosystem")),
            (PinField::Name, text(package, "name")),
            (PinField::Ranges, text(o, "ranges")),
            (PinField::Versions, text(o, "versions")),
            (PinField::Platform, text(edb, "platform")),
            (PinField::Model, text(edb, "model")),
        ] {
            rows.push(owned(PinPlace::Entry(e), field, value, None));
        }
    }
    let conditions = db
        .and_then(|o| o.get("guard_dog"))
        .and_then(Value::as_object)
        .and_then(|g| g.get("conditions"))
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    for (c, condition) in conditions.iter().enumerate() {
        let o = condition.as_object();
        for (field, key) in CONDITION_FIELDS {
            let value = text(o, key);
            // Every exposure port in the corpus is TCP (reviewed with the rows).
            let proto = (field == PinField::Port && value.is_some()).then_some(Proto::Tcp);
            rows.push(owned(PinPlace::Condition(c), field, value, proto));
        }
    }
    rows
}

/// The entry objects the rows describe, in index order: the package's
/// ecosystem and name, ranges, versions and scope, each left out where its row
/// is `None`. `None` when an entry's rows are incomplete or not JSON.
fn entry_objects(rows: &[Row]) -> Option<Vec<Value>> {
    let count = rows
        .iter()
        .filter_map(|r| match r.place {
            PinPlace::Entry(e) => Some(e + 1),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    let mut out = Vec::with_capacity(count);
    for e in 0..count {
        let field = |f: PinField| -> Option<Option<Value>> {
            let row = rows
                .iter()
                .find(|r| r.place == PinPlace::Entry(e) && r.field == f)?;
            match &row.value {
                None => Some(None),
                Some(text) => serde_json::from_str(text).ok().map(Some),
            }
        };
        let mut package = Map::new();
        let mut entry = Map::new();
        let mut scope = Map::new();
        for (f, key, target) in [
            (PinField::Ecosystem, "ecosystem", 0),
            (PinField::Name, "name", 0),
            (PinField::Ranges, "ranges", 1),
            (PinField::Versions, "versions", 1),
            (PinField::Platform, "platform", 2),
            (PinField::Model, "model", 2),
        ] {
            if let Some(v) = field(f)? {
                match target {
                    0 => package.insert(key.to_string(), v),
                    1 => entry.insert(key.to_string(), v),
                    _ => scope.insert(key.to_string(), v),
                };
            }
        }
        entry.insert("package".to_string(), Value::Object(package));
        if !scope.is_empty() {
            entry.insert("database_specific".to_string(), Value::Object(scope));
        }
        out.push(Value::Object(entry));
    }
    Some(out)
}

/// The entries the rows describe, read by the intake's own corpus reader.
/// `Err` when the rows do not form readable entries (the table check keeps the
/// shipped table readable).
pub(crate) fn reviewed_entries(rows: &[Row]) -> Result<Vec<AffectedEntry>, OsvError> {
    let objects = entry_objects(rows).ok_or(OsvError::WrongType("reviewed rows"))?;
    objects
        .iter()
        .enumerate()
        .map(|(e, v)| read_corpus_entry(v, &format!("affected[{e}]")))
        .collect()
}

/// The JSON objects of a record's reviewed entries (for a refused corpus file's
/// reviewed record).
pub(crate) fn reviewed_entry_objects(rows: &[Row]) -> Option<Vec<Value>> {
    entry_objects(rows)
}

fn same(row: Option<&Row>, supplied: &Supplied) -> bool {
    row.is_some_and(|r| r.value.as_deref() == supplied.as_text())
}

/// Whether a corpus record's file differs from its reviewed rows: an entry or
/// record row whose supplied form differs (absent, `null`, `[]` and a value are
/// four different forms), a missing or extra entry, no rows at all, or a parsed
/// `id` other than the expected one.
pub(crate) fn pins_differ(parsed: &Advisory, expected_id: &str, rows: &[Row]) -> bool {
    if rows.is_empty() {
        return true;
    }
    let expected = canonical_json(&Value::String(expected_id.to_string()));
    if parsed.supplied.id.as_text() != Some(expected.as_str()) {
        return true;
    }
    let find = |place: PinPlace, field: PinField| {
        rows.iter().find(|r| r.place == place && r.field == field)
    };
    let s = &parsed.supplied;
    for (field, form) in [
        (PinField::Withdrawn, &s.withdrawn),
        (PinField::VendorSeverity, &s.vendor_severity),
        (PinField::VendorSeverityTier, &s.vendor_severity_tier),
        (PinField::VendorSeverityCounts, &s.vendor_severity_counts),
        (PinField::SchemaVersion, &s.schema_version),
        (PinField::WithheldByVendor, &s.withheld_by_vendor),
    ] {
        if !same(find(PinPlace::Record, field), form) {
            return true;
        }
    }
    let reviewed_count = rows
        .iter()
        .filter_map(|r| match r.place {
            PinPlace::Entry(e) => Some(e + 1),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    if reviewed_count != parsed.affected.len() {
        return true;
    }
    for (e, entry) in parsed.affected.iter().enumerate() {
        let es = &entry.supplied;
        for (field, form) in [
            (PinField::Ecosystem, &es.ecosystem),
            (PinField::Name, &es.name),
            (PinField::Ranges, &es.ranges),
            (PinField::Versions, &es.versions),
            (PinField::Platform, &es.platform),
            (PinField::Model, &es.model),
        ] {
            if !same(find(PinPlace::Entry(e), field), form) {
                return true;
            }
        }
    }
    false
}

/// The record's `WithheldByVendor` row (`WITHHELD_BY_VENDOR` is the view of
/// the rows whose value is `true`): `None` when the rows have none, `Some(None)`
/// when the key is absent, else its canonical JSON.
pub(crate) fn withheld_row(rows: &[Row]) -> Option<Option<&str>> {
    rows.iter()
        .find(|r| r.place == PinPlace::Record && r.field == PinField::WithheldByVendor)
        .map(|r| r.value.as_deref())
}

/// Whether the rows hold the reviewed seed-history condition (the only record a
/// test may mark history-bound).
pub(crate) fn has_seed_history_condition(rows: &[Row]) -> bool {
    rows.iter().any(|r| {
        r.field == PinField::Fact
            && r.value.as_deref() == Some("\"seed_generated_on_firmware_in_range\"")
    })
}

// ------------------------------------------------------------ condition views

/// One condition row's value: `None` when the index has no row for `field`,
/// `Some(None)` when the key is absent, else its canonical JSON.
fn condition_row(rows: &[Row], index: usize, field: PinField) -> Option<Option<&str>> {
    rows.iter()
        .find(|r| r.place == PinPlace::Condition(index) && r.field == field)
        .map(|r| r.value.as_deref())
}

/// A JSON string row's text (`"\"lnd\""` is `lnd`); `None` for anything else.
fn string_row(text: &str) -> Option<String> {
    serde_json::from_str::<String>(text).ok()
}

/// How many conditions the rows describe: one more than the highest index.
pub(crate) fn condition_count(rows: &[Row]) -> usize {
    rows.iter()
        .filter_map(|r| match r.place {
            PinPlace::Condition(c) => Some(c + 1),
            _ => None,
        })
        .max()
        .unwrap_or(0)
}

/// Whether the kept JSON item at `index` differs from its rows in any of the
/// nine condition fields (a key added, removed, changed or `null`), or has no
/// rows at all. Read with `Value::get`, so a missing key and a `null` differ.
pub(crate) fn condition_differs(rows: &[Row], index: usize, item: &Value) -> bool {
    CONDITION_FIELDS
        .iter()
        .any(|(field, key)| match condition_row(rows, index, *field) {
            None => true,
            Some(row) => item.get(key).map(canonical_json).as_deref() != row,
        })
}

/// The reviewed optional conditions (`OPTIONAL_CONDITIONS`): the index and
/// `fact` of every condition whose `required` row is `false`.
pub(crate) fn optional_conditions(rows: &[Row]) -> Vec<(usize, String)> {
    (0..condition_count(rows))
        .filter(|c| condition_row(rows, *c, PinField::Required) == Some(Some("false")))
        .map(|c| {
            let fact = condition_row(rows, c, PinField::Fact)
                .flatten()
                .and_then(string_row)
                .unwrap_or_default();
            (c, fact)
        })
        .collect()
}

/// The reviewed sibling relations (`SIBLING_CONDITIONS`): the index and
/// `service` of every optional `service_running` condition. A service that is
/// not a JSON string reads as empty (no product resolves it).
pub(crate) fn sibling_conditions(rows: &[Row]) -> Vec<(usize, String)> {
    optional_conditions(rows)
        .into_iter()
        .filter(|(_, fact)| fact == "service_running")
        .map(|(c, _)| {
            let service = condition_row(rows, c, PinField::Service)
                .flatten()
                .and_then(string_row)
                .unwrap_or_default();
            (c, service)
        })
        .collect()
}

/// The reviewed port rows (`PORT_PROTOCOLS`): the index, port and protocol of
/// every condition whose `port` row names a port.
pub(crate) fn port_protocols(rows: &[Row]) -> Vec<(usize, u16, Proto)> {
    rows.iter()
        .filter(|r| r.field == PinField::Port)
        .filter_map(|r| {
            let PinPlace::Condition(c) = r.place else {
                return None;
            };
            let port = r.value.as_deref()?.parse::<u16>().ok()?;
            Some((c, port, r.proto?))
        })
        .collect()
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;
    use crate::corpus::FILES;

    /// One file's rows as Rust source for the table.
    fn rows_text(stem: &str, rows: &[Row]) -> String {
        let mut out = String::new();
        for row in rows {
            let place = match row.place {
                PinPlace::Record => "R".to_string(),
                PinPlace::Entry(e) => format!("E({e})"),
                PinPlace::Condition(c) => format!("C({c})"),
            };
            let value = match &row.value {
                None => "None".to_string(),
                Some(v) => format!("Some({v:?})"),
            };
            let proto = match row.proto {
                None => "None",
                Some(Proto::Tcp) => "Some(Proto::Tcp)",
                Some(Proto::Udp) => "Some(Proto::Udp)",
            };
            out.push_str(&format!(
                "    pin({stem:?}, {place}, F::{:?}, {value}, {proto}),\n",
                row.field
            ));
        }
        out
    }

    /// The table as Rust source, regenerated from the corpus files.
    fn regenerated() -> String {
        let mut out = String::new();
        for (stem, bytes) in FILES {
            let top: Value = serde_json::from_slice(bytes).unwrap();
            out.push_str(&rows_text(stem, &derive_rows(&top)));
        }
        out
    }

    /// What the pin judge prints when a file's rows differ from the table: each
    /// differing row by file stem, place and field, never a value, so a changed
    /// file's text never reaches a failure log.
    fn failure_report(stem: &str, derived: &[Row], table: &[Row]) -> Option<String> {
        let key = |r: &Row| (r.place, r.field);
        let name = |r: &Row| format!("{stem} {:?} {:?}", r.place, r.field);
        let mut out: Vec<String> = Vec::new();
        for row in table {
            match derived.iter().find(|d| key(d) == key(row)) {
                Some(d) if d == row => {}
                Some(_) => out.push(format!("{}: differs", name(row))),
                None => out.push(format!("{}: missing from the file", name(row))),
            }
        }
        for d in derived {
            if !table.iter().any(|row| key(row) == key(d)) {
                out.push(format!("{}: not in the table", name(d)));
            }
        }
        if out.is_empty() && derived != table {
            out.push(format!("{stem}: the rows are in another order"));
        }
        (!out.is_empty()).then(|| {
            format!(
                "REVIEWED_FIELDS differs from the corpus at {}. Review the file, then regenerate the table locally (GD_REGENERATE_PINS=1, --nocapture).",
                out.join("; ")
            )
        })
    }

    #[test]
    fn pin_failures_name_places_not_text() {
        // A changed corpus file is outside text until it is reviewed: the judge
        // names where it differs, never what it now says (PR #65 round 1, Codex M4).
        let stem = "CVE-2024-52911";
        let bytes = FILES.iter().find(|(s, _)| *s == stem).unwrap().1;
        let table = reviewed_rows(stem);
        let mut top: Value = serde_json::from_slice(bytes).unwrap();
        assert_eq!(failure_report(stem, &derive_rows(&top), &table), None);
        top["affected"][0]["package"]["name"] = Value::from("review-marker");
        let report = failure_report(stem, &derive_rows(&top), &table).unwrap();
        assert!(
            !report.contains("review-marker"),
            "the report prints the file's text"
        );
        assert!(report.contains(stem) && report.contains("Entry(0) Name"));
        // A whole added entry is named by its places too.
        let copy = top["affected"][0].clone();
        top["affected"].as_array_mut().unwrap().push(copy);
        let report = failure_report(stem, &derive_rows(&top), &table).unwrap();
        assert!(
            !report.contains("review-marker"),
            "the report prints the file's text"
        );
        assert!(report.contains("Entry(1) Name"));
    }

    #[test]
    fn reviewed_fields_match_the_corpus() {
        let mut generated: Vec<Pin> = Vec::new();
        let mut ids = Vec::new();
        for (stem, bytes) in FILES {
            let top: Value = serde_json::from_slice(bytes).unwrap();
            // The stem is reviewed source text; the file's own id is not printed.
            assert!(
                top["id"].as_str() == Some(*stem),
                "{stem}: the file's id is not its stem"
            );
            ids.push(*stem);
            let table = reviewed_rows(stem);
            if let Some(report) = failure_report(stem, &derive_rows(&top), &table) {
                // Regenerating the table is a local step, never CI's log.
                if std::env::var_os("GD_REGENERATE_PINS").is_some() {
                    eprintln!("{}", regenerated());
                }
                panic!("{report}");
            }
            generated.extend(table.iter().map(|r| Pin {
                id: stem,
                place: r.place,
                field: r.field,
                value: None,
                proto: r.proto,
            }));
        }
        // No row is left over: every table row belongs to a corpus file.
        assert_eq!(
            REVIEWED_FIELDS.len(),
            generated.len(),
            "a table row names no corpus file"
        );
        assert_eq!(REVIEWED_FIELDS.len(), 792);
        for pin in REVIEWED_FIELDS {
            assert!(ids.contains(&pin.id), "{} has no corpus file", pin.id);
        }
        // 52 conditions x 9, 31 entries x 6, 23 records x 6.
        let count =
            |f: fn(&PinPlace) -> bool| REVIEWED_FIELDS.iter().filter(|p| f(&p.place)).count();
        assert_eq!(count(|p| matches!(p, PinPlace::Condition(_))), 52 * 9);
        assert_eq!(count(|p| matches!(p, PinPlace::Entry(_))), 31 * 6);
        assert_eq!(count(|p| matches!(p, PinPlace::Record)), 23 * 6);
        // Every record says schema_version 1.9.2; the withheld mark only on x_cln.
        for pin in REVIEWED_FIELDS {
            match pin.field {
                PinField::SchemaVersion => assert_eq!(pin.value, Some("\"1.9.2\"")),
                PinField::Withdrawn => assert_eq!(pin.value, None),
                PinField::WithheldByVendor => assert_eq!(
                    pin.value,
                    pin.id.starts_with("x_cln-").then_some("true"),
                    "{}",
                    pin.id
                ),
                _ => {}
            }
        }
        // The withheld view the verdict reads (`WITHHELD_BY_VENDOR`): x_cln alone.
        let withheld: Vec<&str> = ids
            .iter()
            .copied()
            .filter(|id| withheld_row(&reviewed_rows(id)) == Some(Some("true")))
            .collect();
        assert_eq!(
            withheld,
            vec!["x_cln-2026-v26.06.8-unspecified-vulnerabilities"]
        );
        // The four views the condition stage reads, from the rows alone.
        let mut optional = Vec::new();
        let mut ports = Vec::new();
        let mut portless = Vec::new();
        let mut sibling = Vec::new();
        for id in &ids {
            let rows = reviewed_rows(id);
            for (c, fact) in optional_conditions(&rows) {
                optional.push((id.to_string(), c, fact));
            }
            for (c, service) in sibling_conditions(&rows) {
                sibling.push((id.to_string(), c, service));
            }
            for (c, port, proto) in port_protocols(&rows) {
                ports.push((id.to_string(), c, port, proto));
            }
            for c in portless_exposure(&rows) {
                portless.push((id.to_string(), c));
            }
        }
        let optional_list: Vec<(&str, usize, &str)> = optional
            .iter()
            .map(|(id, c, f)| (id.as_str(), *c, f.as_str()))
            .collect();
        assert_eq!(
            optional_list,
            vec![
                ("CVE-2024-35202", 1, "accepts_inbound_p2p"),
                ("CVE-2024-38359", 1, "port_exposed_to_internet"),
                ("CVE-2024-52922", 1, "accepts_inbound_p2p"),
                ("CVE-2025-46598", 1, "accepts_inbound_p2p"),
                ("CVE-2025-62859", 2, "option_enabled"),
                ("CVE-2026-117346", 1, "platform"),
                ("CVE-2026-117346", 2, "platform"),
                ("CVE-2026-117349", 1, "accepts_inbound_p2p"),
                ("CVE-2026-117349", 2, "option_enabled"),
                ("CVE-2026-119757", 2, "web_ui_reachable_from_internet"),
                ("GHSA-wj92-jhwh-85j5", 2, "port_exposed_to_internet"),
                ("PYSEC-2025-89", 1, "feature_enabled"),
                ("PYSEC-2025-89", 2, "port_exposed_to_internet"),
                (
                    "x_btcpay-2026-v2.4.7-85-security-findings",
                    1,
                    "multi_store_server"
                ),
                (
                    "x_coinkite-2026-07-coldcard-weak-seed-entropy",
                    2,
                    "seed_built_with_50_or_more_dice_rolls"
                ),
                (
                    "x_fedimint-2026-v0.11.2-security-fixes",
                    1,
                    "service_running"
                ),
                (
                    "x_lightning-labs-2026-lnd-brontide-write-allocation-oom",
                    1,
                    "port_exposed_to_internet"
                ),
                (
                    "x_lightning-labs-2026-lnd-gossip-validation-barrier-stall",
                    1,
                    "port_exposed_to_internet"
                ),
                (
                    "x_lightning-labs-2026-lnd-tapd-cancelled-htlc-marked-settled",
                    2,
                    "payment_state_trusted_for_fulfilment"
                ),
            ],
            "the 19 optional conditions"
        );
        assert_eq!(
            sibling,
            vec![(
                "x_fedimint-2026-v0.11.2-security-fixes".to_string(),
                1,
                "gatewayd".to_string()
            )]
        );
        let port_list: Vec<(usize, u16)> = ports.iter().map(|(_, c, p, _)| (*c, *p)).collect();
        assert_eq!(port_list, vec![(1, 9735), (1, 8080), (1, 9735), (1, 9735)]);
        assert!(ports.iter().all(|(_, _, _, proto)| *proto == Proto::Tcp));
        assert_eq!(
            ports.iter().map(|(id, ..)| id.as_str()).collect::<Vec<_>>(),
            vec![
                "CVE-2024-38359",
                "x_alby-hub-2026-09-internet-exposed-takeover",
                "x_lightning-labs-2026-lnd-brontide-write-allocation-oom",
                "x_lightning-labs-2026-lnd-gossip-validation-barrier-stall",
            ]
        );
        assert_eq!(
            portless,
            vec![
                ("CVE-2026-119757".to_string(), 2),
                ("GHSA-wj92-jhwh-85j5".to_string(), 2),
                ("PYSEC-2025-89".to_string(), 2),
            ]
        );
    }

    /// The portless exposure conditions (`PORTLESS_EXPOSURE`): the index of
    /// every exposure condition whose `port` row is absent. The evaluator reads
    /// only the call it is handed, so only this check reads the view.
    fn portless_exposure(rows: &[Row]) -> Vec<usize> {
        (0..condition_count(rows))
            .filter(|c| {
                matches!(
                    condition_row(rows, *c, PinField::Fact).flatten(),
                    Some("\"port_exposed_to_internet\"" | "\"web_ui_reachable_from_internet\"")
                ) && condition_row(rows, *c, PinField::Port) == Some(None)
            })
            .collect()
    }

    #[test]
    fn canonical_json_sorts_keys() {
        assert_eq!(
            canonical_json(&serde_json::json!({"b": 1, "a": 2})),
            r#"{"a":2,"b":1}"#
        );
    }
}
