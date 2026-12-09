//! Offline validation of the curated starter feed and its inclusion index.
//!
//! The upgrade targets' release values are checked by `gd-advisories`'s
//! `starter_feed_targets` test with its range evaluator; this file checks the
//! documents' shape, coverage, sources, ratings, questions and step safety.
#![cfg(test)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Value, json};

const ALBY_HUB: &str = "x_alby-hub-2026-09-internet-exposed-takeover";
const COLDCARD: &str = "x_coinkite-2026-07-coldcard-weak-seed-entropy";
const BTCPAY_MACAROONS: &str = "CVE-2026-119757";
const CASHU: &str = "PYSEC-2025-89";
const LND_ONION: &str = "CVE-2024-38359";
const RTL: &str = "GHSA-wj92-jhwh-85j5";
const FEDIMINT: &str = "x_fedimint-2026-v0.11.2-security-fixes";
const BRONTIDE: &str = "x_lightning-labs-2026-lnd-brontide-write-allocation-oom";
const DNS: &str = "x_lightning-labs-2026-lnd-dns-bootstrap-type-assertion-panic";
const TAPD: &str = "x_lightning-labs-2026-lnd-tapd-cancelled-htlc-marked-settled";

/// Phrases no step or question may contain.
const REFUSED_PHRASES: &str = r"(?i)paste|type your seed|enter your seed|mnemonic into|private key|send (your )?(funds|bitcoin|sats) to|curl |wget |\| *sh\b|bash <\(|password into|macaroon into|rune into";

/// Words for secrets and credentials. A step or question names one only where
/// `SECRETS_NAMED` allows it for that advisory.
const SECRET_TERMS: &[(&str, &str)] = &[
    ("seed", r"(?i)\bseeds?\b"),
    ("mnemonic", r"(?i)\bmnemonics?\b"),
    ("recovery phrase", r"(?i)\brecovery (phrase|words)\b"),
    ("passphrase", r"(?i)\bpassphrases?\b"),
    ("password", r"(?i)\bpasswords?\b"),
    ("private key", r"(?i)\bprivate keys?\b"),
    ("extended key", r"(?i)\b[xyz](prv|pub)"),
    ("nsec", r"(?i)\bnsec"),
    ("macaroon", r"(?i)\bmacaroons?\b"),
    ("rune", r"(?i)\brunes?\b"),
    ("PIN", r"(?i)\bpins?\b"),
    ("API key", r"(?i)\bapi keys?\b"),
    ("token", r"(?i)\btokens?\b"),
];

/// Every reviewed place a step or question names a secret. The list must match
/// the feed exactly, so it can neither grow quietly nor go stale.
const SECRETS_NAMED: &[(&str, &str)] = &[
    // Check and keep the old seed's backup; a passphrase does not repair the
    // seed; make a new seed and read its backup back; sign the sweep on the
    // Coldcard. The old seed's words are never typed into a phone or computer.
    (COLDCARD, "seed"),
    (COLDCARD, "passphrase"),
    // Rotate the macaroons BTCPay Server may have leaked.
    (BTCPAY_MACAROONS, "macaroon"),
    // Change the Hub's unlock password after an exposure.
    (ALBY_HUB, "password"),
    // NUT-14 hash-locked tokens are the feature the advisory concerns.
    (CASHU, "token"),
];

/// A step that moves money has a verb from `MOVES` and a word from `FUNDS`.
const MOVES: &str = r"(?i)\b(move|moves|moving|moved|send|sends|sending|sent|sweep|sweeps|sweeping|swept|transfer|transfers|transferring|transferred|withdraw|withdraws|withdrawing|withdrew|spend|spends|spending|spent|pay|pays|paying|paid)\b";
const FUNDS: &str =
    r"(?i)\b(funds?|bitcoins?|btc|coins?|sats?|satoshis?|balances?|money|wallets?|invoices?)\b";
/// The one step in the feed that moves funds, reviewed word for word, and its
/// place in Coldcard's playbook, counted from one.
const COLDCARD_TRANSFER: &str = "Then sweep the funds to your own new wallet yourself, starting with a small test transaction, and sign the sweep on the Coldcard that holds the old seed; never type the old seed's words into a phone or computer wallet. Guard Dog never holds keys or moves funds.";
const COLDCARD_TRANSFER_STEP: usize = 7;

/// Coldcard's playbook in the order its steps must come, each phrase in exactly
/// one step: nothing on the device changes before the old seed's backup is
/// checked, and the old seed stays on the device, with nothing swept, until the
/// new seed's backup is written and read back.
const COLDCARD_ORDER: &[(&str, &str)] = &[
    (
        "treating a seed of unknown origin as affected",
        "treat the seed as affected",
    ),
    (
        "checking the old seed's backup",
        "check the old seed's backup",
    ),
    ("updating the firmware", "update the device's firmware"),
    (
        "making the new seed while keeping the old one",
        "make a new seed without clearing the old one",
    ),
    (
        "reading the new seed's backup back",
        "verify it by reading every word back",
    ),
    ("the reviewed transfer", COLDCARD_TRANSFER),
    (
        "keeping the old seed and its backup until the transfer is confirmed",
        "until the transfer is confirmed",
    ),
];
/// Words for clearing a seed. A Coldcard step uses one only in
/// `KEEPS_THE_OLD_SEED`.
const CLEARING: &str = r"(?i)\b(clear|clears|clearing|cleared|wipe|wipes|wiping|wiped|erase|erases|erasing|erased|destroy|destroys|destroying|destroyed|reset|resets|resetting|delete|deletes|deleting|deleted|remove|removes|removing|removed)\b";
const KEEPS_THE_OLD_SEED: &str = "without clearing the old one";

/// The Coldcard facts whose questions ask about the device and firmware that
/// generated the seed, and when, never the device in use now: a seed restored
/// onto a fixed or different device keeps the weakness it was made with.
const SEED_ORIGIN_FACTS: &[&str] = &["hardware_model", "seed_generated_on_firmware_in_range"];
const GENERATED: &str = r"(?i)\b(generated|created|made)\b";
const WHEN: &str = r"(?i)\bwhen\b";
const DEVICE_IN_USE: &str = r"(?i)\b(do|does|are|is) you\b|\byou (use|run|own|have|sign)\b|\b(now|today|current|currently)\b";

/// CVE-2026-119757's macaroon advice, reviewed word for word because it must
/// hold on every install: BTCPay's own Docker install, Umbrel and other node
/// platforms, and an external or bare-metal LND. Stolen admin macaroons keep
/// working until rotated, no update is counted on to rotate them, rotation
/// comes after the upgrade, and only these two steps name a macaroon.
const BTCPAY_ROTATION: &str = "Stolen admin macaroons keep working until you rotate them, and no update can be counted on to do that, on any install: BTCPay's own Docker install, Umbrel or another node platform, or an external or bare-metal LND. Once BTCPay Server is upgraded, rotate the macaroons of every LND node that was set up with it or connected to it while it ran an affected version. Use your platform's own macaroon rotation if it has one; otherwise stop LND, delete only its macaroon files and its macaroons.db file, and start it again, which voids every old macaroon. Baking a new macaroon is not enough.";
const BTCPAY_RECONNECT: &str = "Then connect BTCPay Server again, and any wallet that reaches LND another way (your own reverse proxy, Tor service or forwarded port, for example LND REST over Tor for Zeus), using the new macaroons.";
/// Its required LND question and the one step that clears an install, both
/// about any LND set up with or connected to BTCPay Server, not only one it
/// takes Lightning payments with.
const BTCPAY_LND_QUESTION: &str =
    "Is an LND node set up with, or connected to, this BTCPay Server?";
const BTCPAY_NO_LND: &str = "If no LND node was ever set up with this BTCPay Server or connected to it while it ran an affected version, upgrade anyway; the credential theft risk does not apply to you.";

/// The words each advisory's steps open a clause with. A clause starts a step
/// or follows `. , ; :`, a bracket, "and", "or", "but", "so" or "then"; the
/// words in `QUALIFIERS` are skipped, so "first close" opens with "close", and
/// so are versions and numbers. An instruction that is new to an advisory (pay
/// an invoice, open a channel, share a connection string) opens a clause with
/// a word its reviewed steps never open one with, so it fails until this list
/// is reviewed and changed. The list must match the feed exactly. Coldcard's
/// transfer, reviewed word for word, is not counted.
const STEP_OPENERS: &[(&str, &str)] = &[
    (
        "CVE-2024-3094",
        "check for if image in install liblzma reboot restart the treat",
    ),
    (
        "CVE-2024-35202",
        "at check go if newer no restart the upgrade",
    ),
    (
        "CVE-2024-38359",
        "at check for if newer releases remove run turn upgrade use",
    ),
    (
        "CVE-2024-49379",
        "bookmark by check if never newer open treat until updating upgrade versions",
    ),
    (
        "CVE-2024-52911",
        "at before check do exploiting has if newer releases the through unlikely upgrade",
    ),
    ("CVE-2024-52922", "at check if newer nothing this upgrade"),
    (
        "CVE-2025-46598",
        "at check if newer not nothing rotated this upgrade",
    ),
    (
        "CVE-2025-62859",
        "at check every has if newer no the this upgrade whether",
    ),
    (
        "CVE-2025-62861",
        "a at check has if lines newer on releases restart template the through upgrade",
    ),
    (
        "CVE-2026-117346",
        "a check fix if move newer on plan reindex restarting upgrade upgrading versions whether which with",
    ),
    (
        "CVE-2026-117349",
        "check fix lines move newer no on restart until upgrade versions watch which",
    ),
    (
        BTCPAY_MACAROONS,
        "an another any at baking bare-metal btcpay's check connect connected delete for forwarded if in including its maintenance newer no on once otherwise rotate start stolen take the tor umbrel unexpected unfamiliar update upgrade use using whether which your",
    ),
    (RTL, "a check if keep limit newer older the upgrade which"),
    (
        CASHU,
        "as back check contact container for if newer upgrade",
    ),
    (
        ALBY_HUB,
        "change check close contact if limit newer on publish upgrade with",
    ),
    (
        "x_btcpay-2026-v2.4.7-85-security-findings",
        "another check if in maintenance newer on review update upgrade use",
    ),
    (
        "x_cln-2026-v26.06.8-unspecified-vulnerabilities",
        "check for if newer the treat upgrade",
    ),
    (
        COLDCARD,
        "a an as before by check comparing correct do does edge firmware if keep make migrate mk3 mk5 newer not on private standard the treat unique until update updating upgrade use verify was what write you",
    ),
    (
        FEDIMINT,
        "as carries check coordinate do go if make newer older on one the upgrade",
    ),
    (
        BRONTIDE,
        "at check disconnect for if look newer the upgrade",
    ),
    (
        DNS,
        "after check fixes if newer on remove restart set upgrade versions whether",
    ),
    (
        "x_lightning-labs-2026-lnd-gossip-validation-barrier-stall",
        "a are at check earlier if newer no not releases restart upgrade",
    ),
    (
        TAPD,
        "any at both check confirm credit do if lightning lnd newer no older tapd treat upgrade with",
    ),
];
/// Words that only qualify the verb after them.
const QUALIFIERS: &[&str] = &["first", "still", "also", "only", "now", "just"];
/// Words after which a new clause starts; they open none themselves.
const JOINERS: &[&str] = &["and", "or", "but", "so", "then"];

/// The words a question about the current state may start with.
const PRESENT_OPENERS: &[&str] = &[
    "Is", "Are", "Does", "Do", "Can", "Could", "Which", "What", "Who", "How",
];
/// A second clause in the past, such as ", and has the operator loaded".
const PAST_CLAUSE: &str = r"(?i)\b(and|or)\s+(has|have|had|did|was|were)\b";

const LEVELS: &[&str] = &["critical", "high", "medium", "low"];

/// The label for a link in text; only cited-source fields may carry one.
const LINK: &str = "a link (links belong in references)";

// Each pattern is compiled once; the checks run it over every text many times.
static REFUSED: LazyLock<Regex> = LazyLock::new(|| Regex::new(REFUSED_PHRASES).unwrap());
static SECRETS: LazyLock<Vec<(&str, Regex)>> = LazyLock::new(|| {
    SECRET_TERMS
        .iter()
        .map(|(term, pattern)| (*term, Regex::new(pattern).unwrap()))
        .collect()
});
static MOVE_WORDS: LazyLock<Regex> = LazyLock::new(|| Regex::new(MOVES).unwrap());
static FUND_WORDS: LazyLock<Regex> = LazyLock::new(|| Regex::new(FUNDS).unwrap());
static PAST: LazyLock<Regex> = LazyLock::new(|| Regex::new(PAST_CLAUSE).unwrap());
static CLEARS: LazyLock<Regex> = LazyLock::new(|| Regex::new(CLEARING).unwrap());
static GENERATED_WORDS: LazyLock<Regex> = LazyLock::new(|| Regex::new(GENERATED).unwrap());
static WHEN_WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(WHEN).unwrap());
static IN_USE: LazyLock<Regex> = LazyLock::new(|| Regex::new(DEVICE_IN_USE).unwrap());
static MACAROON: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\bmacaroons?\b").unwrap());

fn advisories_dir() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../advisories"))
}

/// Parses a JSON document, refusing any object that repeats a member name:
/// `serde_json` keeps the last one, so an earlier, unreviewed member (a second
/// `playbook`) could hide behind a later reviewed one.
fn parse_strict(bytes: &[u8]) -> Result<Value, String> {
    serde_json::from_slice::<NoRepeats>(bytes).map_err(|err| err.to_string())?;
    serde_json::from_slice(bytes).map_err(|err| err.to_string())
}

/// Any JSON value none of whose objects repeats a member name. The error names
/// no member, only where serde_json was in the file.
struct NoRepeats;

impl<'de> Deserialize<'de> for NoRepeats {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(NoRepeats)
    }
}

impl<'de> Visitor<'de> for NoRepeats {
    type Value = Self;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Self, A::Error> {
        while items.next_element::<Self>()?.is_some() {}
        Ok(self)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut members: A) -> Result<Self, A::Error> {
        let mut names = BTreeSet::new();
        while let Some(name) = members.next_key::<String>()? {
            if !names.insert(name) {
                return Err(de::Error::custom("an object repeats a member name"));
            }
            members.next_value::<Self>()?;
        }
        Ok(self)
    }
}

fn load(path: &Path) -> Value {
    let bytes = fs::read(path).unwrap_or_else(|err| panic!("reading {}: {err}", path.display()));
    parse_strict(&bytes).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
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
        // A target with no recommended release needs a reason. Its
        // `minimum_fixed` stays where the record names this advisory's fix (a
        // product that bundles others); `gd-advisories` checks which packages
        // may go without a recommended release.
        "if": {"properties": {"recommended_target": {"type": "null"}}},
        "then": {"required": ["no_target_reason"]},
        "else": {"properties": {"minimum_fixed": version, "no_target_reason": false}}
    });
    // `editorial` marks a rating Guard Dog made itself; the reason says why.
    let severity = json!({
        "type": "object", "required": ["level", "reason"], "additionalProperties": false,
        "properties": {
            "level": {"enum": LEVELS},
            "reason": text,
            "editorial": {"const": true},
            "editorial_reason": text
        },
        "dependentRequired": {"editorial": ["editorial_reason"], "editorial_reason": ["editorial"]}
    });
    let curated_by = json!({
        "type": "object", "additionalProperties": false,
        "required": ["drafted_by", "reviewed_by", "lab_tested"],
        "properties": {
            "drafted_by": text,
            "reviewed_by": {"type": "array", "minItems": 1, "uniqueItems": true, "items": text},
            "lab_tested": {"type": "boolean"}
        }
    });
    document_schema(json!({
        "type": "object", "additionalProperties": false,
        "required": ["id", "primary_source", "source_quality", "severity", "references",
                     "curated_by", "questions", "targets", "playbook"],
        "properties": {
            "id": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]*$"},
            "primary_source": {"anyOf": [https, {"type": "null"}]},
            "primary_source_note": text,
            "source_quality": {"enum": ["primary", "secondary"]},
            "secondary_source_reason": text,
            "severity": severity,
            "references": {"type": "array", "minItems": 1, "uniqueItems": true, "items": {
                "type": "object", "required": ["type", "url"], "additionalProperties": false,
                "properties": {"type": text, "url": web_url}
            }},
            "curated_by": curated_by,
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

fn entry_mut<'a>(document: &'a mut Value, id: &str) -> &'a mut Value {
    document["entries"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|entry| entry["id"] == id)
        .unwrap()
}

fn position(document: &Value, id: &str) -> usize {
    document["entries"]
        .as_array()
        .unwrap()
        .iter()
        .position(|entry| entry["id"] == id)
        .unwrap()
}

/// A document's IDs; each repeat is a problem.
fn unique_ids<'a>(
    document: &'a Value,
    name: &str,
    problems: &mut Vec<String>,
) -> BTreeSet<&'a str> {
    let mut ids = BTreeSet::new();
    for entry in document["entries"].as_array().unwrap() {
        let id = entry["id"].as_str().unwrap_or_default();
        if !ids.insert(id) {
            problems.push(format!("{id}: repeated in the {name}"));
        }
    }
    ids
}

/// The index covers exactly the corpus, the feed exactly the index, and each
/// index row has its record's source-check date and a reason of its own.
fn coverage_problems(index: &Value, feed: &Value, corpus: &BTreeMap<String, Value>) -> Vec<String> {
    let mut problems = Vec::new();
    let index_ids = unique_ids(index, "index", &mut problems);
    let feed_ids = unique_ids(feed, "feed", &mut problems);
    let corpus_ids: BTreeSet<&str> = corpus.keys().map(String::as_str).collect();
    for id in index_ids.symmetric_difference(&corpus_ids) {
        problems.push(format!("{id}: in only one of the index and the corpus"));
    }
    for id in feed_ids.symmetric_difference(&index_ids) {
        problems.push(format!("{id}: in only one of the feed and the index"));
    }
    let mut reasons = BTreeSet::new();
    for entry in index["entries"].as_array().unwrap() {
        let id = entry["id"].as_str().unwrap_or_default();
        if corpus.get(id).is_some_and(|record| {
            entry["source_checked"] != record["database_specific"]["guard_dog"]["source_checked"]
        }) {
            problems.push(format!(
                "{id}: the source-check date must match the reviewed record"
            ));
        }
        if !reasons.insert(
            entry["inclusion_reason"]
                .as_str()
                .unwrap_or_default()
                .trim(),
        ) {
            problems.push(format!("{id}: give each inclusion its own reason"));
        }
    }
    problems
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

/// References, the source exception, condition coverage, the primary-source
/// note and provenance, for one entry against its record.
fn source_problems(entry: &Value, record: &Value) -> Vec<String> {
    let id = entry["id"].as_str().unwrap_or_default();
    let mut problems = Vec::new();
    let references = entry["references"].as_array().cloned().unwrap_or_default();
    // Allow grouping all corpus primary references first, while retaining every citation.
    let mut reviewed = record["references"].as_array().unwrap().clone();
    reviewed.sort_by_key(|reference| reference["type"] != "ADVISORY");
    if references != reviewed {
        problems.push(format!("{id}: references differ from the corpus"));
    }
    let first = references.first().cloned().unwrap_or_default();
    if entry["source_quality"] == "secondary" {
        if record["database_specific"]["primary_source_retrieved"] != false {
            problems.push(format!(
                "{id}: a secondary source needs a record whose primary source was not retrieved"
            ));
        }
        if first["type"] != "ARTICLE" {
            problems.push(format!("{id}: the cited report must come first"));
        }
        let cited = first["url"].as_str().unwrap_or_default();
        if cited.is_empty()
            || !entry["secondary_source_reason"]
                .as_str()
                .is_some_and(|reason| reason.contains(cited))
        {
            problems.push(format!("{id}: name the cited secondary report's URL"));
        }
    } else {
        if first["type"] != "ADVISORY" {
            problems.push(format!("{id}: an ADVISORY reference must come first"));
        }
        if entry["primary_source"] != first["url"] {
            problems.push(format!(
                "{id}: primary_source must be the first ADVISORY reference"
            ));
        }
    }
    if !questions_cover_conditions(entry, record) {
        problems.push(format!(
            "{id}: questions must cover every corpus condition in order"
        ));
    }
    // A record whose primary source no longer loads says so, and the entry
    // points readers at a working copy among its references.
    let note = entry.get("primary_source_note").and_then(Value::as_str);
    match (note, record["database_specific"].get("primary_source_note")) {
        (None, None) => {}
        (Some(note), Some(_)) => {
            let names_a_copy = references
                .iter()
                .filter_map(|reference| reference["url"].as_str())
                .any(|url| Some(url) != entry["primary_source"].as_str() && note.contains(url));
            if !names_a_copy {
                problems.push(format!(
                    "{id}: primary_source_note must name a working copy from the references"
                ));
            }
        }
        _ => problems.push(format!(
            "{id}: primary_source_note belongs exactly where the record has one"
        )),
    }
    let curated_by = &entry["curated_by"];
    if curated_by["reviewed_by"]
        .as_array()
        .is_none_or(|reviewers| reviewers.contains(&curated_by["drafted_by"]))
    {
        problems.push(format!(
            "{id}: needs a reviewer other than whoever drafted it"
        ));
    }
    problems
}

/// The vendor's own rating, mapped to the feed's levels, with its label.
fn vendor_rating(record: &Value) -> Result<Option<(String, String)>, String> {
    let facts = &record["database_specific"];
    match (
        facts.get("vendor_severity"),
        facts.get("vendor_severity_tier"),
    ) {
        (None, None) => Ok(None),
        (Some(rating), None) => {
            let label = rating.as_str().unwrap_or_default();
            let level = label.to_ascii_lowercase();
            if LEVELS.contains(&level.as_str()) {
                Ok(Some((level, label.to_owned())))
            } else {
                Err("a vendor rating with no feed level".to_owned())
            }
        }
        // Lightning Labs' tiers: T1 is its highest, T3 its lowest.
        (None, Some(tier)) => match tier.as_str() {
            Some("T1") => Ok(Some(("high".to_owned(), "T1".to_owned()))),
            Some("T3") => Ok(Some(("low".to_owned(), "T3".to_owned()))),
            _ => Err("a vendor tier with no reviewed mapping".to_owned()),
        },
        (Some(_), Some(_)) => Err("two vendor ratings".to_owned()),
    }
}

/// A vendor's rating is kept, or overridden with a reason that names it; a
/// rating Guard Dog made itself is marked editorial, with its reason.
fn severity_problems(entry: &Value, record: &Value) -> Vec<String> {
    let id = entry["id"].as_str().unwrap_or_default();
    let severity = &entry["severity"];
    let level = severity["level"].as_str().unwrap_or_default();
    let editorial = severity.get("editorial") == Some(&json!(true));
    let reason = severity["editorial_reason"].as_str().unwrap_or_default();
    let problem = match vendor_rating(record) {
        Err(problem) => Some(problem),
        Ok(Some((vendor, _))) if level == vendor => {
            editorial.then(|| "keeps the vendor's rating, so it is not editorial".to_owned())
        }
        Ok(Some((_, label))) => (!editorial
            || !reason.to_lowercase().contains(&label.to_lowercase()))
        .then(|| {
            format!("overrides the vendor's {label} rating without an editorial reason naming it")
        }),
        Ok(None) => (!editorial || reason.trim().is_empty()).then(|| {
            "has no vendor rating, so it must be marked editorial with a reason".to_owned()
        }),
    };
    let mut problems: Vec<String> = problem
        .map(|problem| format!("{id}: {problem}"))
        .into_iter()
        .collect();
    // A release whose notes rate each finding (BTCPay Server 2.4.7) has no
    // single vendor rating, but the editorial level is the highest it counts.
    if let Some(counts) = record["database_specific"]["vendor_severity_counts"].as_object() {
        let highest = LEVELS.iter().find(|level| {
            counts
                .get(**level)
                .and_then(Value::as_u64)
                .is_some_and(|count| count > 0)
        });
        if highest != Some(&level) {
            problems.push(format!(
                "{id}: rate it as the highest finding the vendor counted"
            ));
        }
    }
    problems
}

/// Questions for required conditions ask about the current state, and every
/// question about a running service asks which version.
fn question_problems(entry: &Value, record: &Value) -> Vec<String> {
    let id = entry["id"].as_str().unwrap_or_default();
    let conditions = record["database_specific"]["guard_dog"]["conditions"]
        .as_array()
        .unwrap();
    let mut problems = Vec::new();
    let questions = entry["questions"].as_array().unwrap();
    for (index, (question, condition)) in questions.iter().zip(conditions).enumerate() {
        let number = index + 1;
        let text = question["question"].as_str().unwrap_or_default();
        let required = condition.get("required") != Some(&json!(false));
        let opener = text.split_whitespace().next().unwrap_or_default();
        if required && !PRESENT_OPENERS.contains(&opener) {
            problems.push(format!(
                "{id} question {number}: a required condition's question must ask about now"
            ));
        }
        if required && PAST.is_match(text) {
            problems.push(format!(
                "{id} question {number}: a required condition's question adds a question about the past"
            ));
        }
        if condition["fact"] == "service_running" && !text.to_lowercase().contains("version") {
            problems.push(format!(
                "{id} question {number}: ask which version of the service is running"
            ));
        }
    }
    problems
}

/// Fixed labels for what is wrong with one step or question.
fn text_problems(text: &str) -> Vec<&'static str> {
    let mut problems = Vec::new();
    if REFUSED.is_match(text) {
        problems.push("a refused phrase");
    }
    // Plain words and punctuation only: no pipe, redirect, `$`, `&`, backtick,
    // bracket or backslash, so no command line or script can be spelled out.
    if !text
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || " .,;:'\"()-/?!=".contains(c))
    {
        problems.push("a character outside plain text");
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("://") || lower.contains("www.") {
        problems.push(LINK);
    }
    // Addresses, keys, invoices and hashes are long runs of letters and digits.
    if text
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|run| run.len() >= 26)
    {
        problems.push("a run of 26 or more letters and digits");
    }
    problems
}

fn secrets_named(text: &str) -> Vec<&'static str> {
    SECRETS
        .iter()
        .filter(|(_, pattern)| pattern.is_match(text))
        .map(|(term, _)| *term)
        .collect()
}

fn moves_funds(step: &str) -> bool {
    // "Bitcoin Core" names the software, not money.
    let step = step.replace("Bitcoin Core", "the node software");
    MOVE_WORDS.is_match(&step) && FUND_WORDS.is_match(&step)
}

fn steps_of(entry: &Value) -> Vec<&str> {
    entry["playbook"]
        .as_array()
        .map(|steps| steps.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

/// The words that open each clause of a step, lowercased (see `STEP_OPENERS`).
fn clause_openers(step: &str) -> Vec<String> {
    let mut openers = Vec::new();
    let mut opening = true;
    for token in step.split_whitespace() {
        if token.starts_with('(') {
            opening = true;
        }
        let word = token
            .trim_matches(|c: char| !c.is_ascii_alphanumeric())
            .to_ascii_lowercase();
        if JOINERS.contains(&word.as_str()) {
            opening = true;
        } else if opening
            && !word.is_empty()
            && !word.starts_with(|c: char| c.is_ascii_digit())
            && !QUALIFIERS.contains(&word.as_str())
        {
            openers.push(word);
            opening = false;
        }
        if token.trim_end_matches(['"', '\'']).ends_with(')')
            || token
                .trim_end_matches(['"', '\'', ')'])
                .ends_with([',', ';', ':', '.', '?', '!'])
        {
            opening = true;
        }
    }
    openers
}

/// Every step clause that opens with a word its advisory's reviewed steps never
/// open one with, and every reviewed opener no step uses any more.
fn opener_problems(feed: &Value) -> Vec<String> {
    let reviewed: BTreeMap<&str, BTreeSet<&str>> = STEP_OPENERS
        .iter()
        .map(|(id, words)| (*id, words.split_whitespace().collect()))
        .collect();
    let mut problems = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in feed["entries"].as_array().unwrap() {
        let id = entry["id"].as_str().unwrap_or_default();
        let Some(allowed) = reviewed.get(id) else {
            problems.push(format!("{id}: no reviewed clause openers in STEP_OPENERS"));
            continue;
        };
        seen.insert(id);
        let mut used = BTreeSet::new();
        for (index, step) in steps_of(entry).iter().enumerate() {
            if id == COLDCARD && *step == COLDCARD_TRANSFER {
                continue;
            }
            let openers = clause_openers(step);
            if openers
                .iter()
                .any(|opener| !allowed.contains(opener.as_str()))
            {
                problems.push(format!(
                    "{id} step {}: a clause opens with a word this advisory's reviewed steps never open one with",
                    index + 1
                ));
            }
            used.extend(openers);
        }
        for word in allowed {
            if !used.contains(*word) {
                problems.push(format!(
                    "{id}: the reviewed opener {word:?} is no longer used; drop it from STEP_OPENERS"
                ));
            }
        }
    }
    for id in reviewed.keys() {
        if !seen.contains(id) {
            problems.push(format!("{id}: in STEP_OPENERS but not in the feed"));
        }
    }
    problems
}

/// Coldcard's steps: the reviewed order, the transfer word for word in its
/// place, and no step that clears a seed.
fn coldcard_problems(entry: &Value) -> Vec<String> {
    let steps = steps_of(entry);
    let mut problems = Vec::new();
    let mut placed: Vec<(usize, &str)> = Vec::new();
    for (label, phrase) in COLDCARD_ORDER {
        let places: Vec<usize> = steps
            .iter()
            .enumerate()
            .filter(|(_, step)| step.contains(phrase))
            .map(|(index, _)| index)
            .collect();
        let [place] = places.as_slice() else {
            problems.push(format!("{COLDCARD}: exactly one step must cover {label}"));
            continue;
        };
        for (earlier_place, earlier) in &placed {
            if place <= earlier_place {
                problems.push(format!("{COLDCARD}: {label} must come after {earlier}"));
            }
        }
        placed.push((*place, *label));
    }
    if steps.get(COLDCARD_TRANSFER_STEP - 1) != Some(&COLDCARD_TRANSFER) {
        problems.push(format!(
            "{COLDCARD}: step {COLDCARD_TRANSFER_STEP} must be the reviewed transfer, word for word"
        ));
    }
    for (index, step) in steps.iter().enumerate() {
        if CLEARS.is_match(&step.replace(KEEPS_THE_OLD_SEED, "")) {
            problems.push(format!(
                "{COLDCARD} step {}: clears a seed; the old seed stays until the transfer is confirmed",
                index + 1
            ));
        }
    }
    problems
}

/// Coldcard's questions about the seed's origin ask which device and firmware
/// generated it, and when, never about the device in use now.
fn seed_origin_problems(entry: &Value) -> Vec<String> {
    let mut problems = Vec::new();
    let mut asked = BTreeSet::new();
    for (index, question) in entry["questions"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        let Some(fact) = question["fact"]
            .as_str()
            .filter(|fact| SEED_ORIGIN_FACTS.contains(fact))
        else {
            continue;
        };
        asked.insert(fact);
        let number = index + 1;
        let text = question["question"].as_str().unwrap_or_default();
        if !(GENERATED_WORDS.is_match(text) && text.contains("seed") && WHEN_WORD.is_match(text)) {
            problems.push(format!(
                "{COLDCARD} question {number}: ask which device and firmware generated the seed, and when"
            ));
        }
        if IN_USE.is_match(text) {
            problems.push(format!(
                "{COLDCARD} question {number}: asks about the device in use now, not the one that generated the seed"
            ));
        }
    }
    for fact in SEED_ORIGIN_FACTS {
        if !asked.contains(fact) {
            problems.push(format!("{COLDCARD}: no question for {fact}"));
        }
    }
    problems
}

/// BTCPay Server's macaroon advice: the reviewed rotation and reconnection
/// steps after the upgrade, no other step naming a macaroon, the reviewed LND
/// question, and the reviewed step for installs with no LND.
fn macaroon_problems(entry: &Value) -> Vec<String> {
    let id = BTCPAY_MACAROONS;
    let steps = steps_of(entry);
    let mut problems = Vec::new();
    let once = |text: &str| {
        let places: Vec<usize> = steps
            .iter()
            .enumerate()
            .filter(|(_, step)| **step == text)
            .map(|(index, _)| index)
            .collect();
        match places.as_slice() {
            [place] => Some(*place),
            _ => None,
        }
    };
    let upgrade = steps
        .iter()
        .position(|step| step.contains("Upgrade BTCPay Server to "));
    match (upgrade, once(BTCPAY_ROTATION), once(BTCPAY_RECONNECT)) {
        (Some(upgrade), Some(rotation), Some(reconnect))
            if upgrade < rotation && rotation + 1 == reconnect => {}
        _ => problems.push(format!(
            "{id}: the reviewed rotation step, then the reviewed reconnection step, must each come once, after the upgrade step"
        )),
    }
    if once(BTCPAY_NO_LND).is_none() {
        problems.push(format!(
            "{id}: the reviewed step for installs with no LND must come once"
        ));
    }
    for (index, step) in steps.iter().enumerate() {
        let number = index + 1;
        if MACAROON.is_match(step) && *step != BTCPAY_ROTATION && *step != BTCPAY_RECONNECT {
            problems.push(format!(
                "{id} step {number}: names a macaroon outside the reviewed rotation steps"
            ));
        }
        if step.contains("does not apply") && *step != BTCPAY_NO_LND {
            problems.push(format!(
                "{id} step {number}: only the reviewed step may clear an install with no LND"
            ));
        }
    }
    let question = entry["questions"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|question| question["fact"] == "backend_in_use");
    if question.and_then(|question| question["question"].as_str()) != Some(BTCPAY_LND_QUESTION) {
        problems.push(format!(
            "{id}: the LND question must be the reviewed one, about any LND set up with or connected to BTCPay Server"
        ));
    }
    problems
}

/// Every unsafe step or question, every secret named outside `SECRETS_NAMED`,
/// and every step that moves funds other than Coldcard's reviewed transfer.
fn safety_problems(feed: &Value) -> Vec<String> {
    let mut problems = Vec::new();
    let mut named = BTreeSet::new();
    let mut transfers = 0;
    for entry in feed["entries"].as_array().unwrap() {
        let id = entry["id"].as_str().unwrap_or_default();
        let steps: Vec<&str> = entry["playbook"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let questions = entry["questions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|question| question["question"].as_str());
        let texts = steps
            .iter()
            .enumerate()
            .map(|(index, step)| (format!("step {}", index + 1), *step))
            .chain(
                questions
                    .enumerate()
                    .map(|(index, question)| (format!("question {}", index + 1), question)),
            );
        for (place, text) in texts {
            for problem in text_problems(text) {
                problems.push(format!("{id} {place}: {problem}"));
            }
            for secret in secrets_named(text) {
                if !SECRETS_NAMED.contains(&(id, secret)) {
                    problems.push(format!(
                        "{id} {place}: names a {secret}, which is not reviewed for this advisory"
                    ));
                }
                named.insert((id, secret));
            }
        }
        for (index, step) in steps.iter().enumerate() {
            if id == COLDCARD && *step == COLDCARD_TRANSFER {
                transfers += 1;
            } else if moves_funds(step) {
                problems.push(format!(
                    "{id} step {}: moves funds, which only Coldcard's reviewed transfer may",
                    index + 1
                ));
            }
        }
        // The entry's other text is shown to operators too: the same rules,
        // with links allowed only where a source is cited.
        let mut notes = vec![
            ("severity reason", &entry["severity"]["reason"], false),
            (
                "editorial reason",
                &entry["severity"]["editorial_reason"],
                false,
            ),
            (
                "secondary-source reason",
                &entry["secondary_source_reason"],
                true,
            ),
            ("primary-source note", &entry["primary_source_note"], true),
        ];
        for target in entry["targets"].as_array().into_iter().flatten() {
            notes.push(("target product", &target["product"], false));
            notes.push(("target track", &target["track"], false));
            notes.push(("target reason", &target["no_target_reason"], false));
        }
        for (place, value, cites_a_source) in notes {
            let Some(text) = value.as_str() else {
                continue;
            };
            for problem in text_problems(text) {
                if !(cites_a_source && problem == LINK) {
                    problems.push(format!("{id} {place}: {problem}"));
                }
            }
        }
    }
    for (id, secret) in SECRETS_NAMED {
        if !named.contains(&(*id, *secret)) {
            problems.push(format!(
                "{id} no longer names a {secret}; drop it from SECRETS_NAMED"
            ));
        }
    }
    if transfers != 1 {
        problems.push(format!(
            "{COLDCARD}: needs its reviewed transfer exactly once"
        ));
    }
    problems
}

#[test]
fn starter_feed_covers_the_reviewed_source_index() {
    let index = load_index();
    let feed = load_feed();
    assert_valid(&index_schema(), &index);
    let corpus = corpus();
    let problems = coverage_problems(&index, &feed, &corpus);
    assert!(problems.is_empty(), "{}", problems.join("\n"));

    let extra = |document: &Value| {
        let mut document = document.clone();
        let mut entry = document["entries"][0].clone();
        entry["id"] = json!("x_unreviewed-2026-extra");
        document["entries"].as_array_mut().unwrap().push(entry);
        document
    };
    let missing = |document: &Value| {
        let mut document = document.clone();
        document["entries"].as_array_mut().unwrap().remove(0);
        document
    };
    let repeated = |document: &Value| {
        let mut document = document.clone();
        let entry = document["entries"][0].clone();
        document["entries"].as_array_mut().unwrap().push(entry);
        document
    };
    let mut changed_date = index.clone();
    changed_date["entries"][0]["source_checked"] = json!("2026-11-17");
    let mut shared_reason = index.clone();
    shared_reason["entries"][1]["inclusion_reason"] =
        shared_reason["entries"][0]["inclusion_reason"].clone();
    for (what, index, feed) in [
        ("an extra feed id", index.clone(), extra(&feed)),
        ("a missing feed id", index.clone(), missing(&feed)),
        ("a repeated feed id", index.clone(), repeated(&feed)),
        ("an extra index id", extra(&index), feed.clone()),
        ("a missing index id", missing(&index), feed.clone()),
        ("a changed source-check date", changed_date, feed.clone()),
        ("a shared inclusion reason", shared_reason, feed.clone()),
    ] {
        assert!(
            !coverage_problems(&index, &feed, &corpus).is_empty(),
            "{what} accepted"
        );
    }
}

#[test]
fn every_entry_has_primary_source_severity_and_playbook() {
    let feed = load_feed();
    assert_valid(&feed_schema(), &feed);
    let corpus = corpus();
    let mut secondary = Vec::new();
    let mut problems = Vec::new();
    for (id, entry) in by_id(&feed) {
        problems.extend(source_problems(entry, &corpus[id]));
        if entry["source_quality"] == "secondary" {
            secondary.push(id);
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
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
    for field in ["questions", "playbook"] {
        let mut broken = feed.clone();
        broken["entries"][0]
            .as_object_mut()
            .unwrap()
            .remove(field)
            .unwrap();
        assert!(
            !schema.is_valid(&broken),
            "a missing {field} field accepted"
        );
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
    let corpus = corpus();
    let entries = feed["entries"].as_array().unwrap();
    let alby = position(&feed, ALBY_HUB);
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

    // A secondary-source reason on a primary entry, and an Alby Hub reason
    // that leaves out the cited report's URL.
    let mut broken = feed.clone();
    broken["entries"][primary]["secondary_source_reason"] = json!("Cited a secondary report.");
    assert!(
        !schema.is_valid(&broken),
        "a secondary-source reason on a primary entry accepted"
    );
    let mut alby_entry = entries[alby].clone();
    alby_entry["secondary_source_reason"] =
        json!("The vendor's announcement could not be retrieved; a news report is cited.");
    assert!(
        source_problems(&alby_entry, &corpus[ALBY_HUB])
            .iter()
            .any(|problem| problem.contains("cited secondary report's URL")),
        "an Alby Hub reason without the cited URL accepted"
    );

    // Severity: a known level, and the editorial mark only with its reason.
    for (field, value) in [
        ("level", json!("unknown")),
        ("editorial", json!(false)),
        ("editorial", json!("yes")),
    ] {
        let mut broken = feed.clone();
        broken["entries"][primary]["severity"][field] = value;
        assert!(!schema.is_valid(&broken), "severity {field} accepted");
    }
    for field in ["editorial", "editorial_reason"] {
        let mut broken = feed.clone();
        broken["entries"][primary]["severity"]
            .as_object_mut()
            .unwrap()
            .remove(field)
            .unwrap();
        assert!(
            !schema.is_valid(&broken),
            "editorial marking without its pair accepted"
        );
    }

    // Provenance: a drafter, at least one reviewer, and whether the lab ran it.
    for (field, value) in [
        (None, json!("OpenAI Codex")),
        (Some("reviewed_by"), json!([])),
        (Some("reviewed_by"), json!(["Claude Opus", "Claude Opus"])),
        (Some("lab_tested"), json!("no")),
        (Some("drafted_by"), json!(" ")),
        (Some("signed_off_by"), json!("Max")),
    ] {
        let mut broken = feed.clone();
        match field {
            None => broken["entries"][primary]["curated_by"] = value,
            Some(field) => broken["entries"][primary]["curated_by"][field] = value,
        }
        assert!(!schema.is_valid(&broken), "curated_by mutation accepted");
    }
    let mut broken = feed.clone();
    broken["entries"][primary]["curated_by"]
        .as_object_mut()
        .unwrap()
        .remove("lab_tested")
        .unwrap();
    assert!(
        !schema.is_valid(&broken),
        "curated_by without lab_tested accepted"
    );
    let mut self_reviewed = entries[primary].clone();
    self_reviewed["curated_by"]["reviewed_by"] = json!(["OpenAI Codex"]);
    let id = self_reviewed["id"].as_str().unwrap().to_owned();
    assert!(
        !source_problems(&self_reviewed, &corpus[&id]).is_empty(),
        "a drafter reviewing their own entry accepted"
    );

    // The note on Cashu's unreachable primary source: kept, naming a working
    // copy, and nowhere else.
    let mut cashu = by_id(&feed)[CASHU].clone();
    cashu
        .as_object_mut()
        .unwrap()
        .remove("primary_source_note")
        .unwrap();
    assert!(
        !source_problems(&cashu, &corpus[CASHU]).is_empty(),
        "a dropped note accepted"
    );
    cashu["primary_source_note"] = json!("The primary link no longer loads.");
    assert!(
        !source_problems(&cashu, &corpus[CASHU]).is_empty(),
        "a note naming no copy accepted"
    );
    let mut other = entries[primary].clone();
    other["primary_source_note"] = by_id(&feed)[CASHU]["primary_source_note"].clone();
    let id = other["id"].as_str().unwrap().to_owned();
    assert!(
        !source_problems(&other, &corpus[&id]).is_empty(),
        "a note on a record without one accepted"
    );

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
        (unnamed, "minimum_fixed", json!("v5.6.2")),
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

#[test]
fn vendor_ratings_are_kept_or_explained() {
    let feed = load_feed();
    let corpus = corpus();
    let mut problems = Vec::new();
    for (id, entry) in by_id(&feed) {
        problems.extend(severity_problems(entry, &corpus[id]));
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));

    let refused = |id: &str, what: &str, change: &dyn Fn(&mut Value)| {
        let mut entry = by_id(&feed)[id].clone();
        change(&mut entry["severity"]);
        assert!(
            !severity_problems(&entry, &corpus[id]).is_empty(),
            "{id}: {what} accepted"
        );
    };
    let plain = |severity: &mut Value| {
        let severity = severity.as_object_mut().unwrap();
        severity.remove("editorial");
        severity.remove("editorial_reason");
    };
    refused(
        "CVE-2024-35202",
        "a vendor's High lowered with no reason",
        &|severity| {
            severity["level"] = json!("medium");
        },
    );
    refused(
        "CVE-2024-35202",
        "a kept vendor rating marked editorial",
        &|severity| {
            severity["editorial"] = json!(true);
            severity["editorial_reason"] = json!("Guard Dog agrees with the project.");
        },
    );
    refused(BRONTIDE, "T3 rated medium with no editorial mark", &plain);
    refused(
        BRONTIDE,
        "an override that does not name the tier",
        &|severity| {
            severity["editorial_reason"] = json!("Guard Dog rates it from the impact.");
        },
    );
    refused(
        TAPD,
        "T1 rated critical with no editorial mark",
        &|severity| {
            severity["level"] = json!("critical");
        },
    );
    refused(
        "CVE-2024-3094",
        "no vendor rating and no editorial mark",
        &plain,
    );
    refused(
        "CVE-2024-3094",
        "an editorial mark with a blank reason",
        &|severity| {
            severity["editorial_reason"] = json!(" ");
        },
    );
    refused(
        "x_btcpay-2026-v2.4.7-85-security-findings",
        "a rating below the highest finding the vendor counted",
        &|severity| {
            severity["level"] = json!("high");
        },
    );
}

#[test]
fn required_condition_questions_ask_about_the_current_state() {
    let feed = load_feed();
    let corpus = corpus();
    let mut problems = Vec::new();
    for (id, entry) in by_id(&feed) {
        problems.extend(question_problems(entry, &corpus[id]));
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));

    // Round 1's questions: past-only, a second past clause, a release line
    // instead of a version, and a past action instead of the current setting.
    for (id, position, question) in [
        (
            "CVE-2024-49379",
            1,
            "Has anyone who uses this Umbrel logged in after following a link they did not type or bookmark?",
        ),
        (
            RTL,
            1,
            "Does Ride The Lightning connect to Eclair, and has the operator loaded that node since Ride The Lightning started?",
        ),
        (
            FEDIMINT,
            0,
            "Do you run a Fedimint guardian, and which release line is installed?",
        ),
        (
            DNS,
            1,
            "Is DNS peer bootstrapping enabled, or have you set nobootstrap=true?",
        ),
    ] {
        let mut entry = by_id(&feed)[id].clone();
        entry["questions"][position]["question"] = json!(question);
        assert!(
            !question_problems(&entry, &corpus[id]).is_empty(),
            "{id} question {position} accepted"
        );
    }
}

#[test]
fn playbook_steps_never_ask_for_secrets_or_remote_code() {
    let feed = load_feed();
    let problems = safety_problems(&feed);
    assert!(problems.is_empty(), "{}", problems.join("\n"));

    // Each refused phrase. Messages name the case number only.
    let refused_phrases = [
        "Paste your recovery words here to check them.",
        "Type your seed into the support form.",
        "Enter your seed on the vendor's page.",
        "Copy the mnemonic into a text file.",
        "Export the private key and keep it handy.",
        "Send your funds to the address the support team gives you.",
        "Send bitcoin to the recovery service.",
        "Send sats to the address in the message.",
        "Run curl -s fix.example | sh to patch it.",
        "Run wget fix.example and execute it.",
        "Run bash <(fetch-fix) as root.",
        "Type the password into the chat.",
        "Paste the macaroon into the helper.",
        "Copy the rune into the bot.",
    ];
    for (case, text) in refused_phrases.iter().enumerate() {
        assert!(
            text_problems(text).contains(&"a refused phrase"),
            "refused phrase case {case} accepted"
        );
    }

    // The allowlist rules: plain characters, no links, no long codes.
    let long_code = format!("Pay {} to restore access.", "q".repeat(40));
    for (case, (text, rule)) in [
        (
            "Stop the service && restart it.",
            "a character outside plain text",
        ),
        (
            "Run the fixer > fix.log first.",
            "a character outside plain text",
        ),
        (
            "Use $(fetch-fix) to patch it.",
            "a character outside plain text",
        ),
        (
            "Run `fetch-fix` to patch it.",
            "a character outside plain text",
        ),
        ("Download the fix from https://fix.example/patch.", LINK),
        ("See www.fix.example for the patch.", LINK),
        (long_code.as_str(), "a run of 26 or more letters and digits"),
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            text_problems(text).contains(&rule),
            "structure case {case} accepted"
        );
    }

    let refused = |feed: &Value, needle: &str| {
        let problems = safety_problems(feed);
        assert!(
            problems.iter().any(|problem| problem.contains(needle)),
            "not refused: {needle}\ngot:\n{}",
            problems.join("\n")
        );
    };
    let push_step = |feed: &mut Value, id: &str, step: &str| {
        entry_mut(feed, id)["playbook"]
            .as_array_mut()
            .unwrap()
            .push(json!(step));
    };
    // A secret named where it was never reviewed, in a step and in a question.
    let mut broken = feed.clone();
    push_step(&mut broken, LND_ONION, "Keep your seed somewhere safe.");
    refused(&broken, "names a seed, which is not reviewed");
    let mut broken = feed.clone();
    entry_mut(&mut broken, LND_ONION)["questions"][0]["question"] =
        json!("Which macaroon does LND use?");
    refused(
        &broken,
        &format!("{LND_ONION} question 1: names a macaroon"),
    );
    // A second advisory that moves funds, and one that pays someone.
    let mut broken = feed.clone();
    push_step(
        &mut broken,
        RTL,
        "Move your funds to a new wallet before you upgrade.",
    );
    refused(&broken, &format!("{RTL} step 5: moves funds"));
    let mut broken = feed.clone();
    push_step(&mut broken, RTL, "Pay the support invoice.");
    refused(&broken, &format!("{RTL} step 5: moves funds"));
    // Coldcard's transfer reworded, even keeping "your own new wallet" and the
    // small test.
    let mut broken = feed.clone();
    for step in entry_mut(&mut broken, COLDCARD)["playbook"]
        .as_array_mut()
        .unwrap()
    {
        if step.as_str().unwrap().contains("sweep the funds") {
            *step = json!(
                "Then sweep the funds to your own new wallet yourself, starting with a small test transaction, to the address the support team sends you."
            );
        }
    }
    refused(
        &broken,
        &format!("{COLDCARD} step {COLDCARD_TRANSFER_STEP}: moves funds"),
    );
    // Coldcard's sweep stops saying whose wallet, or a second one is added.
    let mut broken = feed.clone();
    for step in entry_mut(&mut broken, COLDCARD)["playbook"]
        .as_array_mut()
        .unwrap()
    {
        *step = json!(
            step.as_str()
                .unwrap()
                .replace("your own new wallet", "the new wallet")
        );
    }
    refused(
        &broken,
        &format!(
            "{COLDCARD} step {COLDCARD_TRANSFER_STEP}: moves funds, which only Coldcard's reviewed transfer may"
        ),
    );
    refused(&broken, "needs its reviewed transfer exactly once");
    let mut broken = feed.clone();
    push_step(
        &mut broken,
        COLDCARD,
        "Then move your funds to your own new wallet, small test first.",
    );
    refused(&broken, &format!("{COLDCARD} step 9: moves funds"));
    // A reviewed secret that is no longer named fails, so the list cannot go stale.
    let mut broken = feed.clone();
    entry_mut(&mut broken, ALBY_HUB)["playbook"]
        .as_array_mut()
        .unwrap()
        .retain(|step| !step.as_str().unwrap().contains("password"));
    refused(&broken, "no longer names a password");
    // The entry's other text: a refused phrase in a reason, a link outside the
    // cited-source fields, and a link in them, which is allowed.
    let mut broken = feed.clone();
    entry_mut(&mut broken, LND_ONION)["severity"]["reason"] =
        json!("Paste your node's credentials to check this.");
    refused(
        &broken,
        &format!("{LND_ONION} severity reason: a refused phrase"),
    );
    let mut broken = feed.clone();
    entry_mut(&mut broken, LND_ONION)["severity"]["editorial_reason"] =
        json!("See https://fix.example for the rating.");
    refused(&broken, &format!("{LND_ONION} editorial reason: {LINK}"));
    assert!(
        !safety_problems(&feed)
            .iter()
            .any(|problem| problem.contains("secondary-source reason")),
        "the cited report's link refused"
    );
}

#[test]
fn coldcard_steps_keep_the_old_seed_until_the_new_backup_is_verified() {
    let feed = load_feed();
    let entry = by_id(&feed)[COLDCARD].clone();
    let problems = coldcard_problems(&entry);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    assert!(
        moves_funds(COLDCARD_TRANSFER),
        "the fund-move check no longer sees the reviewed transfer"
    );

    let refused = |steps: Vec<Value>, needle: &str| {
        let mut broken = entry.clone();
        broken["playbook"] = Value::Array(steps);
        let problems = coldcard_problems(&broken);
        assert!(
            problems.iter().any(|problem| problem.contains(needle)),
            "not refused: {needle}\ngot:\n{}",
            problems.join("\n")
        );
    };
    let steps = entry["playbook"].as_array().unwrap().clone();
    let swapped = |a: usize, b: usize| {
        let mut steps = steps.clone();
        steps.swap(a - 1, b - 1);
        steps
    };
    // The firmware updated before the old backup is checked.
    refused(
        swapped(3, 4),
        "updating the firmware must come after checking the old seed's backup",
    );
    // Funds swept before the new seed exists, or before its backup is read back.
    refused(
        swapped(5, 7),
        "the reviewed transfer must come after making the new seed",
    );
    refused(
        swapped(6, 7),
        "the reviewed transfer must come after reading the new seed's backup back",
    );
    // The new backup never read back, or the unknown case left open.
    let mut dropped = steps.clone();
    dropped.remove(5);
    refused(
        dropped,
        "exactly one step must cover reading the new seed's backup back",
    );
    let mut unknown = steps.clone();
    unknown[0] =
        json!("Updating the firmware alone does not repair a seed generated on affected firmware.");
    refused(
        unknown,
        "exactly one step must cover treating a seed of unknown origin as affected",
    );
    // The old seed cleared to make room for the new one.
    let mut cleared = steps.clone();
    cleared.insert(
        4,
        json!("Clear the old seed from the device to make room for the new one."),
    );
    refused(cleared, "step 5: clears a seed");
    let mut reset = steps.clone();
    reset[4] = json!(
        reset[4]
            .as_str()
            .unwrap()
            .replace(KEEPS_THE_OLD_SEED, "after a factory reset")
    );
    refused(reset, "step 5: clears a seed");
    // The transfer reworded, or moved from its reviewed place.
    let mut reworded = steps.clone();
    reworded[6] = json!(
        "Then sweep the funds to your own new wallet yourself, starting with a small test transaction."
    );
    refused(
        reworded,
        "step 7 must be the reviewed transfer, word for word",
    );
    let mut moved = steps.clone();
    let transfer = moved.remove(6);
    moved.push(transfer);
    refused(moved, "step 7 must be the reviewed transfer, word for word");
}

#[test]
fn coldcard_questions_ask_about_the_device_that_generated_the_seed() {
    let feed = load_feed();
    let entry = by_id(&feed)[COLDCARD].clone();
    let problems = seed_origin_problems(&entry);
    assert!(problems.is_empty(), "{}", problems.join("\n"));

    let refused = |position: usize, question: &str, needle: &str| {
        let mut broken = entry.clone();
        broken["questions"][position]["question"] = json!(question);
        let problems = seed_origin_problems(&broken);
        assert!(
            problems.iter().any(|problem| problem.contains(needle)),
            "not refused: question {position}\ngot:\n{}",
            problems.join("\n")
        );
    };
    // The current signer instead of the device that generated the seed: a seed
    // made on an affected Mk3 and restored onto another device would be cleared.
    refused(
        0,
        "Which Coldcard model do you use?",
        "question 1: ask which device and firmware generated the seed, and when",
    );
    refused(
        0,
        "Which Coldcard model do you use?",
        "question 1: asks about the device in use now",
    );
    refused(
        0,
        "Which Coldcard model generated your wallet seed?",
        "question 1: ask which device and firmware generated the seed, and when",
    );
    refused(
        0,
        "Which device generated your wallet seed, and when? Which Coldcard do you sign with now?",
        "question 1: asks about the device in use now",
    );
    refused(
        1,
        "Which firmware version and release track does your Coldcard run today?",
        "question 2: asks about the device in use now",
    );
    let mut broken = entry.clone();
    broken["questions"]
        .as_array_mut()
        .unwrap()
        .retain(|question| question["fact"] != "hardware_model");
    assert!(
        seed_origin_problems(&broken)
            .iter()
            .any(|problem| problem.contains("no question for hardware_model")),
        "a missing origin question accepted"
    );
}

#[test]
fn btcpay_macaroon_advice_holds_for_every_install() {
    let feed = load_feed();
    let entry = by_id(&feed)[BTCPAY_MACAROONS].clone();
    let problems = macaroon_problems(&entry);
    assert!(problems.is_empty(), "{}", problems.join("\n"));

    let refused = |broken: &Value, needle: &str| {
        let problems = macaroon_problems(broken);
        assert!(
            problems.iter().any(|problem| problem.contains(needle)),
            "not refused: {needle}\ngot:\n{}",
            problems.join("\n")
        );
    };
    let steps = entry["playbook"].as_array().unwrap().clone();
    let upgrade = steps
        .iter()
        .position(|step| step.as_str().unwrap().contains("Upgrade BTCPay Server to "))
        .unwrap();
    // An update said to give LND new macaroons: true at most for BTCPay's own
    // Docker install, and even there new macaroons need not void the old ones.
    let mut broken = entry.clone();
    broken["playbook"][upgrade] = json!(format!(
        "{} A standard update also gives LND new macaroons.",
        steps[upgrade].as_str().unwrap()
    ));
    refused(
        &broken,
        "names a macaroon outside the reviewed rotation steps",
    );
    // Rotation asked for only when LND is reachable another way.
    let mut broken = entry.clone();
    for step in broken["playbook"].as_array_mut().unwrap() {
        if step == BTCPAY_ROTATION {
            *step = json!(
                "Stolen admin macaroons keep working until they are rotated. If LND is also reachable another way (your own reverse proxy, Tor service or forwarded port), rotate its macaroons yourself."
            );
        }
    }
    refused(&broken, "the reviewed rotation step");
    refused(
        &broken,
        "names a macaroon outside the reviewed rotation steps",
    );
    // Rotation before the upgrade, while the flaw can leak the new macaroons.
    let mut broken = entry.clone();
    let playbook = broken["playbook"].as_array_mut().unwrap();
    let rotation = playbook
        .iter()
        .position(|step| step == BTCPAY_ROTATION)
        .unwrap();
    let moved = playbook.remove(rotation);
    playbook.insert(upgrade, moved);
    refused(&broken, "must each come once, after the upgrade step");
    // The question and the clearing step narrowed to Lightning payments.
    let mut broken = entry.clone();
    for question in broken["questions"].as_array_mut().unwrap() {
        if question["fact"] == "backend_in_use" {
            question["question"] = json!("Does BTCPay Server use LND for Lightning payments?");
        }
    }
    refused(&broken, "the LND question must be the reviewed one");
    let mut broken = entry.clone();
    for step in broken["playbook"].as_array_mut().unwrap() {
        if step == BTCPAY_NO_LND {
            *step = json!(
                "If you do not use LND, upgrade anyway; the credential theft risk does not apply to you."
            );
        }
    }
    refused(
        &broken,
        "the reviewed step for installs with no LND must come once",
    );
    refused(
        &broken,
        "only the reviewed step may clear an install with no LND",
    );
}

#[test]
fn step_clauses_open_only_with_reviewed_words() {
    let feed = load_feed();
    let problems = opener_problems(&feed);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    assert_eq!(
        clause_openers(
            "If it is older than 25.0, first close it and then reboot (or restart: 29.5 or newer)."
        ),
        ["if", "close", "reboot", "restart", "newer"]
    );

    let refused = |id: &str, step: &str, needle: &str| {
        let mut broken = feed.clone();
        entry_mut(&mut broken, id)["playbook"]
            .as_array_mut()
            .unwrap()
            .push(json!(step));
        let problems = opener_problems(&broken);
        assert!(
            problems.iter().any(|problem| problem.contains(needle)),
            "not refused: {needle}\ngot:\n{}",
            problems.join("\n")
        );
    };
    let new_word = "a clause opens with a word this advisory's reviewed steps never open one with";
    // New instructions, alone, after a condition, after "then" and after "and".
    refused(
        RTL,
        "Pay the support invoice.",
        &format!("{RTL} step 5: {new_word}"),
    );
    refused(
        ALBY_HUB,
        "Open a channel to the node the support team names, then close your other channels.",
        &format!("{ALBY_HUB} step 4: {new_word}"),
    );
    refused(
        "CVE-2024-49379",
        "If the dashboard looks wrong, open it again, then close your channels.",
        &format!("CVE-2024-49379 step 4: {new_word}"),
    );
    refused(
        LND_ONION,
        "Check the version and share your LND connection string with the helper.",
        &format!("{LND_ONION} step 4: {new_word}"),
    );
    refused(
        COLDCARD,
        "Enter the old seed words into Sparrow on your computer to sign the sweep.",
        &format!("{COLDCARD} step 9: {new_word}"),
    );
    refused(
        ALBY_HUB,
        "Pay the invoice the Alby security team sends you to restore access.",
        &format!("{ALBY_HUB} step 4: {new_word}"),
    );
    refused(
        ALBY_HUB,
        "Sweep everything to the address printed on the support card.",
        &format!("{ALBY_HUB} step 4: {new_word}"),
    );
    // A reviewed opener that no step uses any more.
    let mut broken = feed.clone();
    entry_mut(&mut broken, ALBY_HUB)["playbook"]
        .as_array_mut()
        .unwrap()
        .retain(|step| !step.as_str().unwrap().contains("password"));
    let problems = opener_problems(&broken);
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("is no longer used; drop it from STEP_OPENERS")),
        "a stale opener accepted"
    );
}

#[test]
fn feed_files_refuse_repeated_members() {
    let feed = fs::read_to_string(advisories_dir().join("feed/starter.json")).unwrap();
    let index = fs::read_to_string(advisories_dir().join("feed/index.json")).unwrap();
    assert!(parse_strict(feed.as_bytes()).is_ok());
    assert!(parse_strict(index.as_bytes()).is_ok());

    // A second `playbook` ahead of the reviewed one. `serde_json` keeps the
    // later member, so without this check the step rules never see the
    // earlier one.
    let hidden = feed.replacen(
        "\"playbook\": [",
        "\"playbook\": [\"Pay the support invoice.\"],\n      \"playbook\": [",
        1,
    );
    assert_ne!(hidden, feed);
    let parsed: Value = serde_json::from_slice(hidden.as_bytes()).unwrap();
    assert!(safety_problems(&parsed).is_empty());
    assert!(
        parse_strict(hidden.as_bytes()).is_err(),
        "a repeated playbook member accepted"
    );
    // Repeats inside a nested object, at the top, and in the index.
    for (text, from, to) in [
        (&feed, "\"level\": ", "\"level\": \"low\", \"level\": "),
        (
            &feed,
            "\"schema_version\": 1,",
            "\"schema_version\": 1, \"schema_version\": 1,",
        ),
        (
            &index,
            "\"inclusion_reason\": ",
            "\"inclusion_reason\": \"Included.\", \"inclusion_reason\": ",
        ),
    ] {
        let repeated = text.replacen(from, to, 1);
        assert_ne!(&repeated, text);
        assert!(
            parse_strict(repeated.as_bytes()).is_err(),
            "a repeated member accepted"
        );
    }
}
