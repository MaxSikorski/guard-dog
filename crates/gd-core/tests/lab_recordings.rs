//! Check the lab reply layout and the evidence carried by each recorded call.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::Path;

use regex::Regex;
use serde_json::Value;
use toml::Table;

const CALLS: [&str; 7] = [
    "bitcoind/getblockchaininfo",
    "bitcoind/getnetworkinfo",
    "cln/getinfo",
    "lnd/state",
    "lnd/versioner-version",
    "nutshell/info",
    "strfry/nip11",
];
const CHALLENGE: &str = "bitcoind/challenge.head.toml";
const EXPECTED_OLD: [(&str, &str); 5] = [
    ("bitcoin-core", "28.1"),
    ("core-lightning", "25.12.1"),
    ("lnd", "0.18.4-beta"),
    ("nutshell", "0.17.0"),
    ("strfry", "1.1.2-148-g4cd3cf6"),
];

fn files(root: &Path) -> BTreeSet<String> {
    let mut paths = BTreeSet::new();
    for service in fs::read_dir(root).unwrap() {
        let service = service.unwrap();
        assert!(service.file_type().unwrap().is_dir());
        let name = service.file_name().into_string().unwrap();
        assert!(
            CALLS
                .iter()
                .any(|call| call.split_once('/').unwrap().0 == name)
        );
        for reply in fs::read_dir(service.path()).unwrap() {
            let reply = reply.unwrap();
            assert!(reply.file_type().unwrap().is_file());
            paths.insert(format!(
                "{name}/{}",
                reply.file_name().into_string().unwrap()
            ));
        }
    }
    paths
}

fn check_body(call: &str, body: &Value, versions: &BTreeMap<&str, &str>, core: &Regex) {
    let (id, version) = match call {
        "bitcoind/getblockchaininfo" => {
            assert_eq!(body["result"]["chain"].as_str(), Some("regtest"));
            return;
        }
        "bitcoind/getnetworkinfo" => {
            let raw = body["result"]["subversion"].as_str().unwrap();
            let release = core.captures(raw).unwrap().get(1).unwrap().as_str();
            (
                "bitcoin-core",
                release.strip_suffix(".0").unwrap_or(release),
            )
        }
        "cln/getinfo" => {
            let raw = body["version"].as_str().unwrap();
            ("core-lightning", raw.strip_prefix('v').unwrap_or(raw))
        }
        "lnd/state" => {
            assert!(
                body["state"]
                    .as_str()
                    .is_some_and(|state| !state.is_empty())
            );
            return;
        }
        "lnd/versioner-version" => ("lnd", body["version"].as_str().unwrap()),
        "nutshell/info" => {
            let raw = body["version"].as_str().unwrap();
            ("nutshell", raw.strip_prefix("Nutshell/").unwrap_or(raw))
        }
        "strfry/nip11" => ("strfry", body["version"].as_str().unwrap()),
        _ => panic!("unexpected lab call"),
    };
    assert!(
        versions.get(id).copied() == Some(version),
        "{call} version mismatch"
    );
}

fn check_head(path: &str, head: &Table, content_type: &Regex) {
    let keys: BTreeSet<_> = head.keys().map(String::as_str).collect();
    let status = head["status"].as_integer().unwrap();
    let kind = head["content_type"].as_str().unwrap();
    if path == CHALLENGE {
        assert_eq!(
            keys,
            BTreeSet::from(["status", "content_type", "www_authenticate"])
        );
        assert_eq!(status, 401);
        assert_eq!(
            head["www_authenticate"].as_str(),
            Some(r#"Basic realm="jsonrpc""#)
        );
        assert!(kind.is_empty() || content_type.is_match(kind));
    } else {
        assert_eq!(keys, BTreeSet::from(["status", "content_type"]));
        assert!(
            status == 200 || (path == "cln/getinfo.head.toml" && status == 201),
            "{path}: HTTP {status}"
        );
        assert!(content_type.is_match(kind), "{path}: invalid content type");
    }
}

#[test]
fn lab_recordings_are_whole_and_clean() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
    let core = Regex::new(r"^/Satoshi:([0-9]+\.[0-9]+\.[0-9]+)/$").unwrap();
    let content_type = Regex::new(r"^[a-z0-9.+/-]+(; ?charset=[A-Za-z0-9-]+)?$").unwrap();
    let bodies: BTreeSet<_> = CALLS.map(|call| format!("{call}.json")).into();
    let full: BTreeSet<_> = bodies
        .iter()
        .cloned()
        .chain(CALLS.map(|call| format!("{call}.head.toml")))
        .chain([CHALLENGE.to_owned()])
        .collect();

    for name in ["lab-recorded", "lab-old-recorded"] {
        let recording = root.join(name);
        let manifest = fs::read_to_string(recording.join("manifest.toml")).unwrap();
        assert!(!manifest.contains("gdlabcanary-"));
        let planned = manifest.starts_with("# Planned manifest.");
        let manifest: Table = manifest
            .parse()
            .unwrap_or_else(|_| panic!("{name}: invalid manifest TOML"));
        assert_eq!(manifest["chain"].as_str(), Some("regtest"));
        let rows = manifest["service"].as_array().unwrap();
        let versions: BTreeMap<_, _> = rows
            .iter()
            .map(|row| {
                (
                    row["id"].as_str().unwrap(),
                    row["version"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(rows.len(), 5);
        assert_eq!(versions.len(), 5);

        let replies = recording.join("replies");
        let old = name == "lab-old-recorded";
        if old {
            assert_eq!(versions, BTreeMap::from(EXPECTED_OLD));
            if planned
                && matches!(replies.symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
            {
                let _ = writeln!(
                    std::io::stderr(),
                    "SKIPPED {name} replies: awaiting the live old-lab recording"
                );
                continue;
            }
            assert!(
                !planned,
                "{name}: replace the planned manifest with the one from the live run"
            );
        }
        assert!(replies.symlink_metadata().unwrap().is_dir());
        let paths = files(&replies);
        if !old && paths == bodies {
            let _ = writeln!(
                std::io::stderr(),
                "SKIPPED {name} HTTP heads: awaiting a fresh current-lab run"
            );
        } else {
            assert_eq!(paths, full, "{name} reply layout");
        }
        for path in paths {
            let text = fs::read_to_string(replies.join(&path)).unwrap();
            assert!(
                !text.contains("gdlabcanary-"),
                "{name}/{path} holds a canary"
            );
            if let Some(call) = path.strip_suffix(".json") {
                check_body(
                    call,
                    &serde_json::from_str(&text).unwrap(),
                    &versions,
                    &core,
                );
            } else {
                let head = text
                    .parse()
                    .unwrap_or_else(|_| panic!("{name}/{path}: invalid head TOML"));
                check_head(&path, &head, &content_type);
            }
        }
    }
}
