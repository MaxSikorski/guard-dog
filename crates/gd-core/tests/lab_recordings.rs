//! The lab recordings judge. Each committed recording (`fixtures/lab-recorded/`,
//! from `lab/compose.yml`, and `fixtures/lab-old-recorded/`, from
//! `lab/compose.old.yml`) must hold exactly what `lab/up.sh` writes, recorded
//! from exactly the images and versions its own compose file pins. Those pins
//! are the reviewed tables `EXPECTED` and `EXPECTED_OLD` in `lab_compose.rs`, so
//! changing an image in either lab fails here until that lab is re-recorded.
//!
//! - The manifest is read by the strict reader `two_backends.rs` uses (shared in
//!   `common`). Its `# image` lines and versions are its compose file's images
//!   and expected-version labels, each `# ... reported` text means its version,
//!   and the whole file is byte for byte what `lab/up.sh` writes for those
//!   facts, so no other line, key or comment can be committed.
//! - The recording holds the manifest and `replies/`, and `replies/` exactly
//!   seven bodies, seven heads and the challenge head. Each head is one of the
//!   few texts `lab/up.sh` writes for its call. Each body is one JSON document
//!   whose chain, LND state or version agrees with the manifest, read by
//!   `lab/up.sh`'s own rules.
//! - Every file is read through `common::read_in_tree`, which never follows a
//!   symlink anywhere on the path.
//!
//! Failure messages name a recording, a path from the fixed layout, an id and
//! the failed condition, never text read from a file.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use common::{
    CHALLENGE_HEAD, MAX_MANIFEST_BYTES, MAX_REPLY_BYTES, RECORDINGS, REPLY_CALLS, View,
    check_reported, compose_products, manifest_images, manifest_reported, parse_manifest, read,
    read_in_tree, root, version_from_reported,
};
use serde_json::Value;

/// What `lab/up.sh` writes above each `[[service]]` (step 10), in id order: the
/// compose service, its id, and how its version was read.
const ENTRIES: [(&str, &str, &str); 5] = [
    (
        "bitcoind",
        "bitcoin-core",
        "bitcoin-cli getnetworkinfo .subversion",
    ),
    ("cln", "core-lightning", "lightning-cli getinfo .version"),
    ("lnd", "lnd", "lncli version .lnd.version"),
    ("nutshell", "nutshell", "NUT-06 GET /v1/info .version"),
    ("strfry", "strfry", "NIP-11 GET / .version"),
];

/// The states LND's `/v1/state` may report: the ones `catalog/lnd.toml`
/// identifies LND by.
const LND_STATES: [&str; 6] = [
    "NON_EXISTING",
    "LOCKED",
    "UNLOCKED",
    "RPC_ACTIVE",
    "SERVER_ACTIVE",
    "WAITING_TO_START",
];

/// The manifest `lab/up.sh` writes (step 10) for these facts, byte for byte.
/// `None` if a fact it needs is missing.
fn up_sh_manifest(
    view: &View,
    reported: &BTreeMap<String, String>,
    products: &BTreeMap<String, (String, String)>,
    description: &str,
) -> Option<String> {
    let fact = |key: &str| view.facts.get(key);
    let mut text = format!(
        "# Written by lab/up.sh. Every version was read from the running service itself,\n\
         # never from an image tag.\n\
         format = 1\nplatform = \"docker\"\nsource = \"lab\"\nrecorder = \"lab/up.sh format 1\"\n\
         chain = \"{}\"\narch = \"{}\"\nblock_storage = \"{}\"\nexposure = \"{}\"\n\
         description = \"{description}\"\n",
        fact("chain")?,
        fact("arch")?,
        fact("block_storage")?,
        fact("exposure")?,
    );
    for (service, id, how) in ENTRIES {
        let (image, version) = products.get(id)?;
        let said = reported.get(id)?;
        text.push_str(&format!(
            "\n# {service} reported \"{said}\" ({how})\n# image {image}\n[[service]]\nid = \"{id}\"\nversion = \"{version}\"\n"
        ));
    }
    Some(text)
}

/// Everything wrong with a recording's manifest, given the text of the compose
/// file it was recorded from and the description `lab/up.sh` writes for that
/// file. On success, each service's version by id.
fn manifest_problems(
    text: &str,
    compose: &str,
    description: &str,
) -> Result<BTreeMap<String, String>, String> {
    let view = parse_manifest(text)?;
    if view.facts["chain"] != "regtest" {
        return Err("the chain is not regtest".into());
    }
    let versions: BTreeMap<String, String> = view
        .facts
        .iter()
        .filter_map(|(key, version)| {
            Some((key.strip_prefix("service ")?.to_owned(), version.clone()))
        })
        .collect();
    let products = compose_products(compose);
    if !versions.keys().eq(products.keys()) {
        return Err("the services are not its compose file's lab services".into());
    }
    let images = manifest_images(text)?;
    for (id, (image, version)) in &products {
        if images.get(id) != Some(image) {
            return Err(format!(
                "service {id}: not recorded from the image its compose file pins; re-record it (lab/README.md)"
            ));
        }
        if versions.get(id) != Some(version) {
            return Err(format!(
                "service {id}: version is not its compose file's expected-version label"
            ));
        }
    }
    // The reported texts passed `is_plain`, but are still not echoed here.
    check_reported(text, &view)
        .map_err(|_| "a reported text does not mean its service's version".to_owned())?;
    let reported = manifest_reported(text)?;
    if up_sh_manifest(&view, &reported, &products, description).as_deref() != Some(text) {
        return Err(
            "not exactly the text lab/up.sh writes for these facts: a line, key or comment was added or changed"
                .into(),
        );
    }
    Ok(versions)
}

/// The heads `lab/up.sh` writes for a reply (`record`, and the challenge in
/// step 8b), with the values the lab's services send: `application/json` for
/// every body, 200 (clnrest answers `getinfo` with 201 Created), and bitcoind's
/// 401 page, `text/html; charset=ISO-8859-1` or no Content-Type, for the
/// challenge.
fn allowed_heads(path: &str) -> Vec<String> {
    if path == CHALLENGE_HEAD {
        return ["text/html; charset=ISO-8859-1", ""]
            .iter()
            .map(|kind| {
                format!(
                    "status = 401\ncontent_type = \"{kind}\"\nwww_authenticate = 'Basic realm=\"jsonrpc\"'\n"
                )
            })
            .collect();
    }
    let statuses: &[u16] = if path == "cln/getinfo.head.toml" {
        &[200, 201]
    } else {
        &[200]
    };
    statuses
        .iter()
        .map(|status| format!("status = {status}\ncontent_type = \"application/json\"\n"))
        .collect()
}

fn head_problems(path: &str, text: &str) -> Result<(), String> {
    if allowed_heads(path).iter().any(|head| head == text) {
        Ok(())
    } else {
        Err(format!(
            "{path}: not a head lab/up.sh writes for this call (its status, Content-Type and WWW-Authenticate are pinned)"
        ))
    }
}

/// What a body says, read by `lab/up.sh`'s own rules (`version_from_reported`,
/// shared with `two_backends.rs`), against the manifest's versions.
fn body_problems(
    call: &str,
    text: &str,
    versions: &BTreeMap<String, String>,
) -> Result<(), String> {
    if text.contains("gdlabcanary-") {
        return Err("holds a canary".into());
    }
    let body: Value = serde_json::from_str(text).map_err(|_| "not one JSON document".to_owned())?;
    let said = |pointer: &str| {
        body.pointer(pointer)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("no text at {pointer}"))
    };
    let (id, raw) = match call {
        "bitcoind/getblockchaininfo" => {
            return if said("/result/chain")? == "regtest" {
                Ok(())
            } else {
                Err("the chain is not regtest".into())
            };
        }
        "lnd/state" => {
            return if LND_STATES.contains(&said("/state")?) {
                Ok(())
            } else {
                Err("not a state catalog/lnd.toml knows".into())
            };
        }
        "bitcoind/getnetworkinfo" => ("bitcoin-core", said("/result/subversion")?),
        "cln/getinfo" => ("core-lightning", said("/version")?),
        "lnd/versioner-version" => ("lnd", said("/version")?),
        "nutshell/info" => ("nutshell", said("/version")?),
        "strfry/nip11" => ("strfry", said("/version")?),
        _ => return Err("not a recorded call".into()),
    };
    let version = version_from_reported(id, raw)
        .ok_or_else(|| format!("service {id}: the version is not in its usual shape"))?;
    if versions.get(id) == Some(&version) {
        Ok(())
    } else {
        Err(format!("service {id}: the version is not the manifest's"))
    }
}

/// The names in a folder, looked at without following links: `true` for a
/// real folder, `false` for a regular file. Anything else (a symlink, a pipe, a
/// name that is not UTF-8) is an error that never names the entry.
fn entries(dir: &Path) -> Result<BTreeMap<String, bool>, String> {
    let mut out = BTreeMap::new();
    for entry in fs::read_dir(dir).map_err(|e| format!("cannot list a recording folder: {e}"))? {
        let entry = entry.map_err(|e| format!("cannot list a recording folder: {e}"))?;
        let kind = entry
            .file_type()
            .map_err(|e| format!("cannot look at a recording entry: {e}"))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "a recording entry's name is not UTF-8".to_owned())?;
        if !(kind.is_dir() || kind.is_file()) {
            return Err("a recording entry is a symlink or another odd file".into());
        }
        out.insert(name, kind.is_dir());
    }
    Ok(out)
}

/// Everything wrong with one committed recording under `base` (the repository
/// root in the gate, a scratch copy in `a_symlinked_recording_is_refused`).
fn recording_problems(
    base: &Path,
    name: &str,
    compose: &str,
    description: &str,
) -> Result<(), String> {
    let dir = format!("fixtures/{name}");
    let manifest = read_in_tree(base, &format!("{dir}/manifest.toml"), MAX_MANIFEST_BYTES)?;
    let versions = manifest_problems(&manifest, compose, description)?;

    // The layout: the manifest and replies/ at the top; in replies/, one folder
    // per service holding exactly its bodies and heads.
    let want_top = BTreeMap::from([
        ("manifest.toml".to_owned(), false),
        ("replies".to_owned(), true),
    ]);
    if entries(&base.join(&dir))? != want_top {
        return Err("the recording holds something besides manifest.toml and replies/".into());
    }
    let mut want: BTreeSet<String> = REPLY_CALLS
        .iter()
        .flat_map(|call| [format!("{call}.json"), format!("{call}.head.toml")])
        .collect();
    want.insert(CHALLENGE_HEAD.to_owned());
    let mut found = BTreeSet::new();
    for (service, is_dir) in entries(&base.join(&dir).join("replies"))? {
        if !is_dir {
            return Err("replies/ holds a file outside a service folder".into());
        }
        for (file, is_dir) in entries(&base.join(&dir).join("replies").join(&service))? {
            if is_dir {
                return Err("a service folder in replies/ holds a folder".into());
            }
            found.insert(format!("{service}/{file}"));
        }
    }
    if found != want {
        let missing: Vec<&String> = want.difference(&found).collect();
        return Err(format!(
            "replies/ is not exactly seven bodies, seven heads and the challenge head: missing {missing:?}, {} other file(s)",
            found.difference(&want).count()
        ));
    }

    for call in REPLY_CALLS {
        let body = read_in_tree(base, &format!("{dir}/replies/{call}.json"), MAX_REPLY_BYTES)?;
        body_problems(call, &body, &versions).map_err(|e| format!("{call}.json: {e}"))?;
        let head = format!("{call}.head.toml");
        head_problems(
            &head,
            &read_in_tree(base, &format!("{dir}/replies/{head}"), MAX_REPLY_BYTES)?,
        )?;
    }
    head_problems(
        CHALLENGE_HEAD,
        &read_in_tree(
            base,
            &format!("{dir}/replies/{CHALLENGE_HEAD}"),
            MAX_REPLY_BYTES,
        )?,
    )
}

#[test]
fn lab_recordings_are_whole_and_clean() {
    for (name, compose, description) in RECORDINGS {
        recording_problems(&root(), name, &read(compose), description)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

/// The shape `manifest_problems` rebuilds is the one `lab/up.sh` writes, with
/// the same descriptions and the same entries.
#[test]
fn the_manifest_shape_is_the_one_up_sh_writes() {
    let up = read("lab/up.sh");
    for line in [
        r"printf '# Written by lab/up.sh. Every version was read from the running service itself,\n'",
        r"printf '# never from an image tag.\n'",
        r#"printf '\n# %s reported "%s" (%s)\n# image %s\n[[service]]\nid = "%s"\nversion = "%s"\n' \"#,
        r#"printf 'description = "%s"\n' "$DESCRIPTION""#,
    ] {
        assert!(up.contains(line), "lab/up.sh no longer writes: {line}");
    }
    for (name, _, description) in RECORDINGS {
        assert!(
            up.contains(&format!("DESCRIPTION=\"{description}\"")),
            "lab/up.sh no longer writes the description of {name}"
        );
    }
    for (service, _, how) in ENTRIES {
        assert!(
            up.lines().any(
                |l| l.trim_start().starts_with(&format!("entry {service} \""))
                    && l.contains(&format!(" \"{how}\" "))
            ),
            "lab/up.sh no longer writes the entry for {service} read by {how}"
        );
    }
}

/// Each edit to the old recording, or to the compose file it was recorded
/// from, is refused, for its own reason.
#[test]
fn every_edit_to_a_recording_is_caught() {
    let (name, compose_rel, description) = RECORDINGS[1];
    let manifest = read(&format!("fixtures/{name}/manifest.toml"));
    let compose = read(compose_rel);
    manifest_problems(&manifest, &compose, description).unwrap();
    let stripped: String = manifest
        .lines()
        .filter(|l| !l.starts_with("# image ") && !l.contains(" reported \""))
        .map(|l| format!("{l}\n"))
        .collect();
    let cases: [(&str, String, String, &str); 10] = [
        (
            "another nutshell digest in the compose file",
            manifest.clone(),
            compose.replacen(
                "cashubtc/nutshell@sha256:a1a6dd26",
                "cashubtc/nutshell@sha256:00000000",
                1,
            ),
            "service nutshell: not recorded from the image",
        ),
        (
            "the image and reported lines deleted",
            stripped,
            compose.clone(),
            "no # image line above service bitcoin-core",
        ),
        (
            "strfry moved on in the compose file only",
            manifest.clone(),
            compose
                .replacen(
                    "ghcr.io/hoytech/strfry@sha256:36f1886d",
                    "ghcr.io/hoytech/strfry@sha256:00000000",
                    1,
                )
                .replacen(
                    "expected-version: \"1.1.2-148-g4cd3cf6\"",
                    "expected-version: \"1.1.3\"",
                    1,
                ),
            "service strfry: not recorded from the image",
        ),
        (
            "an extra comment line",
            manifest.replacen("[[service]]", "# a note\n[[service]]", 1),
            compose.clone(),
            "not exactly the text lab/up.sh writes",
        ),
        (
            "an extra key",
            manifest.replacen("exposure = ", "note = \"x\"\nexposure = ", 1),
            compose.clone(),
            "unknown key \"note\"",
        ),
        (
            "a trailing comment after a value",
            manifest.replacen("version = \"0.17.0\"", "version = \"0.17.0\" # x", 1),
            compose.clone(),
            "not exactly the text lab/up.sh writes",
        ),
        (
            "another description",
            manifest.replacen(" at older, affected releases", "", 1),
            compose.clone(),
            "not exactly the text lab/up.sh writes",
        ),
        (
            "another way of reading a version",
            manifest.replacen("(NUT-06 GET /v1/info .version)", "(a guess)", 1),
            compose.clone(),
            "not exactly the text lab/up.sh writes",
        ),
        (
            "a version and its reported text both changed",
            manifest.replace("0.17.0", "0.17.1"),
            compose.clone(),
            "service nutshell: version is not",
        ),
        (
            "another chain",
            manifest.replacen("chain = \"regtest\"", "chain = \"signet\"", 1),
            compose.clone(),
            "chain is not regtest",
        ),
    ];
    let mut misses = Vec::new();
    for (what, m, c, want) in cases {
        match manifest_problems(&m, &c, description) {
            Ok(_) => misses.push(format!("{what}: accepted")),
            Err(e) if !e.contains(want) => {
                misses.push(format!("{what}: refused with {e:?}, not {want:?}"));
            }
            Err(_) => {}
        }
    }
    assert!(misses.is_empty(), "missed:\n{}", misses.join("\n"));
}

/// Each head or body `lab/up.sh` would never write is refused.
#[test]
fn every_odd_head_or_body_is_caught() {
    let onion = format!("application/{}.onion", "abcdefghij234567".repeat(3));
    let mut misses = Vec::new();
    for (what, path, text) in [
        (
            "an onion name as the Content-Type",
            "strfry/nip11.head.toml",
            format!("status = 200\ncontent_type = \"{onion}\"\n"),
        ),
        (
            "an address as the Content-Type",
            "nutshell/info.head.toml",
            "status = 200\ncontent_type = \"application/203.0.113.7\"\n".to_owned(),
        ),
        (
            "a comment after a value",
            "lnd/state.head.toml",
            "status = 200 # note\ncontent_type = \"application/json\"\n".to_owned(),
        ),
        (
            "another charset on the challenge",
            CHALLENGE_HEAD,
            "status = 401\ncontent_type = \"text/html; charset=x0\"\nwww_authenticate = 'Basic realm=\"jsonrpc\"'\n".to_owned(),
        ),
        (
            "201 from a service other than clnrest",
            "nutshell/info.head.toml",
            "status = 201\ncontent_type = \"application/json\"\n".to_owned(),
        ),
    ] {
        if head_problems(path, &text).is_ok() {
            misses.push(what);
        }
    }
    let versions = BTreeMap::from([("lnd".to_owned(), "0.18.4-beta".to_owned())]);
    for (what, call, text) in [
        (
            "an LND state no catalog knows",
            "lnd/state",
            r#"{"state":"review-marker"}"#,
        ),
        (
            "two JSON documents",
            "lnd/state",
            r#"{"state":"SERVER_ACTIVE"}{}"#,
        ),
        (
            "another chain",
            "bitcoind/getblockchaininfo",
            r#"{"result":{"chain":"signet"},"error":null,"id":"gd"}"#,
        ),
        (
            "another LND version",
            "lnd/versioner-version",
            r#"{"version":"0.18.5-beta"}"#,
        ),
        (
            "a canary",
            "lnd/state",
            r#"{"state":"SERVER_ACTIVE","x":"gdlabcanary-00"}"#,
        ),
    ] {
        if body_problems(call, text, &versions).is_ok() {
            misses.push(what);
        }
    }
    assert!(misses.is_empty(), "accepted: {misses:?}");
}

/// A recording reached through a symlink, or holding one, is refused, even
/// when the link points at a good copy, and so is anything extra. Every link
/// points into the test's own scratch folder, never at the committed files.
#[cfg(unix)]
#[test]
fn a_symlinked_recording_is_refused() {
    use std::os::unix::fs::symlink;
    let (name, compose, description) = RECORDINGS[1];
    let compose = read(compose);
    let real = root().join("fixtures").join(name);
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("lab-recordings-links");
    let good = base.join("good");
    let recording = base.join("fixtures").join(name);
    let copy_into = |into: &Path| {
        let files = REPLY_CALLS
            .iter()
            .flat_map(|c| {
                [
                    format!("replies/{c}.json"),
                    format!("replies/{c}.head.toml"),
                ]
            })
            .chain([
                format!("replies/{CHALLENGE_HEAD}"),
                "manifest.toml".to_owned(),
            ]);
        for path in files {
            let to = into.join(&path);
            fs::create_dir_all(to.parent().unwrap()).unwrap();
            fs::copy(real.join(&path), &to).unwrap();
        }
    };
    let fresh_copy = || {
        let _ = fs::remove_dir_all(&base);
        copy_into(&good);
        copy_into(&recording);
        recording_problems(&base, name, &compose, description).unwrap();
    };
    let refused = |what: &str| {
        assert!(
            recording_problems(&base, name, &compose, description).is_err(),
            "{what} was accepted"
        );
    };

    fresh_copy();
    fs::remove_file(recording.join("manifest.toml")).unwrap();
    symlink(good.join("manifest.toml"), recording.join("manifest.toml")).unwrap();
    refused("a symlinked manifest");

    fresh_copy();
    let body = recording.join("replies/strfry/nip11.json");
    fs::remove_file(&body).unwrap();
    symlink(good.join("replies/strfry/nip11.json"), &body).unwrap();
    refused("a symlinked body");

    fresh_copy();
    fs::remove_dir_all(recording.join("replies/strfry")).unwrap();
    symlink(
        good.join("replies/strfry"),
        recording.join("replies/strfry"),
    )
    .unwrap();
    refused("a symlinked service folder");

    fresh_copy();
    fs::remove_dir_all(&recording).unwrap();
    symlink(&good, &recording).unwrap();
    refused("a symlinked recording folder");

    fresh_copy();
    fs::write(recording.join("notes.txt"), "x").unwrap();
    refused("an extra file next to the manifest");

    fresh_copy();
    fs::write(recording.join("replies/strfry/nip11.txt"), "x").unwrap();
    refused("an extra reply file");

    let _ = fs::remove_dir_all(&base);
}
