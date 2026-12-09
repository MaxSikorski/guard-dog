//! What the lab judges share (`two_backends.rs`, `lab_recordings.rs` and
//! `lab_compose.rs`), so each rule exists once:
//!
//! - the strict reader for the manifests `lab/up.sh` writes, and the rules that
//!   tie a manifest's `# image` and `# ... reported` lines to its services
//!   (moved here unchanged from `two_backends.rs`);
//! - `compose_products`: the images and expected versions a compose file pins;
//! - the committed recordings and their fixed layout, and `read_in_tree`, the one
//!   reader for every recorded file, which never follows a symlink.
//!
//! Nothing read from a manifest or a recording reaches an error message unless
//! it passed `is_id` or `is_plain`.

// Each test crate uses a different part of this module.
#![allow(dead_code)]
// Test-only module: a panic here is a failed check.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{ErrorKind, Read as _};
use std::path::{Path, PathBuf};

use toml::{Table, Value};
use yaml_rust2::YamlLoader;

pub const MANIFEST_KEYS: [&str; 10] = [
    "arch",
    "block_storage",
    "chain",
    "description",
    "exposure",
    "format",
    "platform",
    "recorder",
    "service",
    "source",
];
pub const MANIFEST_SERVICE_KEYS: [&str; 2] = ["id", "version"];
pub const MANIFEST_RECORDER: &str = "lab/up.sh format 1";
pub const MAX_SERVICES: usize = 32;
/// A real manifest is about 2 KB; anything over this is refused unread.
pub const MAX_MANIFEST_BYTES: usize = 16 * 1024;
pub const MAX_DESCRIPTION: usize = 200;

/// What a back end says about a setup: the families of facts it records, and
/// the facts themselves as sorted `key -> value` pairs. A key's family is its
/// first word: `chain`, `platform`, `service lnd`, `package lnd xz-utils`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub records: &'static [&'static str],
    pub facts: BTreeMap<String, String>,
}

/// The fact families a lab manifest records.
pub const MANIFEST_RECORDS: &[&str] = &[
    "arch",
    "block_storage",
    "chain",
    "exposure",
    "platform",
    "service",
    "source",
];
/// The one-word facts a manifest records, each `[a-z0-9-]`.
pub const MANIFEST_WORDS: [&str; 6] = [
    "arch",
    "block_storage",
    "chain",
    "exposure",
    "platform",
    "source",
];

pub fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

pub fn read(rel: &str) -> String {
    fs::read_to_string(root().join(rel)).unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
}

/// Open for reading without following a symlink and without waiting on a FIFO.
pub fn open_no_follow(path: &Path) -> std::io::Result<fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
    }
    #[cfg(not(unix))]
    {
        fs::File::open(path)
    }
}

/// Which file a `Metadata` is: (device, inode) on Unix.
pub fn identity(m: &fs::Metadata) -> (u64, u64) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        (m.dev(), m.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = m;
        (0, 0)
    }
}

/// Read at most `MAX_MANIFEST_BYTES` + 1 bytes, so an oversized file is never
/// loaded whole. `NotFound` is `Ok(None)`; every other error, and a symlink,
/// folder, FIFO or other odd file, is an error (never a skip).
///
/// The path is looked at first (`symlink_metadata`, so a FIFO is refused
/// before an open that would wait for a writer, and a symlink is refused),
/// then opened with `O_NOFOLLOW | O_NONBLOCK` (a FIFO or symlink swapped in
/// after the look neither blocks nor is followed), then the opened file must
/// be the very file that was looked at: same device and inode, still a
/// regular file.
pub fn read_manifest_file(path: &Path) -> Result<Option<String>, String> {
    let rel = path.display();
    let looked = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot look at {rel}: {e}")),
        Ok(m) => m,
    };
    if !looked.file_type().is_file() {
        return Err(format!(
            "{rel} is not a plain file (a symlink, folder or pipe)"
        ));
    }
    let file = match open_no_follow(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot open {rel}: {e}")),
        Ok(f) => f,
    };
    let opened = file
        .metadata()
        .map_err(|e| format!("cannot look at {rel}: {e}"))?;
    if !opened.is_file() || identity(&opened) != identity(&looked) {
        return Err(format!(
            "{rel} is not a plain file, or changed while it was being opened"
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_MANIFEST_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {rel}: {e}"))?;
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| format!("{rel} is not UTF-8"))
}

/// Each committed lab recording: its folder under `fixtures/`, the compose file
/// it was recorded from, and the description `lab/up.sh` writes for that file.
pub const RECORDINGS: [(&str, &str, &str); 2] = [
    (
        "lab-recorded",
        "lab/compose.yml",
        "Guard Dog regtest lab (lab/compose.yml): bitcoind, LND, Core Lightning, strfry and a Nutshell mint.",
    ),
    (
        "lab-old-recorded",
        "lab/compose.old.yml",
        "Guard Dog's old regtest lab (lab/compose.old.yml): bitcoind, LND, Core Lightning, strfry and a Nutshell mint at older, affected releases.",
    ),
];

/// The seven recorded calls, as `<service>/<call>` under a recording's
/// `replies/`: each has a `.json` body and a `.head.toml` head.
pub const REPLY_CALLS: [&str; 7] = [
    "bitcoind/getblockchaininfo",
    "bitcoind/getnetworkinfo",
    "cln/getinfo",
    "lnd/state",
    "lnd/versioner-version",
    "nutshell/info",
    "strfry/nip11",
];

/// The head of bitcoind's answer to a call with no login, which has no body.
pub const CHALLENGE_HEAD: &str = "bitcoind/challenge.head.toml";

/// The most a recorded reply file may hold; the real ones are under 2 KB.
pub const MAX_REPLY_BYTES: usize = 64 * 1024;

/// Read `rel`, a `/`-separated path under `base` built from the caller's own
/// constants, as UTF-8 text. Every folder on the way must be a real folder and
/// the file a regular file, each looked at without following a link, and the
/// file is opened with `open_no_follow` and must be the one looked at, so a
/// committed symlink can never make a judge read anything outside the tree. A
/// file over `limit` bytes is refused after reading `limit + 1`. Errors name
/// `rel` and the reason, never the file's text.
pub fn read_in_tree(base: &Path, rel: &str, limit: usize) -> Result<String, String> {
    let parts: Vec<&str> = rel.split('/').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || *p == "." || *p == "..")
    {
        return Err(format!("{rel}: not a plain relative path"));
    }
    let mut path = base.to_path_buf();
    let mut looked = None;
    for (n, part) in parts.iter().enumerate() {
        path.push(part);
        let meta =
            fs::symlink_metadata(&path).map_err(|e| format!("{rel}: cannot look at it: {e}"))?;
        if n + 1 < parts.len() {
            if !meta.file_type().is_dir() {
                return Err(format!(
                    "{rel}: a folder on its path is a symlink or not a folder"
                ));
            }
        } else if meta.file_type().is_file() {
            looked = Some(meta);
        } else {
            return Err(format!(
                "{rel}: not a regular file (a symlink, folder or pipe)"
            ));
        }
    }
    let looked = looked.ok_or_else(|| format!("{rel}: not a plain relative path"))?;
    let file = open_no_follow(&path).map_err(|e| format!("{rel}: cannot open it: {e}"))?;
    let opened = file
        .metadata()
        .map_err(|e| format!("{rel}: cannot look at it: {e}"))?;
    if !opened.is_file() || identity(&opened) != identity(&looked) {
        return Err(format!("{rel}: changed while it was being opened"));
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{rel}: cannot read it: {e}"))?;
    if bytes.len() > limit {
        return Err(format!("{rel}: over {limit} bytes"));
    }
    String::from_utf8(bytes).map_err(|_| format!("{rel}: not UTF-8"))
}

/// `[a-z0-9-]`, 1 to 40 characters, starting and ending with a letter or digit.
pub fn is_id(s: &str) -> bool {
    (1..=40).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

/// `lab/up.sh`'s `plain()`: `^[0-9A-Za-z.+_:/-]{1,64}$`.
pub fn is_plain(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+_:/-".contains(&b))
}

/// An error naming a key from the manifest, but only if the key is plain:
/// anything else in it is text we never print.
pub fn named(what: &str, key: &str) -> String {
    if is_id(key) {
        format!("{what} {key:?}")
    } else {
        format!("{what} with unusual characters")
    }
}

/// The `lab-recorded` and `lab-live` back ends: a manifest `lab/up.sh` wrote.
/// Strict, because its versions are text the services reported. Nothing from
/// the file reaches an error message unless it passed `is_id`.
pub fn parse_manifest(text: &str) -> Result<View, String> {
    if text.len() > MAX_MANIFEST_BYTES {
        return Err(format!("over {MAX_MANIFEST_BYTES} bytes"));
    }
    let doc: Table = toml::from_str(text).map_err(|_| "not valid TOML".to_owned())?;
    for key in doc.keys() {
        if !MANIFEST_KEYS.contains(&key.as_str()) {
            return Err(named("unknown key", key));
        }
    }
    let field = |key: &str| -> Result<&str, String> {
        doc.get(key)
            .ok_or_else(|| format!("missing {key}"))?
            .as_str()
            .ok_or_else(|| format!("{key} is not text"))
    };
    if doc.get("format").and_then(Value::as_integer) != Some(1) {
        return Err("format is not 1".to_owned());
    }
    if field("recorder")? != MANIFEST_RECORDER {
        return Err("recorder is not lab/up.sh format 1".to_owned());
    }
    let mut facts = BTreeMap::new();
    for key in MANIFEST_WORDS {
        let value = field(key)?;
        if !is_id(value) {
            return Err(format!(
                "{key} has characters outside [a-z0-9-] or the wrong length"
            ));
        }
        facts.insert(key.to_owned(), value.to_owned());
    }
    if facts["source"] != "lab" {
        return Err("source is not lab".to_owned());
    }
    let description = field("description")?;
    if description.is_empty()
        || description.len() > MAX_DESCRIPTION
        || !description
            .bytes()
            .all(|b| b == b' ' || b.is_ascii_graphic())
    {
        return Err(format!(
            "description is not 1 to {MAX_DESCRIPTION} printable ASCII characters"
        ));
    }
    let list = doc
        .get("service")
        .ok_or("missing [[service]]")?
        .as_array()
        .ok_or("service is not a [[service]] list")?;
    if list.is_empty() || list.len() > MAX_SERVICES {
        return Err(format!(
            "{} services, expected 1 to {MAX_SERVICES}",
            list.len()
        ));
    }
    let mut previous: Option<String> = None;
    for item in list {
        let svc = item.as_table().ok_or("a service is not a table")?;
        for key in svc.keys() {
            if !MANIFEST_SERVICE_KEYS.contains(&key.as_str()) {
                return Err(named("unknown service key", key));
            }
        }
        let id = svc
            .get("id")
            .and_then(Value::as_str)
            .ok_or("a service has no text id")?;
        let version = svc
            .get("version")
            .and_then(Value::as_str)
            .ok_or("a service has no text version")?;
        if !is_id(id) {
            return Err(
                "a service id has characters outside [a-z0-9-] or the wrong length".to_owned(),
            );
        }
        if !is_plain(version) {
            return Err(format!(
                "service {id}: version has characters outside [0-9A-Za-z.+_:/-] or the wrong length"
            ));
        }
        if previous.as_deref().is_some_and(|p| p >= id) {
            return Err(format!(
                "service {id}: services are not sorted by id, or listed twice"
            ));
        }
        previous = Some(id.to_owned());
        facts.insert(format!("service {id}"), version.to_owned());
    }
    Ok(View {
        records: MANIFEST_RECORDS,
        facts,
    })
}

/// Each lab product in a compose file's text, by its `org.guard-dog.lab.id`
/// label: its pinned image and its `org.guard-dog.lab.expected-version` label.
/// The compose files are reviewed (`lab_compose.rs` holds them to `EXPECTED` and
/// `EXPECTED_OLD`), so a malformed one is a failed test.
pub fn compose_products(text: &str) -> BTreeMap<String, (String, String)> {
    let docs = YamlLoader::load_from_str(text).unwrap();
    let mut out = BTreeMap::new();
    for svc in docs[0]["services"].as_hash().unwrap().values() {
        // Tool services (probe, scanner) have a compose profile and are not lab products.
        if !svc["profiles"].is_badvalue() {
            continue;
        }
        let labels = &svc["labels"];
        let id = labels["org.guard-dog.lab.id"].as_str().unwrap();
        let image = svc["image"].as_str().unwrap();
        let version = labels["org.guard-dog.lab.expected-version"]
            .as_str()
            .unwrap();
        assert!(
            out.insert(id.to_owned(), (image.to_owned(), version.to_owned()))
                .is_none(),
            "two services in a compose file share the id {id}"
        );
    }
    out
}

/// The `# image <ref>` comment `lab/up.sh` writes above each `[[service]]`,
/// paired with the id that follows it. Errors never echo the line: it may
/// hold anything. An image line with no id after it (a dangling last line) is
/// an error too.
pub fn manifest_images(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    let mut image: Option<(usize, &str)> = None;
    for (n, line) in text.lines().enumerate() {
        let n = n + 1;
        if let Some(rest) = line.strip_prefix("# image ") {
            if image.replace((n, rest)).is_some() {
                return Err(format!("line {n}: a second # image line before an id"));
            }
        } else if let Some(rest) = line.strip_prefix("id = \"") {
            let id = rest
                .strip_suffix('"')
                .filter(|id| is_id(id))
                .ok_or_else(|| format!("line {n}: an id line not in up.sh's shape"))?;
            let (_, img) = image
                .take()
                .ok_or_else(|| format!("line {n}: no # image line above service {id}"))?;
            if out.insert(id.to_owned(), img.to_owned()).is_some() {
                return Err(format!("line {n}: service {id} listed twice"));
            }
        }
    }
    if let Some((n, _)) = image {
        return Err(format!("line {n}: a # image line with no service after it"));
    }
    Ok(out)
}

/// The `# <name> reported "<text>" (<how>)` comment `lab/up.sh` writes above
/// each `[[service]]`: what the service itself said, paired with the id that
/// follows. The text must be `plain()` characters. Errors never echo a line.
pub fn manifest_reported(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    let mut pending: Option<(usize, &str, &str)> = None;
    for (n, line) in text.lines().enumerate() {
        let n = n + 1;
        if let Some((name, rest)) = line
            .strip_prefix("# ")
            .and_then(|l| l.split_once(" reported \""))
        {
            let reported = rest
                .split_once("\" (")
                .map(|(r, _)| r)
                .filter(|r| is_id(name) && is_plain(r))
                .ok_or_else(|| format!("line {n}: a reported line not in up.sh's shape"))?;
            if pending.replace((n, name, reported)).is_some() {
                return Err(format!("line {n}: a second reported line before an id"));
            }
        } else if let Some(rest) = line.strip_prefix("id = \"") {
            let id = rest
                .strip_suffix('"')
                .filter(|id| is_id(id))
                .ok_or_else(|| format!("line {n}: an id line not in up.sh's shape"))?;
            if let Some((at, name, reported)) = pending.take() {
                if !compose_name_matches(name, id) {
                    return Err(format!(
                        "line {at}: a reported line for {name} above service {id}"
                    ));
                }
                out.insert(id.to_owned(), reported.to_owned());
            }
        }
    }
    if let Some((n, _, _)) = pending {
        return Err(format!(
            "line {n}: a reported line with no service after it"
        ));
    }
    Ok(out)
}

/// `lab/up.sh` writes the compose service name in the reported line and the
/// label id on the `id` line; they must be the same service.
pub fn compose_name_matches(name: &str, id: &str) -> bool {
    match id {
        "bitcoin-core" => name == "bitcoind",
        "core-lightning" => name == "cln",
        _ => name == id,
    }
}

/// The version `lab/up.sh` derives from a service's reported text, by the
/// same rules (`# 9.` in `lab/up.sh`):
/// - Bitcoin Core's `/Satoshi:32.1.0/` is `32.1`.
/// - Core Lightning drops a leading `v`.
/// - Nutshell drops `Nutshell/` (a bare version is accepted too).
/// - LND and strfry are used as they are.
///
/// `None` for an id with no rule.
pub fn version_from_reported(id: &str, reported: &str) -> Option<String> {
    match id {
        "bitcoin-core" => {
            let v = reported.strip_prefix("/Satoshi:")?.strip_suffix('/')?;
            let parts: Vec<&str> = v.split('.').collect();
            match parts.as_slice() {
                [a, b, "0"] => Some(format!("{a}.{b}")),
                [_, _, _] => Some(v.to_owned()),
                _ => None,
            }
        }
        "core-lightning" => Some(reported.strip_prefix('v').unwrap_or(reported).to_owned()),
        "nutshell" => Some(
            reported
                .strip_prefix("Nutshell/")
                .unwrap_or(reported)
                .to_owned(),
        ),
        "lnd" | "strfry" => Some(reported.to_owned()),
        _ => None,
    }
}

/// Every service in `view` has a reported text in `text`, and the text and the
/// version agree.
pub fn check_reported(text: &str, view: &View) -> Result<(), String> {
    let reported = manifest_reported(text)?;
    for (key, version) in &view.facts {
        let Some(id) = key.strip_prefix("service ") else {
            continue;
        };
        let said = reported
            .get(id)
            .ok_or_else(|| format!("service {id}: no reported text above it"))?;
        let derived = version_from_reported(id, said).ok_or_else(|| {
            format!("service {id}: reported text {said} is not in its usual shape")
        })?;
        if &derived != version {
            return Err(format!(
                "service {id}: reported {said} means version {derived}, but the manifest says {version}"
            ));
        }
    }
    Ok(())
}
