//! The service catalog (`catalog/<id>.toml`), phase 1.4 step 1, and its loader
//! (`gd_core::catalog`).
//!
//! Deterministic: no network, no Docker, no clock. Entries are read in sorted
//! order. The format is documented in `catalog/README.md`. Every rule that needs
//! only the entry's own text lives in the loader (`catalog::load`, and
//! `catalog::load_all` across entries); the mutation tests here show the loader
//! refuses a broken entry. What stays in this file needs the repo on disk: that
//! an example's `source` file exists and an advisory example's version is in
//! that advisory, and the ties to three fixtures already in the repo: the
//! replies the lab recorded (`fixtures/lab-recorded/manifest.toml`), Judge B's
//! `[[product]]` table (`fixtures/expected-matches.toml`) and the lab's
//! services (`lab/compose.yml`). Also pinned here: the embedded file list
//! (`catalog_files.rs`) is exactly the `catalog/` folder.
//!
//! Each of those rules is a function that returns `Err(message)`, so the
//! mutation tests can show the rule refuses a broken entry.

// Test-only crate: helper functions panic as failed checks. See expected_matches.rs.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::path::{Path, PathBuf};

use gd_core::Untrusted;
use gd_core::catalog::{
    self, Catalog, EndpointKey, Entry, Identified, IdentifiedBy, MAX_REPLY, OTHER_URLS, POST_CALLS,
    Pattern, Probe, ProbeKind, READ_ONLY_CALLS, RELATED_OTHER_OWNER, ReplyMatch, SHARED_PORTS,
    Source, TLS_PIN_MARKER, Unreadable, VersionMatch, normalise_image,
};
use regex::Regex;
use toml::{Table, Value};
use yaml_rust2::{Yaml, YamlLoader};

/// Judge B products with no catalog entry yet. Exact: the test fails when this
/// differs from the real gap in either direction, so it only shrinks by editing
/// it here. It shrinks as later pull requests add entries. Two products are
/// still held back: `coldcard` (the format cannot say which model or track a
/// version belongs to) and `xz-utils` (its version is read from a package
/// manager, not a service).
const UNCATALOGUED: [&str; 2] = ["coldcard", "xz-utils"];

/// The ids catalogued so far (PR 1, then PR 3). An id here must keep its entry
/// and can never appear in `UNCATALOGUED`, so the gap list cannot grow back. Add
/// to this list when entries land; never remove from it.
const CATALOGUED_BEFORE: [&str; 13] = [
    "alby-hub",
    "bitcoin-core",
    "btcpay-server",
    "core-lightning",
    "fedimintd",
    "gatewayd",
    "lightning-terminal",
    "lnd",
    "nutshell",
    "rtl",
    "strfry",
    "tapd",
    "umbrelos",
];

/// Catalog entries that are not in Judge B's product table yet. Exact, like the
/// lists above. Empty: every entry today is a Judge B product.
const NOT_YET_IN_JUDGE_B: [&str; 0] = [];

/// The lab's service names and the catalog id each one is. Exact: it must cover
/// every service in `lab/compose.yml` and every `# <svc> reported` line in the
/// recorded manifest.
const LAB_SERVICES: [(&str, &str); 5] = [
    ("bitcoind", "bitcoin-core"),
    ("lnd", "lnd"),
    ("cln", "core-lightning"),
    ("strfry", "strfry"),
    ("nutshell", "nutshell"),
];

const RECORDED_PROBES: [(&str, &str, &str); 4] = [
    ("bitcoin-core", "bitcoind/getnetworkinfo.json", "result."),
    ("lnd", "lnd/state.json", ""),
    ("nutshell", "nutshell/info.json", ""),
    ("strfry", "strfry/nip11.json", ""),
];

/// Where each lab service's recorded version reply lives: (entry id, file, envelope).
const RECORDED_VERSIONS: [(&str, &str, &str); 5] = [
    ("bitcoin-core", "bitcoind/getnetworkinfo.json", "result."),
    ("core-lightning", "cln/getinfo.json", ""),
    ("lnd", "lnd/versioner-version.json", ""),
    ("nutshell", "nutshell/info.json", ""),
    ("strfry", "strfry/nip11.json", ""),
];

const LAB_FILE: &str = "lab/compose.yml";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    fs::read_to_string(root().join(rel)).unwrap_or_else(|_| panic!("could not read {rel}"))
}

/// Catalog entry paths, sorted by file name.
fn catalog_inventory(dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let metadata = fs::symlink_metadata(dir).map_err(|_| "could not inspect catalog/")?;
    if !metadata.is_dir() {
        return Err("catalog/ is not a real folder".into());
    }
    let mut files = Vec::new();
    for item in fs::read_dir(dir).map_err(|_| "could not list catalog/")? {
        let path = item.map_err(|_| "could not list catalog/")?.path();
        let metadata = fs::symlink_metadata(&path).map_err(|_| "could not inspect catalog/")?;
        if !metadata.is_file() {
            return Err("catalog/ holds something that is not a regular file".into());
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("unexpected file in catalog/")?;
        if let Some(stem) = name.strip_suffix(".toml") {
            files.push((stem.to_string(), path));
        } else if name != "README.md" {
            return Err("unexpected file in catalog/".into());
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files)
}

/// Every `catalog/*.toml`, sorted by file name: (id from the file name, text).
fn entry_files() -> Vec<(String, String)> {
    let files = catalog_inventory(&root().join("catalog")).unwrap_or_else(|e| panic!("{e}"));
    assert!(
        files
            .iter()
            .map(|(stem, _)| stem.as_str())
            .eq(catalog::embedded_files().iter().map(|(name, _)| *name)),
        "catalog/ differs from the embedded file list in catalog_files.rs"
    );
    files
        .into_iter()
        .map(|(stem, path)| {
            let text = fs::read_to_string(path)
                .unwrap_or_else(|_| panic!("{stem}: could not read catalog entry"));
            (stem, text)
        })
        .collect()
}

fn entries() -> BTreeMap<String, Table> {
    entry_files()
        .into_iter()
        .map(|(stem, text)| {
            let table = validate(&stem, &text).unwrap_or_else(|e| panic!("{e}"));
            (stem, table)
        })
        .collect()
}

fn string<'a>(t: &'a Table, k: &str, ctx: &str) -> Result<&'a str, String> {
    match t.get(k) {
        Some(Value::String(s)) => Ok(s),
        _ => Err(format!("{ctx}.{k} must be a string")),
    }
}

fn table<'a>(t: &'a Table, k: &str, ctx: &str) -> Result<&'a Table, String> {
    match t.get(k) {
        Some(Value::Table(x)) => Ok(x),
        _ => Err(format!("{ctx}.{k} must be a table")),
    }
}

fn tables<'a>(t: &'a Table, k: &str, ctx: &str) -> Result<Vec<&'a Table>, String> {
    match t.get(k) {
        None => Ok(Vec::new()),
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| v.as_table().ok_or(format!("{ctx}.{k} must hold tables")))
            .collect(),
        _ => Err(format!("{ctx}.{k} must be a list of tables")),
    }
}

fn strings<'a>(t: &'a Table, k: &str, ctx: &str) -> Result<Vec<&'a str>, String> {
    match t.get(k) {
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| v.as_str().ok_or(format!("{ctx}.{k} must hold strings")))
            .collect(),
        _ => Err(format!("{ctx}.{k} must be a list of strings")),
    }
}

fn parse_table(text: &str, label: &str) -> Result<Table, String> {
    toml::from_str(text).map_err(|_| format!("{label}: not valid TOML"))
}

fn parse_json(text: &str, label: &str) -> Result<serde_json::Value, String> {
    serde_json::from_str(text).map_err(|_| format!("{label}: not valid JSON"))
}

fn parse_yaml(text: &str, label: &str) -> Result<Vec<Yaml>, String> {
    YamlLoader::load_from_str(text).map_err(|_| format!("{label}: not valid YAML"))
}

/// Every per-file rule: the loader's, then the ones that need the repo on
/// disk. Returns the parsed table.
fn validate(stem: &str, text: &str) -> Result<Table, String> {
    let entry = catalog::load(stem, text).map_err(|e| e.to_string())?;
    check_files(&entry).map_err(|e| format!("{stem}: {e}"))?;
    parse_table(text, stem)
}

/// The trusted inventory: every regular file under `fixtures/` and `advisories/`,
/// plus `lab/compose.yml` and nothing else of `lab/`, as repo-relative paths with
/// `/` separators, each mapped to the path the walk found. Found with
/// `symlink_metadata`, so a symlink is never followed and is not in the list: a
/// citation cannot reach outside the repo through one.
fn inventory() -> BTreeMap<String, PathBuf> {
    inventory_at(&root())
}

/// [`inventory`] for the tree at `root`. A top folder that is a symlink (or not a
/// folder) holds nothing; `lab/` counts only when it is a real folder holding a
/// regular `compose.yml`, and only that file is listed.
fn inventory_at(root: &Path) -> BTreeMap<String, PathBuf> {
    let real_dir = |p: &Path| fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
    let mut out = BTreeMap::new();
    for top in ["fixtures", "advisories"] {
        let dir = root.join(top);
        if real_dir(&dir) {
            walk_files(&dir, top, &mut out);
        }
    }
    let compose = root.join(LAB_FILE);
    if real_dir(&root.join("lab")) && fs::symlink_metadata(&compose).is_ok_and(|m| m.is_file()) {
        out.insert(LAB_FILE.to_string(), compose);
    }
    out
}

/// The regular files below `dir` (symlinks skipped, never followed), as `rel/...` paths.
fn walk_files(dir: &Path, rel: &str, out: &mut BTreeMap<String, PathBuf>) {
    let Ok(items) = fs::read_dir(dir) else { return };
    for item in items.flatten() {
        let name = item.file_name().to_string_lossy().into_owned();
        let path = item.path();
        let rel = format!("{rel}/{name}");
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk_files(&path, &rel, out);
        } else if meta.is_file() {
            out.insert(rel, path);
        }
    }
}

/// A `source` is a URL (the loader checked it is under the upstream and that a
/// file name has no `..`; `Ok(None)`) or a file in the trusted inventory, still
/// inside the repo root once canonicalised (`Ok(Some(path))`, the path to read).
/// A failure names the field and the item's index only: the cited text is never
/// used as a path or shown.
fn source_exists(
    inv: &BTreeMap<String, PathBuf>,
    field: &str,
    index: usize,
    src: &str,
) -> Result<Option<PathBuf>, String> {
    if src.starts_with("https://") {
        return Ok(None);
    }
    let bad =
        || format!("{field} (item {index}) must be a file in the repo or a URL under the upstream");
    let found = inv.get(src).ok_or_else(bad)?;
    let root = fs::canonicalize(root()).map_err(|_| bad())?;
    let real = fs::canonicalize(found).map_err(|_| bad())?;
    if real.starts_with(&root) && real.is_file() {
        Ok(Some(real))
    } else {
        Err(bad())
    }
}

/// The checks that read files: every port and example source exists, and an
/// advisory example's version is in that advisory.
fn check_files(e: &Entry) -> Result<(), String> {
    let inv = inventory();
    for (i, p) in e.recognize().ports.iter().enumerate() {
        if let Some(s) = &p.source {
            source_exists(&inv, "recognize.ports.source", i, s)?;
        }
    }
    for (i, ex) in e.version_call().examples().iter().enumerate() {
        let found = source_exists(&inv, "version.examples.source", i, &ex.source)?;
        if ex.advisory
            && let Some(path) = found
        {
            advisory_has_version(
                &path,
                "version.examples.source",
                i,
                &ex.version,
                &e.advisories().osv_packages,
            )?;
        }
    }
    Ok(())
}

/// Does the advisory file say `want` is an introduced, fixed or last-affected version of
/// one of the entry's own OSV packages (`<ECOSYSTEM> <name>`)? The file is parsed, not
/// searched, and it is the resolved `path` that is read, never the cited text. A failure
/// names the field and the item index only: no file name, parser message or version.
fn advisory_has_version(
    path: &Path,
    field: &str,
    index: usize,
    want: &str,
    osv_packages: &[String],
) -> Result<(), String> {
    let not_json = || format!("{field} (item {index}): the advisory file is not valid JSON");
    let text = fs::read_to_string(path).map_err(|_| not_json())?;
    let doc = parse_json(&text, "an advisory file").map_err(|_| not_json())?;
    let affected = doc.get("affected").and_then(|a| a.as_array());
    for a in affected.into_iter().flatten() {
        let pkg = a.get("package");
        let name = |k: &str| pkg.and_then(|p| p.get(k)).and_then(|v| v.as_str());
        let (Some(eco), Some(n)) = (name("ecosystem"), name("name")) else {
            continue;
        };
        if !osv_packages.contains(&format!("{eco} {n}")) {
            continue;
        }
        let mut found: Vec<&str> = Vec::new();
        for r in a
            .get("ranges")
            .and_then(|r| r.as_array())
            .into_iter()
            .flatten()
        {
            for ev in r
                .get("events")
                .and_then(|e| e.as_array())
                .into_iter()
                .flatten()
            {
                for k in ["introduced", "fixed", "last_affected"] {
                    found.extend(ev.get(k).and_then(|v| v.as_str()));
                }
            }
        }
        let fixed_in = a.get("database_specific").and_then(|d| d.get("fixed_in"));
        for v in fixed_in.and_then(|f| f.as_array()).into_iter().flatten() {
            found.extend(v.as_str());
        }
        if found.contains(&want) {
            return Ok(());
        }
    }
    Err(format!(
        "{field} (item {index}): the advisory does not list this version for the entry's osv_packages"
    ))
}

fn version_regex(v: &Table) -> Result<Pattern, String> {
    Pattern::new_version(string(v, "regex", "version")?)
}

/// Runs a version regex on a raw reply. Replies over `MAX_REPLY` bytes are refused.
fn extract(re: &Pattern, raw: &str) -> Option<String> {
    re.version(&u(raw)).read().map(str::to_string)
}

// ---------- cross-source checks ----------

struct Recorded {
    service: String,
    id: String,
    raw: String,
    version: String,
    /// The call that made the recording, as the manifest comment spells it
    /// (`bitcoin-cli getnetworkinfo`, `NUT-06 GET /v1/info`).
    call: String,
}

/// What each recorded call in the manifest is, as the loaded entry's `[version.call]`
/// spells it: (manifest text, form, descriptor). The lab records LND's and Core
/// Lightning's version replies over their pinned REST APIs (`lab/up.sh`, the
/// identification step); the manifest names the command line that cross-checked the same
/// version (`lncli version`, `lightning-cli getinfo`). So for those two the judge binds the
/// entry's call to the REST reply file it reads, not to the manifest's command; writing the
/// REST request into the manifest is a follow-up (PR B, `lab-recorded-requests`).
const RECORDED_CALLS: [(&str, &str, &str); 5] = [
    ("bitcoin-cli getnetworkinfo", "rpc", "getnetworkinfo"),
    ("lightning-cli getinfo", "http", "POST /v1/getinfo"),
    ("lncli version", "http", "GET /v2/versioner/version"),
    ("NUT-06 GET /v1/info", "http", "GET /v1/info"),
    ("NIP-11 GET /", "http", "GET /"),
];

/// The 401 challenge `lab/up.sh` requires from bitcoind's unauthenticated call before it
/// records anything (`lab_compose.rs` keeps that check in the script). The header itself is
/// not recorded yet, so the judge uses the value the script demands.
const LAB_CHALLENGE: &str = r#"Basic realm="jsonrpc""#;

/// What `lab/up.sh` proves, before it records anything, for each gate that reads no body:
/// (entry id, probe kind, port, the reply a sensor passes for it). An unauthenticated call
/// to bitcoind's RPC port must get a 401 with exactly `LAB_CHALLENGE`; every LND and
/// clnrest REST call runs under that node's pinned key, and the other node's pin is
/// refused on each port. A gate with no row has no lab evidence, and the recordings judge
/// fails on it; a gate's reply is never read from a body. Every row is used (pinned by a
/// test).
const LAB_GATES: [(&str, ProbeKind, u16, &str); 3] = [
    (
        "bitcoin-core",
        ProbeKind::RpcChallenge,
        18443,
        LAB_CHALLENGE,
    ),
    ("lnd", ProbeKind::TlsPin, 8080, TLS_PIN_MARKER),
    ("core-lightning", ProbeKind::TlsPin, 3010, TLS_PIN_MARKER),
];

/// Does this probe read no body: the pinned handshake or the 401 challenge?
fn reads_no_body(p: &Probe) -> bool {
    matches!(p.kind(), ProbeKind::TlsPin | ProbeKind::RpcChallenge)
}

/// The reply the lab proves for a gate of `kind` of entry `id` on `port`, if a row of
/// `LAB_GATES` says it does.
fn lab_gate_evidence(id: &str, kind: ProbeKind, port: Option<u16>) -> Option<&'static str> {
    LAB_GATES
        .iter()
        .find(|&&(e, k, p, _)| e == id && k == kind && Some(p) == port)
        .map(|&(_, _, _, reply)| reply)
}

/// The lab's reply for `gate`, a probe of `e` that reads no body, on its own port (or
/// `version.endpoint_port`); `None` when the lab proved nothing there.
fn lab_gate_reply(e: &Entry, gate: &Probe) -> Option<Untrusted<String>> {
    let port = gate.port().or(e.version_call().endpoint_port());
    lab_gate_evidence(e.id(), gate.kind(), port).map(u)
}

/// One reply for an identity probe of `e`: for a gate that reads no body, the lab's proved
/// reply (never a field of a body, so `None` when the lab proved nothing there); for every
/// other probe, `body` of its field.
fn lab_probe_reply(
    e: &Entry,
    probe: &Probe,
    body: impl FnOnce(&str) -> Option<Untrusted<String>>,
) -> Option<Untrusted<String>> {
    if reads_no_body(probe) {
        lab_gate_reply(e, probe)
    } else {
        body(probe.field())
    }
}

/// The replies a one-request entry takes apart from its document, as the lab proves them:
/// one per `rpc-challenge` or `tls-pin` identity probe, in file order. `None` when the lab
/// proved one of them nowhere.
fn proved_gates(e: &Entry) -> Option<Vec<Untrusted<String>>> {
    e.identity_probes()
        .into_iter()
        .filter(|p| reads_no_body(p))
        .map(|p| lab_gate_reply(e, p))
        .collect()
}

/// `proved_gates`, for an entry whose gates the lab proves; panics otherwise.
fn apart(e: &Entry) -> Vec<Untrusted<String>> {
    proved_gates(e).expect("lab evidence for each gate")
}

/// One reply per identity probe of `e`: the lab's proved reply for a gate that reads no
/// body, and `reply` for every other probe. Panics on a gate the lab never proved.
fn probe_replies(e: &Entry, reply: &str) -> Vec<Untrusted<String>> {
    e.identity_probes()
        .into_iter()
        .map(|p| lab_probe_reply(e, p, |_| Some(u(reply))).expect("lab evidence for each gate"))
        .collect()
}

/// Reads the `# <svc> reported "<raw>" (...)` comments and the `[[service]]`
/// block that follows each one from the lab's recorded manifest.
fn recordings(text: &str) -> Vec<Recorded> {
    let head =
        Regex::new(r#"^# ([a-z0-9-]+) reported "([^"]*)" \((.*) \.[A-Za-z0-9_.]+\)"#).unwrap();
    let kv = |l: &str, key: &str| -> Option<String> {
        let rest = l.strip_prefix(key)?.strip_prefix(" = \"")?;
        Some(rest.strip_suffix('"')?.to_string())
    };
    let mut out = Vec::new();
    let mut pending: Option<(String, String, String)> = None;
    let mut id: Option<String> = None;
    for l in text.lines() {
        if let Some(c) = head.captures(l) {
            pending = Some((c[1].to_string(), c[2].to_string(), c[3].to_string()));
            id = None;
        } else if let Some(i) = kv(l, "id") {
            id = Some(i);
        } else if let Some(ver) = kv(l, "version") {
            let (service, raw, call) = pending
                .take()
                .expect("a version line follows a reported line");
            out.push(Recorded {
                service,
                id: id.take().expect("an id line comes first"),
                raw,
                version: ver,
                call,
            });
        }
    }
    out
}

fn lab_id(service: &str) -> Option<&'static str> {
    LAB_SERVICES
        .iter()
        .find(|(s, _)| *s == service)
        .map(|(_, id)| *id)
}

/// Every recorded reply has a mapped lab service and a loaded entry that
/// identifies it and reads the recorded version. Every lab service has a recording.
///
/// Known limit: the recording judge does not yet prove each recording came from the exact
/// request the entry makes (transport, port, path, method, login). That lands in PR B,
/// branch `lab-recorded-requests`.
fn check_recordings(entries: &BTreeMap<String, Table>, rec: &[Recorded]) -> Result<(), String> {
    check_recordings_with_documents(entries, rec, |file| recorded_document_at(&root(), file))
}

fn check_recordings_with_documents(
    entries: &BTreeMap<String, Table>,
    rec: &[Recorded],
    read_document: impl Fn(&str) -> Result<String, String>,
) -> Result<(), String> {
    for (svc, _) in LAB_SERVICES {
        if !rec.iter().any(|r| r.service == svc) {
            return Err(format!("lab service `{svc}` has no recorded reply"));
        }
    }
    let lab = lab_services();
    // Manifest text is never printed: only the recording's index and trusted slugs.
    for (n, r) in rec.iter().enumerate() {
        let id =
            lab_id(&r.service).ok_or(format!("recording {n} is not a service in LAB_SERVICES"))?;
        if id != r.id {
            return Err(format!(
                "recording {n} ({id}): its id differs from what LAB_SERVICES says"
            ));
        }
        let entry = entries
            .get(id)
            .ok_or(format!("recorded service `{id}` has no catalog entry"))?;
        let e = loaded_entry(id, entry)?;
        // The recording belongs to the call that made it: the loaded entry must name that call.
        let recorded_call = RECORDED_CALLS
            .iter()
            .find(|(text, _, _)| *text == r.call)
            .map(|(_, form, descriptor)| (*form, descriptor.to_string()));
        if recorded_call.is_none()
            || e.version_call()
                .call()
                .call()
                .map(catalog::Call::descriptor)
                != recorded_call
        {
            return Err(format!("{id}: version.call does not match recording #{n}"));
        }
        // The version reply comes from the recorded file, read at the field the loaded entry
        // names; the manifest's `raw` is only compared with it, never read as the reply.
        let field = e.version_call().call().field();
        let (_, vfile, venvelope) = RECORDED_VERSIONS
            .iter()
            .find(|(owner, _, _)| *owner == id)
            .ok_or(format!(
                "recording {n} ({id}): no recorded version reply file"
            ))?;
        let document = read_document(vfile)
            .map_err(|_| format!("{id}: recording {n}: could not read the version reply"))?;
        let reply = reply_field(&document, venvelope, field).ok_or(format!(
            "{id}: recording {n}: version.call.field has no string value in the recorded reply"
        ))?;
        let version = match e.version_call().source() {
            Source::Rpc | Source::Grpc | Source::Http | Source::Nip11 => {
                let missing = || {
                    format!(
                        "recording {n} ({id}): the recorded probe reply does not identify the entry"
                    )
                };
                let unproved = || {
                    format!("recording {n} ({id}): a gate probe has no lab evidence (LAB_GATES)")
                };
                // A probe that reads a body reads the recorded probe file; a gate that reads
                // none (the pin, the 401 challenge) gets only the reply the lab proves for
                // that entry, kind and port (`LAB_GATES`), never a field of a body.
                let probe_file = RECORDED_PROBES.iter().find(|(owner, _, _)| *owner == id);
                let key = ep();
                if probe_file
                    .is_some_and(|(_, file, envelope)| (file, envelope) == (vfile, venvelope))
                {
                    let gates = proved_gates(&e).ok_or_else(unproved)?;
                    let (identity, version) =
                        e.identify_and_read_reply(&key, &gates, &u(&document));
                    version.filter(|_| identity.is_read()).ok_or_else(missing)?
                } else {
                    let mut replies = Vec::new();
                    for probe in e.identity_probes() {
                        replies.push(if reads_no_body(probe) {
                            lab_gate_reply(&e, probe).ok_or_else(unproved)?
                        } else {
                            probe_file
                                .and_then(|&(_, file, envelope)| {
                                    recorded_reply(file, envelope, probe.field())
                                })
                                .ok_or_else(missing)?
                        });
                    }
                    let proof = e
                        .identify_endpoint(&key, &replies)
                        .read()
                        .ok_or_else(missing)?;
                    proof.read_version(&key, &reply)
                }
            }
            Source::ImageLabel | Source::Cli => {
                let missing =
                    || format!("recording {n} ({id}): the lab image does not identify the entry");
                let (_, _, image) = lab
                    .iter()
                    .find(|(svc, _, _)| *svc == r.service)
                    .ok_or_else(missing)?;
                let key = EndpointKey::for_container(
                    "docker",
                    RECORDING_CONNECTION,
                    &u(RECORDING_DAEMON),
                    &u(RECORDING_CONTAINER),
                )
                .ok_or_else(missing)?;
                let ReplyMatch::Read(proof) = e.identify_image(&key, &u(image)) else {
                    return Err(missing());
                };
                proof.read_version(&key, &reply)
            }
            Source::PlatformManifest => {
                return Err(format!(
                    "recording {n} ({id}): no lab evidence for this version source"
                ));
            }
        };
        if reply.expose_untrusted() != &r.raw {
            return Err(format!(
                "{id}: recording {n}: version.call.field in the recorded reply differs from the manifest's reported value"
            ));
        }
        if version.read() != Some(r.version.as_str()) {
            // Never the reply or the versions: only the service and the id.
            return Err(format!(
                "{id}: the loaded entry on the recording {n} reply does not give the version the lab recorded"
            ));
        }
    }
    Ok(())
}

/// No entry's version regex or probe pattern may match another entry's recorded or real
/// example reply, or the identity field of another service's recorded probe reply
/// (`RECORDED_PROBES`, read through `recorded_reply`). Advisory-derived examples (`source_kind = "advisory"`) are left out: they
/// were never sent by a product, so only recorded replies count as the other side.
/// Rebuilding a pattern without permitted majors can only over-report: it matches
/// a superset of what the loaded entry reads. Loaded entries expose version reads
/// through identity proofs, with no public pattern accessor.
fn check_negative(entries: &BTreeMap<String, Table>, rec: &[Recorded]) -> Result<(), String> {
    let mut raws: Vec<(String, String)> =
        rec.iter().map(|r| (r.id.clone(), r.raw.clone())).collect();
    for (id, e) in entries {
        for ex in tables(table(e, "version", id)?, "examples", id)? {
            if ex.contains_key("source_kind") {
                continue;
            }
            raws.push((id.clone(), string(ex, "raw", id)?.to_string()));
        }
    }
    // The identity side: every recorded probe reply's identity fields, as the loaded
    // entry's own probes name them.
    for (owner, file, envelope) in RECORDED_PROBES {
        let Some(e) = entries.get(owner) else {
            continue;
        };
        for p in tables(table(e, "recognize", owner)?, "probes", owner)? {
            let Some(Value::String(field)) = p.get("field") else {
                continue;
            };
            if let Some(value) = recorded_reply(file, envelope, field) {
                raws.push((owner.to_string(), value.expose_untrusted().clone()));
            }
        }
    }
    for (id, e) in entries {
        let mut patterns = vec![("version regex", version_regex(table(e, "version", id)?)?)];
        for p in tables(table(e, "recognize", id)?, "probes", id)? {
            if let Some(Value::String(m)) = p.get("match") {
                patterns.push(("probe pattern", Pattern::new(m)?));
            }
        }
        for (what, re) in &patterns {
            for (k, (owner, raw)) in raws.iter().enumerate() {
                if owner != id && re.matches(&u(raw)).is_read() {
                    // The index into the replies, never the reply text; the owner only
                    // when it is a catalogued entry.
                    let who = if entries.contains_key(owner) {
                        format!("{owner}'s")
                    } else {
                        "another service's".to_string()
                    };
                    return Err(format!(
                        "{id}: the {what} also matches {who} reply (recording {k})"
                    ));
                }
            }
        }
    }
    Ok(())
}

/// (service name, catalog id, image reference) for every service in `lab/compose.yml`.
fn lab_services() -> Vec<(String, String, String)> {
    lab_services_from(&read(LAB_FILE)).unwrap_or_else(|why| panic!("{why}"))
}

fn lab_services_from(text: &str) -> Result<Vec<(String, String, String)>, String> {
    let docs = parse_yaml(text, LAB_FILE)?;
    let services = docs
        .first()
        .and_then(|doc| doc["services"].as_hash())
        .ok_or_else(|| format!("{LAB_FILE}: services must be a mapping"))?;
    services
        .iter()
        .enumerate()
        // Tool services (probe, scanner) have a compose profile and are not lab products.
        .filter(|(_, (_, svc))| svc["profiles"].is_badvalue())
        .map(|(n, (name, svc))| {
            let name = name
                .as_str()
                .ok_or_else(|| format!("{LAB_FILE}: lab item {n} has no name"))?;
            let id = svc["labels"]["org.guard-dog.lab.id"]
                .as_str()
                .ok_or_else(|| format!("{LAB_FILE}: lab item {n} has no lab id label"))?;
            let image = svc["image"]
                .as_str()
                .ok_or_else(|| format!("{LAB_FILE}: lab item {n} has no image"))?;
            Ok((name.to_string(), id.to_string(), image.to_string()))
        })
        .collect()
}

/// Each lab service's whole definition as text, for finding ports in it.
fn lab_texts() -> BTreeMap<String, Yaml> {
    let docs = parse_yaml(&read(LAB_FILE), LAB_FILE).unwrap_or_else(|why| panic!("{why}"));
    docs.first()
        .and_then(|doc| doc["services"].as_hash())
        .expect("lab services must be a mapping")
        .iter()
        .filter(|(_, s)| s["profiles"].is_badvalue())
        .map(|(n, s)| (n.as_str().unwrap().to_string(), s.clone()))
        .collect()
}

fn check_lab(
    entries: &BTreeMap<String, Table>,
    lab: &[(String, String, String)],
) -> Result<(), String> {
    let services: BTreeSet<&str> = lab.iter().map(|(s, _, _)| s.as_str()).collect();
    let mapped: BTreeSet<&str> = LAB_SERVICES.iter().map(|(s, _)| *s).collect();
    if services != mapped {
        return Err(format!(
            "LAB_SERVICES differs from the services in {LAB_FILE}"
        ));
    }
    for (n, (svc, id, repo)) in lab.iter().enumerate() {
        if lab_id(svc) != Some(id.as_str()) {
            return Err(format!(
                "lab item {n}: its label id differs from what LAB_SERVICES says"
            ));
        }
        let entry = entries
            .get(id)
            .ok_or(format!("lab item {n} has no catalog entry"))?;
        // The production matcher decides on the lab file's image reference exactly as written.
        let loaded = loaded_entry(id, entry)?;
        let key = EndpointKey::for_container("docker", TEST_CONNECTION, &u(TEST_DAEMON), &u("lab"))
            .unwrap();
        if !matches!(loaded.identify_image(&key, &u(repo)), ReplyMatch::Read(_)) {
            return Err(format!(
                "{id}: lab item {n}: the image matches none of recognize.images"
            ));
        }
    }
    Ok(())
}

/// The loaded entry for a (possibly edited) table: written back as TOML and loaded.
fn loaded_entry(id: &str, entry: &Table) -> Result<Entry, String> {
    let text = toml::to_string(entry).map_err(|_| format!("{id}: the entry cannot be written"))?;
    catalog::load(id, &text).map_err(|_| format!("{id}: the entry does not load"))
}

/// A whole decimal port: ASCII digits only, no leading `0`, 1 to 65535 (never a prefix,
/// never a number embedded in other text).
fn whole_port(text: &str) -> Option<u64> {
    if text.is_empty()
        || text.len() > 5
        || text.starts_with('0')
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    text.parse::<u64>().ok().filter(|p| (1..=65535).contains(p))
}

/// The text of a YAML string scalar. An integer scalar is no evidence of a port: the
/// reader has already dropped its spelling (`018443` reads as 18443), so only a string,
/// whose own characters can be checked, counts.
fn yaml_text(y: &Yaml) -> Option<String> {
    match y {
        Yaml::String(s) => Some(s.clone()),
        _ => None,
    }
}

/// Every word of a YAML string, or of a list of scalars.
fn yaml_words(y: &Yaml) -> Vec<String> {
    match y {
        Yaml::Array(items) => items.iter().filter_map(yaml_text).collect(),
        other => yaml_text(other).into_iter().collect(),
    }
}

/// How the whole value of a setting reads.
#[derive(Clone, Copy)]
enum Grammar {
    /// `<host>:<port>`: the host is an `Ipv4Addr`, a bracketed `Ipv6Addr` or a plain hostname.
    HostPort,
    /// A whole decimal port and nothing else.
    Port,
    /// `http://127.0.0.1:<port>`, then nothing or `/` and a path without spaces.
    LocalUrl,
}

/// Where a setting sits in a compose service.
#[derive(Clone, Copy)]
enum Setting {
    /// A command argument `<flag>=<value>`, read one argument at a time.
    Flag(&'static str),
    /// An environment variable, by its exact name.
    Env(&'static str),
    /// The service's own healthcheck `["CMD", <command word>, ..., <URL>]`: the command word
    /// is the second item and the URL is the LAST item, so a URL given to another command
    /// (`echo`) or in another position is no evidence.
    Healthcheck(&'static str),
}

/// The reviewed evidence sources: one row per (compose service, exact setting or exact
/// healthcheck command shape), with the grammar its WHOLE value must parse under and the
/// protocol it proves. A listener port is credited from these rows and from nowhere else:
/// never another service's arguments, never a name suffix such as `_PORT`, never a compose
/// `ports:` or `expose:` item (those describe container networking, not where the program
/// listens) and never a healthcheck argument of another command. Adding a row is a reviewed edit.
const EVIDENCE_SOURCES: [(&str, Setting, Grammar, &str); 7] = [
    ("lnd", Setting::Flag("--listen"), Grammar::HostPort, TCP),
    ("lnd", Setting::Flag("--rpclisten"), Grammar::HostPort, TCP),
    ("lnd", Setting::Flag("--restlisten"), Grammar::HostPort, TCP),
    ("cln", Setting::Flag("--bind-addr"), Grammar::HostPort, TCP),
    ("cln", Setting::Flag("--clnrest-port"), Grammar::Port, TCP),
    (
        "nutshell",
        Setting::Env("MINT_LISTEN_PORT"),
        Grammar::Port,
        TCP,
    ),
    (
        "strfry",
        Setting::Healthcheck("wget"),
        Grammar::LocalUrl,
        TCP,
    ),
];

/// A hostname, label by label: 1 to 63 characters of `[A-Za-z0-9-]` per label, no label
/// starting or ending with `-`, no empty label, and a last label that is not all digits (that
/// is an IPv4-looking name, not a hostname).
fn hostname_ok(host: &str) -> bool {
    let label_ok = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    host.len() <= 253
        && host.split('.').all(label_ok)
        && host
            .rsplit('.')
            .next()
            .is_some_and(|last| !last.bytes().all(|b| b.is_ascii_digit()))
}

/// The port of the whole value `v` under `grammar`, or `None`.
fn parse_setting(v: &str, grammar: Grammar) -> Option<u64> {
    match grammar {
        Grammar::Port => whole_port(v),
        Grammar::HostPort => {
            let (host_ok, port) = if let Some(rest) = v.strip_prefix('[') {
                let (ip, port) = rest.split_once("]:")?;
                (ip.parse::<Ipv6Addr>().is_ok(), port)
            } else {
                let (host, port) = v.rsplit_once(':')?;
                (host.parse::<Ipv4Addr>().is_ok() || hostname_ok(host), port)
            };
            if host_ok { whole_port(port) } else { None }
        }
        Grammar::LocalUrl => {
            let rest = v.strip_prefix("http://127.0.0.1:")?;
            let (port, path) = rest.split_once('/').unwrap_or((rest, ""));
            if path.contains(char::is_whitespace) {
                return None;
            }
            whole_port(port)
        }
    }
}

/// One piece of port evidence: the port and its transport protocol.
type Evidence = (u64, &'static str);

const TCP: &str = "tcp";

/// The protocol a compose item or catalog port names; `None` for anything else.
fn proto_of(text: &str) -> Option<&'static str> {
    match text {
        "tcp" => Some("tcp"),
        "udp" => Some("udp"),
        "sctp" => Some("sctp"),
        _ => None,
    }
}

/// The arguments a service's `command` gives, one at a time. A list is its items; a scalar
/// is split on spaces, and a scalar with a quote or an escape is no evidence at all (the
/// shell would read it differently from a split on spaces).
fn command_args(command: &Yaml) -> Vec<String> {
    match command {
        Yaml::String(s) if s.contains(['"', '\'', '\\', '`', '$']) => Vec::new(),
        Yaml::String(s) => s.split_whitespace().map(str::to_string).collect(),
        other => yaml_words(other),
    }
}

/// The ports of [`own_evidence`], without their protocol.
fn own_ports(service: &str, svc: &Yaml) -> BTreeSet<u64> {
    own_evidence(service, svc)
        .into_iter()
        .map(|(port, _)| port)
        .collect()
}

/// The listener ports compose service `service` (defined by `svc`) gives in the reviewed
/// rows of [`EVIDENCE_SOURCES`] for this service, and nowhere else. A port is a whole decimal
/// number with no leading `0`. `ports:` and `expose:` items give nothing.
fn own_evidence(service: &str, svc: &Yaml) -> BTreeSet<Evidence> {
    let mut out = BTreeSet::new();
    let args = command_args(&svc["command"]);
    let env: Vec<(String, String)> = match &svc["environment"] {
        Yaml::Hash(h) => h
            .iter()
            .filter_map(|(k, v)| Some((yaml_text(k)?, yaml_text(v)?)))
            .collect(),
        Yaml::Array(a) => a
            .iter()
            .filter_map(yaml_text)
            .filter_map(|l| {
                l.split_once('=')
                    .map(|(k, v)| (k.to_string(), v.to_string()))
            })
            .collect(),
        _ => Vec::new(),
    };
    let test = yaml_words(&svc["healthcheck"]["test"]);
    for (_, setting, grammar, proto) in EVIDENCE_SOURCES.iter().filter(|(s, ..)| *s == service) {
        match setting {
            // One argument at a time: a flag's value is never read across two arguments.
            Setting::Flag(flag) => {
                for word in &args {
                    let value = word.strip_prefix(flag).and_then(|r| r.strip_prefix('='));
                    out.extend(
                        value
                            .and_then(|v| parse_setting(v, *grammar))
                            .map(|p| (p, *proto)),
                    );
                }
            }
            Setting::Env(name) => {
                for (k, v) in &env {
                    if k == name {
                        out.extend(parse_setting(v, *grammar).map(|p| (p, *proto)));
                    }
                }
            }
            Setting::Healthcheck(command) => {
                // `["CMD", <command>, ..., <URL>]`: the command word and the URL's position.
                if test.len() >= 3
                    && test.first().map(String::as_str) == Some("CMD")
                    && test.get(1).map(String::as_str) == Some(*command)
                {
                    out.extend(
                        test.last()
                            .and_then(|u| parse_setting(u, *grammar))
                            .map(|p| (p, *proto)),
                    );
                }
            }
        }
    }
    out
}

/// A port whose source is the lab file must be named in a port-bearing place of that
/// service's own definition (`own_evidence`), with the same protocol. An entry that cites the
/// lab file must be a lab service. Another service's arguments are never evidence.
fn check_lab_ports(
    entries: &BTreeMap<String, Table>,
    services: &BTreeMap<String, Yaml>,
) -> Result<(), String> {
    for (id, e) in entries {
        let svc = LAB_SERVICES.iter().find(|(_, i)| i == id).map(|(s, _)| *s);
        for p in tables(table(e, "recognize", id)?, "ports", id)? {
            if p.get("source").and_then(Value::as_str) != Some(LAB_FILE) {
                continue;
            }
            // The citation comes first: only a lab service can take a port from the lab file.
            let Some(svc) = svc else {
                return Err(format!(
                    "{id}: a port cites {LAB_FILE}, but the entry is not a lab service"
                ));
            };
            let port = u64::try_from(p["port"].as_integer().unwrap()).ok();
            let proto = p.get("proto").and_then(Value::as_str).and_then(proto_of);
            let found = port.zip(proto).is_some_and(|wanted| {
                services
                    .get(svc)
                    .is_some_and(|y| own_evidence(svc, y).contains(&wanted))
            });
            if !found {
                return Err(format!(
                    "{id}: a port the entry takes from {LAB_FILE} is not in it for `{svc}`"
                ));
            }
        }
    }
    Ok(())
}

type Product = (BTreeSet<String>, BTreeSet<String>);

fn judge_b_products() -> BTreeMap<String, Product> {
    judge_b_products_from(&read("fixtures/expected-matches.toml"))
        .unwrap_or_else(|why| panic!("{why}"))
}

fn judge_b_products_from(text: &str) -> Result<BTreeMap<String, Product>, String> {
    const LABEL: &str = "fixtures/expected-matches.toml";
    let t = parse_table(text, LABEL)?;
    let set = |p: &Table, n: usize, k: &str| -> Result<BTreeSet<String>, String> {
        p.get(k)
            .and_then(Value::as_array)
            .ok_or_else(|| format!("{LABEL}: product {n}.{k} must be a list"))?
            .iter()
            .map(|s| {
                s.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| format!("{LABEL}: product {n}.{k} must hold strings"))
            })
            .collect()
    };
    t.get("product")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{LABEL}: product must be a list"))?
        .iter()
        .enumerate()
        .map(|(n, p)| {
            let p = p
                .as_table()
                .ok_or_else(|| format!("{LABEL}: product {n} must be a table"))?;
            let id = p
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("{LABEL}: product {n}.id must be a string"))?;
            Ok((
                id.to_string(),
                (set(p, n, "aliases")?, set(p, n, "packages")?),
            ))
        })
        .collect()
}

/// The link both ways: entries and Judge B's products agree, and the gap lists are exact.
fn check_products(
    entries: &BTreeMap<String, Table>,
    products: &BTreeMap<String, Product>,
    uncatalogued: &[&str],
    not_yet: &[&str],
) -> Result<(), String> {
    for id in CATALOGUED_BEFORE {
        if uncatalogued.contains(&id) {
            return Err(format!(
                "`{id}` is in CATALOGUED_BEFORE: it cannot go back into UNCATALOGUED"
            ));
        }
        if !entries.contains_key(id) {
            return Err(format!(
                "`{id}` is in CATALOGUED_BEFORE but its entry is gone"
            ));
        }
    }
    let extra: BTreeSet<&str> = entries
        .keys()
        .filter(|id| !products.contains_key(*id))
        .map(String::as_str)
        .collect();
    let not_yet_set: BTreeSet<&str> = not_yet.iter().copied().collect();
    if extra != not_yet_set {
        return Err(
            "the entries that are not Judge B products differ from NOT_YET_IN_JUDGE_B".into(),
        );
    }
    let gap: BTreeSet<&str> = products
        .keys()
        .filter(|id| !entries.contains_key(*id))
        .map(String::as_str)
        .collect();
    let listed: BTreeSet<&str> = uncatalogued.iter().copied().collect();
    if gap != listed {
        return Err("the products with no entry differ from UNCATALOGUED (the list may only shrink, by editing it)".into());
    }
    for (id, (aliases, packages)) in products {
        let Some(e) = entries.get(id) else { continue };
        let got_aliases: BTreeSet<String> = strings(e, "aliases", id)?
            .into_iter()
            .map(String::from)
            .collect();
        let got_pkgs: BTreeSet<String> = strings(table(e, "advisories", id)?, "osv_packages", id)?
            .into_iter()
            .map(String::from)
            .collect();
        if &got_aliases != aliases {
            return Err(format!("{id}: aliases differ from Judge B's"));
        }
        if &got_pkgs != packages {
            return Err(format!("{id}: osv_packages differ from Judge B's"));
        }
    }
    Ok(())
}

// ---------- the tests ----------

#[test]
fn catalog_entries_are_valid() {
    let files = entry_files();
    assert!(
        files.len() >= 5,
        "the catalog holds at least the five lab services"
    );
    let all = entries(); // panics with the first broken entry
    all_loaded().unwrap(); // and the cross-entry rules: names, images, ports, links
    // The example in catalog/README.md must itself be a valid entry.
    let readme = read("catalog/README.md");
    let block = readme
        .split("```toml\n")
        .nth(1)
        .and_then(|s| s.split("```").next())
        .expect("README has a toml example");
    validate("strfry", block).unwrap();
    // Open questions are allowed, counted and printed, never guessed values.
    let todo: usize = all
        .values()
        .map(|e| e["review"]["todo"].as_array().unwrap().len())
        .sum();
    let advisory = all
        .values()
        .filter(|e| {
            e["version"]["examples"]
                .as_array()
                .unwrap()
                .iter()
                .all(|x| x.get("source_kind").is_some())
        })
        .count();
    println!(
        "{} entries, {todo} open todo items, {advisory} entries with only advisory-derived examples",
        all.len()
    );
}

#[test]
fn catalog_ids_and_aliases_are_unique() {
    // load_all refuses a name used twice; pin it on the real files and on a copy.
    all_loaded().unwrap();
    let cat = all_loaded().unwrap();
    let names: BTreeSet<&str> = cat
        .entries()
        .flat_map(|e| std::iter::once(e.id()).chain(e.aliases().iter().map(String::as_str)))
        .collect();
    let total: usize = cat.entries().map(|e| 1 + e.aliases().len()).sum();
    assert_eq!(names.len(), total);
}

#[test]
fn catalog_matches_judge_b_products() {
    check_products(
        &entries(),
        &judge_b_products(),
        &UNCATALOGUED,
        &NOT_YET_IN_JUDGE_B,
    )
    .unwrap();
}

#[test]
fn version_regexes_read_the_lab_recordings() {
    // Examples are checked inside validate; here the lab's own recorded replies are the data.
    let rec = recordings(&read("fixtures/lab-recorded/manifest.toml"));
    assert_eq!(rec.len(), 5, "the manifest records five services");
    check_recordings(&entries(), &rec).unwrap();
}

#[test]
fn the_recording_judge_reads_the_named_field() {
    // Codex catalog r9 MEDIUM 2: the judge reads the recorded reply at the entry's own
    // `[version.call].field`; a field that is not in the reply cannot be certified.
    let rec = recordings(&read("fixtures/lab-recorded/manifest.toml"));
    let good = entries();
    assert!(
        check_recordings(&good, &rec).is_ok(),
        "the shipped entry was refused"
    );
    let mut bad = good;
    bad.get_mut("core-lightning")
        .unwrap()
        .get_mut("version")
        .unwrap()
        .get_mut("call")
        .unwrap()
        .as_table_mut()
        .unwrap()
        .insert("field".into(), Value::String("missing".into()));
    let n = rec.iter().position(|r| r.service == "cln").unwrap();
    let Err(e) = check_recordings(&bad, &rec) else {
        panic!("the judge certified a version field that is not in the reply");
    };
    assert!(
        e == format!(
            "core-lightning: recording {n}: version.call.field has no string value in the recorded reply"
        ),
        "wrong refusal for a missing field"
    );
}

#[test]
fn the_recordings_judge_asks_the_loaded_entry() {
    // Codex r8 M2, restored in r11: the recording stays as recorded; the loaded entry is
    // changed so it can no longer read it, and the judge must refuse.
    let good = entries();
    let rec = recordings(&read("fixtures/lab-recorded/manifest.toml"));
    assert!(
        check_recordings(&good, &rec).is_ok(),
        "judge refused the recorded lab"
    );
    let mut changed = good;
    let v = changed
        .get_mut("core-lightning")
        .unwrap()
        .get_mut("version")
        .unwrap()
        .as_table_mut()
        .unwrap();
    v.insert(
        "regex".into(),
        Value::String(r"^v(?P<version>26\.06\.8)$".into()),
    );
    // The entry's own examples must still load, so they move with the regex.
    for ex in v["examples"].as_array_mut().unwrap() {
        let ex = ex.as_table_mut().unwrap();
        ex.insert("raw".into(), Value::String("v26.06.8".into()));
        ex.insert("version".into(), Value::String("26.06.8".into()));
    }
    let n = rec.iter().position(|r| r.service == "cln").unwrap();
    let Err(e) = check_recordings(&changed, &rec) else {
        panic!("judge accepted a reply the loaded entry refuses");
    };
    assert!(
        e == format!(
            "core-lightning: the loaded entry on the recording {n} reply does not give the version the lab recorded"
        ),
        "core-lightning: wrong refusal for recording {n}"
    );
}

#[test]
fn the_recording_judge_binds_each_recording_to_its_call() {
    // Codex r10 M1, Opus r10 M1: the loaded entry's `[version.call]` must be the call the
    // manifest says made the recording, or the recorded reply says nothing about the entry.
    let rec = recordings(&read("fixtures/lab-recorded/manifest.toml"));
    let mut bad = entries();
    bad.get_mut("nutshell")
        .unwrap()
        .get_mut("version")
        .unwrap()
        .get_mut("call")
        .unwrap()
        .as_table_mut()
        .unwrap()
        .insert("path".into(), Value::String("/".into()));
    let n = rec.iter().position(|r| r.service == "nutshell").unwrap();
    let Err(e) = check_recordings(&bad, &rec) else {
        panic!("the judge certified an entry whose call is not the recorded one");
    };
    assert!(
        e == format!("nutshell: version.call does not match recording #{n}"),
        "nutshell: wrong refusal for a different call"
    );
}

#[test]
fn judge_failures_never_print_a_setting() {
    // Codex r10 M2: a judge failure names the schema path, the slug and the index, never
    // the configured value.
    let rec = recordings(&read("fixtures/lab-recorded/manifest.toml"));
    let mut bad = entries();
    bad.get_mut("core-lightning")
        .unwrap()
        .get_mut("version")
        .unwrap()
        .get_mut("call")
        .unwrap()
        .as_table_mut()
        .unwrap()
        .insert("field".into(), Value::String("operator_canary_17".into()));
    let Err(e) = check_recordings(&bad, &rec) else {
        panic!("the judge certified a version field that is not in the reply");
    };
    assert!(
        !e.contains("operator_canary_17") && e.contains("version.call.field"),
        "core-lightning: the refusal prints a setting or lacks the schema path"
    );
}

#[test]
fn version_regexes_do_not_match_other_services_replies() {
    let rec = recordings(&read("fixtures/lab-recorded/manifest.toml"));
    check_negative(&entries(), &rec).unwrap();
}

#[test]
fn version_regexes_read_other_forms_of_the_same_product() {
    // Forms with no recorded reply yet (the entries say so in `todo`). These are
    // written here, not recorded: they pin that the regexes are not too narrow
    // and that look-alikes (a fork, a modded build) are not read as the product.
    let all = catalog::embedded().unwrap();
    let core = all.get("bitcoin-core").unwrap();
    let key = ep();
    for (n, (raw, want)) in [
        ("/Satoshi:32.1.0/", Some("32.1")),
        ("/Satoshi:28.1.0/", Some("28.1")),
        ("/Satoshi:0.21.1/", Some("0.21.1")),
        ("/Satoshi:0.20.0/", Some("0.20.0")),
        ("/Satoshi:0.21.0rc1/", None),
        ("/Satoshi:28.1.0/Knots:20250305/", None),
        ("/Satoshi:28.1.0/Satoshi:1/", None),
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            core.identify_and_read_reply(&key, &apart(core), &core_document(raw))
                .1
                .as_ref()
                .and_then(VersionMatch::read)
                == want,
            "bitcoin-core: wrong read for case {n}"
        );
    }
    let cln = identified(all.get("core-lightning").unwrap(), "");
    let key = ep();
    for (n, (raw, want)) in [
        ("v26.06.9", Some("26.06.9")),
        ("v24.11", Some("24.11")),
        ("v24.11.1", Some("24.11.1")),
        ("v24.11rc1", Some("24.11rc1")),
        ("v24.08.2-12-gabcdef0", Some("24.08.2-12-gabcdef0")),
        // Modded builds keep their marker so the scheme can refuse them.
        ("v24.11-modded", Some("24.11-modded")),
        (
            "v24.08.2-12-gabcdef0-modded",
            Some("24.08.2-12-gabcdef0-modded"),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            cln.read_version(&key, &u(raw)).read() == want,
            "core-lightning: wrong read for case {n}"
        );
    }
}

#[test]
fn every_lab_service_has_an_entry() {
    let lab = lab_services();
    assert_eq!(lab.len(), 5);
    check_lab(&entries(), &lab).unwrap();
}

#[test]
fn lab_ports_match_the_lab_file() {
    let all = entries();
    check_lab_ports(&all, &lab_texts()).unwrap();
    // The lab ports are really claimed: at least one entry cites the lab file.
    let cited = all
        .values()
        .flat_map(|e| {
            e["recognize"]
                .get("ports")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        })
        .filter(|p| p.get("source").and_then(Value::as_str) == Some(LAB_FILE))
        .count();
    // Bitcoin Core's 18443 cites upstream (the lab file sets no listen flag for it).
    assert!(cited >= 5, "the lab ports are cited, found {cited}");
}

#[test]
fn catalog_images_and_ports_do_not_overlap() {
    // load_all refuses an overlapping image and any port shared outside SHARED_PORTS;
    // this also pins that every listed shared port really is shared.
    let cat = all_loaded().unwrap();
    let mut ports: BTreeMap<(u16, &str), BTreeSet<&str>> = BTreeMap::new();
    for e in cat.entries() {
        for p in &e.recognize().ports {
            ports
                .entry((p.port, p.proto.as_str()))
                .or_default()
                .insert(e.id());
        }
    }
    let shared: BTreeSet<(u16, &str)> = ports
        .iter()
        .filter(|(_, ids)| ids.len() > 1)
        .map(|(k, _)| *k)
        .collect();
    let allowed: BTreeSet<(u16, &str)> = SHARED_PORTS.iter().map(|(p, pr, _)| (*p, *pr)).collect();
    assert!(
        shared == allowed,
        "SHARED_PORTS must equal the shared recognize.ports"
    );
}

#[test]
fn catalog_calls_are_read_only() {
    // validate() refuses a call outside READ_ONLY_CALLS; this also pins that every
    // listed call is used, so the list holds nothing that no entry needs.
    let mut used: BTreeSet<(String, String)> = BTreeSet::new();
    for e in all_loaded().unwrap().entries() {
        // image-label and platform-manifest sources make no call, so they use none.
        for (form, d) in e.call_descriptors() {
            used.insert((form.into(), d));
        }
    }
    let listed: BTreeSet<(String, String)> = READ_ONLY_CALLS
        .iter()
        .map(|(f, d)| (f.to_string(), d.to_string()))
        .collect();
    assert!(
        used == listed,
        "READ_ONLY_CALLS must equal the calls the entries use"
    );
}

#[test]
fn urls_are_https_and_on_the_upstream() {
    // The loader checks every URL (see broken_entries_are_refused); this pins that
    // the real entries really hold URLs: every repo is https://github.com/owner/repo
    // style, and the feeds, policies and keys the loader accepted are all https.
    let cat = all_loaded().unwrap();
    for e in cat.entries() {
        let id = e.id();
        assert!(
            e.upstream().repo.starts_with("https://"),
            "{id}: upstream.repo is not https"
        );
        let urls = e
            .upstream()
            .security_policy
            .iter()
            .chain(&e.upstream().release_feed)
            .chain(&e.signing().keys_url)
            .chain(e.advisories().feeds.iter().map(|f| &f.url));
        for u in urls {
            assert!(u.starts_with("https://"), "{id}: a URL is not https");
        }
    }
}

#[test]
fn catalog_holds_no_secret_shapes() {
    // Already part of validate; run the scan on the raw files again so a
    // failure names this test, and prove the scan lets the allowed shapes by.
    for (stem, text) in entry_files() {
        assert!(
            catalog::scan_secret_shapes(&text).is_ok(),
            "{stem}: secret scan failed"
        );
    }
    catalog::scan_secret_shapes(
        "a = \"documentation address 192.0.2.7, 2001:db8::1 and 2001:db8:abcd::5; TLS 1.3 at 12:30:45\"\n[signing]\nkeys = [{ fingerprint = \"0123456789abcdef0123456789abcdef01234567\" }]",
    )
    .unwrap();
}

#[test]
fn probe_patterns_are_bounded() {
    let mut probes = 0;
    for e in all_loaded().unwrap().entries() {
        for p in &e.recognize().probes {
            // Every probe has a pattern (a patternless probe is refused at load).
            let _ = p.pattern();
            probes += 1;
        }
    }
    assert!(probes >= 2, "strfry and nutshell have probes with patterns");
    // A pattern too big for the limit, too long, with inline flags, or ending in an escaped $ is refused.
    assert!(Pattern::new(r"^(?:[a-z]{1,1000}){1,1000}$").is_err());
    assert!(Pattern::new(&format!("^{}$", "a".repeat(300))).is_err());
    assert!(Pattern::new(r"^(?m)(?P<version>\d+)$").is_err());
    assert!(Pattern::new(r"^(?s:.)$").is_err());
    assert!(Pattern::new(r"^a\$").is_err());
    assert!(Pattern::new(r"^a\\$").is_ok());
    // An alternation cannot match part of a reply: the pattern is wrapped in \A(?:...)\z.
    let alt = Pattern::new(r"^nomatch|(?P<version>\d+\.\d+)\.0/$").unwrap();
    assert_eq!(extract(&alt, "anything at all 99.9.0/"), None);
    assert_eq!(extract(&alt, "99.9.0/").as_deref(), Some("99.9"));
}

fn text_of(stem: &str) -> String {
    entry_files()
        .into_iter()
        .find(|(s, _)| s == stem)
        .unwrap()
        .1
}

fn refused(stem: &str, text: &str, expect: &str) {
    match validate(stem, text) {
        Ok(_) => panic!("a broken entry was accepted; expected an error with `{expect}`"),
        Err(e) => assert!(e.contains(expect), "wrong refusal (wanted `{expect}`)"),
    }
}

fn replaced(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from), "mutation target is gone");
    text.replacen(from, to, 1)
}

#[test]
fn display_text_has_one_rule() {
    // Codex r10 M3: one predicate decides display text: no control, no Unicode Cf, no
    // U+2028 / U+2029. The shipped entry passes; each hidden-character summary is refused.
    let lnd = text_of("lnd");
    let from = "summary = \"Lightning Labs' Lightning Network node.\"";
    validate(
        "lnd",
        &replaced(&lnd, from, "summary = \"caf\u{e9} \u{1f415} node\""),
    )
    .unwrap();
    for (n, bad) in [
        "first\u{2028}second",
        "first\u{2029}second",
        "first\u{0890}second",
        "a\u{200d}b",
    ]
    .into_iter()
    .enumerate()
    {
        let text = replaced(&lnd, from, &format!("summary = \"{bad}\""));
        match validate("lnd", &text) {
            Ok(_) => panic!("lnd: summary case {n} was accepted"),
            Err(e) => assert!(
                e.contains("entry.summary must be one non-empty line"),
                "lnd: wrong refusal for summary case {n}"
            ),
        }
    }
}

#[test]
fn broken_entries_are_refused() {
    let core = text_of("bitcoin-core");
    let fry = text_of("strfry");
    let lnd = text_of("lnd");
    let cln = text_of("core-lightning");
    let nut = text_of("nutshell");
    for (stem, text) in [
        ("bitcoin-core", &core),
        ("strfry", &fry),
        ("lnd", &lnd),
        ("core-lightning", &cln),
        ("nutshell", &nut),
    ] {
        validate(stem, text).unwrap();
    }
    let c = |from: &str, to: &str, want: &str| {
        refused("bitcoin-core", &replaced(&core, from, to), want);
    };
    let l = |from: &str, to: &str, want: &str| refused("lnd", &replaced(&lnd, from, to), want);
    let k = |from: &str, to: &str, want: &str| {
        refused("core-lightning", &replaced(&cln, from, to), want);
    };
    let f = |from: &str, to: &str, want: &str| refused("strfry", &replaced(&fry, from, to), want);
    let summary = "The reference Bitcoin full node and wallet.";
    let argv = "argv = [\"lightning-cli\", \"getinfo\"]";
    let regex = r"regex = '^/Satoshi:(?P<version>0\.\d+\.\d+|[1-9]\d*\.\d+)(?:\.0)?/$'";
    let cred = "credential = \"rpcauth user with rpcwhitelist=<user>:getnetworkinfo,getblockchaininfo and rpcwhitelistdefault=0\"";
    let feed = "release_feed = \"https://github.com/bitcoin/bitcoin/releases.atom\"";

    // ids
    c("id = \"bitcoin-core\"", "id = \"Bitcoin_Core\"", "slug");
    refused("other-name", &core, "must equal the file name");

    // 1. calls only read: no shell, no interpreter, no absolute path, nothing outside READ_ONLY_CALLS
    k(
        argv,
        "argv = [\"/bin/sh\", \"-c\", \"reboot\"]",
        "bare program name",
    );
    k(
        argv,
        "argv = [\"sh\", \"-c\", \"reboot\"]",
        "shell or interpreter",
    );
    k(
        argv,
        "argv = [\"env\", \"lightning-cli\", \"getinfo\"]",
        "shell or interpreter",
    );
    k(
        argv,
        "argv = [\"python3\", \"-c\", \"x\"]",
        "shell or interpreter",
    );
    k(
        argv,
        "argv = [\"rm\", \"-rf\"]",
        "not in recognize.binaries",
    );
    k(
        argv,
        "argv = [\"lightning-cli\", \"getinfo; id\"]",
        "never shell",
    );
    k(argv, "argv = [\"lightning-cli\", \"$(id)\"]", "never shell");
    k(
        argv,
        "argv = [\"lightning-cli\", \"withdraw\", \"bcrt1qxyz\", \"all\"]",
        "READ_ONLY_CALLS",
    );
    k(
        argv,
        "argv = [\"lightning-cli\", \"--rpc-file=/tmp/x\", \"stop\"]",
        "READ_ONLY_CALLS",
    );
    k(
        argv,
        "argv = [\"lightning-cli\", \"getinfo\", \"--rpc-file=x\"]",
        "READ_ONLY_CALLS",
    );
    k(
        "run_as = \"service-user-in-container\"",
        "run_as = \"root\"",
        "run_as",
    );
    // Core's credentialed subversion probe and its version call (the challenge's own case
    // is in identity_gate_before_credentials).
    for block in ["kind = \"rpc\"\n", "[version.call]\n"] {
        c(
            &format!("{block}method = \"getnetworkinfo\""),
            &format!("{block}method = \"stop\""),
            "READ_ONLY_CALLS",
        );
        c(
            &format!("{block}method = \"getnetworkinfo\""),
            &format!("{block}method = \"getnetworkinfo/../stop\""),
            "`..`",
        );
    }
    // LND's gRPC calls are its state probe on 10009 and its version alternative.
    l(
        "method = \"verrpc.Versioner/GetVersion\"",
        "method = \"lnrpc.Lightning/StopDaemon\"",
        "READ_ONLY_CALLS",
    );
    l(
        "method = \"verrpc.Versioner/GetVersion\"",
        "method = \"Versioner/GetVersion\"",
        "READ_ONLY_CALLS",
    );
    l(
        "method = \"lnrpc.State/GetState\"",
        "method = \"lnrpc.Lightning/StopDaemon\"",
        "READ_ONLY_CALLS",
    );
    refused(
        "strfry",
        &replaced(
            &fry,
            "path = \"/\"\naccept = \"application/nostr+json\"\nfield = \"version\"",
            "path = \"http://printer/\"\nfield = \"version\"",
        ),
        "local path",
    );
    refused(
        "strfry",
        &replaced(
            &fry,
            "path = \"/\"\naccept = \"application/nostr+json\"\nfield = \"version\"",
            "path = \"/../x\"\nfield = \"version\"",
        ),
        "local path",
    );
    refused(
        "strfry",
        &replaced(
            &fry,
            "path = \"/\"\naccept = \"application/nostr+json\"\nfield = \"version\"",
            "path = \"/admin\"\nfield = \"version\"",
        ),
        "READ_ONLY_CALLS",
    );
    f(
        "[version.call]\nmethod = \"GET\"",
        "[version.call]\nmethod = \"POST\"",
        "GET",
    );
    c(
        cred,
        "credential = \"login at https://evil.example/\"",
        "must not name",
    );
    c(cred, "credential = \"user@evil.example\"", "must not name");
    c(
        cred,
        "credential = \"read the cloud metadata service\"",
        "must not name",
    );
    c(
        cred,
        "credential = \"abcdefghijklmnop.onion\"",
        "secret shape: onion",
    );
    // 4. the field read, TLS server name
    c(
        "field = \"subversion\"",
        "field = \"see https://evil.example/\"",
        "field must match",
    );
    c("field = \"subversion\"", "field = \"a..b\"", "`..`");
    l(
        "server_name = \"localhost\"",
        "server_name = \"evil.example\"",
        "must not name",
    );
    l(
        "server_name = \"localhost\"",
        "server_name = \"other\"",
        "localhost` or the entry id",
    );
    l(
        "server_name = \"localhost\"",
        "server_name = \"localhost\"\nskip_verify = true",
        "an unknown key",
    );
    refused(
        "lnd",
        &replaced(
            &lnd,
            "[version.tls]\ncert_source = \"node-tls-cert\"\nserver_name = \"localhost\"\n",
            "",
        ),
        "version.tls",
    );

    // 3. regexes: no `version` group, disagreeing, unanchored, too long, inline flags, alternation
    c("(?P<version>", "(?P<ver>", "named `version`");
    c(
        regex,
        r"regex = '^/Satoshi:(?P<version>\d+)\.\d+\.0/$'",
        "version.examples[0].raw",
    );
    c(
        regex,
        r"regex = '/Satoshi:(?P<version>0\.\d+\.\d+|[1-9]\d*\.\d+)(?:\.0)?/$'",
        "anchored",
    );
    c(
        regex,
        &format!(
            "regex = '^/Satoshi:(?P<version>\\d+\\.\\d+)\\.0/{}$'",
            "/?".repeat(120)
        ),
        "longer than",
    );
    c(
        regex,
        r"regex = '^(?m)/Satoshi:(?P<version>\d+\.\d+)\.0/$'",
        "inline flags",
    );
    c(
        regex,
        r"regex = '^nomatch|(?P<version>\d+\.\d+)\.0/$'",
        "version.examples[0].raw",
    );
    refused(
        "strfry",
        &replaced(&fry, "match = '^git", "match = 'git"),
        "anchored",
    );
    refused(
        "strfry",
        &replaced(&fry, "match = '^git", "match = '^(?i)git"),
        "inline flags",
    );
    // a stray `)` must not close the wrapper and free the rest of the pattern
    for bad in [r"^nomatch)|(?:(?P<version>\d+\.\d+)\.0/$", r"^x)|(?:.*$"] {
        let Err(e) = Pattern::new(bad) else {
            panic!("invalid pattern was accepted");
        };
        assert!(
            e.contains("on its own"),
            "wrong refusal for an invalid pattern"
        );
    }
    c(
        regex,
        r"regex = '^x)|(?:(?P<version>.*)$'",
        "compile on its own",
    );
    // the reply cap: a long reply is never matched
    let re = Pattern::new(r"^(?P<version>\d+)$").unwrap();
    assert_eq!(extract(&re, "7").as_deref(), Some("7"));
    assert_eq!(extract(&re, &"7".repeat(MAX_REPLY + 1)), None);

    // closed schema
    c(
        "format = 1\n",
        "format = 1\nsurprise = 1\n",
        "an unknown key",
    );
    c("[review]\n", "[review]\nextra = true\n", "an unknown key");
    c("money = true\n", "", "missing key `money`");
    c(
        "licence = \"MIT\"\n",
        "licence = \"MIT\"\npurl = \"pkg:x/y\"\n",
        "an unknown key",
    );

    // URLs
    c(
        "repo = \"https://github.com/bitcoin/bitcoin\"",
        "repo = \"http://github.com/bitcoin/bitcoin\"",
        "must be https",
    );
    c(
        "releases.atom\"",
        "releases.atom?token=1\"",
        "no credentials, query",
    );
    c(
        "https://bitcoincore.org/en/download/",
        "https://user@bitcoincore.org/en/download/",
        "no credentials, query",
    );
    c(
        feed,
        "release_feed = \"https://example.com/releases.atom\"",
        "not under upstream",
    );
    // owner/repo level, not host level
    c(
        feed,
        "release_feed = \"https://github.com/bitcoin/other/releases.atom\"",
        "not under upstream",
    );
    c(
        feed,
        "release_feed = \"https://github.com/bitcoin/bitcoin-evil/releases.atom\"",
        "not under upstream",
    );
    c(
        "  \"https://github.com/bitcoin-core/guix.sigs\",\n",
        "  \"https://github.com/bitcoin-core/guix.sigs/tree/main\",\n",
        "owner/repo",
    );
    // 2. websites and related repos cannot open a host
    c(
        "website = \"https://bitcoincore.org/\"",
        "website = \"https://github.com/\"",
        "shared code host",
    );
    c(
        "website = \"https://bitcoincore.org/\"",
        "website = \"https://github.com/bitcoin-core\"",
        "shared code host",
    );
    c(
        "website = \"https://bitcoincore.org/\"",
        "website = \"https://gitlab.com/evil\"",
        "shared code host",
    );
    c(
        "website = \"https://bitcoincore.org/\"",
        "website = \"https://metadata.google.internal/\"",
        "internal host",
    );
    c(
        "website = \"https://bitcoincore.org/\"",
        "website = \"https://printer.local/\"",
        "internal host",
    );
    c(
        "website = \"https://bitcoincore.org/\"",
        "website = \"https://127.1/\"",
        "internal host",
    );
    c(
        "https://github.com/bitcoin-core/guix.sigs\",\n",
        "https://gitlab.com/bitcoin-core/guix.sigs\",\n",
        "same code host",
    );
    // shared pages hosts: only the upstream owner's own subdomain; look-alike loopback names
    for site in [
        "https://evil.github.io/",
        "https://github.io/",
        "https://other.netlify.app/",
        "https://x.bitcoin.pages.dev/",
    ] {
        c(
            "website = \"https://bitcoincore.org/\"",
            &format!("website = \"{site}\""),
            "shared pages host",
        );
    }
    for site in [
        "https://app.localtest.me/",
        "https://10-0-0-1.nip.io/",
        "https://x.sslip.io/",
        "https://a.lvh.me/",
    ] {
        c(
            "website = \"https://bitcoincore.org/\"",
            &format!("website = \"{site}\""),
            "internal host",
        );
    }
    validate(
        "bitcoin-core",
        &replaced(
            &core,
            "website = \"https://bitcoincore.org/\"",
            "website = \"https://bitcoin.github.io/\"",
        ),
    )
    .unwrap();
    // an exception listed for another entry does not work here
    c(
        "feeds = [{ kind = \"markdown-repo\", url = \"https://github.com/bitcoin-core/bitcoincore.org\" }]",
        "feeds = [{ kind = \"atom\", url = \"https://security.lightning.engineering/feed.xml\" }]",
        "not under upstream",
    );
    // 6. example and port sources
    c(
        "source = \"fixtures/lab-recorded/manifest.toml\"",
        "source = \"fixtures/lab-recorded/missing.toml\"",
        "file in the repo",
    );
    c(
        "source = \"fixtures/lab-recorded/manifest.toml\"",
        "source = \"https://evil.example/reply\"",
        "not under upstream",
    );
    c(
        "source = \"fixtures/lab-recorded/manifest.toml\"",
        "source = \"https://github.com/bitcoin/other/reply\"",
        "not under upstream",
    );
    c(
        "source = \"fixtures/lab-recorded/manifest.toml\"",
        "source = \"../etc/passwd\"",
        "file in the repo",
    );
    c(
        "source = \"https://github.com/bitcoin/bitcoin/blob/v32.1/src/chainparamsbase.cpp\"",
        "source = \"lab/missing.yml\"",
        "file in the repo",
    );
    // The loader accepts only `/`-separated plain segments as a repo path.
    for bad in [
        "file:///etc/passwd",
        "http://evil.example/reply",
        "javascript:alert(1)",
        "fixtures\\\\x",
        "fixtures//x",
        "./fixtures/x",
        "fixtures/x/",
        "fixtures/a b",
        "fixtures/%2e%2e/x",
    ] {
        c(
            "source = \"fixtures/lab-recorded/manifest.toml\"",
            &format!("source = \"{bad}\""),
            "file in the repo",
        );
    }

    // network sources name their port; probes name theirs
    refused(
        "strfry",
        &replaced(&fry, "endpoint_port = 7777\n", "endpoint_port = 9999\n"),
        "one of recognize.ports",
    );
    // With no endpoint_port the probe has no port either (the identity rule counts a
    // probe on the endpoint port, or on no port).
    let no_port = replaced(
        &replaced(&fry, "endpoint_port = 7777\n", ""),
        "port = 7777\nfield = \"software\"",
        "field = \"software\"",
    );
    // The same without the probe at all, and without the todo that excuses the gap.
    let probe_at = no_port.find("[[recognize.probes]]").unwrap();
    let version_at = no_port.find("[version]").unwrap();
    let no_probe = format!("{}{}", &no_port[..probe_at], &no_port[version_at..]);
    let no_todo = replaced(
        &no_probe,
        "ports: 7777 comes from the lab healthcheck; confirm it is the upstream default",
        "something else",
    );
    validate("strfry", &no_port).unwrap(); // allowed while a `ports:` todo is open
    refused("strfry", &no_todo, "endpoint_port is missing");
    f(
        "port = 7777\nfield = \"software\"",
        "port = 9999\nfield = \"software\"",
        "probes.port must be one of",
    );
    // 5. binaries and units: empty needs a todo
    refused(
        "nutshell",
        &replaced(
            &nut,
            "  \"binaries: the mint runs as python3 -m cashu.mint; no executable name is catalogued yet\",\n",
            "",
        ),
        "`binaries:` item",
    );
    refused(
        "nutshell",
        &replaced(
            &nut,
            "  \"units: RaspiBlitz and myNode systemd unit names\",\n",
            "",
        ),
        "`units:` item",
    );

    // 9. blind spot: no GHSA and no machine-readable feed needs one
    k("blind_spot = ", "note = ", "an unknown key");
    refused(
        "core-lightning",
        &cln.lines()
            .filter(|l| !l.starts_with("blind_spot"))
            .collect::<Vec<_>>()
            .join("\n"),
        "blind_spot",
    );
    refused(
        "nutshell",
        &nut.lines()
            .filter(|l| !l.starts_with("blind_spot"))
            .collect::<Vec<_>>()
            .join("\n"),
        "blind_spot",
    );
    validate(
        "bitcoin-core",
        &replaced(
            &core,
            "ghsa = false\n",
            "ghsa = false\nblind_spot = \"Some fixes ship only in release notes.\"\n",
        ),
    )
    .unwrap();
    // 12. signed-multi needs min_signatures or a todo
    c(
        "  \"signing.min_signatures: how many Guix attestations make a release trustworthy\",\n",
        "",
        "min_signatures",
    );

    // secret shapes: an nsec (made up for this test), an onion, a public IP, a 40-hex outside the key list,
    // IPv6 forms, a base64 macaroon, and token prefixes
    let nsec = format!("nsec1{}", "q".repeat(58));
    c(summary, &nsec, "nsec");
    // Round 17 (Codex HIGH 1): Bech32 is valid in lower and in upper case, and a mixed-case
    // spelling is invalid Bech32 but still shaped like a key. All are refused. The key is
    // made up: the Bech32 alphabet, cycled to 58 characters.
    let alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let data = format!("{alphabet}{}", &alphabet[..26]);
    let (head, tail) = data.split_at(29);
    c(
        summary,
        &format!("NSEC1{}", data.to_ascii_uppercase()),
        "nsec",
    );
    c(
        summary,
        &format!("nSeC1{}{tail}", head.to_ascii_uppercase()),
        "nsec",
    );
    c(summary, "see abcdefghijklmnop.onion", "onion");
    c(summary, "node at 8.8.8.8", "IPv4");
    c(summary, "node at 2a01:4f8::1", "IPv6");
    c(summary, "node at fe80::1", "IPv6");
    c(summary, "node at 2a01:4f8:1:2:3:4:5:6", "IPv6");
    c(
        summary,
        "0123456789abcdef0123456789abcdef01234567",
        "40-hex",
    );
    c(
        summary,
        "AgEDbG5kAvgBAwoQ7Tq4CjCr0hb9PAQRiXEb1hIBMBoWCgdhZGRyZXNzEgRyZWFkEgV3cml0ZRoTCgRpbmZv",
        "base64 macaroon",
    );
    c(
        summary,
        &format!("ghp_{}", "a1B2".repeat(10)),
        "GitHub token",
    );
    c(summary, "AKIAABCDEFGHIJKLMNOP", "AWS access key");
    c(summary, &format!("sk-{}", "abcd1234".repeat(4)), "API key");
    c(
        summary,
        "one two three four five six seven eight nine ten eleven twelve",
        "seed-phrase",
    );
    // image names: a tag, a digest, a wildcard in the middle
    c(
        "images = [\"docker.io/bitcoin/bitcoin\"]",
        "images = [\"docker.io/bitcoin/bitcoin:latest\"]",
        "normalised",
    );
    c(
        "images = [\"docker.io/bitcoin/bitcoin\"]",
        "images = [\"bitcoin/bitcoin\"]",
        "normalised",
    );
    c(
        "images = [\"docker.io/bitcoin/bitcoin\"]",
        "images = [\"docker.io/*/bitcoin\"]",
        "normalised",
    );
    validate(
        "bitcoin-core",
        &replaced(
            &core,
            "images = [\"docker.io/bitcoin/bitcoin\"]",
            "images = [\"localhost:5000/bitcoin/bitcoin\", \"docker.io/bitcoin/bitcoin\"]",
        ),
    )
    .unwrap();

    advisory_examples_are_refused_when_unbacked();
}

/// Advisory-derived examples (`source_kind = "advisory"`, entries not yet recorded).
fn advisory_examples_are_refused_when_unbacked() {
    let alby = text_of("alby-hub");
    let btcpay = text_of("btcpay-server");
    validate("alby-hub", &alby).unwrap();
    validate("btcpay-server", &btcpay).unwrap();
    let file = "advisories/corpus/x_alby-hub-2026-09-internet-exposed-takeover.json";
    let a =
        |from: &str, to: &str, want: &str| refused("alby-hub", &replaced(&alby, from, to), want);
    let source = format!("source = \"{file}\"\nsource_kind");
    // No source file: it does not exist, it is missing, or it is a page instead of an advisory file.
    a(
        &source,
        "source = \"advisories/corpus/no-such-advisory.json\"\nsource_kind",
        "version.examples.source",
    );
    a(&source, "source_kind", "source");
    a(
        &source,
        "source = \"https://github.com/getAlby/hub\"\nsource_kind",
        "advisory file in the repo",
    );
    a(
        &source,
        "source = \"README.md\"\nsource_kind",
        "advisory file in the repo",
    );
    // The version is not in the advisory, or the example is not the bare value.
    // A refusal names the field and the item, never the version or the advisory's path.
    let unbacked = |from: &str, to: &str, leaked: &[&str]| {
        let Err(e) = validate("alby-hub", &replaced(&alby, from, to)) else {
            panic!("alby-hub: unbacked advisory example accepted");
        };
        assert!(
            e.contains("version.examples.source (item 0): the advisory does not list this version"),
            "alby-hub: wrong refusal for an unbacked advisory example"
        );
        for l in leaked {
            assert!(!e.contains(l), "alby-hub: advisory example text leaked");
        }
    };
    unbacked(
        "raw = \"1.19.0\"\nversion = \"1.19.0\"",
        "raw = \"1.99.0\"\nversion = \"1.99.0\"",
        &["1.99.0", "advisories/corpus"],
    );
    // Another product's advisory (umbrelOS's), a page outside the corpus (the vendored schema).
    unbacked(
        &format!("raw = \"1.19.0\"\nversion = \"1.19.0\"\nsource = \"{file}\""),
        "raw = \"1.2.2\"\nversion = \"1.2.2\"\nsource = \"advisories/corpus/CVE-2024-49379.json\"",
        &["1.2.2", "advisories/corpus"],
    );
    a(
        &source,
        "source = \"advisories/schema/osv-schema-1.9.2.json\"\nsource_kind",
        "advisory file in the repo",
    );
    a(
        "raw = \"1.19.0\"\nversion = \"1.19.0\"",
        "raw = \"v1.19.0\"\nversion = \"1.19.0\"",
        "bare value",
    );
    // An unknown kind; and no `recorded-reply` todo.
    a(
        "source_kind = \"advisory\"",
        "source_kind = \"recorded\"",
        "source_kind",
    );
    a("  \"recorded-reply:", "  \"examples:", "recorded-reply");
    // A regex that reads plain versions of many majors is refused, however it is spelled.
    let re_line = "regex = '^(?P<version>1\\.\\d+\\.\\d+)$'";
    for bare in [
        "'^(?P<version>\\d+\\.\\d+\\.\\d+)$'",
        "'^(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)$'",
        "'^(?P<version>(?:\\d+\\.){2}\\d+)$'",
    ] {
        a(re_line, &format!("regex = {bare}"), "more than one major");
    }
    // P4: a regex that reads two majors with a character class is refused too.
    a(
        re_line,
        "regex = '^(?P<version>(?:[0-8]|[1-9]\\d)\\.\\d+\\.\\d+)$'",
        "more than one major",
    );
    // P9: a prefix on the regex, a "real" example with that prefix and an image do not get round it.
    refused(
        "alby-hub",
        &replaced(
            &replaced(
                &replaced(
                    &replaced(
                        &alby,
                        re_line,
                        "regex = '^x?(?P<version>\\d+\\.\\d+\\.\\d+)$'",
                    ),
                    "raw = \"1.19.0\"",
                    "raw = \"x1.19.0\"",
                ),
                "source_kind = \"advisory\"\n",
                "",
            ),
            "images = []",
            "images = [\"docker.io/getalby/hub\"]",
        ),
        "more than one major",
    );
    // An exception that is not needed any more is refused.
    refused(
        "strfry",
        &replaced(
            &text_of("strfry"),
            "regex = '^(?P<version>\\d+\\.\\d+\\.\\d+(?:-\\d+-g[0-9a-f]{7,})?)$'",
            "regex = '^(?P<version>1\\.\\d+\\.\\d+(?:-\\d+-g[0-9a-f]{7,})?)$'",
        ),
        "no longer reads many majors",
    );
    refused(
        "btcpay-server",
        &replaced(
            &btcpay,
            "regex = '^(?P<version>2\\.\\d+\\.\\d+)$'",
            "regex = '^(?P<version>\\d+\\.\\d+\\.\\d+)$'",
        ),
        "more than one major",
    );
    // With only advisory-derived examples there is nothing recorded to recognise it by:
    // no images, no ports, no probes.
    a(
        "images = []",
        "images = [\"docker.io/getalby/hub\"]",
        "no images, probes or ports yet",
    );
    a(
        "[version]",
        "[[recognize.ports]]\nport = 8080\nproto = \"tcp\"\nwhat = \"management web interface\"\nexposure = \"never-public\"\n\n[version]",
        "no images, probes or ports yet",
    );
    a(
        "[version]",
        "[[recognize.probes]]\nkind = \"http\"\nmethod = \"GET\"\npath = \"/\"\nfield = \"x\"\nmatch = '^x$'\n\n[version]",
        "no images, probes or ports yet",
    );
}

#[test]
fn broken_cross_checks_are_refused() {
    let good = entries();
    let products = judge_b_products();
    let rec = recordings(&read("fixtures/lab-recorded/manifest.toml"));
    let lab = lab_services();
    check_recordings(&good, &rec).unwrap();
    check_negative(&good, &rec).unwrap();
    check_lab(&good, &lab).unwrap();
    check_lab_ports(&good, &lab_texts()).unwrap();
    check_products(&good, &products, &UNCATALOGUED, &NOT_YET_IN_JUDGE_B).unwrap();

    // A regex that turns the recorded Core reply into 32 instead of 32.1.
    let mut bad = good.clone();
    let v = bad
        .get_mut("bitcoin-core")
        .unwrap()
        .get_mut("version")
        .unwrap();
    v.as_table_mut().unwrap().insert(
        "regex".into(),
        Value::String(r"^/Satoshi:(?P<version>\d+)\.\d+\.0/$".into()),
    );
    let Err(e) = check_recordings(&bad, &rec) else {
        panic!("the judge accepted a different recorded version");
    };
    // r9: the loaded entry refuses a regex that misreads its own example first
    assert!(
        e == "bitcoin-core: the entry does not load" && !e.contains("32.1"),
        "bitcoin-core: wrong or unredacted error for a different recorded version"
    );

    // A recorded version the entry's regex cannot give.
    let mut wrong = recordings(&read("fixtures/lab-recorded/manifest.toml"));
    wrong[0].version.push_str(".9");
    assert!(check_recordings(&good, &wrong).is_err());

    // A recorded line with no mapped lab service, a wrong mapping, and a lab service with no recording.
    let mut unmapped = recordings(&read("fixtures/lab-recorded/manifest.toml"));
    unmapped[0].service = "mystery".into();
    assert!(check_recordings(&good, &unmapped).is_err());
    let mut remapped = recordings(&read("fixtures/lab-recorded/manifest.toml"));
    remapped[0].id = "lnd".into();
    assert!(
        matches!(check_recordings(&good, &remapped), Err(e) if e.contains("LAB_SERVICES says"))
    );
    assert!(
        matches!(check_recordings(&good, &rec[1..]), Err(e) if e.contains("no recorded reply"))
    );

    // A recorded service whose entry is missing.
    let mut missing = good.clone();
    missing.remove("strfry");
    assert!(matches!(check_recordings(&missing, &rec), Err(e) if e.contains("no catalog entry")));
    assert!(matches!(check_lab(&missing, &lab), Err(e) if e.contains("has no catalog entry")));

    // A version regex, or a probe pattern, wide enough to read another service's reply.
    let mut wide = good.clone();
    wide.get_mut("lnd")
        .unwrap()
        .get_mut("version")
        .unwrap()
        .as_table_mut()
        .unwrap()
        .insert("regex".into(), Value::String(r"^(?P<version>.+)$".into()));
    assert!(
        matches!(check_negative(&wide, &rec), Err(e) if e.contains("version regex also matches"))
    );
    let mut wide_probe = good.clone();
    let probes = wide_probe
        .get_mut("nutshell")
        .unwrap()
        .get_mut("recognize")
        .unwrap()
        .get_mut("probes")
        .unwrap()
        .as_array_mut()
        .unwrap();
    probes[0]
        .as_table_mut()
        .unwrap()
        .insert("match".into(), Value::String(r"^.+$".into()));
    assert!(
        matches!(check_negative(&wide_probe, &rec), Err(e) if e.contains("probe pattern also matches"))
    );

    // The negative check runs on recorded replies: an advisory-derived example is skipped
    // (fedimintd's pattern reads rtl's `0.15.12`), but the same reply, once it is not marked
    // as advisory-derived, is a real reply and is refused.
    check_negative(&good, &rec).unwrap();
    let mut unmarked = good.clone();
    let examples = unmarked
        .get_mut("rtl")
        .unwrap()
        .get_mut("version")
        .unwrap()
        .get_mut("examples")
        .unwrap()
        .as_array_mut()
        .unwrap();
    examples[0].as_table_mut().unwrap().remove("source_kind");
    assert!(
        matches!(check_negative(&unmarked, &rec), Err(e) if e.contains("also matches rtl's reply"))
    );

    // An image no recognize.images pattern covers, and a lab service the map does not know.
    let mut other_image = lab.clone();
    other_image[0].2 = "docker.io/someone/else".into();
    assert!(matches!(check_lab(&good, &other_image), Err(e) if e.contains("matches none")));
    let mut extra_service = lab.clone();
    extra_service.push(("newcomer".into(), "lnd".into(), "docker.io/x/y".into()));
    assert!(
        matches!(check_lab(&good, &extra_service), Err(e) if e.contains("differs from the services"))
    );

    // A port the entry takes from the lab file that the lab file does not have.
    let mut port = good.clone();
    port.get_mut("strfry")
        .unwrap()
        .get_mut("recognize")
        .unwrap()
        .get_mut("ports")
        .unwrap()
        .as_array_mut()
        .unwrap()[0]
        .as_table_mut()
        .unwrap()
        .insert("port".into(), Value::Integer(9999));
    assert!(
        matches!(check_lab_ports(&port, &lab_texts()), Err(e) if e.contains("lab/compose.yml"))
    );

    // The one image normaliser.
    assert_eq!(
        normalise_image("bitcoin/bitcoin@sha256:00"),
        "docker.io/bitcoin/bitcoin"
    );
    assert_eq!(normalise_image("ubuntu:24.04"), "docker.io/library/ubuntu");
    assert_eq!(normalise_image("Docker.io/Foo/Bar:1"), "docker.io/foo/bar");
    assert_eq!(
        normalise_image("index.docker.io/foo/bar"),
        "docker.io/foo/bar"
    );
    assert_eq!(
        normalise_image("ghcr.io/hoytech/strfry@sha256:00"),
        "ghcr.io/hoytech/strfry"
    );
    assert_eq!(
        normalise_image("localhost:5000/a/b:t"),
        "localhost:5000/a/b"
    );
    assert_eq!(
        normalise_image("registry.example:5000/a/b"),
        "registry.example:5000/a/b"
    );
    assert_eq!(normalise_image("docker.io/foo/*"), "docker.io/foo/*");

    // Aliases and packages that differ from Judge B's.
    let check =
        |m: &BTreeMap<String, Table>, u: &[&str], n: &[&str]| check_products(m, &products, u, n);
    let mut alias = good.clone();
    alias
        .get_mut("nutshell")
        .unwrap()
        .insert("aliases".into(), Value::Array(vec![]));
    assert!(matches!(check(&alias, &UNCATALOGUED, &[]), Err(e) if e.contains("aliases differ")));
    let mut pkg = good.clone();
    pkg.get_mut("lnd")
        .unwrap()
        .get_mut("advisories")
        .unwrap()
        .as_table_mut()
        .unwrap()
        .insert(
            "osv_packages".into(),
            Value::Array(vec![Value::String("Go example.com/lnd".into())]),
        );
    assert!(matches!(check(&pkg, &UNCATALOGUED, &[]), Err(e) if e.contains("osv_packages differ")));

    // The gap lists are exact, and the baseline cannot go back: too long, too short, a catalogued id
    // listed again, a baseline entry removed, and an entry that is not a product.
    let mut longer: Vec<&str> = UNCATALOGUED.to_vec();
    longer.push("zzz-unknown");
    assert!(matches!(check(&good, &longer, &[]), Err(e) if e.contains("may only shrink")));
    assert!(
        matches!(check(&good, &UNCATALOGUED[1..], &[]), Err(e) if e.contains("may only shrink"))
    );
    let mut back: Vec<&str> = UNCATALOGUED.to_vec();
    back.push("lnd");
    assert!(matches!(check(&good, &back, &[]), Err(e) if e.contains("CATALOGUED_BEFORE")));
    assert!(
        matches!(check(&missing, &UNCATALOGUED, &[]), Err(e) if e.contains("CATALOGUED_BEFORE"))
    );
    let mut stray = good.clone();
    let copy = stray["lnd"].clone();
    stray.insert("not-a-product".into(), copy);
    assert!(
        matches!(check(&stray, &UNCATALOGUED, &[]), Err(e) if e.contains("NOT_YET_IN_JUDGE_B"))
    );
    check(&stray, &UNCATALOGUED, &["not-a-product"]).unwrap();
    assert!(
        matches!(check(&good, &UNCATALOGUED, &["not-a-product"]), Err(e) if e.contains("NOT_YET_IN_JUDGE_B"))
    );
}

// ---------- the loader: the whole catalog ----------

/// Every real entry as (stem, text), borrowed.
fn pairs(files: &[(String, String)]) -> Vec<(&str, &str)> {
    files
        .iter()
        .map(|(s, t)| (s.as_str(), t.as_str()))
        .collect()
}

fn all_loaded() -> Result<Catalog, catalog::CatalogError> {
    catalog::load_all(&pairs(&entry_files()))
}

/// The real catalog with one entry's text replaced.
fn load_changed(stem: &str, from: &str, to: &str) -> Result<Catalog, catalog::CatalogError> {
    let mut files = entry_files();
    let f = files.iter_mut().find(|(s, _)| s == stem).unwrap();
    f.1 = replaced(&f.1, from, to);
    catalog::load_all(&pairs(&files))
}

fn load_refused(stem: &str, from: &str, to: &str, want: &str) {
    match load_changed(stem, from, to) {
        Ok(_) => panic!("a broken catalog was accepted; expected an error with `{want}`"),
        Err(e) => assert!(
            e.to_string().contains(want),
            "wrong refusal (wanted `{want}`)"
        ),
    }
}

#[test]
fn broken_catalogs_are_refused() {
    all_loaded().unwrap();
    // Images shared between entries: the same one, and one a wildcard covers.
    load_refused(
        "strfry",
        "images = [\"ghcr.io/hoytech/strfry\"]",
        "images = [\"docker.io/lightninglabs/lnd\"]",
        "overlap",
    );
    // A wildcard covers a later image of the same prefix: strfry claims `lnd-*`,
    // lnd's own image becomes `lnd-x`.
    let mut files = entry_files();
    for (stem, from, to) in [
        (
            "strfry",
            "images = [\"ghcr.io/hoytech/strfry\"]",
            "images = [\"docker.io/lightninglabs/lnd-*\"]",
        ),
        (
            "lnd",
            "images = [\"docker.io/lightninglabs/lnd\"]",
            "images = [\"docker.io/lightninglabs/lnd-x\"]",
        ),
    ] {
        let f = files.iter_mut().find(|(s, _)| s == stem).unwrap();
        f.1 = replaced(&f.1, from, to);
    }
    let Err(err) = catalog::load_all(&pairs(&files)) else {
        panic!("catalog load accepted overlapping images");
    };
    let err = err.to_string();
    assert!(err.contains("overlap"), "{err}");
    // A port shared outside SHARED_PORTS (lnd's gRPC port).
    load_refused(
        "strfry",
        "[version]",
        "[[recognize.ports]]\nport = 10009\nproto = \"tcp\"\nwhat = \"x\"\nexposure = \"lan\"\n\n[version]",
        "SHARED_PORTS",
    );
    // A name used twice: an alias that is another entry's id.
    load_refused(
        "lnd",
        "aliases = []",
        "aliases = [\"strfry\"]",
        "is already used as a name by `lnd`",
    );
    // fork_of and bundles: a missing target, a self-reference, a cycle.
    load_refused(
        "lnd",
        "licence = \"MIT\"\n",
        "licence = \"MIT\"\nfork_of = \"nope\"\n",
        "fork_of does not name an entry",
    );
    load_refused(
        "lnd",
        "licence = \"MIT\"\n",
        "licence = \"MIT\"\nbundles = [\"lnd\"]\n",
        "bundles item 0 names itself",
    );
    let mut files = entry_files();
    for (stem, from, to) in [
        (
            "lnd",
            "licence = \"MIT\"\n",
            "licence = \"MIT\"\nbundles = [\"strfry\"]\n",
        ),
        (
            "strfry",
            "licence = \"GPL-3.0\"\n",
            "licence = \"GPL-3.0\"\nfork_of = \"lnd\"\n",
        ),
    ] {
        let f = files.iter_mut().find(|(s, _)| s == stem).unwrap();
        f.1 = replaced(&f.1, from, to);
    }
    let Err(err) = catalog::load_all(&pairs(&files)) else {
        panic!("catalog load accepted a bundle cycle");
    };
    assert!(err.to_string().contains("cycle"), "{err}");
    // The same file twice.
    let lnd = text_of("lnd");
    let Err(err) = catalog::load_all(&[("lnd", &lnd), ("lnd", &lnd)]) else {
        panic!("lnd: catalog load accepted a duplicate entry");
    };
    assert!(err.to_string().contains("listed twice"), "{err}");
    // A broken entry anywhere fails the whole catalog, naming the entry.
    let Err(err) = load_changed("lnd", "id = \"lnd\"", "id = \"Bad_Id\"") else {
        panic!("lnd: catalog load accepted an invalid id");
    };
    assert!(err.to_string().starts_with("lnd: "), "{err}");
}

// ---------- the embedded catalog ----------

#[test]
fn embedded_catalog_loads_every_entry() {
    let cat = catalog::embedded().unwrap();
    assert_eq!(cat.len(), entry_files().len());
    assert!(!cat.is_empty());
    for (stem, _) in entry_files() {
        let e = cat
            .get(&stem)
            .unwrap_or_else(|| panic!("{stem} not embedded"));
        assert_eq!(e.id(), stem);
        assert!(!e.display_name().is_empty());
        assert!(!e.osv_packages().is_empty(), "{stem}");
    }
    // Sorted by id.
    let ids: Vec<&str> = cat.entries().map(|e| e.id()).collect();
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    assert_eq!(ids, sorted);
}

#[test]
fn embedded_file_list_is_exactly_the_catalog_folder() {
    // No missing entry, no extra one, same text, and the list itself is sorted.
    let on_disk = entry_files();
    let listed = catalog::embedded_files();
    let names: Vec<&str> = listed.iter().map(|(n, _)| *n).collect();
    let disk_names: Vec<&str> = on_disk.iter().map(|(n, _)| n.as_str()).collect();
    assert!(
        names == disk_names,
        "catalog_files.rs differs from catalog/"
    );
    for ((n, text), (_, disk)) in listed.iter().zip(&on_disk) {
        // A bool, so neither text is ever printed.
        assert!(text == disk, "{n}: the embedded text is stale");
    }
}

#[test]
fn entries_on_port_finds_entries_sorted_by_id() {
    let cat = catalog::embedded().unwrap();
    // The Lightning peer port: shared, reviewed, and sorted.
    let ids: Vec<&str> = cat.entries_on_port(9735).iter().map(|e| e.id()).collect();
    assert!(ids.len() >= 2, "{ids:?}");
    assert!(
        ids.contains(&"lnd") && ids.contains(&"core-lightning"),
        "{ids:?}"
    );
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    assert_eq!(ids, sorted);
    // One owner, and none.
    let relay: Vec<&str> = cat.entries_on_port(7777).iter().map(|e| e.id()).collect();
    assert_eq!(relay, ["strfry"]);
    assert!(cat.entries_on_port(1).is_empty());
    assert!(cat.entries_on_port(65535).is_empty());
}

/// The identity probe reply of each network-source entry that matches it (a gate that
/// reads no body gets the lab's gate reply, so Core Lightning's pin needs none here).
const IDENTITY_REPLIES: [(&str, &str); 5] = [
    ("bitcoin-core", "/Satoshi:32.1.0/"),
    ("core-lightning", ""),
    ("lnd", "SERVER_ACTIVE"),
    ("nutshell", "Nutshell/0.21.0"),
    ("strfry", "git+https://github.com/hoytech/strfry.git"),
];

/// The recording judge uses one fixed connection label and daemon id for its recorded daemon.
/// The scanner (C1) supplies the connection it used and the daemon id it observed.
const RECORDING_CONNECTION: &str = "fake-recording-connection";
const RECORDING_DAEMON: &str = "fake-recording-daemon";
const RECORDING_CONTAINER: &str = "c1";
const TEST_CONNECTION: &str = "fake-test-connection";
const TEST_DAEMON: &str = "fake-test-daemon";

/// A container key for tests that only need some container.
fn ck() -> EndpointKey {
    EndpointKey::for_container("docker", TEST_CONNECTION, &u(TEST_DAEMON), &u("c1")).unwrap()
}

/// The key of the one endpoint the tests observe.
fn ep() -> EndpointKey {
    EndpointKey::new(SocketAddr::from(([192, 0, 2, 10], 7777)), "host-a.test")
}

const STRFRY_SOFTWARE: &str = "git+https://github.com/hoytech/strfry.git";

fn strfry_document(software: &str, version: &str) -> Untrusted<String> {
    u(&serde_json::json!({ "software": software, "version": version }).to_string())
}

fn core_document(subversion: &str) -> Untrusted<String> {
    u(&serde_json::json!({ "result": { "subversion": subversion } }).to_string())
}

fn nutshell_document(version: &str) -> Untrusted<String> {
    u(&serde_json::json!({ "version": version }).to_string())
}

#[test]
fn round_29_one_request_entries_read_one_document() {
    let cat = catalog::embedded().unwrap_or_else(|_| panic!("case 0: catalog"));
    let key = ep();
    let fry = cat.get("strfry").expect("case 0: entry");
    let core = cat.get("bitcoin-core").expect("case 1: entry");
    let nut = cat.get("nutshell").expect("case 2: entry");
    let software_only = u(&serde_json::json!({ "software": STRFRY_SOFTWARE }).to_string());
    let (identity, version) = fry.identify_and_read_reply(&key, &apart(fry), &software_only);
    let proof = identity.read().expect("case 0: identity");
    assert!(
        version == Some(VersionMatch::Unreadable(Unreadable::MissingEvidence)),
        "case 0: version"
    );
    assert!(
        proof.read_version(&key, &u("1.1.2"))
            == VersionMatch::Unreadable(Unreadable::MissingEvidence),
        "case 0: detached version"
    );
    let (identity, version) =
        fry.identify_and_read_reply(&key, &apart(fry), &strfry_document("other-relay", "1.1.2"));
    assert!(matches!(identity, ReplyMatch::NoMatch), "case 1: identity");
    assert!(version.is_none(), "case 1: version");

    for (i, (entry, document, expected)) in [
        (fry, strfry_document(STRFRY_SOFTWARE, "1.1.2"), "1.1.2"),
        (core, core_document("/Satoshi:32.1.0/"), "32.1"),
        (nut, nutshell_document("Nutshell/0.21.0"), "0.21.0"),
    ]
    .into_iter()
    .enumerate()
    {
        let (identity, version) = entry.identify_and_read_reply(&key, &apart(entry), &document);
        let proof = identity
            .read()
            .unwrap_or_else(|| panic!("case {i}: identity"));
        assert!(
            version.as_ref().and_then(VersionMatch::read) == Some(expected),
            "case {i}: version"
        );
        assert!(
            proof.read_version(&key, &u(expected))
                == VersionMatch::Unreadable(Unreadable::MissingEvidence),
            "case {i}: detached version"
        );
    }
    for (i, (slug, field)) in [
        ("strfry", STRFRY_SOFTWARE),
        ("bitcoin-core", "/Satoshi:1.2.0/"),
        ("bitcoin-core", "/Satoshi:32.1.0/"),
        ("nutshell", "Nutshell/0.21.0"),
    ]
    .into_iter()
    .enumerate()
    {
        let entry = cat.get(slug).unwrap_or_else(|| panic!("case {i}: entry"));
        assert!(
            matches!(
                entry.identify_endpoint(&key, &[u(field)]),
                ReplyMatch::Unreadable(Unreadable::MissingEvidence)
            ),
            "case {i}: detached identity"
        );
    }

    let lnd = cat.get("lnd").expect("case 3: entry");
    for (i, (entry, document)) in [
        (fry, u(&serde_json::json!({
            "software": STRFRY_SOFTWARE, "version": "1.1.2", "padding": "x".repeat(64 * 1024)
        }).to_string())),
        (fry, u(&format!(
            r#"{{"software":"{STRFRY_SOFTWARE}","version":"1.1.2","padding":{}0{}}}"#,
            "[".repeat(32), "]".repeat(32)
        ))),
        (fry, u(&format!(
            r#"{{"software":"{STRFRY_SOFTWARE}","version":"1.1.2","padding":{}0{},"padding":0}}"#,
            "[".repeat(32), "]".repeat(32)
        ))),
        (fry, u(r#"{"software":"other-relay","version":"1.1.2""#)),
        (lnd, u(r#"{"state":"SERVER_ACTIVE","version":"0.21.6-beta"}"#)),
        (core, u(r#"{"subversion":"/Satoshi:32.1.0/"}"#)),
        (core, u(r#"{"result":[{"subversion":"/Satoshi:32.1.0/"}]}"#)),
        (nut, u(r#"{"version":21}"#)),
    ]
    .into_iter()
    .enumerate()
    {
        let (identity, version) = entry.identify_and_read_reply(&key, &apart(entry), &document);
        assert!(
            matches!(identity, ReplyMatch::Unreadable(Unreadable::MissingEvidence)),
            "case {i}: document identity"
        );
        assert!(version.is_none(), "case {i}: document version");
    }
}

#[test]
fn round_30_repeated_members_are_not_evidence() {
    let cat = catalog::embedded().unwrap_or_else(|_| panic!("case 0: catalog"));
    let fry = cat.get("strfry").expect("case 0: entry");
    let key = ep();
    for (i, members) in [
        r#""version":"0.9.0","version":"1.1.2""#,
        r#""version":"0.9.0","vers\u0069on":"1.1.2""#,
        r#""version":"1.1.2","unrelated":[{"name":"fake-a","name":"fake-b"}]"#,
    ]
    .into_iter()
    .enumerate()
    {
        let document = u(&format!(r#"{{"software":"{STRFRY_SOFTWARE}",{members}}}"#));
        let (identity, version) = fry.identify_and_read_reply(&key, &apart(fry), &document);
        assert!(
            matches!(
                identity,
                ReplyMatch::Unreadable(Unreadable::MissingEvidence)
            ),
            "case {i}: identity"
        );
        assert!(version.is_none(), "case {i}: version");
    }

    let rec = recordings(&read("fixtures/lab-recorded/manifest.toml"));
    let n = rec
        .iter()
        .position(|recording| recording.id == "strfry")
        .expect("case 3: recording");
    let Err(e) = check_recordings_with_documents(&entries(), &rec, |file| {
        let document = recorded_document_at(&root(), file)?;
        Ok(if file == "strfry/nip11.json" {
            document.replacen('{', r#"{"version":"0.9.0","#, 1)
        } else {
            document
        })
    }) else {
        panic!("case 3: recording judge");
    };
    assert!(
        e == format!(
            "strfry: recording {n}: version.call.field has no string value in the recorded reply"
        ),
        "case 3: recording error"
    );
    assert!(
        !e.contains("0.9.0") && !e.contains(&rec[n].version),
        "case 3: recording error contents"
    );
}

#[test]
fn round_31_failed_rpc_replies_are_not_evidence() {
    let cat = catalog::embedded().unwrap_or_else(|_| panic!("case 0: catalog"));
    let core = cat.get("bitcoin-core").expect("case 0: entry");
    let key = ep();
    let file = "bitcoind/getnetworkinfo.json";
    let document =
        recorded_document_at(&root(), file).unwrap_or_else(|_| panic!("case 0: recording"));
    let original =
        parse_json(&document, "bitcoin-core").unwrap_or_else(|_| panic!("case 0: document"));

    let (identity, version) = core.identify_and_read_reply(&key, &apart(core), &u(&document));
    assert!(identity.is_read(), "case 4: identity");
    assert!(
        version.as_ref().and_then(VersionMatch::read) == Some("32.1"),
        "case 4: version"
    );

    let cases = [
        (
            "error",
            serde_json::json!({"code": -1, "message": "failed"}),
        ),
        ("error", serde_json::json!("failed")),
        ("result", serde_json::Value::Null),
        ("result", serde_json::json!([original["result"]])),
    ]
    .map(|(field, value)| {
        let mut copy = original.clone();
        copy[field] = value;
        copy.to_string()
    });
    for (i, copy) in cases.iter().enumerate() {
        let (identity, version) = core.identify_and_read_reply(&key, &apart(core), &u(copy));
        assert!(
            matches!(
                identity,
                ReplyMatch::Unreadable(Unreadable::MissingEvidence)
            ),
            "case {i}: identity"
        );
        assert!(version.is_none(), "case {i}: version");
    }

    let rec = recordings(&read("fixtures/lab-recorded/manifest.toml"));
    let n = rec
        .iter()
        .position(|recording| recording.id == "bitcoin-core")
        .expect("case 0: recording index");
    let Err(e) = check_recordings_with_documents(&entries(), &rec, |name| {
        if name == file {
            Ok(cases[0].clone())
        } else {
            recorded_document_at(&root(), name)
        }
    }) else {
        panic!("case 0: recording judge");
    };
    assert!(
        e == format!(
            "recording {n} (bitcoin-core): the recorded probe reply does not identify the entry"
        ),
        "case 0: recording error"
    );
    assert!(
        !e.contains("failed") && !e.contains("32.1"),
        "case 0: recording error contents"
    );
}

#[test]
fn round_30_one_request_entries_refuse_a_probe_on_another_request() {
    let text = replaced(
        &text_of("strfry"),
        "[version]",
        r#"[[recognize.probes]]
kind = "nip11"
method = "GET"
path = "/"
port = 7777
field = "software"
match = '^fake-relay$'

[version]"#,
    );
    let Err(e) = catalog::load("strfry", &text) else {
        panic!("case 0: catalog load");
    };
    assert!(
        e.message() == "recognize.probes[1] must use the same request as version.call",
        "case 0: catalog error"
    );
}

#[test]
fn endpoint_keys_keep_ipv6_zone_ids_exact() {
    let peer = "[2001:db8::1]:7777"
        .parse::<SocketAddr>()
        .expect("case 0: peer");
    let key = |authority| EndpointKey::new(peer, authority);
    assert!(
        key("2001:db8::1%labA") != key("2001:db8::1%laba"),
        "case 0: authority"
    );
    assert!(
        key("[2001:db8::1%labA]") != key("[2001:db8::1%laba]"),
        "case 1: authority"
    );
    assert!(
        key("[2001:0DB8:0::1%labA]") == key("2001:db8::1%labA"),
        "case 2: authority"
    );
    assert!(key("Relay.TEST") == key("relay.test"), "case 3: authority");
    assert!(
        key("::FFFF:192.0.2.10") == key("::ffff:192.0.2.10"),
        "case 4: authority"
    );
    assert!(
        key("::ffff:192.0.2.10") != key("192.0.2.10"),
        "case 5: authority"
    );

    let expanded = "[2001:0db8:0::1]:7777".parse().expect("case 6: peer");
    assert!(
        key("relay.test") == EndpointKey::new(expanded, "relay.test"),
        "case 6: peer"
    );
    let ip = "2001:db8::1".parse().expect("case 7: peer");
    let scoped = |scope| {
        EndpointKey::new(
            SocketAddr::from(SocketAddrV6::new(ip, 7777, 0, scope)),
            "relay.test",
        )
    };
    assert!(scoped(1) != scoped(2), "case 7: peer scope");
    assert!(
        scoped(0) == key("relay.test") && scoped(0) != scoped(1),
        "case 8: peer scope"
    );
}

/// The proof of identity for an entry, from its probe reply and the lab's gate replies;
/// panics when it is not `Read`.
fn identified<'e>(e: &'e Entry, reply: &str) -> Identified<'e> {
    match e.identify_endpoint(&ep(), &probe_replies(e, reply)) {
        ReplyMatch::Read(i) => i,
        other => panic!("{}: not identified: {other:?}", e.id()),
    }
}

#[test]
fn identity_comes_before_the_version() {
    // Codex catalog r2 HIGH 1: a version is read only from an identified product.
    let cat = catalog::embedded().unwrap();
    let fry = cat.get("strfry").unwrap();
    assert!(
        matches!(
            fry.identify_and_read_reply(
                &ep(),
                &apart(fry),
                &strfry_document("other-relay", "1.1.2")
            )
            .0,
            ReplyMatch::NoMatch
        ),
        "case 0: identity"
    );
    let (identity, read) = fry.identify_and_read_reply(
        &ep(),
        &apart(fry),
        &strfry_document(STRFRY_SOFTWARE, "1.1.2"),
    );
    let id = identity.read().expect("case 0: identity");
    assert!(
        read.as_ref().and_then(VersionMatch::read) == Some("1.1.2"),
        "case 0: version read"
    );
    assert_eq!(id.entry().id(), "strfry");
    assert_eq!(id.by(), IdentifiedBy::Probes);
    // The wrong number of replies, or none, is missing evidence.
    let lnd = cat.get("lnd").unwrap();
    let extra_replies = [u(TLS_PIN_MARKER), u("SERVER_ACTIVE"), u("SERVER_ACTIVE")];
    for (i, replies) in [&[][..], &extra_replies[..]].into_iter().enumerate() {
        assert!(
            matches!(
                lnd.identify_endpoint(&ep(), replies),
                ReplyMatch::Unreadable(Unreadable::MissingEvidence)
            ),
            "case {i}: probe count"
        );
    }

    // Bitcoin Core: the identity probe refuses Knots and anything partial.
    let core = cat.get("bitcoin-core").unwrap();
    let (identity, version) =
        core.identify_and_read_reply(&ep(), &apart(core), &core_document("/Satoshi:32.1.0/"));
    assert!(identity.is_read(), "case 0: identity");
    assert!(
        version.as_ref().and_then(VersionMatch::read) == Some("32.1"),
        "case 0: version"
    );
    for (n, raw) in [
        "/Satoshi:28.1.0/Knots:20250305/",
        "x/Satoshi:32.1.0/",
        "/Satoshi:32.1.0/ ",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            matches!(
                core.identify_and_read_reply(&ep(), &apart(core), &core_document(raw))
                    .0,
                ReplyMatch::NoMatch
            ),
            "bitcoin-core: reply {n} was identified"
        );
    }

    // Evidence kind: the version source says which evidence it can use.
    let by_probe = identified(lnd, "SERVER_ACTIVE");
    assert!(
        by_probe.read_version(&ep(), &u("0.21.6-beta")).read() == Some("0.21.6-beta"),
        "case 0: version"
    );
    let by_image = match lnd.identify_image(&ck(), &u("lightninglabs/lnd:v0.21.6-beta")) {
        ReplyMatch::Read(i) => i,
        other => panic!("{other:?}"),
    };
    assert_eq!(by_image.by(), IdentifiedBy::Image);
    assert!(
        by_image.read_version(&ck(), &u("0.21.6-beta"))
            == VersionMatch::Unreadable(Unreadable::MissingEvidence),
        "case 1: version"
    );
    // Core Lightning's version is read over pinned clnrest: its image names the product,
    // but only the pinned endpoint's proof reads the version.
    let cln = cat.get("core-lightning").unwrap();
    let cln_image = match cln.identify_image(&ck(), &u("elementsproject/lightningd:v26.06.9")) {
        ReplyMatch::Read(i) => i,
        other => panic!("{other:?}"),
    };
    assert!(
        cln_image.read_version(&ck(), &u("v26.06.9"))
            == VersionMatch::Unreadable(Unreadable::MissingEvidence),
        "case 2: version"
    );
    assert!(
        identified(cln, "")
            .read_version(&ep(), &u("v26.06.9"))
            .read()
            == Some("26.06.9"),
        "case 3: version"
    );
    assert!(matches!(
        cln.identify_endpoint(&ep(), &[]),
        ReplyMatch::Unreadable(Unreadable::MissingEvidence)
    ));

    // identify_image.
    let tapd = cat.get("tapd").unwrap();
    // An entry with no images cannot be identified by image: cannot tell, not "no".
    assert!(matches!(
        tapd.identify_image(&ck(), &u("docker.io/lightninglabs/tapd")),
        ReplyMatch::Unreadable(Unreadable::MissingEvidence)
    ));
    assert!(matches!(
        cat.get("alby-hub")
            .unwrap()
            .identify_image(&ck(), &u("getalby/hub:v1.19.0")),
        ReplyMatch::Unreadable(Unreadable::MissingEvidence)
    ));
    assert!(matches!(
        lnd.identify_image(&ck(), &u("docker.io/evil/lnd")),
        ReplyMatch::NoMatch
    ));
    assert!(matches!(
        lnd.identify_image(&ck(), &u("lnd\u{1b}[31m")),
        ReplyMatch::Unreadable(Unreadable::BadToken)
    ));
    assert!(matches!(
        lnd.identify_image(&ck(), &u(&"a".repeat(MAX_REPLY + 1))),
        ReplyMatch::Unreadable(Unreadable::TooLong)
    ));
    assert!(matches!(
        lnd.identify_image(&ck(), &u("lnd\u{e9}")),
        ReplyMatch::Unreadable(Unreadable::NonAscii)
    ));
    assert_eq!(
        format!("{by_probe:?}"),
        "Identified { entry: \"lnd\", by: Probes }"
    );

    // The Pattern-level reply cap: 256 bytes are read, 257 are Unreadable (version
    // unknown), never NoMatch, whatever the pattern says.
    let pat = Pattern::new(r"^(?P<version>\d+)$").unwrap();
    assert_eq!(
        pat.version(&u(&"7".repeat(MAX_REPLY + 1))),
        ReplyMatch::Unreadable(Unreadable::TooLong)
    );
    assert_eq!(
        pat.matches(&u(&"7".repeat(MAX_REPLY + 1))),
        ReplyMatch::Unreadable(Unreadable::TooLong)
    );
    assert_eq!(
        pat.matches(&u(&"7".repeat(MAX_REPLY))),
        ReplyMatch::Read(())
    );
    // A matching reply whose token is too long (256 digits) is a bad token, not a no-match.
    assert_eq!(
        pat.version(&u(&"7".repeat(MAX_REPLY))),
        ReplyMatch::Unreadable(Unreadable::BadToken)
    );
    // An alternation cannot match part of a reply (the \A(?:...)\z wrapper).
    let alt = Pattern::new(r"^nomatch|(?P<version>\d+)\.0$").unwrap();
    assert_eq!(alt.version(&u("junk 9.0")), ReplyMatch::NoMatch);
    assert_eq!(alt.version(&u("9.0")), ReplyMatch::Read("9"));
    // Even a pattern that accepts any text gives out only a clean token.
    let any = Pattern::new(r"^(?P<version>.+)$").unwrap();
    assert_eq!(
        any.version(&u("1.2.3-rc.1+build~5")),
        ReplyMatch::Read("1.2.3-rc.1+build~5")
    );
    for (n, bad) in [
        "1 2",
        "1\n2",
        "<b>1</b>",
        "1;2",
        "../x",
        "١.٢",
        "é",
        "\u{1b}[31m",
        "--rpc-file",
        "..",
        "-1",
        ".1",
        "+1",
        "~1",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            !any.version(&u(bad)).is_read(),
            "a bad token ({n}) was read"
        );
    }
    assert_eq!(
        any.version(&u(&"1".repeat(64))).read().map(str::len),
        Some(64)
    );
    assert_eq!(
        any.version(&u(&"1".repeat(65))),
        ReplyMatch::Unreadable(Unreadable::BadToken)
    );
    // `\d` is ASCII in a catalog pattern: non-ASCII digits are Unreadable.
    let digits = Pattern::new(r"^(?P<version>\d+)$").unwrap();
    assert_eq!(
        digits.matches(&u("١٢٣")),
        ReplyMatch::Unreadable(Unreadable::NonAscii)
    );
}

#[test]
fn an_identified_product_with_an_unreadable_version_is_kept() {
    // Codex catalog r2 HIGH 3: an identified product whose version cannot be read
    // is version unknown with the product kept: the type has no `NoMatch` for a
    // version. (The inventory-level check, product kept and version Unknown,
    // belongs to the scanner PR, which has no code yet.)
    let cat = catalog::embedded().unwrap();
    let lnd = cat.get("lnd").unwrap();
    let id = identified(lnd, "SERVER_ACTIVE");
    for (i, raw) in ["", "garbage", "0.21.6"].into_iter().enumerate() {
        assert!(
            id.read_version(&ep(), &u(raw)) == VersionMatch::Unreadable(Unreadable::NotAVersion),
            "case {i}: version"
        );
    }
    assert!(
        id.read_version(&ep(), &u(&"1".repeat(MAX_REPLY + 1)))
            == VersionMatch::Unreadable(Unreadable::TooLong),
        "case 3: version"
    );
    assert!(
        id.read_version(&ep(), &u("١.٢.٣-beta")) == VersionMatch::Unreadable(Unreadable::NonAscii),
        "case 4: version"
    );
    // A release candidate is identified by Bitcoin Core's probe, and its version is unread.
    let core = cat.get("bitcoin-core").unwrap();
    let (identity, version) =
        core.identify_and_read_reply(&ep(), &apart(core), &core_document("/Satoshi:0.21.0rc1/"));
    assert!(identity.is_read(), "case 0: identity");
    assert!(
        version == Some(VersionMatch::Unreadable(Unreadable::NotAVersion)),
        "case 0: version"
    );
    // Every network-source entry refuses an overlong field at the first stage that reads it.
    let mut seen = Vec::new();
    for e in cat.entries() {
        if !matches!(
            e.version_call().source(),
            catalog::Source::Rpc
                | catalog::Source::Grpc
                | catalog::Source::Http
                | catalog::Source::Nip11
        ) {
            continue;
        }
        let (_, reply) = IDENTITY_REPLIES
            .iter()
            .find(|(i, _)| *i == e.id())
            .unwrap_or_else(|| panic!("{}: add its identity reply to IDENTITY_REPLIES", e.id()));
        let long = format!("{}{}", "1".repeat(MAX_REPLY), ".0.0");
        let key = ep();
        let (identity, version) = match e.id() {
            "bitcoin-core" => e.identify_and_read_reply(&key, &apart(e), &core_document(&long)),
            "nutshell" => e.identify_and_read_reply(&key, &apart(e), &nutshell_document(&long)),
            "strfry" => e.identify_and_read_reply(&key, &apart(e), &strfry_document(reply, &long)),
            _ => {
                let proof = identified(e, reply);
                let version = proof.read_version(&key, &u(&long));
                (ReplyMatch::Read(proof), Some(version))
            }
        };
        if matches!(e.id(), "bitcoin-core" | "nutshell") {
            assert!(
                matches!(identity, ReplyMatch::Unreadable(Unreadable::TooLong)),
                "{}: identity",
                e.id()
            );
            assert!(version.is_none(), "{}: version", e.id());
        } else {
            assert!(identity.is_read(), "{}: identity", e.id());
            assert!(
                version == Some(VersionMatch::Unreadable(Unreadable::TooLong)),
                "{}: version",
                e.id()
            );
        }
        seen.push(e.id());
    }
    assert_eq!(seen.len(), IDENTITY_REPLIES.len(), "{seen:?}");
}

#[test]
fn a_network_source_needs_an_identity_probe() {
    // Codex catalog r2 HIGH 1: no identity check on the endpoint, no network source.
    let lnd = text_of("lnd");
    let rest = "[[recognize.probes]]\nkind = \"tls-pin\"\nport = 8080\n\n[[recognize.probes]]\nkind = \"http\"\nmethod = \"GET\"\npath = \"/v1/state\"\nport = 8080\nfield = \"state\"\nmatch = '^(?:NON_EXISTING|LOCKED|UNLOCKED|RPC_ACTIVE|SERVER_ACTIVE|WAITING_TO_START)$'\n\n";
    refused(
        "lnd",
        &replaced(&lnd, rest, ""),
        "version: a network source needs a recognize.probes item",
    );
    // A version alternative is held to the same rule on its own endpoint: with neither
    // the gRPC state probe nor the pin on 10009 it is refused. The pin alone is its
    // identity there, as on Core Lightning's REST port.
    let grpc = "[[recognize.probes]]\nkind = \"grpc\"\nmethod = \"lnrpc.State/GetState\"\nport = 10009\nfield = \"state\"\nmatch = '^(?:NON_EXISTING|LOCKED|UNLOCKED|RPC_ACTIVE|SERVER_ACTIVE|WAITING_TO_START)$'\n\n";
    let pin = "[[recognize.probes]]\nkind = \"tls-pin\"\nport = 10009\n\n";
    validate("lnd", &replaced(&lnd, grpc, "")).unwrap();
    refused(
        "lnd",
        &replaced(&lnd, &format!("{grpc}{pin}"), ""),
        "version.alternatives[0]: a network source needs a recognize.probes item on version.alternatives[0].endpoint_port",
    );
    // A probe on another port is not the identity of this endpoint.
    let nutshell = text_of("nutshell");
    let moved = replaced(
        &nutshell,
        "[[recognize.probes]]\nkind = \"http\"",
        "[[recognize.ports]]\nport = 9999\nproto = \"tcp\"\nwhat = \"other\"\nexposure = \"lan\"\n\n[[recognize.probes]]\nkind = \"http\"",
    );
    let moved = replaced(
        &moved,
        "path = \"/v1/info\"\nport = 3338\nfield",
        "path = \"/v1/info\"\nport = 9999\nfield",
    );
    refused(
        "nutshell",
        &moved,
        "a network source needs a recognize.probes item",
    );
}

#[test]
fn version_call_exposes_what_the_scanner_needs() {
    let cat = catalog::embedded().unwrap();
    let lnd = cat.get("lnd").unwrap();
    let v = lnd.version_call();
    assert_eq!(v.source(), catalog::Source::Http);
    assert!(
        v.endpoint_port() == Some(8080),
        "lnd: version.call.port differs"
    );
    assert!(
        v.call().field() == "version",
        "lnd: version.call.field differs"
    );
    assert!(
        v.call().call().map(catalog::Call::kind)
            == Some(&catalog::CallKind::Http {
                method: catalog::HttpMethod::Get,
                path: "/v2/versioner/version".into(),
                accept: None
            }),
        "lnd: version.call kind or method differs"
    );
    assert!(
        v.tls().unwrap().server_name == "localhost",
        "lnd: version.tls.server_name differs"
    );
    assert_eq!(lnd.scheme(), catalog::Scheme::SemverBeta);
    assert!(lnd.display_name() == "LND", "lnd: display name differs");
    let fry = cat.get("strfry").unwrap().version_call();
    assert!(
        fry.call().call().map(catalog::Call::kind)
            == Some(&catalog::CallKind::Http {
                method: catalog::HttpMethod::Get,
                path: "/".into(),
                accept: Some("application/nostr+json".into())
            }),
        "strfry: version.call kind, path or accept differs"
    );
}

#[test]
fn scheme_names_for_channel_and_pypi_products() {
    let lnd = text_of("lnd");
    let lit = text_of("lightning-terminal");
    let nutshell = text_of("nutshell");

    let lnd_entry = catalog::load("lnd", &lnd).unwrap();
    assert_eq!(lnd_entry.scheme(), catalog::Scheme::SemverBeta);
    assert_eq!(lnd_entry.channel(), Some("beta"));

    let lit_entry = catalog::load("lightning-terminal", &lit).unwrap();
    assert_eq!(lit_entry.scheme(), catalog::Scheme::SemverBeta);
    assert_eq!(lit_entry.channel(), Some("alpha"));

    let nutshell_entry = catalog::load("nutshell", &nutshell).unwrap();
    assert_eq!(nutshell_entry.scheme(), catalog::Scheme::Pep440);

    refused(
        "nutshell",
        &replaced(&nutshell, "scheme = \"pep440\"", "scheme = \"pep-440\""),
        "version.scheme",
    );
    refused(
        "lnd",
        &replaced(&lnd, "channel = \"beta\"\n", ""),
        "version.channel",
    );
    refused(
        "lnd",
        &replaced(&lnd, "channel = \"beta\"", "channel = \"gamma\""),
        "version.channel",
    );
    refused(
        "nutshell",
        &replaced(
            &nutshell,
            "scheme = \"pep440\"",
            "scheme = \"pep440\"\nchannel = \"beta\"",
        ),
        "version.channel",
    );
}

/// A minimal valid entry that lists the Lightning peer port, for the per-port cap.
fn synthetic(id: &str) -> String {
    format!(
        r#"format = 1
id = "{id}"
name = "Synthetic {id}"
kind = "service"
aliases = []
summary = "A made-up product for a test."
money = false
licence = "MIT"

[upstream]
repo = "https://github.com/o/{id}"

[recognize]
images = ["docker.io/o/{id}"]
binaries = []
units = []

[[recognize.ports]]
port = 9735
proto = "tcp"
what = "peer"
exposure = "lan"

[version]
source = "image-label"
credential = "none"
regex = '^(?P<version>2\.\d+\.\d+)$'
scheme = "semver"

[version.call]
field = "version"

[[version.examples]]
raw = "2.1.0"
version = "2.1.0"
source = "https://github.com/o/{id}"

[advisories]
osv_packages = ["GIT https://github.com/o/{id}"]
ghsa = false
feeds = []
blind_spot = "None."

[signing]
level = "unknown"

[review]
last_reviewed = 2026-11-17
sources = ["https://github.com/o/{id}"]
todo = ["binaries: none", "units: none"]
"#
    )
}

#[test]
fn a_port_in_too_many_entries_is_refused() {
    // The cap equals the fact model's MAX_CANDIDATES.
    assert_eq!(
        catalog::CATALOG_MAX_PRODUCTS_PER_PORT,
        gd_core::MAX_CANDIDATES
    );
    let build = |n: usize| -> Result<Catalog, catalog::CatalogError> {
        let texts: Vec<(String, String)> = (0..n)
            .map(|i| {
                let id = format!("svc-{i}");
                let text = synthetic(&id);
                (id, text)
            })
            .collect();
        catalog::load_all(&pairs(&texts))
    };
    build(gd_core::MAX_CANDIDATES).unwrap();
    let Err(err) = build(gd_core::MAX_CANDIDATES + 1) else {
        panic!("catalog load accepted too many entries on a port");
    };
    assert!(
        err.to_string().contains("CATALOG_MAX_PRODUCTS_PER_PORT"),
        "{err}"
    );
}

/// A reply, as the scanner would hold it: outside text.
fn u(s: &str) -> Untrusted<String> {
    Untrusted::new(s.to_string())
}

#[test]
fn hardening_cases_are_refused() {
    let core = text_of("bitcoin-core");
    let fry = text_of("strfry");
    let lnd = text_of("lnd");
    let site = "website = \"https://bitcoincore.org/\"";
    let feed = "release_feed = \"https://github.com/bitcoin/bitcoin/releases.atom\"";
    let c = |from: &str, to: &str, want: &str| {
        refused("bitcoin-core", &replaced(&core, from, to), want);
    };

    // URLs: a trailing dot or empty label, and any % encoding.
    for bad in [
        "https://bitcoincore.org./",
        "https://bitcoincore.org../",
        "https://bitcoin..core.org/",
        "https://.bitcoincore.org/",
    ] {
        c(site, &format!("website = \"{bad}\""), "empty label");
    }
    c(
        "repo = \"https://github.com/bitcoin/bitcoin\"",
        "repo = \"https://github.com./bitcoin/bitcoin\"",
        "empty label",
    );
    c(
        feed,
        "release_feed = \"https://github.com/bitcoin/bitcoin/%2e%2e/other/releases.atom\"",
        "% encoding",
    );
    c(
        feed,
        "release_feed = \"https://github.com/bitcoin/bitcoin/releases%2eatom\"",
        "% encoding",
    );
    c(
        site,
        "website = \"https://bitcoincore.org/%2e%2e/\"",
        "% encoding",
    );
    c(
        "source = \"fixtures/lab-recorded/manifest.toml\"",
        "source = \"https://github.com/bitcoin/bitcoin/%2e%2e/x\"",
        "% encoding",
    );

    // Wildcard images need a whole registry/namespace/repo prefix.
    let images = "images = [\"docker.io/bitcoin/bitcoin\"]";
    for bad in [
        "docker.io/*",
        "docker.io/bitcoin/*",
        "docker.io/library*",
        "docker.io/bitcoin*",
        "*",
        "ghcr.io/*",
    ] {
        c(images, &format!("images = [\"{bad}\"]"), "image");
    }
    // A wildcard in the middle of a repo name is refused too (round 2: only after a
    // whole repo name and one of `-`, `_`, `.`).
    c(
        images,
        "images = [\"docker.io/bitcoin/bit*\"]",
        "image wildcard",
    );

    // A (port, proto) twice in one entry; the same port on another protocol is fine.
    let ports = "[[recognize.ports]]\nport = 7777\nproto = \"PROTO\"\nwhat = \"again\"\nexposure = \"lan\"\n\n[version]\n";
    refused(
        "strfry",
        &replaced(&fry, "[version]\n", &ports.replace("PROTO", "tcp")),
        "list the same port",
    );
    validate(
        "strfry",
        &replaced(&fry, "[version]\n", &ports.replace("PROTO", "udp")),
    )
    .unwrap();

    // Depth: deeply nested TOML is refused, not walked.
    let deep = format!("a = {}1{}\n", "[".repeat(40), "]".repeat(40));
    let Err(err) = catalog::scan_secret_shapes(&deep) else {
        panic!("secret scan accepted deeply nested TOML");
    };
    let err = err.to_string();
    assert!(err.contains("deeper"), "{err}");
    assert!(catalog::scan_secret_shapes("a = [[[1]]]\n").is_ok());

    // platform_map.note is one plain line like every other note.
    let map = |note: &str| {
        format!(
            "[[platform_map]]\nplatform = \"umbrelos\"\napp_id = \"lnd\"\nversion_rule = \"same\"\nnote = \"{note}\"\n\n[review]\n"
        )
    };
    refused(
        "lnd",
        &replaced(&lnd, "[review]\n", &map("a\\nb")),
        "platform_map.note",
    );
    // the secret scan runs first, so an escaped control byte is refused as a credential-shaped line before field validation
    let escaped = replaced(&lnd, "[review]\n", &map("a\\u001bb"));
    assert!(
        validate("lnd", &escaped).is_err_and(
            |e| e.starts_with("lnd: ") && e.contains("has a secret shape: control byte")
        ),
        "wrong refusal (wanted a secret-shape refusal at the mutated line)"
    );
    validate("lnd", &replaced(&lnd, "[review]\n", &map("a plain note"))).unwrap();

    // No fallback to the web's root certificates.
    refused(
        "lnd",
        &replaced(
            &lnd,
            "cert_source = \"node-tls-cert\"",
            "cert_source = \"system-roots\"",
        ),
        "cert_source must be one of",
    );
}

// ---------- round 2: no echo, sweep, wildcards, hosts, advisories, display text ----------

/// The loader's error for an entry text, as the whole message a user would see.
fn load_error(stem: &str, text: &str) -> String {
    let Err(e) = catalog::load(stem, text) else {
        panic!("catalog load accepted an invalid entry");
    };
    e.to_string()
}

#[test]
fn errors_name_the_field_and_never_echo_values() {
    let lnd = text_of("lnd");
    let feed = "release_feed = \"https://github.com/lightningnetwork/lnd/releases.atom\"";
    // A URL with user info: refused, and neither the user nor the token is in the message.
    let e = load_error(
        "lnd",
        &replaced(
            &lnd,
            feed,
            "release_feed = \"https://alice:t0kenvalue\u{40}github.com/lightningnetwork/lnd/releases.atom\"",
        ),
    );
    assert!(
        !e.contains("t0kenvalue") && !e.contains("alice"),
        "URL user info leaked"
    );
    assert!(
        e.contains("upstream.release_feed"),
        "wrong refusal for URL user info"
    );
    // An example's raw text holding an xprv-shaped value: caught by the scan first,
    // naming only the field path.
    let xprv = format!("xprv{}", "Abcdefghjkmnpqrstuvwx");
    let e = load_error(
        "lnd",
        &replaced(&lnd, "raw = \"0.21.6-beta\"", &format!("raw = \"{xprv}\"")),
    );
    assert!(
        !e.contains(&xprv) && !e.contains("Abcdefghjkm"),
        "a key-shaped value leaked"
    );
    assert!(
        e.contains("version.examples[0].raw"),
        "wrong refusal for a key-shaped value"
    );
    // A raw that is not secret-shaped but does not read: no raw text either.
    let e = load_error(
        "lnd",
        &replaced(&lnd, "raw = \"0.21.6-beta\"", "raw = \"zq-9.9.9-beta\""),
    );
    assert!(!e.contains("zq-9.9.9"), "a reply leaked");
    assert!(
        e.contains("version.examples[0].raw"),
        "wrong refusal for an unreadable reply"
    );
    // A bad pattern: its text is not in the message.
    let e = load_error(
        "lnd",
        &replaced(
            &lnd,
            "regex = '^(?P<version>\\d+\\.\\d+\\.\\d+-beta(?:\\.rc\\d+)?)$'",
            "regex = '(?P<version>toppatterntext)'",
        ),
    );
    assert!(!e.contains("toppatterntext"), "a pattern leaked");
    // Invalid TOML around a secret: toml's own message would quote the text.
    let e = load_error("lnd", &format!("name = \"{xprv}\" oops\n"));
    assert!(
        !e.contains(&xprv),
        "malformed TOML leaked a key-shaped value"
    );
    let Err(e) = catalog::scan_secret_shapes(&format!("name = \"{xprv}\" oops\n")) else {
        panic!("secret scan accepted a key-shaped value");
    };
    let e = e.to_string();
    assert!(
        !e.contains(&xprv),
        "the secret scan leaked a key-shaped value"
    );
    // A quoted key cannot imitate the fingerprint path to borrow its 40-hex exemption.
    let fp = "0123456789abcdef0123456789abcdef01234567";
    let sneaky = format!("[signing]\n\"keys[0].fingerprint\" = \"{fp}\"\n");
    assert!(catalog::scan_secret_shapes(&sneaky).is_err());
    // The same value in a real fingerprint is fine.
    let real =
        format!("[[signing.keys]]\nwho = \"x\"\nfingerprint = \"{fp}\"\nchecked = 2026-11-17\n");
    assert!(catalog::scan_secret_shapes(&real).is_ok());
}

#[test]
fn plain_version_sweep_refuses_wide_regexes() {
    let tapd = text_of("tapd");
    let rx = "regex = '^(?P<version>0\\.\\d+\\.\\d+)$'";
    let ex = "raw = \"0.5.1\"\nversion = \"0.5.1\"";
    let with = |regex: &str, raw: &str| {
        let t = replaced(&tapd, rx, &format!("regex = '{regex}'"));
        replaced(&t, ex, &format!("raw = \"{raw}\"\nversion = \"{raw}\""))
    };
    // Minor 2 is left out and the minor class skips it: the old sweep missed this.
    refused(
        "tapd",
        &with("^(?P<version>\\d+\\.[013-9]\\.\\d+)$", "0.5.1"),
        "more than one major",
    );
    // Two-part, three-part and four-part plain forms.
    refused(
        "tapd",
        &with("^(?P<version>\\d+\\.\\d+)$", "0.5"),
        "more than one major",
    );
    refused(
        "tapd",
        &with("^(?P<version>\\d+\\.\\d+\\.\\d+\\.\\d+)$", "192.0.2.1"),
        "more than one major",
    );
    refused(
        "tapd",
        &with("^(?P<version>[1-9]\\d*\\.\\d+\\.\\d+)$", "5.1.1"),
        "more than one major",
    );
    // Codex catalog r2 HIGH 5: a wide regex that reads a first major the sweep once
    // missed, a major in the sample range, a one-major regex that is not pinned as
    // written, and a regex whose parts hide a second major.
    refused(
        "tapd",
        &with("^(?P<version>(?:0|41|42)\\.\\d+\\.\\d+)$", "0.5.1"),
        "more than one major",
    );
    refused(
        "tapd",
        &with("^(?P<version>(?:0|777)\\.\\d+\\.\\d+)$", "0.5.1"),
        "more than one major",
    );
    refused(
        "tapd",
        &with("^(?P<version>(?:0)\\.\\d+\\.\\d+)$", "0.5.1"),
        "must pin that major",
    );
    refused(
        "tapd",
        &with("^(?P<version>0\\.\\d+\\.\\d+)?(?:5\\.\\d+)?$", "0.5.1"),
        "major",
    );
    // Opus r3 LOW 1: minors and patches past 12 are sampled too.
    refused(
        "tapd",
        &with("^(?P<version>\\d+\\.[1-9]\\d\\.\\d+)$", "0.18.3"),
        "more than one major",
    );
    refused(
        "tapd",
        &with("^(?P<version>\\d+\\.\\d\\.[1-9]\\d\\d)$", "0.1.123"),
        "more than one major",
    );
    // Codex r3 MED 3: an optional separator or an alternation in the pinned part does
    // not get past the structural check, and the sweep and the match-time major check
    // agree on `1.12.7` (see also the unit test in the loader for `112.7`).
    refused(
        "tapd",
        &with("^(?P<version>0\\.?12\\.7)$", "0.12.7"),
        "must pin that major",
    );
    refused(
        "alby-hub",
        &replaced(
            &text_of("alby-hub"),
            "regex = '^(?P<version>1\\.\\d+\\.\\d+)$'",
            "regex = '^(?P<version>(?:1|2)\\.19\\.0)$'",
        ),
        "must pin that major",
    );
    // A regex pinned to one major still loads (the shipped 0.x and 2.x entries).
    validate("tapd", &tapd).unwrap();
}

#[test]
fn wildcard_images_follow_a_whole_repo_name() {
    let lnd = text_of("lnd");
    let images = "images = [\"docker.io/lightninglabs/lnd\"]";
    for ok in [
        "docker.io/lightninglabs/lnd-*",
        "docker.io/lightninglabs/lnd_*",
        "docker.io/lightninglabs/lnd.*",
    ] {
        validate(
            "lnd",
            &replaced(&lnd, images, &format!("images = [\"{ok}\"]")),
        )
        .unwrap();
    }
    for bad in [
        "docker.io/library/a*",
        "docker.io/library/nginx-*",
        "docker.io/lightninglabs/l*",
        "docker.io/lightninglabs/lnd*",
        "docker.io/lightninglabs/-*",
        "docker.io/light*/lnd-*",
        "docker.io/lightning-*/lnd",
        "docker.io/bitcoin/bit*",
    ] {
        refused(
            "lnd",
            &replaced(&lnd, images, &format!("images = [\"{bad}\"]")),
            "image",
        );
    }
}

#[test]
fn website_never_vouches_for_keys_or_feeds_and_shared_hosts_are_refused() {
    let core = text_of("bitcoin-core");
    let site = "website = \"https://bitcoincore.org/\"";
    for bad in [
        "https://github.com/bitcoin/bitcoin",
        "https://www.github.com/",
        "https://gist.github.com/x",
        "https://raw.githubusercontent.com/",
        "https://objects.githubusercontent.com/",
        "https://gitlab.com/bitcoin/bitcoin",
        "https://foo.gitlab.com/",
        "https://bitbucket.org/bitcoin/bitcoin",
        "https://bitcoin.readthedocs.io/",
    ] {
        refused(
            "bitcoin-core",
            &replaced(&core, site, &format!("website = \"{bad}\"")),
            "shared code host",
        );
    }
    // The website does not vouch for keys_url or an advisory feed.
    let keys = "keys_url = \"https://github.com/bitcoin-core/guix.sigs/tree/main/builder-keys\"";
    refused(
        "bitcoin-core",
        &replaced(&core, keys, "keys_url = \"https://bitcoincore.org/keys\""),
        "website does not vouch",
    );
    let feeds = "feeds = [{ kind = \"markdown-repo\", url = \"https://github.com/bitcoin-core/bitcoincore.org\" }]";
    refused(
        "bitcoin-core",
        &replaced(
            &core,
            feeds,
            "feeds = [{ kind = \"atom\", url = \"https://bitcoincore.org/feed.xml\" }]",
        ),
        "website does not vouch",
    );
    // A related repo of the same owner still can.
    validate(
        "bitcoin-core",
        &replaced(
            &core,
            keys,
            "keys_url = \"https://github.com/bitcoin-core/bitcoincore.org/tree/main/keys\"",
        ),
    )
    .unwrap();
    // A github.io website is allowed as a website only: it vouches for nothing.
    let pages = replaced(&core, site, "website = \"https://bitcoin.github.io/\"");
    validate("bitcoin-core", &pages).unwrap();
    refused(
        "bitcoin-core",
        &replaced(
            &pages,
            "release_feed = \"https://github.com/bitcoin/bitcoin/releases.atom\"",
            "release_feed = \"https://bitcoin.github.io/releases.atom\"",
        ),
        "not under upstream",
    );
}

#[test]
fn related_repos_share_the_owner_and_odd_hosts_are_refused() {
    let core = text_of("bitcoin-core");
    refused(
        "bitcoin-core",
        &replaced(
            &core,
            "https://github.com/bitcoin-core/guix.sigs\",\n",
            "https://github.com/other/guix.sigs\",\n",
        ),
        "same code host and owner",
    );
    let site = "website = \"https://bitcoincore.org/\"";
    for bad in [
        "https://0x7f.example.com/",
        "https://example.0x7f/",
        "https://example.123abc/",
        "https://xn--bcher-kva.example.com/",
        "https://example.xn--p1ai/",
    ] {
        refused(
            "bitcoin-core",
            &replaced(&core, site, &format!("website = \"{bad}\"")),
            "URL host must not use",
        );
    }
}

#[test]
fn advisories_need_a_package_and_a_known_ecosystem() {
    let lnd = text_of("lnd");
    let core = text_of("bitcoin-core");
    let pkg = "osv_packages = [\"Go github.com/lightningnetwork/lnd\"]";
    // No package and no blind_spot: nothing can match, and nothing says so.
    refused(
        "lnd",
        &replaced(&lnd, pkg, "osv_packages = []"),
        "blind_spot",
    );
    // With a blind_spot, an empty list is an honest statement.
    let with_spot = replaced(
        &lnd,
        pkg,
        "osv_packages = []\nblind_spot = \"No OSV package.\"",
    );
    validate("lnd", &with_spot).unwrap();
    // Ecosystem names are OSV's, exactly.
    for bad in ["go", "Gp", "Cargo", "PYPI", "Docker"] {
        refused(
            "lnd",
            &replaced(
                &lnd,
                pkg,
                &format!("osv_packages = [\"{bad} github.com/lightningnetwork/lnd\"]"),
            ),
            "ecosystem must be one of",
        );
    }
    for ok in [
        "Go",
        "PyPI",
        "npm",
        "crates.io",
        "Maven",
        "NuGet",
        "RubyGems",
        "Packagist",
        "Hex",
        "Pub",
        "SwiftURL",
        "Debian",
        "Alpine",
        "Ubuntu",
    ] {
        validate(
            "lnd",
            &replaced(
                &lnd,
                pkg,
                &format!("osv_packages = [\"{ok} some-package\"]"),
            ),
        )
        .unwrap();
    }
    // GIT: the name is the repo or a related repo.
    let git = "osv_packages = [\"GIT https://github.com/bitcoin/bitcoin\"]";
    refused(
        "bitcoin-core",
        &replaced(
            &core,
            git,
            "osv_packages = [\"GIT https://github.com/bitcoin/other\"]",
        ),
        "GIT package must be",
    );
    validate(
        "bitcoin-core",
        &replaced(
            &core,
            git,
            "osv_packages = [\"GIT https://github.com/bitcoin-core/guix.sigs\"]",
        ),
    )
    .unwrap();
}

#[test]
fn display_text_has_no_hidden_characters_and_names_are_unique() {
    let lnd = text_of("lnd");
    for bad in [
        "\u{200b}", "\u{200f}", "\u{202a}", "\u{202e}", "\u{2066}", "\u{2069}", "\u{feff}",
        "\u{00ad}",
    ] {
        refused(
            "lnd",
            &replaced(
                &lnd,
                "summary = \"Lightning Labs' Lightning Network node.\"",
                &format!("summary = \"Lightning Labs'{bad} node.\""),
            ),
            "format or bidi",
        );
    }
    refused(
        "lnd",
        &replaced(&lnd, "name = \"LND\"", "name = \"L\u{200b}ND\""),
        "entry.name",
    );
    // A name must be ASCII, so no look-alike letters.
    refused(
        "lnd",
        &replaced(&lnd, "name = \"LND\"", "name = \"L\u{039d}D\""),
        "ASCII",
    );
    // Opus catalog r2 LOW: no leading, trailing or doubled space, so two names
    // that look the same can never both exist.
    for bad in ["LND ", " LND", "L  ND"] {
        refused(
            "lnd",
            &replaced(&lnd, "name = \"LND\"", &format!("name = \"{bad}\"")),
            "entry.name must not start or end",
        );
    }
    let a = synthetic("one-svc");
    let b = replaced(
        &synthetic("two-svc"),
        "name = \"Synthetic two-svc\"",
        "name = \"Synthetic one-svc \"",
    );
    let Err(err) = catalog::load_all(&[("one-svc", &a), ("two-svc", &b)]) else {
        panic!("one-svc: catalog load accepted an invalid name");
    };
    assert!(
        err.to_string().contains("entry.name must not start or end"),
        "{err}"
    );
    // Names are unique across the catalog, ignoring case.
    let a = synthetic("one-svc");
    let b = replaced(
        &synthetic("two-svc"),
        "name = \"Synthetic two-svc\"",
        "name = \"SYNTHETIC ONE-SVC\"",
    );
    let Err(err) = catalog::load_all(&[("one-svc", &a), ("two-svc", &b)]) else {
        panic!("catalog load accepted duplicate display names");
    };
    assert!(err.to_string().contains("display name"), "{err}");
}

#[test]
fn example_raw_is_untrusted_and_probes_need_a_pattern() {
    let cat = catalog::embedded().unwrap();
    let lnd = cat.get("lnd").unwrap();
    let ex = &lnd.version_call().examples()[0];
    // Debug never shows the reply, and the text comes out only through an escaping call.
    assert!(
        format!("{:?}", ex.raw) == "Untrusted(<hidden>)",
        "lnd: version.examples[0].raw appeared in Debug"
    );
    assert!(
        ex.raw.escape_for_terminal() == "0.21.6-beta",
        "lnd: escaped version.examples[0].raw differs"
    );
    // A probe with no pattern is refused at load.
    let text = text_of("lnd");
    refused(
        "lnd",
        &replaced(
            &text,
            "field = \"state\"\nmatch = '^(?:NON_EXISTING|LOCKED|UNLOCKED|RPC_ACTIVE|SERVER_ACTIVE|WAITING_TO_START)$'\n",
            "",
        ),
        "a probe needs both field and match",
    );
    // The probe's pattern three-way result.
    let probe = &lnd.recognize().probes[0];
    assert!(
        probe.field() == "state",
        "lnd: recognize.probes[0].field differs"
    );
    assert_eq!(probe.matches(&u("SERVER_ACTIVE")), ReplyMatch::Read(()));
    assert_eq!(probe.matches(&u("nope")), ReplyMatch::NoMatch);
    assert_eq!(
        probe.matches(&u(&"A".repeat(MAX_REPLY + 1))),
        ReplyMatch::Unreadable(Unreadable::TooLong)
    );
}

#[test]
fn link_checks_survive_a_long_chain_and_still_find_cycles() {
    // A chain of 300 entries, each bundling the next: no recursion, no overflow.
    let n = 300;
    let texts: Vec<(String, String)> = (0..n)
        .map(|i| {
            let id = format!("c-{i}");
            let mut t = synthetic(&id);
            // Distinct ports per entry would be needed only past the cap; use no ports.
            t = t.replace(
                "[[recognize.ports]]\nport = 9735\nproto = \"tcp\"\nwhat = \"peer\"\nexposure = \"lan\"\n\n",
                "",
            );
            t = t.replace("endpoint_port = 9735\n", "");
            if i + 1 < n {
                t = t.replacen("aliases = []", &format!("aliases = []\nbundles = [\"c-{}\"]", i + 1), 1);
            }
            (id, t)
        })
        .collect();
    catalog::load_all(&pairs(&texts)).unwrap();
    // A cycle is still found.
    let a = replaced(
        &synthetic("aa"),
        "aliases = []",
        "aliases = []\nbundles = [\"bb\"]",
    );
    let b = replaced(
        &synthetic("bb"),
        "aliases = []",
        "aliases = []\nbundles = [\"aa\"]",
    );
    let a = replaced(&a, "name = \"Synthetic aa\"", "name = \"Synthetic aa\"");
    let Err(err) = catalog::load_all(&[("aa", &a), ("bb", &b)]) else {
        panic!("catalog load accepted a link cycle");
    };
    assert!(err.to_string().contains("cycle"), "{err}");
}

// ---------- round 3: trust roots, work budget, no quoting, recorded replies ----------

#[test]
fn trust_roots_are_on_a_reviewed_forge_in_a_fixed_shape() {
    // Codex catalog r2 HIGH 4: a repo on an unreviewed host, and a trust root that
    // is a page anyone can write, are refused.
    let lnd = text_of("lnd");
    let moved = lnd.replace(
        "https://github.com/lightningnetwork/lnd",
        "https://example.org/team/lnd",
    );
    refused("lnd", &moved, "reviewed code host");
    let keys = "keys_url = \"https://github.com/lightningnetwork/lnd/tree/master/scripts/keys\"";
    for bad in [
        "issues/1234",
        "pull/1/files",
        "discussions/5",
        "wiki/Keys",
        "tree/refs/pull/1/head",
        "",
    ] {
        let url = if bad.is_empty() {
            "https://github.com/lightningnetwork/lnd".to_string()
        } else {
            format!("https://github.com/lightningnetwork/lnd/{bad}")
        };
        let text = replaced(&lnd, keys, &format!("keys_url = \"{url}\""));
        refused("lnd", &text, "signing.keys_url must be a release feed");
        let e = load_error("lnd", &text);
        // The URL's own path is never quoted back.
        for part in ["issues", "pull/1", "wiki/Keys", "discussions/5"] {
            assert!(!e.contains(part), "lnd: signing.keys_url text leaked");
        }
    }
    let feed = "release_feed = \"https://github.com/lightningnetwork/lnd/releases.atom\"";
    refused(
        "lnd",
        &replaced(
            &lnd,
            feed,
            "release_feed = \"https://github.com/lightningnetwork/lnd/issues.atom\"",
        ),
        "upstream.release_feed must be a release feed",
    );
    validate("lnd", &lnd).unwrap();

    // Opus r3 MED 2: a ref anyone can write (an abbreviated commit reachable from a
    // fork, a pull-request ref, HEAD in any case) is not a trust root.
    for bad in [
        "tree/1a2b3c4d5e6f/scripts/keys",
        "tree/1A2B/scripts/keys",
        "tree/pull/1/head/keys",
        "tree/Pull/1/head/keys",
        "blob/HEAD/SECURITY.md",
        "blob/head/SECURITY.md",
        "tree/refs/pull/1/head",
    ] {
        let url = format!("https://github.com/lightningnetwork/lnd/{bad}");
        let text = replaced(&lnd, keys, &format!("keys_url = \"{url}\""));
        refused("lnd", &text, "signing.keys_url must be a release feed");
        let policy = replaced(&lnd, feed, &format!("{feed}\nsecurity_policy = \"{url}\""));
        refused(
            "lnd",
            &policy,
            "upstream.security_policy must be a release feed",
        );
    }
    // Branch and tag shaped names still load.
    for ok in ["master", "v0.21.6-beta", "release-0.20", "abc"] {
        let url = format!("https://github.com/lightningnetwork/lnd/tree/{ok}/scripts/keys");
        validate(
            "lnd",
            &replaced(&lnd, keys, &format!("keys_url = \"{url}\"")),
        )
        .unwrap();
    }

    // Opus r3 MED 1 and Codex r3 MED 4: on a code host the website is the repo, so it
    // never rescues a URL that fails the repo's path shape.
    let base = synthetic("cb-svc").replace("github.com", "codeberg.org");
    let repo = "repo = \"https://codeberg.org/o/cb-svc\"";
    let with = |extra: &str| {
        replaced(
            &base,
            repo,
            &format!("{repo}\nwebsite = \"https://codeberg.org/o/cb-svc\"\n{extra}"),
        )
    };
    validate(
        "cb-svc",
        &with("release_feed = \"https://codeberg.org/o/cb-svc/releases.atom\""),
    )
    .unwrap();
    for bad in ["/issues/1", "/wiki/Home", "/pulls/3"] {
        refused(
            "cb-svc",
            &with(&format!(
                "release_feed = \"https://codeberg.org/o/cb-svc{bad}\""
            )),
            "upstream.release_feed must be a release feed",
        );
        refused(
            "cb-svc",
            &with(&format!(
                "security_policy = \"https://codeberg.org/o/cb-svc{bad}\""
            )),
            "upstream.security_policy must be a release feed",
        );
    }

    // Codex r4 LOW 2: a git ref that git itself would not accept is not a trust root.
    for bad in [
        "release.lock",
        ".hidden",
        "-x",
        "v1.",
        "RELEASE.LOCK",
        "release..next",
        "a..b",
    ] {
        let url = format!("https://github.com/lightningnetwork/lnd/blob/{bad}/SECURITY.md");
        let policy = replaced(&lnd, feed, &format!("{feed}\nsecurity_policy = \"{url}\""));
        refused(
            "lnd",
            &policy,
            "upstream.security_policy must be a release feed",
        );
    }
    let ok = "https://github.com/lightningnetwork/lnd/blob/v1.2/SECURITY.md";
    validate(
        "lnd",
        &replaced(&lnd, feed, &format!("{feed}\nsecurity_policy = \"{ok}\"")),
    )
    .unwrap();
}

#[test]
fn catalog_work_is_bounded() {
    // Codex catalog r2 MED 1: an entry, a list, the images and the catalog are capped.
    let lnd = text_of("lnd");
    let pad = 32_769 - lnd.len() - 3;
    let big = format!("{lnd}# {}\n", "x".repeat(pad));
    assert_eq!(big.len(), 32_769);
    refused("lnd", &big, "larger than 32768 bytes");
    let Err(e) = catalog::scan_secret_shapes(&big) else {
        panic!("secret scan accepted oversized TOML");
    };
    let e = e.to_string();
    assert!(e.contains("larger than 32768 bytes"), "{e}");

    let images = "images = [\"docker.io/lightninglabs/lnd\"]";
    let list = |n: usize| {
        let items: Vec<String> = (0..n).map(|i| format!("\"docker.io/o/i{i}\"")).collect();
        format!("images = [{}]", items.join(", "))
    };
    refused(
        "lnd",
        &replaced(&lnd, images, &list(65)),
        "has more than 64 items",
    );
    refused(
        "lnd",
        &replaced(&lnd, images, &list(17)),
        "recognize.images has more than 16 items",
    );
    refused(
        "lnd",
        &replaced(
            &lnd,
            images,
            "images = [\"docker.io/lightninglabs/lnd\", \"docker.io/lightninglabs/lnd\"]",
        ),
        "recognize.images[1] repeats recognize.images[0]",
    );
    // The count check runs before any entry is parsed (the texts are empty).
    let many: Vec<(String, &str)> = (0..1025).map(|i| (format!("x{i}"), "")).collect();
    let files: Vec<(&str, &str)> = many.iter().map(|(n, t)| (n.as_str(), *t)).collect();
    let Err(e) = catalog::load_all(&files) else {
        panic!("catalog load accepted too many entries");
    };
    let e = e.to_string();
    assert!(e.contains("more than 1024 entries"), "{e}");
}

#[test]
fn errors_never_quote_untrusted_values() {
    // Codex catalog r2 MED 2 and Opus r2 LOW 2: an error names a field and an
    // index, never a value from the entry (or the caller's name for it).
    let check = |err: catalog::CatalogError, label: &str| {
        let shown = err.to_string();
        let debug = format!("{err:?}");
        for text in [&shown, &debug] {
            assert!(
                !text.to_lowercase().contains("qzxmark"),
                "a marker leaked (wanted `{label}`)"
            );
            assert!(
                !text.contains('\u{1b}'),
                "a control byte leaked (wanted `{label}`)"
            );
            assert!(text.contains(label), "wrong refusal (wanted `{label}`)");
        }
    };
    let lnd = text_of("lnd");
    let cln = text_of("core-lightning");
    let nutshell = text_of("nutshell");
    let load = |stem: &str, text: &str| {
        let Err(e) = catalog::load(stem, text) else {
            panic!("catalog load accepted a marker case");
        };
        e
    };
    check(load("QZXMARK\u{1b}", &lnd), "<entry>");
    // the secret scan runs first, so an escaped control byte is refused as a credential-shaped line before field validation
    let err = load(
        "lnd",
        &replaced(&lnd, "id = \"lnd\"", "id = \"QZXMARK\\u001b[31m\""),
    );
    assert!(
        err.message() == "id has a secret shape: control byte",
        "wrong refusal (wanted a control-byte refusal at `id`)"
    );
    check(err, "id has a secret shape: control byte");
    // the secret scan runs first, so an escaped control byte is refused as a credential-shaped line before field validation
    let err = load(
        "lnd",
        &replaced(
            &lnd,
            "aliases = []",
            "aliases = []\nbundles = [\"QZXMARK\\u001b\"]",
        ),
    );
    assert!(
        err.message() == "bundles[0] has a secret shape: control byte",
        "wrong refusal (wanted a control-byte refusal at `bundles[0]`)"
    );
    check(err, "bundles[0] has a secret shape: control byte");
    let argv = "argv = [\"lightning-cli\", \"getinfo\"]";
    for (to, label) in [
        (
            "[\"QZXMARK/x\", \"getinfo\"]",
            "version.alternatives[0].call.argv[0]",
        ),
        (
            "[\"lightning-cli\", \"QZXMARK;x\"]",
            "version.alternatives[0].call.argv[1]",
        ),
        ("[\"lightning-cli\", \"qzxmark\"]", "READ_ONLY_CALLS"),
    ] {
        check(
            load(
                "core-lightning",
                &replaced(&cln, argv, &format!("argv = {to}")),
            ),
            label,
        );
    }
    // the secret scan runs first, so an escaped control byte is refused as a credential-shaped line before field validation
    let err = load(
        "nutshell",
        &replaced(
            &nutshell,
            "path = \"/v1/info\"",
            "path = \"/QZXMARK\\u001b\"",
        ),
    );
    assert!(
        err.message() == "recognize.probes[0].path has a secret shape: control byte",
        "wrong refusal (wanted a control-byte refusal at the probe path)"
    );
    check(
        err,
        "recognize.probes[0].path has a secret shape: control byte",
    );
    check(
        load(
            "lnd",
            &replaced(
                &lnd,
                "method = \"lnrpc.State/GetState\"",
                "method = \"QZXMARK;x\"",
            ),
        ),
        "recognize.probes.method",
    );
    // the secret scan runs first, so an escaped control byte is refused as a credential-shaped line before field validation
    let err = load(
        "lnd",
        &replaced(&lnd, "field = \"state\"", "field = \"QZXMARK\\u001b\""),
    );
    assert!(
        err.message() == "recognize.probes[0].field has a secret shape: control byte",
        "wrong refusal (wanted a control-byte refusal at the probe field)"
    );
    check(
        err,
        "recognize.probes[0].field has a secret shape: control byte",
    );
    let one = replaced(
        &synthetic("one-svc"),
        "images = [\"docker.io/o/one-svc\"]",
        "images = [\"docker.io/o/qzxmark\"]",
    );
    let two = replaced(
        &synthetic("two-svc"),
        "images = [\"docker.io/o/two-svc\"]",
        "images = [\"docker.io/o/qzxmark\"]",
    );
    let Err(e) = catalog::load_all(&[("one-svc", &one), ("two-svc", &two)]) else {
        panic!("catalog load accepted overlapping images");
    };
    check(e, "recognize.images");
    // Codex r3 MED 5: an unknown key is shown as a fixed placeholder, in the loader's
    // own message and in the paths the secret scan builds.
    check(
        load(
            "lnd",
            &replaced(&lnd, "format = 1\n", "format = 1\nQZXMARK = true\n"),
        ),
        "an unknown key",
    );
    check(
        load(
            "lnd",
            &replaced(&lnd, "[review]\n", "[review]\nQZXMARK = true\n"),
        ),
        "an unknown key in review",
    );
    let token = format!("ghp_{}", "a1B2".repeat(10));
    check(
        load(
            "lnd",
            &replaced(
                &lnd,
                "format = 1\n",
                &format!("format = 1\nQZXMARK = \"{token}\"\n"),
            ),
        ),
        "<key> has a secret shape",
    );
    let e = load(
        "lnd",
        &replaced(&lnd, "releases.atom\"", "releases\u{202e}.atom\""),
    );
    check(e.clone(), "upstream.release_feed");
    assert!(
        e.to_string().contains("URL must be ASCII"),
        "lnd: wrong refusal for upstream.release_feed"
    );
}

/// A field of a recorded JSON reply, as outside text. The field name comes from the
/// catalog entry; this adapter only knows the protocol's own envelope (`result.` for
/// the bitcoind JSON-RPC files, nothing for the others). `None` when the reply has no
/// such string field.
///
/// The judge's only field extractor until the scanner's production extractor exists; then
/// the judge must call that instead.
///
/// Known limit: nothing here proves the file came from the exact request the entry makes
/// (transport, port, path, method, login). That lands in PR B, branch `lab-recorded-requests`.
fn recorded_reply(file: &str, envelope: &str, field: &str) -> Option<Untrusted<String>> {
    recorded_reply_at(&root(), file, envelope, field).unwrap_or_else(|why| panic!("{why}"))
}

/// The recorded-reply folders below a repository root, in order.
const REPLIES_CHAIN: [&str; 3] = ["fixtures", "lab-recorded", "replies"];

/// Walks `parts` down from `root`: each step is checked with `symlink_metadata` to be a real
/// directory, and the last one a real directory or a regular file as `last_is_file` says. A
/// symlink anywhere on the way is refused, never followed. The one validator for recorded
/// evidence: the reader and the reply inventory both go through it.
fn real_chain(root: &Path, parts: &[&str], last_is_file: bool) -> Result<PathBuf, String> {
    let mut path = root.to_path_buf();
    for (n, part) in parts.iter().enumerate() {
        path.push(part);
        let kind = fs::symlink_metadata(&path)
            .map_err(|_| "a recorded-reply path cannot be read".to_string())?
            .file_type();
        let ok = if n + 1 == parts.len() && last_is_file {
            kind.is_file()
        } else {
            kind.is_dir()
        };
        if !ok {
            return Err("a recorded-reply path is not a real folder or regular file".into());
        }
    }
    Ok(path)
}

/// The path of one recorded reply (`service/file.json`) below `root`, every component checked.
fn reply_path(root: &Path, file: &str) -> Result<PathBuf, String> {
    let (service, name) = file
        .split_once('/')
        .ok_or("a recorded reply name is not service/file")?;
    let mut parts = REPLIES_CHAIN.to_vec();
    parts.extend([service, name]);
    real_chain(root, &parts, true)
}

/// [`recorded_reply`] below an explicit repository root (a test can point it at a copy).
fn recorded_reply_at(
    root: &Path,
    file: &str,
    envelope: &str,
    field: &str,
) -> Result<Option<Untrusted<String>>, String> {
    Ok(reply_field(
        &recorded_document_at(root, file)?,
        envelope,
        field,
    ))
}

fn recorded_document_at(root: &Path, file: &str) -> Result<String, String> {
    let path = reply_path(root, file)?;
    fs::read_to_string(path).map_err(|_| "could not read a recorded reply".into())
}

fn reply_field(document: &str, envelope: &str, field: &str) -> Option<Untrusted<String>> {
    catalog::__test_only_reply_field(document, &format!("{envelope}{field}")).map(Untrusted::new)
}

#[test]
fn probes_read_the_recorded_replies() {
    // Opus catalog r2 LOW 3, Codex r4 LOW 1: each entry's identity probes and version regex
    // read the lab's own recorded replies, taking the field names from the loaded entry. The
    // lnd file is the REST `GET /v1/state` reply its REST probe reads; a gate that reads no
    // body (the pin, the 401 challenge) gets the reply the lab proves for it.
    let cat = catalog::embedded().unwrap();
    let rec = recordings(&read("fixtures/lab-recorded/manifest.toml"));
    for (id, probe_file, envelope) in RECORDED_PROBES {
        let (version_file, expected) = match id {
            "bitcoin-core" => (probe_file, "32.1"),
            "lnd" => ("lnd/versioner-version.json", "0.21.6-beta"),
            "nutshell" => (probe_file, "0.21.0"),
            "strfry" => (probe_file, "1.1.2-148-g4cd3cf6"),
            _ => panic!("unexpected recorded probe"),
        };
        let e = cat.get(id).unwrap();
        let missing = format!("{id}: the recorded reply has no field named by the catalog");
        let key = ep();
        let version_field = e.version_call().call().field();
        let version = if probe_file == version_file {
            let document = recorded_document_at(&root(), probe_file)
                .unwrap_or_else(|_| panic!("case 0: recorded reply"));
            let (identity, version) =
                e.identify_and_read_reply(&key, &apart(e), &Untrusted::new(document));
            assert!(identity.is_read(), "case 0: identity");
            version.as_ref().and_then(VersionMatch::read) == Some(expected)
        } else {
            let replies: Vec<_> = e
                .identity_probes()
                .into_iter()
                .map(|p| {
                    lab_probe_reply(e, p, |f| recorded_reply(probe_file, envelope, f))
                        .expect(&missing)
                })
                .collect();
            let version_reply =
                recorded_reply(version_file, envelope, version_field).expect(&missing);
            let proof = e
                .identify_endpoint(&key, &replies)
                .read()
                .unwrap_or_else(|| {
                    panic!("{id}: the recorded probe reply did not identify the product")
                });
            proof.read_version(&key, &version_reply).read() == Some(expected)
        };
        assert!(
            version,
            "{id}: the recorded version reply did not give the expected version"
        );
        let manifest = rec.iter().find(|r| r.id == id).unwrap();
        assert!(
            manifest.version == expected,
            "{id}: the manifest version differs from the expected one"
        );
    }
    // Core Lightning has no probe file: its pinned handshake identifies it, and the
    // recorded clnrest reply gives the version.
    let cln = cat.get("core-lightning").unwrap();
    let version_reply = recorded_reply("cln/getinfo.json", "", cln.version_call().call().field())
        .expect("core-lightning: the recorded reply has no field named by the catalog");
    assert!(
        identified(cln, "")
            .read_version(&ep(), &version_reply)
            .read()
            == Some("26.06.9"),
        "core-lightning: the recorded version reply did not give the expected version"
    );
    // A catalog field the recorded reply does not have fails the lookup.
    let changed = replaced(
        &text_of("lnd"),
        "path = \"/v1/state\"\nport = 8080\nfield = \"state\"",
        "path = \"/v1/state\"\nport = 8080\nfield = \"status\"",
    );
    let lnd_changed = catalog::load("lnd", &changed).unwrap();
    assert!(
        lnd_changed.identity_probes()[1].field() == "status",
        "lnd: the REST state probe's field differs"
    );
    assert!(
        recorded_reply(
            "lnd/state.json",
            "",
            lnd_changed.identity_probes()[1].field()
        )
        .is_none()
    );
    // Cross-check: lnd's probe does not read strfry's recorded reply.
    let lnd = cat.get("lnd").unwrap();
    let fry_software = recorded_reply(
        "strfry/nip11.json",
        "",
        cat.get("strfry").unwrap().identity_probes()[0].field(),
    )
    .unwrap();
    assert!(matches!(
        lnd.identify_endpoint(&ep(), &[u(TLS_PIN_MARKER), fry_software]),
        ReplyMatch::NoMatch
    ));
}

#[test]
fn reviewed_url_exceptions_are_each_needed() {
    // Opus catalog r2 LOW 4: every reviewed exception is used, and adding one means
    // editing this test.
    assert_eq!(OTHER_URLS.len(), 1);
    assert_eq!(RELATED_OTHER_OWNER.len(), 1);
    let cat = catalog::embedded().unwrap();
    let owner_of = |url: &str| -> String {
        url.strip_prefix("https://")
            .and_then(|r| r.split('/').nth(1))
            .unwrap_or("")
            .to_ascii_lowercase()
    };
    let under = |url: &str, base: &str| {
        let base = base.trim_end_matches('/');
        url == base || url.strip_prefix(base).is_some_and(|r| r.starts_with('/'))
    };
    for (id, field, prefix) in OTHER_URLS {
        let e = cat
            .get(id)
            .unwrap_or_else(|| panic!("{id} is not an entry"));
        let urls: Vec<&str> = match field {
            "upstream.release_feed" => e
                .upstream()
                .release_feed
                .iter()
                .map(String::as_str)
                .collect(),
            "upstream.security_policy" => e
                .upstream()
                .security_policy
                .iter()
                .map(String::as_str)
                .collect(),
            "signing.keys_url" => e.signing().keys_url.iter().map(String::as_str).collect(),
            "advisories.feeds.url" => e
                .advisories()
                .feeds
                .iter()
                .map(|f| f.url.as_str())
                .collect(),
            other => panic!("{id}: {other} is not a field an exception can name"),
        };
        let mut own: Vec<&str> = vec![&e.upstream().repo];
        own.extend(e.upstream().related_repos.iter().map(String::as_str));
        own.extend(e.upstream().website.as_deref());
        assert!(
            urls.iter()
                .any(|u| under(u, prefix) && !own.iter().any(|b| under(u, b))),
            "{id}: no {field} needs the exception for {prefix}"
        );
    }
    for (id, owner, _) in RELATED_OTHER_OWNER {
        let e = cat
            .get(id)
            .unwrap_or_else(|| panic!("{id} is not an entry"));
        assert!(
            e.upstream()
                .related_repos
                .iter()
                .any(|r| owner_of(r) == *owner),
            "{id}: no related repo is owned by {owner}"
        );
        assert!(
            owner_of(&e.upstream().repo) != *owner,
            "{id}: upstream.repo owner matches the exception"
        );
    }
}

#[test]
fn identity_matches_the_product_marker_only() {
    // Opus r3 MED 3 and Codex r3 MED 1: a probe recognises the product by its own
    // marker, never by the version form, so an odd version is "version unknown"
    // with the product kept, not "not this product".
    let cat = catalog::embedded().unwrap();
    let core = cat.get("bitcoin-core").unwrap();
    let (identity, version) = core.identify_and_read_reply(
        &ep(),
        &apart(core),
        &core_document("/Satoshi:28.1.0(mynode)/"),
    );
    assert!(identity.is_read(), "case 0: identity");
    assert!(
        version == Some(VersionMatch::Unreadable(Unreadable::NotAVersion)),
        "case 0: version"
    );
    for (n, ok) in ["/Satoshi:32.1.0/", "/Satoshi:28.0.0rc1/", "/Satoshi:30.2/"]
        .into_iter()
        .enumerate()
    {
        assert!(
            matches!(
                core.identify_and_read_reply(&ep(), &apart(core), &core_document(ok)).0,
                ReplyMatch::Read(proof) if proof.entry().id() == "bitcoin-core"
            ),
            "bitcoin-core: reply {n} was not identified"
        );
    }
    for (n, raw) in [
        "/Knots:20250305/",
        "/Satoshi:28.1.0/Knots:20250305/",
        "/Other:28.1.0/",
        "/Satoshi:/",
        "/Satoshi:x28/",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            matches!(
                core.identify_and_read_reply(&ep(), &apart(core), &core_document(raw))
                    .0,
                ReplyMatch::NoMatch
            ),
            "bitcoin-core: look-alike {n} was identified"
        );
    }
    let nut = cat.get("nutshell").unwrap();
    let (identity, version) = nut.identify_and_read_reply(
        &ep(),
        &apart(nut),
        &nutshell_document("Nutshell/0.21.0-rc1"),
    );
    assert!(identity.is_read(), "case 0: identity");
    assert!(
        version == Some(VersionMatch::Unreadable(Unreadable::NotAVersion)),
        "case 0: version"
    );
    let (identity, version) =
        nut.identify_and_read_reply(&ep(), &apart(nut), &nutshell_document("Nutshell/0.21.0"));
    assert!(identity.is_read(), "case 1: identity");
    assert!(
        version.as_ref().and_then(VersionMatch::read) == Some("0.21.0"),
        "case 1: version"
    );
    for (n, raw) in [
        "Other/0.21.0",
        "nutshell/0.21.0",
        "Nutshell/",
        "Nutshell/0.21.0 ",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            matches!(
                nut.identify_and_read_reply(&ep(), &apart(nut), &nutshell_document(raw))
                    .0,
                ReplyMatch::NoMatch
            ),
            "nutshell: look-alike {n} was identified"
        );
    }
}

#[test]
fn round_21_only_core_release_numbers_identify_bitcoin_core() {
    let cat = catalog::embedded().unwrap();
    let core = cat.get("bitcoin-core").unwrap();
    for (i, reply) in [
        "/Satoshi:32.1.0/",
        "/Satoshi:22.0.0/",
        "/Satoshi:0.21.0rc1/",
        "/Satoshi:0.20.0/",
        "/Satoshi:28.0.0rc1/",
        "/Satoshi:28.1.0(mynode)/",
        "/Satoshi:100.0/",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            matches!(
                core.identify_and_read_reply(&ep(), &apart(core), &core_document(reply)).0,
                ReplyMatch::Read(proof) if proof.entry().id() == "bitcoin-core"
            ),
            "accepted case {i}"
        );
    }
    for (i, reply) in [
        "/Satoshi:1.14.6/",
        "/Satoshi:21.0.0/",
        "/Satoshi:9.0.0/",
        "/Satoshi:1.0.0(fork)/",
        "/Satoshi:0/",
        "/Satoshi:2/",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            matches!(
                core.identify_and_read_reply(&ep(), &apart(core), &core_document(reply))
                    .0,
                ReplyMatch::NoMatch
            ),
            "refused case {i}"
        );
    }
}

#[test]
fn identity_is_bound_to_one_observation() {
    // Opus r3 LOW 3 and Codex r3 MED 2: proof from one endpoint is not used for another's reply.
    let cat = catalog::embedded().unwrap();
    let lnd = cat.get("lnd").expect("case 0: entry");
    let key =
        |last, port| EndpointKey::new(SocketAddr::from(([192, 0, 2, last], port)), "node.test");
    let a = key(10, 10009);
    let b = key(11, 10009);
    assert!(a != b, "case 0: peer");
    assert!(a != key(10, 10010), "case 1: peer port");
    let ReplyMatch::Read(proof) = lnd.identify_endpoint(&a, &probe_replies(lnd, "SERVER_ACTIVE"))
    else {
        panic!("case 0: identity proof");
    };
    assert!(
        matches!(
            lnd.identify_endpoint(&b, &probe_replies(lnd, "other-service")),
            ReplyMatch::NoMatch
        ),
        "case 1: identity"
    );
    let version = u("0.21.6-beta");
    assert!(
        proof.read_version(&b, &version) == VersionMatch::Unreadable(Unreadable::MissingEvidence),
        "case 1: version read"
    );
    assert!(
        proof.read_version(&a, &version).read() == Some("0.21.6-beta"),
        "case 0: version read"
    );
    // The key shows nothing of its contents.
    assert_eq!(format!("{a:?}"), "EndpointKey(..)");
    // An image proof is bound to the container it was taken from, never to the image name.
    // No shipped entry reads its version by image any more, so a made-up image-label entry
    // stands in.
    let img = catalog::load("svc-image", &synthetic("svc-image")).unwrap();
    let cln = cat.get("core-lightning").unwrap();
    let cont = |runtime: &str, id: &str| {
        EndpointKey::for_container(runtime, TEST_CONNECTION, &u(TEST_DAEMON), &u(id)).unwrap()
    };
    let ka = cont("docker", "aaaa1111");
    let kb = cont("docker", "bbbb2222");
    let by_image = match img.identify_image(&ka, &u("docker.io/o/svc-image:2.1.0")) {
        ReplyMatch::Read(i) => i,
        other => panic!("{other:?}"),
    };
    assert!(
        by_image.read_version(&ka, &u("2.1.0")).read() == Some("2.1.0"),
        "case 0: version"
    );
    // A second container of the same image (another tag) is not this proof's container.
    assert!(
        img.identify_image(&kb, &u("docker.io/o/svc-image:2.1.1"))
            .is_read()
    );
    for (i, other) in [
        &kb,
        &cont("podman", "aaaa1111"), // same id, other runtime
        &a,                          // an endpoint key
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            by_image.read_version(other, &u("2.1.0"))
                == VersionMatch::Unreadable(Unreadable::MissingEvidence),
            "case {i}: version"
        );
    }
    // The wrong kind of key never identifies: image with an endpoint key, probes with a
    // container key.
    assert!(matches!(
        cln.identify_image(&a, &u("elementsproject/lightningd:v26.06.9")),
        ReplyMatch::Unreadable(Unreadable::MissingEvidence)
    ));
    assert!(matches!(
        lnd.identify_endpoint(&ka, &probe_replies(lnd, "SERVER_ACTIVE")),
        ReplyMatch::Unreadable(Unreadable::MissingEvidence)
    ));
    // A container key needs a runtime slug and a well-formed id.
    let hex64 = "ab".repeat(32);
    assert!(
        EndpointKey::for_container("docker", TEST_CONNECTION, &u(TEST_DAEMON), &u(&hex64))
            .is_some()
    );
    for (i, (runtime, id)) in [
        ("", "aaaa1111"),
        ("Docker", "aaaa1111"),
        ("docker", ""),
        ("docker", "aa/bb"),
        ("docker", &"a".repeat(129)),
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            EndpointKey::for_container(runtime, TEST_CONNECTION, &u(TEST_DAEMON), &u(id)).is_none(),
            "case {i}: container key"
        );
    }
    assert!(
        EndpointKey::for_container(
            "docker",
            TEST_CONNECTION,
            &u(TEST_DAEMON),
            &u(&"a".repeat(128))
        )
        .is_some()
    );
}

/// LND's identity replies from the lab recording: the pin marker and the recorded REST
/// `state`.
fn lnd_recorded_identity(lnd: &Entry) -> Vec<Untrusted<String>> {
    lnd.identity_probes()
        .into_iter()
        .map(|p| {
            lab_probe_reply(lnd, p, |f| recorded_reply("lnd/state.json", "", f))
                .expect("case 0: probe reply")
        })
        .collect()
}

#[test]
fn round_26_network_keys_differ_by_connected_peer() {
    let cat = catalog::embedded().unwrap_or_else(|_| panic!("case 0: catalog"));
    let lnd = cat.get("lnd").expect("case 0: entry");
    let probe = lnd_recorded_identity(lnd);
    let version = recorded_reply(
        "lnd/versioner-version.json",
        "",
        lnd.version_call().call().field(),
    )
    .expect("case 0: version reply");
    let a = EndpointKey::new(SocketAddr::from(([192, 0, 2, 10], 10009)), "relay.test");
    let b = EndpointKey::new(SocketAddr::from(([192, 0, 2, 11], 10009)), "relay.test");
    let ReplyMatch::Read(proof) = lnd.identify_endpoint(&a, &probe) else {
        panic!("case 0: identity proof");
    };
    assert!(
        proof.read_version(&b, &version) == VersionMatch::Unreadable(Unreadable::MissingEvidence),
        "case 0: version read"
    );
}

#[test]
fn round_27_network_keys_bind_the_requested_authority() {
    let cat = catalog::embedded().unwrap_or_else(|_| panic!("case 0: catalog"));
    let lnd = cat.get("lnd").expect("case 0: entry");
    let probe = lnd_recorded_identity(lnd);
    let version = recorded_reply(
        "lnd/versioner-version.json",
        "",
        lnd.version_call().call().field(),
    )
    .expect("case 0: version reply");
    let a = EndpointKey::new(SocketAddr::from(([192, 0, 2, 10], 10009)), "a.test");
    let b = EndpointKey::new(SocketAddr::from(([192, 0, 2, 10], 10009)), "b.test");
    let ReplyMatch::Read(proof) = lnd.identify_endpoint(&a, &probe) else {
        panic!("case 0: identity proof");
    };
    assert!(
        matches!(
            proof.read_version(
                &EndpointKey::new(SocketAddr::from(([192, 0, 2, 10], 10009)), "a.test"),
                &version
            ),
            VersionMatch::Read(..)
        ),
        "case 0: version read"
    );
    assert!(
        proof.read_version(&b, &version) == VersionMatch::Unreadable(Unreadable::MissingEvidence),
        "case 1: version read"
    );
    assert!(
        a == EndpointKey::new(SocketAddr::from(([192, 0, 2, 10], 10009)), "A.TEST"),
        "case 2: key comparison"
    );
}

#[test]
fn round_24_container_proofs_do_not_cross_daemons() {
    // No shipped entry reads its version by image any more: a made-up image-label entry.
    let img = catalog::load("svc-image", &synthetic("svc-image"))
        .unwrap_or_else(|_| panic!("case 0: entry"));
    let key =
        |daemon: &str| EndpointKey::for_container("docker", TEST_CONNECTION, &u(daemon), &u("c1"));
    let a = key("fake-daemon:aaaa").unwrap_or_else(|| panic!("case 0: daemon key"));
    let b = key("fake-daemon:bbbb").unwrap_or_else(|| panic!("case 1: daemon key"));
    assert!(a != b, "case 0: key comparison");
    let ReplyMatch::Read(proof) = img.identify_image(&a, &u("docker.io/o/svc-image:2.1.0")) else {
        panic!("case 0: image proof");
    };
    let reply = u("2.1.0");
    assert!(
        proof.read_version(&a, &reply).read() == Some("2.1.0"),
        "case 0: version read"
    );
    assert!(
        proof.read_version(&b, &reply) == VersionMatch::Unreadable(Unreadable::MissingEvidence),
        "case 1: version read"
    );
    for (i, daemon) in ["", "fake/daemon", &"a".repeat(129)]
        .into_iter()
        .enumerate()
    {
        assert!(key(daemon).is_none(), "case {i}: invalid daemon key");
    }
    assert!(key(&"a".repeat(128)).is_some(), "case 0: daemon length");
}

#[test]
fn image_references_follow_one_strict_grammar() {
    // Codex r3 MED 7, Opus r3 NIT, Codex r4 MED 2: a reference that is not well formed under
    // one grammar (name, tag, digest) never identifies anything.
    let cat = catalog::embedded().unwrap();
    let cln = cat.get("core-lightning").unwrap();
    let hex64 = "0a".repeat(32);
    let md5 = format!("elementsproject/lightningd@md5:{}", "0a".repeat(16));
    let long_tag = format!("elementsproject/lightningd:{}", "a".repeat(129));
    for bad in [
        "elementsproject/lightningd@",
        "elementsproject/lightningd:",
        "elementsproject/lightningd@sha256:abc@def",
        "elementsproject//lightningd",
        "/elementsproject/lightningd",
        "elementsproject/lightningd/",
        "elementsproject/../lightningd",
        "elementsproject/./lightningd",
        "docker.io/elementsproject/lightningd:a:b",
        ":v1",
        "elementsproject/lightningd@/../x",
        "elementsproject/lightningd@sha256:",
        "elementsproject/lightningd@x",
        "elementsproject/lightningd@sha256:0123abcd",
        &md5,
        "elementsproject/lightningd:..",
        "elementsproject/lightningd:.v1",
        &long_tag,
        "ElementsProject/lightningd",
        "elementsproject/lightningd_",
        "elementsproject/-lightningd",
        "bad_host.io/o/p",
    ] {
        assert!(
            matches!(
                cln.identify_image(&ck(), &u(bad)),
                ReplyMatch::Unreadable(Unreadable::BadToken)
            ),
            "{bad}"
        );
    }
    // A digest in capitals is not well formed either.
    let upper = format!("elementsproject/lightningd@sha256:{}", "0A".repeat(32));
    assert!(matches!(
        cln.identify_image(&ck(), &u(&upper)),
        ReplyMatch::Unreadable(Unreadable::BadToken)
    ));
    let ok_digest = format!("elementsproject/lightningd@sha256:{hex64}");
    let ok_both = format!("docker.io/elementsproject/lightningd:v26.06.9@sha256:{hex64}");
    let ok_512 = format!("elementsproject/lightningd@sha512:{}", "0a".repeat(64));
    for ok in [
        "elementsproject/lightningd",
        "elementsproject/lightningd:v26.06.9",
        "elementsproject/lightningd:v26.06.9-modded",
        &ok_digest,
        &ok_both,
        &ok_512,
    ] {
        assert!(cln.identify_image(&ck(), &u(ok)).is_read(), "{ok}");
    }
    // Well formed, but not this product's.
    for other in [
        "localhost:5000/elementsproject/lightningd:v1",
        "elementsproject/lightning__d",
    ] {
        assert!(
            matches!(cln.identify_image(&ck(), &u(other)), ReplyMatch::NoMatch),
            "{other}"
        );
    }
    // A wildcard covers one more repo name, never a deeper path or `..`.
    let wild = catalog::load(
        "one-svc",
        &replaced(
            &synthetic("one-svc"),
            "images = [\"docker.io/o/one-svc\"]",
            "images = [\"docker.io/o/one-svc-*\"]",
        ),
    )
    .unwrap();
    assert!(wild.identify_image(&ck(), &u("o/one-svc-x:1")).is_read());
    for deeper in ["o/one-svc-x/y", "docker.io/o/one-svc-x/y/z"] {
        assert!(
            matches!(wild.identify_image(&ck(), &u(deeper)), ReplyMatch::NoMatch),
            "{deeper}"
        );
    }
    assert!(matches!(
        wild.identify_image(&ck(), &u("o/one-svc-x/../y")),
        ReplyMatch::Unreadable(Unreadable::BadToken)
    ));
}

#[test]
fn a_secret_in_a_comment_is_refused() {
    // Codex r3 HIGH: comments are never parsed, but the file is embedded as written, so
    // the credential-shape scan runs over the raw text, every line.
    let lnd = text_of("lnd");
    let token = format!("ghp_{}", "a1B2".repeat(10));
    let lines = lnd.lines().count();
    let in_comment = format!("{lnd}# note: {token}\n");
    let e = load_error("lnd", &in_comment);
    assert!(
        e.contains(&format!("line {} has a secret shape", lines + 1)),
        "wrong source line for a comment token"
    );
    assert!(!e.contains(&token[..8]), "a comment token leaked");
    // A trailing comment on a value line, and a comment above the first line.
    refused(
        "lnd",
        &replaced(&lnd, "money = true", &format!("money = true # {token}")),
        "has a secret shape",
    );
    refused(
        "lnd",
        &format!("# {token}\n{lnd}"),
        "line 1 has a secret shape",
    );
    let Err(e) = catalog::scan_secret_shapes(&in_comment) else {
        panic!("secret scan accepted a comment token");
    };
    let e = e.to_string();
    assert!(
        e.contains("has a secret shape"),
        "wrong refusal for a comment token"
    );
    assert!(
        !format!("{e:?}").contains(&token),
        "the comment token leaked"
    );
    // The same for a 40-hex string in a comment (a fingerprint is only allowed as a value).
    refused(
        "lnd",
        &format!("{lnd}# {}\n", &"0123456789abcdef".repeat(3)[..40]),
        "has a secret shape",
    );
    // A catalog of files refuses it too, naming the file's slug.
    let Err(err) = catalog::load_all(&[("lnd", &in_comment)]) else {
        panic!("lnd: catalog load accepted a comment token");
    };
    let err = err.to_string();
    assert!(
        err.contains("lnd") && err.contains("secret shape"),
        "lnd: wrong refusal for a comment token"
    );
    // Plain comments are fine.
    validate(
        "lnd",
        &format!("{lnd}# a plain note, version 2.4.1 at 12:30\n"),
    )
    .unwrap();
}

#[test]
fn embedded_files_pass_the_raw_secret_scan() {
    // The text compiled into the binary is the raw file, comments included.
    for (id, text) in catalog::embedded_files() {
        assert!(
            catalog::scan_secret_shapes(text).is_ok(),
            "{id}: secret scan failed"
        );
    }
}

#[test]
fn citations_resolve_only_against_the_trusted_inventory() {
    // Codex r3 MED 6, Codex r4 MED 6: an example or port `source` is looked up in the
    // inventory of repo files (found without following symlinks, and only the lab's
    // compose file of `lab/`); it is never joined to a path or shown in a failure.
    let inv = inventory();
    assert!(inv.contains_key("lab/compose.yml"));
    assert!(inv.contains_key("fixtures/lab-recorded/manifest.toml"));
    assert_eq!(inv.keys().filter(|k| k.starts_with("lab/")).count(), 1);
    assert!(
        source_exists(&inv, "version.examples.source", 0, "lab/compose.yml")
            .unwrap()
            .is_some()
    );
    assert_eq!(
        source_exists(&inv, "version.examples.source", 0, "https://github.com/o/p").unwrap(),
        None
    );
    for bad in [
        "fixtures/QZXMARK",
        "../etc/passwd",
        "/etc/passwd",
        "fixtures/../Cargo.toml",
        "Cargo.toml",
        "fixtures",
        "lab/README.md",
    ] {
        let Err(e) = source_exists(&inv, "version.examples.source", 3, bad) else {
            panic!("version.examples.source (item 3): untrusted citation was accepted");
        };
        assert!(
            e.starts_with("version.examples.source (item 3)"),
            "wrong field or index for an untrusted citation"
        );
        assert!(
            !e.to_lowercase().contains("qzxmark") && !e.contains("passwd"),
            "version.examples.source (item 3): citation text leaked"
        );
    }
    // A symlink is not in the inventory, whatever it points at, and a folder that is a
    // symlink holds nothing.
    #[cfg(unix)]
    {
        let dir = std::env::temp_dir().join(format!("gd-inventory-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("real.txt"), "x").unwrap();
        std::os::unix::fs::symlink(root().join("Cargo.toml"), dir.join("sub/link.txt")).unwrap();
        std::os::unix::fs::symlink(dir.join("sub"), dir.join("linkdir")).unwrap();
        let mut found = BTreeMap::new();
        walk_files(&dir, "x", &mut found);
        assert_eq!(
            found.keys().cloned().collect::<Vec<_>>(),
            vec!["x/real.txt".to_string()]
        );
        fs::remove_dir_all(&dir).unwrap();

        // `fixtures` a symlink to a real folder holding a compose file: nothing under it.
        let t1 = std::env::temp_dir().join(format!("gd-inventory-a-{}", std::process::id()));
        let _ = fs::remove_dir_all(&t1);
        fs::create_dir_all(t1.join("elsewhere")).unwrap();
        fs::write(t1.join("elsewhere/compose.yml"), "x").unwrap();
        std::os::unix::fs::symlink(t1.join("elsewhere"), t1.join("fixtures")).unwrap();
        let got = inventory_at(&t1);
        fs::remove_dir_all(&t1).unwrap();
        assert!(got.is_empty(), "{:?}", got.keys().collect::<Vec<_>>());

        // A real `lab` with two files lists only the compose file.
        let t2 = std::env::temp_dir().join(format!("gd-inventory-b-{}", std::process::id()));
        let _ = fs::remove_dir_all(&t2);
        fs::create_dir_all(t2.join("lab")).unwrap();
        fs::write(t2.join("lab/compose.yml"), "x").unwrap();
        fs::write(t2.join("lab/other.yml"), "x").unwrap();
        let got = inventory_at(&t2);
        fs::remove_dir_all(&t2).unwrap();
        assert_eq!(
            got.keys().cloned().collect::<Vec<_>>(),
            vec!["lab/compose.yml".to_string()]
        );

        // `lab` a symlink to a real folder: nothing from lab.
        let t3 = std::env::temp_dir().join(format!("gd-inventory-c-{}", std::process::id()));
        let _ = fs::remove_dir_all(&t3);
        fs::create_dir_all(t3.join("elsewhere")).unwrap();
        fs::write(t3.join("elsewhere/compose.yml"), "x").unwrap();
        std::os::unix::fs::symlink(t3.join("elsewhere"), t3.join("lab")).unwrap();
        let got = inventory_at(&t3);
        fs::remove_dir_all(&t3).unwrap();
        assert!(got.is_empty(), "{:?}", got.keys().collect::<Vec<_>>());
    }
}

// ---------- round 5: compile-time guard, containers, grammars, redaction ----------

/// Twelve seed-phrase-like words, for building samples (never a real phrase).
const WORDS: [&str; 12] = [
    "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract", "absurd",
    "abuse", "access", "accident",
];

const TRAILING_PERIOD_SEED: &str = "format = 1\nsummary = \"abandon ability able about above absent  absorb abstract absurd abuse access accident.\"\n";

#[test]
fn the_seed_rule_reads_runs_the_way_the_loader_did() {
    let phrase = WORDS.join(" ");
    let note = |s: &str| format!("format = 1\nnote = \"{s}\"\n");
    let title = WORDS.map(|w| format!("{}{}", w[..1].to_ascii_uppercase(), &w[1..]));
    let numbered = WORDS
        .iter()
        .enumerate()
        .map(|(i, w)| {
            let punctuation = if i % 2 == 0 { ')' } else { '.' };
            format!("{}{punctuation} {w}", i + 1)
        })
        .collect::<Vec<_>>()
        .join(" ");
    let mut dotted = WORDS;
    dotted[5] = "absent.";
    let mut broken = WORDS;
    broken[4] = "x.y.z";
    for (label, text, line) in [
        ("trailing period", TRAILING_PERIOD_SEED.to_string(), 2),
        ("equals", note(&format!("seed={phrase}")), 2),
        ("leading period", note(&format!("x.{phrase}")), 2),
        ("parentheses", note(&format!("({phrase})")), 2),
        ("trailing suffix", note(&format!("{phrase}.x")), 2),
        ("title case", note(&title.join(" ")), 2),
        ("uppercase", note(&phrase.to_ascii_uppercase()), 2),
        ("numbering", note(&numbered), 2),
        ("raw whitespace", note(&WORDS.join("  \t\u{3000}")), 2),
        ("escaped newline", note(&WORDS.join(r"\n")), 2),
        ("continuation", "format = 1\nnote = \"\"\"abandon ability able about above absent \\\n    absorb abstract absurd abuse access accident.\"\"\"\n".to_string(), 3),
        ("leading hyphen", note(&format!("x-{phrase}")), 0),
        ("trailing hyphen", note(&format!("{phrase}-x")), 0),
        ("period after first word", note(&format!("abandon. {}", WORDS[1..].join(" "))), 0),
        ("period after sixth word", note(&dotted.join(" ")), 0),
        ("broken word", note(&broken.join(" ")), 0),
        ("prose", note("Read the docs. Then check every field against the vendor release notes before merging"), 0),
        ("umbrelos", "format = 1\ntodo = [\"confirm the project's own one-liner\", \"money: true because umbrelOS hosts the apps that hold the keys. Its advisory\"]\n".to_string(), 0),
    ] {
        // An escape is decoded only by the loader, not by the byte layer.
        let build = if label == "escaped newline" { 0 } else { line };
        assert_eq!(catalog::raw_credential_line(&text), build, "wrong seed guard line for {label}");
        let result = catalog::scan_secret_shapes(&text);
        if label == "trailing hyphen" {
            // Round 19: the key `note` and the eleven words after `=` are one run in the decoded
            // stream (a false refusal the loader accepts); the byte layer, which breaks the run at
            // `=`, still sees nothing.
            assert!(
                matches!(result, Err(e) if e.to_string().contains("seed-phrase-like words")),
                "the stream scan missed the key and eleven words"
            );
        } else if line == 0 {
            assert!(result.is_ok(), "seed loader refused {label}");
        } else {
            assert!(matches!(result, Err(e) if e.to_string().contains("seed-phrase-like words")), "wrong seed refusal for {label}");
        }
    }
}

#[test]
fn a_key_block_header_may_be_split_by_any_whitespace() {
    const K: &str = "-----";
    for (i, (text, line)) in [
        (
            format!("format = 1\nnote = \"\"\"{K}BEGIN RSA\nPRIVATE KEY\"\"\"\n"),
            3,
        ),
        (
            format!("format = 1\nnote = \"{K}BEGIN OPENSSH PRIVATE\\u00A0KEY\"\n"),
            // An escaped space: only the loader reads it.
            0,
        ),
        (
            format!("format = 1\nnote = \"{K}BEGIN\tEC PRIVATE  KEY\"\n"),
            2,
        ),
        (format!("format = 1\nnote = \"{K}BEGIN PUBLIC KEY\"\n"), 0),
        (
            format!("format = 1\nnote = \"{K}BEGIN RSA PRIVATEKEY\"\n"),
            0,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            catalog::raw_credential_line(&text),
            line,
            "wrong key block guard line for case {i}"
        );
        let result = catalog::scan_secret_shapes(&text);
        if i == 4 {
            // Round 19: the joined view reads `BEGIN RSA PRIVATEKEY` as a header (a false refusal).
            assert!(
                matches!(result, Err(e) if e.to_string().contains("secret shape")),
                "the stream scan missed a joined key header"
            );
        } else if line == 0 && i != 1 {
            assert!(result.is_ok(), "key block loader refused case {i}");
        } else {
            assert!(
                matches!(result, Err(e) if e.to_string().contains("private key block")),
                "wrong key block refusal for case {i}"
            );
        }
    }
}

#[test]
fn a_caller_supplied_name_never_reaches_an_error() {
    let lnd = text_of("lnd");
    let copy = |name: &str| replaced(&lnd, "id = \"lnd\"", &format!("id = \"{name}\""));
    let quiet_copy = |name: &str| {
        replaced(
            &copy(name),
            "feeds = [{ kind = \"atom\", url = \"https://security.lightning.engineering/feed.xml\" }]",
            "feeds = []",
        )
    };
    let name = "a".repeat(40);
    let Err(e) = catalog::load(&name, &copy(&name)) else {
        panic!("accepted a caller name with a secret shape");
    };
    assert!(
        !e.to_string().contains(&name),
        "Display leaked the caller name"
    );
    assert!(
        !format!("{e:?}").contains(&name),
        "Debug leaked the caller name"
    );
    assert!(
        e.to_string().starts_with("<entry>: "),
        "wrong redacted entry prefix"
    );

    let tapd = text_of("tapd");
    let t = replaced(&tapd, "id = \"tapd\"", "id = \"zz-new\"");
    let Err(e) = catalog::load_all(&[("zz-new", &t), ("zz-new", &t)]) else {
        panic!("accepted a duplicate caller name");
    };
    assert!(
        e.to_string() == "<entry>: the file is listed twice",
        "wrong duplicate entry error"
    );
    assert!(
        !format!("{e:?}").contains("zz-new"),
        "Debug leaked the duplicate name"
    );

    let Err(e) = catalog::load_all(&[("lnd", &lnd), ("zz-copy", &quiet_copy("zz-copy"))]) else {
        panic!("accepted a duplicate display name");
    };
    assert!(
        e.to_string() == "display name of `<entry>` is the same as `lnd`'s (compared without case)",
        "wrong duplicate display name error"
    );
    let debug = format!("{e:?}");
    assert!(
        !debug.contains("zz-copy") && debug.contains("lnd"),
        "wrong names in Debug"
    );

    let Err(e) = catalog::load_all(&[("lnd", &lnd), ("lnd", &lnd)]) else {
        panic!("accepted a duplicate inventory name");
    };
    assert!(
        e.to_string() == "lnd: the file is listed twice",
        "wrong inventory duplicate error"
    );
}

#[test]
fn credential_line_splits_words_on_unicode_whitespace() {
    // (separator, the byte layer refuses it, the loader refuses it): an escape is read only
    // by the loader, and a zero-width space is no separator in either.
    for (i, (separator, build, loader)) in [
        (r"\u00A0", false, true),
        ("\u{00a0}", true, true),
        ("\u{3000}", true, true),
        ("\u{2028}", true, true),
        ("\u{200b}", false, false),
    ]
    .into_iter()
    .enumerate()
    {
        let left = WORDS[..6].join(" ");
        let right = WORDS[6..].join(" ");
        let text = format!("note = \"{left}{separator}{right}\"\n");
        assert!(
            (catalog::raw_credential_line(&text) != 0) == build,
            "wrong seed guard result for case {i}"
        );
        assert!(
            catalog::scan_secret_shapes(&text).is_err() == loader,
            "wrong runtime scan result for case {i}"
        );
    }
}

/// One synthetic sample per credential rule, built from pieces: (rule, sample line).
fn credential_samples() -> Vec<(&'static str, String)> {
    let words = WORDS.join(" ");
    vec![
        ("T0 control byte", "note = \"a\u{1}b\"".to_string()),
        (
            "T1 long hex",
            format!("k = \"{}\"", "0123456789abcdef".repeat(4)),
        ),
        ("T3 macaroon", format!("k = \"AgE{}\"", "a".repeat(30))),
        ("T3 macaroon F", format!("k = \"AgF{}\"", "a".repeat(30))),
        (
            "T4 extended key",
            format!("k = \"x{}{}\"", "pub", "A".repeat(20)),
        ),
        (
            "T4 private extended key",
            format!("k = \"Z{}{}\"", "prv", "B".repeat(20)),
        ),
        ("T5 nsec", format!("k = \"{}1{}\"", "nsec", "q".repeat(20))),
        (
            "T5 nsec upper",
            format!("k = \"{}1{}\"", "NSEC", "Q".repeat(20)),
        ),
        (
            "T5 nsec mixed",
            format!("k = \"{}1{}\"", "nSeC", "qQ".repeat(10)),
        ),
        (
            "T6 key block",
            format!("{}BEGIN {}KEY", "-----", "OPENSSH PRIVATE "),
        ),
        (
            "T7 cashu",
            format!("k = \"{}A{}\"", "cashu", "b".repeat(10)),
        ),
        (
            "T7 cashu B",
            format!("k = \"{}B{}\"", "cashu", "b".repeat(10)),
        ),
        (
            "T8 github",
            format!("k = \"{}_{}\"", "ghp", "a1B2".repeat(8)),
        ),
        (
            "T8 github pat",
            format!("k = \"{}_{}\"", "github_pat", "a".repeat(20)),
        ),
        ("T9 aws", format!("k = \"{}{}\"", "AKIA", "A".repeat(16))),
        ("T10 sk", format!("k = \"{}-{}\"", "sk", "a".repeat(20))),
        ("T11 invoice", format!("k = \"{}{}\"", "lnbc", "1pabc")),
        (
            "T11 invoice upper",
            format!("k = \"{}{}\"", "LNBC", "1PABC"),
        ),
        (
            "T11 invoice regtest",
            format!("k = \"{}{}\"", "lnbcrt", "1pabc"),
        ),
        ("T12 onion", format!("k = \"abc{}\"", ".onion")),
        ("T12 onion upper", format!("k = \"abc{}\"", ".ONION")),
        ("T13 rune", format!("k = \"{}\"", "xY7".repeat(14))),
        ("S seed", format!("k = \"{words}\"")),
        ("S seed in a comment", format!("# {}", WORDS.join(", "))),
        (
            "S JSON seed array",
            format!(
                "x = '{{\"cipher_seed_mnemonic\":[{}]}}'",
                WORDS.map(|w| format!("\"{w}\"")).join(",")
            ),
        ),
    ]
}

#[test]
fn credential_line_finds_every_shape() {
    // Codex r4 HIGH, Opus r4 L2: one const-evaluable scan, shared by the build and the loader.
    let lnd = text_of("lnd");
    for (rule, sample) in credential_samples() {
        let text = format!("format = 1\nid = \"x\"\n{sample}\n");
        assert_eq!(catalog::raw_credential_line(&text), 3, "{rule}");
        let in_comment = format!("{lnd}\n# {sample}\n");
        let e = catalog::load("lnd", &in_comment)
            .err()
            .unwrap_or_else(|| panic!("{rule}: catalog load accepted a comment token"))
            .to_string();
        assert!(e.contains("has a secret shape"), "{rule}: wrong refusal");
    }
    // A 40-hex value is not a hit for the byte layer (the loader refuses one in a comment).
    assert_eq!(
        catalog::raw_credential_line(&format!("a = \"{}\"\n", "ab".repeat(20))),
        0
    );
    let forty = format!("{lnd}\n# {}\n", "ab".repeat(20));
    assert!(
        catalog::load("lnd", &forty).is_err(),
        "the loader accepted a 40-hex comment"
    );

    // A word grid split across three comment lines: the hit ends on line 3 of the block.
    let grid = "# abandon ability able about\n# above absent absorb abstract\n# absurd abuse access accident\n";
    assert_eq!(catalog::raw_credential_line(grid), 3);
    // The same, with a value line and a blank line between the comment lines.
    let spread = "# abandon ability able about\nid = \"x\"\n# above absent absorb abstract\n\n# absurd abuse access accident\n";
    // The byte layer reads no TOML, so the `id = "x"` line keeps the words apart; the loader
    // drops every key and value (by the `toml` crate's spans) and reads the comments as one text.
    assert_eq!(catalog::raw_credential_line(spread), 0);
    // A numbered list of twelve words.
    let numbered: String = WORDS
        .iter()
        .enumerate()
        .map(|(i, w)| format!("{}. {w}", i + 1))
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        catalog::raw_credential_line(&format!("format = 1\nid = \"x\"\n# {numbered}\n")),
        3
    );
    // The split cases are refused by the loader too.
    for (label, text) in [("grid", grid), ("spread", spread)] {
        let e = catalog::load("lnd", &format!("{lnd}{text}"))
            .err()
            .unwrap_or_else(|| panic!("{label}: catalog load accepted a comment seed"))
            .to_string();
        assert!(e.contains("has a secret shape"), "{label}: wrong refusal");
    }

    // Clean text is clean: every embedded file, and plain comments.
    for (id, text) in catalog::embedded_files() {
        assert_eq!(catalog::raw_credential_line(text), 0, "{id}");
    }
    for clean in [
        "# a plain note, version 2.4.1 at 12:30\n",
        "# Bitcoin Core. Format: catalog/README.md. Checked by crates/gd-core/tests/catalog.rs.\n",
    ] {
        assert_eq!(catalog::raw_credential_line(clean), 0, "{clean}");
    }
}

#[test]
fn every_embedded_file_loads_through_the_loader() {
    // The compile-time byte layer reads no TOML escapes; this test is the backstop: every
    // embedded catalog file goes through the real loader (the `toml` parse and the full
    // secret scan on every decoded string, key and comment), alone and together.
    for (id, text) in catalog::embedded_files() {
        catalog::load(id, text).unwrap_or_else(|e| panic!("{id}: {e}"));
        catalog::scan_secret_shapes(text).unwrap_or_else(|e| panic!("{id}: {e}"));
    }
    assert!(
        catalog::embedded().is_ok(),
        "the embedded catalog does not load"
    );
}

#[test]
fn embedded_files_are_checked_at_compile_time() {
    // The `include_str!` is inside the one macro that also asserts the scan at compile
    // time, and every embedded file goes through that macro.
    let src = read("crates/gd-core/src/catalog_files.rs");
    assert_eq!(src.matches("include_str!(").count(), 1);
    assert_eq!(src.matches("entry!(\"").count(), entry_files().len());
    assert!(src.contains("credential_line(TEXT) == 0"));
}

#[test]
fn a_seed_over_the_lines_of_a_string_is_refused() {
    // Opus r4 L2: a multi-line string value holds a 12-word seed, words split over lines.
    let lnd = text_of("lnd");
    let multi = format!(
        "licence = \"\"\"\n{}\n{}\n{}\"\"\"",
        WORDS[..4].join(" "),
        WORDS[4..8].join(" "),
        WORDS[8..].join(" ")
    );
    let text = replaced(&lnd, "licence = \"MIT\"", &multi);
    let e = load_error("lnd", &text);
    assert!(
        e.contains("has a secret shape"),
        "wrong refusal for a multiline seed"
    );
    assert!(!e.contains("abandon"), "a seed word leaked");
}

#[test]
fn a_bare_plain_reply_needs_a_permitted_major() {
    // Codex r4 MED 3: a regex that reads a bare plain version no sweep sees still has an
    // explicit, empty set of permitted majors, so a bare reply is refused.
    let cln = text_of("core-lightning");
    let shipped_regex = r"regex = '^v(?P<version>\d+\.\d+(?:\.\d+)?(?:rc\d+)?(?:-\d+-g[0-9a-f]{7,})?(?:-modded)?)$'";
    let text = replaced(
        &cln,
        shipped_regex,
        r"regex = '^v?(?P<version>26\.06\.9|[78]\.19\.0)$'",
    );
    let e = catalog::load("core-lightning", &text).unwrap();
    let k = ep();
    let proof = identified(&e, "");
    for (i, bare) in ["7.19.0", "8.19.0", "26.06.9"].into_iter().enumerate() {
        assert!(
            proof.read_version(&k, &u(bare)) == VersionMatch::Unreadable(Unreadable::NotAVersion),
            "case {i}: version"
        );
    }
    assert!(
        proof.read_version(&k, &u("v26.06.9")).read() == Some("26.06.9"),
        "case 0: version"
    );
    // A prefixed reply is allowed by design: the entry's own regex decides.
    assert!(
        proof.read_version(&k, &u("v7.19.0")).read() == Some("7.19.0"),
        "case 0: version"
    );
    // The shipped entry reads its prefixed form and refuses the bare one.
    let cat = catalog::embedded().unwrap();
    let proof = identified(cat.get("core-lightning").unwrap(), "");
    assert!(
        proof.read_version(&k, &u("v26.06.9")).read() == Some("26.06.9"),
        "case 0: version"
    );
    assert!(
        proof.read_version(&k, &u("26.06.9")) == VersionMatch::Unreadable(Unreadable::NotAVersion),
        "case 1: version"
    );
    // strfry is in PLAIN_VERSION_OK: its bare version is read.
    let fry = cat.get("strfry").expect("case 0: entry");
    let (identity, read) = fry.identify_and_read_reply(
        &ep(),
        &apart(fry),
        &strfry_document(STRFRY_SOFTWARE, "1.1.2"),
    );
    assert!(identity.is_read(), "case 0: identity");
    assert!(
        read.as_ref().and_then(VersionMatch::read) == Some("1.1.2"),
        "case 0: version read"
    );
}

#[test]
fn round_28_internal_name_apexes_are_refused() {
    let base = synthetic("fake-service");
    let repo = "repo = \"https://github.com/o/fake-service\"";
    let with_website = |site| replaced(&base, repo, &format!("{repo}\nwebsite = \"{site}\""));
    for (n, site) in [
        "https://home.arpa/",
        "https://nip.io/",
        "https://lvh.me/",
        "https://x.home.arpa/",
    ]
    .into_iter()
    .enumerate()
    {
        let result = catalog::load("fake-service", &with_website(site));
        assert!(
            matches!(result, Err(e) if e.to_string().contains("upstream.website")
                && e.to_string().contains("URL names an internal host or an IP address")),
            "case {n}: upstream.website"
        );
    }
    assert!(
        catalog::load("fake-service", &with_website("https://notnip.io/")).is_ok(),
        "case 4: upstream.website"
    );
}

#[test]
fn urls_follow_one_https_grammar() {
    // Codex r4 MED 4 and Opus r4 L1: one path grammar for every URL, strict repo names, and
    // a website on any subdomain of a code host must be exactly the repo.
    let lnd = text_of("lnd");
    let feed = "release_feed = \"https://github.com/lightningnetwork/lnd/releases.atom\"";
    let backslash = r"https://github.com/lightningnetwork/lnd\issues\1";
    let e = load_error(
        "lnd",
        &replaced(
            &lnd,
            feed,
            &format!("{feed}\nrelated_repos = ['{backslash}']"),
        ),
    );
    assert!(
        e.contains("upstream.related_repos"),
        "lnd: wrong refusal for upstream.related_repos"
    );
    assert!(
        !e.contains("issues"),
        "lnd: upstream.related_repos text leaked"
    );
    let old_feeds =
        "feeds = [{ kind = \"atom\", url = \"https://security.lightning.engineering/feed.xml\" }]";
    let e = load_error(
        "lnd",
        &replaced(
            &lnd,
            old_feeds,
            &format!("feeds = [{{ kind = \"markdown-repo\", url = '{backslash}' }}]"),
        ),
    );
    assert!(
        e.contains("advisories.feeds.url"),
        "lnd: wrong refusal for advisories.feeds.url"
    );
    assert!(
        !e.contains("issues"),
        "lnd: advisories.feeds.url text leaked"
    );
    for bad in [
        "//releases.atom",
        "/releases.atom;x",
        "/a:b",
        "/a//b",
        "/a/%2e",
    ] {
        let text = replaced(
            &lnd,
            feed,
            &format!("release_feed = \"https://github.com/lightningnetwork/lnd{bad}\""),
        );
        let e = load_error("lnd", &text);
        assert!(
            e.contains("upstream.release_feed"),
            "{bad}: wrong refusal for upstream.release_feed"
        );
    }
    let slash = replaced(
        &lnd,
        feed,
        "release_feed = \"https://github.com/lightningnetwork/lnd//releases.atom\"",
    );
    refused("lnd", &slash, "URL path must be /-separated segments");
    refused(
        "lnd",
        &replaced(
            &lnd,
            feed,
            "release_feed = \"https://github.com/lightningnetwork/lnd/releases.atom;x\"",
        ),
        "URL path must be /-separated segments",
    );
    // Repo URLs: forge-style names.
    let long_owner = "o".repeat(40);
    for bad in [
        "https://github.com/-o/p".to_string(),
        "https://github.com/lightningnetwork/..".to_string(),
        format!("https://github.com/{long_owner}/p"),
        "https://github.com/lightningnetwork/lnd/".to_string(),
        "https://github.com/a/b/c".to_string(),
    ] {
        let text = replaced(&lnd, feed, &format!("{feed}\nrelated_repos = [\"{bad}\"]"));
        let e = load_error("lnd", &text);
        assert!(
            e.contains("repo URL must be https://host/owner/repo with forge-style names"),
            "lnd: wrong refusal for upstream.related_repos"
        );
    }
    // A website on a subdomain of a code host is not the repo.
    let base = synthetic("cb-svc").replace("github.com", "codeberg.org");
    let repo = "repo = \"https://codeberg.org/o/cb-svc\"";
    for site in [
        "https://www.codeberg.org/o/cb-svc",
        "https://www.codeberg.org",
    ] {
        refused(
            "cb-svc",
            &replaced(&base, repo, &format!("{repo}\nwebsite = \"{site}\"")),
            "upstream.website",
        );
    }
    validate(
        "cb-svc",
        &replaced(
            &base,
            repo,
            &format!("{repo}\nwebsite = \"https://codeberg.org/o/cb-svc\""),
        ),
    )
    .unwrap();
    // Every shipped entry still loads.
    catalog::embedded().unwrap();
}

/// Where a string sits in a TOML value: a key or an array index.
#[derive(Clone)]
enum Seg {
    Key(String),
    Idx(usize),
}

fn string_leaves(v: &Value, path: &mut Vec<Seg>, out: &mut Vec<Vec<Seg>>) {
    match v {
        Value::String(_) => out.push(path.clone()),
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                path.push(Seg::Idx(i));
                string_leaves(x, path, out);
                path.pop();
            }
        }
        Value::Table(t) => {
            for (k, x) in t {
                path.push(Seg::Key(k.clone()));
                string_leaves(x, path, out);
                path.pop();
            }
        }
        _ => {}
    }
}

fn leaf_mut<'a>(root: &'a mut Value, path: &[Seg]) -> &'a mut Value {
    let mut cur = root;
    for seg in path {
        cur = match (seg, cur) {
            (Seg::Key(k), Value::Table(t)) => t.get_mut(k).unwrap(),
            (Seg::Idx(i), Value::Array(a)) => a.get_mut(*i).unwrap(),
            _ => panic!("the path does not fit the value"),
        };
    }
    cur
}

#[test]
fn errors_carry_only_slug_field_and_index() {
    // Codex r4 MED 7: one redaction rule. Every string of four entries is replaced by a
    // marker, and extended by it; whatever loader error comes out, alone or across two
    // entries, never carries the marker.
    let other = "nutshell";
    let other_text = text_of(other);
    let marker = "qzxmark";
    let mut checked = 0usize;
    for stem in ["lnd", "core-lightning", "strfry", "bitcoin-core"] {
        let table =
            parse_table(&text_of(stem), stem).unwrap_or_else(|_| panic!("{stem}: not valid TOML"));
        let mut leaves = Vec::new();
        string_leaves(&Value::Table(table.clone()), &mut Vec::new(), &mut leaves);
        assert!(!leaves.is_empty());
        for path in &leaves {
            for append in [false, true] {
                let mut root = Value::Table(table.clone());
                let leaf = leaf_mut(&mut root, path);
                let old = leaf.as_str().unwrap().to_string();
                *leaf = Value::String(if append {
                    format!("{old}{marker}")
                } else {
                    marker.to_string()
                });
                let text = toml::to_string(&root).unwrap();
                let errors = match catalog::load(stem, &text) {
                    Err(e) => vec![e],
                    Ok(_) => catalog::load_all(&[(stem, &text), (other, &other_text)])
                        .err()
                        .into_iter()
                        .collect(),
                };
                for e in errors {
                    checked += 1;
                    for shown in [e.to_string(), format!("{e:?}")] {
                        assert!(
                            !shown.to_lowercase().contains(marker),
                            "{stem}: a value leaked"
                        );
                    }
                }
            }
        }
    }
    assert!(checked > 100, "{checked}");

    // Cross-entry cases: the message names the field and the item, never the value.
    let lnd = text_of("lnd");
    let nut = text_of(other);
    let mutate = |text: &str, from: &str, to: &str| replaced(text, from, to);
    let bundles = mutate(
        &lnd,
        "licence = \"MIT\"\n",
        "licence = \"MIT\"\nbundles = [\"qzxmark\"]\n",
    );
    let fork = mutate(
        &lnd,
        "licence = \"MIT\"\n",
        "licence = \"MIT\"\nfork_of = \"qzxmark\"\n",
    );
    let alias_lnd = mutate(&lnd, "aliases = []", "aliases = [\"qzxmark\"]");
    let alias_nut = mutate(
        &nut,
        "aliases = [\"cashu-nutshell-mint\"]",
        "aliases = [\"qzxmark\"]",
    );
    for (files, names) in [
        (vec![("lnd", &bundles), (other, &nut)], "bundles item 0"),
        (vec![("lnd", &fork), (other, &nut)], "fork_of"),
        (
            vec![("lnd", &alias_lnd), (other, &alias_nut)],
            "aliases item 0",
        ),
    ] {
        let pairs: Vec<(&str, &str)> = files.iter().map(|(n, t)| (*n, t.as_str())).collect();
        let Err(e) = catalog::load_all(&pairs) else {
            panic!("catalog load accepted a marker");
        };
        for shown in [e.to_string(), format!("{e:?}")] {
            assert!(
                !shown.to_lowercase().contains(marker),
                "a marker leaked (wanted {names})"
            );
        }
        assert!(
            e.to_string().contains(names),
            "wrong refusal (wanted {names})"
        );
    }
}

#[test]
fn judge_messages_never_print_reply_text() {
    // Codex r4 MED 8: the judge's own failures name entries and indexes, never reply text.
    let mut lnd = parse_table(&text_of("lnd"), "lnd").expect("lnd: not valid TOML");
    lnd.get_mut("version")
        .unwrap()
        .as_table_mut()
        .unwrap()
        .insert(
            "regex".into(),
            Value::String("^(?P<version>[a-z0-9.-]{1,64})$".into()),
        );
    let entries = BTreeMap::from([("lnd".to_string(), lnd)]);
    let rec = [Recorded {
        service: "svc".into(),
        id: "other".into(),
        raw: "qzxmark.1".into(),
        version: "x".into(),
        call: String::new(),
    }];
    let Err(e) = check_negative(&entries, &rec) else {
        panic!("lnd: the judge accepted a cross-entry reply");
    };
    assert!(
        e.contains("lnd") && e.contains("recording 0"),
        "lnd: refusal must name recording 0"
    );
    assert!(
        !e.contains("qzxmark") && e.contains("another service"),
        "lnd: wrong refusal for a cross-entry reply"
    );
}

#[test]
fn seeds_in_arrays_and_split_values_are_refused() {
    // Codex r5 HIGH, Opus r5 L1 and L2: the seed rule runs over the whole text, and a
    // line-ending backslash joins a value back together before the token rules run.
    let lnd = text_of("lnd");
    let quoted: Vec<String> = WORDS.iter().map(|w| format!("\"{w}\"")).collect();
    let json = format!("{{\"cipher_seed_mnemonic\":[{}]}}", quoted.join(","));
    let multi = format!(
        "licence = \"\"\"\n{}\n{}\n{}\"\"\"\n",
        WORDS[..4].join(" "),
        WORDS[4..8].join(" "),
        WORDS[8..].join(" ")
    );
    let continued_mac = format!(
        "summary = \"\"\"\\\n  AgE{}\\\n  {}\"\"\"\n",
        "a".repeat(15),
        "a".repeat(15)
    );
    let continued_hex = format!(
        "summary = \"\"\"\\\n  {}\\\n  {}\"\"\"\n",
        "0a".repeat(16),
        "1b".repeat(16)
    );
    let array_value = format!("summary = '[{}]'\n", quoted.join(","));
    let braces = format!("summary = \"{{{}}}\"\n", WORDS.join(";"));
    for (what, text, byte_layer) in [
        ("a JSON seed in a comment", format!("# {json}\n"), true),
        ("a seed array in a value", array_value, true),
        ("a seed over the lines of a string", multi, true),
        // The byte layer reads no continuation: only the loader joins this token.
        ("a macaroon over a continuation", continued_mac, false),
        ("hex over a continuation", continued_hex, true),
        ("a seed in braces", braces, true),
    ] {
        assert!(
            (catalog::raw_credential_line(&format!("format = 1\n{text}")) != 0) == byte_layer,
            "{what}: wrong result from the byte layer"
        );
        let e = catalog::load("lnd", &format!("{lnd}{text}"));
        let shown = e
            .as_ref()
            .err()
            .map(ToString::to_string)
            .unwrap_or_default();
        assert!(
            shown.contains("has a secret shape"),
            "{what}: wrong refusal"
        );
        assert!(!shown.contains("abandon"), "{what}: a word leaked");
    }
    // A plain wrapped sentence or an ordinary continuation is still fine.
    for clean in [
        "summary = \"\"\"\\\n  one two\\\n  three\"\"\"\n",
        "# note: the list is [\"a\", \"b\"] and {x: y}\n",
    ] {
        assert_eq!(catalog::raw_credential_line(clean), 0, "{clean}");
    }
}

/// What needs a TOML decoder (escapes, continuations) is caught by the loader, not by the
/// compile-time byte layer; this is the moved half of the old compile-fail cases.
#[test]
fn the_loader_reads_toml_strings_as_toml_does() {
    let hex = format!(
        "format = 1\nnote = \"{}\\u0061{}\"\n",
        "0".repeat(32),
        "0".repeat(31)
    );
    for (label, text, expected) in [
        (
            "continuation",
            "format = 1\nlicence = \"\"\"abandon ability able about above ab\\\nsent absorb abstract absurd abuse access accident\"\"\"\n",
            3,
        ),
        (
            "indented continuation",
            "format = 1\nlicence = \"\"\"abandon ability able about above ab\\\n      sent absorb abstract absurd abuse access accident\"\"\"\n",
            3,
        ),
        (
            "CRLF continuation",
            "format = 1\r\nlicence = \"\"\"abandon ability able about above ab\\  \r\n  sent absorb abstract absurd abuse access accident\"\"\"\r\n",
            3,
        ),
        (
            "blank line in continuation",
            "format = 1\nlicence = \"\"\"abandon ability able about above ab\\\n\n   sent absorb abstract absurd abuse access accident\"\"\"\n",
            4,
        ),
        (
            "four-digit escape",
            "format = 1\nnote = \"abandon ability able about above ab\\u0073ent absorb abstract absurd abuse access accident\"\n",
            2,
        ),
        (
            "eight-digit escape",
            "format = 1\nnote = \"abandon ability able about above ab\\U00000073ent absorb abstract absurd abuse access accident\"\n",
            2,
        ),
        (
            "two-digit escape",
            "format = 1\nnote = \"abandon ability able about above ab\\x73ent absorb abstract absurd abuse access accident\"\n",
            2,
        ),
        (
            "multiline escape",
            "format = 1\nnote = \"\"\"abandon ability able about above ab\\u0073ent absorb abstract absurd abuse access accident\"\"\"\n",
            2,
        ),
        ("hex run with escape", hex.as_str(), 2),
        (
            "hash in a string",
            "format = 1\nnote = \"# abandon ability able about above ab\\u0073ent absorb abstract absurd abuse access accident\"\n",
            2,
        ),
        (
            "escaped quotes",
            "format = 1\nnote = \"say \\\"hi\\\" abandon ability able about above ab\\u0073ent absorb abstract absurd abuse access accident\"\n",
            2,
        ),
        (
            "comment",
            "format = 1\nnote = \"\\u0041\" # abandon ability able about above ab\\u0073ent absorb abstract absurd abuse access accident\n",
            0,
        ),
        (
            "literal escape",
            "format = 1\nre = 'abandon ability able about above ab\\u0073ent absorb abstract absurd abuse access accident'\n",
            0,
        ),
        (
            "literal continuation",
            "format = 1\nre = '''abandon ability able about above ab\\\nsent absorb abstract absurd abuse access accident'''\n",
            0,
        ),
        (
            "escaped backslash",
            "format = 1\nlicence = \"\"\"abandon ability able about above ab\\\\\nsent absorb abstract absurd abuse access accident\"\"\"\n",
            0,
        ),
        ("escape control", "format = 1\nnote = \"a\\eb\"\n", 2),
        ("backspace control", "format = 1\nnote = \"a\\bb\"\n", 2),
        ("tab and newline", "format = 1\nnote = \"a\\tb\\nc\"\n", 0),
        (
            "invalid escapes",
            "format = 1\nnote = \"\\u12 \\uD800 \\U00110000 \\xZZ \\q caf\\u00e9\"\n",
            0,
        ),
        (
            "four closing quotes",
            "format = 1\nlicence = \"\"\"x\"\"\"\"\nnote = \"abandon ability able about above ab\\u0073ent absorb abstract absurd abuse access accident\"\n",
            3,
        ),
        (
            "literal delimiters inside basic string",
            "format = 1\nnote = \"''' abandon ability able about above ab\\u0073ent absorb abstract absurd abuse access accident\"\n",
            2,
        ),
    ] {
        // The byte layer reads no TOML: it never refuses what has no secret once decoded.
        if expected == 0 {
            assert_eq!(catalog::raw_credential_line(text), 0, "{label}");
        }
        if expected != 0 {
            let err = catalog::scan_secret_shapes(text)
                .err()
                .unwrap_or_else(|| panic!("{label}: the loader accepted a secret shape"))
                .to_string();
            assert!(err.contains("has a secret shape"), "{label}: wrong refusal");
            assert!(!err.contains("abandon"), "{label}: a word leaked");
        }
    }
}

#[test]
fn a_partial_capture_cannot_make_a_bare_reply_readable() {
    // Codex r5 MED 1: `7.26.06.9` is a bare numeric reply whatever the regex captured,
    // so its major (7) must be permitted; Core Lightning permits none.
    let cln = text_of("core-lightning");
    let shipped_regex = r"regex = '^v(?P<version>\d+\.\d+(?:\.\d+)?(?:rc\d+)?(?:-\d+-g[0-9a-f]{7,})?(?:-modded)?)$'";
    let text = replaced(
        &cln,
        shipped_regex,
        r"regex = '^(?:v|7\.)(?P<version>26\.06\.9)$'",
    );
    let e = catalog::load("core-lightning", &text).unwrap();
    let proof = identified(&e, "");
    assert!(
        proof.read_version(&ep(), &u("v26.06.9")).read() == Some("26.06.9"),
        "case 0: version"
    );
    assert!(
        !matches!(
            proof.read_version(&ep(), &u("7.26.06.9")),
            VersionMatch::Read(_)
        ),
        "a bare reply with an unpermitted major was read"
    );
    // The same at the pattern level, with an empty set.
    let re = Pattern::new_version(r"^(?:v|7\.)(?P<version>26\.06\.9)$").unwrap();
    assert!(matches!(
        re.version(&u("v26.06.9")),
        ReplyMatch::Read("26.06.9")
    ));
}

#[test]
fn a_digits_only_reply_cannot_skip_the_permitted_majors() {
    let cln = text_of("core-lightning");
    let shipped_regex = r"regex = '^v(?P<version>\d+\.\d+(?:\.\d+)?(?:rc\d+)?(?:-\d+-g[0-9a-f]{7,})?(?:-modded)?)$'";
    let text = replaced(
        &cln,
        shipped_regex,
        r"regex = '^v?(?P<version>26\.06\.9|7)$'",
    );
    let entry = catalog::load("core-lightning", &text).unwrap();
    let proof = identified(&entry, "");
    for bare in ["7", "26.06.9"] {
        assert!(
            !matches!(proof.read_version(&ep(), &u(bare)), VersionMatch::Read(_)),
            "a bare reply was read: {bare}"
        );
    }
    assert!(
        proof.read_version(&ep(), &u("v26.06.9")).read() == Some("26.06.9"),
        "case 0: version"
    );
    assert!(
        proof.read_version(&ep(), &u("v7")).read() == Some("7"),
        "case 1: version"
    );
}

#[test]
fn catalog_examples_use_the_final_version_pattern() {
    let cln = text_of("core-lightning");
    let shipped_regex = r"regex = '^v(?P<version>\d+\.\d+(?:\.\d+)?(?:rc\d+)?(?:-\d+-g[0-9a-f]{7,})?(?:-modded)?)$'";
    let text = replaced(
        &cln,
        shipped_regex,
        r"regex = '^v?(?P<version>26\.06\.9|7)$'",
    );
    let text = replaced(
        &text,
        "[advisories]",
        concat!(
            "[[version.examples]]\n",
            "raw = \"7\"\n",
            "version = \"7\"\n",
            "source = \"fixtures/lab-recorded/manifest.toml\"\n\n",
            "[advisories]"
        ),
    );
    let Err(e) = catalog::load("core-lightning", &text) else {
        panic!("core-lightning: version.examples[2] was accepted");
    };
    assert!(
        e.to_string()
            .starts_with("core-lightning: version.examples[2].raw: the regex does not read it"),
        "core-lightning: version.examples[2] failed for the wrong reason"
    );
}

#[cfg(unix)]
#[test]
fn catalog_inventory_refuses_symlinks() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("catalog-inventory-{}", std::process::id()));
    let link = dir.with_file_name(format!("catalog-inventory-{}-link", std::process::id()));
    let _ = fs::remove_file(&link);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir(&dir).expect("could not create catalog test directory");
    fs::write(dir.join("plain.toml"), "format = 1\n").expect("could not write catalog test file");
    let plain = catalog_inventory(&dir);
    std::os::unix::fs::symlink("plain.toml", dir.join("linked.toml"))
        .expect("could not create catalog test symlink");
    let result = catalog_inventory(&dir);
    std::os::unix::fs::symlink(&dir, &link).expect("could not create catalog folder symlink");
    let linked_dir = catalog_inventory(&link);
    let _ = fs::remove_file(&link);
    let _ = fs::remove_dir_all(&dir);
    assert!(
        matches!(plain, Ok(items) if items.len() == 1 && items[0].0 == "plain"),
        "catalog inventory did not list the regular file"
    );
    assert!(
        matches!(result, Err(e) if e == "catalog/ holds something that is not a regular file"),
        "catalog inventory did not refuse the symlink"
    );
    assert!(
        matches!(linked_dir, Err(e) if e == "catalog/ is not a real folder"),
        "catalog inventory gave the wrong error for a folder symlink"
    );
}

#[test]
fn image_patterns_follow_the_runtime_grammar() {
    for images in [
        r#"images = ["docker.io/elementsproject//lightningd"]"#,
        r#"images = ["docker.io/elementsproject//*"]"#,
    ] {
        load_refused(
            "core-lightning",
            r#"images = ["docker.io/elementsproject/lightningd"]"#,
            images,
            "image must be in normalised form",
        );
    }
    let lnd = text_of("lnd");
    catalog::load(
        "lnd",
        &replaced(
            &lnd,
            r#"images = ["docker.io/lightninglabs/lnd"]"#,
            r#"images = ["docker.io/lightninglabs/lnd-*"]"#,
        ),
    )
    .unwrap();
}

#[test]
fn the_lab_judge_starts_from_the_compose_text() {
    let text = read(LAB_FILE);
    let entries = entries();
    assert!(check_lab(&entries, &lab_services_from(&text).unwrap()).is_ok());
    let mut lines = text
        .lines()
        .filter(|line| line.trim().starts_with("image: lightninglabs/lnd@"));
    let line = lines.next().expect("the LND image line is missing");
    assert!(
        lines.next().is_none(),
        "there is more than one LND image line"
    );
    for (label, image) in [
        (
            "short digest",
            "    image: lightninglabs/lnd@sha256:00".to_string(),
        ),
        (
            "upper-case path",
            line.replace("lightninglabs/lnd", "LightningLabs/lnd"),
        ),
    ] {
        let edited = text.replacen(line, &image, 1);
        let err = check_lab(&entries, &lab_services_from(&edited).unwrap())
            .err()
            .unwrap_or_else(|| panic!("{label}: the lab judge accepted an invalid image"));
        assert!(err.contains("recognize.images"), "{label}: wrong refusal");
        assert!(
            !err.contains("sha256") && !err.contains("lightninglabs"),
            "{label}: image text leaked"
        );
    }
}

#[test]
fn judge_parsers_never_print_their_input() {
    let source = read("crates/gd-core/tests/catalog.rs");
    for (needle, expected) in [
        (concat!("from_", "str"), 3),
        (concat!("YamlLoader::load_from_", "str("), 1),
        (concat!("parse::<", "Table>"), 0),
        (concat!("parse::<", "toml"), 0),
        (concat!("parse::<", "serde_json"), 0),
        (concat!("expect_", "err("), 0),
        (concat!("unwrap_", "err("), 0),
    ] {
        assert_eq!(source.matches(needle).count(), expected, "{needle}");
    }
    for helper in ["parse_table", "parse_json", "parse_yaml"] {
        let signature = format!("fn {helper}(");
        let (_, body) = source
            .split_once(&signature)
            .expect("a parser helper is missing");
        let (body, _) = body
            .split_once("\n}")
            .expect("a parser helper body is missing");
        assert!(
            body.contains(concat!("map_err(", "|_|")),
            "{helper}: parser errors must be redacted"
        );
    }
}

#[test]
fn a_malformed_toml_file_is_never_printed() {
    let bad = format!("{}\n# qzxmark\n[unterminated\n", text_of("lnd"));
    assert!(
        matches!(parse_table(&bad, "lnd"), Err(m) if m == "lnd: not valid TOML"),
        "wrong TOML refusal"
    );
    let Err(err) = validate("lnd", &bad) else {
        panic!("validate accepted malformed TOML");
    };
    assert!(
        !err.contains("qzxmark") && !err.contains("unterminated"),
        "validate leaked TOML text"
    );

    let bad = format!(
        "{}\n# qzxmark\n[unterminated\n",
        read("fixtures/expected-matches.toml")
    );
    assert!(
        matches!(judge_b_products_from(&bad), Err(m) if m == "fixtures/expected-matches.toml: not valid TOML"),
        "wrong Judge B refusal"
    );

    let Err(err) = lab_services_from("services:\n  a: [\n# qzxmark\n") else {
        panic!("the lab judge accepted malformed YAML");
    };
    assert!(!err.contains("qzxmark"), "the lab judge leaked YAML text");
}

#[test]
fn registry_detection_is_one_rule() {
    // Codex r5 MED 2: `localhost` is a registry for validation and for normalising.
    assert_eq!(normalise_image("localhost/widget"), "localhost/widget");
    assert_eq!(
        normalise_image("docker.io/localhost/widget"),
        "docker.io/localhost/widget"
    );
    let lnd = text_of("lnd");
    let images = "images = [\"docker.io/lightninglabs/lnd\"]";
    let hub = replaced(&lnd, images, "images = [\"docker.io/localhost/widget\"]");
    let e = catalog::load("lnd", &hub).unwrap();
    assert!(matches!(
        e.identify_image(&ck(), &u("docker.io/localhost/widget")),
        ReplyMatch::Read(_)
    ));
    assert!(matches!(
        e.identify_image(&ck(), &u("localhost/widget")),
        ReplyMatch::NoMatch
    ));
    let local = replaced(&lnd, images, "images = [\"localhost/widget\"]");
    let e = catalog::load("lnd", &local).unwrap();
    assert!(matches!(
        e.identify_image(&ck(), &u("localhost/widget")),
        ReplyMatch::Read(_)
    ));
    assert!(matches!(
        e.identify_image(&ck(), &u("docker.io/localhost/widget")),
        ReplyMatch::NoMatch
    ));
}

#[test]
fn numeric_values_never_appear_in_errors() {
    // Codex r5 MED 3: ports and derived majors are values too. An unusual port and major
    // are the markers; the errors name the entry, the field and item indexes only.
    let marker = "45678";
    let port = |what: &str| {
        format!(
            "[[recognize.ports]]\nport = {marker}\nproto = \"tcp\"\nwhat = \"{what}\"\nexposure = \"lan\"\n\n"
        )
    };
    let shown = |e: &catalog::CatalogError| [e.to_string(), format!("{e:?}")];
    // The same port twice in one entry.
    let fry = text_of("strfry");
    let twice = replaced(
        &fry,
        "[version]\n",
        &format!("{}{}[version]\n", port("a"), port("b")),
    );
    let Err(e) = catalog::load("strfry", &twice) else {
        panic!("strfry: duplicate port was accepted");
    };
    for s in shown(&e) {
        assert!(!s.contains(marker), "strfry: a duplicate port leaked");
    }
    assert!(
        e.to_string().contains("list the same port"),
        "strfry: wrong refusal for a duplicate port"
    );
    // The same port in two entries, and in more entries than one port may carry.
    let nut = text_of("nutshell");
    let a = replaced(&fry, "[version]\n", &format!("{}[version]\n", port("a")));
    let b = replaced(&nut, "[version]\n", &format!("{}[version]\n", port("b")));
    let Err(e) = catalog::load_all(&[("strfry", &a), ("nutshell", &b)]) else {
        panic!("shared port was accepted");
    };
    for s in shown(&e) {
        assert!(!s.contains(marker), "a shared port leaked");
    }
    assert!(
        e.to_string().contains("recognize.ports"),
        "wrong refusal for a shared port"
    );
    // A one-major regex that is not pinned as written: the major is derived, not printed.
    let tapd = text_of("tapd");
    let rx = "regex = '^(?P<version>0\\.\\d+\\.\\d+)$'";
    let ex = "raw = \"0.5.1\"\nversion = \"0.5.1\"";
    let t = replaced(
        &tapd,
        rx,
        "regex = '^(?P<version>(?:45678)\\.\\d+\\.\\d+)$'",
    );
    let t = replaced(&t, ex, "raw = \"45678.5.1\"\nversion = \"45678.5.1\"");
    let Err(e) = catalog::load("tapd", &t) else {
        panic!("tapd: unpinned major was accepted");
    };
    for s in shown(&e) {
        assert!(!s.contains(marker), "tapd: a major leaked");
    }
    assert!(
        e.to_string().contains("must pin that major"),
        "tapd: wrong refusal for an unpinned major"
    );
}

#[test]
fn the_lab_judge_uses_the_production_image_matcher() {
    // Codex r5 M5: a wildcard never reaches across a `/`, so a lab image one level
    // deeper than the pattern is not identified, however the strings begin.
    let mut good = entries();
    let lab = lab_services();
    check_lab(&good, &lab).unwrap();
    good.get_mut("lnd")
        .unwrap()
        .get_mut("recognize")
        .unwrap()
        .as_table_mut()
        .unwrap()
        .insert(
            "images".into(),
            Value::Array(vec![Value::String("docker.io/lightninglabs/lnd-*".into())]),
        );
    let mut deeper = lab.clone();
    let at = deeper.iter().position(|(_, id, _)| id == "lnd").unwrap();
    deeper[at].2 = "docker.io/lightninglabs/lnd-test/other".into();
    let Err(e) = check_lab(&good, &deeper) else {
        panic!("lnd: the judge accepted a deeper image path");
    };
    assert!(
        e.contains("matches none of recognize.images"),
        "lnd: wrong refusal for a deeper image path"
    );
    assert!(!e.contains("lightninglabs"), "lnd: image text leaked");
    // One level, as the wildcard allows, is identified.
    deeper[at].2 = "docker.io/lightninglabs/lnd-test".into();
    check_lab(&good, &deeper).unwrap();
}

#[test]
fn the_lab_port_judge_compares_whole_ports() {
    // Codex catalog r11 M3: `1844` is a prefix of the recorded `18443`, not that port.
    let texts = lab_texts();
    let mut bad = entries();
    bad.get_mut("lnd")
        .unwrap()
        .get_mut("recognize")
        .unwrap()
        .get_mut("ports")
        .unwrap()
        .as_array_mut()
        .unwrap()[0]
        .as_table_mut()
        .unwrap()
        .insert("port".into(), Value::Integer(1844));
    let Err(e) = check_lab_ports(&bad, &texts) else {
        panic!("the lab-port judge certified a prefix of a port");
    };
    assert!(
        e.starts_with("lnd: a port the entry takes from"),
        "lnd: wrong refusal for a port prefix"
    );
}

#[test]
fn cf_table_matches_unicode() {
    // Opus catalog r11 MEDIUM: production code cannot use regex `\p{Cf}` (the
    // `unicode-gencat` feature is off in a normal build), so it has its own table; this
    // test keeps the table equal to the regex's Unicode data for every code point.
    let re = Regex::new(r"\p{Cf}").unwrap();
    let mut buf = [0u8; 4];
    let mut checked = 0u32;
    for cp in 0..=0x10FFFFu32 {
        let Some(c) = char::from_u32(cp) else {
            continue; // surrogates
        };
        let want = re.is_match(c.encode_utf8(&mut buf));
        assert!(
            catalog::is_format_char(c) == want,
            "the Cf table differs from Unicode at U+{cp:04X}"
        );
        checked += 1;
    }
    assert!(checked == 0x110000 - 0x800, "every code point was checked");
}

// ---------- round 13: port fields, one reader ----------

#[test]
fn the_lab_port_judge_reads_only_port_fields() {
    // Codex catalog r12 M2: `50` is `-dbcache=50`, `28332` is a zmq port: neither is a port
    // the service listens on or the lab file names in a port-bearing place.
    let texts = lab_texts();
    check_lab_ports(&entries(), &texts).unwrap();
    for port in [50, 28332, 1844] {
        let mut bad = entries();
        bad.get_mut("lnd")
            .unwrap()
            .get_mut("recognize")
            .unwrap()
            .get_mut("ports")
            .unwrap()
            .as_array_mut()
            .unwrap()[0]
            .as_table_mut()
            .unwrap()
            .insert("port".into(), Value::Integer(port));
        let Err(e) = check_lab_ports(&bad, &texts) else {
            panic!("the lab-port judge certified {port}, which is not a lab port");
        };
        assert!(
            e.starts_with("lnd: a port the entry takes from"),
            "lnd: wrong refusal for a non-port number"
        );
    }
    // The allowlisted places each give their port.
    let own = |slug: &str| own_ports(slug, &texts[slug]);
    assert!(
        own("lnd").contains(&9735) && own("lnd").contains(&10009) && own("lnd").contains(&8080)
    );
    assert!(own("cln").contains(&9735) && own("cln").contains(&3010));
    assert!(own("strfry").contains(&7777));
    assert!(own("nutshell").contains(&3338));
    assert!(!own("bitcoind").contains(&50) && !own("bitcoind").contains(&28332));
}

#[test]
fn lab_ports_come_only_from_the_compose_grammar() {
    // Rounds 14 and 19 (Codex M3, Opus LOW 3, Codex r18 MEDIUM): a port is evidence only from a
    // reviewed row. `ports:` and `expose:` items describe container networking, never a listener.
    let yaml = |text: &str| parse_yaml(text, "inline").unwrap()[0].clone();
    for item in [
        "18443",
        "18444:18443",
        "127.0.0.1:18444:18443/tcp",
        "[fd00:12::1]:18080:8080",
        "15432/tcp",
    ] {
        let ports = yaml(&format!("ports:\n  - \"{item}\"\n"));
        assert!(
            own_evidence("lnd", &ports).is_empty(),
            "a `ports:` item credited a port"
        );
    }
    for item in ["15432/tcp", "8080", "9735/tcp"] {
        let expose = yaml(&format!("expose:\n  - \"{item}\"\n"));
        assert!(
            own_evidence("lnd", &expose).is_empty(),
            "an `expose:` item credited a port"
        );
    }
    // A leading zero is not a port.
    assert!(whole_port("018443").is_none() && whole_port("18443") == Some(18443));
    // Whole values: an address is parsed as an address, a hostname label by label.
    for (value, ok) in [
        ("0.0.0.0:9735", true),
        ("[fd00::1]:9735", true),
        ("lnd:9735", true),
        ("node.example.test:9735", true),
        ("999.1.1.1:9735", false),
        ("1.2.3:9735", false),
        ("[1.2.3.4]:9735", false),
        ("[dead]:9735", false),
        ("node..invalid:15432", false),
        (".node:9735", false),
        ("node.:9735", false),
        ("-node:9735", false),
        ("node-:9735", false),
        ("no_de:9735", false),
        ("a.-b.c:9735", false),
    ] {
        assert!(
            parse_setting(value, Grammar::HostPort).is_some() == ok,
            "wrong host:port reading for `{value}`"
        );
    }
    let long = "a".repeat(64);
    assert!(parse_setting(&format!("{long}:9735"), Grammar::HostPort).is_none());
    assert!(parse_setting(&format!("{}:9735", &long[..63]), Grammar::HostPort).is_some());
    // Every shipped lab-sourced port still passes.
    check_lab_ports(&entries(), &lab_texts()).unwrap();
}

#[test]
fn round_19_a_malformed_listener_host_credits_nothing() {
    // Codex catalog r18 MEDIUM: an empty DNS label is no listener.
    let yaml = |text: &str| parse_yaml(text, "inline").unwrap()[0].clone();
    let bad = yaml("command:\n  - --listen=node..invalid:15432\n");
    assert!(
        own_evidence("lnd", &bad).is_empty(),
        "an empty label credited a port"
    );
    let good = yaml("command:\n  - --listen=node.invalid:15432\n");
    assert!(own_evidence("lnd", &good) == BTreeSet::from([(15432, "tcp")]));
}

#[test]
fn round_19_a_healthcheck_credits_a_port_only_by_the_reviewed_command_shape() {
    // Codex catalog r18 MEDIUM: printing a URL is no connection.
    let yaml = |text: &str| parse_yaml(text, "inline").unwrap()[0].clone();
    let echo = yaml("healthcheck:\n  test: [\"CMD\", \"echo\", \"http://127.0.0.1:15432/\"]\n");
    assert!(
        own_evidence("strfry", &echo).is_empty(),
        "an `echo` healthcheck credited a port"
    );
    // The shipped `wget` shape still does; the URL must be the last argument.
    let wget = yaml(
        "healthcheck:\n  test: [\"CMD\", \"wget\", \"-qO\", \"/dev/null\", \"http://127.0.0.1:7777/\"]\n",
    );
    assert!(own_evidence("strfry", &wget) == BTreeSet::from([(7777, "tcp")]));
    let moved = yaml(
        "healthcheck:\n  test: [\"CMD\", \"wget\", \"http://127.0.0.1:7777/\", \"-qO\", \"/dev/null\"]\n",
    );
    assert!(
        own_evidence("strfry", &moved).is_empty(),
        "a URL not last credited a port"
    );
    // Another service's `wget` healthcheck is no row of the table.
    assert!(own_evidence("lnd", &wget).is_empty());
    // Compose `ports:` and `expose:` on LND credit nothing.
    let lnd = yaml("expose:\n  - \"15432/tcp\"\nports:\n  - \"15432:15432\"\n");
    assert!(own_evidence("lnd", &lnd).is_empty());
    // Every shipped port passes.
    check_lab_ports(&entries(), &lab_texts()).unwrap();
}

/// The recorded reply files below the repository `root` as `service/file` names: regular
/// files in real service folders under real `fixtures/lab-recorded/replies` folders only.
/// Every component goes through [`real_chain`]; a symlink anywhere is refused, never followed.
#[cfg(unix)]
fn reply_files(root: &Path) -> Result<Vec<String>, String> {
    let replies = real_chain(root, &REPLIES_CHAIN, false)?;
    let name = |p: &Path| p.file_name().and_then(|n| n.to_str()).map(str::to_string);
    let mut out = Vec::new();
    for svc in fs::read_dir(&replies).map_err(|_| "the replies directory cannot be read")? {
        let svc = name(&svc.map_err(|_| "a service folder cannot be read")?.path())
            .ok_or("a service folder has no usable name")?;
        let mut parts = REPLIES_CHAIN.to_vec();
        parts.push(&svc);
        let folder = real_chain(root, &parts, false)?;
        for f in fs::read_dir(&folder).map_err(|_| "a service folder cannot be read")? {
            let f = name(&f.map_err(|_| "a reply file cannot be read")?.path())
                .ok_or("a reply file has no usable name")?;
            let file = format!("{svc}/{f}");
            reply_path(root, &file)?;
            out.push(file);
        }
    }
    out.sort();
    Ok(out)
}

/// A temp copy of the recorded replies, laid out as `<root>/fixtures/lab-recorded/replies/..`.
#[cfg(unix)]
fn replies_copy(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("gd-replies-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let replies = root.join("fixtures/lab-recorded/replies");
    fs::create_dir_all(replies.join("lnd")).unwrap();
    fs::copy(
        self::root().join("fixtures/lab-recorded/replies/lnd/state.json"),
        replies.join("lnd/state.json"),
    )
    .unwrap();
    root
}

#[cfg(unix)]
#[test]
fn the_reply_inventory_refuses_symlinks() {
    // Codex catalog r13 LOW: a symlinked reply file or service folder is refused.
    use std::os::unix::fs::symlink;
    let dir = replies_copy("inventory");
    let replies = dir.join("fixtures/lab-recorded/replies");
    assert!(reply_files(&dir).unwrap() == vec!["lnd/state.json".to_string()]);
    symlink(replies.join("lnd/state.json"), replies.join("lnd/b.json")).unwrap();
    assert!(reply_files(&dir).is_err(), "a symlinked reply file passed");
    fs::remove_file(replies.join("lnd/b.json")).unwrap();
    symlink(replies.join("lnd"), replies.join("other")).unwrap();
    assert!(
        reply_files(&dir).is_err(),
        "a symlinked service folder passed"
    );
    fs::remove_dir_all(&dir).unwrap();
    assert!(reply_files(&root()).is_ok());
}

#[cfg(unix)]
#[test]
fn recorded_evidence_is_read_only_from_real_files_under_the_root() {
    // Codex catalog r17 MEDIUM 5: a symlink anywhere between the repository root and a
    // recorded reply is refused by the reader itself, in a temp copy of the tree.
    use std::os::unix::fs::symlink;
    let read_state = |root: &Path| recorded_reply_at(root, "lnd/state.json", "", "state");

    let good = replies_copy("reader-good");
    assert!(
        read_state(&good).unwrap().is_some(),
        "the real copy was not read"
    );
    fs::remove_dir_all(&good).unwrap();

    // A symlinked `replies` root holding real service folders and files.
    let linked_root = replies_copy("reader-root");
    let replies = linked_root.join("fixtures/lab-recorded/replies");
    let elsewhere = linked_root.join("elsewhere");
    fs::rename(&replies, &elsewhere).unwrap();
    symlink(&elsewhere, &replies).unwrap();
    assert!(
        read_state(&linked_root).is_err(),
        "a symlinked replies root was read"
    );
    assert!(
        reply_files(&linked_root).is_err(),
        "a symlinked replies root was listed"
    );
    fs::remove_dir_all(&linked_root).unwrap();

    // A symlinked service folder.
    let linked_service = replies_copy("reader-service");
    let replies = linked_service.join("fixtures/lab-recorded/replies");
    fs::rename(replies.join("lnd"), linked_service.join("lnd-real")).unwrap();
    symlink(linked_service.join("lnd-real"), replies.join("lnd")).unwrap();
    assert!(
        read_state(&linked_service).is_err(),
        "a symlinked service folder was read"
    );
    fs::remove_dir_all(&linked_service).unwrap();

    // A symlinked `fixtures` folder, the first step of the chain.
    let linked_top = replies_copy("reader-top");
    fs::rename(
        linked_top.join("fixtures"),
        linked_top.join("fixtures-real"),
    )
    .unwrap();
    symlink(
        linked_top.join("fixtures-real"),
        linked_top.join("fixtures"),
    )
    .unwrap();
    assert!(
        read_state(&linked_top).is_err(),
        "a symlinked fixtures folder was read"
    );
    fs::remove_dir_all(&linked_top).unwrap();
}

// ---------- round 17: typed port evidence, probe values in the negative judge ----------

#[test]
fn a_compose_command_is_read_one_argument_at_a_time() {
    // Codex catalog r17 MEDIUM 2: a scalar `command:` holds a peer's port in a later
    // argument; only the argument that carries the flag counts, and for itself.
    let yaml = |text: &str| parse_yaml(text, "inline").unwrap()[0].clone();
    let scalar = yaml("command: \"--listen=0.0.0.0:9735 --bitcoind.rpchost=bitcoind:18443\"\n");
    let own = own_ports("lnd", &scalar);
    assert!(
        own == BTreeSet::from([9735]),
        "a scalar command credited a peer's port"
    );
    // The same arguments as a list give the same evidence.
    let list = yaml("command:\n  - --listen=0.0.0.0:9735\n  - --bitcoind.rpchost=bitcoind:18443\n");
    assert!(
        own_ports("lnd", &list) == own,
        "a list and a scalar command differ"
    );
    // A quote or an escape in a scalar command is no evidence at all.
    for quoted in [
        "command: \"--listen='0.0.0.0:9735'\"\n",
        "command: '--listen=\"0.0.0.0:9735\"'\n",
        "command: \"--listen=0.0.0.0:9735\\\\ --x\"\n",
    ] {
        assert!(
            own_ports("lnd", &yaml(quoted)).is_empty(),
            "a quoted or escaped scalar command counted"
        );
    }
}

#[test]
fn only_a_lab_service_may_cite_the_lab_file() {
    // Codex catalog r17 MEDIUM 3: an entry with no lab service that cites `lab/compose.yml`
    // is refused before any port is compared.
    let mut bad = entries();
    let ports = bad
        .get_mut("rtl")
        .unwrap()
        .get_mut("recognize")
        .unwrap()
        .as_table_mut()
        .unwrap()
        .entry("ports")
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .unwrap();
    ports.push(Value::Table(Table::from_iter([
        ("port".to_string(), Value::Integer(18443)),
        ("proto".to_string(), Value::String("tcp".into())),
        ("what".to_string(), Value::String("RPC".into())),
        ("exposure".to_string(), Value::String("never-public".into())),
        ("source".to_string(), Value::String(LAB_FILE.into())),
    ])));
    let Err(e) = check_lab_ports(&bad, &lab_texts()) else {
        panic!("an entry with no lab service cited the lab file");
    };
    assert!(
        e.starts_with("rtl:") && e.contains("not a lab service"),
        "rtl: wrong refusal for a lab citation"
    );
}

#[test]
fn lab_port_evidence_carries_its_protocol() {
    // Codex catalog r17 MEDIUM 4: Compose short syntax is TCP unless it says `/udp`, and the
    // RPC and listen flags are TCP; a catalog port's `proto` must equal the evidence's.
    let texts = lab_texts();
    check_lab_ports(&entries(), &texts).unwrap();
    let mut bad = entries();
    bad.get_mut("lnd")
        .unwrap()
        .get_mut("recognize")
        .unwrap()
        .get_mut("ports")
        .unwrap()
        .as_array_mut()
        .unwrap()[0]
        .as_table_mut()
        .unwrap()
        .insert("proto".into(), Value::String("udp".into()));
    let Err(e) = check_lab_ports(&bad, &texts) else {
        panic!("the lab-port judge certified 9735/udp");
    };
    assert!(
        e.starts_with("lnd: a port the entry takes from"),
        "lnd: wrong refusal for a protocol mismatch"
    );
    let yaml = |text: &str| parse_yaml(text, "inline").unwrap()[0].clone();
    let evidence = own_evidence(
        "lnd",
        &yaml(
            "ports:\n  - \"5353/udp\"\n  - \"8080\"\nexpose:\n  - \"9735/tcp\"\ncommand:\n  - --listen=0.0.0.0:9736\n  - --rpclisten=[fd00::1]:10009\n",
        ),
    );
    assert!(
        evidence == BTreeSet::from([(9736, "tcp"), (10009, "tcp")]),
        "the compose evidence is not only the reviewed listen settings"
    );
}

#[test]
fn a_port_is_credited_only_from_the_services_own_listen_setting() {
    // Codex catalog r17 MEDIUM 3 and 4 (round 18): the whole value must parse under the
    // setting's grammar, and the setting must be the service's own, from a reviewed table.
    let yaml = |text: &str| parse_yaml(text, "inline").unwrap()[0].clone();
    // A Compose list item is one argument: two flags in it are no listener value.
    let list_item =
        yaml("command:\n  - \"--listen=0.0.0.0:9735 --bitcoind.rpchost=bitcoind:18443\"\n");
    assert!(
        own_evidence("lnd", &list_item).is_empty(),
        "a list item holding two flags credited a port"
    );
    // A peer-named variable is no listener: only the reviewed variable of the reviewed service.
    let peer = yaml("environment:\n  PEER_UDP_PORT: \"15432\"\n  MINT_LISTEN_PORT: \"3338\"\n");
    assert!(
        own_evidence("lnd", &peer).is_empty(),
        "a `_PORT` name credited a port"
    );
    assert!(
        own_evidence("nutshell", &peer) == BTreeSet::from([(3338, "tcp")]),
        "the reviewed variable did not credit its port"
    );
    // Another service's `bitcoind:18443` credits nothing for bitcoin-core, even when the
    // entry cites the lab file for that port.
    let services: BTreeMap<String, Yaml> = BTreeMap::from([
        (
            "lnd".to_string(),
            yaml("command:\n  - --bitcoind.rpchost=bitcoind:18443\n  - --listen=0.0.0.0:9735\n"),
        ),
        ("bitcoind".to_string(), yaml("command:\n  - -dbcache=50\n")),
    ]);
    let mut cited = entries();
    cited
        .get_mut("bitcoin-core")
        .unwrap()
        .get_mut("recognize")
        .unwrap()
        .get_mut("ports")
        .unwrap()
        .as_array_mut()
        .unwrap()[0]
        .as_table_mut()
        .unwrap()
        .insert("source".into(), Value::String(LAB_FILE.into()));
    let Err(e) = check_lab_ports(&cited, &services) else {
        panic!("another service's argument credited a port to bitcoin-core");
    };
    assert!(
        e.starts_with("bitcoin-core: a port the entry takes from"),
        "bitcoin-core: wrong refusal for a cross-service port"
    );
    // Hosts and whole values: bracketed IPv6, a hostname, a bare port; nothing after the port.
    for (value, ok) in [
        ("0.0.0.0:9735", true),
        ("[fd00::1]:9735", true),
        ("lnd:9735", true),
        ("0.0.0.0:9735x", false),
        ("0.0.0.0:9735:1", false),
        ("fd00::1:9735", false),
        ("[fd00::1]9735", false),
        (":9735", false),
        ("0.0.0.0:09735", false),
    ] {
        assert!(
            parse_setting(value, Grammar::HostPort).is_some() == ok,
            "wrong host:port reading for `{value}`"
        );
    }
    assert!(parse_setting("3010", Grammar::Port) == Some(3010));
    assert!(parse_setting("3010 ", Grammar::Port).is_none());
    // Every shipped port passes, and every row of the table is used by the shipped lab file.
    check_lab_ports(&entries(), &lab_texts()).unwrap();
    let texts = lab_texts();
    for (service, setting, grammar, _) in EVIDENCE_SOURCES {
        let svc = &texts[service];
        let used = match setting {
            Setting::Flag(flag) => command_args(&svc["command"]).iter().any(|w| {
                w.strip_prefix(flag)
                    .and_then(|r| r.strip_prefix('='))
                    .and_then(|v| parse_setting(v, grammar))
                    .is_some()
            }),
            Setting::Env(name) => {
                own_evidence(service, svc).contains(&(3338, "tcp")) && name == "MINT_LISTEN_PORT"
            }
            Setting::Healthcheck(command) => {
                let test = yaml_words(&svc["healthcheck"]["test"]);
                test.get(1).map(String::as_str) == Some(command)
                    && test
                        .last()
                        .and_then(|u| parse_setting(u, grammar))
                        .is_some()
            }
        };
        assert!(
            used,
            "a row of EVIDENCE_SOURCES is not used by the lab file"
        );
    }
}

#[test]
fn the_negative_judge_compares_recorded_identity_values() {
    // Codex catalog r17 MEDIUM 1, Cursor r16: strfry's identity pattern also accepts LND's
    // recorded `state` value; the judge must see that, not only version text.
    let good = entries();
    let rec = recordings(&read("fixtures/lab-recorded/manifest.toml"));
    check_negative(&good, &rec).unwrap();
    let mut wide = good.clone();
    wide.get_mut("strfry")
        .unwrap()
        .get_mut("recognize")
        .unwrap()
        .get_mut("probes")
        .unwrap()
        .as_array_mut()
        .unwrap()[0]
        .as_table_mut()
        .unwrap()
        .insert(
            "match".into(),
            Value::String(
                r"^(?:git\+https://github\.com/hoytech/strfry(\.git)?|SERVER_ACTIVE)$".into(),
            ),
        );
    let Err(e) = check_negative(&wide, &rec) else {
        panic!("the negative judge accepted a probe that matches LND's state reply");
    };
    assert!(
        e.starts_with("strfry:") && e.contains("probe pattern also matches"),
        "strfry: wrong refusal for a probe that matches another service's reply"
    );
    assert!(
        !e.contains("SERVER_ACTIVE"),
        "the refusal printed a recorded reply"
    );
}

// ---------- K1: identity gates before credentials, REST version reads ----------

/// Bitcoin Core's challenge probe, as `catalog/bitcoin-core.toml` writes it.
const CORE_CHALLENGE: &str = "[[recognize.probes]]\nkind = \"rpc-challenge\"\nmethod = \"getnetworkinfo\"\nfield = \"www-authenticate\"\nmatch = '^Basic realm=\"jsonrpc\"$'\n\n";

/// LND's pin probe, as `catalog/lnd.toml` writes it.
const LND_PIN: &str = "[[recognize.probes]]\nkind = \"tls-pin\"\nport = 8080\n\n";

/// LND's `[version.tls]`, as `catalog/lnd.toml` writes it.
const LND_TLS: &str =
    "[version.tls]\ncert_source = \"node-tls-cert\"\nserver_name = \"localhost\"\n\n";

/// LND's gRPC version alternative, as `catalog/lnd.toml` writes it.
const LND_ALTERNATIVE: &str = "[[version.alternatives]]\nsource = \"grpc\"\nendpoint_port = 10009\n\n[version.alternatives.call]\nmethod = \"verrpc.Versioner/GetVersion\"\nfield = \"version\"\n\n[version.alternatives.tls]\ncert_source = \"node-tls-cert\"\nserver_name = \"localhost\"\n\n";

/// The identity rules' messages, exactly: they name the rule and nothing from the entry.
const RULE_1: &str = "identity rule 1: credentialed entry has no credential-free identity probe on its version endpoint";
const RULE_2: &str = "identity rule 2: a credential over http needs a pinned certificate (a tls-pin identity probe and version.tls)";
const RULE_3: &str = "identity rule 3: tls-pin needs version.tls on the version endpoint";
const ON_ENDPOINT: &str = "version: a network source needs a recognize.probes item on version.endpoint_port, the identity check for the endpoint the version is read from";

/// The (form, descriptor) of a call, if there is one.
fn descriptor(call: Option<&catalog::Call>) -> Option<(&'static str, String)> {
    call.map(catalog::Call::descriptor)
}

/// The loader refuses `text` with exactly `{stem}: {rule}`: the entry and the rule, nothing
/// from the entry.
fn refused_by(stem: &str, text: &str, rule: &str) {
    let e = load_error(stem, text);
    assert!(
        e == format!("{stem}: {rule}"),
        "{stem}: wrong refusal (wanted `{rule}`)"
    );
}

#[test]
fn rest_sources_for_lnd_and_cln() {
    let cat = catalog::embedded().unwrap();
    check_rest_sources(&cat);
    let lnd = cat.get("lnd").unwrap();
    let cln = cat.get("core-lightning").unwrap();
    let core = cat.get("bitcoin-core").unwrap();

    // A pin probe makes no call and reads only the marker.
    let pin = cln.gate_probes()[0];
    assert!(pin.call().is_none() && pin.field() == "tls" && !pin.needs_credential());
    assert_eq!(pin.matches(&u(TLS_PIN_MARKER)), ReplyMatch::Read(()));
    for (i, other) in ["", "PINNED", "pinned ", "unpinned", "true"]
        .into_iter()
        .enumerate()
    {
        assert_eq!(
            pin.matches(&u(other)),
            ReplyMatch::NoMatch,
            "case {i}: pin reply"
        );
    }

    // The gates take part in identity: no marker, no proof; Bitcoin Core's 401 challenge
    // is checked with its one document, and the count of replies taken apart is exact.
    assert!(matches!(
        lnd.identify_endpoint(&ep(), &[u("unpinned"), u("SERVER_ACTIVE")]),
        ReplyMatch::NoMatch
    ));
    assert!(
        identified(lnd, "SERVER_ACTIVE")
            .read_version(&ep(), &u("0.21.6-beta"))
            .read()
            == Some("0.21.6-beta"),
        "lnd: version"
    );
    assert!(matches!(
        cln.identify_endpoint(&ep(), &[u("unpinned")]),
        ReplyMatch::NoMatch
    ));
    let document = core_document("/Satoshi:32.1.0/");
    let (identity, version) = core.identify_and_read_reply(&ep(), &[u(LAB_CHALLENGE)], &document);
    assert!(
        identity.is_read() && version.as_ref().and_then(VersionMatch::read) == Some("32.1"),
        "case 0: challenge"
    );
    for (i, challenge) in [r#"Basic realm="other""#, r#"Bearer realm="jsonrpc""#, ""]
        .into_iter()
        .enumerate()
    {
        let (identity, version) = core.identify_and_read_reply(&ep(), &[u(challenge)], &document);
        assert!(
            matches!(identity, ReplyMatch::NoMatch) && version.is_none(),
            "case {i}: challenge"
        );
    }
    for (i, apart) in [vec![], vec![u(LAB_CHALLENGE), u(LAB_CHALLENGE)]]
        .into_iter()
        .enumerate()
    {
        let (identity, version) = core.identify_and_read_reply(&ep(), &apart, &document);
        assert!(
            matches!(
                identity,
                ReplyMatch::Unreadable(Unreadable::MissingEvidence)
            ) && version.is_none(),
            "case {i}: challenge count"
        );
    }
}

/// Fails naming `what` alone when `got` is not `want`: the values come from catalog files
/// and are never printed.
fn same<T: PartialEq>(got: T, want: T, what: &str) {
    assert!(got == want, "{what} differs");
}

/// K1's loaded values for LND, Core Lightning and Bitcoin Core: sources, ports, calls,
/// TLS, gates and alternatives. Panics at the first difference, with a fixed message.
fn check_rest_sources(cat: &Catalog) {
    let kinds = |probes: Vec<&Probe>| probes.into_iter().map(Probe::kind).collect::<Vec<_>>();
    let call = |form: &'static str, d: &str| Some((form, d.to_string()));

    // LND: the version over REST on 8080 under the pinned certificate, gated by the pin
    // and the state reply; gRPC on 10009 stays as the reviewed alternative, gated by the
    // pinned handshake there.
    let lnd = cat.get("lnd").unwrap();
    let v = lnd.version_call();
    same(v.source(), Source::Http, "lnd: version.source");
    same(v.endpoint_port(), Some(8080), "lnd: version.endpoint_port");
    same(
        descriptor(v.call().call()),
        call("http", "GET /v2/versioner/version"),
        "lnd: version.call",
    );
    assert!(v.tls().is_some(), "lnd: version.tls");
    let gates = lnd.gate_probes();
    same(
        kinds(gates.clone()),
        vec![ProbeKind::TlsPin, ProbeKind::Http],
        "lnd: gate probe kinds",
    );
    same(
        descriptor(gates[1].call()),
        call("http", "GET /v1/state"),
        "lnd: the state gate's call",
    );
    same(gates[1].port(), Some(8080), "lnd: the state gate's port");
    same(
        kinds(lnd.identity_probes()),
        vec![ProbeKind::TlsPin, ProbeKind::Http],
        "lnd: identity probe kinds",
    );
    let [alternative] = v.alternatives() else {
        panic!("lnd: one alternative");
    };
    same(
        alternative.source(),
        Source::Grpc,
        "lnd: alternative source",
    );
    same(
        alternative.endpoint_port(),
        Some(10009),
        "lnd: alternative endpoint_port",
    );
    same(
        descriptor(alternative.call().call()),
        call("grpc", "verrpc.Versioner/GetVersion"),
        "lnd: alternative call",
    );
    same(
        alternative.call().field(),
        "version",
        "lnd: alternative field",
    );
    assert!(alternative.tls().is_some(), "lnd: alternative tls");
    let grpc_gates: Vec<&Probe> = probes_on(lnd, Some(10009))
        .into_iter()
        .filter(|p| !p.needs_credential())
        .collect();
    same(
        kinds(grpc_gates),
        vec![ProbeKind::TlsPin],
        "lnd: the alternative's gates",
    );

    // Core Lightning: clnrest's POST getinfo on 3010; the pinned handshake is its only gate.
    let cln = cat.get("core-lightning").unwrap();
    let v = cln.version_call();
    same(v.source(), Source::Http, "core-lightning: version.source");
    same(
        v.endpoint_port(),
        Some(3010),
        "core-lightning: version.endpoint_port",
    );
    same(
        descriptor(v.call().call()),
        call("http", "POST /v1/getinfo"),
        "core-lightning: version.call",
    );
    assert!(v.tls().is_some(), "core-lightning: version.tls");
    same(
        kinds(cln.gate_probes()),
        vec![ProbeKind::TlsPin],
        "core-lightning: gate probe kinds",
    );
    let [alternative] = v.alternatives() else {
        panic!("core-lightning: one alternative");
    };
    same(
        alternative.source(),
        Source::Cli,
        "core-lightning: alternative source",
    );
    same(
        alternative.endpoint_port(),
        None,
        "core-lightning: alternative endpoint_port",
    );
    same(
        descriptor(alternative.call().call()),
        call("cli", "lightning-cli getinfo"),
        "core-lightning: alternative call",
    );
    assert!(
        alternative.tls().is_none(),
        "core-lightning: alternative tls"
    );

    // Bitcoin Core: the unauthenticated challenge gates the credentialed subversion probe.
    let core = cat.get("bitcoin-core").unwrap();
    same(
        core.version_call().endpoint_port(),
        Some(18443),
        "bitcoin-core: version.endpoint_port",
    );
    same(
        kinds(core.gate_probes()),
        vec![ProbeKind::RpcChallenge],
        "bitcoin-core: gate probe kinds",
    );
    let identity = core.identity_probes();
    same(
        kinds(identity.clone()),
        vec![ProbeKind::RpcChallenge, ProbeKind::Rpc],
        "bitcoin-core: identity probe kinds",
    );
    same(
        identity[0].field(),
        "www-authenticate",
        "bitcoin-core: the challenge's field",
    );
    same(
        descriptor(identity[0].call()),
        call("rpc", "getnetworkinfo"),
        "bitcoin-core: the challenge's call",
    );
    assert!(
        !identity[0].needs_credential() && identity[1].needs_credential(),
        "bitcoin-core: which probes need the credential"
    );
    assert!(
        core.version_call().alternatives().is_empty(),
        "bitcoin-core: no alternatives"
    );
}

#[test]
fn identity_gate_before_credentials() {
    let core = text_of("bitcoin-core");
    let lnd = text_of("lnd");
    let cln = text_of("core-lightning");
    let fry = text_of("strfry");
    for (stem, text) in [
        ("bitcoin-core", &core),
        ("lnd", &lnd),
        ("core-lightning", &cln),
        ("strfry", &fry),
    ] {
        validate(stem, text).unwrap();
    }
    // Each mutation is refused; the whole message is the entry and the rule.
    // Rule 1: Bitcoin Core without its challenge would get the login before anything said
    // it is Bitcoin Core.
    refused_by("bitcoin-core", &replaced(&core, CORE_CHALLENGE, ""), RULE_1);
    // Rule 2: LND without its pin would get the macaroon over an unpinned connection.
    refused_by("lnd", &replaced(&lnd, LND_PIN, ""), RULE_2);
    // Rule 3: a pin needs the certificate and sits on the endpoint of a version source
    // with TLS (LND's peer port has none).
    refused_by("lnd", &replaced(&lnd, LND_TLS, ""), RULE_3);
    refused_by(
        "lnd",
        &replaced(
            &lnd,
            LND_PIN,
            "[[recognize.probes]]\nkind = \"tls-pin\"\nport = 9735\n\n",
        ),
        RULE_3,
    );
    refused_by(
        "core-lightning",
        &replaced(
            &cln,
            "[version.tls]\ncert_source = \"node-tls-cert\"\nserver_name = \"localhost\"\n",
            "",
        ),
        RULE_3,
    );
    // Core Lightning's pin on the peer port leaves its version endpoint with no identity check.
    refused_by(
        "core-lightning",
        &replaced(
            &cln,
            "kind = \"tls-pin\"\nport = 3010",
            "kind = \"tls-pin\"\nport = 9735",
        ),
        ON_ENDPOINT,
    );
    // The gate probes' own shapes: the challenge reads only the 401 header and takes no
    // path; the pin takes only its kind and port.
    refused_by(
        "bitcoin-core",
        &replaced(
            &core,
            "field = \"www-authenticate\"",
            "field = \"subversion\"",
        ),
        "recognize.probes.field of an rpc-challenge probe must be www-authenticate",
    );
    for extra in ["path = \"/\"", "accept = \"application/json\""] {
        refused_by(
            "bitcoin-core",
            &replaced(
                &core,
                "kind = \"rpc-challenge\"\n",
                &format!("kind = \"rpc-challenge\"\n{extra}\n"),
            ),
            "recognize.probes: an rpc-challenge probe takes only kind, method, field, match and port",
        );
    }
    refused_by(
        "bitcoin-core",
        &replaced(
            &core,
            "method = \"getnetworkinfo\"\nfield = \"www-authenticate\"",
            "method = \"stop\"\nfield = \"www-authenticate\"",
        ),
        "recognize.probes: the rpc call is not in READ_ONLY_CALLS",
    );
    for extra in [
        "match = '^pinned$'",
        "field = \"tls\"",
        "method = \"GET\"",
        "path = \"/\"",
    ] {
        refused_by(
            "lnd",
            &replaced(
                &lnd,
                LND_PIN,
                &format!("[[recognize.probes]]\nkind = \"tls-pin\"\nport = 8080\n{extra}\n\n"),
            ),
            "recognize.probes: a tls-pin probe takes only kind and port",
        );
    }
    // strfry with a credential and an rpc probe in place of its NIP-11 one: no gate.
    let token = replaced(&fry, "credential = \"none\"", "credential = \"token\"");
    let rpc_probe = replaced(
        &token,
        "kind = \"nip11\"\nmethod = \"GET\"\npath = \"/\"\naccept = \"application/nostr+json\"\nport = 7777",
        "kind = \"rpc\"\nmethod = \"getnetworkinfo\"\nport = 7777",
    );
    refused_by("strfry", &rpc_probe, RULE_1);
    // Fail-safe reading: NIP-11 is an HTTP GET too, so a credential there needs the pin as
    // well, and NIP-11 takes no `[version.tls]`: a credentialed nip11 source never loads.
    refused_by("strfry", &token, RULE_2);
    // No TLS bypass on the new REST sources either.
    refused(
        "core-lightning",
        &replaced(
            &cln,
            "server_name = \"localhost\"",
            "server_name = \"localhost\"\nskip_verify = true",
        ),
        "an unknown key in version.tls",
    );
    refused(
        "core-lightning",
        &replaced(
            &cln,
            "cert_source = \"node-tls-cert\"",
            "cert_source = \"system-roots\"",
        ),
        "version.tls.cert_source must be one of",
    );
    refused(
        "strfry",
        &replaced(
            &fry,
            "[[version.examples]]",
            "[version.tls]\ncert_source = \"node-tls-cert\"\nserver_name = \"localhost\"\n\n[[version.examples]]",
        ),
        "version.tls is only for grpc and http sources",
    );
}

#[test]
fn post_only_for_clnrest_getinfo() {
    let nut = text_of("nutshell");
    let cln = text_of("core-lightning");
    // The one POST on the list is clnrest's getinfo, and Core Lightning's call is it.
    let posts: Vec<&(&str, &str)> = READ_ONLY_CALLS
        .iter()
        .filter(|(_, d)| d.starts_with("POST "))
        .collect();
    assert_eq!(posts, [&("http", "POST /v1/getinfo")]);
    // It is bound to Core Lightning (POST_CALLS), and every POST_CALLS pair is a listed
    // http call that its entry makes.
    assert_eq!(POST_CALLS, [("core-lightning", "POST /v1/getinfo")]);
    let cat = catalog::embedded().unwrap();
    for (id, d) in POST_CALLS {
        assert!(
            READ_ONLY_CALLS.contains(&("http", d)),
            "{id}: a POST_CALLS call is not on READ_ONLY_CALLS"
        );
        assert!(
            cat.get(id)
                .is_some_and(|e| e.call_descriptors().contains(&("http", d.to_string()))),
            "{id}: a POST_CALLS pair is not used"
        );
    }
    let cln_call = cat
        .get("core-lightning")
        .unwrap()
        .version_call()
        .call()
        .call();
    same(
        descriptor(cln_call),
        Some(("http", "POST /v1/getinfo".to_string())),
        "core-lightning: version.call",
    );
    assert!(matches!(
        cln_call.map(catalog::Call::kind),
        Some(catalog::CallKind::Http {
            method: catalog::HttpMethod::Post,
            accept: None,
            ..
        })
    ));
    // POST anywhere else is refused.
    refused(
        "nutshell",
        &replaced(
            &nut,
            "[version.call]\nmethod = \"GET\"",
            "[version.call]\nmethod = \"POST\"",
        ),
        "version.call.method POST is only for a call READ_ONLY_CALLS lists with it",
    );
    // The method is exact: case and value.
    for (i, method) in ["post", "PUT", "Post", "DELETE", ""]
        .into_iter()
        .enumerate()
    {
        let e = load_error(
            "core-lightning",
            &replaced(&cln, "method = \"POST\"", &format!("method = \"{method}\"")),
        );
        assert!(
            e.contains("version.call.method must be one of"),
            "case {i}: method"
        );
    }
    // The listed call is the POST; a GET of the same path is not listed.
    refused(
        "core-lightning",
        &replaced(&cln, "method = \"POST\"", "method = \"GET\""),
        "version.call: the http call is not in READ_ONLY_CALLS",
    );
    // A probe never posts, not even the listed call.
    refused(
        "nutshell",
        &replaced(
            &nut,
            "[[recognize.probes]]\nkind = \"http\"\nmethod = \"GET\"",
            "[[recognize.probes]]\nkind = \"http\"\nmethod = \"POST\"",
        ),
        "recognize.probes.method must be GET: a probe never posts",
    );
    refused(
        "core-lightning",
        &replaced(
            &cln,
            "[[recognize.probes]]\nkind = \"tls-pin\"\nport = 3010\n",
            "[[recognize.probes]]\nkind = \"tls-pin\"\nport = 3010\n\n[[recognize.probes]]\nkind = \"http\"\nmethod = \"POST\"\npath = \"/v1/getinfo\"\nport = 3010\nfield = \"version\"\nmatch = '^v.+$'\n",
        ),
        "recognize.probes.method must be GET: a probe never posts",
    );
    // Astra r1 M4, Opus r1 L4: the listed POST belongs to Core Lightning's clnrest, not to
    // its path. Another entry copying the whole descriptor is refused, whether its version
    // call (NIP-11 or HTTP) or an alternative; Core Lightning may post it from an http
    // alternative that has its own TLS.
    let fry = text_of("strfry");
    let lnd = text_of("lnd");
    let posted = "POST is only for a call POST_CALLS lists for this entry's http source";
    refused(
        "strfry",
        &replaced(
            &fry,
            "[version.call]\nmethod = \"GET\"\npath = \"/\"",
            "[version.call]\nmethod = \"POST\"\npath = \"/v1/getinfo\"",
        ),
        &format!("version.call.method {posted}"),
    );
    refused(
        "nutshell",
        &replaced(
            &nut,
            "[version.call]\nmethod = \"GET\"\npath = \"/v1/info\"",
            "[version.call]\nmethod = \"POST\"\npath = \"/v1/getinfo\"",
        ),
        &format!("version.call.method {posted}"),
    );
    refused(
        "lnd",
        &with_alternative(&lnd, LND_POST_ALTERNATIVE),
        &format!("version.alternatives[1].call.method {posted}"),
    );
    validate(
        "core-lightning",
        &with_alternative(&cln, CLN_REST_ALTERNATIVE),
    )
    .unwrap();
}

#[test]
fn version_alternatives_are_checked() {
    let lnd = text_of("lnd");
    let cln = text_of("core-lightning");
    validate("lnd", &lnd).unwrap();
    validate("core-lightning", &cln).unwrap();
    // At most two.
    validate(
        "lnd",
        &replaced(&lnd, LND_ALTERNATIVE, &LND_ALTERNATIVE.repeat(2)),
    )
    .unwrap();
    refused(
        "lnd",
        &replaced(&lnd, LND_ALTERNATIVE, &LND_ALTERNATIVE.repeat(3)),
        "version.alternatives has more than 2 items",
    );
    // A closed schema: the primary's credential, regex, scheme and examples are not
    // repeated, and call keys sit in the call table.
    for key in [
        "credential = \"none\"",
        "regex = '^(?P<version>x)$'",
        "scheme = \"semver\"",
        "accept = \"application/json\"",
        "skip_verify = true",
    ] {
        refused(
            "lnd",
            &replaced(
                &lnd,
                "[[version.alternatives]]\nsource = \"grpc\"\n",
                &format!("[[version.alternatives]]\nsource = \"grpc\"\n{key}\n"),
            ),
            "an unknown key in version.alternatives[0]",
        );
    }
    // A grpc alternative needs its TLS, with no way to skip verification.
    let tls = "[version.alternatives.tls]\ncert_source = \"node-tls-cert\"\nserver_name = \"localhost\"\n";
    refused(
        "lnd",
        &replaced(&lnd, tls, ""),
        "version.alternatives[0].tls must be a table",
    );
    refused(
        "lnd",
        &replaced(&lnd, tls, &format!("{tls}skip_verify = true\n")),
        "an unknown key in version.alternatives[0].tls",
    );
    refused(
        "lnd",
        &replaced(
            &lnd,
            "[version.alternatives.tls]\ncert_source = \"node-tls-cert\"",
            "[version.alternatives.tls]\ncert_source = \"system-roots\"",
        ),
        "version.alternatives[0].tls.cert_source must be one of",
    );
    refused(
        "lnd",
        &replaced(
            &lnd,
            &format!("{tls}\n[[version.examples]]"),
            "[version.alternatives.tls]\ncert_source = \"node-tls-cert\"\nserver_name = \"evil.example\"\n\n[[version.examples]]",
        ),
        "version.alternatives[0].tls.server_name must not name",
    );
    // Its call is on READ_ONLY_CALLS, with the keys of its own source.
    refused(
        "lnd",
        &replaced(
            &lnd,
            "method = \"verrpc.Versioner/GetVersion\"",
            "method = \"lnrpc.Lightning/StopDaemon\"",
        ),
        "version.alternatives[0].call: the grpc call is not in READ_ONLY_CALLS",
    );
    refused(
        "lnd",
        &replaced(
            &lnd,
            "method = \"verrpc.Versioner/GetVersion\"\n",
            "method = \"verrpc.Versioner/GetVersion\"\npath = \"/\"\n",
        ),
        "version.alternatives[0].call.path is not allowed for a grpc call",
    );
    // A command line is a bare program from recognize.binaries, never a shell, never root.
    let argv = "argv = [\"lightning-cli\", \"getinfo\"]";
    refused(
        "core-lightning",
        &replaced(&cln, argv, "argv = [\"lncli\", \"getinfo\"]"),
        "version.alternatives[0].call.argv[0] is not in recognize.binaries",
    );
    refused(
        "core-lightning",
        &replaced(&cln, argv, "argv = [\"sh\", \"-c\", \"lightning-cli\"]"),
        "version.alternatives[0].call.argv[0] must never run a shell or interpreter",
    );
    refused(
        "core-lightning",
        &replaced(
            &cln,
            "run_as = \"service-user-in-container\"",
            "run_as = \"root\"",
        ),
        "version.alternatives[0].call.run_as must be one of",
    );
    // Its endpoint port is one of recognize.ports, and only a network alternative has one;
    // TLS is only for grpc and http.
    refused(
        "lnd",
        &replaced(
            &lnd,
            "source = \"grpc\"\nendpoint_port = 10009",
            "source = \"grpc\"\nendpoint_port = 10010",
        ),
        "version.alternatives[0].endpoint_port must be one of recognize.ports",
    );
    let cli = "[[version.alternatives]]\nsource = \"cli\"\n";
    refused(
        "core-lightning",
        &replaced(&cln, cli, &format!("{cli}endpoint_port = 3010\n")),
        "version.alternatives[0].endpoint_port is only for network sources",
    );
    refused(
        "core-lightning",
        &replaced(
            &cln,
            cli,
            &format!(
                "{cli}\n[version.alternatives.tls]\ncert_source = \"node-tls-cert\"\nserver_name = \"localhost\"\n"
            ),
        ),
        "version.alternatives[0].tls is only for grpc and http sources",
    );
    // An unknown source, and no call table.
    refused(
        "core-lightning",
        &replaced(&cln, cli, "[[version.alternatives]]\nsource = \"ssh\"\n"),
        "version.alternatives[0].source must be one of",
    );
}

// ---------- K1 round 1: gated alternatives, one wire request, bound POST, lab gate evidence ----------

/// LND's gRPC alternative's gate, as `catalog/lnd.toml` writes it: the pinned handshake on
/// 10009.
const LND_GRPC_PIN: &str = "[[recognize.probes]]\nkind = \"tls-pin\"\nport = 10009\n\n";

/// A second LND alternative: the REST versioner on 8080 with no TLS of its own.
const LND_REST_ALTERNATIVE: &str = "[[version.alternatives]]\nsource = \"http\"\nendpoint_port = 8080\n\n[version.alternatives.call]\nmethod = \"GET\"\npath = \"/v2/versioner/version\"\nfield = \"version\"\n\n";

/// A second LND alternative copying clnrest's POST, with LND's own TLS.
const LND_POST_ALTERNATIVE: &str = "[[version.alternatives]]\nsource = \"http\"\nendpoint_port = 8080\n\n[version.alternatives.call]\nmethod = \"POST\"\npath = \"/v1/getinfo\"\nfield = \"version\"\n\n[version.alternatives.tls]\ncert_source = \"node-tls-cert\"\nserver_name = \"localhost\"\n\n";

/// A second Core Lightning alternative: clnrest's getinfo on 3010 with no TLS of its own.
const CLN_REST_ALTERNATIVE_NO_TLS: &str = "[[version.alternatives]]\nsource = \"http\"\nendpoint_port = 3010\n\n[version.alternatives.call]\nmethod = \"POST\"\npath = \"/v1/getinfo\"\nfield = \"version\"\n\n";

/// The same clnrest alternative with its own TLS.
const CLN_REST_ALTERNATIVE: &str = "[[version.alternatives]]\nsource = \"http\"\nendpoint_port = 3010\n\n[version.alternatives.call]\nmethod = \"POST\"\npath = \"/v1/getinfo\"\nfield = \"version\"\n\n[version.alternatives.tls]\ncert_source = \"node-tls-cert\"\nserver_name = \"localhost\"\n\n";

/// A second Core Lightning alternative: a NIP-11 document on 3010.
const CLN_NIP11_ALTERNATIVE: &str = "[[version.alternatives]]\nsource = \"nip11\"\nendpoint_port = 3010\n\n[version.alternatives.call]\nmethod = \"GET\"\npath = \"/\"\naccept = \"application/nostr+json\"\nfield = \"version\"\n\n";

/// Rule 4's message, exactly.
const RULE_4: &str = "identity rule 4: an rpc-challenge gates only an rpc source, beside a probe that names the product";

/// `text` with `alternative` added after its other `[[version.alternatives]]` items.
fn with_alternative(text: &str, alternative: &str) -> String {
    replaced(
        text,
        "[[version.examples]]",
        &format!("{alternative}[[version.examples]]"),
    )
}

/// `text` without the block that starts at `head` and runs to the next blank line.
fn cut_block(text: &str, head: &str) -> String {
    let start = text.find(head).expect("mutation target is gone");
    let len = text[start..].find("\n\n").expect("the block ends") + 2;
    format!("{}{}", &text[..start], &text[start + len..])
}

/// An identity rule's message for `version.alternatives[i]`.
fn alternative_rule(i: usize, rule: u8) -> String {
    let ctx = format!("version.alternatives[{i}]");
    match rule {
        1 => format!("{ctx}: {RULE_1}"),
        2 => format!(
            "{ctx}: identity rule 2: a credential over http needs a pinned certificate (a tls-pin identity probe and {ctx}.tls)"
        ),
        _ => panic!("no such rule"),
    }
}

/// The probes of `e` on the endpoint at `port`: a probe's own port, or
/// `version.endpoint_port` when it names none.
fn probes_on(e: &Entry, port: Option<u16>) -> Vec<&Probe> {
    let default = e.version_call().endpoint_port();
    e.recognize()
        .probes
        .iter()
        .filter(|p| p.port().or(default) == port)
        .collect()
}

/// The message of the panic `f` raises, if it panics.
fn panic_text(f: impl FnOnce()) -> Option<String> {
    let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).err()?;
    Some(
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
            .unwrap_or_default(),
    )
}

#[test]
fn alternatives_pass_the_identity_rules() {
    // Opus r1 L1, Astra r1 M2: a network alternative is held to the identity rules on its
    // own endpoint, so no reviewed way of reading a version sends the credential before a
    // gate there.
    let lnd = text_of("lnd");
    let cln = text_of("core-lightning");
    // Every credentialed network alternative in the embedded catalog has a credential-free
    // gate on its own endpoint (LND's gRPC alternative: the pinned handshake on 10009).
    let cat = catalog::embedded().unwrap();
    let mut seen = 0;
    for e in cat.entries() {
        let v = e.version_call();
        for a in v.alternatives() {
            let network = matches!(
                a.source(),
                Source::Rpc | Source::Grpc | Source::Http | Source::Nip11
            );
            if v.credential() == "none" || !network {
                continue;
            }
            seen += 1;
            assert!(
                probes_on(e, a.endpoint_port())
                    .iter()
                    .any(|p| !p.needs_credential()),
                "{}: an alternative has no credential-free gate on its endpoint",
                e.id()
            );
        }
    }
    assert!(seen == 1, "one credentialed network alternative");
    // That pin is the gate: without it the gRPC alternative is refused (rule 1).
    refused_by(
        "lnd",
        &replaced(&lnd, LND_GRPC_PIN, ""),
        &alternative_rule(0, 1),
    );
    // A REST alternative without its own TLS would send the macaroon over plain HTTP, and
    // the clnrest call without TLS the rune (rule 2); a NIP-11 alternative of a
    // credentialed entry never loads (rule 2: NIP-11 takes no TLS).
    refused_by(
        "lnd",
        &with_alternative(&lnd, LND_REST_ALTERNATIVE),
        &alternative_rule(1, 2),
    );
    refused_by(
        "core-lightning",
        &with_alternative(&cln, CLN_REST_ALTERNATIVE_NO_TLS),
        &alternative_rule(1, 2),
    );
    refused_by(
        "core-lightning",
        &with_alternative(&cln, CLN_NIP11_ALTERNATIVE),
        &alternative_rule(1, 2),
    );
    // With its own TLS the clnrest alternative loads: the pin on 3010 gates it too.
    validate(
        "core-lightning",
        &with_alternative(&cln, CLN_REST_ALTERNATIVE),
    )
    .unwrap();
    // A pin may sit on an alternative's endpoint with TLS (rule 3), but it gates only that
    // endpoint: moving LND's REST pin to the gRPC port leaves REST unpinned (rule 2).
    refused_by("lnd", &replaced(&lnd, LND_PIN, LND_GRPC_PIN), RULE_2);
}

#[test]
fn a_gate_is_never_answered_by_the_credentialed_request() {
    // Astra r1 M3, Opus r1 L2(c): a probe sent without the credential is not the
    // credentialed version call, even on the same path, so the credentialed reply never
    // answers it. LND's state probe moved to the version path makes LND an entry of two
    // requests: one document gives MissingEvidence, never identity and version.
    let lnd = replaced(
        &text_of("lnd"),
        "path = \"/v1/state\"",
        "path = \"/v2/versioner/version\"",
    );
    let e = catalog::load("lnd", &lnd).unwrap();
    let document = u(r#"{"state":"SERVER_ACTIVE","version":"0.21.6-beta"}"#);
    let (identity, version) = e.identify_and_read_reply(&ep(), &[u(TLS_PIN_MARKER)], &document);
    assert!(
        matches!(
            identity,
            ReplyMatch::Unreadable(Unreadable::MissingEvidence)
        ) && version.is_none(),
        "lnd: the credentialed reply answered a gate"
    );
    // Its gates are the pin and that separate request sent with no macaroon; identity
    // needs a reply to each.
    assert!(e.gate_probes().len() == 2, "lnd: two gates");
    assert!(
        e.identify_endpoint(&ep(), &[u(TLS_PIN_MARKER), u("SERVER_ACTIVE")])
            .is_read(),
        "lnd: two-request identity"
    );
    // A probe that carries the credential is the version call's own request: Bitcoin
    // Core still reads identity and version from one document.
    let cat = catalog::embedded().unwrap();
    let core = cat.get("bitcoin-core").unwrap();
    let (identity, version) = core.identify_and_read_reply(
        &ep(),
        &[u(LAB_CHALLENGE)],
        &core_document("/Satoshi:32.1.0/"),
    );
    assert!(
        identity.is_read() && version.as_ref().and_then(VersionMatch::read) == Some("32.1"),
        "bitcoin-core: one document"
    );
}

#[test]
fn a_challenge_gates_only_an_rpc_source_beside_a_product_probe() {
    // Opus r1 L2(a)(b): the 401 challenge says only "a JSON-RPC server with this realm".
    // It gates an rpc source and is never an endpoint's whole identity, and a gate must
    // speak its source's protocol.
    let core = text_of("bitcoin-core");
    let fry = text_of("strfry");
    let lnd = text_of("lnd");
    let challenge_on = |port: u16| {
        format!(
            "[[recognize.probes]]\nkind = \"rpc-challenge\"\nmethod = \"getnetworkinfo\"\nport = {port}\nfield = \"www-authenticate\"\nmatch = '^Basic realm=\"jsonrpc\"$'\n\n[version]\nsource"
        )
    };
    // Bitcoin Core without its subversion probe would be any server answering that realm.
    refused_by(
        "bitcoin-core",
        &cut_block(&core, "[[recognize.probes]]\nkind = \"rpc\"\n"),
        RULE_4,
    );
    // The challenge on strfry's relay port (Astra r1 M5's case) or on LND's gRPC port:
    // no rpc source answers there.
    refused_by(
        "strfry",
        &replaced(&fry, "[version]\nsource", &challenge_on(7777)),
        RULE_4,
    );
    refused_by(
        "lnd",
        &replaced(&lnd, "[version]\nsource", &challenge_on(10009)),
        RULE_4,
    );
    // An HTTP GET is no gate for LND's gRPC alternative (rule 1).
    refused_by(
        "lnd",
        &replaced(
            &lnd,
            LND_GRPC_PIN,
            "[[recognize.probes]]\nkind = \"http\"\nmethod = \"GET\"\npath = \"/v1/state\"\nport = 10009\nfield = \"state\"\nmatch = '^SERVER_ACTIVE$'\n\n",
        ),
        &alternative_rule(0, 1),
    );
}

#[test]
fn the_recordings_judge_needs_lab_evidence_for_each_gate() {
    // Astra r1 M5, Opus r1 L6(a): a gate that reads no body gets a reply only from what
    // lab/up.sh proves for that entry, probe kind and port, never from its kind alone and
    // never from a body. Nutshell with a pin the lab never checked is refused.
    let rec = recordings(&read("fixtures/lab-recorded/manifest.toml"));
    let pinned = replaced(
        &text_of("nutshell"),
        "[version]\nsource",
        "[[recognize.probes]]\nkind = \"tls-pin\"\nport = 3338\n\n[version]\nsource",
    );
    let pinned = replaced(
        &pinned,
        "[[version.examples]]",
        &format!("{LND_TLS}[[version.examples]]"),
    );
    let mut changed = entries();
    changed.insert("nutshell".into(), validate("nutshell", &pinned).unwrap());
    let n = rec.iter().position(|r| r.service == "nutshell").unwrap();
    let Err(e) = check_recordings(&changed, &rec) else {
        panic!("the judge credited a gate the lab never checked");
    };
    assert!(
        e == format!("recording {n} (nutshell): a gate probe has no lab evidence (LAB_GATES)"),
        "nutshell: wrong refusal for an unproved gate"
    );
    // Bitcoin Core's 401 is proved on bitcoind's RPC port only, not on strfry's port; the
    // pins only on the two REST ports, not on LND's gRPC port.
    assert!(lab_gate_evidence("bitcoin-core", ProbeKind::RpcChallenge, Some(18443)).is_some());
    assert!(lab_gate_evidence("strfry", ProbeKind::RpcChallenge, Some(7777)).is_none());
    assert!(lab_gate_evidence("bitcoin-core", ProbeKind::TlsPin, Some(18443)).is_none());
    assert!(lab_gate_evidence("lnd", ProbeKind::TlsPin, Some(10009)).is_none());
    // Every row is the gate of an identity probe of the embedded catalog.
    let cat = catalog::embedded().unwrap();
    for (id, kind, port, _) in LAB_GATES {
        let e = cat.get(id).unwrap();
        assert!(
            e.identity_probes().iter().any(|p| {
                p.kind() == kind && p.port().or(e.version_call().endpoint_port()) == Some(port)
            }),
            "{id}: a LAB_GATES row is not used"
        );
    }
}

#[test]
fn k1_checks_never_print_catalog_values() {
    // Astra r1 M6: the K1 checks compare catalog values under fixed messages. A marker in
    // LND's alternative field fails them, and the failure text does not carry it.
    let cat = load_changed(
        "lnd",
        "method = \"verrpc.Versioner/GetVersion\"\nfield = \"version\"",
        "method = \"verrpc.Versioner/GetVersion\"\nfield = \"reviewmarker\"",
    )
    .unwrap();
    let text = panic_text(|| check_rest_sources(&cat))
        .expect("lnd: the changed alternative field went unnoticed");
    assert!(
        !text.contains("reviewmarker"),
        "lnd: a K1 check printed a catalog value"
    );
}
