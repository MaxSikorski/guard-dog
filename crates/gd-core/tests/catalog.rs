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
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use gd_core::Untrusted;
use gd_core::catalog::{
    self, CallKind, Catalog, EndpointKey, Entry, Identified, IdentifiedBy, MAX_REPLY, OTHER_URLS,
    Pattern, READ_ONLY_CALLS, RELATED_OTHER_OWNER, ReplyMatch, SHARED_PORTS, Source, Unreadable,
    VersionMatch, normalise_image,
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

/// The credential each recorded request must carry, by reply file: reviewed here, never read
/// from the file under test. `None` is no credential.
const RECORDED_AUTH: [(&str, Option<&str>); 7] = [
    // Bitcoin Core: the least-privileged `gdwatch` login (HTTP Basic), for both calls.
    ("bitcoind/getnetworkinfo.json", Some("basic-gdwatch")),
    ("bitcoind/getblockchaininfo.json", Some("basic-gdwatch")),
    // LND's state probe needs no credential (the entry's recognize probe sends none).
    ("lnd/state.json", None),
    // LND's version call needs a "macaroon baked with info:read".
    ("lnd/versioner-version.json", Some("macaroon")),
    // Core Lightning's version call needs a rune restricted to getinfo.
    ("cln/getinfo.json", Some("rune")),
    // Nutshell's /v1/info and strfry's NIP-11 document are public.
    ("nutshell/info.json", None),
    ("strfry/nip11.json", None),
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
    /// The full requests behind the recorded reply files, one per file, as the rows of
    /// `fixtures/lab-recorded/requests.toml` (written by `lab/up.sh`) spell them.
    requests: Vec<RecordedRequest>,
}

/// One recorded request: a `[[request]]` row of `requests.toml`, as `lab_call` sent it.
#[derive(Clone, Debug)]
struct RecordedRequest {
    file: String,
    form: String,
    /// The URL host, a compose service name (empty for a request with no host).
    host: String,
    port: Option<u16>,
    /// The URL path (`/` for every JSON-RPC call).
    path: String,
    accept: Option<String>,
    /// The credential kind the request carried (`basic-gdwatch`, `macaroon`, `rune`), if any.
    auth: Option<String>,
    /// `GET /path`, a method name, or the command line.
    descriptor: String,
}

/// What an entry asks of the product: a call, or the key of an image label.
enum Ask<'a> {
    Call(&'a catalog::Call),
    /// The full label key (an `image-label` source keeps it in `version.call.field`).
    ImageLabel(&'a str),
}

/// The entry's side of the comparison: what it asks, the port it goes to, and where
/// each part sits in the schema, for the fixed-text failure.
struct Request<'a> {
    slug: &'a str,
    /// The schema path of the ask (`version.call`, `recognize.probes[0]`).
    path: String,
    /// The schema path of its port.
    port_path: String,
    /// The index of the recording it is compared with.
    n: usize,
    ask: Option<Ask<'a>>,
    port: Option<u16>,
    /// The entry's own `recognize.ports`: the only ports an entry that pins none may match.
    ports: Vec<u16>,
    /// The compose service the lab runs this entry as (`LAB_SERVICES`); the recorded host
    /// must be it. `None` for an entry the lab does not run.
    host: Option<&'static str>,
}

/// One reviewed REST-to-gRPC/CLI equivalence: the catalog calls one thing, the lab
/// recorded the REST call that stands for it.
struct Equivalent {
    /// The catalog side: form, port and descriptor (a command's words joined by spaces).
    catalog: (&'static str, Option<u16>, &'static str),
    /// The recorded side: form, port, `Accept` (`None` for none), the full descriptor, the
    /// host (the compose service the REST call went to) and the credential kind the call
    /// carried (`None` for none).
    recorded: (
        &'static str,
        Option<u16>,
        Option<&'static str>,
        &'static str,
        &'static str,
        Option<&'static str>,
    ),
    /// Why one stands for the other.
    reason: &'static str,
    /// The upstream document the row rests on (a string, never fetched).
    doc: &'static str,
}

/// The reviewed equivalence table. Adding a row is a reviewed change: a reviewer must
/// check the upstream document named in the row. K1 removes rows as the scanner moves
/// the probes to REST. `request_matches` accepts a recording whose request differs from
/// the entry's only through one of these rows, matched on both sides in full.
const EQUIVALENT_REQUESTS: [Equivalent; 3] = [
    Equivalent {
        catalog: ("grpc", Some(10009), "lnrpc.State/GetState"),
        recorded: ("http", Some(8080), None, "GET /v1/state", "lnd", None),
        reason: "LND's REST proxy (grpc-gateway) maps State.GetState to GET /v1/state and returns the same `state` field (gRPC sends `state` as an enum number, REST as protojson enum names: K1 must render the names before matching, because the probe's `match` expects them)",
        doc: "lightningnetwork/lnd lnrpc/stateservice.yaml (https://lightning.engineering/api-docs/api/lnd/state/get-state/)",
    },
    Equivalent {
        catalog: ("grpc", Some(10009), "verrpc.Versioner/GetVersion"),
        recorded: (
            "http",
            Some(8080),
            None,
            "GET /v2/versioner/version",
            "lnd",
            Some("macaroon"),
        ),
        reason: "grpc-gateway maps Versioner.GetVersion to GET /v2/versioner/version, same `version` field",
        doc: "lightningnetwork/lnd lnrpc/verrpc/verrpc.yaml (https://lightning.engineering/api-docs/api/lnd/versioner/get-version/)",
    },
    Equivalent {
        catalog: ("cli", None, "lightning-cli getinfo"),
        recorded: (
            "http",
            Some(3010),
            None,
            "POST /v1/getinfo",
            "cln",
            Some("rune"),
        ),
        reason: "clnrest exposes every JSON-RPC method as POST /v1/<method> with the same reply object that lightning-cli getinfo prints",
        doc: "https://docs.corelightning.org/docs/rest",
    },
];

/// The one comparison every judge path uses: the entry's FULL request against the
/// recording's FULL request. Allowed: (a) equality, or (b) one row of
/// `EQUIVALENT_REQUESTS` whose catalog side equals the entry's request and whose
/// recorded side equals the recording. Equality means: HTTP method, path, `accept`
/// (including its absence) and the port as a number; RPC and gRPC the method; a command
/// every argument; an image label the full key. An entry that pins no port (Bitcoin
/// Core) matches a recorded port only if it is one of the entry's own `recognize.ports`.
/// The failure is fixed text with the slug, the schema path and the recording's index,
/// never a value.
fn request_matches(entry: &Request, recorded: &RecordedRequest) -> Result<(), String> {
    request_matches_with(entry, recorded, &EQUIVALENT_REQUESTS)
}

fn request_matches_with(
    entry: &Request,
    recorded: &RecordedRequest,
    table: &[Equivalent],
) -> Result<(), String> {
    // The host comes first: the row must be for the compose service this entry runs as, and
    // must sit in that service's reply folder, before any direct or table matching.
    if let Some(host) = entry.host
        && (recorded.host != host || recorded.file.split('/').next() != Some(host))
    {
        return Err(format!(
            "{}: {}.host does not match recording #{}",
            entry.slug, entry.path, entry.n
        ));
    }
    let direct = request_equal(entry, recorded);
    if direct.is_ok() {
        return direct;
    }
    if let Some(Ask::Call(call)) = &entry.ask {
        let (form, descriptor) = call.descriptor();
        let through_a_row = table.iter().any(|row| {
            row.catalog == (form, entry.port, descriptor.as_str())
                && row.recorded.0 == recorded.form
                && row.recorded.1 == recorded.port
                && row.recorded.2 == recorded.accept.as_deref()
                && row.recorded.3 == recorded.descriptor
                && row.recorded.4 == recorded.host
                && row.recorded.5 == recorded.auth.as_deref()
        });
        if through_a_row {
            return Ok(());
        }
    }
    direct
}

/// Direct equality compares EVERY field of the recording, whatever the form: an HTTP
/// call its method, path, `accept` and port; RPC and gRPC their method and port; a
/// command every argument; an image label its full key. A field the entry's form does
/// not have (`accept` for RPC, gRPC, CLI and image labels; the port for CLI and image
/// labels) must be absent from the recording.
fn request_equal(entry: &Request, recorded: &RecordedRequest) -> Result<(), String> {
    let fail = |at: &str| {
        Err(format!(
            "{}: {at} does not match recording #{}",
            entry.slug, entry.n
        ))
    };
    // Whether the form takes a port; the port is compared at the end only for those.
    let mut has_port = true;
    match &entry.ask {
        None => return fail(&entry.path),
        Some(Ask::ImageLabel(key)) => {
            if recorded.form != "label" || recorded.accept.is_some() || recorded.port.is_some() {
                return fail(&entry.path);
            }
            if recorded.descriptor != *key {
                return fail(&format!("{}.field", entry.path));
            }
            return if entry.port.is_none() {
                Ok(())
            } else {
                fail(&entry.port_path)
            };
        }
        Some(Ask::Call(call)) => {
            if call.descriptor().0 != recorded.form {
                return fail(&entry.path);
            }
            match call.kind() {
                CallKind::Http { path, accept } => {
                    if recorded.descriptor.strip_prefix("GET ").is_none() {
                        return fail(&format!("{}.method", entry.path));
                    }
                    if recorded.descriptor.strip_prefix("GET ") != Some(path.as_str()) {
                        return fail(&format!("{}.path", entry.path));
                    }
                    if accept.as_deref() != recorded.accept.as_deref() {
                        return fail(&format!("{}.accept", entry.path));
                    }
                }
                CallKind::Cli { argv, .. } => {
                    let words: Vec<&str> = recorded.descriptor.split(' ').collect();
                    if words.len() != argv.len() || words.iter().zip(argv).any(|(w, a)| w != a) {
                        return fail(&format!("{}.argv", entry.path));
                    }
                    if recorded.accept.is_some() {
                        return fail(&format!("{}.accept", entry.path));
                    }
                    has_port = false;
                }
                CallKind::Rpc { method } | CallKind::Grpc { method } => {
                    if *method != recorded.descriptor {
                        return fail(&format!("{}.method", entry.path));
                    }
                    // A JSON-RPC call goes to the endpoint's root path.
                    if matches!(call.kind(), CallKind::Rpc { .. }) && recorded.path != "/" {
                        return fail(&format!("{}.path", entry.path));
                    }
                    if recorded.accept.is_some() {
                        return fail(&format!("{}.accept", entry.path));
                    }
                }
                _ => return fail(&entry.path),
            }
        }
    }
    let port_ok = if has_port {
        entry.port == recorded.port
            || (entry.port.is_none() && recorded.port.is_some_and(|p| entry.ports.contains(&p)))
    } else {
        entry.port.is_none() && recorded.port.is_none()
    };
    if port_ok {
        Ok(())
    } else {
        fail(&entry.port_path)
    }
}

/// The request of an entry's version call, for recording `n`.
fn version_request<'a>(id: &'a str, e: &'a Entry, n: usize) -> Request<'a> {
    let call = e.version_call().call();
    let ask = match call.call() {
        Some(c) => Some(Ask::Call(c)),
        None if e.version_call().source() == Source::ImageLabel => {
            Some(Ask::ImageLabel(call.field()))
        }
        None => None,
    };
    Request {
        slug: id,
        path: "version.call".into(),
        port_path: "version.endpoint_port".into(),
        n,
        ask,
        port: e.version_call().endpoint_port(),
        ports: e.recognize().ports.iter().map(|p| p.port).collect(),
        host: lab_service(id),
    }
}

/// The request of an entry's identity probe number `i`, for recording `n`.
fn probe_request<'a>(id: &'a str, e: &'a Entry, i: usize, n: usize) -> Request<'a> {
    let probe = e.identity_probes()[i];
    Request {
        slug: id,
        path: format!("recognize.probes[{i}]"),
        port_path: format!("recognize.probes[{i}].port"),
        n,
        ask: Some(Ask::Call(probe.call())),
        port: probe.port().or(e.version_call().endpoint_port()),
        ports: e.recognize().ports.iter().map(|p| p.port).collect(),
        host: lab_service(id),
    }
}

/// The recording of `file` in the manifest's service for entry `id`, with its index.
fn recording_of<'a>(rec: &'a [Recorded], id: &str, file: &str) -> (usize, &'a RecordedRequest) {
    let n = rec
        .iter()
        .position(|r| r.id == id)
        .expect("the entry has a recording");
    let q = rec[n]
        .requests
        .iter()
        .find(|q| q.file == file)
        .expect("the recording has a request line for the file");
    (n, q)
}

/// The only way a test reads a recorded reply: the entry's request is compared with the
/// recording's request first, and the file is read only if they match. `Ok(None)` is a
/// reply with no string at the field.
fn recorded_reply_for(
    request: &Request,
    recording: &RecordedRequest,
    envelope: &str,
    field: &str,
) -> Result<Option<Untrusted<String>>, String> {
    request_matches(request, recording)?;
    Ok(recorded_reply(&recording.file, envelope, field))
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
            let (service, raw, _) = pending
                .take()
                .expect("a version line follows a reported line");
            out.push(Recorded {
                service,
                id: id.take().expect("an id line comes first"),
                raw,
                version: ver,
                requests: Vec::new(),
            });
        }
    }
    // The requests come from requests.toml (written by lab/up.sh), one row per reply file;
    // each goes to the service whose folder holds its file.
    for q in parse_requests(&read(REQUESTS_FILE)).unwrap_or_else(|why| panic!("{why}")) {
        let folder = q.file.split('/').next().unwrap_or("");
        out.iter_mut()
            .find(|r| r.service == folder)
            .expect("a request row names a lab service")
            .requests
            .push(q);
    }
    out
}

/// The recorded requests: written by `lab/up.sh`, committed as it wrote them.
const REQUESTS_FILE: &str = "fixtures/lab-recorded/requests.toml";

/// The rows of a `requests.toml`, by the grammar `lab/lib.sh` writes. Every key is
/// checked; a failure names the row's index and the field, never a value.
fn parse_requests(text: &str) -> Result<Vec<RecordedRequest>, String> {
    let table = parse_table(text, "requests.toml")?;
    if table.keys().any(|k| k != "format" && k != "request")
        || table.get("format") != Some(&Value::Integer(1))
    {
        return Err("requests.toml: the top level is not `format = 1` and rows".into());
    }
    let rows = table
        .get("request")
        .and_then(Value::as_array)
        .ok_or("requests.toml: no request rows")?;
    let mut out = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        let row = row.as_table().ok_or(format!("request {i}: not a table"))?;
        let text = |k: &str| -> Result<Option<&str>, String> {
            match row.get(k) {
                None => Ok(None),
                Some(Value::String(s)) => Ok(Some(s.as_str())),
                Some(_) => Err(format!("request {i}: {k} is not a string")),
            }
        };
        let need = |k: &str| text(k)?.ok_or(format!("request {i}: {k} is missing"));
        let grammar = |k: &str, v: &str, re: &str| {
            if Regex::new(re).unwrap().is_match(v) {
                Ok(())
            } else {
                Err(format!("request {i}: {k} is outside its grammar"))
            }
        };
        const KEYS: [&str; 9] = [
            "file",
            "transport",
            "method",
            "host",
            "port",
            "path",
            "accept",
            "rpc_method",
            "auth",
        ];
        if row.keys().any(|k| !KEYS.contains(&k.as_str())) {
            return Err(format!("request {i}: an unknown field"));
        }
        let (file, transport, method) = (need("file")?, need("transport")?, need("method")?);
        let (host, path) = (need("host")?, need("path")?);
        grammar("file", file, r"^[a-z]+/[a-z0-9-]+\.json$")?;
        grammar("host", host, r"^[a-z]+$")?;
        grammar("path", path, r"^/[A-Za-z0-9/._-]*$")?;
        if method != "GET" && method != "POST" {
            return Err(format!("request {i}: method is outside its grammar"));
        }
        let port = match row.get("port") {
            Some(Value::Integer(p)) if (1..=65535).contains(p) => u16::try_from(*p).ok(),
            _ => None,
        }
        .ok_or(format!("request {i}: port is not 1 to 65535"))?;
        let accept = text("accept")?;
        if let Some(a) = accept {
            grammar("accept", a, r"^[A-Za-z0-9.+/-]+$")?;
            if a == "-" {
                return Err(format!("request {i}: accept is outside its grammar"));
            }
        }
        if let Some(a) = text("auth")?
            && !["basic-gdwatch", "macaroon", "rune"].contains(&a)
        {
            return Err(format!("request {i}: auth is outside its grammar"));
        }
        let rpc = text("rpc_method")?;
        let descriptor = match (transport, rpc) {
            ("http", None) => format!("{method} {path}"),
            ("rpc", Some(m)) if method == "POST" => {
                grammar("rpc_method", m, r"^[a-z]+$")?;
                m.to_string()
            }
            _ => return Err(format!("request {i}: transport and rpc_method disagree")),
        };
        out.push(RecordedRequest {
            file: file.to_string(),
            form: transport.to_string(),
            host: host.to_string(),
            port: Some(port),
            path: path.to_string(),
            accept: accept.map(str::to_string),
            auth: text("auth")?.map(str::to_string),
            descriptor,
        });
    }
    Ok(out)
}

/// The compose service the lab runs the catalog entry `id` as.
fn lab_service(id: &str) -> Option<&'static str> {
    LAB_SERVICES.iter().find(|(_, i)| *i == id).map(|(s, _)| *s)
}

fn lab_id(service: &str) -> Option<&'static str> {
    LAB_SERVICES
        .iter()
        .find(|(s, _)| *s == service)
        .map(|(_, id)| *id)
}

/// Every recorded reply has a mapped lab service and a loaded entry that
/// identifies it and reads the recorded version. Every lab service has a recording.
fn check_recordings(entries: &BTreeMap<String, Table>, rec: &[Recorded]) -> Result<(), String> {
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
        // Each recorded request went to the service whose folder holds its reply file.
        for (i, q) in r.requests.iter().enumerate() {
            if q.host != r.service || q.file.split('/').next() != Some(r.service.as_str()) {
                return Err(format!(
                    "recording {n} ({id}): request {i}: its host or reply folder is not the service"
                ));
            }
        }
        // Each request carries exactly the credential the reviewed table expects for its file.
        for (i, q) in r.requests.iter().enumerate() {
            let want = RECORDED_AUTH.iter().find(|(f, _)| *f == q.file);
            if want.is_none_or(|(_, auth)| *auth != q.auth.as_deref()) {
                return Err(format!(
                    "recording {n} ({id}): request {i}: its credential is not the expected one"
                ));
            }
        }
        let entry = entries
            .get(id)
            .ok_or(format!("recorded service `{id}` has no catalog entry"))?;
        let e = loaded_entry(id, entry)?;
        // Every request the entry makes must be the request that was recorded, before any
        // recorded reply is read: version evidence and identity evidence alike.
        let (_, vfile, venvelope) = RECORDED_VERSIONS
            .iter()
            .find(|(owner, _, _)| *owner == id)
            .ok_or(format!(
                "recording {n} ({id}): no recorded version reply file"
            ))?;
        let recorded_for = |file: &str| r.requests.iter().find(|q| q.file == file);
        let version_request = version_request(id, &e, n);
        let Some(vq) = recorded_for(vfile) else {
            return Err(format!("{id}: version.call does not match recording #{n}"));
        };
        request_matches(&version_request, vq)?;
        let probes_by_request = matches!(
            e.version_call().source(),
            Source::Rpc | Source::Grpc | Source::Http | Source::Nip11
        );
        if probes_by_request {
            let (_, pfile, _) = RECORDED_PROBES
                .iter()
                .find(|(owner, _, _)| *owner == id)
                .ok_or(format!(
                    "recording {n} ({id}): no recorded probe reply file"
                ))?;
            for i in 0..e.identity_probes().len() {
                let probe_request = probe_request(id, &e, i, n);
                match recorded_for(pfile) {
                    Some(q) => request_matches(&probe_request, q)?,
                    None => {
                        return Err(format!(
                            "{id}: recognize.probes[{i}] does not match recording #{n}"
                        ));
                    }
                }
            }
        }
        let (proof, key) = match e.version_call().source() {
            Source::Rpc | Source::Grpc | Source::Http | Source::Nip11 => {
                let missing = || {
                    format!(
                        "recording {n} ({id}): the recorded probe reply does not identify the entry"
                    )
                };
                let (_, file, envelope) = RECORDED_PROBES
                    .iter()
                    .find(|(owner, _, _)| *owner == id)
                    .ok_or_else(missing)?;
                let q = recorded_for(file).ok_or_else(missing)?;
                let mut replies = Vec::new();
                for (i, probe) in e.identity_probes().iter().enumerate() {
                    let reply = recorded_reply_for(
                        &probe_request(id, &e, i, n),
                        q,
                        envelope,
                        probe.field(),
                    )?;
                    replies.push(reply.ok_or_else(missing)?);
                }
                let key = ep();
                let ReplyMatch::Read(proof) = e.identify_endpoint(&key, &replies) else {
                    return Err(missing());
                };
                (proof, key)
            }
            Source::ImageLabel | Source::Cli => {
                let missing =
                    || format!("recording {n} ({id}): the lab image does not identify the entry");
                let (_, _, image) = lab
                    .iter()
                    .find(|(svc, _, _)| *svc == r.service)
                    .ok_or_else(missing)?;
                let key = ck();
                let ReplyMatch::Read(proof) = e.identify_image(&key, &u(image)) else {
                    return Err(missing());
                };
                (proof, key)
            }
            Source::PlatformManifest => {
                return Err(format!(
                    "recording {n} ({id}): no lab evidence for this version source"
                ));
            }
        };
        // The version reply comes from the recorded file, read at the field the loaded entry
        // names; the manifest's `raw` is only compared with it, never read as the reply.
        let field = e.version_call().call().field();
        let reply = recorded_reply_for(&version_request, vq, venvelope, field)?.ok_or(format!(
            "{id}: recording {n}: version.call.field has no string value in the recorded reply"
        ))?;
        if reply.expose_untrusted() != &r.raw {
            return Err(format!(
                "{id}: recording {n}: version.call.field in the recorded reply differs from the manifest's reported value"
            ));
        }
        if proof.read_version(&key, &reply) != VersionMatch::Read(r.version.as_str()) {
            // Never the reply or the versions: only the service and the id.
            return Err(format!(
                "{id}: the loaded entry on the recording {n} reply does not give the version the lab recorded"
            ));
        }
    }
    Ok(())
}

/// No entry's version regex or probe pattern may match another entry's recorded or real
/// example reply. Advisory-derived examples (`source_kind = "advisory"`) are left out: they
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
        let key = EndpointKey::for_container("docker", &u("lab")).unwrap();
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

/// The ports a service's own definition names in port-bearing places, and only there:
/// compose `ports:` short syntax (`[host-ip:][host-port:]container-port[/proto]`, an IPv6
/// host in brackets; only the container port counts) and `expose:` items; the command
/// flags in `PORT_FLAGS`; environment keys ending in `_PORT`; healthcheck URLs
/// `http://127.0.0.1:<port>/...`. A port is a whole decimal number with no leading `0`;
/// for a `host:port` flag value it is the digits after the last `:`.
const PORT_FLAGS: [&str; 8] = [
    "--listen=",
    "--rpclisten=",
    "--restlisten=",
    "--bind-addr=",
    "--clnrest-port=",
    "-rpcport=",
    "-port=",
    "-rpcbind=",
];

/// The flags that name ANOTHER service's `<service>:<port>`; the only cross-service
/// evidence. Every flag the shipped compose uses for it is here.
const CROSS_SERVICE_FLAGS: [&str; 1] = ["--bitcoind.rpchost="];

/// The container port of one compose `ports:` short-syntax item, or `None` when the item
/// is not in that grammar (then it is no evidence).
fn container_port_of(item: &str) -> Option<u64> {
    let (addr, proto) = match item.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (item, None),
    };
    if proto.is_some_and(|p| !matches!(p, "tcp" | "udp" | "sctp")) {
        return None;
    }
    // An IPv6 host is in brackets; everything after its `]:` is `[host-port:]container-port`.
    let ports_part = if let Some(rest) = addr.strip_prefix('[') {
        let (ip, tail) = rest.split_once("]:")?;
        ip.parse::<Ipv6Addr>().ok()?;
        tail.to_string()
    } else {
        addr.to_string()
    };
    let parts: Vec<&str> = ports_part.split(':').collect();
    let bracketed = addr.starts_with('[');
    match parts.as_slice() {
        [container] => whole_port(container),
        [host, container] => {
            // host-port:container-port, or (unbracketed) host-ip:container-port.
            let host_ok =
                whole_port(host).is_some() || (!bracketed && host.parse::<Ipv4Addr>().is_ok());
            if host_ok { whole_port(container) } else { None }
        }
        [ip, host, container] if !bracketed => {
            let ip_ok = ip.parse::<Ipv4Addr>().is_ok();
            let host_ok = host.is_empty() || whole_port(host).is_some();
            if ip_ok && host_ok {
                whole_port(container)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn own_ports(svc: &Yaml) -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    let after_last_colon = |v: &str| whole_port(v.rsplit(':').next().unwrap_or(""));
    for item in yaml_words(&svc["ports"]) {
        out.extend(container_port_of(&item));
    }
    for item in yaml_words(&svc["expose"]) {
        let (port, proto) = match item.split_once('/') {
            Some((a, p)) => (a.to_string(), Some(p.to_string())),
            None => (item.clone(), None),
        };
        if proto.is_none_or(|p| matches!(p.as_str(), "tcp" | "udp" | "sctp")) {
            out.extend(whole_port(&port));
        }
    }
    for word in yaml_words(&svc["command"]) {
        for flag in PORT_FLAGS {
            if let Some(v) = word.strip_prefix(flag) {
                out.extend(after_last_colon(v));
            }
        }
    }
    let env = &svc["environment"];
    let pairs: Vec<(String, String)> = match env {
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
    for (k, v) in pairs {
        if k.ends_with("_PORT") {
            out.extend(whole_port(&v));
        }
    }
    let url = Regex::new(r"^http://127\.0\.0\.1:([0-9]+)(?:/|$)").unwrap();
    for word in yaml_words(&svc["healthcheck"]["test"]) {
        if let Some(c) = url.captures(&word) {
            out.extend(whole_port(&c[1]));
        }
    }
    out
}

/// The ports another service's `command` names for `svc`: only the value of a flag in
/// `CROSS_SERVICE_FLAGS`, exactly `<svc>:<port>`. Never an environment value, a label or
/// any other scalar.
fn cross_ports(other: &Yaml, svc: &str) -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    for word in yaml_words(&other["command"]) {
        for flag in CROSS_SERVICE_FLAGS {
            if let Some(port) = word
                .strip_prefix(flag)
                .and_then(|v| v.strip_prefix(svc))
                .and_then(|v| v.strip_prefix(':'))
            {
                out.extend(whole_port(port));
            }
        }
    }
    out
}

/// A port whose source is the lab file must be named in a port-bearing place of that
/// service's own definition (`own_ports`), or as the `<service>:<port>` value of a
/// reviewed cross-service flag (`cross_ports`) in another lab service's command.
fn check_lab_ports(
    entries: &BTreeMap<String, Table>,
    services: &BTreeMap<String, Yaml>,
) -> Result<(), String> {
    for (id, e) in entries {
        let Some(svc) = LAB_SERVICES.iter().find(|(_, i)| i == id).map(|(s, _)| *s) else {
            continue;
        };
        for p in tables(table(e, "recognize", id)?, "ports", id)? {
            if p.get("source").and_then(Value::as_str) != Some(LAB_FILE) {
                continue;
            }
            let port = u64::try_from(p["port"].as_integer().unwrap()).ok();
            let found = services
                .get(svc)
                .is_some_and(|y| own_ports(y).iter().any(|own| Some(*own) == port))
                || services
                    .values()
                    .any(|y| cross_ports(y, svc).iter().any(|c| Some(*c) == port));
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
    // The entry's own example must still load, so it moves with the regex.
    let ex = v["examples"].as_array_mut().unwrap()[0]
        .as_table_mut()
        .unwrap();
    ex.insert("raw".into(), Value::String("v26.06.8".into()));
    ex.insert("version".into(), Value::String("26.06.8".into()));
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
        e == format!("nutshell: version.call.path does not match recording #{n}"),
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
    let rec = recordings(&read("fixtures/lab-recorded/manifest.toml"));
    let (n, q) = recording_of(&rec, "bitcoin-core", "bitcoind/getnetworkinfo.json");
    let reply = recorded_reply_for(
        &probe_request("bitcoin-core", core, 0, n),
        q,
        "result.",
        core.identity_probes()[0].field(),
    )
    .unwrap()
    .unwrap();
    let ReplyMatch::Read(core) = core.identify_endpoint(&key, &[reply]) else {
        panic!("bitcoin-core: recorded reply did not identify the product");
    };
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
            core.read_version(&key, &u(raw)).read() == want,
            "bitcoin-core: wrong read for case {n}"
        );
    }
    let cln = all.get("core-lightning").unwrap();
    let key = ck();
    let ReplyMatch::Read(cln) = cln.identify_image(&key, &u("elementsproject/lightningd:v26.06.9"))
    else {
        panic!("core-lightning: lab image did not identify the product");
    };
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
    assert!(cited >= 6, "the lab ports are cited, found {cited}");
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
    let cred = "credential = \"rpcauth user with rpcwhitelist=<user>:getnetworkinfo\"";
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
    c(
        "method = \"getnetworkinfo\"",
        "method = \"stop\"",
        "READ_ONLY_CALLS",
    );
    c(
        "method = \"getnetworkinfo\"",
        "method = \"getnetworkinfo/../stop\"",
        "`..`",
    );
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
        "source = \"lab/compose.yml\"",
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

/// The identity probe reply of each network-source entry that matches it.
const IDENTITY_REPLIES: [(&str, &str); 4] = [
    ("bitcoin-core", "/Satoshi:32.1.0/"),
    ("lnd", "SERVER_ACTIVE"),
    ("nutshell", "Nutshell/0.21.0"),
    ("strfry", "git+https://github.com/hoytech/strfry.git"),
];

/// A container key for tests that only need some container.
fn ck() -> EndpointKey {
    EndpointKey::for_container("docker", &u("c1")).unwrap()
}

/// The key of the one endpoint the tests observe.
fn ep() -> EndpointKey {
    EndpointKey::new("host-a.test", 7777)
}

#[test]
fn endpoint_keys_keep_ipv6_zone_ids_exact() {
    // Codex catalog r9 MEDIUM 1: a zone id (an interface name) is case-sensitive.
    let key = |h: &str| EndpointKey::new(h, 7777);
    assert!(
        key("fe80::1%labA") != key("fe80::1%laba"),
        "zone ids were case folded"
    );
    assert!(
        key("[fe80::1%labA]") != key("[fe80::1%laba]"),
        "bracketed zone ids were case folded"
    );
    // Controls: the address and a DNS name fold, the zone does not.
    assert!(key("FE80::1%labA") == key("fe80::1%labA"));
    assert!(key("[FE80::1%labA]") == key("fe80::1%labA"));
    assert!(EndpointKey::new("Example.COM", 443) == EndpointKey::new("example.com", 443));
    assert!(EndpointKey::new("example.com", 443) != EndpointKey::new("example.com", 444));
    // IPv4-mapped IPv6: today's behaviour, pinned so it cannot drift.
    assert!(key("::FFFF:127.0.0.1") == key("::ffff:127.0.0.1"));
    assert!(key("::ffff:127.0.0.1") != key("127.0.0.1"));
    // The reported scenario: a strfry proof made for the `labA` endpoint does not read
    // a reply from the `laba` endpoint.
    let cat = catalog::embedded().unwrap();
    let fry = cat.get("strfry").unwrap();
    let a = key("fe80::1%labA");
    let b = key("fe80::1%laba");
    let ReplyMatch::Read(proof) =
        fry.identify_endpoint(&a, &[u("git+https://github.com/hoytech/strfry.git")])
    else {
        panic!("strfry was not identified");
    };
    assert!(proof.read_version(&a, &u("1.1.2")).read().is_some());
    assert!(
        proof.read_version(&b, &u("1.1.2"))
            == VersionMatch::Unreadable(Unreadable::MissingEvidence),
        "a proof for one zone read a reply from another"
    );
}

/// The proof of identity for an entry, from its probe reply; panics when it is not `Read`.
fn identified<'e>(e: &'e Entry, reply: &str) -> Identified<'e> {
    match e.identify_endpoint(&ep(), &[u(reply)]) {
        ReplyMatch::Read(i) => i,
        other => panic!("{}: not identified: {other:?}", e.id()),
    }
}

#[test]
fn identity_comes_before_the_version() {
    // Codex catalog r2 HIGH 1: a version is read only from an identified product.
    let cat = catalog::embedded().unwrap();
    let fry = cat.get("strfry").unwrap();
    assert!(matches!(
        fry.identify_endpoint(&ep(), &[u("other-relay")]),
        ReplyMatch::NoMatch
    ));
    let id = identified(fry, "git+https://github.com/hoytech/strfry.git");
    assert_eq!(
        id.read_version(&ep(), &u("1.1.2")),
        VersionMatch::Read("1.1.2")
    );
    assert_eq!(id.entry().id(), "strfry");
    assert_eq!(id.by(), IdentifiedBy::Probes);
    // The wrong number of replies, or none, is missing evidence.
    assert!(matches!(
        fry.identify_endpoint(&ep(), &[]),
        ReplyMatch::Unreadable(Unreadable::MissingEvidence)
    ));
    assert!(matches!(
        fry.identify_endpoint(&ep(), &[u("a"), u("b")]),
        ReplyMatch::Unreadable(Unreadable::MissingEvidence)
    ));

    // Bitcoin Core: the identity probe refuses Knots and anything partial.
    let core = cat.get("bitcoin-core").unwrap();
    let id = identified(core, "/Satoshi:32.1.0/");
    assert_eq!(
        id.read_version(&ep(), &u("/Satoshi:32.1.0/")),
        VersionMatch::Read("32.1")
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
                core.identify_endpoint(&ep(), &[u(raw)]),
                ReplyMatch::NoMatch
            ),
            "bitcoin-core: reply {n} was identified"
        );
    }

    // Evidence kind: the version source says which evidence it can use.
    let lnd = cat.get("lnd").unwrap();
    let by_probe = identified(lnd, "SERVER_ACTIVE");
    assert_eq!(
        by_probe.read_version(&ep(), &u("0.21.6-beta")),
        VersionMatch::Read("0.21.6-beta")
    );
    let by_image = match lnd.identify_image(&ck(), &u("lightninglabs/lnd:v0.21.6-beta")) {
        ReplyMatch::Read(i) => i,
        other => panic!("{other:?}"),
    };
    assert_eq!(by_image.by(), IdentifiedBy::Image);
    assert_eq!(
        by_image.read_version(&ck(), &u("0.21.6-beta")),
        VersionMatch::Unreadable(Unreadable::MissingEvidence)
    );
    let cln = cat.get("core-lightning").unwrap();
    let cln_image = match cln.identify_image(&ck(), &u("elementsproject/lightningd:v26.06.9")) {
        ReplyMatch::Read(i) => i,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        cln_image.read_version(&ck(), &u("v26.06.9")),
        VersionMatch::Read("26.06.9")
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
    for raw in ["", "garbage", "0.21.6"] {
        assert_eq!(
            id.read_version(&ep(), &u(raw)),
            VersionMatch::Unreadable(Unreadable::NotAVersion),
            "{raw:?}"
        );
    }
    assert_eq!(
        id.read_version(&ep(), &u(&"1".repeat(MAX_REPLY + 1))),
        VersionMatch::Unreadable(Unreadable::TooLong)
    );
    assert_eq!(
        id.read_version(&ep(), &u("١.٢.٣-beta")),
        VersionMatch::Unreadable(Unreadable::NonAscii)
    );
    // A release candidate is identified by Bitcoin Core's probe, and its version is unread.
    let core = cat.get("bitcoin-core").unwrap();
    let rc = identified(core, "/Satoshi:0.21.0rc1/");
    assert_eq!(
        rc.read_version(&ep(), &u("/Satoshi:0.21.0rc1/")),
        VersionMatch::Unreadable(Unreadable::NotAVersion)
    );
    // Every network-source entry: an identified read of a 257-byte reply is TooLong.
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
        let id = identified(e, reply);
        let long = format!("{}{}", "1".repeat(MAX_REPLY), ".0.0");
        assert_eq!(
            id.read_version(&ep(), &u(&long)),
            VersionMatch::Unreadable(Unreadable::TooLong),
            "{}",
            e.id()
        );
        seen.push(e.id());
    }
    assert_eq!(seen.len(), IDENTITY_REPLIES.len(), "{seen:?}");
}

#[test]
fn a_network_source_needs_an_identity_probe() {
    // Codex catalog r2 HIGH 1: no identity check on the endpoint, no network source.
    let lnd = text_of("lnd");
    let block = "[[recognize.probes]]\nkind = \"grpc\"\nmethod = \"lnrpc.State/GetState\"\nport = 10009\nfield = \"state\"\nmatch = '^(?:NON_EXISTING|LOCKED|UNLOCKED|RPC_ACTIVE|SERVER_ACTIVE|WAITING_TO_START)$'\n\n";
    refused(
        "lnd",
        &replaced(&lnd, block, ""),
        "a network source needs a recognize.probes item",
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
    assert_eq!(v.source(), catalog::Source::Grpc);
    assert!(
        v.endpoint_port() == Some(10009),
        "lnd: version.call.port differs"
    );
    assert!(
        v.call().field() == "version",
        "lnd: version.call.field differs"
    );
    assert!(
        v.call().call().map(catalog::Call::kind)
            == Some(&catalog::CallKind::Grpc {
                method: "verrpc.Versioner/GetVersion".into()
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
                path: "/".into(),
                accept: Some("application/nostr+json".into())
            }),
        "strfry: version.call kind, path or accept differs"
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
    let at = escaped
        .lines()
        .position(|l| l.contains("a\\u001bb"))
        .expect("the mutated line is in the text")
        + 1;
    assert!(
        validate("lnd", &escaped).is_err_and(|e| e == format!("lnd: line {at} has a secret shape")),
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
        err.message() == "line 3 has a secret shape",
        "wrong refusal (wanted `line 3 has a secret shape`)"
    );
    check(err, "line 3 has a secret shape");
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
        err.message() == "line 7 has a secret shape",
        "wrong refusal (wanted `line 7 has a secret shape`)"
    );
    check(err, "line 7 has a secret shape");
    let argv = "argv = [\"lightning-cli\", \"getinfo\"]";
    for (to, label) in [
        ("[\"QZXMARK/x\", \"getinfo\"]", "version.call.argv[0]"),
        ("[\"lightning-cli\", \"QZXMARK;x\"]", "version.call.argv[1]"),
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
        err.message() == "line 29 has a secret shape",
        "wrong refusal (wanted `line 29 has a secret shape`)"
    );
    check(err, "line 29 has a secret shape");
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
        err.message() == "line 38 has a secret shape",
        "wrong refusal (wanted `line 38 has a secret shape`)"
    );
    check(err, "line 38 has a secret shape");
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
fn recorded_reply(file: &str, envelope: &str, field: &str) -> Option<Untrusted<String>> {
    let path = root().join("fixtures/lab-recorded/replies").join(file);
    assert!(
        fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()),
        "a recorded reply is not a regular file"
    );
    let text = fs::read_to_string(path).expect("could not read a recorded reply");
    let mut v = parse_json(&text, "a recorded reply").unwrap_or_else(|why| panic!("{why}"));
    for part in format!("{envelope}{field}").split('.') {
        v = v.get_mut(part)?.take();
    }
    v.as_str().map(u)
}

#[test]
fn probes_read_the_recorded_replies() {
    // Opus catalog r2 LOW 3, Codex r4 LOW 1: each entry's identity probe and version regex
    // read the lab's own recorded replies, taking the field names from the loaded entry. The
    // lnd file is the REST `GET /v1/state` reply; its `state` is the same as gRPC `GetState`'s,
    // which the probe calls today (K1 moves the probe to REST).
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
        let probe_field = e.identity_probes()[0].field();
        let (pn, pq) = recording_of(&rec, id, probe_file);
        let probe_reply =
            recorded_reply_for(&probe_request(id, e, 0, pn), pq, envelope, probe_field)
                .unwrap_or_else(|why| panic!("{why}"))
                .expect(&missing);
        let (vn, vq) = recording_of(&rec, id, version_file);
        let version_reply = recorded_reply_for(
            &version_request(id, e, vn),
            vq,
            envelope,
            e.version_call().call().field(),
        )
        .unwrap_or_else(|why| panic!("{why}"))
        .expect(&missing);
        let proof = match e.identify_endpoint(&ep(), std::slice::from_ref(&probe_reply)) {
            ReplyMatch::Read(i) => i,
            _ => panic!("{id}: the recorded probe reply did not identify the product"),
        };
        assert!(
            proof.read_version(&ep(), &version_reply) == VersionMatch::Read(expected),
            "{id}: the recorded version reply did not give the expected version"
        );
        let manifest = rec.iter().find(|r| r.id == id).unwrap();
        assert!(
            manifest.version == expected,
            "{id}: the manifest version differs from the expected one"
        );
    }
    // A catalog field the recorded reply does not have fails the lookup.
    let changed = replaced(&text_of("lnd"), "field = \"state\"", "field = \"status\"");
    let lnd_changed = catalog::load("lnd", &changed).unwrap();
    assert!(
        lnd_changed.identity_probes()[0].field() == "status",
        "lnd: recognize.probes[0].field differs"
    );
    let (n, q) = recording_of(&rec, "lnd", "lnd/state.json");
    assert!(
        recorded_reply_for(
            &probe_request("lnd", &lnd_changed, 0, n),
            q,
            "",
            lnd_changed.identity_probes()[0].field()
        )
        .is_ok_and(|reply| reply.is_none())
    );
    // Cross-check: lnd's probe does not read strfry's recorded reply.
    let lnd = cat.get("lnd").unwrap();
    let fry = cat.get("strfry").unwrap();
    let (n, q) = recording_of(&rec, "strfry", "strfry/nip11.json");
    let fry_software = recorded_reply_for(
        &probe_request("strfry", fry, 0, n),
        q,
        "",
        fry.identity_probes()[0].field(),
    )
    .unwrap()
    .unwrap();
    assert!(matches!(
        lnd.identify_endpoint(&ep(), &[fry_software]),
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
    let id = identified(core, "/Satoshi:28.1.0(mynode)/");
    assert_eq!(
        id.read_version(&ep(), &u("/Satoshi:28.1.0(mynode)/")),
        VersionMatch::Unreadable(Unreadable::NotAVersion)
    );
    for (n, ok) in ["/Satoshi:32.1.0/", "/Satoshi:28.0.0rc1/", "/Satoshi:30.2/"]
        .into_iter()
        .enumerate()
    {
        assert!(
            identified(core, ok).entry().id() == "bitcoin-core",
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
                core.identify_endpoint(&ep(), &[u(raw)]),
                ReplyMatch::NoMatch
            ),
            "bitcoin-core: look-alike {n} was identified"
        );
    }
    let nut = cat.get("nutshell").unwrap();
    let id = identified(nut, "Nutshell/0.21.0-rc1");
    assert_eq!(
        id.read_version(&ep(), &u("Nutshell/0.21.0-rc1")),
        VersionMatch::Unreadable(Unreadable::NotAVersion)
    );
    assert_eq!(
        identified(nut, "Nutshell/0.21.0").read_version(&ep(), &u("Nutshell/0.21.0")),
        VersionMatch::Read("0.21.0")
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
            matches!(nut.identify_endpoint(&ep(), &[u(raw)]), ReplyMatch::NoMatch),
            "nutshell: look-alike {n} was identified"
        );
    }
}

#[test]
fn identity_is_bound_to_one_observation() {
    // Opus r3 LOW 3 and Codex r3 MED 2: proof from one endpoint is not used for another's reply.
    let cat = catalog::embedded().unwrap();
    let fry = cat.get("strfry").unwrap();
    let a = EndpointKey::new("relay-a.test", 7777);
    let b = EndpointKey::new("relay-b.test", 7777);
    assert!(a == EndpointKey::new("RELAY-A.test", 7777));
    assert!(a != b);
    assert!(a != EndpointKey::new("relay-a.test", 7778));
    let proof = match fry.identify_endpoint(&a, &[u("git+https://github.com/hoytech/strfry.git")]) {
        ReplyMatch::Read(i) => i,
        other => panic!("{other:?}"),
    };
    // B reports other software; A's proof with B's key (and B's reply) is not a read.
    assert!(matches!(
        fry.identify_endpoint(&b, &[u("other-relay")]),
        ReplyMatch::NoMatch
    ));
    assert_eq!(
        proof.read_version(&b, &u("1.1.2")),
        VersionMatch::Unreadable(Unreadable::MissingEvidence)
    );
    assert_eq!(
        proof.read_version(&a, &u("1.1.2")),
        VersionMatch::Read("1.1.2")
    );
    // The key shows nothing of its contents.
    assert_eq!(format!("{a:?}"), "EndpointKey(..)");
    // An image proof is bound to the container it was taken from, never to the image name.
    let cln = cat.get("core-lightning").unwrap();
    let cont = |runtime: &str, id: &str| EndpointKey::for_container(runtime, &u(id)).unwrap();
    let ka = cont("docker", "aaaa1111");
    let kb = cont("docker", "bbbb2222");
    let by_image = match cln.identify_image(&ka, &u("elementsproject/lightningd:v26.06.9")) {
        ReplyMatch::Read(i) => i,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        by_image.read_version(&ka, &u("v26.06.9")),
        VersionMatch::Read("26.06.9")
    );
    // A second container of the same image (another tag) is not this proof's container.
    assert!(
        cln.identify_image(&kb, &u("elementsproject/lightningd:v26.06.8"))
            .is_read()
    );
    for other in [
        &kb,
        &cont("podman", "aaaa1111"), // same id, other runtime
        &a,                          // an endpoint key
    ] {
        assert_eq!(
            by_image.read_version(other, &u("v26.06.9")),
            VersionMatch::Unreadable(Unreadable::MissingEvidence)
        );
    }
    // The wrong kind of key never identifies: image with an endpoint key, probes with a
    // container key.
    assert!(matches!(
        cln.identify_image(&a, &u("elementsproject/lightningd:v26.06.9")),
        ReplyMatch::Unreadable(Unreadable::MissingEvidence)
    ));
    assert!(matches!(
        fry.identify_endpoint(&ka, &[u("git+https://github.com/hoytech/strfry.git")]),
        ReplyMatch::Unreadable(Unreadable::MissingEvidence)
    ));
    // A container key needs a runtime slug and a well-formed id.
    let hex64 = "ab".repeat(32);
    assert!(EndpointKey::for_container("docker", &u(&hex64)).is_some());
    for (runtime, id) in [
        ("", "aaaa1111"),
        ("Docker", "aaaa1111"),
        ("docker", ""),
        ("docker", "aa/bb"),
        ("docker", &"a".repeat(129)),
    ] {
        assert!(
            EndpointKey::for_container(runtime, &u(id)).is_none(),
            "{runtime} {}",
            id.len()
        );
    }
    assert!(EndpointKey::for_container("docker", &u(&"a".repeat(128))).is_some());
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
        assert_eq!(catalog::raw_credential_line(&text), line, "wrong seed guard line for {label}");
        let result = catalog::scan_secret_shapes(&text);
        if line == 0 {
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
            2,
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
        if line == 0 {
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
    for (i, (separator, expected)) in [
        (r"\u00A0", true),
        ("\u{00a0}", true),
        ("\u{3000}", true),
        ("\u{2028}", true),
        ("\u{200b}", false),
    ]
    .into_iter()
    .enumerate()
    {
        let left = WORDS[..6].join(" ");
        let right = WORDS[6..].join(" ");
        let text = format!("note = \"{left}{separator}{right}\"\n");
        assert!(
            (catalog::raw_credential_line(&text) != 0) == expected,
            "wrong seed guard result for case {i}"
        );
        if !expected {
            // The runtime loader's split_whitespace also keeps U+200B inside the word.
            assert_eq!(
                format!("{left}{separator}{right}")
                    .split_whitespace()
                    .count(),
                11
            );
            assert!(
                catalog::scan_secret_shapes(&text).is_ok(),
                "runtime scan refused case {i}"
            );
        }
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
        ("T2 hex in a comment", format!("# {}", "ab".repeat(20))),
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
    // The 40-hex comment rule needs a comment, and a 40-hex value is not a hit.
    assert_eq!(
        catalog::raw_credential_line(&format!("a = \"{}\"\n", "ab".repeat(20))),
        0
    );

    // A word grid split across three comment lines: the hit ends on line 3 of the block.
    let grid = "# abandon ability able about\n# above absent absorb abstract\n# absurd abuse access accident\n";
    assert_eq!(catalog::raw_credential_line(grid), 3);
    // The same, with a value line and a blank line between the comment lines.
    let spread = "# abandon ability able about\nid = \"x\"\n# above absent absorb abstract\n\n# absurd abuse access accident\n";
    assert_eq!(catalog::raw_credential_line(spread), 5);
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
    // A macaroon-shaped token split over two comment lines, and a rune split the same way.
    let half = "a".repeat(15);
    assert_eq!(
        catalog::raw_credential_line(&format!("format = 1\nid = \"x\"\n# AgE{half}\n# {half}\n")),
        4
    );
    let part = "xY7".repeat(7);
    assert_eq!(
        catalog::raw_credential_line(&format!("format = 1\nid = \"x\"\n# {part}\n# {part}\n")),
        4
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
    let k = EndpointKey::for_container("docker", &u("c1")).unwrap();
    let proof = match e.identify_image(&k, &u("elementsproject/lightningd:v26.06.9")) {
        ReplyMatch::Read(i) => i,
        other => panic!("{other:?}"),
    };
    for bare in ["7.19.0", "8.19.0", "26.06.9"] {
        assert_eq!(
            proof.read_version(&k, &u(bare)),
            VersionMatch::Unreadable(Unreadable::NotAVersion),
            "{bare}"
        );
    }
    assert_eq!(
        proof.read_version(&k, &u("v26.06.9")),
        VersionMatch::Read("26.06.9")
    );
    // A prefixed reply is allowed by design: the entry's own regex decides.
    assert_eq!(
        proof.read_version(&k, &u("v7.19.0")),
        VersionMatch::Read("7.19.0")
    );
    // The shipped entry reads its prefixed form and refuses the bare one.
    let cat = catalog::embedded().unwrap();
    let shipped = cat.get("core-lightning").unwrap();
    let proof = match shipped.identify_image(&k, &u("elementsproject/lightningd:v26.06.9")) {
        ReplyMatch::Read(i) => i,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        proof.read_version(&k, &u("v26.06.9")),
        VersionMatch::Read("26.06.9")
    );
    assert_eq!(
        proof.read_version(&k, &u("26.06.9")),
        VersionMatch::Unreadable(Unreadable::NotAVersion)
    );
    // strfry is in PLAIN_VERSION_OK: its bare version is read.
    let fry = identified(
        cat.get("strfry").unwrap(),
        "git+https://github.com/hoytech/strfry.git",
    );
    assert_eq!(
        fry.read_version(&ep(), &u("1.1.2")),
        VersionMatch::Read("1.1.2")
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
        requests: Vec::new(),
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
    for (what, text) in [
        ("a JSON seed in a comment", format!("# {json}\n")),
        ("a seed array in a value", array_value),
        ("a seed over the lines of a string", multi),
        ("a macaroon over a continuation", continued_mac),
        ("hex over a continuation", continued_hex),
        ("a seed in braces", braces),
    ] {
        assert!(
            catalog::raw_credential_line(&format!("format = 1\n{text}")) != 0,
            "{what}: not found by the const scan"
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

#[test]
fn the_compile_guard_reads_toml_strings_as_toml_does() {
    let hex = format!(
        "format = 1\nnote = \"{}\\u0061{}\"\n",
        "0".repeat(32),
        "0".repeat(31)
    );
    let lnd = text_of("lnd");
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
        assert_eq!(catalog::raw_credential_line(text), expected, "{label}");
        if expected != 0 {
            let (_, tail) = text.split_once('\n').unwrap();
            let err = catalog::load("lnd", &format!("{lnd}{tail}"))
                .err()
                .unwrap_or_else(|| panic!("{label}: catalog load accepted a secret shape"))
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
    let proof = match e.identify_image(&ck(), &u("elementsproject/lightningd:v26.06.9")) {
        ReplyMatch::Read(i) => i,
        _ => panic!("the image did not identify Core Lightning"),
    };
    assert!(proof.read_version(&ck(), &u("v26.06.9")) == VersionMatch::Read("26.06.9"));
    assert!(
        !matches!(
            proof.read_version(&ck(), &u("7.26.06.9")),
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
    let proof = match entry.identify_image(&ck(), &u("elementsproject/lightningd:v26.06.9")) {
        ReplyMatch::Read(proof) => proof,
        _ => panic!("the image did not identify Core Lightning"),
    };
    for bare in ["7", "26.06.9"] {
        assert!(
            !matches!(proof.read_version(&ck(), &u(bare)), VersionMatch::Read(_)),
            "a bare reply was read: {bare}"
        );
    }
    assert!(proof.read_version(&ck(), &u("v26.06.9")) == VersionMatch::Read("26.06.9"));
    assert!(proof.read_version(&ck(), &u("v7")) == VersionMatch::Read("7"));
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
        panic!("core-lightning: version.examples[1] was accepted");
    };
    assert!(
        e.to_string()
            .starts_with("core-lightning: version.examples[1].raw: the regex does not read it"),
        "core-lightning: version.examples[1] failed for the wrong reason"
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
fn a_probe_request_that_was_not_recorded_is_refused() {
    // Codex catalog r11 M1: the identity probe's own request must be the recorded one, or
    // the recorded reply says nothing about the entry. Only the probe path changes; the
    // version call is untouched.
    let rec = recordings(&read("fixtures/lab-recorded/manifest.toml"));
    let mut bad = entries();
    bad.get_mut("nutshell")
        .unwrap()
        .get_mut("recognize")
        .unwrap()
        .get_mut("probes")
        .unwrap()
        .as_array_mut()
        .unwrap()[0]
        .as_table_mut()
        .unwrap()
        .insert("path".into(), Value::String("/".into()));
    let n = rec.iter().position(|r| r.service == "nutshell").unwrap();
    let Err(e) = check_recordings(&bad, &rec) else {
        panic!("the judge certified a probe the lab never made");
    };
    assert!(
        e == format!("nutshell: recognize.probes[0].path does not match recording #{n}"),
        "nutshell: wrong refusal for a different probe path"
    );
}

#[test]
fn a_version_accept_header_that_was_not_recorded_is_refused() {
    // Codex catalog r11 M2: `accept` is part of the request.
    let rec = recordings(&read("fixtures/lab-recorded/manifest.toml"));
    let mut bad = entries();
    bad.get_mut("strfry")
        .unwrap()
        .get_mut("version")
        .unwrap()
        .get_mut("call")
        .unwrap()
        .as_table_mut()
        .unwrap()
        .insert("accept".into(), Value::String("text/html".into()));
    let n = rec.iter().position(|r| r.service == "strfry").unwrap();
    let Err(e) = check_recordings(&bad, &rec) else {
        panic!("the judge certified a version request with another media type");
    };
    assert!(
        e == format!("strfry: version.call.accept does not match recording #{n}"),
        "strfry: wrong refusal for a different accept"
    );
    assert!(
        !e.contains("text/html"),
        "strfry: the refusal prints a setting"
    );
}

#[test]
fn the_lab_port_judge_compares_whole_ports() {
    // Codex catalog r11 M3: `1844` is a prefix of the recorded `18443`, not that port.
    let texts = lab_texts();
    let mut bad = entries();
    bad.get_mut("bitcoin-core")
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
        e.starts_with("bitcoin-core: a port the entry takes from"),
        "bitcoin-core: wrong refusal for a port prefix"
    );
}

fn rec_req(
    form: &str,
    port: Option<u16>,
    accept: Option<&str>,
    descriptor: &str,
) -> RecordedRequest {
    // The lab service a request of this shape goes to (the shipped ones).
    let host = match (form, port) {
        ("rpc", _) => "bitcoind",
        ("grpc", _) | ("http", Some(8080 | 8081)) => "lnd",
        ("cli", _) | ("http", Some(3010)) => "cln",
        ("http", Some(3338)) => "nutshell",
        ("http", _) => "strfry",
        _ => "",
    };
    // The path and the credential the shipped request of that shape has.
    let path = descriptor.split_once(' ').map_or("/", |(_, p)| p);
    let auth = match descriptor {
        "GET /v2/versioner/version" => Some("macaroon"),
        "POST /v1/getinfo" => Some("rune"),
        _ if form == "rpc" => Some("basic-gdwatch"),
        _ => None,
    };
    RecordedRequest {
        file: format!("{host}/y.json"),
        form: form.into(),
        host: host.into(),
        port,
        path: path.into(),
        accept: accept.map(str::to_string),
        auth: auth.map(str::to_string),
        descriptor: descriptor.into(),
    }
}

#[test]
fn request_matches_compares_every_field() {
    // Codex catalog r11: one function compares the whole request; each field fails alone,
    // with fixed text, and never prints the configured or the recorded value.
    let cat = catalog::embedded().unwrap();
    // These cases vary one other field at a time, so the host is the entry's own.
    let check = |slug: &'static str, rec: &RecordedRequest| {
        let mut rec = rec.clone();
        rec.host = lab_service(slug).unwrap().into();
        rec.file = format!("{}/y.json", rec.host);
        request_matches(&version_request(slug, cat.get(slug).unwrap(), 3), &rec)
    };
    // Controls: the shipped requests match themselves.
    let fry = rec_req("http", Some(7777), Some("application/nostr+json"), "GET /");
    assert!(check("strfry", &fry).is_ok(), "strfry: its own request");
    assert!(
        check(
            "nutshell",
            &rec_req("http", Some(3338), None, "GET /v1/info")
        )
        .is_ok()
    );
    assert!(
        check(
            "bitcoin-core",
            &rec_req("rpc", None, None, "getnetworkinfo")
        )
        .is_ok()
    );
    assert!(
        check(
            "lnd",
            &rec_req("grpc", Some(10009), None, "verrpc.Versioner/GetVersion")
        )
        .is_ok()
    );
    assert!(
        check(
            "core-lightning",
            &rec_req("cli", None, None, "lightning-cli getinfo")
        )
        .is_ok()
    );
    // Each field alone.
    let mut cases: Vec<(&str, &str, RecordedRequest)> = vec![
        (
            "strfry",
            "version.call",
            rec_req("rpc", Some(7777), Some("application/nostr+json"), "GET /"),
        ),
        (
            "strfry",
            "version.call.path",
            rec_req(
                "http",
                Some(7777),
                Some("application/nostr+json"),
                "GET /canary_recorded_17",
            ),
        ),
        (
            "strfry",
            "version.call.method",
            rec_req("http", Some(7777), Some("application/nostr+json"), "POST /"),
        ),
        (
            "strfry",
            "version.call.accept",
            rec_req("http", Some(7777), Some("text/canary_recorded_17"), "GET /"),
        ),
        (
            "strfry",
            "version.call.accept",
            rec_req("http", Some(7777), None, "GET /"),
        ),
        (
            "strfry",
            "version.endpoint_port",
            rec_req("http", Some(7778), Some("application/nostr+json"), "GET /"),
        ),
        (
            "strfry",
            "version.endpoint_port",
            rec_req("http", None, Some("application/nostr+json"), "GET /"),
        ),
        (
            "bitcoin-core",
            "version.call.method",
            rec_req("rpc", None, None, "canary_recorded_17"),
        ),
        (
            "lnd",
            "version.call.method",
            rec_req("grpc", Some(10009), None, "canary_recorded_17"),
        ),
        (
            "core-lightning",
            "version.call.argv",
            rec_req(
                "cli",
                None,
                None,
                "lightning-cli getinfo canary_recorded_17",
            ),
        ),
        (
            "core-lightning",
            "version.call.argv",
            rec_req("cli", None, None, "lightning-cli"),
        ),
        // Round 14 (Codex M2): a field the form does not have must be absent.
        (
            "bitcoin-core",
            "version.call.accept",
            rec_req("rpc", Some(18443), Some("text/html"), "getnetworkinfo"),
        ),
        (
            "lnd",
            "version.call.accept",
            rec_req(
                "grpc",
                Some(10009),
                Some("application/json"),
                "verrpc.Versioner/GetVersion",
            ),
        ),
        (
            "core-lightning",
            "version.call.accept",
            rec_req("cli", None, Some("text/html"), "lightning-cli getinfo"),
        ),
        (
            "core-lightning",
            "version.endpoint_port",
            rec_req("cli", Some(3010), None, "lightning-cli getinfo"),
        ),
    ];
    for (slug, at, rec) in cases.drain(..) {
        let Err(e) = check(slug, &rec) else {
            panic!("{slug}: a request that differs at {at} matched");
        };
        assert!(
            e == format!("{slug}: {at} does not match recording #3"),
            "{slug}: wrong refusal at {at}"
        );
        assert!(
            !e.contains("canary_recorded_17") && !e.contains("nostr+json"),
            "{slug}: a value leaked"
        );
    }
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

// ---------- round 13: requests, equivalences, port fields, one reader ----------

/// The shipped entry `slug` and its version request for recording `n`.
fn shipped<'a>(cat: &'a Catalog, slug: &'a str) -> (&'a Entry, usize) {
    (cat.get(slug).unwrap(), 3)
}

#[test]
fn reviewed_equivalences_certify_the_shipped_recordings() {
    // Max's decision 2026-11-30: a REST recording stands for a catalog gRPC or CLI call only
    // through one row of `EQUIVALENT_REQUESTS`. Every row is needed (without the table the
    // shipped request does not match) and the shipped recordings pass with it.
    let rec = recordings(&read("fixtures/lab-recorded/manifest.toml"));
    check_recordings(&entries(), &rec).unwrap();
    let cat = catalog::embedded().unwrap();
    let (lnd, n) = shipped(&cat, "lnd");
    let (cln, _) = shipped(&cat, "core-lightning");
    let (_, state) = recording_of(&rec, "lnd", "lnd/state.json");
    let (_, version) = recording_of(&rec, "lnd", "lnd/versioner-version.json");
    let (_, getinfo) = recording_of(&rec, "core-lightning", "cln/getinfo.json");
    let probe = probe_request("lnd", lnd, 0, n);
    let lnd_version = version_request("lnd", lnd, n);
    let cln_version = version_request("core-lightning", cln, n);
    for (what, request, recording) in [
        ("lnd probe", &probe, state),
        ("lnd version", &lnd_version, version),
        ("core-lightning version", &cln_version, getinfo),
    ] {
        assert!(
            request_matches(request, recording).is_ok(),
            "{what}: the table row did not certify the recording"
        );
        assert!(
            request_matches_with(request, recording, &[]).is_err(),
            "{what}: matched without a table row"
        );
    }
    for (n, row) in EQUIVALENT_REQUESTS.iter().enumerate() {
        assert!(
            !row.reason.is_empty() && row.doc.contains("http"),
            "equivalence row {n} lacks its reason or its upstream doc"
        );
    }
}

#[test]
fn an_equivalence_row_is_matched_on_both_sides() {
    let cat = catalog::embedded().unwrap();
    let (lnd, n) = shipped(&cat, "lnd");
    let (fry, _) = shipped(&cat, "strfry");
    let probe = probe_request("lnd", lnd, 0, n);
    // The mapped request passes; a REST path not in the table, the right path on another
    // port, and a changed `accept` do not.
    assert!(request_matches(&probe, &rec_req("http", Some(8080), None, "GET /v1/state")).is_ok());
    for (what, recording) in [
        (
            "an unmapped path",
            rec_req("http", Some(8080), None, "GET /v1/getinfo"),
        ),
        (
            "a mapped path on another port",
            rec_req("http", Some(8081), None, "GET /v1/state"),
        ),
        (
            "a mapped path with an accept",
            rec_req(
                "http",
                Some(8080),
                Some("application/json"),
                "GET /v1/state",
            ),
        ),
        (
            "a mapped path with another method",
            rec_req("http", Some(8080), None, "POST /v1/state"),
        ),
        (
            "a mapped path with no port",
            rec_req("http", None, None, "GET /v1/state"),
        ),
    ] {
        assert!(
            request_matches(&probe, &recording).is_err(),
            "lnd: {what} matched"
        );
    }
    // The table row with the entry's gRPC method changed by one character no longer covers it.
    let mut table = EQUIVALENT_REQUESTS;
    table[0].catalog.2 = "lnrpc.State/GetStatf";
    assert!(
        request_matches_with(
            &probe,
            &rec_req("http", Some(8080), None, "GET /v1/state"),
            &table
        )
        .is_err(),
        "lnd: a changed row still matched"
    );
    // A row whose recorded side is changed no longer covers the real recording either.
    let mut table = EQUIVALENT_REQUESTS;
    table[0].recorded.3 = "GET /v1/statf";
    assert!(
        request_matches_with(
            &probe,
            &rec_req("http", Some(8080), None, "GET /v1/state"),
            &table
        )
        .is_err()
    );
    // An HTTP catalog call is never certified by a POST recording.
    assert!(
        request_matches(
            &version_request("strfry", fry, 3),
            &rec_req("http", Some(7777), Some("application/nostr+json"), "POST /")
        )
        .is_err(),
        "strfry: a recorded POST matched an HTTP GET"
    );
    // The refusal is fixed text.
    let Err(e) = request_matches(
        &probe,
        &rec_req("http", Some(8080), None, "GET /v1/getinfo"),
    ) else {
        panic!("lnd: an unmapped path matched");
    };
    assert!(
        !e.contains("getinfo") && e.starts_with("lnd: "),
        "lnd: the refusal prints a recorded value or lacks the slug"
    );
}

#[test]
fn a_request_with_no_port_matches_only_the_entrys_own_ports() {
    let cat = catalog::embedded().unwrap();
    let (core, n) = shipped(&cat, "bitcoin-core");
    let ask = version_request("bitcoin-core", core, n);
    assert!(
        request_matches(&ask, &rec_req("rpc", Some(18443), None, "getnetworkinfo")).is_ok(),
        "bitcoin-core: its own recognize port was refused"
    );
    assert!(
        request_matches(&ask, &rec_req("rpc", Some(18444), None, "getnetworkinfo")).is_err(),
        "bitcoin-core: a port outside recognize.ports matched"
    );
    assert!(
        request_matches(&ask, &rec_req("rpc", None, None, "getnetworkinfo")).is_ok(),
        "bitcoin-core: a recording with no port was refused"
    );
}

#[test]
fn image_label_requests_compare_the_full_key() {
    // Codex catalog r12 M4: an image-label request is a request too.
    let key = "org.opencontainers.image.version";
    let ask = |port: Option<u16>| Request {
        slug: "alby-hub",
        path: "version.call".into(),
        port_path: "version.endpoint_port".into(),
        n: 0,
        ask: Some(Ask::ImageLabel(key)),
        port,
        ports: Vec::new(),
        host: None,
    };
    assert!(request_matches(&ask(None), &rec_req("label", None, None, key)).is_ok());
    for (what, recording) in [
        (
            "a key one character short",
            rec_req("label", None, None, "org.opencontainers.image.versio"),
        ),
        (
            "a key one character long",
            rec_req("label", None, None, "org.opencontainers.image.versionn"),
        ),
        ("an http recording", rec_req("http", None, None, key)),
        (
            "a recording with a port",
            rec_req("label", Some(80), None, key),
        ),
        (
            "a recording with an accept",
            rec_req("label", None, Some("x/y"), key),
        ),
    ] {
        assert!(
            request_matches(&ask(None), &recording).is_err(),
            "{what} matched an image-label request"
        );
    }
    // A label recording never stands for a call.
    let cat = catalog::embedded().unwrap();
    assert!(
        request_matches(
            &version_request("strfry", cat.get("strfry").unwrap(), 0),
            &rec_req("label", None, None, key)
        )
        .is_err()
    );
    // The key is read where production keeps it for `image-label` sources.
    let hub = cat.get("alby-hub").unwrap();
    let from_entry = version_request("alby-hub", hub, 0);
    assert!(
        matches!(from_entry.ask, Some(Ask::ImageLabel(k)) if !k.is_empty()),
        "alby-hub: an image-label entry did not give its label key"
    );
}

#[test]
fn the_lab_port_judge_reads_only_port_fields() {
    // Codex catalog r12 M2: `50` is `-dbcache=50`, `28332` is a zmq port: neither is a port
    // the service listens on or the lab file names in a port-bearing place.
    let texts = lab_texts();
    check_lab_ports(&entries(), &texts).unwrap();
    for port in [50, 28332, 1844] {
        let mut bad = entries();
        bad.get_mut("bitcoin-core")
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
            e.starts_with("bitcoin-core: a port the entry takes from"),
            "bitcoin-core: wrong refusal for a non-port number"
        );
    }
    // The allowlisted places each give their port.
    let own = |slug: &str| own_ports(&texts[slug]);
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
    // Round 14 (Codex M3, Opus LOW 3, NIT 1, NIT 2): a port is evidence only from a reviewed
    // grammar. Only the container port of a `ports:` item counts; another service's port
    // comes only from a reviewed flag, never an environment value; no leading zero.
    let yaml = |text: &str| parse_yaml(text, "inline").unwrap()[0].clone();
    let ports_of = |item: &str| own_ports(&yaml(&format!("ports:\n  - \"{item}\"\n")));
    let v6 = ports_of("[fd00:12::1]:18080:8080");
    assert!(v6.contains(&8080) && !v6.contains(&12) && !v6.contains(&18080));
    let mapped = ports_of("18444:18443");
    assert!(mapped.contains(&18443) && !mapped.contains(&18444));
    let with_ip = ports_of("127.0.0.1:18444:18443/tcp");
    assert!(with_ip.contains(&18443) && !with_ip.contains(&18444));
    assert!(ports_of("18443").contains(&18443));
    // Not the grammar: no evidence at all.
    for bad in [
        "bitcoind:18443",
        "18444:18443/ftp",
        "1:2:3:4",
        "[fd00::1]18443",
        "a:b:18443",
    ] {
        assert!(
            ports_of(bad).is_empty(),
            "an item outside the grammar counted"
        );
    }
    // A leading zero is not a port.
    assert!(whole_port("018443").is_none() && whole_port("18443") == Some(18443));
    assert!(ports_of("018443").is_empty());
    // `expose:` items: a string scalar counts; an integer scalar never does (its spelling is
    // gone: `018443` reads as 18443).
    let exposed = own_ports(&yaml("expose:\n  - \"8080/tcp\"\n  - \"9735\"\n"));
    assert!(exposed.len() == 2 && exposed.contains(&8080) && exposed.contains(&9735));
    assert!(own_ports(&yaml("expose:\n  - 018443\n  - 8080\n")).is_empty());
    assert!(own_ports(&yaml("ports:\n  - 8080\n")).is_empty());
    // Round 15 (Codex M6): a host address is parsed as an address, never by character class.
    assert!(
        ports_of("[dead]:18080:50").is_empty(),
        "`dead` is not an IPv6 address"
    );
    let only_8080 = ports_of("[fd00:12::1]:18080:8080");
    assert!(only_8080.len() == 1 && only_8080.contains(&8080));
    for bad in ["999.1.1.1:18080:50", "1.2.3:18080:50", "[1.2.3.4]:18080:50"] {
        assert!(
            ports_of(bad).is_empty(),
            "an invalid address certified a port"
        );
    }
    // Cross-service evidence: a reviewed flag counts, an environment value does not.
    let services: BTreeMap<String, Yaml> = BTreeMap::from([
        (
            "other".to_string(),
            yaml(
                "environment:\n  - NOTE=bitcoind:50\nlabels:\n  - org.x=bitcoind:51\ncommand:\n  - --bitcoind.rpchost=bitcoind:18443\n  - --note=bitcoind:52\n",
            ),
        ),
        ("bitcoind".to_string(), yaml("command:\n  - -dbcache=50\n")),
    ]);
    let found = |port: i64| {
        let mut only = BTreeMap::from([(
            "bitcoin-core".to_string(),
            entries().remove("bitcoin-core").unwrap(),
        )]);
        let list = only
            .get_mut("bitcoin-core")
            .unwrap()
            .get_mut("recognize")
            .unwrap()
            .get_mut("ports")
            .unwrap()
            .as_array_mut()
            .unwrap();
        list.truncate(1);
        list[0]
            .as_table_mut()
            .unwrap()
            .insert("port".into(), Value::Integer(port));
        check_lab_ports(&only, &services).is_ok()
    };
    assert!(found(18443), "the reviewed flag did not certify its port");
    for port in [50, 51, 52] {
        assert!(!found(port), "a non-flag value certified {port}");
    }
    // Every shipped lab-sourced port still passes.
    check_lab_ports(&entries(), &lab_texts()).unwrap();
}

#[cfg(unix)]
#[test]
fn the_reply_inventory_refuses_symlinks() {
    // Codex catalog r13 LOW: a symlinked reply file or service folder is refused.
    use std::os::unix::fs::symlink;
    let dir = std::env::temp_dir().join(format!("gd-replies-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("svc")).unwrap();
    fs::write(dir.join("svc/a.json"), "{}").unwrap();
    assert!(reply_files_in(&dir).unwrap() == vec!["svc/a.json".to_string()]);
    symlink(dir.join("svc/a.json"), dir.join("svc/b.json")).unwrap();
    assert!(
        reply_files_in(&dir).is_err(),
        "a symlinked reply file passed"
    );
    fs::remove_file(dir.join("svc/b.json")).unwrap();
    symlink(dir.join("svc"), dir.join("other")).unwrap();
    assert!(
        reply_files_in(&dir).is_err(),
        "a symlinked service folder passed"
    );
    fs::remove_dir_all(&dir).unwrap();
    assert!(reply_files_in(&root().join("fixtures/lab-recorded/replies")).is_ok());
}

#[test]
fn recorded_reply_has_one_caller() {
    // Codex catalog r12 M3: every read of a recorded reply passes `recorded_reply_for`, which
    // compares the request first. The needle is built in two pieces so this test's own text
    // is not a match.
    let needle = concat!("recorded_", "reply(");
    let src = read("crates/gd-core/tests/catalog.rs");
    assert!(
        one_caller_problems(&src, needle).is_empty(),
        "{:?}",
        one_caller_problems(&src, needle)
    );
    // Negative controls: an extra read anywhere else is caught.
    let extra = format!("{src}\nfn another() {{ let _ = {needle}\"f\", \"\", \"x\"); }}\n");
    assert!(!one_caller_problems(&extra, needle).is_empty());
    let uncompared = src.replacen("    request_matches(request, recording)?;\n", "", 1);
    assert!(
        !one_caller_problems(&uncompared, needle).is_empty(),
        "a helper that skips the comparison was not caught"
    );
}

/// Problems with the text: the call appears only in its definition and in `recorded_reply_for`.
fn one_caller_problems(src: &str, needle: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let def = format!("fn {needle}");
    let start = src.find("fn recorded_reply_for(");
    let Some(start) = start else {
        return vec!["recorded_reply_for is gone".into()];
    };
    let end = src[start..].find("\n}\n").map_or(src.len(), |e| start + e);
    let helper = &src[start..end];
    if helper.matches(needle).count() != 1 {
        problems.push("the helper does not read the file exactly once".into());
    }
    if !helper.contains("request_matches(") {
        problems.push("the helper does not compare the request".into());
    }
    let total = src.matches(needle).count();
    let defs = src.matches(&def).count();
    if defs != 1 || total != defs + 1 {
        problems.push(format!(
            "{total} uses of the reader for {defs} definition(s), expected 2 for 1"
        ));
    }
    problems
}

#[test]
fn a_probe_read_through_the_helper_is_refused_for_an_unrecorded_path() {
    // Codex catalog r12 M3: the read in `probes_read_the_recorded_replies` goes through the
    // same comparison as the main judge. Nutshell's identity probe path edited to `/`.
    let rec = recordings(&read("fixtures/lab-recorded/manifest.toml"));
    let changed = replaced(
        &text_of("nutshell"),
        "path = \"/v1/info\"\nport",
        "path = \"/\"\nport",
    );
    let e = catalog::load("nutshell", &changed).unwrap();
    let (n, q) = recording_of(&rec, "nutshell", "nutshell/info.json");
    let Err(why) = recorded_reply_for(
        &probe_request("nutshell", &e, 0, n),
        q,
        "",
        e.identity_probes()[0].field(),
    ) else {
        panic!("nutshell: a probe the lab never made read a recorded reply");
    };
    assert!(
        why == format!("nutshell: recognize.probes[0].path does not match recording #{n}"),
        "nutshell: wrong refusal through the helper"
    );
}

fn recorded_reply_files() -> Vec<String> {
    reply_files_in(&root().join("fixtures/lab-recorded/replies"))
        .unwrap_or_else(|why| panic!("{why}"))
}

/// The recorded reply files under `dir` as `service/file` names: regular files in real
/// service folders only. A symlinked service folder or reply file, or anything that is
/// not a regular file, is refused (never followed).
fn reply_files_in(dir: &Path) -> Result<Vec<String>, String> {
    let kind = |p: &Path| fs::symlink_metadata(p).map(|m| m.file_type());
    let mut out = Vec::new();
    for svc in fs::read_dir(dir).map_err(|_| "the replies directory cannot be read")? {
        let svc = svc.map_err(|_| "a service folder cannot be read")?.path();
        if !kind(&svc).is_ok_and(|t| t.is_dir()) {
            return Err("a recorded reply service entry is not a real folder".into());
        }
        for f in fs::read_dir(&svc).map_err(|_| "a service folder cannot be read")? {
            let f = f.map_err(|_| "a reply file cannot be read")?.path();
            if !kind(&f).is_ok_and(|t| t.is_file()) {
                return Err("a recorded reply is not a regular file".into());
            }
            out.push(format!(
                "{}/{}",
                svc.file_name().and_then(|n| n.to_str()).unwrap_or("?"),
                f.file_name().and_then(|n| n.to_str()).unwrap_or("?")
            ));
        }
    }
    out.sort();
    Ok(out)
}

// ---------- round 15: the recorded requests are data written by lab/up.sh ----------

#[test]
fn the_recorded_request_rows_are_the_recorded_reply_files() {
    // The committed requests.toml has one row per recorded reply file and no other: the rows'
    // `file`s are exactly the regular files under fixtures/lab-recorded/replies/ (the
    // inventory refuses symlinks).
    let rows = parse_requests(&read(REQUESTS_FILE)).unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(rows.len(), 7, "the seven recorded replies");
    let mut files: Vec<String> = rows.iter().map(|q| q.file.clone()).collect();
    files.sort();
    assert!(
        files == recorded_reply_files(),
        "the request rows and the recorded reply files differ"
    );
    // Each row's host is the folder of its file, which is a compose service (LAB_SERVICES).
    for (i, q) in rows.iter().enumerate() {
        let folder = q.file.split('/').next().unwrap();
        assert!(
            q.host == folder && lab_id(folder).is_some(),
            "request {i}: its host is not the folder of its file, a lab service"
        );
    }
}

#[test]
fn a_request_to_another_service_certifies_nothing() {
    // Codex catalog r14 M2: the host is compared. The nutshell request edited to go to `cln`
    // no longer matches, and a recording whose host differs from its service fails the judge.
    let cat = catalog::embedded().unwrap();
    let ask = version_request("nutshell", cat.get("nutshell").unwrap(), 3);
    let mut rec = rec_req("http", Some(3338), None, "GET /v1/info");
    assert!(request_matches(&ask, &rec).is_ok());
    rec.host = "cln".into();
    assert_eq!(
        request_matches(&ask, &rec),
        Err("nutshell: version.call.host does not match recording #3".to_string())
    );
    // A table row is matched on the host too.
    let lnd = cat.get("lnd").unwrap();
    let probe = probe_request("lnd", lnd, 0, 3);
    let mut state = rec_req("http", Some(8080), None, "GET /v1/state");
    assert!(request_matches(&probe, &state).is_ok());
    state.host = "cln".into();
    assert!(request_matches(&probe, &state).is_err());
    // The recorded-manifest judge refuses a row whose host is not its service.
    let mut recs = recordings(&read("fixtures/lab-recorded/manifest.toml"));
    check_recordings(&entries(), &recs).unwrap();
    let n = recs.iter().position(|r| r.id == "nutshell").unwrap();
    recs[n].requests[0].host = "cln".into();
    assert!(check_recordings(&entries(), &recs).is_err());
}

#[test]
fn requests_toml_is_read_strictly() {
    // Each edit of a good file is refused, by row index and field name only.
    let good = read(REQUESTS_FILE);
    assert!(parse_requests(&good).is_ok());
    for (what, from, to) in [
        (
            "an Accept of `-`",
            "accept = \"application/nostr+json\"",
            "accept = \"-\"",
        ),
        ("a port of 0", "port = 7777", "port = 0"),
        ("a port over 65535", "port = 7777", "port = 70000"),
        (
            "a host with a digit",
            "host = \"strfry\"",
            "host = \"str1fry\"",
        ),
        (
            "a path with a space",
            "path = \"/v1/info\"",
            "path = \"/v1/ info\"",
        ),
        (
            "an unknown field",
            "path = \"/v1/info\"",
            "path = \"/v1/info\"\nextra = \"x\"",
        ),
        ("an unknown auth", "auth = \"rune\"", "auth = \"password\""),
        (
            "a PUT",
            "method = \"GET\"\nhost = \"nutshell\"",
            "method = \"PUT\"\nhost = \"nutshell\"",
        ),
        (
            "an rpc row with no method",
            "rpc_method = \"getnetworkinfo\"\n",
            "",
        ),
        ("another format", "format = 1", "format = 2"),
    ] {
        assert!(good.matches(from).count() >= 1, "no target for {what}");
        assert!(
            parse_requests(&good.replacen(from, to, 1)).is_err(),
            "{what} was accepted"
        );
    }
    let Err(e) = parse_requests(&good.replacen("port = 3338", "port = 0", 1)) else {
        panic!("a port of 0 was accepted");
    };
    assert!(
        e == "request 5: port is not 1 to 65535",
        "the refusal is not the row index and the field"
    );
}

// ---------- round 16: the judge compares the whole recorded request ----------

/// The shipped recordings with one request row changed: the file's row is edited by `edit`.
fn recordings_with(file: &str, edit: impl FnOnce(&mut RecordedRequest)) -> Vec<Recorded> {
    let mut recs = recordings(&read("fixtures/lab-recorded/manifest.toml"));
    let q = recs
        .iter_mut()
        .flat_map(|r| r.requests.iter_mut())
        .find(|q| q.file == file)
        .expect("the file has a request row");
    edit(q);
    recs
}

#[test]
fn every_field_of_a_recorded_request_is_compared_or_expected() {
    // Codex catalog r15 M5, M8: the path, the credential and the host of each row are
    // checked, not dropped. Control: every shipped row passes.
    let shipped = recordings(&read("fixtures/lab-recorded/manifest.toml"));
    check_recordings(&entries(), &shipped).unwrap();
    for (what, file, edit) in [
        (
            "a bitcoind row with another path",
            "bitcoind/getnetworkinfo.json",
            Box::new(|q: &mut RecordedRequest| q.path = "/other".into())
                as Box<dyn FnOnce(&mut RecordedRequest)>,
        ),
        (
            "a bitcoind row with a rune",
            "bitcoind/getnetworkinfo.json",
            Box::new(|q| q.auth = Some("rune".into())),
        ),
        (
            "a bitcoind row with no login",
            "bitcoind/getblockchaininfo.json",
            Box::new(|q| q.auth = None),
        ),
        (
            "LND's state row with a macaroon",
            "lnd/state.json",
            Box::new(|q| q.auth = Some("macaroon".into())),
        ),
        (
            "LND's versioner row with no macaroon",
            "lnd/versioner-version.json",
            Box::new(|q| q.auth = None),
        ),
        (
            "a cln row with no rune",
            "cln/getinfo.json",
            Box::new(|q| q.auth = None),
        ),
        (
            "a cln row with a macaroon",
            "cln/getinfo.json",
            Box::new(|q| q.auth = Some("macaroon".into())),
        ),
        (
            "a nutshell row with a login",
            "nutshell/info.json",
            Box::new(|q| q.auth = Some("rune".into())),
        ),
        (
            "a strfry row with a login",
            "strfry/nip11.json",
            Box::new(|q| q.auth = Some("basic-gdwatch".into())),
        ),
    ] {
        let recs = recordings_with(file, edit);
        assert!(
            check_recordings(&entries(), &recs).is_err(),
            "{what} was accepted"
        );
    }
}

#[test]
fn a_recorded_login_must_match_through_a_table_row_too() {
    // The equivalence rows carry the credential of their recorded side and match it exactly.
    let cat = catalog::embedded().unwrap();
    let lnd = cat.get("lnd").unwrap();
    let probe = probe_request("lnd", lnd, 0, 3);
    let mut state = rec_req("http", Some(8080), None, "GET /v1/state");
    assert!(request_matches(&probe, &state).is_ok());
    state.auth = Some("macaroon".into());
    assert!(
        request_matches(&probe, &state).is_err(),
        "lnd: a state request with a macaroon matched the table row"
    );
    let version = version_request("lnd", lnd, 3);
    let mut call = rec_req("http", Some(8080), None, "GET /v2/versioner/version");
    assert!(request_matches(&version, &call).is_ok());
    call.auth = None;
    assert!(
        request_matches(&version, &call).is_err(),
        "lnd: no macaroon matched"
    );
    let cln = version_request("core-lightning", cat.get("core-lightning").unwrap(), 3);
    let mut info = rec_req("http", Some(3010), None, "POST /v1/getinfo");
    assert!(request_matches(&cln, &info).is_ok());
    info.auth = None;
    assert!(
        request_matches(&cln, &info).is_err(),
        "cln: no rune matched"
    );
}

#[test]
fn a_json_rpc_request_goes_to_the_root_path() {
    let cat = catalog::embedded().unwrap();
    let ask = version_request("bitcoin-core", cat.get("bitcoin-core").unwrap(), 3);
    let mut rec = rec_req("rpc", Some(18443), None, "getnetworkinfo");
    assert!(request_matches(&ask, &rec).is_ok());
    rec.path = "/other".into();
    assert_eq!(
        request_matches(&ask, &rec),
        Err("bitcoin-core: version.call.path does not match recording #3".to_string())
    );
}

#[test]
fn the_host_is_checked_before_any_matching() {
    // Codex catalog r15 M5: a row whose host is right for its file but wrong for the entry
    // fails first, with the host named, whatever else differs.
    let cat = catalog::embedded().unwrap();
    let ask = version_request("nutshell", cat.get("nutshell").unwrap(), 3);
    let mut rec = rec_req("http", Some(3338), None, "GET /v1/info");
    rec.host = "strfry".into();
    rec.file = "strfry/nip11.json".into();
    assert_eq!(
        request_matches(&ask, &rec),
        Err("nutshell: version.call.host does not match recording #3".to_string())
    );
    // Even when the form, the path and the port are also wrong, the host comes first.
    let mut other = rec_req("rpc", Some(1), Some("x/y"), "canary_recorded_17");
    other.host = "strfry".into();
    other.file = "strfry/nip11.json".into();
    assert_eq!(
        request_matches(&ask, &other),
        Err("nutshell: version.call.host does not match recording #3".to_string())
    );
    // A host that is the entry's service but a file in another folder fails too.
    let mut stray = rec_req("http", Some(3338), None, "GET /v1/info");
    stray.file = "strfry/nip11.json".into();
    assert!(request_matches(&ask, &stray).is_err());
    // The table rows are behind the same check.
    let lnd = probe_request("lnd", cat.get("lnd").unwrap(), 0, 3);
    let mut state = rec_req("http", Some(8080), None, "GET /v1/state");
    state.host = "strfry".into();
    state.file = "strfry/nip11.json".into();
    assert!(request_matches(&lnd, &state).is_err());
}
