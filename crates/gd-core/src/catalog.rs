//! The service catalog loader: `catalog/<id>.toml` as typed, validated data.
//!
//! The format is documented in `catalog/README.md`. [`load`] reads one entry
//! and performs every check that needs only the entry's own text. [`load_all`]
//! adds the checks that span entries (no shared image, the reviewed shared
//! ports, no name used twice, `fork_of` and `bundles` that resolve and never
//! cycle). [`embedded`] loads the entries compiled into the binary
//! (`catalog_files.rs`). Nothing here reads a file or the network: checks that
//! need a file in the repo (an example's `source`, an advisory's contents) or
//! another fixture (the lab's recorded replies, Judge B) stay in
//! `tests/catalog.rs`.
//!
//! The schema is closed: an unknown key anywhere is an error, and so is a
//! missing one. A catalog entry is data about a product, never instructions:
//! every regex that runs on a service's reply is anchored, bounded in size and
//! only ever run on replies of at most [`MAX_REPLY`] bytes.
//!
//! # The secret scan
//!
//! The scan exists to catch honest accidents: a contributor pasting a real seed phrase, private
//! key, nsec, xprv-style key, macaroon, API token, long hex secret or private IP address into a
//! catalog file. Deliberate obfuscation by a contributor of their own secret (TOML escapes inside a
//! secret, splitting it across a value and a comment or across several keys, repeated dotted-key
//! tricks) is out of scope: only that contributor could be harmed, and every catalog PR is
//! reviewed. A repeated dotted-key prefix is not decoded.
//!
//! The loader is the line of defence. It parses with the real `toml` crate and scans one decoded
//! stream of the whole document (keys, values and comments in byte order, with every key and
//! string decoded), joined across every boundary, in two views (see `stream_secret_shapes`):
//! joined (64 and 40 hex digits, key, token and invoice prefixes) and words (seed runs). It also
//! scans every decoded key and value on its own, and checks addresses there and on every raw
//! line, including comments. The compile-time guard (`catalog_scan.rs`) is a byte-level backstop
//! that decodes no escape: it joins only hex and seed words across separators and matches
//! prefixes contiguously. The guard and loader share the contiguous pasted-token check.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::LazyLock;

use regex::{Regex, RegexBuilder};
use serde::de::{self, Deserialize, MapAccess, SeqAccess, Visitor};
use serde_json::Value as JsonValue;
use toml::{Table, Value};

use crate::Untrusted;
use crate::catalog_files::FILES;
use crate::catalog_scan::{
    credential_line, has_key_block, has_long_hex, has_nsec, has_seed_run, has_token,
    joined_hex_run, joined_prefix, named_secret_end,
};

/// The 1-based line of the first credential-shaped text in `text` (comments
/// included, a secret split across comment lines too), or 0 when there is none.
/// The same `const fn` runs at compile time on every embedded file.
pub use crate::catalog_scan::credential_line as raw_credential_line;

// ---------- reviewed lists ----------

/// Every call a catalog entry may make, exactly, as (form, descriptor): for
/// `cli` the argv joined by spaces, for `http` the method and path, for `rpc`
/// and `grpc` the method name. Anything else is refused, so adding a call is a
/// reviewed edit here. All of these only read; the one `POST` is clnrest's
/// `getinfo`, which reads, and [`POST_CALLS`] binds it to Core Lightning. Every
/// pair listed must be used (pinned by a test).
pub const READ_ONLY_CALLS: [(&str, &str); 9] = [
    ("rpc", "getnetworkinfo"),
    ("grpc", "verrpc.Versioner/GetVersion"),
    ("grpc", "lnrpc.State/GetState"),
    ("cli", "lightning-cli getinfo"),
    ("http", "GET /"),
    ("http", "GET /v1/info"),
    ("http", "GET /v1/state"),
    ("http", "GET /v2/versioner/version"),
    ("http", "POST /v1/getinfo"),
];

/// Every `POST` a version source may make, as (entry id, descriptor): each is
/// bound to the one entry it was reviewed for, never to its path alone. Each is
/// also on [`READ_ONLY_CALLS`], only an `http` source posts (NIP-11 is a GET),
/// and a probe never posts. Every pair listed must be used (pinned by a test).
pub const POST_CALLS: [(&str, &str); 1] = [("core-lightning", "POST /v1/getinfo")];

/// The reply a sensor passes for a `tls-pin` probe, and only after a TLS
/// handshake on that endpoint completed against the certificate the user pinned
/// for this entry.
pub const TLS_PIN_MARKER: &str = "pinned";

/// The one field an `rpc-challenge` probe reads: the `WWW-Authenticate` header
/// of the HTTP 401.
const CHALLENGE_FIELD: &str = "www-authenticate";

/// Most `[[version.alternatives]]` items in one entry.
const MAX_ALTERNATIVES: usize = 2;

/// Programs an argv may never start with, whatever `recognize.binaries` says.
const NEVER_RUN: [&str; 22] = [
    "sh", "bash", "zsh", "dash", "ash", "env", "python", "python3", "perl", "ruby", "node",
    "busybox", "sudo", "su", "xargs", "awk", "sed", "find", "nc", "curl", "wget", "doas",
];

/// Ports two entries may both list, exactly, as (port, proto, reason).
pub const SHARED_PORTS: [(u16, &str, &str); 1] = [(
    9735,
    "tcp",
    "the Lightning peer-to-peer port is the same default for every Lightning node",
)];

/// Entries whose version regex may read plain versions of many majors, as (id, reason).
/// Exact: an entry listed here whose regex no longer needs it is refused.
pub const PLAIN_VERSION_OK: [(&str, &str); 1] = [(
    "strfry",
    "tagged builds report a plain x.y.z in NIP-11; the relay is recognised by the NIP-11 software probe, not by the version regex",
)];

/// Reviewed URL prefixes outside an entry's own repo, related repos and website,
/// as (entry id, field, prefix). Add one with a reason.
pub const OTHER_URLS: [(&str, &str, &str); 1] = [(
    "lnd",
    "advisories.feeds.url",
    // Lightning Labs' advisory site and Atom feed (spike d).
    "https://security.lightning.engineering/",
)];

/// Entries whose `related_repos` may name another owner on the same code host,
/// as (entry id, owner, reason). Every other entry's related repos share the
/// owner of `upstream.repo`.
pub const RELATED_OTHER_OWNER: [(&str, &str, &str); 1] = [(
    "bitcoin-core",
    "bitcoin-core",
    "the signature repo and the project site repo live in the bitcoin-core organisation; the code is in bitcoin",
)];

/// Code hosts an `upstream.repo` or related repo may be on. Add one with a
/// reason and its path shapes in `trust_path_ok`.
pub const FORGE_HOSTS: [&str; 2] = ["github.com", "codeberg.org"];

/// Hosts that carry many projects: a website there must be exactly the repo.
const CODE_HOSTS: [&str; 1] = ["codeberg.org"];

/// Hosts (and all their subdomains) where anyone can publish: never a project's
/// website. `github.com` covers gist and the rest; raw content is its own name.
const SHARED_SITE_HOSTS: [&str; 5] = [
    "github.com",
    "githubusercontent.com",
    "gitlab.com",
    "bitbucket.org",
    "readthedocs.io",
];

/// Shared page hosts: a website there must be the project's own subdomain,
/// `<owner>.<suffix>` with the owner from `upstream.repo`.
const PAGES_SUFFIXES: [&str; 6] = [
    "github.io",
    "gitlab.io",
    "codeberg.page",
    "pages.dev",
    "netlify.app",
    "vercel.app",
];

/// OSV's ecosystem names an `osv_packages` item may start with.
const OSV_ECOSYSTEMS: [&str; 15] = [
    "Go",
    "PyPI",
    "npm",
    "crates.io",
    "GIT",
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
];

const KINDS: [&str; 6] = ["service", "platform", "device", "app", "miner", "package"];
const PLATFORMS: [&str; 4] = ["umbrelos", "startos", "raspiblitz", "mynode"];
const VERSION_RULES: [&str; 3] = ["same", "image-tag", "differs"];
const FEED_KINDS: [&str; 4] = ["atom", "rss", "markdown-repo", "release-notes"];
const MACHINE_FEEDS: [&str; 3] = ["atom", "rss", "markdown-repo"];
const LEVELS: [&str; 5] = [
    "signed-multi",
    "signed-single",
    "tag-only",
    "unsigned",
    "unknown",
];
const REPRODUCIBLE: [&str; 3] = ["yes", "no", "unverified"];

/// Most entries that may list the same port in `recognize.ports`. Equals the
/// fact model's `MAX_CANDIDATES`, by definition (how many products one endpoint
/// may be matched against), so the catalog can never hand the scanner more
/// candidates than a fact can hold. [`load_all`] refuses a catalog over it.
pub const CATALOG_MAX_PRODUCTS_PER_PORT: usize = crate::MAX_CANDIDATES;
const _: () = assert!(CATALOG_MAX_PRODUCTS_PER_PORT == crate::MAX_CANDIDATES);

/// Largest entry text, in bytes (the largest today is under 3 KB).
const MAX_ENTRY_BYTES: usize = 32 * 1024;
/// Most items in any list of an entry (the longest today has 15).
const MAX_LIST: usize = 64;
/// Most `recognize.images` items in one entry.
const MAX_IMAGES: usize = 16;
/// Most entries in a catalog, and most images across all of them.
const MAX_ENTRIES: usize = 1024;

/// Size limit for any regex that runs on untrusted text.
const REGEX_SIZE_LIMIT: usize = 100_000;
/// Longest pattern.
const MAX_PATTERN: usize = 200;
/// Longest reply a catalog pattern is ever run on. Longer replies never match.
pub const MAX_REPLY: usize = 256;

// ---------- errors ----------

fn shown(name: &str) -> &str {
    if FILES.iter().any(|(id, _)| *id == name) {
        name
    } else {
        "<entry>"
    }
}

/// Why an entry, or the catalog as a whole, was refused.
///
/// One redaction rule: the `Display` and `Debug` of every loader error carry
/// only inventory ids (`<entry>` for any other name), field paths built from
/// `KNOWN_KEYS`, item indexes, line numbers and fixed text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogError {
    entry: Option<String>,
    message: String,
}

impl CatalogError {
    fn entry(name: &str, message: String) -> Self {
        Self {
            entry: Some(shown(name).to_string()),
            message,
        }
    }

    fn whole(message: String) -> Self {
        Self {
            entry: None,
            message,
        }
    }

    /// The reason, without the entry's name.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for CatalogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.entry {
            Some(e) => write!(f, "{e}: {}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for CatalogError {}

type R<T> = Result<T, String>;

// ---------- typed entry ----------

macro_rules! str_enum {
    ($(#[$m:meta])* $name:ident { $($(#[$vm:meta])* $v:ident = $s:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub enum $name {
            $($(#[$vm])* $v),+
        }

        impl $name {
            const ALL: &'static [&'static str] = &[$($s),+];

            /// The name as written in a catalog entry.
            #[must_use]
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$v => $s),+
                }
            }

            fn from_key(t: &Table, k: &str, ctx: &str) -> R<Self> {
                match string(t, k, ctx)? {
                    $($s => Ok(Self::$v),)+
                    _ => Err(format!("{ctx}.{k} must be one of {:?}", Self::ALL)),
                }
            }
        }
    };
}

str_enum! {
    /// Where a product's version is read from.
    Source {
        /// A JSON-RPC method.
        Rpc = "rpc",
        /// A gRPC method.
        Grpc = "grpc",
        /// An HTTP request: a GET, or a POST that [`POST_CALLS`] binds to the entry.
        Http = "http",
        /// A Nostr NIP-11 relay information document (an HTTP GET; it never posts).
        Nip11 = "nip11",
        /// A command line run as the service user.
        Cli = "cli",
        /// A container image label.
        ImageLabel = "image-label",
        /// A platform's app manifest.
        PlatformManifest = "platform-manifest",
    }
}

impl Source {
    /// Is the version read over the network, from the service's own endpoint?
    fn is_network(self) -> bool {
        matches!(self, Self::Rpc | Self::Grpc | Self::Http | Self::Nip11)
    }
}

str_enum! {
    /// How a product's versions are ordered and compared.
    Scheme {
        /// Semantic versioning.
        Semver = "semver",
        /// `x.y.z-<channel>` and `-<channel>.rcN`; the channel is `[version].channel`.
        SemverBeta = "semver-beta",
        /// `0.x.y` before 22, `major.minor` from 22.
        BitcoinCore = "bitcoin-core",
        /// `major.minor`.
        MajorMinor = "major-minor",
        /// `git describe` output.
        GitDescribe = "git-describe",
        /// Calendar versions.
        Calver = "calver",
        /// Python's PEP 440 versions (a PyPI package).
        Pep440 = "pep440",
        /// No order is known.
        Opaque = "opaque",
    }
}

str_enum! {
    /// What kind of probe a `recognize.probes` item is.
    ProbeKind {
        /// A NIP-11 information document.
        Nip11 = "nip11",
        /// An HTTP GET.
        Http = "http",
        /// A JSON-RPC method.
        Rpc = "rpc",
        /// A gRPC method.
        Grpc = "grpc",
        /// A JSON-RPC method sent with no credential; the reply is the
        /// `WWW-Authenticate` header of an HTTP 401, and anything but a 401 never
        /// matches.
        RpcChallenge = "rpc-challenge",
        /// The TLS handshake on the version endpoint against the certificate the
        /// user pinned for this entry. It makes no call; its reply is
        /// [`TLS_PIN_MARKER`].
        TlsPin = "tls-pin",
    }
}

impl ProbeKind {
    /// A probe a one-request entry answers apart from its version reply: the
    /// pinned handshake, or the 401 challenge sent with no credential.
    fn answered_apart(self) -> bool {
        matches!(self, Self::RpcChallenge | Self::TlsPin)
    }

    /// Can a probe of this kind gate a version source of this kind: sent with no
    /// credential, in that source's own protocol? The pinned handshake gates a TLS
    /// source (`grpc`, `http`, `nip11`), the 401 challenge an `rpc` source, and an
    /// HTTP or NIP-11 GET an `http` or `nip11` source. `rpc` and `grpc` probes carry
    /// the credential and gate nothing.
    fn gates(self, source: Source) -> bool {
        match self {
            Self::TlsPin => matches!(source, Source::Grpc | Source::Http | Source::Nip11),
            Self::RpcChallenge => source == Source::Rpc,
            Self::Http | Self::Nip11 => matches!(source, Source::Http | Source::Nip11),
            Self::Rpc | Self::Grpc => false,
        }
    }
}

str_enum! {
    /// The method of an `http` call. `POST` only for a call [`POST_CALLS`] binds
    /// to the entry, and never in a probe.
    HttpMethod {
        /// A GET.
        Get = "GET",
        /// A POST of the body `{}`.
        Post = "POST",
    }
}

str_enum! {
    /// A port's transport protocol.
    Proto {
        /// TCP.
        Tcp = "tcp",
        /// UDP.
        Udp = "udp",
    }
}

str_enum! {
    /// How far a port may be reachable.
    Exposure {
        /// Never from the internet.
        NeverPublic = "never-public",
        /// The local network.
        Lan = "lan",
        /// Public by design.
        PublicOk = "public-ok",
    }
}

str_enum! {
    /// Who runs a command-line call. Never root.
    RunAs {
        /// The service user inside the container.
        ServiceUserInContainer = "service-user-in-container",
        /// The service user on the host.
        ServiceUserOnHost = "service-user-on-host",
    }
}

str_enum! {
    /// Where a gRPC server's certificate comes from.
    CertSource {
        /// The certificate the node generated.
        NodeTlsCert = "node-tls-cert",
        /// A certificate pinned in Guard Dog's config.
        PinnedInConfig = "pinned-in-config",
    }
}

/// The shape of a structured, read-only call. Never a shell string.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CallKind {
    /// A command line: a bare program from `recognize.binaries` and plain words.
    Cli {
        /// The program, then its arguments.
        argv: Vec<String>,
        /// Who runs it.
        run_as: RunAs,
    },
    /// An HTTP request of a local path on the matched service's own endpoint.
    /// A POST always sends the body `{}` with `Content-Type: application/json`;
    /// no catalog key can change the body.
    Http {
        /// `GET`, or `POST` for a call [`POST_CALLS`] binds to the entry.
        method: HttpMethod,
        /// The path, like `/v1/info`.
        path: String,
        /// The `Accept` media type, if one is needed.
        accept: Option<String>,
    },
    /// A JSON-RPC method.
    Rpc {
        /// The method name.
        method: String,
    },
    /// A gRPC method, with its package, like `verrpc.Versioner/GetVersion`.
    Grpc {
        /// The method name.
        method: String,
    },
}

/// A call the loader checked: read-only, on [`READ_ONLY_CALLS`], with no shell,
/// host or address in it. Only the loader can make one; code outside this
/// module can read it but not forge it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call(CallKind);

impl Call {
    /// What the call is.
    #[must_use]
    pub fn kind(&self) -> &CallKind {
        &self.0
    }

    /// The call as [`READ_ONLY_CALLS`] spells it: (form, descriptor).
    #[must_use]
    pub fn descriptor(&self) -> (&'static str, String) {
        match &self.0 {
            CallKind::Cli { argv, .. } => ("cli", argv.join(" ")),
            CallKind::Http { method, path, .. } => ("http", format!("{} {path}", method.as_str())),
            CallKind::Rpc { method } => ("rpc", method.clone()),
            CallKind::Grpc { method } => ("grpc", method.clone()),
        }
    }
}

/// A token is a version only if it is 1 to 64 characters of `[0-9A-Za-z.+~-]`
/// and starts with a letter or digit (so `--rpc-file` and `..` are never versions).
fn is_version_token(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '~' | '-'))
}

/// A regex that runs on a service's reply. Anchored as `\A(?:pattern)\z`, at
/// most 200 characters, no inline flags, a size limit on the compiled program,
/// compiled with Unicode off where the pattern allows it, and only ever run on
/// replies of at most [`MAX_REPLY`] bytes that are pure ASCII. The reply is
/// [`Untrusted`]; what comes out is a validated version token, never raw reply
/// text.
#[derive(Clone, Debug)]
pub struct Pattern {
    re: Regex,
    /// The majors a plain version (`7`, `1.2`, `28.1.0`) may have when this pattern
    /// reads one. `Some` for every loaded entry outside `PLAIN_VERSION_OK` (an
    /// empty set means no bare plain reply is read), `None` only for those
    /// exceptions and for patterns built outside the loader.
    majors: Option<BTreeSet<u64>>,
}

/// Is the whole text `^\d+(\.\d+)*$`: digit runs separated by single dots?
fn is_bare_numeric(text: &str) -> bool {
    !text.is_empty()
        && text
            .split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// The first run of a numeric token, saturating at `u64::MAX`.
fn numeric_major(token: &str) -> Option<u64> {
    if !is_bare_numeric(token) {
        return None;
    }
    let first = token.split('.').next()?;
    Some(first.parse::<u64>().unwrap_or(u64::MAX))
}

/// Is this first path segment a registry host? It holds `.` or `:`, or is
/// `localhost`. The one rule for validation and normalisation.
fn is_registry_segment(first: &str) -> bool {
    first.contains(['.', ':']) || first == "localhost"
}

/// The leading number of a plain version: two or more dot-separated runs of
/// ASCII digits and nothing else (`28.1.0`). A number too big for `u64` reads as
/// `u64::MAX`. `None` when the token is not a plain version.
fn plain_major(token: &str) -> Option<u64> {
    let mut parts = token.split('.');
    let first = parts.next()?;
    let mut rest = 0usize;
    for p in parts {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        rest += 1;
    }
    if rest == 0 || first.is_empty() || !first.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(first.parse::<u64>().unwrap_or(u64::MAX))
}

impl Pattern {
    /// Compiles a pattern that starts with `^` and ends with an unescaped `$`.
    ///
    /// # Errors
    /// The reason, when the pattern is unanchored, too long, uses inline flags
    /// or does not compile within the size limit.
    pub fn new(pattern: &str) -> Result<Self, String> {
        untrusted_regex(pattern).map(|re| Self { re, majors: None })
    }

    /// Like [`Pattern::new`], and the pattern needs a group named `version`.
    ///
    /// # Errors
    /// The reason, as for [`Pattern::new`], or a missing `version` group.
    pub fn new_version(pattern: &str) -> Result<Self, String> {
        let p = Self::new(pattern).map_err(|e| format!("version.regex: {e}"))?;
        if !p.re.capture_names().flatten().any(|n| n == "version") {
            return Err("version.regex needs a group named `version`".into());
        }
        Ok(p)
    }

    /// Can the reply be matched at all? Only when it is at most [`MAX_REPLY`]
    /// bytes and ASCII; otherwise why not.
    fn readable(reply: &str) -> Result<(), Unreadable> {
        if reply.len() > MAX_REPLY {
            Err(Unreadable::TooLong)
        } else if !reply.is_ascii() {
            Err(Unreadable::NonAscii)
        } else {
            Ok(())
        }
    }

    /// Does the whole reply match? A reply over [`MAX_REPLY`] bytes, or with
    /// any non-ASCII character, is [`ReplyMatch::Unreadable`], never `NoMatch`.
    pub fn matches(&self, reply: &Untrusted<String>) -> ReplyMatch<()> {
        // expose_untrusted: matched by an anchored, bounded regex; nothing is returned.
        let text = reply.expose_untrusted();
        if let Err(why) = Self::readable(text) {
            return ReplyMatch::Unreadable(why);
        }
        if self.re.is_match(text) {
            ReplyMatch::Read(())
        } else {
            ReplyMatch::NoMatch
        }
    }

    /// The `version` group of a whole-reply match, when it is a valid version
    /// token (1 to 64 of `[0-9A-Za-z.+~-]`, starting with a letter or digit).
    /// A reply over [`MAX_REPLY`] bytes or a non-ASCII one is
    /// [`ReplyMatch::Unreadable`]; so is a match whose `version` group is not a
    /// valid token. A reply that does not match is `NoMatch`.
    pub fn version<'a>(&self, reply: &'a Untrusted<String>) -> ReplyMatch<&'a str> {
        // expose_untrusted: only a token that passes `is_version_token` leaves this function.
        let text = reply.expose_untrusted();
        if let Err(why) = Self::readable(text) {
            return ReplyMatch::Unreadable(why);
        }
        let Some(caps) = self.re.captures(text) else {
            return ReplyMatch::NoMatch;
        };
        let version = caps.name("version").map(|m| m.as_str());
        if let Some(set) = &self.majors
            && !text.bytes().any(|b| b.is_ascii_alphabetic())
        {
            let bare = text.trim_ascii();
            if version != Some(bare) || !numeric_major(bare).is_some_and(|m| set.contains(&m)) {
                return ReplyMatch::Unreadable(Unreadable::NotAVersion);
            }
        }
        match version {
            Some(v) if is_version_token(v) => {
                if let Some(set) = &self.majors
                    && !set.is_empty()
                    && numeric_major(v).is_some_and(|m| !set.contains(&m))
                {
                    return ReplyMatch::Unreadable(Unreadable::NotAVersion);
                }
                ReplyMatch::Read(v)
            }
            _ => ReplyMatch::Unreadable(Unreadable::BadToken),
        }
    }
}

/// Why a reply could not be read at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unreadable {
    /// Longer than [`MAX_REPLY`] bytes.
    TooLong,
    /// Has a non-ASCII character.
    NonAscii,
    /// The reply matched, but what the `version` group read is not a valid
    /// version token (or an image reference is not well formed).
    BadToken,
    /// The product was identified, but its version reply is not in a form the
    /// entry reads (empty, a release candidate the regex skips, an unknown build).
    NotAVersion,
    /// No identity evidence fits this read: the wrong number of probe replies,
    /// no identity probe, an entry with no images to identify by, evidence of a
    /// kind this version source cannot use, or evidence taken from a different
    /// endpoint or image than the reply it is used with.
    MissingEvidence,
}

/// The result of running a catalog pattern on a service's reply.
///
/// **`Unreadable` must surface as "version unknown", never as "not affected".**
/// A reply that could not be read says nothing about the product, so no caller
/// may treat it as `NoMatch` (a reply that was read and is not this product's).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum ReplyMatch<T> {
    /// The reply matched; `T` is the validated version token (or `()` for a
    /// pattern that reads no version).
    Read(T),
    /// The reply was read and does not match.
    NoMatch,
    /// The reply could not be read; see [`Unreadable`].
    Unreadable(Unreadable),
}

impl<T> ReplyMatch<T> {
    /// The token of a `Read` result, otherwise `None`. A `None` here does not
    /// say which of `NoMatch` or `Unreadable` it was: check that before
    /// treating it as anything but unknown.
    #[must_use]
    pub fn read(self) -> Option<T> {
        match self {
            Self::Read(t) => Some(t),
            _ => None,
        }
    }

    /// Is this `Read`?
    #[must_use]
    pub fn is_read(&self) -> bool {
        matches!(self, Self::Read(_))
    }
}

/// The result of reading a version from an identified product. There is no
/// `NoMatch`: only identity can say "not this product".
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use]
pub enum VersionMatch {
    /// The validated version token.
    Read(String),
    /// The version is unknown; see [`Unreadable`]. The product is kept.
    Unreadable(Unreadable),
}

impl VersionMatch {
    /// The token of a `Read` result, otherwise `None`.
    #[must_use]
    pub fn read(&self) -> Option<&str> {
        match self {
            Self::Read(t) => Some(t),
            Self::Unreadable(_) => None,
        }
    }

    /// Is this `Read`?
    #[must_use]
    pub fn is_read(&self) -> bool {
        matches!(self, Self::Read(_))
    }
}

// Deserialize every member before looking up fields, rejecting repeated decoded
// names even in objects outside the field's path.
struct ReplyJson(JsonValue);

impl<'de> Deserialize<'de> for ReplyJson {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(ReplyJsonVisitor).map(Self)
    }
}

struct ReplyJsonVisitor;

impl<'de> Visitor<'de> for ReplyJsonVisitor {
    type Value = JsonValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("JSON without repeated object members")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<JsonValue, A::Error> {
        let mut object = serde_json::Map::new();
        while let Some(key) = entries.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(de::Error::custom("repeated JSON object member"));
            }
            object.insert(key, entries.next_value::<ReplyJson>()?.0);
        }
        Ok(JsonValue::Object(object))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut entries: A) -> Result<JsonValue, A::Error> {
        let mut array = Vec::new();
        while let Some(value) = entries.next_element::<ReplyJson>()? {
            array.push(value.0);
        }
        Ok(JsonValue::Array(array))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<JsonValue, E> {
        Ok(value.into())
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<JsonValue, E> {
        Ok(value.into())
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<JsonValue, E> {
        Ok(value.into())
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<JsonValue, E> {
        Ok(value.into())
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<JsonValue, E> {
        Ok(value.into())
    }

    fn visit_unit<E: de::Error>(self) -> Result<JsonValue, E> {
        Ok(JsonValue::Null)
    }
}

fn parse_reply(document: &str) -> Option<JsonValue> {
    if document.len() > 64 * 1024 {
        return None;
    }
    // Bound nesting in the raw document, including values at repeated keys.
    // Leave JSON syntax validation to serde_json.
    let mut bytes = document.bytes();
    let mut in_string = false;
    let mut depth = 0_u8;
    while let Some(byte) = bytes.next() {
        match (in_string, byte) {
            (_, b'"') => in_string = !in_string,
            (true, b'\\') => {
                let _ = bytes.next();
            }
            (false, b'{' | b'[') => {
                depth += 1;
                if depth > 32 {
                    return None;
                }
            }
            (false, b'}' | b']') => depth = depth.checked_sub(1)?,
            _ => {}
        }
    }

    serde_json::from_str::<ReplyJson>(document)
        .ok()
        .map(|reply| reply.0)
}

fn reply_field<'a>(mut current: &'a JsonValue, field: &str) -> Option<&'a str> {
    for part in field.split('.') {
        current = current.as_object()?.get(part)?;
    }
    current.as_str()
}

/// Reads a string field from a whole reply for scanners, with the same bounds
/// as [`Entry::identify_and_read_reply`]. One- and two-digit path parts index
/// arrays without leading zeroes. Other parts name object members.
pub fn reply_document_field(document: &Untrusted<String>, path: &str) -> Option<Untrusted<String>> {
    let parsed = parse_reply(document.expose_untrusted())?;
    let value = reply_document_value(&parsed, path)?;
    Some(Untrusted::new(value.as_str()?.to_owned()))
}

/// Counts the entries in an array at a path in a bounded whole reply.
/// Uses the same path rules as [`reply_document_field`].
pub fn reply_document_array_len(document: &Untrusted<String>, path: &str) -> Option<usize> {
    let parsed = parse_reply(document.expose_untrusted())?;
    Some(reply_document_value(&parsed, path)?.as_array()?.len())
}

fn reply_document_value<'a>(mut current: &'a JsonValue, path: &str) -> Option<&'a JsonValue> {
    for part in path.split('.') {
        current = if (1..=2).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit()) {
            if part.len() > 1 && part.starts_with('0') {
                return None;
            }
            current.as_array()?.get(part.parse::<usize>().ok()?)?
        } else {
            current.as_object()?.get(part)?
        };
    }
    Some(current)
}

/// Field extraction for the recorded-reply judge.
#[doc(hidden)]
pub fn __test_only_reply_field(document: &str, field: &str) -> Option<String> {
    reply_field(&parse_reply(document)?, field).map(str::to_owned)
}

/// How a product was identified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdentifiedBy {
    /// The entry's probes matched on the version endpoint.
    Probes,
    /// The container image matched one of `recognize.images`.
    Image,
}

/// Which observation a piece of evidence came from: the connected peer address,
/// port and requested authority, or the container on the runtime connection the
/// scanner used.
/// The caller builds the key where it takes the reply. It passes the same key to
/// [`Entry::identify_endpoint`] (or [`Entry::identify_image`]) and
/// [`Identified::read_version`], or uses [`Entry::identify_and_read_reply`]
/// for a one-request entry. The proof only applies to replies from that observation.
/// Opaque: it can be compared, and nothing of its contents can be shown.
#[derive(Clone, PartialEq, Eq)]
pub struct EndpointKey {
    kind: KeyKind,
    id: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    Endpoint,
    Container,
}

impl EndpointKey {
    /// The key of a network endpoint. The scanner passes the connected peer's
    /// socket address, which includes its IP, port and any nonzero IPv6 scope id.
    /// `authority` is the host requested on the connection (HTTP Host, TLS SNI or
    /// WebSocket URL host), or the peer literal when no host was requested.
    /// Two connections to one DNS name that reach different peers get different
    /// keys, as do two names on the same peer and port.
    /// The authority's DNS name is ASCII-lowercased and an IP literal is stored
    /// in its canonical form. An IPv6 zone in the authority (after `%`) is kept
    /// byte for byte. A bracketed authority is unwrapped.
    #[must_use]
    pub fn new(peer: SocketAddr, authority: &str) -> Self {
        // TODO(C1): the scanner passes the connected peer address and requested authority.
        fn normalize_host(host: &str) -> String {
            let host = host
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .unwrap_or(host);
            if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                format!("ip:{ip}")
            } else if let Some((addr, zone)) = host.split_once('%')
                && let Ok(ip) = addr.parse::<std::net::Ipv6Addr>()
            {
                format!("ip:{ip}%{zone}")
            } else {
                format!("dns:{}", host.to_ascii_lowercase())
            }
        }

        let scope = match peer {
            SocketAddr::V6(addr) if addr.scope_id() != 0 => addr.scope_id().to_string(),
            _ => String::new(),
        };
        let authority = normalize_host(authority);
        let ip = peer.ip();
        let port = peer.port();
        Self {
            kind: KeyKind::Endpoint,
            id: format!("{ip}\0{port}\0{scope}\0{authority}"),
        }
    }

    /// The key of one container on the runtime connection the scanner used.
    /// `runtime` is a slug such as `docker` or `podman`. `connection` is the
    /// scanner's label for how it reached the runtime in this scan, such as a
    /// socket or context. It takes 1 to 128 bytes of ASCII letters, digits or
    /// `_.-:/`. `daemon` and `container_id` are the full ids the daemon reports.
    /// Two connections are never the same daemon, even if they report the same
    /// ids. Use the same spelling throughout the scan. A missing or malformed
    /// connection or id gives `None`, leaving the version unknown.
    #[must_use]
    pub fn for_container(
        runtime: &str,
        connection: &str,
        daemon: &Untrusted<String>,
        container_id: &Untrusted<String>,
    ) -> Option<Self> {
        // TODO(C1): the scanner supplies the connection it actually used.
        // expose_untrusted: both ids are checked for length and characters, then only compared.
        let daemon = daemon.expose_untrusted();
        let id = container_id.expose_untrusted();
        let connection_ok = (1..=128).contains(&connection.len())
            && connection.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b':' | b'/')
            });
        let daemon_ok = (1..=128).contains(&daemon.len())
            && daemon
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b':'));
        let id_ok = (1..=128).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
        if !is_slug(runtime) || !connection_ok || !daemon_ok || !id_ok {
            return None;
        }
        Some(Self {
            kind: KeyKind::Container,
            id: format!("{runtime}\u{0}{connection}\u{0}{daemon}\u{0}{id}"),
        })
    }
}

impl fmt::Debug for EndpointKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EndpointKey(..)")
    }
}

/// Proof that one endpoint or container was identified as one entry. Only
/// [`Entry::identify_endpoint`], [`Entry::identify_and_read_reply`] and
/// [`Entry::identify_image`] make one. It
/// remembers the [`EndpointKey`] of the observation it came from: an image
/// proof is bound to that container instance, never to the image name.
///
/// `Unreadable` from [`Identified::read_version`] is version unknown with the
/// product kept: never not affected, never not installed.
#[derive(Clone)]
pub struct Identified<'e> {
    entry: &'e Entry,
    by: IdentifiedBy,
    key: EndpointKey,
}

impl fmt::Debug for Identified<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The id is a validated slug.
        write!(
            f,
            "Identified {{ entry: {:?}, by: {:?} }}",
            self.entry.id, self.by
        )
    }
}

impl<'e> Identified<'e> {
    /// The entry the product was identified as.
    #[must_use]
    pub fn entry(&self) -> &'e Entry {
        self.entry
    }

    /// How it was identified.
    #[must_use]
    pub fn by(&self) -> IdentifiedBy {
        self.by
    }

    /// Reads the version from a reply, for a product already identified.
    /// `key` names the connected peer, port and authority or the observed
    /// container on its runtime connection. The reply must have the same key
    /// used to identify the product. A different key gives
    /// `Unreadable(MissingEvidence)`.
    /// Network sources need probes. `image-label` and a `cli` run in the container need
    /// the image. For one-request entries, this method returns `Unreadable(MissingEvidence)`
    /// because [`Entry::identify_and_read_reply`] must read identity and version from one JSON reply.
    /// The whole reply field must match the entry's anchored regex; a reply that does not is
    /// `Unreadable(NotAVersion)`, a reply over [`MAX_REPLY`] bytes or with
    /// non-ASCII text is `Unreadable(TooLong)` or `Unreadable(NonAscii)`. A read
    /// result is a valid version token. `Unreadable` is version unknown with
    /// the product kept: never not affected, never not installed.
    pub fn read_version(&self, key: &EndpointKey, reply: &Untrusted<String>) -> VersionMatch {
        let v = &self.entry.version;
        let fits = match v.source {
            Source::Rpc | Source::Grpc | Source::Http | Source::Nip11 => {
                self.by == IdentifiedBy::Probes
            }
            Source::ImageLabel => self.by == IdentifiedBy::Image,
            Source::Cli => {
                self.by == IdentifiedBy::Image
                    && matches!(
                        v.call.call.as_ref().map(Call::kind),
                        Some(CallKind::Cli {
                            run_as: RunAs::ServiceUserInContainer,
                            ..
                        })
                    )
            }
            Source::PlatformManifest => false,
        };
        if self.entry.one_request || !fits {
            return VersionMatch::Unreadable(Unreadable::MissingEvidence);
        }
        self.read_version_for_key(key, reply)
    }

    fn read_version_for_key(&self, key: &EndpointKey, reply: &Untrusted<String>) -> VersionMatch {
        if *key != self.key {
            return VersionMatch::Unreadable(Unreadable::MissingEvidence);
        }
        match self.entry.version.pattern.version(reply) {
            ReplyMatch::Read(t) => VersionMatch::Read(t.to_owned()),
            ReplyMatch::NoMatch => VersionMatch::Unreadable(Unreadable::NotAVersion),
            ReplyMatch::Unreadable(x) => VersionMatch::Unreadable(x),
        }
    }
}

/// `[upstream]`: where the project lives.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Upstream {
    /// `https://host/owner/repo`.
    pub repo: String,
    /// The project's website.
    pub website: Option<String>,
    /// Its security policy.
    pub security_policy: Option<String>,
    /// Its release feed.
    pub release_feed: Option<String>,
    /// Other repos on the same code host (for example a signature repo).
    pub related_repos: Vec<String>,
}

/// One `[[recognize.ports]]` item.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Port {
    /// 1 to 65535.
    pub port: u16,
    /// Transport protocol.
    pub proto: Proto,
    /// What the port is for.
    pub what: String,
    /// How far it may be reachable.
    pub exposure: Exposure,
    /// A repo file or upstream URL that says so.
    pub source: Option<String>,
}

/// One `[[recognize.probes]]` item: a read-only call, or the pinned TLS
/// handshake, that helps tell a product apart.
#[derive(Clone, Debug)]
pub struct Probe {
    kind: ProbeKind,
    call: Option<Call>,
    port: Option<u16>,
    field: String,
    matcher: Pattern,
}

impl Probe {
    /// The kind of probe.
    #[must_use]
    pub fn kind(&self) -> ProbeKind {
        self.kind
    }

    /// The call; `None` only for a `tls-pin` probe, which makes no call.
    #[must_use]
    pub fn call(&self) -> Option<&Call> {
        self.call.as_ref()
    }

    /// Is the probe made with the entry's credential? `rpc` and `grpc` probes
    /// are; `nip11`, `http`, `rpc-challenge` and `tls-pin` probes need none, so
    /// they can run before any credential is sent.
    #[must_use]
    pub fn needs_credential(&self) -> bool {
        matches!(self.kind, ProbeKind::Rpc | ProbeKind::Grpc)
    }

    /// The port it goes to (default: `version.endpoint_port`).
    #[must_use]
    pub fn port(&self) -> Option<u16> {
        self.port
    }

    /// The reply field the pattern reads (`www-authenticate` for an
    /// `rpc-challenge` probe, `tls` for a `tls-pin` probe).
    #[must_use]
    pub fn field(&self) -> &str {
        &self.field
    }

    /// The anchored pattern this probe's field must match. Every probe has one.
    #[must_use]
    pub fn pattern(&self) -> &Pattern {
        &self.matcher
    }

    /// Does the probe's pattern match this reply field? A reply over
    /// [`MAX_REPLY`] bytes or with non-ASCII text is `Unreadable`.
    pub fn matches(&self, reply: &Untrusted<String>) -> ReplyMatch<()> {
        self.matcher.matches(reply)
    }
}

/// `[recognize]`: how to tell the product is there.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Recognize {
    /// Normalised image names (`docker.io/namespace/repo`, `*` only at the end).
    pub images: Vec<String>,
    /// Program names.
    pub binaries: Vec<String>,
    /// systemd unit names.
    pub units: Vec<String>,
    /// Ports the product listens on.
    pub ports: Vec<Port>,
    /// Probes.
    pub probes: Vec<Probe>,
}

/// `[version.tls]` of a gRPC or HTTP source. There is no way to skip verification.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Tls {
    /// Where the certificate comes from.
    pub cert_source: CertSource,
    /// `localhost` or the entry's own id.
    pub server_name: String,
}

/// `[version.call]`.
#[derive(Clone, Debug)]
pub struct VersionCall {
    field: String,
    call: Option<Call>,
}

impl VersionCall {
    /// The reply field read: a plain dotted name.
    #[must_use]
    pub fn field(&self) -> &str {
        &self.field
    }

    /// The call; `None` for `image-label` and `platform-manifest` sources.
    #[must_use]
    pub fn call(&self) -> Option<&Call> {
        self.call.as_ref()
    }
}

/// One `[[version.examples]]` item.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Example {
    /// The reply, as sent. Untrusted text: print it only through
    /// `escape_for_terminal`.
    pub raw: Untrusted<String>,
    /// The version the regex must read from it.
    pub version: String,
    /// A repo file or upstream URL.
    pub source: String,
    /// True for an example that comes from an advisory, not a real reply.
    pub advisory: bool,
}

/// One `[[version.alternatives]]` item: another reviewed way to read the same
/// version, with the primary source's credential, regex, scheme and examples.
/// Kept reviewed for later sensors; the lab scanner uses only the primary source.
/// A network alternative passes the identity rules on its own endpoint, like the
/// primary: with a credential, a gate there in its own protocol, and for `http` a
/// `tls-pin` there and its own `tls`. A sensor that reads it runs the gate probes on
/// that endpoint (the probes whose `port` is its `endpoint_port`) before it sends
/// the credential.
#[derive(Clone, Debug)]
pub struct VersionAlternative {
    source: Source,
    endpoint_port: Option<u16>,
    call: VersionCall,
    tls: Option<Tls>,
}

impl VersionAlternative {
    /// Where this alternative reads the version from.
    #[must_use]
    pub fn source(&self) -> Source {
        self.source
    }

    /// The port a network alternative goes to, one of `recognize.ports`.
    #[must_use]
    pub fn endpoint_port(&self) -> Option<u16> {
        self.endpoint_port
    }

    /// The call and the field read from its reply.
    #[must_use]
    pub fn call(&self) -> &VersionCall {
        &self.call
    }

    /// TLS, for a gRPC or HTTP alternative.
    #[must_use]
    pub fn tls(&self) -> Option<&Tls> {
        self.tls.as_ref()
    }
}

/// `[version]`: how to read the product's version.
#[derive(Clone, Debug)]
pub struct Version {
    source: Source,
    credential: String,
    regex: String,
    scheme: Scheme,
    channel: Option<String>,
    endpoint_port: Option<u16>,
    tls: Option<Tls>,
    call: VersionCall,
    alternatives: Vec<VersionAlternative>,
    examples: Vec<Example>,
    pattern: Pattern,
}

impl Version {
    /// Where the version is read from.
    #[must_use]
    pub fn source(&self) -> Source {
        self.source
    }

    /// The least-privileged credential, in words.
    #[must_use]
    pub fn credential(&self) -> &str {
        &self.credential
    }

    /// The regex source text.
    #[must_use]
    pub fn regex_source(&self) -> &str {
        &self.regex
    }

    /// How versions compare.
    #[must_use]
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// The port a network source goes to, one of `recognize.ports`.
    #[must_use]
    pub fn endpoint_port(&self) -> Option<u16> {
        self.endpoint_port
    }

    /// TLS, for a gRPC or HTTP source.
    #[must_use]
    pub fn tls(&self) -> Option<&Tls> {
        self.tls.as_ref()
    }

    /// The call and the field read from its reply.
    #[must_use]
    pub fn call(&self) -> &VersionCall {
        &self.call
    }

    /// Other reviewed ways to read the same version, at most two, each gated on its
    /// own endpoint ([`VersionAlternative`]). Kept reviewed for later sensors; the
    /// lab scanner uses only the primary source.
    #[must_use]
    pub fn alternatives(&self) -> &[VersionAlternative] {
        &self.alternatives
    }

    /// Replies and the versions they give.
    #[must_use]
    pub fn examples(&self) -> &[Example] {
        &self.examples
    }
}

/// One `[[platform_map]]` item.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct PlatformMap {
    /// The platform.
    pub platform: String,
    /// The app id the platform uses.
    pub app_id: String,
    /// How the platform's version relates to the product's.
    pub version_rule: String,
    /// A note.
    pub note: Option<String>,
}

/// One `[[advisories.feeds]]` item.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Feed {
    /// `atom`, `rss`, `markdown-repo` or `release-notes`.
    pub kind: String,
    /// An https URL under the upstream.
    pub url: String,
}

/// `[advisories]`: where the product's security advisories come from.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Advisories {
    /// `"<ECOSYSTEM> <name>"`.
    pub osv_packages: Vec<String>,
    /// Does the project publish GitHub security advisories?
    pub ghsa: bool,
    /// Machine-readable feeds.
    pub feeds: Vec<Feed>,
    /// In words, when the project's advisories are known to be incomplete.
    pub blind_spot: Option<String>,
}

/// One `[[signing.keys]]` item.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct SigningKey {
    /// Whose key.
    pub who: String,
    /// 40 hex characters.
    pub fingerprint: String,
    /// The date the fingerprint was checked.
    pub checked: String,
}

/// `[signing]`: how the product's releases are signed.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Signing {
    /// `signed-multi`, `signed-single`, `tag-only`, `unsigned` or `unknown`.
    pub level: String,
    /// How, in words.
    pub method: Option<String>,
    /// Where the keys are published.
    pub keys_url: Option<String>,
    /// For `signed-multi`, how many signatures make a release trustworthy.
    pub min_signatures: Option<u32>,
    /// `yes`, `no` or `unverified`.
    pub reproducible: Option<String>,
    /// Are the container images signed?
    pub images_signed: Option<bool>,
    /// Known key fingerprints.
    pub keys: Vec<SigningKey>,
}

/// `[review]`: what was checked and what is still open.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Review {
    /// A date, `YYYY-MM-DD`.
    pub last_reviewed: String,
    /// https pages the facts come from.
    pub sources: Vec<String>,
    /// Open questions, never guessed values.
    pub todo: Vec<String>,
}

/// One catalog entry, validated. Only the loader makes one; its fields are read
/// through accessors.
#[derive(Clone, Debug)]
pub struct Entry {
    id: String,
    name: String,
    kind: String,
    aliases: Vec<String>,
    summary: String,
    money: bool,
    licence: String,
    fork_of: Option<String>,
    bundles: Vec<String>,
    upstream: Upstream,
    recognize: Recognize,
    version: Version,
    one_request: bool,
    platform_map: Vec<PlatformMap>,
    advisories: Advisories,
    signing: Signing,
    review: Review,
}

impl Entry {
    /// The slug; equals the file name.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The display name.
    #[must_use]
    pub fn display_name(&self) -> &str {
        &self.name
    }

    /// `service`, `platform`, `device`, `app`, `miner` or `package`.
    #[must_use]
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// Other names advisories use.
    #[must_use]
    pub fn aliases(&self) -> &[String] {
        &self.aliases
    }

    /// One plain-English line.
    #[must_use]
    pub fn summary(&self) -> &str {
        &self.summary
    }

    /// Does it hold funds or keys, or host software that does?
    #[must_use]
    pub fn money(&self) -> bool {
        self.money
    }

    /// The upstream licence.
    #[must_use]
    pub fn licence(&self) -> &str {
        &self.licence
    }

    /// The entry this one is a fork of.
    #[must_use]
    pub fn fork_of(&self) -> Option<&str> {
        self.fork_of.as_deref()
    }

    /// Entries this product ships; one fact per bundled id.
    #[must_use]
    pub fn bundles(&self) -> &[String] {
        &self.bundles
    }

    /// Where the project lives.
    #[must_use]
    pub fn upstream(&self) -> &Upstream {
        &self.upstream
    }

    /// How to recognise it.
    #[must_use]
    pub fn recognize(&self) -> &Recognize {
        &self.recognize
    }

    /// How platforms package it.
    #[must_use]
    pub fn platform_map(&self) -> &[PlatformMap] {
        &self.platform_map
    }

    /// Where its advisories come from.
    #[must_use]
    pub fn advisories(&self) -> &Advisories {
        &self.advisories
    }

    /// How its releases are signed.
    #[must_use]
    pub fn signing(&self) -> &Signing {
        &self.signing
    }

    /// What was checked.
    #[must_use]
    pub fn review(&self) -> &Review {
        &self.review
    }

    /// How versions of this product compare.
    #[must_use]
    pub fn scheme(&self) -> Scheme {
        self.version.scheme
    }

    /// The release channel of a `semver-beta` product (`beta` or `alpha`).
    #[must_use]
    pub fn channel(&self) -> Option<&str> {
        self.version.channel.as_deref()
    }

    /// The OSV packages (`"<ECOSYSTEM> <name>"`) whose advisories apply.
    #[must_use]
    pub fn osv_packages(&self) -> &[String] {
        &self.advisories.osv_packages
    }

    /// The version call: source, call (method, path, accept or argv), field read,
    /// endpoint port and TLS.
    #[must_use]
    pub fn version_call(&self) -> &Version {
        &self.version
    }

    /// The probes that identify the product on the version endpoint: those with
    /// no `port` or whose `port` is `version.endpoint_port`, in file order.
    #[must_use]
    pub fn identity_probes(&self) -> Vec<&Probe> {
        self.recognize
            .probes
            .iter()
            .filter(|p| p.port.is_none() || p.port == self.version.endpoint_port)
            .collect()
    }

    /// The identity probes that need no credential ([`Probe::needs_credential`]),
    /// in file order: what a sensor runs on the version endpoint before it sends
    /// any credential there.
    #[must_use]
    pub fn gate_probes(&self) -> Vec<&Probe> {
        self.identity_probes()
            .into_iter()
            .filter(|p| !p.needs_credential())
            .collect()
    }

    /// Does this endpoint belong to this product? `key` names the endpoint, and
    /// `replies[i]` is the field value of `identity_probes()[i]`, taken from that
    /// same connected peer, port and authority as the version call, in the
    /// same scan: [`TLS_PIN_MARKER`] for a `tls-pin` probe (only after the pinned
    /// handshake completed) and the `WWW-Authenticate` value of the 401 for an
    /// `rpc-challenge` probe. Any probe that does not match is `NoMatch`; the
    /// wrong number of replies, no identity probe, a source with no endpoint or a
    /// one-request entry is `Unreadable(MissingEvidence)`.
    pub fn identify_endpoint(
        &self,
        key: &EndpointKey,
        replies: &[Untrusted<String>],
    ) -> ReplyMatch<Identified<'_>> {
        if self.one_request {
            return ReplyMatch::Unreadable(Unreadable::MissingEvidence);
        }
        let replies: Vec<&Untrusted<String>> = replies.iter().collect();
        self.match_endpoint(key, &replies)
    }

    /// Matches one reply per identity probe. The replies are borrowed: a reply the
    /// caller passes is matched where it is, never copied first.
    fn match_endpoint(
        &self,
        key: &EndpointKey,
        replies: &[&Untrusted<String>],
    ) -> ReplyMatch<Identified<'_>> {
        if key.kind != KeyKind::Endpoint || !self.version.source.is_network() {
            return ReplyMatch::Unreadable(Unreadable::MissingEvidence);
        }
        let probes = self.identity_probes();
        if probes.is_empty() || probes.len() != replies.len() {
            return ReplyMatch::Unreadable(Unreadable::MissingEvidence);
        }
        let results: Vec<ReplyMatch<()>> = probes
            .iter()
            .zip(replies)
            .map(|(p, r)| p.matches(r))
            .collect();
        if results.iter().any(|r| matches!(r, ReplyMatch::NoMatch)) {
            return ReplyMatch::NoMatch;
        }
        if let Some(ReplyMatch::Unreadable(x)) = results
            .iter()
            .find(|r| matches!(r, ReplyMatch::Unreadable(_)))
        {
            return ReplyMatch::Unreadable(*x);
        }
        ReplyMatch::Read(Identified {
            entry: self,
            by: IdentifiedBy::Probes,
            key: key.clone(),
        })
    }

    /// Identifies a one-request entry and reads its version from one whole JSON
    /// reply, at most 64 KiB and 32 levels deep, with no repeated object
    /// members. JSON-RPC replies must have an absent or null `error` and an
    /// object `result` containing the fields. `apart` holds one reply for each
    /// identity probe the document cannot answer, in file order: the
    /// `WWW-Authenticate` value of the 401 for an `rpc-challenge` probe, and
    /// [`TLS_PIN_MARKER`] for a `tls-pin` probe (only after the pinned handshake
    /// completed); the wrong number is `Unreadable(MissingEvidence)`. Every other
    /// identity probe is the version call's own request on the wire (the same call,
    /// with the credential exactly when the version call has one) and is read from
    /// the document; a probe sent without the entry's credential is never answered by
    /// the credentialed reply. The version is read only after identity is proved.
    /// Other entries return `Unreadable(MissingEvidence)` and `None` and use
    /// [`Self::identify_endpoint`] and [`Identified::read_version`].
    pub fn identify_and_read_reply(
        &self,
        key: &EndpointKey,
        apart: &[Untrusted<String>],
        document: &Untrusted<String>,
    ) -> (ReplyMatch<Identified<'_>>, Option<VersionMatch>) {
        let missing = Unreadable::MissingEvidence;
        if !self.one_request || key.kind != KeyKind::Endpoint {
            return (ReplyMatch::Unreadable(missing), None);
        }
        // expose_untrusted: bounded JSON extraction, then the same field matchers as
        // the detached methods. The raw document never leaves this method.
        let Some(document) = parse_reply(document.expose_untrusted()) else {
            return (ReplyMatch::Unreadable(missing), None);
        };
        let fields = if self.version.source == Source::Rpc {
            let Some(result) = document
                .as_object()
                .filter(|reply| reply.get("error").is_none_or(JsonValue::is_null))
                .and_then(|reply| reply.get("result"))
                .filter(|result| result.is_object())
            else {
                return (ReplyMatch::Unreadable(missing), None);
            };
            result
        } else {
            &document
        };
        let field_value =
            |field: &str| reply_field(fields, field).map(|value| Untrusted::new(value.to_owned()));
        // The document's value for each probe that is the version call's own request;
        // `None` for a probe answered apart.
        let read: Vec<Option<Option<Untrusted<String>>>> = self
            .identity_probes()
            .iter()
            .map(|probe| same_request(&self.version, probe).then(|| field_value(&probe.field)))
            .collect();
        let mut apart = apart.iter();
        let Some(replies) = read
            .iter()
            .map(|value| match value {
                Some(value) => value.as_ref(),
                None => apart.next(),
            })
            .collect::<Option<Vec<&Untrusted<String>>>>()
        else {
            return (ReplyMatch::Unreadable(missing), None);
        };
        if apart.next().is_some() {
            return (ReplyMatch::Unreadable(missing), None);
        }
        let identity = self.match_endpoint(key, &replies);
        let version = match &identity {
            ReplyMatch::Read(proof) => Some(match field_value(&self.version.call.field) {
                Some(reply) => proof.read_version_for_key(key, &reply),
                None => VersionMatch::Unreadable(missing),
            }),
            _ => None,
        };
        (identity, version)
    }

    /// Does this container image (the reference the container runtime reports)
    /// belong to this product? `key` is the container's own key
    /// ([`EndpointKey::for_container`]): the proof is bound to that container
    /// on the runtime connection the scanner used, so a second container of the same
    /// image has to be identified on its own. A key that is not a container key,
    /// or an entry with no images, is `Unreadable(MissingEvidence)` (cannot
    /// tell), never `NoMatch`. A reference that is not well formed under one
    /// strict grammar (`[domain/]path[:tag][@digest]`; see `image_reference_ok`)
    /// is `Unreadable(BadToken)`. The proof carries `key`.
    pub fn identify_image(
        &self,
        key: &EndpointKey,
        image: &Untrusted<String>,
    ) -> ReplyMatch<Identified<'_>> {
        if key.kind != KeyKind::Container || self.recognize.images.is_empty() {
            return ReplyMatch::Unreadable(Unreadable::MissingEvidence);
        }
        // expose_untrusted: checked for length, characters and shape, then normalised and
        // compared with the entry's own image names; nothing is returned.
        let text = image.expose_untrusted();
        if text.len() > MAX_REPLY {
            return ReplyMatch::Unreadable(Unreadable::TooLong);
        }
        if !text.is_ascii() {
            return ReplyMatch::Unreadable(Unreadable::NonAscii);
        }
        if !image_reference_ok(text) {
            return ReplyMatch::Unreadable(Unreadable::BadToken);
        }
        let n = normalise_image(text);
        let hit = self
            .recognize
            .images
            .iter()
            .any(|i| match i.strip_suffix('*') {
                None => *i == n,
                // A wildcard covers one more repo name, never a deeper path.
                Some(prefix) => {
                    n.len() > prefix.len()
                        && n.starts_with(prefix)
                        && n.get(prefix.len()..).is_some_and(|r| !r.contains('/'))
                }
            });
        if hit {
            ReplyMatch::Read(Identified {
                entry: self,
                by: IdentifiedBy::Image,
                key: key.clone(),
            })
        } else {
            ReplyMatch::NoMatch
        }
    }

    /// Every call this entry makes, as (form, descriptor), for comparing with
    /// [`READ_ONLY_CALLS`]: the version call, each version alternative's call,
    /// then each probe's (a `tls-pin` probe makes none).
    #[must_use]
    pub fn call_descriptors(&self) -> Vec<(&'static str, String)> {
        let mut out: Vec<(&'static str, String)> = Vec::new();
        out.extend(self.version.call.call.iter().map(Call::descriptor));
        for alternative in &self.version.alternatives {
            out.extend(alternative.call.call.iter().map(Call::descriptor));
        }
        out.extend(
            self.recognize
                .probes
                .iter()
                .filter_map(|p| p.call.as_ref().map(Call::descriptor)),
        );
        out
    }
}

/// All entries, validated together.
#[derive(Clone, Debug)]
pub struct Catalog {
    entries: BTreeMap<String, Entry>,
}

impl Catalog {
    /// The entry with this id.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&Entry> {
        self.entries.get(id)
    }

    /// Every entry, sorted by id.
    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.entries.values()
    }

    /// How many entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Is the catalog empty?
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The entries whose `recognize.ports` include this port, sorted by id.
    #[must_use]
    pub fn entries_on_port(&self, port: u16) -> Vec<&Entry> {
        self.entries
            .values()
            .filter(|e| e.recognize.ports.iter().any(|p| p.port == port))
            .collect()
    }
}

// ---------- loading ----------

/// Loads and validates one entry. `name` is the file name without `.toml`, and
/// it must equal the entry's `id`. Every per-entry rule runs here.
///
/// # Errors
/// The first rule the entry breaks, with the entry's name.
pub fn load(name: &str, text: &str) -> Result<Entry, CatalogError> {
    check_size(text).map_err(|e| CatalogError::entry(name, e))?;
    let t = scanned(text).map_err(|e| CatalogError::entry(name, e))?;
    parse_entry(&t, name).map_err(|e| CatalogError::entry(name, e))
}

/// Parses a file after the secret scans. The decoded values are scanned first (their
/// message names a field path and wins), then the raw text (comments included), then the
/// one decoded stream of the whole document (keys, values and comments in byte order,
/// joined across every boundary). So nothing after this ever sees (or reports) a value that
/// looks like a secret.
fn scanned(text: &str) -> R<Table> {
    let raw = raw_secret_shapes(text);
    let t = parse_toml(text);
    if let Ok(t) = &t {
        no_secret_shapes(t)?;
    }
    raw?;
    if t.is_ok() {
        stream_secret_shapes(text)?;
    }
    t
}

fn check_size(text: &str) -> R<()> {
    if text.len() > MAX_ENTRY_BYTES {
        return Err(format!("the entry is larger than {MAX_ENTRY_BYTES} bytes"));
    }
    Ok(())
}

/// Parses TOML. The error names the line only: toml's own message quotes the
/// offending text, which may be a secret.
fn parse_toml(text: &str) -> R<Table> {
    toml::from_str(text).map_err(|e| match e.span() {
        Some(sp) => {
            let upto = text.get(..sp.start).unwrap_or("");
            format!(
                "not valid TOML near line {}",
                upto.matches('\n').count() + 1
            )
        }
        None => "not valid TOML".to_string(),
    })
}

/// Loads every entry, then runs the checks that span entries.
///
/// # Errors
/// The first entry that fails [`load`], a name used twice, an image two
/// entries share, a port shared outside [`SHARED_PORTS`], or a `fork_of` or
/// `bundles` that names a missing entry, itself, or forms a cycle.
pub fn load_all(files: &[(&str, &str)]) -> Result<Catalog, CatalogError> {
    if files.len() > MAX_ENTRIES {
        return Err(CatalogError::whole(format!(
            "the catalog has more than {MAX_ENTRIES} entries"
        )));
    }
    let mut entries: BTreeMap<String, Entry> = BTreeMap::new();
    for (name, text) in files {
        let entry = load(name, text)?;
        if entries.insert((*name).to_string(), entry).is_some() {
            return Err(CatalogError::entry(name, "the file is listed twice".into()));
        }
    }
    check_unique(&entries).map_err(CatalogError::whole)?;
    check_disjoint(&entries).map_err(CatalogError::whole)?;
    check_links(&entries).map_err(CatalogError::whole)?;
    Ok(Catalog { entries })
}

/// The catalog compiled into this binary (`catalog_files.rs`).
///
/// # Errors
/// As [`load_all`]. The shipped entries are tested to load, so an error means
/// the build is broken.
pub fn embedded() -> Result<Catalog, CatalogError> {
    load_all(FILES)
}

// ---------- reading helpers ----------

fn check_keys(t: &Table, ctx: &str, required: &[&str], optional: &[&str]) -> R<()> {
    for k in t.keys() {
        if !required.contains(&k.as_str()) && !optional.contains(&k.as_str()) {
            // The key is never shown: it is outside text and may be a secret.
            return Err(format!("an unknown key in {ctx}"));
        }
    }
    for k in required {
        if !t.contains_key(*k) {
            return Err(format!("missing key `{k}` in {ctx}"));
        }
    }
    Ok(())
}

/// Every key the catalog format knows. Only these are ever shown in an error or
/// a path; any other key is outside text and shows as `<key>`.
const KNOWN_KEYS: [&str; 73] = [
    "accept",
    "advisories",
    "aliases",
    "alternatives",
    "app_id",
    "argv",
    "binaries",
    "blind_spot",
    "bundles",
    "call",
    "cert_source",
    "channel",
    "checked",
    "credential",
    "endpoint_port",
    "examples",
    "exposure",
    "feeds",
    "field",
    "fingerprint",
    "fork_of",
    "format",
    "ghsa",
    "id",
    "images",
    "images_signed",
    "keys",
    "keys_url",
    "kind",
    "last_reviewed",
    "level",
    "licence",
    "match",
    "method",
    "min_signatures",
    "money",
    "name",
    "note",
    "osv_packages",
    "path",
    "platform",
    "platform_map",
    "port",
    "ports",
    "probes",
    "proto",
    "raw",
    "recognize",
    "regex",
    "related_repos",
    "release_feed",
    "repo",
    "reproducible",
    "review",
    "run_as",
    "scheme",
    "security_policy",
    "server_name",
    "signing",
    "source",
    "source_kind",
    "sources",
    "summary",
    "tls",
    "todo",
    "units",
    "upstream",
    "url",
    "version",
    "version_rule",
    "website",
    "what",
    "who",
];

/// A TOML key as shown in a path: itself when the format knows it, otherwise a
/// stand-in, so an unknown or quoted key can never smuggle text through.
fn key_label(k: &str) -> String {
    if KNOWN_KEYS.contains(&k) {
        k.to_string()
    } else {
        "<key>".to_string()
    }
}

/// Unicode category Cf (format characters, bidi controls among them), as sorted,
/// non-overlapping inclusive code point ranges. A table, not a regex, because the
/// regex crate's general-category data (`unicode-gencat`) is not enabled in a normal
/// build; the test `cf_table_matches_unicode` keeps it equal to Unicode for every
/// code point.
const FORMAT_RANGES: &[(u32, u32)] = &[
    (0x00AD, 0x00AD),
    (0x0600, 0x0605),
    (0x061C, 0x061C),
    (0x06DD, 0x06DD),
    (0x070F, 0x070F),
    (0x0890, 0x0891),
    (0x08E2, 0x08E2),
    (0x180E, 0x180E),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x206F),
    (0xFEFF, 0xFEFF),
    (0xFFF9, 0xFFFB),
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0001, 0xE0001),
    (0xE0020, 0xE007F),
];

/// Is `c` a Unicode format character (category Cf)?
#[must_use]
pub fn is_format_char(c: char) -> bool {
    let cp = u32::from(c);
    FORMAT_RANGES
        .binary_search_by(|&(lo, hi)| {
            if cp < lo {
                std::cmp::Ordering::Greater
            } else if cp > hi {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// The one rule for display text: no control character, no Unicode Cf (format and
/// bidi characters draw nothing but can hide or reorder text), and no line or
/// paragraph separator (U+2028, U+2029). Every one-line field uses this.
#[must_use]
pub fn display_text_ok(s: &str) -> bool {
    !s.chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') || is_format_char(c))
}

fn string<'a>(t: &'a Table, k: &str, ctx: &str) -> R<&'a str> {
    match t.get(k) {
        Some(Value::String(s)) => Ok(s),
        _ => Err(format!("{ctx}.{k} must be a string")),
    }
}

fn line<'a>(t: &'a Table, k: &str, ctx: &str) -> R<&'a str> {
    let s = string(t, k, ctx)?;
    if s.is_empty() || !display_text_ok(s) {
        return Err(format!(
            "{ctx}.{k} must be one non-empty line with no control, format or bidi characters"
        ));
    }
    Ok(s)
}

fn one_of<'a>(t: &'a Table, k: &str, ctx: &str, allowed: &[&str]) -> R<&'a str> {
    let s = string(t, k, ctx)?;
    if allowed.contains(&s) {
        Ok(s)
    } else {
        Err(format!("{ctx}.{k} must be one of {allowed:?}"))
    }
}

fn boolean(t: &Table, k: &str, ctx: &str) -> R<bool> {
    match t.get(k) {
        Some(Value::Boolean(b)) => Ok(*b),
        _ => Err(format!("{ctx}.{k} must be true or false")),
    }
}

fn table<'a>(t: &'a Table, k: &str, ctx: &str) -> R<&'a Table> {
    match t.get(k) {
        Some(Value::Table(x)) => Ok(x),
        _ => Err(format!("{ctx}.{k} must be a table")),
    }
}

fn tables<'a>(t: &'a Table, k: &str, ctx: &str) -> R<Vec<&'a Table>> {
    match t.get(k) {
        None => Ok(Vec::new()),
        Some(Value::Array(a)) if a.len() > MAX_LIST => {
            Err(format!("{ctx}.{k} has more than {MAX_LIST} items"))
        }
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| v.as_table().ok_or(format!("{ctx}.{k} must hold tables")))
            .collect(),
        _ => Err(format!("{ctx}.{k} must be a list of tables")),
    }
}

fn strings(t: &Table, k: &str, ctx: &str) -> R<Vec<String>> {
    match t.get(k) {
        Some(Value::Array(a)) if a.len() > MAX_LIST => {
            Err(format!("{ctx}.{k} has more than {MAX_LIST} items"))
        }
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_string)
                    .ok_or(format!("{ctx}.{k} must hold strings"))
            })
            .collect(),
        _ => Err(format!("{ctx}.{k} must be a list of strings")),
    }
}

fn strings_opt(t: &Table, k: &str, ctx: &str) -> R<Vec<String>> {
    if t.contains_key(k) {
        strings(t, k, ctx)
    } else {
        Ok(Vec::new())
    }
}

fn opt_line(t: &Table, k: &str, ctx: &str) -> R<Option<String>> {
    if t.contains_key(k) {
        Ok(Some(line(t, k, ctx)?.to_string()))
    } else {
        Ok(None)
    }
}

fn is_slug(s: &str) -> bool {
    s.len() <= 40
        && s.split('-').all(|p| {
            !p.is_empty()
                && p.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        })
}

fn is_date(v: &Value) -> bool {
    matches!(v, Value::Datetime(d) if d.date.is_some() && d.time.is_none() && d.offset.is_none())
}

fn date_string(t: &Table, k: &str, what: &str) -> R<String> {
    match t.get(k) {
        Some(v @ Value::Datetime(d)) if is_date(v) => Ok(d.to_string()),
        _ => Err(format!("{what} must be a date")),
    }
}

fn port_number(n: i64) -> Option<u16> {
    u16::try_from(n).ok().filter(|p| *p >= 1)
}

// ---------- fixed regexes ----------

const SEED_SHAPE: &str = "12 or more seed-phrase-like words";

enum Shape<T> {
    Regex(T),
    Shared(fn(&[u8]) -> bool),
}

/// Regexes the loader itself uses, compiled once. A failure to compile one is
/// reported as an error, never a panic.
struct Fixed {
    inline_flags: Regex,
    host_like: Regex,
    forty_hex: Regex,
    ipv6_candidate: Regex,
    shapes: Vec<(&'static str, Shape<Regex>)>,
}

static FIXED: LazyLock<Result<Fixed, String>> = LazyLock::new(|| {
    build_fixed().map_err(|e| format!("internal error: a built-in pattern does not compile: {e}"))
});

fn fixed() -> R<&'static Fixed> {
    FIXED.as_ref().map_err(Clone::clone)
}

/// The loader's own regexes that are not secret shapes.
const INLINE_FLAGS: &str = r"\(\?[a-zA-Z-]+[:)]";
const HOST_LIKE: &str = r"\b[A-Za-z0-9][A-Za-z0-9-]*(?:\.[A-Za-z0-9-]+)+\b";
const FORTY_HEX: &str = r"\b[0-9a-fA-F]{40}\b";
const IPV6_CANDIDATE: &str = r"(?:[0-9A-Fa-f:]*:[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|[0-9A-Fa-f:]{2,})";
const PASTED_TOKEN_SHAPE: &str = "pasted token (base64 macaroon, API key, GitHub token, AWS access key, GitLab, Slack or Google key, WIF or mini private key, named secret, age key or Telegram bot token)";

/// The secret shapes: a regex, or a scan shared with the compile-time guard.
///
/// Every built-in pattern is listed in [`builtin_patterns`]. Test builds unify extra regex features from
/// dev-dependencies, so a pattern that needs them would pass here and fail in a normal
/// build; keep built-ins inside std + unicode-perl: no inline flags, no `\p{..}` classes.
const SHAPES: [(&str, Shape<&str>); 10] = [
    (
        "extended key (xpub/xprv family)",
        Shape::Regex(r"[xyztuvXYZTUV](?:pub|prv)[1-9A-HJ-NP-Za-km-z]{20,}"),
    ),
    ("nsec", Shape::Shared(has_nsec)),
    (SEED_SHAPE, Shape::Shared(has_seed_run)),
    (
        "long hex (macaroon, key or hash)",
        Shape::Shared(has_long_hex),
    ),
    (PASTED_TOKEN_SHAPE, Shape::Shared(has_token)),
    ("onion address", Shape::Regex(r"\.[Oo][Nn][Ii][Oo][Nn]\b")),
    ("private key block", Shape::Shared(has_key_block)),
    (
        "Lightning invoice",
        Shape::Regex(
            r"\b[Ll][Nn](?:[Bb][Cc][Rr][Tt]|[Bb][Cc]|[Tt][Bb][Ss]|[Tt][Bb]|[Ss][Bb])[0-9]",
        ),
    ),
    (
        "Cashu token",
        Shape::Regex(r"\bcashu[AB][A-Za-z0-9_-]{10,}"),
    ),
    // A rune or other high-entropy token: only when it mixes cases and digits.
    ("high-entropy token", Shape::Regex(r"[A-Za-z0-9+=_-]{40,}")),
];

/// Every regex the loader builds for itself, as text.
#[cfg(test)]
fn builtin_patterns() -> Vec<&'static str> {
    let mut all = vec![INLINE_FLAGS, HOST_LIKE, FORTY_HEX, IPV6_CANDIDATE];
    for (_, shape) in &SHAPES {
        if let Shape::Regex(pattern) = shape {
            all.push(pattern);
        }
    }
    all
}

fn build_fixed() -> Result<Fixed, regex::Error> {
    let mut compiled = Vec::new();
    for (name, shape) in SHAPES {
        let shape = match shape {
            Shape::Regex(pattern) => Shape::Regex(Regex::new(pattern)?),
            Shape::Shared(scan) => Shape::Shared(scan),
        };
        compiled.push((name, shape));
    }
    Ok(Fixed {
        inline_flags: Regex::new(INLINE_FLAGS)?,
        host_like: Regex::new(HOST_LIKE)?,
        forty_hex: Regex::new(FORTY_HEX)?,
        ipv6_candidate: Regex::new(IPV6_CANDIDATE)?,
        shapes: compiled,
    })
}

/// A catalog regex that runs on untrusted text. It must start with `^` and end
/// with an unescaped `$`, be at most 200 characters, and carry no inline flags
/// (`(?m)`, `(?s)`, `(?x)` and so on). It is compiled as `\A(?:pattern)\z`, so
/// an alternation inside it can never match part of a reply, and with a size limit.
fn untrusted_regex(pattern: &str) -> R<Regex> {
    if pattern.len() < 2 || !pattern.starts_with('^') || !pattern.ends_with('$') {
        return Err("pattern must be anchored (^...$)".into());
    }
    let slashes = pattern
        .strip_suffix('$')
        .unwrap_or(pattern)
        .chars()
        .rev()
        .take_while(|c| *c == '\\')
        .count();
    if slashes % 2 == 1 {
        return Err("pattern ends in an escaped $, not an anchor".into());
    }
    if pattern.len() > MAX_PATTERN {
        return Err(format!("pattern is longer than {MAX_PATTERN} characters"));
    }
    if fixed()?.inline_flags.is_match(pattern) {
        return Err("pattern must not use inline flags".into());
    }
    // The bare pattern must compile on its own first: a stray `)` would otherwise
    // close the wrapper below and let the rest of the pattern run unanchored.
    RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|_| "pattern does not compile on its own within the size limit".to_string())?;
    let wrapped = format!(r"\A(?:{pattern})\z");
    // Unicode off where the pattern allows it, so `\d` and `\w` are ASCII. A pattern
    // that cannot compile that way (it could match bytes that are not UTF-8) uses
    // Unicode mode; every reply is ASCII-only either way (see `Pattern`).
    if let Ok(re) = RegexBuilder::new(&wrapped)
        .size_limit(REGEX_SIZE_LIMIT)
        .unicode(false)
        .build()
    {
        return Ok(re);
    }
    RegexBuilder::new(&wrapped)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|_| "pattern does not compile within the size limit".to_string())
}

// ---------- URLs ----------

fn internal_host(host: &str) -> bool {
    [
        "internal",
        "local",
        "lan",
        "localhost",
        "home.arpa",
        "test",
        // Names that resolve to a loopback or private address by design.
        "localtest.me",
        "lvh.me",
        "nip.io",
        "sslip.io",
        "xip.io",
    ]
    .iter()
    .any(|base| on_host(host, base))
        || host.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// The path of an https URL: empty, `/` alone (a site root), or `("/" segment)+` with one optional
/// trailing `/`. A segment is `[A-Za-z0-9._~-]+`, never `.` or `..`, and never
/// empty, so no backslash, `:`, `;`, `@`, `+`, `//` and the like.
fn url_path_ok(path: &str) -> bool {
    if path.is_empty() || path == "/" {
        return true;
    }
    let body = path.strip_suffix('/').unwrap_or(path);
    let Some(inner) = body.strip_prefix('/') else {
        return false;
    };
    inner.split('/').all(|s| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'))
    })
}

/// Splits an https URL into (host, path). Refuses anything else, and internal names.
/// The one URL grammar: the host rules of [`https_split`] and the path rule of
/// [`url_path_ok`].
fn https_parts(url: &str) -> R<(&str, &str)> {
    let (host, path) = https_split(url)?;
    if !url_path_ok(path) {
        return Err("URL path must be /-separated segments of [A-Za-z0-9._~-]".into());
    }
    Ok((host, path))
}

/// The host rules of the URL grammar, with the path left as written (a repo URL
/// has its own, stricter path rule in `check_repo_url`).
fn https_split(url: &str) -> R<(&str, &str)> {
    // No error below quotes the URL: it may carry user info or a token.
    let rest = url.strip_prefix("https://").ok_or("URL must be https")?;
    if !url.is_ascii() {
        return Err("URL must be ASCII".into());
    }
    if rest.contains(['?', '#', '@', ' ']) || url.chars().any(char::is_control) {
        return Err("URL must have no credentials, query, fragment or spaces".into());
    }
    // No percent-encoding at all: `%2e%2e` would hide a `..` from the path checks.
    if rest.contains('%') {
        return Err("URL must not use % encoding".into());
    }
    let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let host_ok = !host.is_empty()
        && host.contains('.')
        && host
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-');
    if !host_ok {
        return Err("URL host must be a lower-case name, no port".into());
    }
    // A trailing dot (`example.com.`) or an empty label (`a..b`) is a different
    // spelling of the same name; refuse it before any host rule looks at it.
    if host.split('.').any(str::is_empty) {
        return Err("URL host must not end in a dot or have an empty label".into());
    }
    if internal_host(host) {
        return Err("URL names an internal host or an IP address".into());
    }
    // Hex and octal spellings of an address (`0x7f.1`), a last label that starts
    // with a digit (`127.1`, `1.2.3.4a`), and punycode labels (look-alike names).
    let last = host.rsplit('.').next().unwrap_or("");
    if host
        .split('.')
        .any(|l| l.starts_with("0x") || l.starts_with("xn--"))
        || last.starts_with(|c: char| c.is_ascii_digit())
    {
        return Err(
            "URL host must not use 0x labels, a digit-led last label or punycode (xn--) labels"
                .into(),
        );
    }
    Ok((host, path))
}

/// Is `url` equal to `base` or below it (a whole path segment, not a prefix of a name)?
fn under(url: &str, base: &str) -> bool {
    let base = base.trim_end_matches('/');
    url == base || url.strip_prefix(base).is_some_and(|r| r.starts_with('/'))
}

/// A repo URL is `https://host/owner/repo`, nothing more.
fn check_repo_url(url: &str) -> R<()> {
    // The host rules only: the owner/repo shape below is stricter than the path grammar.
    let (_, path) = https_split(url)?;
    let name_ok = |s: &str, max: usize| {
        (1..=max).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    };
    let segs: Vec<&str> = path.strip_prefix('/').unwrap_or("").split('/').collect();
    match segs.as_slice() {
        [owner, repo]
            if !path.ends_with('/')
                && name_ok(owner, 39)
                && owner.starts_with(|c: char| c.is_ascii_alphanumeric())
                && name_ok(repo, 100)
                && *repo != "."
                && *repo != ".." =>
        {
            Ok(())
        }
        _ => Err("repo URL must be https://host/owner/repo with forge-style names".into()),
    }
}

/// Is `host` the name `base` or a subdomain of it?
fn on_host(host: &str, base: &str) -> bool {
    host == base || host.ends_with(&format!(".{base}"))
}

/// A website may not sit on a shared host: a code or hosting site that carries
/// many projects (github.com and its subdomains, gist, raw content, gitlab.com,
/// bitbucket.org, readthedocs.io) is refused outright; codeberg.org only when it
/// is exactly the repo; a shared pages host only as the project's own subdomain
/// of the upstream owner.
fn check_website(repo: &str, site: &str) -> R<()> {
    let (host, _) = https_parts(site)?;
    if SHARED_SITE_HOSTS.iter().any(|h| on_host(host, h)) {
        return Err("website must not be on a shared code host (or docs host)".into());
    }
    if CODE_HOSTS.iter().any(|h| on_host(host, h)) && site.trim_end_matches('/') != repo {
        return Err("website on a shared code host must be exactly upstream.repo".into());
    }
    let owner = repo
        .strip_prefix("https://")
        .and_then(|r| r.split('/').nth(1))
        .unwrap_or("")
        .to_ascii_lowercase();
    for suffix in PAGES_SUFFIXES {
        let own = format!("{owner}.{suffix}");
        if on_host(host, suffix) && host != own {
            return Err(
                "website on a shared pages host must be the upstream owner's own subdomain".into(),
            );
        }
    }
    Ok(())
}

/// One path segment of `[A-Za-z0-9._-]`, not `.`.
fn trust_segment(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// `<ref>`: one segment of `[A-Za-z0-9._-]{1,64}`, shaped like a branch or tag
/// name accepted by Git for one component. No `..`, no `refs`, `pull` or `HEAD` (any case: pull-request and
/// fork-reachable refs), and not all hex of 4 or more characters (an abbreviated
/// commit, which GitHub also serves from any fork).
fn trust_ref(s: &str) -> bool {
    let all_hex = s.len() >= 4 && s.bytes().all(|b| b.is_ascii_hexdigit());
    s.len() <= 64
        && !s.starts_with(['.', '-'])
        && !s.ends_with('.')
        && !s.contains("..")
        && !s.to_ascii_lowercase().ends_with(".lock")
        && !all_hex
        && !["refs", "pull", "head"]
            .iter()
            .any(|bad| s.eq_ignore_ascii_case(bad))
        && trust_segment(s)
}

/// Does `rest` (the URL after the matched repo base: empty, or starting with
/// `/`) have a shape that `field` trusts? An issue, pull request, discussion or
/// wiki page is writable by anyone, so it is never a trust root. Fields that
/// only cite a source have no shape rule.
fn trust_path_ok(field: &str, feed_kind: Option<&str>, rest: &str) -> bool {
    const FEEDS: [&str; 3] = ["/releases.atom", "/tags.atom", "/releases.rss"];
    // `/<prefix>/<ref>/<path>`, with the path one or more segments.
    let at_ref = |prefix: &str, with_path: bool| -> bool {
        let Some(r) = rest.strip_prefix(prefix) else {
            return false;
        };
        let segs: Vec<&str> = r.split('/').collect();
        match segs.as_slice() {
            [r0] => !with_path && trust_ref(r0),
            [r0, tail @ ..] => {
                trust_ref(r0) && !tail.is_empty() && tail.iter().all(|t| trust_segment(t))
            }
            [] => false,
        }
    };
    // A ref with an optional path below it, or a required one.
    let tree = |prefix: &str, path_required: bool| -> bool {
        if path_required {
            at_ref(prefix, true)
        } else {
            at_ref(prefix, false) || at_ref(prefix, true)
        }
    };
    match field {
        "upstream.release_feed" => FEEDS.contains(&rest),
        "advisories.feeds.url" => match feed_kind {
            Some("atom" | "rss") => FEEDS.contains(&rest),
            Some("markdown-repo") => {
                rest.is_empty() || tree("/tree/", false) || tree("/src/branch/", false)
            }
            Some("release-notes") => rest == "/releases",
            _ => false,
        },
        "signing.keys_url" => {
            tree("/tree/", true) || tree("/blob/", true) || tree("/src/branch/", true)
        }
        "upstream.security_policy" => {
            tree("/blob/", true) || tree("/src/branch/", true) || rest == "/security/policy"
        }
        _ => true,
    }
}

/// A feed, policy, key, source or advisory URL must sit under the entry's own
/// repo (same owner and repo), a listed related repo, or a reviewed (entry,
/// field, prefix) exception. `website_ok` also lets the project's website
/// vouch for it, unless the website is on a shared pages host. Keys and
/// advisory feeds never accept the website.
fn check_under_upstream(
    id: &str,
    up: &Upstream,
    field: &str,
    feed_kind: Option<&str>,
    url: &str,
    website_ok: bool,
) -> R<()> {
    https_parts(url).map_err(|e| format!("{field}: {e}"))?;
    // (base, is a repo of the entry): a repo's URLs must also have a fixed shape.
    let mut bases: Vec<(&str, bool)> = vec![(&up.repo, true)];
    bases.extend(up.related_repos.iter().map(|r| (r.as_str(), true)));
    if website_ok
        && let Some(w) = up.website.as_deref()
        && let Ok((wh, _)) = https_parts(w)
        && !PAGES_SUFFIXES.iter().any(|s| on_host(wh, s))
    {
        // On a code host the website is the repo itself: it gets the repo's shape rules.
        let on_forge = https_parts(w).is_ok_and(|(h, _)| FORGE_HOSTS.iter().any(|f| on_host(h, f)));
        bases.push((w, on_forge));
    }
    bases.extend(
        OTHER_URLS
            .iter()
            .filter(|(i, f, _)| *i == id && *f == field)
            .map(|(_, _, p)| (*p, false)),
    );
    let mut under_any = false;
    for (b, is_repo) in &bases {
        if !under(url, b) {
            continue;
        }
        under_any = true;
        let rest = url.get(b.trim_end_matches('/').len()..).unwrap_or("");
        if !is_repo || trust_path_ok(field, feed_kind, rest) {
            return Ok(());
        }
    }
    if under_any {
        Err(format!(
            "{field} must be a release feed, a file or folder at a ref, or the security policy page of the repo, never an issue, pull request, discussion or wiki page"
        ))
    } else if website_ok {
        Err(format!(
            "{field} is not under upstream.repo, related_repos or website"
        ))
    } else {
        Err(format!(
            "{field} is not under upstream.repo or related_repos (the website does not vouch for it)"
        ))
    }
}

/// A `source` is a file in the repo, or an https URL under the entry's own
/// upstream. That the file exists is checked where the repo is on disk
/// (`tests/catalog.rs`); here only its form.
fn check_source(id: &str, up: &Upstream, field: &str, src: &str) -> R<()> {
    if src.starts_with("https://") {
        check_under_upstream(id, up, field, None, src, true)
    } else if is_repo_path(src) {
        Ok(())
    } else {
        Err(format!(
            "{field} must be a file in the repo or a URL under the upstream"
        ))
    }
}

/// A repo-relative path: `/`-separated, each segment non-empty and made only of
/// `[A-Za-z0-9._-]`, never `.` or `..`. A scheme, a colon, a backslash or a leading
/// slash is therefore never a path.
fn is_repo_path(src: &str) -> bool {
    !src.is_empty()
        && src.split('/').all(|seg| {
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

/// An advisory example's `source`: a `.json` file under `advisories/corpus/`.
fn is_advisory_file(src: &str) -> bool {
    src.starts_with("advisories/corpus/")
        && std::path::Path::new(src)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        && !src.contains("..")
}

// ---------- calls, probes and credentials ----------

/// Text in a call, probe or credential never names a place: no scheme, host,
/// user info, `..`, link-local or metadata address, or onion address. Method
/// names may contain dots (`verrpc.Versioner/GetVersion`), so they skip the
/// host-name test and are held to the exact READ_ONLY_CALLS list instead.
fn no_endpoint_text(label: &str, s: &str, host_test: bool) -> R<()> {
    // The text is never quoted back: it may be a URL with a token in it.
    let lower = s.to_ascii_lowercase();
    let bad = lower.contains("://")
        || s.contains('@')
        || s.contains("..")
        || lower.contains(".onion")
        || lower.contains("169.254.")
        || lower.contains("fe80:")
        || lower.contains("metadata")
        || (host_test && fixed()?.host_like.is_match(s));
    if bad {
        return Err(format!(
            "{label} must not name a scheme, host, user info, `..`, link-local or onion address"
        ));
    }
    Ok(())
}

fn call_form(kind: &str) -> &'static str {
    match kind {
        "cli" => "cli",
        "http" | "nip11" => "http",
        "rpc" | "rpc-challenge" => "rpc",
        "grpc" => "grpc",
        _ => "other",
    }
}

fn all_chars(s: &str, ok: impl Fn(char) -> bool) -> bool {
    s.chars().all(ok)
}

/// Checks the structured call keys (`argv`, `run_as`, `method`, `path`, `accept`)
/// present in `t` for a call of this form, builds the call, and checks that it
/// is in READ_ONLY_CALLS. Never a shell string. `None` for a source with no call.
/// A `probe` never posts.
fn parse_call(
    t: &Table,
    form: &str,
    ctx: &str,
    binaries: &[String],
    probe: bool,
) -> R<Option<Call>> {
    let has = |k: &str| t.contains_key(k);
    let allowed: &[&str] = match form {
        "cli" => &["argv", "run_as"],
        "http" => &["method", "path", "accept"],
        "rpc" | "grpc" => &["method"],
        _ => &[],
    };
    for k in ["argv", "run_as", "method", "path", "accept"] {
        if has(k) && !allowed.contains(&k) {
            return Err(format!("{ctx}.{k} is not allowed for a {form} call"));
        }
    }
    let call = match form {
        "cli" => {
            let argv = strings(t, "argv", ctx)?;
            let Some(first) = argv.first() else {
                return Err(format!("{ctx}.argv must not be empty"));
            };
            if first.contains('/') {
                return Err(format!("{ctx}.argv[0] must be a bare program name"));
            }
            if NEVER_RUN.contains(&first.as_str()) {
                return Err(format!(
                    "{ctx}.argv[0] must never run a shell or interpreter"
                ));
            }
            if !binaries.contains(first) {
                return Err(format!("{ctx}.argv[0] is not in recognize.binaries"));
            }
            for (i, a) in argv.iter().enumerate() {
                let bad = a.is_empty()
                    || a.chars().any(|c| {
                        c.is_whitespace() || c.is_control() || ";|&$`<>(){}*?~\\\"'!#".contains(c)
                    });
                if bad {
                    return Err(format!("{ctx}.argv[{i}] must be a plain word, never shell"));
                }
                no_endpoint_text(&format!("{ctx}.argv"), a, true)?;
            }
            Some(Call(CallKind::Cli {
                argv,
                run_as: RunAs::from_key(t, "run_as", ctx)?,
            }))
        }
        "http" => {
            let method = HttpMethod::from_key(t, "method", ctx)?;
            if probe && method == HttpMethod::Post {
                return Err(format!("{ctx}.method must be GET: a probe never posts"));
            }
            let path = string(t, "path", ctx)?;
            let path_ok = path.starts_with('/')
                && all_chars(path, |c| {
                    c.is_ascii_alphanumeric() || matches!(c, '_' | '~' | '/' | '-')
                });
            if !path_ok || path.contains("//") {
                return Err(format!("{ctx}.path must be a local path like /v1/info"));
            }
            let accept = if has("accept") {
                let a = string(t, "accept", ctx)?;
                let mime_ok = a.split_once('/').is_some_and(|(l, r)| {
                    !l.is_empty()
                        && all_chars(l, |c| c.is_ascii_lowercase())
                        && !r.is_empty()
                        && all_chars(r, |c| {
                            c.is_ascii_lowercase() || c.is_ascii_digit() || c == '+' || c == '-'
                        })
                });
                if !mime_ok {
                    return Err(format!("{ctx}.accept must be a media type"));
                }
                Some(a.to_string())
            } else {
                None
            };
            Some(Call(CallKind::Http {
                method,
                path: path.to_string(),
                accept,
            }))
        }
        "rpc" | "grpc" => {
            let m = string(t, "method", ctx)?;
            let name_ok = (1..=80).contains(&m.len())
                && all_chars(m, |c| {
                    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/')
                });
            if !name_ok {
                return Err(format!("{ctx}.method must be a method name"));
            }
            no_endpoint_text(&format!("{ctx}.method"), m, false)?;
            let method = m.to_string();
            Some(Call(if form == "rpc" {
                CallKind::Rpc { method }
            } else {
                CallKind::Grpc { method }
            }))
        }
        _ => None,
    };
    if let Some(c) = &call {
        let (f, d) = c.descriptor();
        if !READ_ONLY_CALLS.iter().any(|(rf, rd)| *rf == f && *rd == d) {
            if matches!(
                c.kind(),
                CallKind::Http {
                    method: HttpMethod::Post,
                    ..
                }
            ) {
                return Err(format!(
                    "{ctx}.method POST is only for a call READ_ONLY_CALLS lists with it; every other http call is a GET"
                ));
            }
            return Err(format!("{ctx}: the {f} call is not in READ_ONLY_CALLS"));
        }
    }
    Ok(call)
}

/// The reply field a call reads: a plain dotted name.
fn check_field(t: &Table, ctx: &str) -> R<String> {
    let f = line(t, "field", ctx)?;
    let ok = (1..=64).contains(&f.len())
        && all_chars(f, |c| c.is_ascii_alphanumeric() || c == '_' || c == '.');
    if !ok || f.contains("..") {
        return Err(format!(
            "{ctx}.field must match [A-Za-z0-9_.]{{1,64}} with no `..`"
        ));
    }
    Ok(f.to_string())
}

// ---------- secret shapes ----------

/// Does `v` hold a dotted-decimal address (four groups of one to three digits) outside the three
/// documentation ranges? A candidate can start at any ASCII digit except after another digit
/// or after a dot preceded by one to three ASCII digits with no ASCII alphanumeric immediately
/// before them. The four groups are parsed whole, without running into another digit, and the
/// documentation ranges apply to that whole parse. Tails already covered by a documentation
/// IPv6 parse are part of that literal.
fn has_public_ipv4(v: &[u8], documentation_tails: &[std::ops::Range<usize>]) -> bool {
    let digits_at = |i: usize| {
        v.get(i..).map_or(0, |r| {
            r.iter().take(3).take_while(|c| c.is_ascii_digit()).count()
        })
    };
    for (i, c) in v.iter().enumerate() {
        let previous = i.checked_sub(1).and_then(|p| v.get(p));
        let preceded_by_numeric_label = if previous == Some(&b'.') {
            let dot = i - 1;
            let mut start = dot;
            while start > 0 && v.get(start - 1).is_some_and(u8::is_ascii_digit) {
                start -= 1;
            }
            (1..=3).contains(&(dot - start))
                && (start == 0 || !v.get(start - 1).is_some_and(u8::is_ascii_alphanumeric))
        } else {
            false
        };
        let starts = c.is_ascii_digit()
            && !previous.is_some_and(u8::is_ascii_digit)
            && !preceded_by_numeric_label;
        if starts {
            let mut pos = i;
            let mut groups = 0;
            while groups < 4 {
                let n = digits_at(pos);
                if n == 0 {
                    break;
                }
                pos += n;
                groups += 1;
                if groups < 4 {
                    if v.get(pos) == Some(&b'.') {
                        pos += 1;
                    } else {
                        break;
                    }
                }
            }
            if groups == 4 && !v.get(pos).is_some_and(u8::is_ascii_digit) {
                let text = v.get(i..pos).unwrap_or(&[]);
                let tail = documentation_tails.partition_point(|tail| tail.end < pos);
                if !documentation_tails
                    .get(tail)
                    .is_some_and(|tail| tail.start <= i)
                    && !["192.0.2.", "198.51.100.", "203.0.113."]
                        .iter()
                        .any(|p| text.starts_with(p.as_bytes()))
                {
                    return true;
                }
            }
        }
    }
    false
}

/// The longest address text tried from one start: a full IPv6 literal of hex digits and colons
/// is at most 39 bytes, or 45 with an embedded IPv4 address.
const MAX_IPV6_FROM_START: usize = 45;

enum Ipv6Candidate {
    Public,
    Documentation,
    Other,
}

/// Try every IPv6 parse with at least two colons, starting at the beginning of the candidate
/// or just after a colon. Try the end, each colon, and the hex-only prefix before a dot
/// within [`MAX_IPV6_FROM_START`] bytes of the start. A parse outside `2001:db8::/32` is
/// a finding unless a documentation parse starts at or before it and ends at or after it.
fn scan_ipv6_candidate(candidate: &str) -> Ipv6Candidate {
    let b = candidate.as_bytes();
    let first_dot = candidate.find('.');
    let mut covered_until = None;
    for start in 0..b.len() {
        if start != 0 && b.get(start - 1) != Some(&b':') {
            continue;
        }
        let limit = b.len().min(start + MAX_IPV6_FROM_START);
        let mut longest_public_end = None;
        for end in (start + 1..=limit)
            .filter(|&j| j == b.len() || b.get(j) == Some(&b':') || first_dot == Some(j))
        {
            let Some(part) = candidate.get(start..end) else {
                continue;
            };
            if part.matches(':').count() >= 2
                && let Ok(address) = part.parse::<Ipv6Addr>()
            {
                let segments = address.segments();
                if segments[0] == 0x2001 && segments[1] == 0x0db8 {
                    covered_until = covered_until.max(Some(end));
                } else {
                    longest_public_end = Some(end);
                }
            }
        }
        if longest_public_end > covered_until {
            return Ipv6Candidate::Public;
        }
    }
    if covered_until == Some(b.len()) {
        Ipv6Candidate::Documentation
    } else {
        Ipv6Candidate::Other
    }
}

/// Deepest TOML nesting the loader will walk. Entries are flat; anything deeper is refused.
const MAX_DEPTH: usize = 32;

fn collect_strings(path: &str, v: &Value, depth: usize, out: &mut Vec<(String, String)>) -> R<()> {
    if depth > MAX_DEPTH {
        return Err(format!("{path} is nested deeper than {MAX_DEPTH} levels"));
    }
    match v {
        Value::String(s) => out.push((path.to_string(), s.clone())),
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                collect_strings(&format!("{path}[{i}]"), x, depth + 1, out)?;
            }
        }
        Value::Table(t) => {
            for (k, x) in t {
                let label = key_label(k);
                let next = if path.is_empty() {
                    label
                } else {
                    format!("{path}.{label}")
                };
                // A key is text too (a quoted key can hold anything).
                out.push((format!("{next} (key)"), k.clone()));
                collect_strings(&next, x, depth + 1, out)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Paths are built only from plain key names (anything else shows as `<key>`),
/// so no quoted key can imitate this path and borrow the exemption.
fn is_fingerprint_path(path: &str) -> bool {
    path.starts_with("signing.keys[") && path.ends_with("].fingerprint")
}

fn address_hit(fx: &Fixed, s: &str) -> Option<&'static str> {
    let mut documentation_tails = Vec::new();
    for candidate in fx.ipv6_candidate.find_iter(s) {
        match scan_ipv6_candidate(candidate.as_str()) {
            Ipv6Candidate::Public => return Some("IPv6 address"),
            Ipv6Candidate::Documentation if candidate.as_str().contains('.') => {
                if let Some((_, tail)) = candidate.as_str().rsplit_once(':') {
                    documentation_tails.push(candidate.end() - tail.len()..candidate.end());
                }
            }
            _ => {}
        }
    }
    has_public_ipv4(s.as_bytes(), &documentation_tails).then_some("IPv4 address")
}

/// The first secret shape in `s`, by name. The 40-hex shape is left to the caller.
/// `include_shared` skips only shared functions that [`credential_line`] already runs
/// on the same raw text. Both modes check addresses with [`address_hit`].
fn shape_hit(fx: &Fixed, s: &str, include_shared: bool) -> Option<&'static str> {
    for (name, shape) in &fx.shapes {
        let re = match shape {
            Shape::Regex(re) => re,
            Shape::Shared(scan) => {
                if include_shared && scan(s.as_bytes()) {
                    return Some(name);
                }
                continue;
            }
        };
        for m in re.find_iter(s) {
            let flagged = match *name {
                // Same rule as the compile-time scan (T13).
                "high-entropy token" => {
                    let t = m.as_str();
                    t.bytes().any(|b| b.is_ascii_uppercase())
                        && t.bytes().any(|b| b.is_ascii_lowercase())
                        && t.bytes().any(|b| b.is_ascii_digit())
                }
                _ => true,
            };
            if flagged {
                return Some(name);
            }
        }
    }
    address_hit(fx, s)
}

fn no_secret_shapes(t: &Table) -> R<()> {
    let fx = fixed()?;
    let mut all = Vec::new();
    for (k, v) in t {
        // A top-level key is text too (a quoted key can hold anything).
        all.push((format!("{} (key)", key_label(k)), k.clone()));
        collect_strings(&key_label(k), v, 0, &mut all)?;
    }
    for (path, s) in all {
        // The byte layer sees a control byte only as written; an escape (`\e`) is decoded here.
        if s.bytes()
            .any(|b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r'))
        {
            return Err(format!("{path} has a secret shape: control byte"));
        }
        if let Some(name) = shape_hit(fx, &s, true) {
            return Err(format!("{path} has a secret shape: {name}"));
        }
        if fx.forty_hex.is_match(&s) && !is_fingerprint_path(&path) {
            return Err(format!(
                "{path} has a secret shape: 40-hex outside signing.keys.fingerprint"
            ));
        }
    }
    Ok(())
}

/// The same scan over the raw source text, line by line, comments included: a
/// comment is never parsed into a value, but `include_str!` ships it. Every raw line
/// gets the same address check as decoded text. The per-line scan skips only shared
/// functions that [`credential_line`] runs over the same raw text. The error names the
/// line number only. Splits across keys, values and comments, and escapes, are
/// [`stream_secret_shapes`]'s job.
fn raw_secret_shapes(text: &str) -> R<()> {
    let fx = fixed()?;
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        if shape_hit(fx, line, false).is_some() {
            return Err(format!("line {n} has a secret shape"));
        }
    }
    let n = credential_line(text);
    if n != 0 {
        return Err(format!("line {n} has a secret shape"));
    }
    Ok(())
}

/// What a span in the source is, for the decoded stream.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Span {
    /// A key or table-header name: replaced by its decoded text.
    Key,
    /// A string value: replaced by its decoded text.
    Text,
    /// A number, boolean or date: kept as written in the stream, dropped from the comments view.
    Scalar,
}

/// One span of the source and what the stream shows in its place.
struct Edit {
    range: std::ops::Range<usize>,
    decoded: String,
    kind: Span,
    /// The decoded value of `signing.keys.fingerprint` (exempt from the 40-hex check only).
    fingerprint: bool,
}

fn collect_edits(
    table: &toml::de::DeTable<'_>,
    path: &str,
    depth: usize,
    text: &str,
    out: &mut Vec<Edit>,
) -> R<()> {
    for (k, v) in table.iter() {
        let label = key_label(k.get_ref());
        let next = if path.is_empty() {
            label
        } else {
            format!("{path}.{label}")
        };
        out.push(Edit {
            range: k.span(),
            decoded: k.get_ref().to_string(),
            kind: Span::Key,
            fingerprint: false,
        });
        collect_value(v, &next, depth + 1, text, out)?;
    }
    Ok(())
}

fn collect_value(
    v: &toml::Spanned<toml::de::DeValue<'_>>,
    path: &str,
    depth: usize,
    text: &str,
    out: &mut Vec<Edit>,
) -> R<()> {
    if depth > MAX_DEPTH {
        return Err(format!("{path} is nested deeper than {MAX_DEPTH} levels"));
    }
    match v.get_ref() {
        toml::de::DeValue::String(s) => out.push(Edit {
            range: v.span(),
            decoded: s.to_string(),
            kind: Span::Text,
            fingerprint: is_fingerprint_path(path),
        }),
        toml::de::DeValue::Array(a) => {
            for (i, item) in a.iter().enumerate() {
                collect_value(item, &format!("{path}[{i}]"), depth + 1, text, out)?;
            }
        }
        toml::de::DeValue::Table(t) => {
            // A repeated `[[header]]` keeps no key spans of its own, so a quoted name in it is
            // never decoded: an escape there is refused rather than read.
            let header = text.get(v.span()).unwrap_or("");
            if header.starts_with('[') && header.contains('\\') {
                return Err(format!(
                    "{path} has a secret shape: an escape in a table header"
                ));
            }
            collect_edits(t, path, depth, text, out)?;
        }
        _ => out.push(Edit {
            range: v.span(),
            decoded: String::new(),
            kind: Span::Scalar,
            fingerprint: false,
        }),
    }
    Ok(())
}

/// The two texts the stream scan reads, built from the `toml` crate's spans (nothing lexes TOML
/// by hand): the *stream* is the source in byte order with every key, table-header name and
/// string value replaced by its decoded text, with string boundaries kept for named assignments.
/// Comments, punctuation, whitespace, numbers and booleans are kept as written. The *comments
/// view* is the same with every key and value dropped,
/// so what is left is the comments and the punctuation between them.
struct Views {
    stream: Vec<u8>,
    comments: Vec<u8>,
    /// The words view of `stream` (see [`stream_secret_shapes`]).
    words: Vec<u8>,
    /// Where the fingerprint values sit in `stream`.
    fingerprints: Vec<std::ops::Range<usize>>,
}

fn document_views(text: &str) -> R<Views> {
    let Ok(doc) = toml::de::DeTable::parse(text) else {
        return Err("not valid TOML".to_string());
    };
    let mut edits = Vec::new();
    collect_edits(doc.get_ref(), "", 0, text, &mut edits)?;
    edits.sort_by_key(|e| e.range.start);
    let src = text.as_bytes();
    let mut v = Views {
        stream: Vec::with_capacity(src.len()),
        comments: Vec::with_capacity(src.len()),
        words: Vec::with_capacity(src.len()),
        fingerprints: Vec::new(),
    };
    let mut at = 0;
    let mut in_comment = false;
    for e in &edits {
        let (Some(gap), Some(own)) = (src.get(at..e.range.start), src.get(e.range.clone())) else {
            return Err("internal error: a span does not fit the document".to_string());
        };
        v.stream.extend_from_slice(gap);
        v.comments.extend_from_slice(gap);
        structure_words(&mut v.words, gap, &mut in_comment);
        if e.kind == Span::Text {
            v.stream.push(b'"');
        }
        let from = v.stream.len();
        let shown = if e.kind == Span::Scalar {
            own
        } else {
            e.decoded.as_bytes()
        };
        if e.kind == Span::Text {
            for &byte in shown {
                if matches!(byte, b'"' | b'\\') {
                    v.stream.push(b'\\');
                }
                v.stream.push(byte);
            }
        } else {
            v.stream.extend_from_slice(shown);
        }
        v.words.extend_from_slice(shown);
        if e.fingerprint {
            v.fingerprints.push(from..v.stream.len());
        }
        if e.kind == Span::Text {
            v.stream.push(b'"');
        }
        at = e.range.end;
    }
    let tail = src.get(at..).unwrap_or_default();
    v.stream.extend_from_slice(tail);
    v.comments.extend_from_slice(tail);
    structure_words(&mut v.words, tail, &mut in_comment);
    Ok(v)
}

/// Appends `bytes` with every non-letter byte as a separator.
fn letters_only(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend(
        bytes
            .iter()
            .map(|b| if b.is_ascii_alphabetic() { *b } else { b' ' }),
    );
}

/// Appends the bytes between keys and values (punctuation, line breaks, comments) to the words
/// view. A comment's words are kept and a line break ends a comment as a separator, so
/// neighbouring comment lines read as one text. A line break outside a comment is a hard
/// break (a `.` token ends any run): the key names, booleans and URLs of one line
/// would otherwise add up to twelve words with the next line's, in every catalog file.
fn structure_words(out: &mut Vec<u8>, gap: &[u8], in_comment: &mut bool) {
    for b in gap {
        out.push(match *b {
            b'\n' if !*in_comment => b'.',
            b'\n' => {
                *in_comment = false;
                b' '
            }
            b'#' => {
                *in_comment = true;
                b' '
            }
            c if c.is_ascii_alphabetic() => c,
            _ => b' ',
        });
    }
}

/// `bytes` with everything but `[A-Za-z0-9]` removed. Each range of `masked` becomes one `z`
/// (not a hex digit), so a value left out of one check still breaks a run.
fn joined(bytes: &[u8], masked: &[std::ops::Range<usize>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for (i, b) in bytes.iter().enumerate() {
        if let Some(r) = masked.iter().find(|r| r.contains(&i)) {
            if r.start == i {
                out.push(b'z');
            }
        } else if b.is_ascii_alphanumeric() {
            out.push(*b);
        }
    }
    out
}

/// The one scan over the decoded document stream: the shared scan functions, run over the
/// stream (and again over the comments alone) in two views.
///
/// - The *joined* view removes every byte that is not `[A-Za-z0-9]`, so a secret cut by a key,
///   a quote, a `#`, a line break or an escape is one run: key, token and invoice prefixes,
///   64 hex digits, and 40 hex digits outside `signing.keys.fingerprint`. This view drops dots
///   and colons, so addresses are checked on the raw lines and decoded keys and values instead.
/// - The *words* view is rule S (the shared seed scan) over the decoded stream: a key, a value
///   or a comment is read as decoded text, and the bytes between them (`=`, brackets, commas,
///   quotes) are separators, so a seed cut by a key, a quote, an escape or a comment is one
///   run. Inside a decoded key or value, rule S's own tokens stay (`a-b`, `a.b` and `a/b` are
///   one token and end a run, so a URL is no run of words). A line break outside a comment ends
///   a run: the key names, booleans and values of one line would otherwise add up to twelve
///   words with the next line's, in every catalog file; a seed spread over two separate lines
///   is the documented blind spot of two separate values. On the comments alone (keys and values
///   dropped) every non-letter byte is a separator.
/// - The decoded stream also keeps the assignment punctuation for the named-secret check.
///
/// False refusals are accepted. The error names a rule, never the text.
///
/// Out of scope (honest pastes only): a phrase split between an escaped value and the next comment
/// line, an escape in a repeated dotted-key prefix, and a token or macaroon split across two
/// comments are not caught; each needs a deliberate obfuscation of one's own secret.
fn stream_secret_shapes(text: &str) -> R<()> {
    let views = document_views(text)?;
    if named_secret_end(&views.stream, true).is_some() {
        return Err(format!(
            "the document has a secret shape: {PASTED_TOKEN_SHAPE}"
        ));
    }
    let mut comment_words = Vec::with_capacity(views.comments.len());
    letters_only(&mut comment_words, &views.comments);
    for (bytes, masked, words) in [
        (&views.stream, views.fingerprints.as_slice(), &views.words),
        (&views.comments, &[][..], &comment_words),
    ] {
        let all = joined(bytes, &[]);
        if joined_hex_run(&all, 64) {
            return Err(
                "the document has a secret shape: long hex across keys, values and comments"
                    .to_string(),
            );
        }
        if joined_prefix(&all) {
            return Err("the document has a secret shape: a key, token or invoice across keys, values and comments"
                .to_string());
        }
        if joined_hex_run(&joined(bytes, masked), 40) {
            return Err(
                "the document has a secret shape: 40-hex outside signing.keys.fingerprint"
                    .to_string(),
            );
        }
        if has_seed_run(words) {
            return Err(format!(
                "the document has a secret shape: {SEED_SHAPE} across keys, values and comments"
            ));
        }
    }
    Ok(())
}

/// Runs only the secret-shape scan on TOML text: no xpub or xprv, nsec,
/// 12-word seed phrase (also over several lines of a string or of comments),
/// 64-hex or longer string, base64 macaroon, high-entropy token of 40 or more
/// characters mixing cases and digits, onion address, Lightning invoice, Cashu
/// token, GitHub, AWS or `sk-` token, private key block, public IPv4 or IPv6
/// address, or a 40-hex string outside `signing.keys.fingerprint`. [`load`]
/// already runs it.
///
/// # Errors
/// The first value with a secret shape, or text that is not TOML.
pub fn scan_secret_shapes(text: &str) -> Result<(), CatalogError> {
    check_size(text).map_err(CatalogError::whole)?;
    scanned(text).map(|_| ()).map_err(CatalogError::whole)
}

// ---------- images ----------

/// The one image-reference grammar (Docker's distribution grammar, narrowed).
///
/// `reference := name [":" tag] ["@" digest]`, at most [`MAX_REPLY`] bytes.
/// `name := [domain "/"] component ("/" component)*`; the first segment is a
/// domain only when there is more than one segment and it holds `.` or `:` or is
/// `localhost`. `domain := label ("." label)* [":" port]` with
/// `label := [A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?` and `port := [0-9]{1,5}`.
/// `component := [a-z0-9]+ (sep [a-z0-9]+)*` with `sep := "." | "_" | "__" | "-"+`
/// (no upper case in a path). `tag := [A-Za-z0-9_][A-Za-z0-9_.-]{0,127}`.
/// `digest := "sha256:" [0-9a-f]{64} | "sha512:" [0-9a-f]{128}`.
fn image_reference_ok(image: &str) -> bool {
    if image.len() > MAX_REPLY {
        return false;
    }
    let (rest, digest) = match image.split_once('@') {
        Some((r, d)) => (r, Some(d)),
        None => (image, None),
    };
    if digest.is_some_and(|d| !image_digest_ok(d)) {
        return false;
    }
    // A `:` after the last `/` starts the tag (`localhost:5000/a` has none).
    let (name, tag) = match rest.rfind(':') {
        Some(p) if rest.get(p..).is_some_and(|t| !t.contains('/')) => {
            (rest.get(..p).unwrap_or(""), rest.get(p + 1..))
        }
        _ => (rest, None),
    };
    if tag.is_some_and(|t| !image_tag_ok(t)) {
        return false;
    }
    let segs: Vec<&str> = name.split('/').collect();
    let (domain, components) = match segs.split_first() {
        Some((first, rest)) if !rest.is_empty() && is_registry_segment(first) => {
            (Some(*first), rest)
        }
        _ => (None, segs.as_slice()),
    };
    domain.is_none_or(image_domain_ok)
        && !components.is_empty()
        && components.iter().all(|c| image_component_ok(c))
}

fn image_digest_ok(d: &str) -> bool {
    let hex = |h: &str, n: usize| {
        h.len() == n
            && h.bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    };
    match d.split_once(':') {
        Some(("sha256", h)) => hex(h, 64),
        Some(("sha512", h)) => hex(h, 128),
        _ => false,
    }
}

fn image_tag_ok(t: &str) -> bool {
    let mut bytes = t.bytes();
    t.len() <= 128
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn image_domain_ok(d: &str) -> bool {
    let (host, port) = match d.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (d, None),
    };
    if port.is_some_and(|p| !(1..=5).contains(&p.len()) || !p.bytes().all(|b| b.is_ascii_digit())) {
        return false;
    }
    host.split('.').all(|l| {
        let b = l.as_bytes();
        !b.is_empty()
            && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
            && b.first().is_some_and(u8::is_ascii_alphanumeric)
            && b.last().is_some_and(u8::is_ascii_alphanumeric)
    })
}

fn image_component_ok(c: &str) -> bool {
    let b = c.as_bytes();
    let alnum = |x: u8| x.is_ascii_lowercase() || x.is_ascii_digit();
    let mut i = 0;
    loop {
        let start = i;
        while b.get(i).is_some_and(|x| alnum(*x)) {
            i += 1;
        }
        if i == start {
            return false;
        }
        if i == b.len() {
            return true;
        }
        match b.get(i) {
            Some(b'.') => i += 1,
            Some(b'_') => {
                i += 1;
                if b.get(i) == Some(&b'_') {
                    i += 1;
                }
            }
            Some(b'-') => {
                while b.get(i) == Some(&b'-') {
                    i += 1;
                }
            }
            _ => return false,
        }
    }
}

/// The one image-name normaliser: lower case, no digest, no tag, `docker.io/`
/// when no registry is given, and `library/` for Docker Hub's single names. A
/// registry may carry a port (`localhost:5000/a/b`). A trailing `*` (a pattern) is kept.
#[must_use]
pub fn normalise_image(image: &str) -> String {
    let (body, star) = match image.strip_suffix('*') {
        Some(b) => (b, "*"),
        None => (image, ""),
    };
    let lower = body.to_ascii_lowercase();
    let no_digest = lower.split('@').next().unwrap_or(&lower);
    let name = match no_digest.rsplit_once(':') {
        Some((n, tag)) if !tag.contains('/') => n,
        _ => no_digest,
    };
    let mut parts: Vec<&str> = name.split('/').collect();
    let first = parts.first().copied().unwrap_or("");
    let has_registry = parts.len() > 1 && is_registry_segment(first);
    if has_registry {
        if (first == "index.docker.io" || first == "registry-1.docker.io")
            && let Some(p) = parts.first_mut()
        {
            *p = "docker.io";
        }
    } else {
        parts.insert(0, "docker.io");
    }
    if parts.first() == Some(&"docker.io") && parts.len() == 2 {
        parts.insert(1, "library");
    }
    format!("{}{star}", parts.join("/"))
}

fn check_image_pattern(img: &str) -> R<()> {
    let body = img.strip_suffix('*').unwrap_or(img);
    let sample = img.ends_with('*').then(|| format!("{body}a"));
    if !body.chars().all(|c| {
        c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '/' | ':' | '-')
    }) {
        return Err(
            "image must be in normalised form docker.io/namespace/repo, no tag or digest, `*` only at the end"
                .into(),
        );
    }
    let tail_has_colon = body
        .split_once('/')
        .is_some_and(|(_, rest)| rest.contains(':'));
    if body.contains('*')
        || img.contains(['@', ' '])
        || tail_has_colon
        || normalise_image(img) != img
        || !image_reference_ok(sample.as_deref().unwrap_or(img))
    {
        return Err(
            "image must be in normalised form docker.io/namespace/repo, no tag or digest, `*` only at the end"
                .into(),
        );
    }
    // A wildcard is the very last character, directly after a whole repo name
    // and one of `-`, `_`, `.` (`docker.io/lightninglabs/lnd-*`): never in the
    // namespace, and never under `library/` (Docker's own images).
    if img.ends_with('*') {
        let segs: Vec<&str> = body.split('/').collect();
        let repo = segs.last().copied().unwrap_or("");
        let named = repo
            .strip_suffix(['-', '_', '.'])
            .is_some_and(|r| r.chars().any(|c| c.is_ascii_alphanumeric()));
        if segs.len() < 3 || segs.iter().any(|s| s.is_empty()) || !named {
            return Err(
                "image wildcard must follow a whole repo name and one of `-`, `_`, `.` in a registry/namespace/repo prefix"
                    .into(),
            );
        }
        if segs.get(1) == Some(&"library") {
            return Err("image wildcard must not sit under library/".into());
        }
    }
    Ok(())
}

/// How many plain versions the sweep generates, at most.
const PLAIN_SWEEP_MAX: usize = 40_000;

/// Plain versions a regex must not read for more than one major: every major 0
/// to 99 as 2-, 3- and 4-part forms with minors and patches 0 to 12 (the
/// 4-part form uses a sample of them to stay small) plus the sampled minors and
/// patches 13, 18, 25, 50, 99, 100 and 123, and, for majors 100 to 999,
/// 2000 to 2099 and a few larger ones (1000, 1024, 4242, 9999, 10000, 65535,
/// 99999, 4294967295), three forms each: `a.0`, `a.1.2` and `a.1.2.3`. A regex
/// that reads these for several majors claims some other product's plain reply,
/// whatever way it is spelled.
fn plain_sweep() -> Vec<String> {
    let mut v = Vec::new();
    let wide: Vec<u32> = (100..=999)
        .chain(2000..=2099)
        .chain([1000, 1024, 4242, 9999, 10000, 65535, 99999, 4_294_967_295])
        .collect();
    for &a in &wide {
        v.push(format!("{a}.0"));
        v.push(format!("{a}.1.2"));
        v.push(format!("{a}.1.2.3"));
    }
    const BIG: [u32; 7] = [13, 18, 25, 50, 99, 100, 123];
    for a in 0..=99u32 {
        for b in 0..=12u32 {
            v.push(format!("{a}.{b}"));
            for c in 0..=12u32 {
                v.push(format!("{a}.{b}.{c}"));
            }
        }
        for b in [0u32, 1, 2, 6, 12] {
            for c in [0u32, 1, 7, 12] {
                for d in [0u32, 1, 5] {
                    v.push(format!("{a}.{b}.{c}.{d}"));
                }
            }
        }
        // Sampled larger minors and patches, so a regex that only reads those is seen too.
        for b in BIG {
            v.push(format!("{a}.{b}"));
            for c in [0u32, 1, 7, 12].into_iter().chain(BIG) {
                v.push(format!("{a}.{b}.{c}"));
            }
        }
        for b in [0u32, 1, 2, 7, 12] {
            for c in BIG {
                v.push(format!("{a}.{b}.{c}"));
            }
        }
    }
    debug_assert!(v.len() <= PLAIN_SWEEP_MAX);
    v
}

// ---------- one entry ----------

/// Is this probe the version call's own request on the wire: the same kind and
/// call (method, path and `accept`, or the same RPC method; the field may
/// differ), carrying the entry's credential exactly when the version call does?
/// Never for a probe that makes no call, and never for a probe sent without the
/// credential (a gate) of a credentialed entry: the credentialed reply never
/// answers a gate.
fn same_request(version: &Version, probe: &Probe) -> bool {
    probe.kind.as_str() == version.source.as_str()
        && probe.call.is_some()
        && probe.call.as_ref() == version.call.call.as_ref()
        && (version.credential == "none" || probe.needs_credential())
}

/// The identity rules: a product proves what it is before any credential is
/// sent to it, on the endpoint of every network source the version is read from
/// (`[version]` and each `[[version.alternatives]]` item, one shared check). A
/// probe with no `port` goes to `version.endpoint_port`. Errors name the rule, and
/// for an alternative its index, only.
fn check_identity_rules(rec: &Recognize, v: &Version) -> R<()> {
    // (the alternative's index, or `None` for `[version]`; source; endpoint; has TLS)
    let sources: Vec<(Option<usize>, Source, Option<u16>, bool)> =
        std::iter::once((None, v.source, v.endpoint_port, v.tls.is_some()))
            .chain(
                v.alternatives
                    .iter()
                    .enumerate()
                    .map(|(i, a)| (Some(i), a.source, a.endpoint_port, a.tls.is_some())),
            )
            .collect();
    let on = move |port: Option<u16>| {
        rec.probes
            .iter()
            .filter(move |p| p.port.or(v.endpoint_port) == port)
    };
    // Rule 3 first: a pin means something only on the endpoint of a version source
    // whose TLS names the pinned certificate, the primary's or an alternative's.
    for p in rec.probes.iter().filter(|p| p.kind == ProbeKind::TlsPin) {
        let port = p.port.or(v.endpoint_port);
        let pinned = sources.iter().any(|&(_, source, endpoint, tls)| {
            source.is_network() && tls && endpoint.is_some() && endpoint == port
        });
        if !pinned {
            return Err(
                "identity rule 3: tls-pin needs version.tls on the version endpoint".into(),
            );
        }
    }
    // Rule 4: the 401 challenge only says "a JSON-RPC server with this realm". It gates
    // an rpc source, never stands alone as the endpoint's identity: a probe that reads
    // the product's own reply sits beside it.
    for p in rec
        .probes
        .iter()
        .filter(|p| p.kind == ProbeKind::RpcChallenge)
    {
        let port = p.port.or(v.endpoint_port);
        let rpc = sources
            .iter()
            .any(|&(_, source, endpoint, _)| source == Source::Rpc && endpoint == port);
        if !rpc || !on(port).any(|q| !q.kind.answered_apart()) {
            return Err(
                "identity rule 4: an rpc-challenge gates only an rpc source, beside a probe that names the product"
                    .into(),
            );
        }
    }
    if v.credential == "none" {
        return Ok(());
    }
    for &(index, source, endpoint, tls) in &sources {
        if !source.is_network() {
            continue;
        }
        let (ctx, prefix) = match index {
            None => ("version".to_string(), String::new()),
            Some(i) => (
                format!("version.alternatives[{i}]"),
                format!("version.alternatives[{i}]: "),
            ),
        };
        // Rule 1: a gate on this endpoint, sent with no credential, in the source's own
        // protocol.
        if !on(endpoint).any(|p| p.kind.gates(source)) {
            return Err(format!(
                "{prefix}identity rule 1: credentialed entry has no credential-free identity probe on its version endpoint"
            ));
        }
        // Rule 2: NIP-11 is an HTTP GET too, and takes no TLS, so a credentialed nip11
        // source is always refused here.
        if matches!(source, Source::Http | Source::Nip11)
            && (!tls || !on(endpoint).any(|p| p.kind == ProbeKind::TlsPin))
        {
            return Err(format!(
                "{prefix}identity rule 2: a credential over http needs a pinned certificate (a tls-pin identity probe and {ctx}.tls)"
            ));
        }
    }
    Ok(())
}

fn parse_entry(t: &Table, stem: &str) -> R<Entry> {
    check_keys(
        t,
        "the entry",
        &[
            "format",
            "id",
            "name",
            "kind",
            "aliases",
            "summary",
            "money",
            "licence",
            "upstream",
            "recognize",
            "version",
            "advisories",
            "signing",
            "review",
        ],
        &["fork_of", "bundles", "platform_map"],
    )?;
    if t.get("format") != Some(&Value::Integer(1)) {
        return Err("format must be 1".into());
    }
    let id = string(t, "id", "entry")?;
    if !is_slug(id) {
        return Err("entry.id must be a slug of at most 40 characters".into());
    }
    if id != stem {
        return Err("entry.id must equal the file name".into());
    }
    let name = line(t, "name", "entry")?.to_string();
    if !name.is_ascii() {
        return Err("entry.name must be ASCII".into());
    }
    if name != name.trim() || name.contains("  ") {
        return Err(
            "entry.name must not start or end with a space or hold two spaces in a row".into(),
        );
    }
    let kind = one_of(t, "kind", "entry", &KINDS)?.to_string();
    let aliases = strings(t, "aliases", "entry")?;
    for a in &aliases {
        if !is_slug(a) {
            return Err("an alias must be a slug".into());
        }
    }
    let summary = line(t, "summary", "entry")?.to_string();
    let money = boolean(t, "money", "entry")?;
    let licence = line(t, "licence", "entry")?.to_string();
    let fork_of = if t.contains_key("fork_of") {
        let f = string(t, "fork_of", "entry")?;
        if !is_slug(f) {
            return Err("fork_of must be a slug".into());
        }
        Some(f.to_string())
    } else {
        None
    };
    let bundles = strings_opt(t, "bundles", "entry")?;
    for (i, b) in bundles.iter().enumerate() {
        if !is_slug(b) {
            return Err(format!("entry.bundles[{i}] must be a slug"));
        }
    }

    // [review] is read first: open `todo` items excuse some gaps below.
    let rv = table(t, "review", "entry")?;
    check_keys(rv, "review", &["last_reviewed", "sources", "todo"], &[])?;
    let todo = strings(rv, "todo", "review")?;
    let has_todo = |prefix: &str| todo.iter().any(|i| i.starts_with(prefix));

    let upstream = parse_upstream(id, t)?;
    let recognize = parse_recognize(id, t, &upstream, &has_todo)?;
    let version = parse_version(id, t, &upstream, &recognize, &has_todo)?;
    check_identity_rules(&recognize, &version)?;
    let mut probes = recognize
        .probes
        .iter()
        .enumerate()
        .filter(|(_, probe)| probe.port.is_none() || probe.port == version.endpoint_port);
    let one_request = probes
        .clone()
        .any(|(_, probe)| same_request(&version, probe));
    // In a one-request entry every other identity probe is the 401 challenge or the
    // pinned handshake: the caller passes their replies apart from the one document.
    if one_request
        && let Some((i, _)) =
            probes.find(|(_, probe)| !same_request(&version, probe) && !probe.kind.answered_apart())
    {
        return Err(format!(
            "recognize.probes[{i}] must use the same request as version.call"
        ));
    }

    let mut platform_map = Vec::new();
    for m in tables(t, "platform_map", "entry")? {
        check_keys(
            m,
            "platform_map",
            &["platform", "app_id", "version_rule"],
            &["note"],
        )?;
        platform_map.push(PlatformMap {
            platform: one_of(m, "platform", "platform_map", &PLATFORMS)?.to_string(),
            app_id: line(m, "app_id", "platform_map")?.to_string(),
            version_rule: one_of(m, "version_rule", "platform_map", &VERSION_RULES)?.to_string(),
            note: opt_line(m, "note", "platform_map")?,
        });
    }

    let advisories = parse_advisories(id, t, &upstream)?;
    let signing = parse_signing(id, t, &upstream, &has_todo)?;

    // rest of [review]
    let last_reviewed = date_string(rv, "last_reviewed", "review.last_reviewed")?;
    let sources = strings(rv, "sources", "review")?;
    if sources.is_empty() {
        return Err("review.sources must cite at least one page".into());
    }
    for s in &sources {
        https_parts(s).map_err(|e| format!("review.sources: {e}"))?;
    }
    for item in &todo {
        if item.is_empty() || !display_text_ok(item) {
            return Err("review.todo items must be one non-empty line".into());
        }
    }

    Ok(Entry {
        id: id.to_string(),
        name,
        kind,
        aliases,
        summary,
        money,
        licence,
        fork_of,
        bundles,
        upstream,
        recognize,
        version,
        one_request,
        platform_map,
        advisories,
        signing,
        review: Review {
            last_reviewed,
            sources,
            todo: todo.clone(),
        },
    })
}

fn parse_upstream(id: &str, t: &Table) -> R<Upstream> {
    let up = table(t, "upstream", "entry")?;
    check_keys(
        up,
        "upstream",
        &["repo"],
        &[
            "website",
            "security_policy",
            "release_feed",
            "related_repos",
        ],
    )?;
    let repo = string(up, "repo", "upstream")?.to_string();
    check_repo_url(&repo).map_err(|e| format!("upstream.repo: {e}"))?;
    let (repo_host, repo_path) = https_parts(&repo)?;
    if !FORGE_HOSTS.contains(&repo_host) {
        return Err("upstream.repo must be on a reviewed code host (FORGE_HOSTS)".into());
    }
    let repo_owner = repo_path
        .trim_matches('/')
        .split('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let related_repos = strings_opt(up, "related_repos", "upstream")?;
    for r in &related_repos {
        check_repo_url(r).map_err(|e| format!("upstream.related_repos: {e}"))?;
        if *r == repo {
            return Err("related_repos must not repeat upstream.repo".into());
        }
        let (rhost, rpath) = https_parts(r)?;
        let rowner = rpath
            .trim_matches('/')
            .split('/')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        let reviewed = RELATED_OTHER_OWNER
            .iter()
            .any(|(i, o, _)| *i == id && *o == rowner);
        if rhost != repo_host || (rowner != repo_owner && !reviewed) {
            return Err(
                "related_repos must be on the same code host and owner as upstream.repo".into(),
            );
        }
    }
    let website = if up.contains_key("website") {
        let w = string(up, "website", "upstream")?;
        check_website(&repo, w).map_err(|e| format!("upstream.website: {e}"))?;
        Some(w.to_string())
    } else {
        None
    };
    let mut out = Upstream {
        repo,
        website,
        security_policy: None,
        release_feed: None,
        related_repos,
    };
    for f in ["security_policy", "release_feed"] {
        if up.contains_key(f) {
            let u = string(up, f, "upstream")?;
            check_under_upstream(id, &out, &format!("upstream.{f}"), None, u, true)?;
            if f == "security_policy" {
                out.security_policy = Some(u.to_string());
            } else {
                out.release_feed = Some(u.to_string());
            }
        }
    }
    Ok(out)
}

fn parse_recognize(
    id: &str,
    t: &Table,
    up: &Upstream,
    has_todo: &dyn Fn(&str) -> bool,
) -> R<Recognize> {
    let rec = table(t, "recognize", "entry")?;
    check_keys(
        rec,
        "recognize",
        &["images", "binaries", "units"],
        &["ports", "probes"],
    )?;
    let images = strings(rec, "images", "recognize")?;
    if images.len() > MAX_IMAGES {
        return Err(format!("recognize.images has more than {MAX_IMAGES} items"));
    }
    for (i, img) in images.iter().enumerate() {
        check_image_pattern(img).map_err(|e| format!("recognize.images[{i}]: {e}"))?;
        if let Some(j) = images.iter().position(|x| x == img)
            && j < i
        {
            return Err(format!(
                "recognize.images[{i}] repeats recognize.images[{j}]"
            ));
        }
    }
    let binaries = strings(rec, "binaries", "recognize")?;
    if binaries.is_empty() && !has_todo("binaries:") {
        return Err("recognize.binaries is empty and review.todo has no `binaries:` item".into());
    }
    let units = strings(rec, "units", "recognize")?;
    if units.is_empty() && !has_todo("units:") {
        return Err("recognize.units is empty and review.todo has no `units:` item".into());
    }
    let mut ports: Vec<Port> = Vec::new();
    for p in tables(rec, "ports", "recognize")? {
        check_keys(
            p,
            "recognize.ports",
            &["port", "proto", "what", "exposure"],
            &["source"],
        )?;
        let port = match p.get("port") {
            Some(Value::Integer(n)) => {
                port_number(*n).ok_or("recognize.ports.port must be 1 to 65535")?
            }
            _ => return Err("recognize.ports.port must be 1 to 65535".into()),
        };
        let proto = Proto::from_key(p, "proto", "recognize.ports")?;
        let what = line(p, "what", "recognize.ports")?.to_string();
        let exposure = Exposure::from_key(p, "exposure", "recognize.ports")?;
        let source = if p.contains_key("source") {
            let s = line(p, "source", "recognize.ports")?;
            check_source(id, up, "recognize.ports.source", s)?;
            Some(s.to_string())
        } else {
            None
        };
        if let Some(first) = ports
            .iter()
            .position(|q| q.port == port && q.proto == proto)
        {
            return Err(format!(
                "recognize.ports items {first} and {} list the same port and protocol",
                ports.len()
            ));
        }
        ports.push(Port {
            port,
            proto,
            what,
            exposure,
            source,
        });
    }
    let version_port = t
        .get("version")
        .and_then(Value::as_table)
        .is_some_and(|v| v.contains_key("endpoint_port"));
    let mut probes = Vec::new();
    for p in tables(rec, "probes", "recognize")? {
        check_keys(
            p,
            "recognize.probes",
            &["kind"],
            &["method", "path", "accept", "port", "field", "match"],
        )?;
        let kind = ProbeKind::from_key(p, "kind", "recognize.probes")?;
        let call = match kind {
            // The handshake is the probe: there is nothing to call and nothing to read.
            ProbeKind::TlsPin => {
                if p.keys().any(|k| k != "kind" && k != "port") {
                    return Err("recognize.probes: a tls-pin probe takes only kind and port".into());
                }
                None
            }
            _ => {
                if kind == ProbeKind::RpcChallenge
                    && (p.contains_key("path") || p.contains_key("accept"))
                {
                    return Err(
                        "recognize.probes: an rpc-challenge probe takes only kind, method, field, match and port"
                            .into(),
                    );
                }
                if !p.contains_key("method") {
                    return Err("missing key `method` in recognize.probes".into());
                }
                Some(
                    parse_call(
                        p,
                        call_form(kind.as_str()),
                        "recognize.probes",
                        &binaries,
                        true,
                    )?
                    .ok_or("recognize.probes: a probe is a call")?,
                )
            }
        };
        let port = match p.get("port") {
            Some(Value::Integer(n))
                if port_number(*n).is_some_and(|x| ports.iter().any(|q| q.port == x)) =>
            {
                port_number(*n)
            }
            Some(_) => return Err("recognize.probes.port must be one of recognize.ports".into()),
            None if version_port || has_todo("ports:") => None,
            None => {
                return Err(
                    "recognize.probes needs a port (or version.endpoint_port, or a `ports:` todo)"
                        .into(),
                );
            }
        };
        let (field, matcher) = if kind == ProbeKind::TlsPin {
            // The loader's own field and pattern: the reply is the marker or nothing.
            let matcher = Pattern::new(&format!("^{TLS_PIN_MARKER}$"))
                .map_err(|e| format!("recognize.probes.match: {e}"))?;
            ("tls".to_string(), matcher)
        } else {
            if !p.contains_key("field") || !p.contains_key("match") {
                return Err(
                    "recognize.probes: a probe needs both field and match (a probe with no pattern recognises nothing)"
                        .into(),
                );
            }
            let field = if kind == ProbeKind::RpcChallenge {
                // The 401's header, never a field of a body.
                if string(p, "field", "recognize.probes")? != CHALLENGE_FIELD {
                    return Err(format!(
                        "recognize.probes.field of an rpc-challenge probe must be {CHALLENGE_FIELD}"
                    ));
                }
                CHALLENGE_FIELD.to_string()
            } else {
                check_field(p, "recognize.probes")?
            };
            let matcher = Pattern::new(string(p, "match", "recognize.probes")?)
                .map_err(|e| format!("recognize.probes.match: {e}"))?;
            (field, matcher)
        };
        probes.push(Probe {
            kind,
            call,
            port,
            field,
            matcher,
        });
    }
    Ok(Recognize {
        images,
        binaries,
        units,
        ports,
        probes,
    })
}

fn parse_version(
    id: &str,
    t: &Table,
    up: &Upstream,
    rec: &Recognize,
    has_todo: &dyn Fn(&str) -> bool,
) -> R<Version> {
    let v = table(t, "version", "entry")?;
    check_keys(
        v,
        "version",
        &[
            "source",
            "call",
            "credential",
            "regex",
            "scheme",
            "examples",
        ],
        &["channel", "endpoint_port", "tls", "alternatives"],
    )?;
    let source = Source::from_key(v, "source", "version")?;
    let call = parse_version_call(id, v, "version", source, rec)?;
    let credential = line(v, "credential", "version")?.to_string();
    no_endpoint_text("version.credential", &credential, true)?;
    let scheme = Scheme::from_key(v, "scheme", "version")?;
    let channel = if scheme == Scheme::SemverBeta {
        match string(v, "channel", "version")? {
            channel @ ("beta" | "alpha") => Some(channel.to_owned()),
            _ => return Err("version.channel must be beta or alpha".into()),
        }
    } else if v.contains_key("channel") {
        return Err("version.channel is only for the semver-beta scheme".into());
    } else {
        None
    };
    let (endpoint_port, tls) = parse_endpoint(id, v, "version", source, rec, has_todo, None)?;
    // Alternatives: each checked exactly like the primary source, with the primary's
    // credential, regex, scheme and examples (so none of those keys is allowed here).
    let alternative_tables = tables(v, "alternatives", "version")?;
    if alternative_tables.len() > MAX_ALTERNATIVES {
        return Err(format!(
            "version.alternatives has more than {MAX_ALTERNATIVES} items"
        ));
    }
    let mut alternatives = Vec::new();
    for (i, a) in alternative_tables.into_iter().enumerate() {
        let ctx = format!("version.alternatives[{i}]");
        check_keys(a, &ctx, &["source", "call"], &["endpoint_port", "tls"])?;
        let source = Source::from_key(a, "source", &ctx)?;
        let call = parse_version_call(id, a, &ctx, source, rec)?;
        let (endpoint_port, tls) =
            parse_endpoint(id, a, &ctx, source, rec, has_todo, Some(endpoint_port))?;
        alternatives.push(VersionAlternative {
            source,
            endpoint_port,
            call,
            tls,
        });
    }
    let regex = string(v, "regex", "version")?.to_string();
    let mut pattern = Pattern::new_version(&regex)?;
    let example_tables = tables(v, "examples", "version")?;
    if example_tables.is_empty() {
        return Err("version.examples needs at least one example".into());
    }
    let mut examples = Vec::new();
    for e in example_tables {
        check_keys(
            e,
            "version.examples",
            &["raw", "version", "source"],
            &["source_kind"],
        )?;
        let src = line(e, "source", "version.examples")?;
        check_source(id, up, "version.examples.source", src)?;
        let raw = string(e, "raw", "version.examples")?;
        let want = line(e, "version", "version.examples")?;
        let advisory = e.contains_key("source_kind");
        if advisory {
            // An advisory-derived example: the version form comes from an
            // advisory's affected or fixed value, so it proves the regex reads
            // that form, not that a product ever sent it. It is marked, points at
            // the advisory file, and the entry says in `todo` it awaits a recording.
            // That the file lists the version is checked in tests/catalog.rs.
            one_of(e, "source_kind", "version.examples", &["advisory"])?;
            if !is_advisory_file(src) {
                return Err(
                    "version.examples.source of an advisory example must be an advisory file in the repo"
                        .into(),
                );
            }
            if raw != want {
                return Err(
                    "an advisory example is the bare value: version.examples.raw must equal version.examples.version"
                        .into(),
                );
            }
            if !has_todo("recorded-reply:") {
                return Err(
                    "an advisory example needs a `recorded-reply:` item in review.todo".into(),
                );
            }
        }
        let example = Example {
            raw: Untrusted::new(raw.to_string()),
            version: want.to_string(),
            source: src.to_string(),
            advisory,
        };
        check_version_example(&pattern, &example, examples.len())?;
        examples.push(example);
    }

    // No version regex reads plain versions (`1.2`, `28.1.0`, `2026.1.0.3`) of more
    // than one major number: that would claim any product's reply. A regex pinned
    // to one major (`^2\.\d+\.\d+$`) is allowed. A reviewed exception must still need it.
    let advisory_only = examples.iter().all(|e| e.advisory);
    // The majors it reads are those the sweep sees, and those of its own plain
    // examples whose raw reply is the bare version (so a regex the sweep misses
    // still has its major counted).
    let mut plain_majors: BTreeSet<u64> = plain_sweep()
        .into_iter()
        .filter(|p| pattern.matches(&Untrusted::new(p.clone())).is_read())
        .filter_map(|p| plain_major(&p))
        .collect();
    for e in &examples {
        if e.raw.expose_untrusted() == &e.version
            && let Some(m) = plain_major(&e.version)
        {
            plain_majors.insert(m);
        }
    }
    let reads_plain = plain_majors.len() > 1;
    let excepted = PLAIN_VERSION_OK.iter().any(|(e, _)| *e == id);
    // A regex that reads one major must pin it as written, so it cannot be a
    // wider regex that the sweep happens to see only one major of.
    if plain_majors.len() == 1
        && !excepted
        && let Some(m) = plain_majors.iter().next()
    {
        let head = format!("^(?P<version>{m}\\.");
        let body_ok = regex
            .strip_prefix(&head)
            .and_then(|r| r.strip_suffix(")$"))
            .is_some_and(|b| !b.contains(['(', ')', '|']) && !b.starts_with(['?', '*', '+', '{']));
        if !body_ok {
            return Err("version.regex reads plain versions of one major, so it must pin that major as written: ^(?P<version>MAJOR\\. then no group or alternation, then )$".into());
        }
    }
    // At match time too: a plain version read must have one of these majors, so no
    // spelling of the regex can read a major the entry does not permit. A regex with
    // a prefix around the version (`/Satoshi:...`, `Nutshell/...`) reads no bare
    // plain reply, so its set may be empty: then no bare plain reply is read at all.
    if !excepted {
        pattern.majors = Some(plain_majors.clone());
    }
    if reads_plain && !excepted {
        return Err(
            "version.regex reads plain versions (like 1.2 or 28.1.0) of more than one major number, so it would claim any product's reply"
                .into(),
        );
    }
    if !reads_plain && excepted {
        return Err(format!(
            "`{id}` is in PLAIN_VERSION_OK but its regex no longer reads many majors: remove it"
        ));
    }
    for (i, example) in examples.iter().enumerate() {
        check_version_example(&pattern, example, i)?;
    }
    // With no recorded reply there is nothing to recognise the product by: no image,
    // probe or port yet. They arrive when a recorded example replaces the advisory one.
    if advisory_only && (!rec.images.is_empty() || !rec.probes.is_empty() || !rec.ports.is_empty())
    {
        return Err(
            "an entry whose examples are all advisory-derived has no images, probes or ports yet"
                .into(),
        );
    }
    Ok(Version {
        source,
        credential,
        regex,
        scheme,
        channel,
        endpoint_port,
        tls,
        call,
        alternatives,
        examples,
        pattern,
    })
}

/// The call table of a version source (`[version.call]`, or `call` of one
/// `[[version.alternatives]]` item) of entry `id`: its keys, its field and its
/// call. A POST must be on [`POST_CALLS`] for this entry, from an `http` source.
fn parse_version_call(
    id: &str,
    v: &Table,
    ctx: &str,
    source: Source,
    rec: &Recognize,
) -> R<VersionCall> {
    let call_ctx = format!("{ctx}.call");
    let call_table = table(v, "call", ctx)?;
    check_keys(
        call_table,
        &call_ctx,
        &["field"],
        &["argv", "run_as", "method", "path", "accept"],
    )?;
    let field = check_field(call_table, &call_ctx)?;
    let call = parse_call(
        call_table,
        call_form(source.as_str()),
        &call_ctx,
        &rec.binaries,
        false,
    )?;
    if let Some(c) = &call
        && matches!(
            c.kind(),
            CallKind::Http {
                method: HttpMethod::Post,
                ..
            }
        )
    {
        let (_, d) = c.descriptor();
        if source != Source::Http || !POST_CALLS.iter().any(|&(e, pd)| e == id && pd == d) {
            return Err(format!(
                "{call_ctx}.method POST is only for a call POST_CALLS lists for this entry's http source; every other call is a GET"
            ));
        }
    }
    Ok(VersionCall { field, call })
}

/// Where a version source connects, checked the same way for `[version]` and each
/// `[[version.alternatives]]` item: its endpoint port, an identity probe on that
/// port, and its TLS. `probe_default` is the port a probe with no `port` goes to
/// (the primary `version.endpoint_port`).
fn parse_endpoint(
    id: &str,
    v: &Table,
    ctx: &str,
    source: Source,
    rec: &Recognize,
    has_todo: &dyn Fn(&str) -> bool,
    probe_default: Option<Option<u16>>,
) -> R<(Option<u16>, Option<Tls>)> {
    // A network source names its port, or the entry says in `todo` that ports are open.
    let network = source.is_network();
    let endpoint_port = if network {
        match v.get("endpoint_port") {
            Some(Value::Integer(p))
                if port_number(*p).is_some_and(|x| rec.ports.iter().any(|q| q.port == x)) =>
            {
                port_number(*p)
            }
            Some(_) => {
                return Err(format!(
                    "{ctx}.endpoint_port must be one of recognize.ports"
                ));
            }
            None if has_todo("ports:") => None,
            None => {
                return Err(format!(
                    "{ctx}.endpoint_port is missing and review.todo has no `ports:` item"
                ));
            }
        }
    } else if v.contains_key("endpoint_port") {
        return Err(format!("{ctx}.endpoint_port is only for network sources"));
    } else {
        None
    };
    // A network source needs an identity check on the endpoint its version is read from.
    let probe_default = probe_default.unwrap_or(endpoint_port);
    if network
        && !rec
            .probes
            .iter()
            .any(|p| p.port.or(probe_default) == endpoint_port)
    {
        return Err(format!(
            "{ctx}: a network source needs a recognize.probes item on {ctx}.endpoint_port, the identity check for the endpoint the version is read from"
        ));
    }
    // TLS: a grpc source says where the certificate comes from and the name it must
    // carry, and an http source may. There is no way to switch verification off:
    // unknown keys fail.
    let tls_ctx = format!("{ctx}.tls");
    let tls = if source == Source::Grpc || (source == Source::Http && v.contains_key("tls")) {
        let tls = table(v, "tls", ctx)?;
        check_keys(tls, &tls_ctx, &["cert_source", "server_name"], &[])?;
        let cert_source = CertSource::from_key(tls, "cert_source", &tls_ctx)?;
        let name = line(tls, "server_name", &tls_ctx)?;
        no_endpoint_text(&format!("{tls_ctx}.server_name"), name, true)?;
        // A bare local name: `localhost` or this entry's own id, never a public DNS name.
        if name != "localhost" && name != id {
            return Err(format!(
                "{tls_ctx}.server_name must be `localhost` or the entry id"
            ));
        }
        Some(Tls {
            cert_source,
            server_name: name.to_string(),
        })
    } else if v.contains_key("tls") {
        return Err(format!("{tls_ctx} is only for grpc and http sources"));
    } else {
        None
    };
    Ok((endpoint_port, tls))
}

fn check_version_example(pattern: &Pattern, example: &Example, i: usize) -> R<()> {
    // Use the same reply matcher as Identified::read_version, without quoting the reply.
    match pattern.version(&example.raw) {
        ReplyMatch::Read(got) if got == example.version => Ok(()),
        ReplyMatch::Read(_) => Err(format!(
            "version.examples[{i}].raw: the regex reads a different version than version.examples[{i}].version"
        )),
        other => Err(format!(
            "version.examples[{i}].raw: the regex does not read it ({})",
            match other {
                ReplyMatch::Unreadable(_) => "unreadable: too long, non-ASCII or a bad token",
                _ => "no match",
            }
        )),
    }
}

fn parse_advisories(id: &str, t: &Table, up: &Upstream) -> R<Advisories> {
    let adv = table(t, "advisories", "entry")?;
    check_keys(
        adv,
        "advisories",
        &["osv_packages", "ghsa", "feeds"],
        &["blind_spot"],
    )?;
    let osv_packages = strings(adv, "osv_packages", "advisories")?;
    for p in &osv_packages {
        let Some((eco, name)) = p
            .split_once(' ')
            .filter(|(eco, name)| !eco.is_empty() && !name.is_empty() && !name.contains(' '))
        else {
            return Err("advisories.osv_packages items must be `<ECOSYSTEM> <name>`".into());
        };
        if !OSV_ECOSYSTEMS.contains(&eco) {
            return Err(format!(
                "advisories.osv_packages ecosystem must be one of {OSV_ECOSYSTEMS:?} (OSV's names)"
            ));
        }
        if eco == "GIT" && name != up.repo && !up.related_repos.iter().any(|r| r == name) {
            return Err(
                "advisories.osv_packages: a GIT package must be upstream.repo or one of related_repos"
                    .into(),
            );
        }
    }
    let ghsa = boolean(adv, "ghsa", "advisories")?;
    let mut machine_feed = false;
    let mut feeds = Vec::new();
    for f in tables(adv, "feeds", "advisories")? {
        check_keys(f, "advisories.feeds", &["kind", "url"], &[])?;
        let kind = one_of(f, "kind", "advisories.feeds", &FEED_KINDS)?;
        machine_feed |= MACHINE_FEEDS.contains(&kind);
        let url = string(f, "url", "advisories.feeds")?;
        check_under_upstream(id, up, "advisories.feeds.url", Some(kind), url, false)?;
        feeds.push(Feed {
            kind: kind.to_string(),
            url: url.to_string(),
        });
    }
    let blind_spot = opt_line(adv, "blind_spot", "advisories")?;
    if osv_packages.is_empty() && blind_spot.is_none() {
        return Err(
            "advisories: no osv_packages needs a blind_spot (an entry nothing can match finds no advisories)"
                .into(),
        );
    }
    if blind_spot.is_none() && !ghsa && !machine_feed {
        return Err("advisories: no GHSA and no feed a machine can read needs a blind_spot".into());
    }
    Ok(Advisories {
        osv_packages,
        ghsa,
        feeds,
        blind_spot,
    })
}

fn parse_signing(
    id: &str,
    t: &Table,
    up: &Upstream,
    has_todo: &dyn Fn(&str) -> bool,
) -> R<Signing> {
    let sg = table(t, "signing", "entry")?;
    check_keys(
        sg,
        "signing",
        &["level"],
        &[
            "method",
            "keys_url",
            "min_signatures",
            "reproducible",
            "images_signed",
            "keys",
        ],
    )?;
    let level = one_of(sg, "level", "signing", &LEVELS)?.to_string();
    let method = opt_line(sg, "method", "signing")?;
    let keys_url = if sg.contains_key("keys_url") {
        let u = string(sg, "keys_url", "signing")?;
        check_under_upstream(id, up, "signing.keys_url", None, u, false)?;
        Some(u.to_string())
    } else {
        None
    };
    let min_signatures = if sg.contains_key("min_signatures") {
        match sg.get("min_signatures") {
            Some(Value::Integer(n)) if *n >= 1 => u32::try_from(*n).ok(),
            _ => None,
        }
        .ok_or("signing.min_signatures must be a whole number from 1")
        .map(Some)?
    } else {
        None
    };
    if level == "signed-multi" && min_signatures.is_none() && !has_todo("signing.min_signatures") {
        return Err(
            "signed-multi needs signing.min_signatures or a `signing.min_signatures` todo".into(),
        );
    }
    let reproducible = if sg.contains_key("reproducible") {
        Some(one_of(sg, "reproducible", "signing", &REPRODUCIBLE)?.to_string())
    } else {
        None
    };
    let images_signed = if sg.contains_key("images_signed") {
        Some(boolean(sg, "images_signed", "signing")?)
    } else {
        None
    };
    let mut keys = Vec::new();
    for k in tables(sg, "keys", "signing")? {
        check_keys(k, "signing.keys", &["who", "fingerprint", "checked"], &[])?;
        let who = line(k, "who", "signing.keys")?.to_string();
        let fp = string(k, "fingerprint", "signing.keys")?;
        if fp.len() != 40 || !fp.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("signing.keys.fingerprint must be 40 hex characters".into());
        }
        let checked = date_string(k, "checked", "signing.keys.checked")?;
        keys.push(SigningKey {
            who,
            fingerprint: fp.to_string(),
            checked,
        });
    }
    Ok(Signing {
        level,
        method,
        keys_url,
        min_signatures,
        reproducible,
        images_signed,
        keys,
    })
}

// ---------- cross-entry checks ----------

fn check_unique(entries: &BTreeMap<String, Entry>) -> R<()> {
    let mut names: BTreeMap<String, &str> = BTreeMap::new();
    for (id, e) in entries {
        if let Some(other) = names.insert(e.name.to_ascii_lowercase(), id) {
            return Err(format!(
                "display name of `{}` is the same as `{}`'s (compared without case)",
                shown(id),
                shown(other)
            ));
        }
    }
    // Diagnostics show inventory ids and item indexes.
    let mut seen: BTreeMap<&str, &str> = BTreeMap::new();
    for (id, e) in entries {
        let names = std::iter::once(id.as_str()).chain(e.aliases.iter().map(String::as_str));
        for (pos, n) in names.enumerate() {
            if let Some(other) = seen.insert(n, id) {
                let (id, other) = (shown(id), shown(other));
                return Err(match pos.checked_sub(1) {
                    None => format!("`{id}` is already used as a name by `{other}`"),
                    Some(i) => format!("`{id}` aliases item {i} is already used by `{other}`"),
                });
            }
        }
    }
    Ok(())
}

/// Images are disjoint across entries; ports are too, except the exact SHARED_PORTS.
fn check_disjoint(entries: &BTreeMap<String, Entry>) -> R<()> {
    let mut images: Vec<(&str, &str, usize)> = Vec::new();
    let mut ports: BTreeMap<(u16, Proto), BTreeMap<&str, usize>> = BTreeMap::new();
    for (id, e) in entries {
        for (n, i) in e.recognize.images.iter().enumerate() {
            images.push((i, id, n));
        }
        for (n, p) in e.recognize.ports.iter().enumerate() {
            ports
                .entry((p.port, p.proto))
                .or_default()
                .entry(id)
                .or_insert(n);
        }
    }
    if images.len() > MAX_ENTRIES {
        return Err(format!("the catalog lists more than {MAX_ENTRIES} images"));
    }
    for (i, (a, ida, ia)) in images.iter().enumerate() {
        for (b, idb, ib) in images.iter().skip(i + 1) {
            if ida == idb {
                continue;
            }
            let (sa, sb) = (a.trim_end_matches('*'), b.trim_end_matches('*'));
            let overlap = match (a.ends_with('*'), b.ends_with('*')) {
                (false, false) => a == b,
                (true, false) => sb.starts_with(sa),
                (false, true) => sa.starts_with(sb),
                (true, true) => sa.starts_with(sb) || sb.starts_with(sa),
            };
            if overlap {
                return Err(format!(
                    "recognize.images of `{}` and `{}` overlap (items {ia} and {ib})",
                    shown(ida),
                    shown(idb)
                ));
            }
        }
    }
    let mut per_port: BTreeMap<u16, BTreeMap<&str, usize>> = BTreeMap::new();
    for ((port, _), ids) in &ports {
        let m = per_port.entry(*port).or_default();
        for (id, n) in ids {
            m.entry(id).or_insert(*n);
        }
    }
    // Entries and item indexes are shown, never the port number.
    for ids in per_port.values() {
        if ids.len() > CATALOG_MAX_PRODUCTS_PER_PORT {
            let items: Vec<String> = ids
                .iter()
                .map(|(i, n)| format!("`{}` item {n}", shown(i)))
                .collect();
            return Err(format!(
                "recognize.ports: one port is listed by {} entries ({}), more than CATALOG_MAX_PRODUCTS_PER_PORT ({CATALOG_MAX_PRODUCTS_PER_PORT})",
                ids.len(),
                items.join(", ")
            ));
        }
    }
    for ((port, proto), ids) in &ports {
        let allowed = SHARED_PORTS
            .iter()
            .any(|(p, pr, _)| p == port && *pr == proto.as_str());
        if ids.len() > 1 && !allowed {
            let items: Vec<String> = ids
                .iter()
                .map(|(i, n)| format!("`{}` item {n}", shown(i)))
                .collect();
            return Err(format!(
                "recognize.ports: one port and protocol is listed by more than one entry ({}) and is not in SHARED_PORTS",
                items.join(", ")
            ));
        }
    }
    Ok(())
}

/// `fork_of` and `bundles` name existing entries, never themselves, never in a cycle.
fn check_links(entries: &BTreeMap<String, Entry>) -> R<()> {
    let mut edges: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (id, e) in entries {
        // Fields and item indexes are shown, never the value.
        let named: Vec<(String, &str)> = e
            .fork_of
            .iter()
            .map(|f| ("fork_of".to_string(), f.as_str()))
            .chain(
                e.bundles
                    .iter()
                    .enumerate()
                    .map(|(i, b)| (format!("bundles item {i}"), b.as_str())),
            )
            .collect();
        let mut targets: Vec<&str> = Vec::new();
        for (field, t) in named {
            if t == id {
                return Err(format!("{}: {field} names itself", shown(id)));
            }
            if !entries.contains_key(t) {
                return Err(format!("{}: {field} does not name an entry", shown(id)));
            }
            targets.push(t);
        }
        edges.insert(id, targets);
    }
    // Iterative depth-first search with a visited set: no recursion, so a long
    // chain of entries can never overflow the stack. A node on the current
    // path met again is a cycle.
    let mut done: BTreeSet<&str> = BTreeSet::new();
    for start in entries.keys() {
        if done.contains(start.as_str()) {
            continue;
        }
        let mut on_path: BTreeSet<&str> = BTreeSet::new();
        // (node, index of the next edge to follow)
        let mut stack: Vec<(&str, usize)> = vec![(start.as_str(), 0)];
        on_path.insert(start.as_str());
        while let Some((node, i)) = stack.last().copied() {
            let next = edges.get(node).and_then(|v| v.get(i)).copied();
            if let Some(top) = stack.last_mut() {
                top.1 += 1;
            }
            match next {
                Some(n) if on_path.contains(n) => {
                    return Err(format!(
                        "fork_of or bundles has a cycle through `{}`",
                        shown(n)
                    ));
                }
                Some(n) if done.contains(n) => {}
                Some(n) => {
                    on_path.insert(n);
                    stack.push((n, 0));
                }
                None => {
                    on_path.remove(node);
                    done.insert(node);
                    stack.pop();
                }
            }
        }
    }
    Ok(())
}

/// The (id, text) list `embedded` loads, sorted by id. A test checks it is
/// exactly the `catalog/` folder.
#[must_use]
pub fn embedded_files() -> &'static [(&'static str, &'static str)] {
    FILES
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    use proptest::prelude::*;
    use proptest::sample::select;
    use proptest::test_runner::{RngSeed, TestRunner};

    #[test]
    fn document_field_reads_nested_objects() {
        let doc = Untrusted::new(r#"{"result":{"version":"test"}}"#.to_owned());
        assert!(
            reply_document_field(&doc, "result.version")
                .unwrap()
                .expose_untrusted()
                == "test"
        );
    }

    #[test]
    fn document_field_reads_array_indexes() {
        let doc = Untrusted::new(r#"{"chains":[{"network":"signet"}]}"#.to_owned());
        assert!(
            reply_document_field(&doc, "chains.0.network")
                .unwrap()
                .expose_untrusted()
                == "signet"
        );
    }

    #[test]
    fn document_field_rejects_out_of_range_indexes() {
        let doc = Untrusted::new(r#"{"chains":[{"network":"signet"}]}"#.to_owned());
        assert!(reply_document_field(&doc, "chains.1.network").is_none());
    }

    #[test]
    fn document_array_len_reads_only_arrays() {
        let doc = Untrusted::new(r#"{"chains":[{"networks":["signet",null]},[]]}"#.to_owned());
        assert_eq!(reply_document_array_len(&doc, "chains"), Some(2));
        assert_eq!(reply_document_array_len(&doc, "chains.0.networks"), Some(2));
        assert_eq!(reply_document_array_len(&doc, "chains.1"), Some(0));
        for path in ["chains.0", "chains.0.networks.0", "chains.2", "missing"] {
            assert_eq!(reply_document_array_len(&doc, path), None);
        }
        let duplicate = Untrusted::new(r#"{"chains":[],"chains":[null]}"#.to_owned());
        assert_eq!(reply_document_array_len(&duplicate, "chains"), None);
    }

    #[test]
    fn document_paths_reject_indexes_with_leading_zeroes() {
        let doc = Untrusted::new(
            r#"{"chains":[{"network":"signet","items":[]},{"network":"regtest","items":[]}]}"#
                .to_owned(),
        );
        for index in ["00", "01"] {
            assert!(reply_document_field(&doc, &format!("chains.{index}.network")).is_none());
            assert_eq!(
                reply_document_array_len(&doc, &format!("chains.{index}.items")),
                None
            );
        }
    }

    #[test]
    fn document_field_rejects_duplicate_members() {
        let doc = Untrusted::new(r#"{"version":"first","version":"second"}"#.to_owned());
        assert!(reply_document_field(&doc, "version").is_none());
    }

    #[test]
    fn document_field_rejects_oversized_documents() {
        let doc = Untrusted::new(format!(r#"{{"version":"{}"}}"#, "x".repeat(65 * 1024)));
        assert!(reply_document_field(&doc, "version").is_none());
    }

    #[test]
    fn document_field_rejects_depth_33() {
        let doc = Untrusted::new(format!(
            r#"{{"version":"test","deep":{}0{}}}"#,
            "[".repeat(32),
            "]".repeat(32)
        ));
        assert!(reply_document_field(&doc, "version").is_none());
    }

    #[test]
    fn document_field_rejects_non_string_values() {
        let doc = Untrusted::new(r#"{"version":1}"#.to_owned());
        assert!(reply_document_field(&doc, "version").is_none());
    }

    const DEFAULT_PROPTEST_SEED: u64 = 0x6764_5f70_726f_7074;
    const WORDS: [&str; 12] = [
        "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract", "absurd",
        "abuse", "access", "accident",
    ];

    fn proptest_config(cases: u32) -> ProptestConfig {
        static ANNOUNCE: std::sync::Once = std::sync::Once::new();
        let seed = std::env::var("GD_PROPTEST_SEED")
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_PROPTEST_SEED);
        ANNOUNCE.call_once(|| eprintln!("GD_PROPTEST_SEED={seed} (property test seed in use)"));
        ProptestConfig {
            cases,
            rng_seed: RngSeed::Fixed(seed),
            ..ProptestConfig::default()
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum Container {
        Basic,
        MultilineBasic,
        Literal,
        MultilineLiteral,
    }

    impl Container {
        fn basic(self) -> bool {
            matches!(self, Self::Basic | Self::MultilineBasic)
        }

        fn whitespace(self) -> Vec<&'static str> {
            let mut choices = vec![
                " ", "\t", "\u{85}", "\u{a0}", "\u{1680}", "\u{2000}", "\u{2001}", "\u{2002}",
                "\u{2003}", "\u{2004}", "\u{2005}", "\u{2006}", "\u{2007}", "\u{2008}", "\u{2009}",
                "\u{200a}", "\u{2028}", "\u{2029}", "\u{202f}", "\u{205f}", "\u{3000}",
            ];
            if matches!(self, Self::MultilineBasic | Self::MultilineLiteral) {
                choices.extend(["\n", "\r\n"]);
            }
            if self.basic() {
                choices.extend([
                    r"\t",
                    r"\n",
                    r"\r",
                    r"\u0020",
                    r"\u00A0",
                    r"\u0085",
                    r"\u1680",
                    r"\u2000",
                    r"\u2001",
                    r"\u2002",
                    r"\u2003",
                    r"\u2004",
                    r"\u2005",
                    r"\u2006",
                    r"\u2007",
                    r"\u2008",
                    r"\u2009",
                    r"\u200A",
                    r"\u2028",
                    r"\u2029",
                    r"\u202F",
                    r"\u205F",
                    r"\u3000",
                    r"\U00003000",
                    r"\x20",
                    r"\xA0",
                    r"\x85",
                ]);
            }
            choices
        }

        fn punctuation(self) -> impl Strategy<Value = String> {
            let mut choices: Vec<_> = (b'!'..=b'~')
                .filter(|c| {
                    c.is_ascii_punctuation() && !matches!(c, b'-' | b'_' | b'"' | b'\'' | b'\\')
                })
                .map(|c| char::from(c).to_string())
                .collect();
            if self.basic() {
                choices.extend(["'".into(), r#"\""#.into(), r"\\".into()]);
            } else {
                choices.extend(["\"".into(), "\\".into()]);
            }
            prop::collection::vec(select(choices), 1..=3).prop_map(|pieces| pieces.concat())
        }

        fn document(self, value: &str) -> String {
            let quote = match self {
                Self::Basic => "\"",
                Self::MultilineBasic => "\"\"\"",
                Self::Literal => "'",
                Self::MultilineLiteral => "'''",
            };
            format!("format = 1\nnote = {quote}{value}{quote}\n")
        }
    }

    fn gap(container: Container) -> impl Strategy<Value = String> {
        use std::fmt::Write as _;
        let mut units = container.whitespace();
        let mut separators = vec![",", ";", ":", "[", "]", "{", "}"];
        if container.basic() {
            separators.extend(["'", r#"\""#, r"\\"]);
        } else {
            separators.push("\"");
        }
        units.extend(separators);
        let first_continuation = units.len();
        if matches!(container, Container::MultilineBasic) {
            units.extend(["\\\n", "\\\n ", "\\\n  ", "\\\n   "]);
        }
        (
            select(container.whitespace()),
            prop::collection::vec(0..units.len(), 0..4),
            any::<u8>(),
            prop::option::of((
                1..=12,
                select(vec![".", ")", ""]),
                select(container.whitespace()),
            )),
        )
            .prop_map(move |(required, extra, position, numbering)| {
                let last = extra
                    .iter()
                    .position(|&i| i >= first_continuation)
                    .unwrap_or(extra.len());
                let position = usize::from(position) % (last + 1);
                let mut gap = String::new();
                let len = extra.len();
                for (i, index) in extra.into_iter().enumerate() {
                    if i == position {
                        gap.push_str(required);
                    }
                    if let Some(unit) = units.get(index) {
                        gap.push_str(unit);
                    }
                }
                if position == len {
                    gap.push_str(required);
                }
                if let Some((n, suffix, space)) = numbering {
                    let _ = write!(gap, "{n}{suffix}{space}");
                }
                gap
            })
    }

    fn seed_documents(negative: bool) -> impl Strategy<Value = Untrusted<String>> {
        use Container::{Basic, Literal, MultilineBasic, MultilineLiteral};
        select(vec![Basic, MultilineBasic, Literal, MultilineLiteral]).prop_flat_map(
            move |container| {
                (
                    any::<[u8; 12]>(),
                    prop::collection::vec(gap(container), 11),
                    prop::option::of(("[a-z]{0,6}", container.punctuation())),
                    prop::option::of((container.punctuation(), "[a-z0-9]{0,4}")),
                    (1usize..11, select(vec!["abandoned", "a1b2", "x.y.z"])),
                )
                    .prop_map(
                        move |(case, gaps, before, after, (position, replacement))| {
                            let mut value = String::new();
                            if let Some((letters, punct)) = before {
                                value.push_str(&letters);
                                value.push_str(&punct);
                            }
                            for (i, (word, mask)) in WORDS.iter().zip(case).enumerate() {
                                if negative && i == position {
                                    value.push_str(replacement);
                                } else {
                                    for (bit, letter) in word.chars().enumerate() {
                                        value.push(if mask & (1 << bit) == 0 {
                                            letter
                                        } else {
                                            letter.to_ascii_uppercase()
                                        });
                                    }
                                }
                                if let Some(gap) = gaps.get(i) {
                                    value.push_str(gap);
                                }
                            }
                            if let Some((punct, letters)) = after {
                                value.push_str(&punct);
                                value.push_str(&letters);
                            }
                            reply(&container.document(&value))
                        },
                    )
            },
        )
    }

    fn hex_documents(negative: bool) -> impl Strategy<Value = Untrusted<String>> {
        use std::fmt::Write as _;
        select(vec![Container::Basic, Container::Literal]).prop_flat_map(move |container| {
            let edge =
                || prop::option::of((container.punctuation(), select(container.whitespace())));
            (
                prop::collection::vec(0u8..8, 64),
                edge(),
                edge(),
                25usize..=39,
                select(container.whitespace()),
            )
                .prop_map(move |(spellings, before, after, split, space)| {
                    let mut value = String::new();
                    if let Some((punct, whitespace)) = before {
                        value.push_str(&punct);
                        value.push_str(whitespace);
                    }
                    for (i, (digit, spelling)) in "0123456789abcdef"
                        .bytes()
                        .cycle()
                        .zip(spellings)
                        .enumerate()
                    {
                        if negative && i == split {
                            value.push_str(space);
                        }
                        let digit = if spelling % 2 == 0 {
                            digit
                        } else {
                            digit.to_ascii_uppercase()
                        };
                        if container.basic() && spelling < 2 {
                            let escape = if spelling == 0 { r"\u00" } else { r"\x" };
                            let _ = write!(value, "{escape}{digit:02X}");
                        } else {
                            value.push(char::from(digit));
                        }
                    }
                    if let Some((punct, whitespace)) = after {
                        value.push_str(whitespace);
                        value.push_str(&punct);
                    }
                    reply(&container.document(&value))
                })
        })
    }

    /// Does the production loader path (`scanned`, which [`load`] runs before it validates an
    /// entry) refuse this text for one of the shared rules: seed words, long hex, a key
    /// block or an `nsec` key? Its message names the rule when the decoded-value scan finds
    /// it, or is a line message from the raw-text scan. IP, onion and other regex checks are
    /// outside this comparison. Nothing here rebuilds the scan.
    fn loader_refuses(text: &str) -> bool {
        let Err(e) = scanned(text) else {
            return false;
        };
        e.contains(SEED_SHAPE)
            || e.contains("long hex")
            || e.contains("private key block")
            || e.ends_with(": nsec")
            || e.contains("has a secret shape")
    }

    #[test]
    fn the_seed_rule_is_one_function_for_build_and_load() {
        let doc = "format = 1\nsummary = \"abandon ability able about above absent  absorb abstract absurd abuse access accident.\"\n";
        assert!(
            credential_line(doc) == 2,
            "wrong line for trailing-period seed"
        );
        assert!(
            matches!(scanned(doc), Err(e) if e.contains("seed-phrase-like words")),
            "wrong refusal for trailing-period seed"
        );
        let control = Container::Basic.document(&WORDS.join(" ").replacen("above", "abandoned", 1));
        assert!(
            credential_line(&control) == 0 && scanned(&control).is_ok(),
            "plain broken seed was refused"
        );

        for negative in [false, true] {
            let result =
                TestRunner::new(proptest_config(4096)).run(&seed_documents(negative), |doc| {
                    let text = doc.expose_untrusted();
                    let Ok(parsed) = toml::from_str::<Table>(text) else {
                        prop_assert!(false, "generated seed TOML did not parse");
                        return Ok(());
                    };
                    prop_assert!(parsed.get("note").is_some(), "generated seed has no note");
                    // The build layer reads no TOML escapes, so it may miss a spelling the
                    // loader refuses; it never refuses what the loader accepts.
                    let detected = credential_line(text) != 0;
                    prop_assert!(
                        !detected || loader_refuses(text),
                        "the build refused a seed the loader accepts"
                    );
                    if !negative {
                        prop_assert!(
                            loader_refuses(text),
                            "the loader accepted a spelling of the fixture"
                        );
                    }
                    Ok(())
                });
            assert!(
                result.is_ok(),
                "seed property failed with negative={negative}"
            );
        }
    }

    #[test]
    fn long_hex_is_one_function_for_build_and_load() {
        let digits = "0123456789abcdef".repeat(4);
        let (left, right) = digits.split_at(25);
        // The named case: the loader path itself refuses a plain 64-hex note, saying why.
        let plain = Container::Basic.document(&digits);
        assert!(
            matches!(scanned(&plain), Err(e) if e.contains("long hex")),
            "the loader did not refuse a plain 64-hex note as long hex"
        );
        let control = Container::Basic.document(&format!("{left} xyz {right}"));
        assert!(
            credential_line(&control) == 0 && scanned(&control).is_ok(),
            "plain split hex was refused"
        );

        for negative in [false, true] {
            let result =
                TestRunner::new(proptest_config(2048)).run(&hex_documents(negative), |doc| {
                    let text = doc.expose_untrusted();
                    let Ok(parsed) = toml::from_str::<Table>(text) else {
                        prop_assert!(false, "generated long-hex TOML did not parse");
                        return Ok(());
                    };
                    prop_assert!(parsed.get("note").is_some(), "generated hex has no note");
                    let detected = credential_line(text) != 0;
                    prop_assert!(
                        !detected || loader_refuses(text),
                        "the build refused hex the loader accepts"
                    );
                    if !negative {
                        prop_assert!(
                            loader_refuses(text),
                            "the loader accepted a 64-hex spelling"
                        );
                    }
                    Ok(())
                });
            assert!(
                result.is_ok(),
                "long-hex property failed with negative={negative}"
            );
        }
    }

    fn reply(s: &str) -> Untrusted<String> {
        Untrusted::new(s.to_string())
    }

    #[test]
    fn a_digits_only_reply_is_held_to_the_permitted_majors() {
        let refused = ReplyMatch::Unreadable(Unreadable::NotAVersion);
        let mut p = Pattern::new_version(r"^v?(?P<version>26\.06\.9|7)$").unwrap();
        p.majors = Some(BTreeSet::new());
        assert_eq!(p.version(&reply("7")), refused);
        assert_eq!(p.version(&reply("26.06.9")), refused);
        assert_eq!(p.version(&reply("v7")), ReplyMatch::Read("7"));
        p.majors = Some(BTreeSet::from([7]));
        assert_eq!(p.version(&reply("7")), ReplyMatch::Read("7"));

        let mut q = Pattern::new_version(r"^(?:v|7)(?P<version>\d{3,})$").unwrap();
        q.majors = Some(BTreeSet::new());
        assert_eq!(q.version(&reply("71234")), refused);
        q.majors = Some(BTreeSet::from([7]));
        assert_eq!(q.version(&reply("71234")), refused);
        q.majors = Some(BTreeSet::new());
        assert_eq!(q.version(&reply("v1234")), ReplyMatch::Read("1234"));

        let mut r = Pattern::new_version(r"^v(?P<version>\d+)$").unwrap();
        r.majors = Some(BTreeSet::from([26]));
        assert_eq!(r.version(&reply("v7")), refused);
        assert_eq!(r.version(&reply("v26")), ReplyMatch::Read("26"));

        let mut s = Pattern::new_version(r"^(?P<version>\d+)$").unwrap();
        s.majors = Some(BTreeSet::new());
        assert_eq!(s.version(&reply("99999999999999999999")), refused);

        assert_eq!(numeric_major("7"), Some(7));
        assert_eq!(numeric_major("28.1"), Some(28));
        for token in ["", "7.", ".7", "v7", "7a"] {
            assert_eq!(numeric_major(token), None, "{token}");
        }
    }

    #[test]
    fn replies_without_ascii_letters_are_held_to_the_permitted_majors() {
        let mut p = Pattern::new_version(r"^v?(?P<version>26\.06\.9|7)\s*$").unwrap();
        p.majors = Some(BTreeSet::new());
        for (i, text) in ["7\n", "26.06.9 "].into_iter().enumerate() {
            assert!(
                p.version(&reply(text)) == ReplyMatch::Unreadable(Unreadable::NotAVersion),
                "bare reply case {i} was read"
            );
        }
        assert!(
            p.version(&reply("v7")) == ReplyMatch::Read("7"),
            "prefixed reply was refused"
        );

        let mut punctuated = Pattern::new_version(r"^(?P<version>7\.0-1)$").unwrap();
        punctuated.majors = Some(BTreeSet::new());
        assert!(
            punctuated.version(&reply("7.0-1")) == ReplyMatch::Unreadable(Unreadable::NotAVersion),
            "bare reply with punctuation was read"
        );
    }

    #[test]
    fn url_path_root_is_allowed() {
        assert!(url_path_ok(""));
        assert!(url_path_ok("/"));
        assert!(url_path_ok("/a/"));
        assert!(!url_path_ok("//"));
        assert!(!url_path_ok("/a//b"));
    }

    #[test]
    fn a_plain_version_must_have_a_permitted_major_at_match_time() {
        // Codex catalog r3 MED 3: `^(?P<version>1\.?12\.7)$` reads `1.12.7` and `112.7`;
        // with the permitted major {1} the second reads nothing.
        let mut p = Pattern::new_version(r"^(?P<version>1\.?12\.7)$").unwrap();
        assert_eq!(p.version(&reply("112.7")), ReplyMatch::Read("112.7"));
        p.majors = Some(BTreeSet::from([1]));
        assert_eq!(p.version(&reply("1.12.7")), ReplyMatch::Read("1.12.7"));
        assert_eq!(
            p.version(&reply("112.7")),
            ReplyMatch::Unreadable(Unreadable::NotAVersion)
        );
        // A token that is not a plain version is not held to the rule.
        let mut q = Pattern::new_version(r"^v(?P<version>\d+\.\d+-beta)$").unwrap();
        q.majors = Some(BTreeSet::from([1]));
        assert_eq!(q.version(&reply("v9.1-beta")), ReplyMatch::Read("9.1-beta"));
        // `(?:1|2)\.19\.0` with only major 1 permitted cannot read 2.19.0.
        let mut r = Pattern::new_version(r"^(?P<version>(?:1|2)\.19\.0)$").unwrap();
        r.majors = Some(BTreeSet::from([1]));
        assert_eq!(r.version(&reply("1.19.0")), ReplyMatch::Read("1.19.0"));
        assert!(!r.version(&reply("2.19.0")).is_read());
        // An empty set refuses every bare plain reply and leaves a prefixed one alone.
        let mut s = Pattern::new_version(r"^v?(?P<version>\d+\.\d+\.\d+)$").unwrap();
        s.majors = Some(BTreeSet::new());
        assert_eq!(
            s.version(&reply("26.6.9")),
            ReplyMatch::Unreadable(Unreadable::NotAVersion)
        );
        assert_eq!(s.version(&reply("v26.6.9")), ReplyMatch::Read("26.6.9"));
        // Helper edge cases.
        assert_eq!(plain_major("28.1.0"), Some(28));
        assert_eq!(plain_major("99999999999999999999.1"), Some(u64::MAX));
        for not in ["28", "28.", ".1", "1..2", "1.2-beta", "v1.2", "", "1.a"] {
            assert_eq!(plain_major(not), None, "{not}");
        }
    }

    #[test]
    fn built_in_patterns_need_only_the_production_regex_features() {
        // Test builds unify extra regex features from dev-dependencies, so a pattern that needs
        // them would pass here and fail in a normal build; keep built-ins inside std +
        // unicode-perl. The same rule the loader applies to catalog patterns: no inline flags;
        // and no Unicode class constructs.
        let Ok(fx) = fixed() else {
            panic!("the built-in patterns did not compile");
        };
        for (n, pattern) in builtin_patterns().into_iter().enumerate() {
            assert!(
                !fx.inline_flags.is_match(pattern),
                "built-in pattern {n} uses an inline flag"
            );
            assert!(
                !pattern.contains("\\p{") && !pattern.contains("\\P{"),
                "built-in pattern {n} uses a Unicode class"
            );
        }
    }

    // ---------- round 17: Bech32 in every case, comments from the TOML lexer ----------

    /// The Bech32 data alphabet; every key in these tests is made from it.
    const BECH_CHARS: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

    #[derive(Clone, Copy, Debug)]
    enum Spelling {
        Lower,
        Upper,
        Mixed,
    }

    /// `nsec1` plus `data` as a synthetic key, spelled in one of the three cases.
    /// `mask` picks the upper-case letters of the mixed spelling.
    fn nsec_spelled(data: &str, spelling: Spelling, mask: u64) -> String {
        let plain = format!("nsec1{data}");
        match spelling {
            Spelling::Lower => plain,
            Spelling::Upper => plain.to_ascii_uppercase(),
            Spelling::Mixed => plain
                .chars()
                .enumerate()
                .map(|(i, c)| {
                    if i == 0 || (i < 64 && mask & (1 << i) != 0) {
                        c.to_ascii_uppercase()
                    } else {
                        c
                    }
                })
                .collect(),
        }
    }

    fn nsec_documents(negative: bool) -> impl Strategy<Value = Untrusted<String>> {
        use Container::{Basic, Literal, MultilineBasic, MultilineLiteral};
        select(vec![Basic, MultilineBasic, Literal, MultilineLiteral]).prop_flat_map(
            move |container| {
                (
                    select(vec![Spelling::Lower, Spelling::Upper, Spelling::Mixed]),
                    any::<u64>(),
                    prop::collection::vec(0..BECH_CHARS.len(), 20..=34),
                    0usize..19,
                    select(vec!['b', 'i', 'o', '1']),
                )
                    .prop_map(move |(spelling, mask, picks, at, bad)| {
                        let mut data: Vec<char> = picks
                            .iter()
                            .filter_map(|i| BECH_CHARS.chars().nth(*i))
                            .collect();
                        if negative && let Some(slot) = data.get_mut(at) {
                            *slot = bad;
                        }
                        let data: String = data.into_iter().collect();
                        reply(&container.document(&nsec_spelled(&data, spelling, mask)))
                    })
            },
        )
    }

    #[test]
    fn nsec_is_one_function_for_build_and_load() {
        for negative in [false, true] {
            let result =
                TestRunner::new(proptest_config(2048)).run(&nsec_documents(negative), |doc| {
                    let text = doc.expose_untrusted();
                    prop_assert!(
                        toml::from_str::<Table>(text).is_ok(),
                        "generated nsec TOML did not parse"
                    );
                    let detected = credential_line(text) != 0;
                    prop_assert!(
                        detected == loader_refuses(text),
                        "nsec build and loader disagree"
                    );
                    if negative {
                        prop_assume!(!crate::catalog_scan::has_mini_key(text.as_bytes()));
                    }
                    prop_assert!(detected != negative, "the nsec guard got a spelling wrong");
                    Ok(())
                });
            assert!(
                result.is_ok(),
                "nsec property failed with negative={negative}"
            );
        }
    }

    #[test]
    fn the_loader_has_no_nsec_pattern_of_its_own() {
        // The nsec check is the shared scan, so the built-in shape table holds no regex for it.
        let Ok(fx) = fixed() else {
            panic!("the built-in patterns did not compile");
        };
        assert!(
            fx.shapes
                .iter()
                .any(|(name, shape)| *name == "nsec" && matches!(shape, Shape::Shared(_))),
            "the nsec shape is not the shared scan"
        );
    }

    /// One string of each of the four kinds, holding a `#`; `spread` puts the `#` on a
    /// line of its own inside the multi-line kinds.
    fn hash_string(kind: usize, spread: bool) -> String {
        let (open, body, close) = match (kind, spread) {
            (0, _) => ("\"", "Issue #1", "\""),
            (1, false) => ("\"\"\"", "Issue #1", "\"\"\""),
            (1, true) => ("\"\"\"\n", "Issue #1\n", "\"\"\""),
            (2, _) => ("'", "Issue #1", "'"),
            (_, false) => ("'''", "Issue #1", "'''"),
            (_, true) => ("'''\n", "Issue #1\n", "'''"),
        };
        format!("{open}{body}{close}")
    }

    fn comment_documents(negative: bool) -> impl Strategy<Value = Untrusted<String>> {
        (
            (0usize..4, 0usize..4, any::<bool>(), any::<bool>()),
            any::<bool>(),
            any::<[u8; 32]>(),
            25usize..=39,
            4usize..=8,
        )
            .prop_map(
                move |((first, second, spread1, spread2), seed, key, split, words)| {
                    let (one, two) = if negative {
                        ("a plain note".to_string(), "another plain note".to_string())
                    } else if seed {
                        let (a, b) = WORDS.split_at(words);
                        (a.join(" "), b.join(" "))
                    } else {
                        let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
                        let (a, b) = hex.split_at(split);
                        (a.to_string(), b.to_string())
                    };
                    reply(&format!(
                        "format = 1\nnote = {} # {one}\nnote2 = {} # {two}\n",
                        hash_string(first, spread1),
                        hash_string(second, spread2),
                    ))
                },
            )
    }

    #[test]
    fn a_key_split_by_a_quote_and_a_hash_is_refused() {
        // Codex catalog r17 HIGH: the first 32 hex digits of a synthetic key in a quoted
        // value, the last 32 in the comment after it. Both layers refuse it.
        let key = "0123456789abcdef".repeat(4);
        let (left, right) = key.split_at(32);
        let doc = format!("format = 1\nsummary = \"{left}\" # {right}\n");
        assert!(
            credential_line(&doc) == 2,
            "the byte layer missed a key split by a quote and a hash"
        );
        assert!(
            scanned(&doc).is_err(),
            "the loader accepted a key split by a quote and a hash"
        );
        // The same line with plain words is clean.
        let plain = "format = 1\nsummary = \"a note\" # another note\n";
        assert!(
            credential_line(plain) == 0 && scanned(plain).is_ok(),
            "a plain trailing comment was refused"
        );
    }

    #[test]
    fn a_key_split_over_two_trailing_comments_is_refused_by_the_loader() {
        // Codex catalog r12: a key in comments after `name = "LND"` and after a string holding
        // a `#`. The byte layer reads no TOML, so the words between the two halves keep it from
        // joining them; the loader reads the comments alone (every key and value dropped, by the `toml` crate's spans)
        // and finds the comments joined.
        let key = "0123456789abcdef".repeat(4);
        let (left, right) = key.split_at(32);
        let doc =
            format!("format = 1\nname = \"LND\" # {left}\nsummary = \"Issue #1\" # {right}\n");
        assert!(
            matches!(scanned(&doc), Err(e) if e.contains("secret shape")),
            "the loader accepted a key split over two comments"
        );
        let plain = "format = 1\nname = \"LND\" # a note\nsummary = \"Issue #1\" # another\n";
        assert!(
            credential_line(plain) == 0 && scanned(plain).is_ok(),
            "plain comments after a string with a hash were refused"
        );
    }

    #[test]
    fn comments_are_the_ones_the_toml_crate_finds() {
        for negative in [false, true] {
            let result =
                TestRunner::new(proptest_config(2048)).run(&comment_documents(negative), |doc| {
                    let text = doc.expose_untrusted();
                    prop_assert!(
                        toml::from_str::<Table>(text).is_ok(),
                        "generated comment TOML did not parse"
                    );
                    prop_assert!(
                        loader_refuses(text) != negative,
                        "the loader got a comment document wrong"
                    );
                    prop_assert!(
                        credential_line(text) == 0 || loader_refuses(text),
                        "the build refused a comment the loader accepts"
                    );
                    Ok(())
                });
            assert!(
                result.is_ok(),
                "comment property failed with negative={negative}"
            );
        }
    }

    #[test]
    fn display_text_refuses_a_private_address_after_a_label() {
        // Codex catalog r17 MEDIUM 2: the candidate `:fd00::1` does not parse, the address in it does.
        for text in ["Endpoint:fd00::1", "Endpoint: fd00::1", "see:fd00::1:note"] {
            let doc = format!("format = 1\nsummary = \"{text}\"\n");
            assert!(
                matches!(scanned(&doc), Err(e) if e.contains("IPv6")),
                "a private address after a label was accepted"
            );
        }
        // The documentation range stays allowed, with or without a label; so do times and versions.
        for text in ["Endpoint:2001:db8::1", "2001:db8::1", "At 12:30:45 on v1:2"] {
            let doc = format!("format = 1\nsummary = \"{text}\"\n");
            assert!(scanned(&doc).is_ok(), "a documentation address was refused");
        }
        let doc = "format = 1\nsummary = \"::1 and 2606:4700::1111\"\n";
        assert!(scanned(doc).is_err(), "a public address was accepted");
    }

    #[test]
    fn signet_invoices_are_refused_in_any_case() {
        // Codex catalog r17 MEDIUM 1: `lntbs` is the signet prefix; the build and the loader
        // refuse it, lower and upper case.
        for invoice in ["lntbs1pabcdefghj", "LNTBS1PABCDEFGHJ", "lnsb1pabcdefghj"] {
            let doc = format!("format = 1\nsummary = \"{invoice}\"\n");
            assert!(
                credential_line(&doc) == 2,
                "the byte layer accepted a signet invoice"
            );
            assert!(
                matches!(scanned(&doc), Err(e) if e.contains("Lightning invoice")),
                "the loader accepted a signet invoice"
            );
        }
    }

    // ---- Round 19: the loader scans one decoded document stream ----

    const LND: &str = include_str!("../../../catalog/lnd.toml");
    const BECH32: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    const BASE58: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

    /// `catalog::load` refuses this text as a secret shape (or a private address): the message
    /// names the shape, so the closed schema is not what refused it.
    fn load_refuses_as_secret(text: &str) -> bool {
        match load("lnd", text) {
            Ok(_) => false,
            Err(e) => {
                let m = e.message();
                m.contains("secret shape") || m.contains("IPv6 address")
            }
        }
    }

    /// The shipped LND entry with its `summary` line replaced.
    fn lnd_with_summary(line: &str) -> String {
        let old = "summary = \"Lightning Labs' Lightning Network node.\"";
        assert!(LND.contains(old), "the LND summary line moved");
        LND.replace(old, line)
    }

    #[test]
    fn round_19_named_cases_are_refused_by_load() {
        let q58 = "q".repeat(58);
        let hex = "0123456789abcdef";
        let key = hex.repeat(4);
        // Codex r18 HIGH 1: an nsec split over two comments.
        let doc = format!("{LND}\n# ns\n# ec1{q58}\n");
        assert!(load_refuses_as_secret(&doc), "nsec over two comments");
        // Codex r18 HIGH 2: 31 hex digits and an escaped one in the value, 32 in the comment.
        let doc = lnd_with_summary(&format!(
            "summary = \"{}\\u0061\" # {}",
            &key[..31],
            &key[..32]
        ));
        assert!(load_refuses_as_secret(&doc), "an escaped digit at the join");
        // Codex r18 MEDIUM: a 40-hex comment behind an underscore.
        let doc = format!("{LND}\n# tag_{}\n", &key[..40]);
        assert!(load_refuses_as_secret(&doc), "40 hex in a comment");
        // Top-level quoted keys (Neon r18 MEDIUM 1, Codex r18 LOW).
        let doc = format!("\"{}\" = 1\n{LND}", &key[..40]);
        assert!(load_refuses_as_secret(&doc), "a 40-hex top-level key");
        let doc = format!("\"\\u006esec1{q58}\" = 1\n{LND}");
        assert!(
            load_refuses_as_secret(&doc),
            "an escaped nsec top-level key"
        );
        // A comment inside a nested array (Neon r18 MEDIUM 2).
        let doc = format!(
            "{LND}\nnest = [\n  [ # {}\n    \"x\",\n  ],\n]\n",
            &key[..40]
        );
        assert!(
            load_refuses_as_secret(&doc),
            "40 hex in a nested array comment"
        );
        // The 40-hex fingerprint of a signing key stays allowed as a value.
        let doc = format!(
            "{LND}\n[[signing.keys]]\nwho = \"x\"\nfingerprint = \"{}\"\n",
            &key[..40]
        );
        assert!(
            scanned(&doc).is_ok(),
            "the shipped fingerprint shape was refused: {:?}",
            scanned(&doc).err()
        );
        // And plain text is clean.
        assert!(scanned(LND).is_ok(), "the shipped LND entry was refused");
    }

    #[test]
    fn round_19_split_across_the_value_and_its_comment_is_refused() {
        // Opus r18 M1: both inputs, with a TOML escape in the value.
        let doc = "format = 1\nsummary = \"0123456789abcdef00123456789abcde\" # 0123456789abcdef0123456789abcdef\n";
        assert!(scanned(doc).is_err(), "hex over a value and a comment");
        let doc = "format = 1\nsummary = \"able ability able about above ab\\u0073ent\" # absorb abstract absurd abuse access accident\n";
        assert!(scanned(doc).is_err(), "seed over a value and a comment");
        let doc = "format = 1\nsummary = \"\"\"able ability able about above ab\\\nsent\"\"\" # absorb abstract absurd abuse access accident\n";
        assert!(
            scanned(doc).is_err(),
            "seed over a continued value and a comment"
        );
        let doc = "format = 1\nsummary = \"0123456789abcdef\\u003123456789abcdef\" # 0123456789abcdef0123456789abcdef\n";
        assert!(
            scanned(doc).is_err(),
            "hex over an escaped value and a comment"
        );
        let doc = "format = 1\nsummary = \"nsec1\" # qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq\n";
        assert!(scanned(doc).is_err(), "nsec over a value and a comment");
    }

    #[derive(Clone, Copy, Debug)]
    enum Kind {
        Nsec,
        Hex64,
        Hex40,
        Seed,
        Xprv,
        Invoice,
    }

    #[derive(Clone, Copy, Debug)]
    enum Place {
        Header,
        QuotedKey,
        BareKey,
        Value,
        ArrayElem,
        NestedElem,
        InlineValue,
        Comment,
        ValueThenComment,
        TwoComments,
        TwoCommentsApart,
        KeyThenValue,
    }

    const KINDS_ALL: [Kind; 6] = [
        Kind::Nsec,
        Kind::Hex64,
        Kind::Hex40,
        Kind::Seed,
        Kind::Xprv,
        Kind::Invoice,
    ];
    const PLACES_ALL: [Place; 12] = [
        Place::Header,
        Place::QuotedKey,
        Place::BareKey,
        Place::Value,
        Place::ArrayElem,
        Place::NestedElem,
        Place::InlineValue,
        Place::Comment,
        Place::ValueThenComment,
        Place::TwoComments,
        Place::TwoCommentsApart,
        Place::KeyThenValue,
    ];

    /// A synthetic secret of `kind` made of the random `bytes`, and its two halves.
    fn secret_parts(kind: Kind, bytes: &[u8; 64], cut: usize) -> (String, String, String) {
        let pick = |alphabet: &str, n: usize| -> String {
            let a = alphabet.as_bytes();
            bytes
                .iter()
                .take(n)
                .map(|b| char::from(a[usize::from(*b) % a.len()]))
                .collect()
        };
        let whole = match kind {
            Kind::Nsec => format!("nsec1{}", pick(BECH32, 58)),
            Kind::Hex64 => pick("0123456789abcdef", 64),
            Kind::Hex40 => pick("0123456789abcdef", 40),
            Kind::Xprv => format!("xprv{}", pick(BASE58, 40)),
            Kind::Invoice => format!("lnbc1{}", pick(BECH32, 30)),
            Kind::Seed => WORDS.join(" "),
        };
        if matches!(kind, Kind::Seed) {
            let at = 1 + cut % 11;
            let (a, b) = WORDS.split_at(at);
            return (whole, a.join(" "), b.join(" "));
        }
        let at = 1 + cut % (whole.len() - 1);
        let (a, b) = whole.split_at(at);
        (whole.clone(), a.to_string(), b.to_string())
    }

    /// A valid TOML document with the secret at `place`, `depth` tables down.
    fn secret_document(
        kind: Kind,
        place: Place,
        depth: usize,
        bytes: &[u8; 64],
        cut: usize,
    ) -> String {
        let (s, a, b) = secret_parts(kind, bytes, cut);
        let prefix = (0..depth)
            .map(|i| format!("t{i}"))
            .collect::<Vec<_>>()
            .join(".");
        let (open, sep) = if prefix.is_empty() {
            (String::new(), String::new())
        } else {
            (format!("[{prefix}]\n"), format!("{prefix}."))
        };
        let seed = matches!(kind, Kind::Seed);
        let nest = |inner: &str| {
            (0..=depth).fold(format!("\"{inner}\""), |acc, _| format!("[\"y\", {acc}]"))
        };
        let body = match place {
            Place::Header => format!("[{sep}\"{s}\"]\nk = 1\n"),
            Place::QuotedKey => format!("{open}\"{s}\" = 1\n"),
            Place::BareKey if seed => format!("{open}\"{s}\" = 1\n"),
            Place::BareKey => format!("{open}{s} = 1\n"),
            Place::Value => format!("{open}k = \"{s}\"\n"),
            Place::ArrayElem => format!("{open}k = [\"x\", \"{s}\"]\n"),
            Place::NestedElem => format!("{open}k = {}\n", nest(&s)),
            Place::InlineValue => format!("{open}k = {{ a = 1, b = {{ c = \"{s}\" }} }}\n"),
            Place::Comment => format!("{open}k = 1 # {s}\n"),
            Place::ValueThenComment => format!("{open}k = \"{a}\" # {b}\n"),
            Place::TwoComments => format!("{open}# {a}\n# {b}\nk = 1\n"),
            Place::TwoCommentsApart => format!("{open}k = 1 # {a}\nk2 = \"v\" # {b}\n"),
            Place::KeyThenValue if seed => format!("{open}\"{a}\" = \"{b}\"\n"),
            Place::KeyThenValue => format!("{open}{a} = \"{b}\"\n"),
        };
        format!("format = 1\n{body}")
    }

    #[test]
    fn round_19_a_secret_in_any_position_is_refused_as_a_secret_shape() {
        let strategy = (
            0usize..KINDS_ALL.len(),
            0usize..PLACES_ALL.len(),
            0usize..4,
            any::<[u8; 64]>(),
            any::<usize>(),
        );
        let result =
            TestRunner::new(proptest_config(512)).run(&strategy, |(k, p, depth, bytes, cut)| {
                let (kind, place) = (KINDS_ALL[k], PLACES_ALL[p]);
                let doc = secret_document(kind, place, depth, &bytes, cut);
                prop_assert!(
                    toml::from_str::<Table>(&doc).is_ok(),
                    "the generated document is not TOML: {kind:?} {place:?}"
                );
                let Err(e) = scan_secret_shapes(&doc) else {
                    return Err(TestCaseError::fail(format!(
                        "accepted: {kind:?} {place:?} depth {depth}"
                    )));
                };
                prop_assert!(
                    e.message().contains("secret shape"),
                    "refused, but not as a secret shape: {kind:?} {place:?}"
                );
                Ok(())
            });
        assert!(result.is_ok(), "the placement property failed: {result:?}");
    }

    #[test]
    fn round_19_plain_documents_are_clean() {
        let doc =
            "format = 1\nname = \"LND\" # a note\n[a.b]\nk = [[\"x\", 1], { w = 'l' }] # fine\n";
        assert!(
            scan_secret_shapes(doc).is_ok(),
            "a plain document was refused"
        );
    }

    #[test]
    fn round_19_display_text_checks_every_address_start() {
        // Opus r18 M3, Codex r18 MEDIUM: a long label, and a documentation address first.
        let long = format!("{}fd00::1", "a:".repeat(30));
        for text in [long.as_str(), "2001:db8::1:fd00::1"] {
            let doc = format!("format = 1\nsummary = \"{text}\"\n");
            assert!(
                matches!(scanned(&doc), Err(e) if e.contains("IPv6")),
                "a private address was accepted"
            );
        }
        for text in ["2001:db8::1", "Endpoint:2001:db8::1"] {
            let doc = format!("format = 1\nsummary = \"{text}\"\n");
            assert!(scanned(&doc).is_ok(), "the documentation range was refused");
        }
    }

    // ---- Round 20: the scan's job is honest pastes ----

    /// Synthetic pasted tokens, one per well-known format (built from a fake body; no real key).
    fn pasted_tokens() -> Vec<String> {
        let q = |n: usize| "q".repeat(n);
        let uq = |n: usize| "Q".repeat(n);
        let mut v = vec![
            format!("sk-{}", q(24)),
            format!("SK-{}", q(24)),
            format!("sk_live_{}", q(24)),
            format!("sk_test_{}", q(24)),
            format!("rk_live_{}", q(24)),
            format!("rk_test_{}", "Q7m".repeat(8)),
            format!("SK_LIVE_{}", q(24)),
            format!("github_pat_{}", q(30)),
            format!("glpat-{}", q(20)),
            format!("AKIA{}", uq(16)),
            format!("ASIA{}", uq(16)),
            format!("AIza{}", q(35)),
            format!("AgE{}", q(30)),
            format!("AgF{}", q(29) + "/"),
        ];
        for k in ["ghp", "gho", "ghs", "ghu", "ghr"] {
            v.push(format!("{k}_{}", q(36)));
        }
        v.push(format!("GHP_{}", q(36)));
        for k in ["a", "b", "p", "r"] {
            v.push(format!("xox{k}-{}", q(12)));
        }
        v
    }

    #[test]
    fn round_20_a_pasted_token_is_refused_by_load_and_by_the_build_scan() {
        for (i, token) in pasted_tokens().into_iter().enumerate() {
            let docs = [
                (
                    "summary",
                    lnd_with_summary(&format!("summary = \"{token}\"")),
                ),
                ("comment", format!("{LND}\n# {token}\n")),
                (
                    "array element",
                    format!("{LND}\nnest = [\"x\", \"{token}\"]\n"),
                ),
                ("key", format!("\"{token}\" = 1\n{LND}")),
            ];
            for (place, doc) in docs {
                assert!(load_refuses_as_secret(&doc), "case {i}: {place}");
                assert!(credential_line(&doc) != 0, "case {i}: {place}");
            }
        }
    }

    #[test]
    fn round_20_text_that_resembles_a_token_prefix_is_accepted() {
        for text in [
            "risk-free and task-list",
            "ghost_town",
            "Ghost_town of the north",
            "a risk-averse flask-lite approach",
        ] {
            let doc = format!("format = 1\nsummary = \"{text}\"\n# {text}\n");
            assert!(scanned(&doc).is_ok(), "ordinary text was refused");
            assert_eq!(credential_line(&doc), 0, "ordinary text was refused");
        }
    }

    #[test]
    fn round_20_display_text_refuses_every_address_start_and_complete_parses_only() {
        for text in ["2001:db8::fd00::1", "peer_10.0.0.1", "x:10.0.0.1"] {
            let doc = format!("format = 1\nsummary = \"{text}\"\n");
            assert!(
                matches!(scanned(&doc), Err(e) if e.contains("IPv6") || e.contains("IPv4")),
                "a private address was accepted"
            );
        }
        for text in [
            "2001:db8::1",
            "203.0.113.7",
            "Endpoint:2001:db8::1",
            "1.2.3.4.5 is not an address",
        ] {
            let doc = format!("format = 1\nsummary = \"{text}\"\n");
            let ok = scanned(&doc).is_ok();
            // `1.2.3.4.5` holds a dotted quad at its start, so it is refused: false refusals are
            // accepted. The other three are documentation literals.
            assert_eq!(ok, !text.starts_with("1.2.3.4"), "wrong verdict for a case");
        }
        for (i, comment) in [
            "# peer 10.0.0.1",
            "# my node 192.168.1.10",
            "# 172.16.0.5:9735",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                load_refuses_as_secret(&format!("{LND}\n{comment}\n")),
                "comment {i}"
            );
        }
        assert!(
            load("lnd", &format!("{LND}\n# docs 203.0.113.7\n")).is_ok(),
            "documentation comment"
        );
    }

    // ---- Round 21: close the remaining honest-paste gaps ----

    type ShapeSample = (&'static str, fn() -> String);

    const SHAPE_SAMPLES: &[ShapeSample] = &[
        ("extended key (xpub/xprv family)", || {
            format!("xpub{}", "Q".repeat(24))
        }),
        ("nsec", || format!("nsec1{}", "q".repeat(24))),
        (SEED_SHAPE, || WORDS.join(" ")),
        ("long hex (macaroon, key or hash)", || "ab".repeat(32)),
        (PASTED_TOKEN_SHAPE, || format!("ASIA{}", "Q".repeat(16))),
        ("onion address", || "qqqq.onion".into()),
        ("private key block", || "-----BEGIN PRIVATE KEY-----".into()),
        ("Lightning invoice", || format!("lnbc1{}", "q".repeat(10))),
        ("Cashu token", || format!("cashuA{}", "q".repeat(12))),
        ("high-entropy token", || "Aa1".repeat(14)),
        ("IPv4 address", || "10.0.0.1".into()),
        ("IPv6 address", || "fd00::1".into()),
    ];

    #[test]
    fn round_21_every_shape_is_refused_in_every_position() {
        for (name, _) in SHAPES {
            assert!(
                SHAPE_SAMPLES.iter().any(|(sample, _)| *sample == name),
                "missing sample for {name}"
            );
        }
        for (name, sample) in SHAPE_SAMPLES {
            let s = sample();
            for (place, doc) in [
                ("summary", lnd_with_summary(&format!("summary = \"{s}\""))),
                ("key", format!("\"{s}\" = 1\n{LND}")),
                ("array element", format!("{LND}\nnest = [\"x\", \"{s}\"]\n")),
                (
                    "inline-table value",
                    format!("{LND}\nnest = {{ k = \"{s}\" }}\n"),
                ),
                ("whole-line comment", format!("{LND}\n# {s}\n")),
                (
                    "trailing comment",
                    lnd_with_summary(&format!("summary = \"ok\" # {s}")),
                ),
            ] {
                assert!(load_refuses_as_secret(&doc), "{name}: {place}");
            }
        }
    }

    #[test]
    fn round_21_wif_shapes_are_refused_and_ordinary_text_is_not() {
        for (i, token) in [
            format!("5{}", "H".repeat(50)),
            format!("9{}", "H".repeat(50)),
            format!("K{}", "Q".repeat(51)),
            format!("L{}", "Q".repeat(51)),
            format!("c{}", "Q".repeat(51)),
            format!("profile_K{}", "Q".repeat(51)),
        ]
        .into_iter()
        .enumerate()
        {
            for (place, doc) in [
                (
                    "summary",
                    lnd_with_summary(&format!("summary = \"{token}\"")),
                ),
                ("comment", format!("{LND}\n# {token}\n")),
                (
                    "array element",
                    format!("{LND}\nnest = [\"x\", \"{token}\"]\n"),
                ),
                ("key", format!("\"{token}\" = 1\n{LND}")),
            ] {
                assert!(load_refuses_as_secret(&doc), "case {i}: {place}");
                assert!(credential_line(&doc) != 0, "case {i}: {place}");
            }
        }
        for (i, text) in [
            format!("K{}", "Q".repeat(50)),
            format!("K{}", "Q".repeat(52)),
            format!("5{}", "H".repeat(49)),
            format!("5{}", "H".repeat(51)),
            "Q".repeat(52),
            format!("K{}l{}", "Q".repeat(25), "Q".repeat(25)),
            "Keep the node on a quiet network".into(),
        ]
        .into_iter()
        .enumerate()
        {
            for (place, doc) in [
                ("summary", format!("format = 1\nsummary = \"{text}\"\n")),
                ("comment", format!("format = 1\n# {text}\n")),
            ] {
                assert!(scanned(&doc).is_ok(), "case {i}: {place}");
                assert!(credential_line(&doc) == 0, "case {i}: {place}");
            }
        }
    }

    #[test]
    fn round_21_aws_key_ids_are_refused_wherever_pasted() {
        for (i, prefix) in ["AKIA", "ASIA"].into_iter().enumerate() {
            let id = format!("{prefix}{}", "Q7".repeat(8));
            for (place, doc) in [
                ("profile comment", format!("{LND}\n# profile_{id}\n")),
                (
                    "profile summary",
                    lnd_with_summary(&format!("summary = \"profile_{id}\"")),
                ),
                ("prefixed comment", format!("{LND}\n# x{id}\n")),
                ("suffixed comment", format!("{LND}\n# {id}_backup\n")),
            ] {
                assert!(load_refuses_as_secret(&doc), "case {i}: {place}");
                assert!(credential_line(&doc) != 0, "case {i}: {place}");
            }
            let (first, last) = id.split_at(10);
            let doc = lnd_with_summary(&format!("summary = \"{first}\" # {last}"));
            assert!(
                load_refuses_as_secret(&doc),
                "case {i}: split summary and comment"
            );
        }
        for (i, text) in [
            "Servers in Asia and Europe",
            "ASIA-PACIFIC region",
            "Akia valley",
        ]
        .into_iter()
        .enumerate()
        {
            for (place, doc) in [
                ("summary", format!("format = 1\nsummary = \"{text}\"\n")),
                ("comment", format!("format = 1\n# {text}\n")),
            ] {
                assert!(scanned(&doc).is_ok(), "case {i}: {place}");
                assert!(credential_line(&doc) == 0, "case {i}: {place}");
            }
        }
    }

    #[test]
    fn round_21_ipv4_after_a_host_label_dot_is_refused() {
        for (i, (text, accepted)) in [
            ("relay.10.0.0.1.nip.io", false),
            ("node.192.168.1.10", false),
            (".10.0.0.1", false),
            ("relay.203.0.113.7.nip.io", true),
            ("see v32.1.0 notes", true),
            ("blob/v32.1/src", true),
            ("lnd v0.18.3", true),
            // These retain the documented false refusals.
            ("1.2.3.4.5 is not an address", false),
            ("v1.0.0.1-beta", false),
        ]
        .into_iter()
        .enumerate()
        {
            for (place, doc) in [
                ("summary", format!("format = 1\nsummary = \"{text}\"\n")),
                ("comment", format!("format = 1\n# {text}\n")),
            ] {
                assert!(scanned(&doc).is_ok() == accepted, "case {i}: {place}");
            }
        }
        assert!(
            load_refuses_as_secret(&format!("{LND}\n# relay.10.0.0.1.nip.io\n")),
            "LND comment"
        );
    }

    #[test]
    fn round_22_mini_private_keys_are_refused() {
        for (i, token) in [
            format!("S{}", "Q".repeat(29)),
            format!("S{}", "Q".repeat(21)),
            format!("S{}115W", "Q".repeat(25)),
        ]
        .into_iter()
        .enumerate()
        {
            for (place, doc) in [
                (
                    "summary",
                    lnd_with_summary(&format!("summary = \"{token}\"")),
                ),
                ("comment", format!("{LND}\n# {token}\n")),
                (
                    "array element",
                    format!("{LND}\nnest = [\"x\", \"{token}\"]\n"),
                ),
                ("key", format!("\"{token}\" = 1\n{LND}")),
            ] {
                assert!(load_refuses_as_secret(&doc), "case {i}: {place}");
                assert!(credential_line(&doc) != 0, "case {i}: {place}");
            }
        }
        for (i, text) in [
            format!("S{}", "Q".repeat(28)),
            format!("S{}", "Q".repeat(30)),
            format!("S{}", "Q".repeat(20)),
            format!("T{}", "Q".repeat(29)),
            format!("S{}l{}", "Q".repeat(14), "Q".repeat(14)),
            "Signet and regtest only".into(),
        ]
        .into_iter()
        .enumerate()
        {
            for (place, doc) in [
                ("summary", format!("format = 1\nsummary = \"{text}\"\n")),
                ("comment", format!("format = 1\n# {text}\n")),
            ] {
                assert!(scanned(&doc).is_ok(), "case {i}: {place}");
                assert!(credential_line(&doc) == 0, "case {i}: {place}");
            }
        }
    }

    fn round_23_token_documents(token: &str) -> [(&'static str, String); 4] {
        [
            ("summary", lnd_with_summary(&format!("summary = '{token}'"))),
            ("comment", format!("{LND}\n# {token}\n")),
            ("array element", format!("{LND}\nextra = ['{token}']\n")),
            (
                "inline table",
                format!("{LND}\nextra = {{ note = '{token}' }}\n"),
            ),
        ]
    }

    #[test]
    fn round_23_values_after_secret_names_are_refused() {
        for (i, token) in [
            format!("X-Api-Key: {}", "ab12".repeat(8)),
            format!("api_key = {}", "Q7m2".repeat(5)),
            format!("Authorization: Bearer {}", "Zx9".repeat(7)),
            "password: hunter2hunter2hunter2".into(),
            format!("token={}", "a1".repeat(10)),
        ]
        .into_iter()
        .enumerate()
        {
            for (place, doc) in round_23_token_documents(&token) {
                assert!(load_refuses_as_secret(&doc), "case {i} {place}");
                assert!(credential_line(&doc) != 0, "case {i} {place}");
            }
        }

        let body = "Q7m2".repeat(5);
        for (i, (place, doc, raw)) in [
            ("assignment", format!("{LND}\napi_key = \"{body}\"\n"), true),
            (
                "decoded assignment",
                format!("{LND}\n\"api\\u005fkey\" = \"\\u0051{}\"\n", &body[1..]),
                false,
            ),
            (
                "decoded key",
                format!("\"X-Api-Key: \\u0051{}\" = 1\n{LND}", &body[1..]),
                false,
            ),
            (
                "decoded inline table",
                format!("{LND}\nextra = {{ \"api\\u005fkey\" = \"{body}\" }}\n"),
                false,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(load_refuses_as_secret(&doc), "case {i} {place}");
            assert!((credential_line(&doc) != 0) == raw, "case {i} {place}");
        }

        for (i, text) in [
            "token_path is /data/lnd",
            "auth = \"macaroon\"",
            "password: not needed on regtest",
            "api_key is optional",
            "secret: see the README",
            "token: abcdefghijklmnopqrstu",
            "token: 12345678901234567890",
            "api_key: ab12",
            "tokenizer2024abcdefghij",
        ]
        .into_iter()
        .enumerate()
        {
            for (place, doc) in [
                ("summary", lnd_with_summary(&format!("summary = '{text}'"))),
                ("comment", format!("{LND}\n# {text}\n")),
            ] {
                assert!(load("lnd", &doc).is_ok(), "case {i} {place}");
                assert!(credential_line(&doc) == 0, "case {i} {place}");
            }
        }
    }

    #[test]
    fn round_23_native_age_secret_keys_are_refused() {
        let upper = format!("AGE-SECRET-KEY-1{}", "Q".repeat(58));
        for (i, token) in [upper.to_ascii_lowercase(), upper].into_iter().enumerate() {
            for (place, doc) in round_23_token_documents(&token) {
                assert!(load_refuses_as_secret(&doc), "case {i} {place}");
                assert!(credential_line(&doc) != 0, "case {i} {place}");
            }
        }
    }

    #[test]
    fn round_23_telegram_bot_tokens_are_refused() {
        let body = format!("{}XY", "Q7m".repeat(11));
        for (i, token) in [
            format!("123456789:{body}"),
            format!("https://api.telegram.org/bot123456789:{body}/sendMessage"),
        ]
        .into_iter()
        .enumerate()
        {
            for (place, doc) in round_23_token_documents(&token) {
                assert!(load_refuses_as_secret(&doc), "case {i} {place}");
                assert!(credential_line(&doc) != 0, "case {i} {place}");
            }
        }

        for (i, text) in [
            "10:30:45".into(),
            "port 9735: a note about the new local network service".into(),
            format!("123456789:{}", &body[..34]),
            format!("123456789:{body}Z"),
        ]
        .into_iter()
        .enumerate()
        {
            for (place, doc) in round_23_token_documents(&text) {
                assert!(scanned(&doc).is_ok(), "case {i} {place}");
                assert!(credential_line(&doc) == 0, "case {i} {place}");
            }
        }
    }

    #[test]
    fn round_24_ipv6_candidates_include_ipv4_tails() {
        for (i, (address, accepted)) in [
            ("fd00:0:0:0:0:0:192.0.2.1", false),
            ("fd00::192.0.2.1", false),
            ("::ffff:10.0.0.1", false),
            ("2001:db8::192.0.2.1", true),
            // The mapped literal is outside 2001:db8::/32, even with a documentation tail.
            ("::ffff:203.0.113.7", false),
        ]
        .into_iter()
        .enumerate()
        {
            for (place, doc) in [
                (
                    "summary",
                    lnd_with_summary(&format!("summary = '{address}'")),
                ),
                ("comment", format!("{LND}\n# {address}\n")),
            ] {
                assert!(scanned(&doc).is_ok() == accepted, "case {i}: {place}");
                let loaded = load("lnd", &doc);
                assert!(loaded.is_ok() == accepted, "case {i}: {place}");
                if !accepted {
                    assert!(
                        matches!(loaded, Err(e) if e.message().contains("secret shape")),
                        "case {i}: {place}"
                    );
                }
            }
        }
    }

    #[test]
    fn round_24_node_operator_password_names_are_refused() {
        let password = "Zq7".repeat(6);
        let key = "ab12".repeat(8);
        let value = "Q7m2".repeat(5);
        for (i, token) in [
            format!("rpcpassword={password}"),
            format!("bitcoind.rpcpass={password}"),
            format!("rpcauth=user:{key}"),
            format!(r#""adminkey": "{key}""#),
            format!("inkey={key}"),
            format!(r#"api_key = ["{value}"]"#),
            format!(r#"api_key = {{ first = "none", second = "{value}" }}"#),
        ]
        .into_iter()
        .enumerate()
        {
            for (place, doc) in round_23_token_documents(&token).into_iter().take(3) {
                assert!(load_refuses_as_secret(&doc), "case {i}: {place}");
                assert!(credential_line(&doc) != 0, "case {i}: {place}");
            }
        }

        let doc = format!(
            "{LND}\n\"api\\u005fkey\" = [\"some \\\"text\", \"\\u0051{}\"]\n",
            &value[1..]
        );
        assert!(credential_line(&doc) == 0, "case 0: decoded assignment");
        assert!(
            matches!(scanned(&doc), Err(e) if e.starts_with("the document has a secret shape")),
            "case 0: decoded assignment"
        );

        for (i, token) in ["rpcpassword is set in bitcoin.conf", "rpcuser=regtest"]
            .into_iter()
            .enumerate()
        {
            for (place, doc) in round_23_token_documents(token).into_iter().take(3) {
                assert!(scanned(&doc).is_ok(), "case {i}: {place}");
                assert!(credential_line(&doc) == 0, "case {i}: {place}");
            }
        }
    }

    #[test]
    fn round_25_named_values_start_after_spaces_and_quotes() {
        let value = "Q7m2".repeat(5);
        for (i, assignment) in [
            format!(r#"api_key = " {value}""#),
            format!(r#"api_key = '"{value}"'"#),
            format!(r#"api_key = [" {value}"]"#),
        ]
        .into_iter()
        .enumerate()
        {
            let summary = assignment.replace('"', "\\\"");
            for (place, doc) in [
                (
                    "summary",
                    lnd_with_summary(&format!(r#"summary = "{summary}""#)),
                ),
                ("comment", format!("{LND}\n# {assignment}\n")),
                ("assignment", format!("{LND}\n{assignment}\n")),
            ] {
                assert!(load_refuses_as_secret(&doc), "case {i}: {place}");
            }
        }

        let doc = format!("{LND}\napi_key = \"\"\"\n  {value}\n\"\"\"\n");
        assert!(load_refuses_as_secret(&doc), "case 3: multiline assignment");
    }

    #[test]
    fn round_25_comment_collections_do_not_hide_assignments() {
        let value = "Q7m2".repeat(5);
        for (i, tail) in [
            format!("# token = [\n# ]\n# api_key = [\"{value}\"]\n"),
            format!("# token = [see the docs\napi_key = [\"{value}\"]\n"),
        ]
        .into_iter()
        .enumerate()
        {
            let doc = format!("{LND}\n{tail}");
            assert!(load_refuses_as_secret(&doc), "case {i}: catalog");
        }
    }

    #[test]
    fn round_26_container_keys_bind_the_connection() {
        let container = reply("fake-container");
        let key = |connection: &str, daemon: &str| {
            EndpointKey::for_container("docker", connection, &reply(daemon), &container)
        };
        for (i, ((conn_a, daemon_a), (conn_b, daemon_b))) in [
            (("a", "fake-daemon"), ("b", "fake-daemon")),
            (("X", "R:Z"), ("Z:X", "R")),
        ]
        .into_iter()
        .enumerate()
        {
            let (Some(a), Some(b)) = (key(conn_a, daemon_a), key(conn_b, daemon_b)) else {
                panic!("case {i}: container keys");
            };
            assert!(a != b, "case {i}: key comparison");
        }
        for (i, connection) in ["", &"a".repeat(129), "fake connection"]
            .into_iter()
            .enumerate()
        {
            assert!(
                key(connection, "fake-daemon").is_none(),
                "case {i}: connection"
            );
        }
    }

    #[test]
    fn round_22_ipv4_after_a_digit_ending_label_is_refused() {
        for (i, (text, accepted)) in [
            ("relay2024.10.0.0.1.nip.io", false),
            ("node7.192.168.1.10", false),
            ("host-2024.10.0.0.1", false),
            ("see v32.1.0 notes", true),
            ("blob/v32.1/src", true),
            ("lnd v0.18.3", true),
            ("relay.203.0.113.7.nip.io", true),
            ("1.2.3.4.5 is not an address", false),
            ("v1.0.0.1-beta", false),
        ]
        .into_iter()
        .enumerate()
        {
            for (place, doc) in [
                ("summary", format!("format = 1\nsummary = \"{text}\"\n")),
                ("comment", format!("format = 1\n# {text}\n")),
            ] {
                assert!(scanned(&doc).is_ok() == accepted, "case {i}: {place}");
            }
        }
        assert!(
            load_refuses_as_secret(&format!("{LND}\n# relay2024.10.0.0.1.nip.io\n")),
            "case 0: LND comment"
        );
    }

    #[test]
    fn round_21_documentation_exception_needs_a_containing_documentation_parse() {
        let long = format!("{}fd00::1", "a:".repeat(30));
        for (i, text) in [
            "2001:db8:1:2:3:4:fd00:0::1",
            "2001:db8:1:2:3:4:5:6:fd00::1",
            "fd00::1:2001:db8::1",
            "2001:db8::fd00::1",
            "2001:db8::1:fd00::1",
            &long,
        ]
        .into_iter()
        .enumerate()
        {
            let doc = format!("format = 1\nsummary = \"{text}\"\n");
            assert!(
                matches!(scanned(&doc), Err(e) if e.contains("IPv6")),
                "refused case {i}"
            );
        }
        for (i, text) in [
            "2001:db8::1",
            "Endpoint:2001:db8::1",
            "2001:db8:1:2:3:4:5:6",
            "[2001:db8::1]:9735",
            "at 2001:db8::1: the node",
            "2001:db8::1:9735",
            "10:30:45",
        ]
        .into_iter()
        .enumerate()
        {
            let doc = format!("format = 1\nsummary = \"{text}\"\n");
            assert!(scanned(&doc).is_ok(), "accepted case {i}");
        }
        assert!(
            load_refuses_as_secret(&format!("{LND}\n# 2001:db8:1:2:3:4:fd00:0::1\n")),
            "LND comment"
        );
    }

    #[test]
    fn what_needs_a_toml_decoder_is_the_loaders_job() {
        // The byte layer does not decode escapes or continuations, so these are caught only at
        // load time (and by the CI test that loads every embedded file).
        for (label, doc) in [
            (
                "a unicode escape inside a word",
                "format = 1\nnote = \"abandon ability able about above ab\\u0073ent absorb abstract absurd abuse access accident\"\n",
            ),
            (
                "a line continuation inside a word",
                "format = 1\nlicence = \"\"\"abandon ability able about above ab\\\nsent absorb abstract absurd abuse access accident\"\"\"\n",
            ),
        ] {
            assert!(
                credential_line(doc) == 0,
                "{label}: the byte layer is not meant to decode this"
            );
            assert!(
                matches!(scanned(doc), Err(e) if e.contains("seed-phrase-like words")),
                "{label}: the loader accepted a seed"
            );
        }
    }
}
