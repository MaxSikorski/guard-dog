//! The fake lab: one loopback fake per lab service, replaying a recorded lab's
//! bodies with its recorded heads (status, media type and Bitcoin Core's 401
//! challenge), LND and Core Lightning over TLS with certificates generated
//! here, the test credentials (fixed `gdsensorcanary-` strings, never
//! secrets), and a client routed to the fakes.
//!
//! The fakes answer by credential value, as the real services do: Bitcoin
//! Core sends the 401 challenge to a request with no login and 401 to a wrong
//! one; LND's version needs the test macaroon and Core Lightning's `getinfo`
//! the test rune. Each fake logs every request it read and counts every
//! connection, a pinned handshake with no request included.

use super::creds::{hex, lnd_id, macaroon_bytes, rune_text};
use gd_core::catalog::{self, Catalog};
use gd_core::{Backend, Timestamp};
use gd_sensors::{
    creds::{BitcoindLogin, ClnAccess, LndAccess, SensorCredentials},
    dial::LoopbackDial,
    http::{AuthKind, Client, Limits},
    scan::{ScanReport, scan},
    target::{LabHost, LabTarget},
};
use rustls::{
    ServerConfig, ServerConnection, StreamOwned,
    crypto::ring::default_provider,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, TcpListener},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

pub const BITCOIND: LabTarget = LabTarget {
    host: LabHost::Bitcoind,
    port: 18443,
};
pub const LND: LabTarget = LabTarget {
    host: LabHost::Lnd,
    port: 8080,
};
pub const CLN: LabTarget = LabTarget {
    host: LabHost::Cln,
    port: 3010,
};
pub const NUTSHELL: LabTarget = LabTarget {
    host: LabHost::Nutshell,
    port: 3338,
};
pub const STRFRY: LabTarget = LabTarget {
    host: LabHost::Strfry,
    port: 7777,
};
/// The five lab services, in the order the scan is given them.
pub const LAB: [LabTarget; 5] = [BITCOIND, LND, CLN, NUTSHELL, STRFRY];
/// The catalog id each lab target is.
pub const PRODUCTS: [(LabTarget, &str); 5] = [
    (BITCOIND, "bitcoin-core"),
    (LND, "lnd"),
    (CLN, "core-lightning"),
    (NUTSHELL, "nutshell"),
    (STRFRY, "strfry"),
];
/// The time every test scan passes in.
pub const TIME: Timestamp = Timestamp(1_800_000_000);

// ---------------------------------------------------------------- recordings

/// A recorded lab under `fixtures/`.
#[derive(Clone, Copy, Debug)]
pub enum Recording {
    /// `fixtures/lab-recorded/`.
    Current,
    /// `fixtures/lab-old-recorded/`.
    Old,
}

impl Recording {
    pub fn dir(self) -> PathBuf {
        let name = match self {
            Self::Current => "lab-recorded",
            Self::Old => "lab-old-recorded",
        };
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures")
            .join(name)
    }
}

/// One recorded head: the status, the media type, and the 401's challenge.
#[derive(Clone, Debug, PartialEq)]
pub struct Head {
    pub status: u16,
    pub content_type: String,
    pub www_authenticate: Option<String>,
}

/// Reads `replies/<service>/<call>.head.toml`: one `key = value` per line,
/// `status` an integer, the others quoted strings.
pub fn head(recording: Recording, service: &str, call: &str) -> Head {
    let path = recording
        .dir()
        .join("replies")
        .join(service)
        .join(format!("{call}.head.toml"));
    let text = fs::read_to_string(&path).unwrap();
    let mut status = None;
    let mut content_type = None;
    let mut www_authenticate = None;
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line.split_once('=').unwrap();
        let value = value.trim();
        let quoted = || {
            let quote = value.chars().next().unwrap();
            assert!(matches!(quote, '\'' | '"'), "{path:?}");
            value[1..].strip_suffix(quote).unwrap().to_owned()
        };
        match key.trim() {
            "status" => status = Some(value.parse().unwrap()),
            "content_type" => content_type = Some(quoted()),
            "www_authenticate" => www_authenticate = Some(quoted()),
            _ => panic!("unknown key in recorded head"),
        }
    }
    Head {
        status: status.unwrap(),
        content_type: content_type.unwrap(),
        www_authenticate,
    }
}

/// A recorded body, `replies/<service>/<call>.json`.
pub fn body(recording: Recording, service: &str, call: &str) -> String {
    fs::read_to_string(
        recording
            .dir()
            .join("replies")
            .join(service)
            .join(format!("{call}.json")),
    )
    .unwrap()
}

/// One HTTP/1.1 reply with a fixed length.
pub fn http_reply(status: u16, headers: &[(&str, &str)], body: &str) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status} Fake\r\n");
    for (name, value) in headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    out.into_bytes()
}

/// A JSON reply with status 200.
pub fn json_reply(body: &str) -> Vec<u8> {
    http_reply(200, &[("Content-Type", "application/json")], body)
}

/// A body-less reply with only a status.
pub fn status_reply(status: u16) -> Vec<u8> {
    http_reply(status, &[], "")
}

/// A recorded reply, with its recorded head.
pub fn recorded(recording: Recording, service: &str, call: &str) -> Vec<u8> {
    let head = head(recording, service, call);
    http_reply(
        head.status,
        &[("Content-Type", &head.content_type)],
        &body(recording, service, call),
    )
}

/// Bitcoin Core's recorded 401 challenge.
pub fn challenge(recording: Recording) -> Vec<u8> {
    let head = head(recording, "bitcoind", "challenge");
    let realm = head.www_authenticate.unwrap();
    http_reply(
        head.status,
        &[
            ("Content-Type", &head.content_type),
            ("WWW-Authenticate", &realm),
        ],
        "",
    )
}

// ---------------------------------------------------------------- the fake server

/// One request a fake read.
#[derive(Clone)]
pub struct Seen {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The whole request as it arrived (after TLS).
    pub bytes: Vec<u8>,
}

impl std::fmt::Debug for Seen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Seen(<redacted>)")
    }
}

impl Seen {
    fn read(stream: &mut impl Read) -> Option<Self> {
        let mut reader = BufReader::new(stream);
        let mut bytes = Vec::new();
        let mut line = String::new();
        reader.read_line(&mut line).ok()?;
        bytes.extend_from_slice(line.as_bytes());
        let mut words = line.split_whitespace();
        let method = words.next()?.to_owned();
        let path = words.next()?.to_owned();
        let mut headers = Vec::new();
        let mut len = 0;
        loop {
            line.clear();
            if reader.read_line(&mut line).ok()? == 0 {
                return None;
            }
            bytes.extend_from_slice(line.as_bytes());
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.trim_end_matches("\r\n").split_once(": ")?;
            if name.eq_ignore_ascii_case("Content-Length") {
                len = value.parse().ok()?;
            }
            headers.push((name.to_owned(), value.to_owned()));
        }
        let mut body = vec![0; len];
        reader.read_exact(&mut body).ok()?;
        bytes.extend_from_slice(&body);
        Some(Self {
            method,
            path,
            headers,
            body,
            bytes,
        })
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(seen, _)| seen.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// The JSON-RPC method in the body, if any.
    pub fn rpc_method(&self) -> Option<String> {
        serde_json::from_slice::<serde_json::Value>(&self.body)
            .ok()?
            .get("method")?
            .as_str()
            .map(str::to_owned)
    }
}

/// What a fake does with one request.
pub enum Answer {
    /// Write these bytes, then close.
    Bytes(Vec<u8>),
    /// Write one byte at a time, waiting before each.
    Drip { bytes: Vec<u8>, every: Duration },
    /// Never answer.
    Silent,
    /// Close at once.
    Close,
}

pub type Handler = Arc<dyn Fn(&Seen) -> Answer + Send + Sync>;

enum Mode {
    Answer(Handler),
    /// Write these bytes as soon as a client connects, before reading.
    Greeting(Vec<u8>),
}

/// A loopback server, plain or TLS, serving one request per connection.
pub struct LabFake {
    pub port: u16,
    stop: Arc<AtomicBool>,
    seen: Arc<Mutex<Vec<Seen>>>,
    connections: Arc<AtomicUsize>,
    thread: Option<JoinHandle<()>>,
}

impl LabFake {
    /// `None` when loopback sockets are not allowed here.
    pub fn plain(handler: Handler) -> Option<Self> {
        Self::start(Mode::Answer(handler), None)
    }

    pub fn tls(handler: Handler, cert: &Cert) -> Option<Self> {
        let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.der.clone())],
                PrivateKeyDer::from(PrivatePkcs8KeyDer::from(cert.key.clone())),
            )
            .unwrap();
        Self::start(Mode::Answer(handler), Some(Arc::new(config)))
    }

    /// Plain bytes written on connect, whatever the client sends.
    pub fn greeting(bytes: Vec<u8>) -> Option<Self> {
        Self::start(Mode::Greeting(bytes), None)
    }

    fn start(mode: Mode, tls: Option<Arc<ServerConfig>>) -> Option<Self> {
        let listener = match TcpListener::bind((Ipv4Addr::LOCALHOST, 0)) {
            Ok(listener) => listener,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                eprintln!("loopback fake skipped: {error}");
                return None;
            }
            Err(error) => panic!("could not start loopback fake: {error}"),
        };
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let thread = {
            let (stop, seen, connections) = (stop.clone(), seen.clone(), connections.clone());
            thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut tcp, _)) => {
                            connections.fetch_add(1, Ordering::Relaxed);
                            // An accepted socket inherits the listener's
                            // non-blocking mode on macOS and the BSDs.
                            tcp.set_nonblocking(false).unwrap();
                            tcp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                            tcp.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
                            match (&mode, &tls) {
                                (Mode::Greeting(bytes), _) => {
                                    let _ = tcp.write_all(bytes);
                                    let _ = io::copy(&mut tcp, &mut io::sink());
                                }
                                (Mode::Answer(handler), Some(config)) => serve(
                                    StreamOwned::new(
                                        ServerConnection::new(config.clone()).unwrap(),
                                        tcp,
                                    ),
                                    handler,
                                    &seen,
                                    &stop,
                                ),
                                (Mode::Answer(handler), None) => serve(tcp, handler, &seen, &stop),
                            }
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            thread::park_timeout(Duration::from_millis(2));
                        }
                        Err(error) => panic!("fake accept failed: {error}"),
                    }
                }
            })
        };
        Some(Self {
            port,
            stop,
            seen,
            connections,
            thread: Some(thread),
        })
    }

    pub fn requests(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::Relaxed)
    }
}

impl Drop for LabFake {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            thread.thread().unpark();
            thread.join().unwrap();
        }
    }
}

fn serve(
    mut stream: impl Read + Write,
    handler: &Handler,
    seen: &Mutex<Vec<Seen>>,
    stop: &AtomicBool,
) {
    let Some(request) = Seen::read(&mut stream) else {
        return;
    };
    let answer = handler(&request);
    seen.lock().unwrap().push(request);
    match answer {
        Answer::Bytes(bytes) => {
            let _ = stream.write_all(&bytes).and_then(|()| stream.flush());
        }
        Answer::Drip { bytes, every } => {
            for byte in bytes {
                thread::park_timeout(every);
                if stop.load(Ordering::Relaxed)
                    || stream
                        .write_all(&[byte])
                        .and_then(|()| stream.flush())
                        .is_err()
                {
                    break;
                }
            }
        }
        Answer::Silent => {
            while !stop.load(Ordering::Relaxed) {
                thread::park_timeout(Duration::from_millis(10));
            }
        }
        Answer::Close => {}
    }
}

/// Answers `(method, path)` with fixed bytes, ignoring any credential; 404
/// for anything else.
pub fn routes(routes: Vec<(&'static str, &'static str, Vec<u8>)>) -> Handler {
    Arc::new(move |seen: &Seen| {
        routes
            .iter()
            .find(|(method, path, _)| seen.method == *method && seen.path == *path)
            .map_or_else(
                || Answer::Bytes(status_reply(404)),
                |(_, _, reply)| Answer::Bytes(reply.clone()),
            )
    })
}

// ---------------------------------------------------------------- the five services

/// Bitcoin Core: no login gets the 401 challenge; the test login gets the two
/// recorded replies and 403 for anything else (the canaries); any other
/// login gets 401.
pub fn bitcoind_handler(recording: Recording, creds: &TestCreds) -> Handler {
    let login = format!("Basic {}", creds.basic_wire());
    let challenge = challenge(recording);
    let network = recorded(recording, "bitcoind", "getnetworkinfo");
    let chain = recorded(recording, "bitcoind", "getblockchaininfo");
    Arc::new(move |seen: &Seen| {
        if seen.method != "POST" || seen.path != "/" {
            return Answer::Bytes(status_reply(404));
        }
        Answer::Bytes(match seen.header("Authorization") {
            None => challenge.clone(),
            Some(value) if value == login => match seen.rpc_method().as_deref() {
                Some("getnetworkinfo") => network.clone(),
                Some("getblockchaininfo") => chain.clone(),
                _ => status_reply(403),
            },
            Some(_) => status_reply(401),
        })
    })
}

/// LND: `/v1/state` with no macaroon; `/v2/versioner/version` only with the
/// test macaroon.
pub fn lnd_handler(recording: Recording, creds: &TestCreds) -> Handler {
    let macaroon = creds.macaroon_hex();
    let state = recorded(recording, "lnd", "state");
    let version = recorded(recording, "lnd", "versioner-version");
    Arc::new(move |seen: &Seen| {
        Answer::Bytes(match (seen.method.as_str(), seen.path.as_str()) {
            ("GET", "/v1/state") => state.clone(),
            ("GET", "/v2/versioner/version")
                if seen.header("Grpc-Metadata-macaroon") == Some(macaroon.as_str()) =>
            {
                version.clone()
            }
            ("GET", "/v2/versioner/version") => status_reply(401),
            _ => status_reply(404),
        })
    })
}

/// Core Lightning: `POST /v1/getinfo` only with the test rune (recorded as 201).
pub fn cln_handler(recording: Recording, creds: &TestCreds) -> Handler {
    let rune = creds.rune.clone();
    let info = recorded(recording, "cln", "getinfo");
    Arc::new(move |seen: &Seen| {
        Answer::Bytes(match (seen.method.as_str(), seen.path.as_str()) {
            ("POST", "/v1/getinfo") if seen.header("Rune") == Some(rune.as_str()) => info.clone(),
            ("POST", "/v1/getinfo") => status_reply(401),
            _ => status_reply(404),
        })
    })
}

/// Nutshell: NUT-06 `GET /v1/info`.
pub fn nutshell_handler(recording: Recording) -> Handler {
    routes(vec![(
        "GET",
        "/v1/info",
        recorded(recording, "nutshell", "info"),
    )])
}

/// strfry: NIP-11 `GET /`.
pub fn strfry_handler(recording: Recording) -> Handler {
    routes(vec![("GET", "/", recorded(recording, "strfry", "nip11"))])
}

// ---------------------------------------------------------------- credentials

/// A certificate and its key, generated in the test.
pub struct Cert {
    pub der: Vec<u8>,
    pub key: Vec<u8>,
    pub pem: String,
}

pub fn cert(name: &str) -> Cert {
    let pair = rcgen::generate_simple_self_signed(vec![name.to_owned()]).unwrap();
    let der = pair.cert.der().to_vec();
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64_standard(&der)
    );
    Cert {
        der,
        key: pair.signing_key.serialize_der(),
        pem,
    }
}

/// RFC 4648 base64 with padding.
pub fn base64_standard(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, b)| acc | u32::from(*b) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(TABLE[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The test credentials. Fixed canary strings and test-only builders, never
/// a real secret.
pub struct TestCreds {
    pub user: &'static str,
    pub password: &'static str,
    /// A binary macaroon allowing exactly `info:read`, with a canary caveat.
    pub macaroon: Vec<u8>,
    /// A rune limited to `getinfo` with no parameters.
    pub rune: String,
}

impl TestCreds {
    pub fn new() -> Self {
        Self {
            user: "gdsensorcanary-user",
            password: "gdsensorcanary-password-7f3a",
            macaroon: macaroon_bytes(
                &lnd_id(&[("info", &["read"])]),
                &[b"gdsensorcanary-caveat"],
                &[],
            ),
            rune: rune_text("=0&method=getinfo&pnum=0", false),
        }
    }

    /// `Authorization: Basic`'s value after `Basic `.
    pub fn basic_wire(&self) -> String {
        base64_standard(format!("{}:{}", self.user, self.password).as_bytes())
    }

    /// The macaroon as sent: lower-case hex.
    pub fn macaroon_hex(&self) -> String {
        hex(&self.macaroon)
    }

    /// Every form a credential is given or sent in.
    pub fn wire_forms(&self) -> Vec<String> {
        vec![
            self.password.to_owned(),
            self.basic_wire(),
            self.macaroon_hex(),
            self.rune.clone(),
        ]
    }

    pub fn login(&self) -> BitcoindLogin {
        BitcoindLogin::new(self.user.as_bytes(), self.password.as_bytes()).unwrap()
    }

    pub fn lnd(&self, cert: &Cert) -> LndAccess {
        LndAccess::new(&self.macaroon, cert.pem.as_bytes()).unwrap()
    }

    pub fn cln(&self, cert: &Cert) -> ClnAccess {
        ClnAccess::new(self.rune.as_bytes(), cert.pem.as_bytes()).unwrap()
    }
}

/// Is `needle` anywhere in `haystack`? Compared in memory; never printed.
pub fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// The credential header a request carried, if any.
pub fn credential_header(request: &Seen) -> Option<(AuthKind, &str)> {
    request
        .headers
        .iter()
        .find_map(|(name, value)| match name.as_str() {
            "Authorization" => Some((AuthKind::Basic, value.as_str())),
            "Grpc-Metadata-macaroon" => Some((AuthKind::Macaroon, value.as_str())),
            "Rune" => Some((AuthKind::Rune, value.as_str())),
            _ => None,
        })
}

pub fn catalog() -> Catalog {
    catalog::embedded().unwrap()
}

// ---------------------------------------------------------------- the lab

/// The fakes, the certificates the real LND and Core Lightning present, and
/// the test credentials.
pub struct FakeLab {
    pub recording: Recording,
    pub fakes: BTreeMap<LabTarget, LabFake>,
    pub lnd_cert: Cert,
    pub cln_cert: Cert,
    pub creds: TestCreds,
}

impl FakeLab {
    /// The five lab services replaying `recording`. `None` when loopback
    /// sockets are not allowed here.
    pub fn recorded(recording: Recording) -> Option<Self> {
        let mut lab = Self {
            recording,
            fakes: BTreeMap::new(),
            lnd_cert: cert("lnd"),
            cln_cert: cert("cln"),
            creds: TestCreds::new(),
        };
        for target in LAB {
            let fake = lab.service(target)?;
            lab.fakes.insert(target, fake);
        }
        Some(lab)
    }

    /// The fake a lab service runs as, whichever host it is put on: `target`'s
    /// port picks the service.
    pub fn service(&self, target: LabTarget) -> Option<LabFake> {
        match target.port {
            18443 => LabFake::plain(bitcoind_handler(self.recording, &self.creds)),
            8080 => LabFake::tls(lnd_handler(self.recording, &self.creds), &self.lnd_cert),
            3010 => LabFake::tls(cln_handler(self.recording, &self.creds), &self.cln_cert),
            3338 => LabFake::plain(nutshell_handler(self.recording)),
            7777 => LabFake::plain(strfry_handler(self.recording)),
            other => panic!("no lab service on port {other}"),
        }
    }

    /// Puts `fake` on `target`, replacing any fake there.
    pub fn set(&mut self, target: LabTarget, fake: LabFake) {
        self.fakes.insert(target, fake);
    }

    /// Takes the fake off `target`: connections there are refused.
    pub fn drop_target(&mut self, target: LabTarget) {
        self.fakes.remove(&target);
    }

    /// A client whose every lab target with a fake goes to that fake.
    pub fn client_with(&self, limits: Limits) -> Client {
        let mut dial = LoopbackDial::new();
        for (target, fake) in &self.fakes {
            dial.route(*target, fake.port);
        }
        Client::new(limits, Box::new(dial))
    }

    pub fn client(&self) -> Client {
        self.client_with(Limits::LAB)
    }

    /// Every test credential: the login, the macaroon and the rune, with the
    /// certificates the real services present.
    pub fn credentials(&self) -> SensorCredentials {
        SensorCredentials::none()
            .with_bitcoind(self.creds.login())
            .with_lnd(self.creds.lnd(&self.lnd_cert))
            .with_cln(self.creds.cln(&self.cln_cert))
    }

    /// The routed client, every credential, and the five targets.
    pub fn parts(&self) -> (Client, SensorCredentials, Vec<LabTarget>) {
        (self.client(), self.credentials(), LAB.to_vec())
    }

    /// Scans `targets` against the shipped catalog with `Backend::Fake`.
    pub fn scan(&self, targets: &[LabTarget], creds: &SensorCredentials) -> (ScanReport, Client) {
        let mut client = self.client();
        let report = scan(targets, creds, &catalog(), &mut client, Backend::Fake, TIME);
        (report, client)
    }

    pub fn requests(&self, target: LabTarget) -> Vec<Seen> {
        self.fakes
            .get(&target)
            .map(LabFake::requests)
            .unwrap_or_default()
    }

    pub fn connections(&self, target: LabTarget) -> usize {
        self.fakes
            .get(&target)
            .map(LabFake::connections)
            .unwrap_or_default()
    }
}

/// Keep the pin but remove LND's HTTP gate, or replace it with one that
/// accepts an extra state and may read a different path or field.
pub fn altered_lnd_catalog(probe: Option<(&str, &str)>) -> Catalog {
    let text = catalog::embedded_files()
        .iter()
        .find(|(id, _)| *id == "lnd")
        .unwrap()
        .1;
    let (prefix, rest) = text.rsplit_once("[[recognize.probes]]").unwrap();
    let (http, version) = rest.split_once("[version]").unwrap();
    assert!(http.contains(r#"path = "/v1/state""#));
    let mut changed = prefix.to_owned();
    if let Some((path, field)) = probe {
        changed.push_str("[[recognize.probes]]");
        changed.push_str(
            &http
                .replace("/v1/state", path)
                .replace(r#""state""#, &format!(r#""{field}""#))
                .replace("SERVER_ACTIVE", "SERVER_ACTIVE|UNREVIEWED"),
        );
    }
    changed.push_str("[version]");
    changed.push_str(version);
    catalog::load_all(&[("lnd", &changed)]).unwrap()
}
