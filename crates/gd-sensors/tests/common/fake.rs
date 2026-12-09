use gd_sensors::http::{AuthKind, Method};
use rustls::{
    ServerConfig, ServerConnection, StreamOwned,
    crypto::ring::default_provider,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

pub const RECORDINGS: &[(&str, &str, &str)] = &[
    (
        "bitcoind",
        "getnetworkinfo",
        include_str!("../../../../fixtures/lab-recorded/replies/bitcoind/getnetworkinfo.json"),
    ),
    (
        "bitcoind",
        "getblockchaininfo",
        include_str!("../../../../fixtures/lab-recorded/replies/bitcoind/getblockchaininfo.json"),
    ),
    (
        "cln",
        "getinfo",
        include_str!("../../../../fixtures/lab-recorded/replies/cln/getinfo.json"),
    ),
    (
        "lnd",
        "state",
        include_str!("../../../../fixtures/lab-recorded/replies/lnd/state.json"),
    ),
    (
        "lnd",
        "versioner-version",
        include_str!("../../../../fixtures/lab-recorded/replies/lnd/versioner-version.json"),
    ),
    (
        "nutshell",
        "info",
        include_str!("../../../../fixtures/lab-recorded/replies/nutshell/info.json"),
    ),
    (
        "strfry",
        "nip11",
        include_str!("../../../../fixtures/lab-recorded/replies/strfry/nip11.json"),
    ),
];

pub fn response(body: &str, media: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {media}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn recorded_response(service: &str, call: &str) -> Vec<u8> {
    let &(service, call, body) = RECORDINGS
        .iter()
        .find(|(s, c, _)| *s == service && *c == call)
        .unwrap();
    let fixture_root =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/lab-recorded/replies");
    let sidecar = fixture_root.join(service).join(format!("{call}.head.toml"));
    match fs::read_to_string(sidecar) {
        Ok(head) => {
            let (status, media) =
                parse_recorded_head(&head).expect("invalid recording head fixture");
            format!("HTTP/1.1 {status} Recorded\r\nContent-Type: {media}\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let media = if service == "strfry" {
                "application/nostr+json"
            } else {
                "application/json"
            };
            response(body, media)
        }
        Err(error) => panic!("could not read recording head fixture: {error}"),
    }
}

// The fixture format uses two plain TOML scalars: a status integer and a
// quoted media type. Keep this reader local to the test harness.
pub fn parse_recorded_head(head: &str) -> Option<(u16, &str)> {
    let mut status = None;
    let mut media = None;
    for line in head.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line.split_once('=')?;
        let value = value.trim();
        match key.trim() {
            "status" if status.is_none() => {
                status = value.split('#').next()?.trim().parse::<u16>().ok();
                if !(100..=599).contains(&status?) {
                    return None;
                }
            }
            "content_type" if media.is_none() => {
                let quote = value.chars().next()?;
                if !matches!(quote, '\'' | '"') {
                    return None;
                }
                let (value, tail) = value.strip_prefix(quote)?.split_once(quote)?;
                let tail = tail.trim();
                if value.is_empty()
                    || !value.bytes().all(|b| (b' '..=b'~').contains(&b))
                    || (!tail.is_empty() && !tail.starts_with('#'))
                {
                    return None;
                }
                media = Some(value);
            }
            _ => return None,
        }
    }
    Some((status?, media?))
}

pub enum Reply {
    Recorded {
        service: &'static str,
        call: &'static str,
    },
    Raw(Vec<u8>),
    Drip {
        bytes: Vec<u8>,
        every: Duration,
    },
    Delayed {
        bytes: Vec<u8>,
        delay: Duration,
    },
    Silent,
    CloseNow,
}

pub struct Rule {
    pub method: Method,
    pub path: &'static str,
    pub rpc_method: Option<&'static str>,
    pub needs_auth: AuthKind,
    pub reply: Reply,
}

impl Rule {
    pub fn get(path: &'static str, reply: Reply) -> Self {
        Self {
            method: Method::Get,
            path,
            rpc_method: None,
            needs_auth: AuthKind::None,
            reply,
        }
    }
}

#[derive(Clone)]
pub struct SeenRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub bytes: Vec<u8>,
}

impl SeenRequest {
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
            if name == "Content-Length" {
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

    fn matches(&self, rule: &Rule) -> bool {
        let method = match rule.method {
            Method::Get => "GET",
            Method::Post => "POST",
        };
        let auth = self
            .headers
            .iter()
            .find_map(|(name, _)| match name.as_str() {
                "Authorization" => Some(AuthKind::Basic),
                "Grpc-Metadata-macaroon" => Some(AuthKind::Macaroon),
                "Rune" => Some(AuthKind::Rune),
                _ => None,
            })
            .unwrap_or(AuthKind::None);
        let json: Option<serde_json::Value> = serde_json::from_slice(&self.body).ok();
        let rpc = json
            .as_ref()
            .and_then(|value| value.get("method"))
            .and_then(|value| value.as_str());
        self.method == method
            && self.path == rule.path
            && auth == rule.needs_auth
            && rpc == rule.rpc_method
    }
}

trait Io: Read + Write {}
impl<T: Read + Write> Io for T {}

pub struct FakeServer {
    pub port: u16,
    stop: Arc<AtomicBool>,
    seen: Arc<Mutex<Vec<SeenRequest>>>,
    connections: Arc<AtomicUsize>,
    thread: Option<JoinHandle<()>>,
}

impl FakeServer {
    pub fn plain(rules: Vec<Rule>) -> Option<Self> {
        Self::start(rules, None, None)
    }

    pub fn plain_greeting(bytes: &'static [u8]) -> Option<Self> {
        Self::start(vec![], None, Some(bytes))
    }

    pub fn tls(rules: Vec<Rule>, cert: Vec<u8>, key: Vec<u8>) -> Option<Self> {
        let config = builder()
            .with_single_cert(vec![cert.into()], private_key(key))
            .unwrap();
        Self::start(rules, Some(Arc::new(config)), None)
    }

    pub fn tls_with_wrong_key(rules: Vec<Rule>, cert: Vec<u8>, key: Vec<u8>) -> Option<Self> {
        #[derive(Debug)]
        struct Resolver(Arc<CertifiedKey>);
        impl ResolvesServerCert for Resolver {
            fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
                Some(self.0.clone())
            }
        }
        let key = default_provider()
            .key_provider
            .load_private_key(private_key(key))
            .unwrap();
        let resolver = Resolver(Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(cert)],
            key,
        )));
        Self::start(
            rules,
            Some(Arc::new(builder().with_cert_resolver(Arc::new(resolver)))),
            None,
        )
    }

    fn start(
        rules: Vec<Rule>,
        tls: Option<Arc<ServerConfig>>,
        greeting: Option<&'static [u8]>,
    ) -> Option<Self> {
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
                            if let Some(greeting) = greeting {
                                tcp.set_write_timeout(Some(Duration::from_millis(500)))
                                    .unwrap();
                                let _ = tcp.write_all(greeting);
                                // Leave the connection open long enough for the client to
                                // consume the plaintext without an unread-data reset.
                                tcp.set_read_timeout(Some(Duration::from_millis(500)))
                                    .unwrap();
                                let _ = io::copy(&mut tcp, &mut io::sink());
                            } else {
                                serve(tcp, tls.as_ref(), &rules, &seen, &stop);
                            }
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            thread::park_timeout(Duration::from_millis(2))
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

    pub fn requests(&self) -> Vec<SeenRequest> {
        self.seen.lock().unwrap().clone()
    }
    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::Relaxed)
    }
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            thread.thread().unpark();
            thread.join().unwrap();
        }
    }
}

fn private_key(bytes: Vec<u8>) -> PrivateKeyDer<'static> {
    PrivatePkcs8KeyDer::from(bytes).into()
}

fn builder() -> rustls::ConfigBuilder<ServerConfig, rustls::server::WantsServerCert> {
    ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
}

fn serve(
    tcp: TcpStream,
    tls: Option<&Arc<ServerConfig>>,
    rules: &[Rule],
    seen: &Mutex<Vec<SeenRequest>>,
    stop: &AtomicBool,
) {
    tcp.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    tcp.set_write_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let mut stream: Box<dyn Io> = match tls {
        Some(config) => Box::new(StreamOwned::new(
            ServerConnection::new(config.clone()).unwrap(),
            tcp,
        )),
        None => Box::new(tcp),
    };
    let Some(request) = SeenRequest::read(&mut stream) else {
        return;
    };
    let reply = rules
        .iter()
        .find(|rule| request.matches(rule))
        .map(|rule| &rule.reply);
    seen.lock().unwrap().push(request);
    let result = match reply {
        Some(Reply::Recorded { service, call }) => {
            stream.write_all(&recorded_response(service, call))
        }
        Some(Reply::Raw(bytes)) => stream.write_all(bytes),
        Some(Reply::Drip { bytes, every }) => {
            for byte in bytes {
                thread::park_timeout(*every);
                if stop.load(Ordering::Relaxed)
                    || stream.write_all(std::slice::from_ref(byte)).is_err()
                {
                    break;
                }
            }
            Ok(())
        }
        Some(Reply::Delayed { bytes, delay }) => {
            thread::park_timeout(*delay);
            if stop.load(Ordering::Relaxed) {
                return;
            }
            stream.write_all(bytes)
        }
        Some(Reply::Silent) => {
            while !stop.load(Ordering::Relaxed) {
                thread::park_timeout(Duration::from_millis(10));
            }
            return;
        }
        Some(Reply::CloseNow) => return,
        None => stream.write_all(
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 24\r\n\r\n{\"error\":\"no recording\"}",
        ),
    };
    if result.is_ok() {
        let _ = stream.flush();
    }
}
