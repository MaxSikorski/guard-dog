use crate::{ScanError, refuse_root};
use gd_core::{Untrusted, privilege::macaroon};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject};
use std::{
    fmt,
    fs::File,
    io::{self, BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

/// Largest TLS certificate file, in bytes.
pub const MAX_CERT_BYTES: usize = 16 * 1024;
/// Largest macaroon file, in bytes before any decoding.
pub const MAX_MACAROON_BYTES: usize = macaroon::MAX_INPUT_BYTES;

const MAX_HEAD: usize = 8 * 1024;
const MAX_BODY: usize = 64 * 1024;
const MAX_CHUNK_LINE: usize = 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

fn loopback(addr: SocketAddr) -> bool {
    addr.ip().to_canonical().is_loopback()
}

const STATE_PATH: &str = "/v1/state";
const VERSION_PATH: &str = "/v2/versioner/version";

/// Catalog gRPC methods and their fixed REST gateway equivalents.
pub const CATALOG_REST_PATHS: [(&str, &str); 2] = [
    ("lnrpc.State/GetState", STATE_PATH),
    ("verrpc.Versioner/GetVersion", VERSION_PATH),
];

/// The only calls the LND REST reader can make.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LndCall {
    /// Read the node's state without authentication.
    State,
    /// Read the LND release version.
    Version,
    /// Read the node's chain information.
    GetInfo,
}

impl LndCall {
    fn path(self) -> &'static str {
        match self {
            Self::State => STATE_PATH,
            Self::Version => VERSION_PATH,
            Self::GetInfo => "/v1/getinfo",
        }
    }
}

/// A loopback LND reader with a pinned certificate and an `info:read` macaroon.
pub struct LndRest {
    addr: SocketAddr,
    tls: Arc<ClientConfig>,
    macaroon: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for LndRest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LndRest")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

impl LndRest {
    /// Checks privileges, address, macaroon and certificate without connecting.
    pub fn new(
        addr: SocketAddr,
        tls_cert_pem: &[u8],
        macaroon_file: &[u8],
    ) -> Result<Self, ScanError> {
        refuse_root()?;
        if !loopback(addr) {
            return Err(ScanError::NotLoopback);
        }
        let macaroon = read_macaroon(macaroon_file)?;
        Self::from_checked_macaroon(addr, tls_cert_pem, macaroon)
    }

    /// Checks privileges and reads the two local credential files under their size caps.
    pub fn from_files(addr: SocketAddr, cert: &Path, macaroon: &Path) -> Result<Self, ScanError> {
        refuse_root()?;
        if !loopback(addr) {
            return Err(ScanError::NotLoopback);
        }
        let file = read_file(
            macaroon,
            MAX_MACAROON_BYTES,
            || {
                ScanError::Macaroon(macaroon::MacaroonRefusal::Malformed {
                    why: "could not read the macaroon file",
                })
            },
            || ScanError::Macaroon(macaroon::MacaroonRefusal::Oversize),
        )?;
        let macaroon = read_macaroon(&file)?;
        drop(file);
        let pem = read_file(
            cert,
            MAX_CERT_BYTES,
            || ScanError::TlsCert,
            || ScanError::TlsCert,
        )?;
        Self::from_checked_macaroon(addr, &pem, macaroon)
    }

    fn from_checked_macaroon(
        addr: SocketAddr,
        tls_cert_pem: &[u8],
        macaroon: Zeroizing<Vec<u8>>,
    ) -> Result<Self, ScanError> {
        let pin = read_cert(tls_cert_pem)?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = Pin {
            cert: pin,
            algorithms: provider.signature_verification_algorithms,
        };
        let mut tls = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|_| ScanError::Tls)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        tls.resumption = rustls::client::Resumption::disabled();
        tls.enable_sni = false;
        tls.require_ems = true;
        Ok(Self {
            addr,
            tls: Arc::new(tls),
            macaroon,
        })
    }

    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Makes one fixed read request and returns the bounded reply as outside text.
    /// The request string holding the macaroon is wiped after writing. Copies
    /// in rustls's buffers are not wiped. Reading them requires access to Guard
    /// Dog's memory.
    pub fn get(&self, call: LndCall) -> Result<Untrusted<String>, ScanError> {
        let deadline = Instant::now() + REQUEST_TIMEOUT;
        let tcp = TcpStream::connect_timeout(&self.addr, CONNECT_TIMEOUT)
            .map_err(|err| io_error(err, ScanError::Connection))?;
        let mut socket = DeadlineSocket { tcp, deadline };
        let name = ServerName::IpAddress(self.addr.ip().into());
        let mut conn = ClientConnection::new(self.tls.clone(), name).map_err(|_| ScanError::Tls)?;
        conn.complete_io(&mut socket)
            .map_err(|err| io_error(err, ScanError::Tls))?;

        let mut request = Zeroizing::new(format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\n",
            call.path(),
            self.addr
        ));
        if call != LndCall::State {
            use fmt::Write as _;
            let header = "Grpc-Metadata-macaroon: ";
            request.reserve(header.len() + 2 * self.macaroon.len() + 4);
            request.push_str(header);
            for byte in self.macaroon.iter() {
                write!(&mut *request, "{byte:02x}").map_err(|_| ScanError::Connection)?;
            }
            request.push_str("\r\n");
        }
        request.push_str("\r\n");

        let mut tls = StreamOwned::new(conn, socket);
        tls.write_all(request.as_bytes())
            .and_then(|()| tls.flush())
            .map_err(|err| io_error(err, ScanError::Connection))?;
        drop(request);
        let body = read_response(&mut BufReader::new(tls))?;
        time_left(deadline).map_err(|_| ScanError::Timeout)?;
        String::from_utf8(body)
            .map(Untrusted::new)
            .map_err(|_| ScanError::BadResponse)
    }
}

#[cfg(feature = "test-support")]
impl crate::lnd::LndSource for LndRest {
    fn addr(&self) -> SocketAddr {
        self.addr()
    }

    fn get(&self, call: LndCall) -> Result<Untrusted<String>, ScanError> {
        LndRest::get(self, call)
    }
}

fn read_file(
    path: &Path,
    limit: usize,
    unreadable: impl Fn() -> ScanError,
    oversize: impl FnOnce() -> ScanError,
) -> Result<Zeroizing<Vec<u8>>, ScanError> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(limit + 1));
    File::open(path)
        .map_err(|_| unreadable())?
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| unreadable())?;
    if bytes.len() > limit {
        return Err(oversize());
    }
    Ok(bytes)
}

fn read_macaroon(file: &[u8]) -> Result<Zeroizing<Vec<u8>>, ScanError> {
    use macaroon::MacaroonRefusal;

    if file.len() > MAX_MACAROON_BYTES {
        return Err(ScanError::Macaroon(MacaroonRefusal::Oversize));
    }
    let mut trimmed = file;
    while let Some((last, prefix)) = trimmed.split_last() {
        if !last.is_ascii_whitespace() {
            break;
        }
        trimmed = prefix;
    }
    let binary = if trimmed.len().is_multiple_of(2) && trimmed.iter().all(u8::is_ascii_hexdigit) {
        let mut decoded = Zeroizing::new(Vec::with_capacity(trimmed.len() / 2));
        for [hi, lo] in trimmed.as_chunks::<2>().0 {
            let digit = |b: u8| {
                if b.is_ascii_digit() {
                    b - b'0'
                } else {
                    b.to_ascii_lowercase() - b'a' + 10
                }
            };
            decoded.push(digit(*hi) << 4 | digit(*lo));
        }
        decoded
    } else {
        Zeroizing::new(file.to_vec())
    };
    // The shared checker also interprets ASCII hex. Require a binary
    // header here to prevent accidentally decoding twice.
    if !binary.is_empty() && binary.first() != Some(&2) {
        return Err(ScanError::Macaroon(MacaroonRefusal::WrongVersion));
    }
    macaroon::check(&binary).map_err(ScanError::Macaroon)?;
    Ok(binary)
}

fn read_cert(pem: &[u8]) -> Result<CertificateDer<'static>, ScanError> {
    if pem.len() > MAX_CERT_BYTES {
        return Err(ScanError::TlsCert);
    }
    let mut certs = CertificateDer::pem_slice_iter(pem);
    let cert = certs
        .next()
        .ok_or(ScanError::TlsCert)?
        .map_err(|_| ScanError::TlsCert)?;
    if cert.is_empty() || certs.next().is_some() {
        return Err(ScanError::TlsCert);
    }
    Ok(cert)
}

struct Pin {
    cert: CertificateDer<'static>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl fmt::Debug for Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pinned LND certificate verifier")
    }
}

impl ServerCertVerifier for Pin {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if end_entity == &self.cert && intermediates.is_empty() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, signature, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

struct DeadlineSocket {
    tcp: TcpStream,
    deadline: Instant,
}

fn time_left(deadline: Instant) -> io::Result<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        Err(io::ErrorKind::TimedOut.into())
    } else {
        Ok(remaining)
    }
}

impl Read for DeadlineSocket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.tcp.set_read_timeout(Some(time_left(self.deadline)?))?;
        self.tcp.read(buf)
    }
}

impl Write for DeadlineSocket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tcp
            .set_write_timeout(Some(time_left(self.deadline)?))?;
        self.tcp.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        time_left(self.deadline)?;
        self.tcp.flush()
    }
}

fn io_error(err: io::Error, otherwise: ScanError) -> ScanError {
    match err.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => ScanError::Timeout,
        _ => otherwise,
    }
}

fn body_error(err: io::Error) -> ScanError {
    io_error(err, ScanError::BadResponse)
}

// Appends one complete CRLF line without reading past the supplied bound.
fn read_line(reader: &mut impl BufRead, out: &mut Vec<u8>, limit: usize) -> Result<(), ScanError> {
    let start = out.len();
    while out.len() < limit {
        let data = reader.fill_buf().map_err(body_error)?;
        let data = data
            .get(..data.len().min(limit - out.len()))
            .ok_or(ScanError::BadResponse)?;
        if data.is_empty() {
            break;
        }
        if let Some(index) = data.iter().position(|&byte| byte == b'\n') {
            let used = index + 1;
            out.extend_from_slice(data.get(..used).ok_or(ScanError::BadResponse)?);
            reader.consume(used);
            return if out.get(start..).is_some_and(|line| line.ends_with(b"\r\n")) {
                Ok(())
            } else {
                Err(ScanError::BadResponse)
            };
        }
        out.extend_from_slice(data);
        let used = data.len();
        reader.consume(used);
    }
    Err(ScanError::BadResponse)
}

// Reads a response head or the trailers after the final chunk.
fn read_head(reader: &mut impl BufRead) -> Result<Vec<u8>, ScanError> {
    let mut head = Vec::new();
    loop {
        let start = head.len();
        read_line(reader, &mut head, MAX_HEAD)?;
        if head.get(start..) == Some(b"\r\n") {
            return Ok(head);
        }
    }
}

fn read_response(reader: &mut impl BufRead) -> Result<Vec<u8>, ScanError> {
    let head = read_head(reader)?;
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut response = httparse::Response::new(&mut headers);
    if response.parse(&head).map_err(|_| ScanError::BadResponse)?
        != httparse::Status::Complete(head.len())
    {
        return Err(ScanError::BadResponse);
    }
    if let Some(code) = response.code
        && code != 200
    {
        return Err(ScanError::Status(code));
    }

    let mut length = None;
    let mut chunked = false;
    for header in response.headers {
        if header.name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(ScanError::BadResponse);
            }
            length = Some(parse_length(header.value, 10)?);
        } else if header.name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !header.value.eq_ignore_ascii_case(b"chunked") {
                return Err(ScanError::BadResponse);
            }
            chunked = true;
        }
    }
    match (length, chunked) {
        (Some(_), true) => Err(ScanError::BadResponse),
        (Some(len), false) => {
            let mut body = Vec::new();
            read_body_bytes(reader, &mut body, len)?;
            Ok(body)
        }
        (None, true) => read_chunks(reader),
        (None, false) => {
            let mut body = Vec::new();
            reader
                .take((MAX_BODY + 1) as u64)
                .read_to_end(&mut body)
                .map_err(body_error)?;
            if body.len() > MAX_BODY {
                return Err(ScanError::BadResponse);
            }
            Ok(body)
        }
    }
}

fn parse_length(bytes: &[u8], radix: u32) -> Result<usize, ScanError> {
    if bytes.is_empty() || !bytes.iter().all(|&byte| char::from(byte).is_digit(radix)) {
        return Err(ScanError::BadResponse);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ScanError::BadResponse)?;
    usize::from_str_radix(text, radix).map_err(|_| ScanError::BadResponse)
}

fn read_body_bytes(
    reader: &mut impl Read,
    body: &mut Vec<u8>,
    len: usize,
) -> Result<(), ScanError> {
    let start = body.len();
    if len > MAX_BODY - start {
        return Err(ScanError::BadResponse);
    }
    body.resize(start + len, 0);
    reader
        .read_exact(body.get_mut(start..).ok_or(ScanError::BadResponse)?)
        .map_err(body_error)
}

fn read_chunks(reader: &mut impl BufRead) -> Result<Vec<u8>, ScanError> {
    let mut body = Vec::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        read_line(reader, &mut line, MAX_CHUNK_LINE)?;
        let content = line.strip_suffix(b"\r\n").ok_or(ScanError::BadResponse)?;
        let digits = content
            .split(|&b| b == b';')
            .next()
            .ok_or(ScanError::BadResponse)?;
        if digits.len() > 16 {
            return Err(ScanError::BadResponse);
        }
        let len = parse_length(digits, 16)?;
        if len == 0 {
            read_head(reader)?;
            return Ok(body);
        }
        read_body_bytes(reader, &mut body, len)?;
        let mut ending = [0; 2];
        reader.read_exact(&mut ending).map_err(body_error)?;
        if &ending != b"\r\n" {
            return Err(ScanError::BadResponse);
        }
    }
}
