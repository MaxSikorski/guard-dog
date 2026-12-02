//! Exercises the fixed LND REST requests over TLS and bounds hostile replies.
#![allow(clippy::unwrap_used)]

use gd_scan::{
    ScanError,
    lnd::scan_lnd,
    lnd_rest::{LndCall, LndRest},
};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, CertifiedKey, IsCa, KeyPair,
    generate_simple_self_signed,
};
use rustls::{ServerConfig, ServerConnection, StreamOwned, SupportedProtocolVersion};
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

fn macaroon(entities: &[&[u8]]) -> Vec<u8> {
    let nonce = b"FAKE-NONCE-01234";
    let mut id = vec![3, 10, nonce.len() as u8];
    id.extend_from_slice(nonce);
    id.extend_from_slice(b"\x12\x04fake");
    for entity in entities {
        id.extend([26, (entity.len() + 8) as u8, 10, entity.len() as u8]);
        id.extend_from_slice(entity);
        id.extend_from_slice(b"\x12\x04read");
    }
    let mut out = vec![2, 2, id.len() as u8];
    out.extend(id);
    out.extend([0, 0, 6, 32]);
    out.extend([0xA5; 32]);
    out
}

fn narrow() -> Vec<u8> {
    macaroon(&[b"info"])
}

fn cert() -> CertifiedKey<rcgen::KeyPair> {
    generate_simple_self_signed(vec!["not-the-loopback-name.invalid".to_owned()]).unwrap()
}

fn config(key: &CertifiedKey<rcgen::KeyPair>) -> Arc<ServerConfig> {
    config_with(
        key,
        &[&rustls::version::TLS13, &rustls::version::TLS12],
        None,
    )
}

fn config_with(
    key: &CertifiedKey<rcgen::KeyPair>,
    versions: &[&'static SupportedProtocolVersion],
    intermediate: Option<CertificateDer<'static>>,
) -> Arc<ServerConfig> {
    let mut chain = vec![key.cert.der().clone()];
    chain.extend(intermediate);
    Arc::new(
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                chain,
                PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()).into(),
            )
            .unwrap(),
    )
}

fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").unwrap()
}

fn request(stream: &mut impl Read) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") && bytes.len() < 1024 {
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        bytes.extend(byte);
    }
    Ok(bytes)
}

fn response(
    bytes: Vec<u8>,
    stall: bool,
    close_notify: bool,
) -> (Result<gd_core::Untrusted<String>, ScanError>, Duration) {
    let key = cert();
    let listener = listener();
    let rest = LndRest::new(
        listener.local_addr().unwrap(),
        key.cert.pem().as_bytes(),
        &narrow(),
    )
    .unwrap();
    let cfg = config(&key);
    let (release, wait) = std::sync::mpsc::channel();
    let server = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let mut tls = StreamOwned::new(ServerConnection::new(cfg).unwrap(), tcp);
        assert!(request(&mut tls).is_ok());
        // The client may close as soon as it detects an oversized response.
        if tls.write_all(&bytes).is_ok() && close_notify {
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
        if stall {
            let _ = wait.recv_timeout(Duration::from_secs(12));
        }
    });
    let start = Instant::now();
    let result = rest.get(LndCall::State);
    let elapsed = start.elapsed();
    let _ = release.send(());
    server.join().unwrap();
    (result, elapsed)
}

fn content_length(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[test]
fn pinned_certificate_and_content_length_are_accepted() {
    let body = r#"{"state":"SERVER_ACTIVE"}"#;
    let (result, _) = response(content_length(body), false, false);
    assert!(result.unwrap().expose_untrusted() == body);
}

#[test]
fn a_different_certificate_receives_no_request() {
    let key = cert();
    let pin = cert();
    refuses_pin(config(&key), &pin);
}

fn refuses_pin(cfg: Arc<ServerConfig>, pin: &CertifiedKey<rcgen::KeyPair>) {
    let listener = listener();
    let rest = LndRest::new(
        listener.local_addr().unwrap(),
        pin.cert.pem().as_bytes(),
        &narrow(),
    )
    .unwrap();
    let server = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut stream = StreamOwned::new(ServerConnection::new(cfg).unwrap(), tcp);
        let mut byte = [0];
        assert!(!matches!(stream.read(&mut byte), Ok(1)));
    });
    assert!(matches!(rest.get(LndCall::Version), Err(ScanError::Tls)));
    server.join().unwrap();
}

#[test]
fn pinned_certificate_works_with_tls12_only() {
    let key = cert();
    let cfg = config_with(&key, &[&rustls::version::TLS12], None);
    let listener = listener();
    let rest = LndRest::new(
        listener.local_addr().unwrap(),
        key.cert.pem().as_bytes(),
        &narrow(),
    )
    .unwrap();
    let body = r#"{"state":"SERVER_ACTIVE"}"#;
    let server = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let mut tls = StreamOwned::new(ServerConnection::new(cfg).unwrap(), tcp);
        assert!(request(&mut tls).is_ok());
        assert!(tls.write_all(&content_length(body)).is_ok());
    });
    assert!(rest.get(LndCall::State).unwrap().expose_untrusted() == body);
    server.join().unwrap();
}

#[test]
fn wrong_certificate_is_refused_with_tls12_only() {
    let cfg = config_with(&cert(), &[&rustls::version::TLS12], None);
    refuses_pin(cfg, &cert());
}

#[test]
fn pinned_leaf_with_an_intermediate_is_refused() {
    let mut root = CertificateParams::new(vec!["root.invalid".to_owned()]).unwrap();
    root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let root = CertifiedIssuer::self_signed(root, KeyPair::generate().unwrap()).unwrap();
    let mut intermediate = CertificateParams::new(vec!["issuer.invalid".to_owned()]).unwrap();
    intermediate.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    let intermediate =
        CertifiedIssuer::signed_by(intermediate, KeyPair::generate().unwrap(), &root).unwrap();
    let signing_key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["leaf.invalid".to_owned()])
        .unwrap()
        .signed_by(&signing_key, &intermediate)
        .unwrap();
    let key = CertifiedKey { cert, signing_key };
    let cfg = config_with(
        &key,
        &[&rustls::version::TLS13],
        Some(intermediate.der().clone()),
    );
    refuses_pin(cfg, &key);
}

#[test]
fn a_scan_sends_only_the_three_fixed_requests() {
    let key = cert();
    let listener = listener();
    let addr = listener.local_addr().unwrap();
    let rest = LndRest::new(addr, key.cert.pem().as_bytes(), &narrow()).unwrap();
    let cfg = config(&key);
    let server = thread::spawn(move || {
        for (path, body) in [
            ("/v1/state", r#"{"state":"SERVER_ACTIVE"}"#),
            ("/v2/versioner/version", r#"{"version":"0.20.0-beta"}"#),
            (
                "/v1/getinfo",
                r#"{"chains":[{"chain":"bitcoin","network":"signet"}]}"#,
            ),
        ] {
            let (tcp, _) = listener.accept().unwrap();
            let mut stream = StreamOwned::new(ServerConnection::new(cfg.clone()).unwrap(), tcp);
            let mut expected = format!(
                "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAccept: application/json\r\nConnection: close\r\n"
            );
            if path != "/v1/state" {
                expected.push_str(&format!(
                    "Grpc-Metadata-macaroon: {}\r\n",
                    gd_notify::encoding::hex_encode(&narrow())
                ));
            }
            expected.push_str("\r\n");
            assert!(request(&mut stream).unwrap() == expected.as_bytes());
            stream.write_all(&content_length(body)).unwrap();
            let mut extra = [0];
            assert!(!matches!(stream.read(&mut extra), Ok(1)));
        }
        listener.set_nonblocking(true).unwrap();
        assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
    });
    let report = scan_lnd(&rest).unwrap();
    assert_eq!(report.records_checked(), 5);
    server.join().unwrap();
}

#[test]
fn status_error_omits_the_body() {
    let (result, _) = response(
        b"HTTP/1.1 500 Error\r\n\r\nreply-canary".to_vec(),
        false,
        false,
    );
    let error = result.unwrap_err();
    assert!(matches!(error, ScanError::Status(500)));
    assert!(!error.to_string().contains("reply-canary"));
}

#[test]
fn chunks_allow_an_extension_and_a_trailer() {
    let (result, _) = response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;example=1\r\n{}\r\n0\r\nX-Test: trailer\r\n\r\n".to_vec(), false, false);
    assert!(result.unwrap().expose_untrusted() == "{}");
}

#[test]
fn response_cannot_use_both_lengths() {
    let (result, _) = response(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n".to_vec(),
        false,
        false,
    );
    assert!(matches!(result, Err(ScanError::BadResponse)));
}

#[test]
fn oversized_body_is_refused() {
    let (result, _) = response(content_length(&"x".repeat(64 * 1024 + 1)), false, false);
    assert!(matches!(result, Err(ScanError::BadResponse)));
}

#[test]
fn oversized_head_is_refused() {
    let prefix = "HTTP/1.1 200 OK\r\nX-Test: ";
    let end = "\r\n\r\n";
    let body = format!(
        "{prefix}{}{end}",
        "x".repeat(8 * 1024 + 1 - prefix.len() - end.len())
    );
    let (result, _) = response(body.into_bytes(), false, false);
    assert!(matches!(result, Err(ScanError::BadResponse)));
}

#[test]
fn stalled_body_times_out() {
    let (result, elapsed) = response(
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n".to_vec(),
        true,
        false,
    );
    assert!(matches!(result, Err(ScanError::Timeout)));
    assert!(elapsed < Duration::from_secs(11));
}

#[test]
fn partial_body_does_not_reset_the_deadline() {
    let key = cert();
    let listener = listener();
    let rest = LndRest::new(
        listener.local_addr().unwrap(),
        key.cert.pem().as_bytes(),
        &narrow(),
    )
    .unwrap();
    let cfg = config(&key);
    let (release, wait) = std::sync::mpsc::channel();
    let server = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let mut tls = StreamOwned::new(ServerConnection::new(cfg).unwrap(), tcp);
        assert!(request(&mut tls).is_ok());
        assert!(
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n")
                .is_ok()
        );
        assert!(tls.flush().is_ok());
        thread::sleep(Duration::from_secs(6));
        assert!(tls.write_all(b"{").is_ok());
        assert!(tls.flush().is_ok());
        let _ = wait.recv_timeout(Duration::from_secs(12));
    });
    let start = Instant::now();
    let result = rest.get(LndCall::State);
    let elapsed = start.elapsed();
    let _ = release.send(());
    server.join().unwrap();
    assert!(matches!(result, Err(ScanError::Timeout)));
    assert!(elapsed < Duration::from_secs(11));
}

#[test]
fn non_loopback_is_refused_first() {
    assert!(matches!(
        LndRest::new("192.0.2.1:8080".parse().unwrap(), b"", b""),
        Err(ScanError::NotLoopback)
    ));
}

#[test]
fn wider_macaroon_is_refused_before_the_certificate() {
    let wide = macaroon(&[b"info", b"offchain"]);
    assert!(matches!(
        LndRest::new("127.0.0.1:8080".parse().unwrap(), b"", &wide),
        Err(ScanError::Macaroon(
            gd_core::privilege::macaroon::MacaroonRefusal::TooWide { .. }
        ))
    ));
}

#[test]
fn hex_and_binary_macaroons_are_accepted() {
    let pem = cert().cert.pem();
    let mac = narrow();
    let hex = gd_notify::encoding::hex_encode(&mac).to_ascii_uppercase() + " \t\n";
    let addr = "[::ffff:127.0.0.1]:8080".parse().unwrap();
    assert!(LndRest::new(addr, pem.as_bytes(), &mac).is_ok());
    assert!(LndRest::new(addr, pem.as_bytes(), hex.as_bytes()).is_ok());
}

#[test]
fn two_certificates_are_refused() {
    let pem = cert().cert.pem().repeat(2);
    assert!(matches!(
        LndRest::new("127.0.0.1:8080".parse().unwrap(), pem.as_bytes(), &narrow()),
        Err(ScanError::TlsCert)
    ));
}

#[test]
fn close_delimited_body_requires_tls_close_notify() {
    let reply = b"HTTP/1.1 200 OK\r\n\r\n{}".to_vec();
    let (result, _) = response(reply.clone(), false, true);
    assert!(result.unwrap().expose_untrusted() == "{}");
    let (result, _) = response(reply, false, false);
    assert!(matches!(result, Err(ScanError::BadResponse)));
}
