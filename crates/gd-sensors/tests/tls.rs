//! TLS pins, proof of possession, and the HTTP boundary.

mod common;

use common::{
    TARGET,
    certs::cert_pair,
    client,
    fake::{FakeServer, Reply, Rule},
};
use gd_sensors::{
    http::{Auth, CallError, HeaderSecret, Limits, Request},
    tls::{PinError, PinnedCert},
};
use rustls::pki_types::{CertificateDer, pem::PemObject};

#[allow(clippy::unwrap_used)]
fn pinned_request(cert: &[u8]) -> Request {
    Request::get("/v1/state")
        .unwrap()
        .auth(Auth::Macaroon(HeaderSecret::new(b"aabbcc").unwrap()))
        .pinned(PinnedCert::from_der(cert).unwrap())
}

#[test]
fn pinned_server_is_accepted() {
    let (cert, key) = cert_pair("fake.invalid");
    let request = pinned_request(&cert);
    let mut rule = Rule::get(
        "/v1/state",
        Reply::Recorded {
            service: "lnd",
            call: "state",
        },
    );
    rule.needs_auth = gd_sensors::http::AuthKind::Macaroon;
    let Some(server) = FakeServer::tls(vec![rule], cert, key) else {
        return;
    };
    let reply = client(server.port, Limits::LAB)
        .call(&TARGET, &request)
        .unwrap();
    assert_eq!(
        reply.body.expose_untrusted(),
        include_str!("../../../fixtures/lab-recorded/replies/lnd/state.json")
    );
    assert_eq!(
        server.requests()[0].headers.last().unwrap(),
        &("Grpc-Metadata-macaroon".to_owned(), "aabbcc".to_owned())
    );
}

#[test]
fn other_certificate_is_pin_mismatch() {
    let (cert_a, _) = cert_pair("fake.invalid");
    let (cert_b, key_b) = cert_pair("fake.invalid");
    let Some(server) = FakeServer::tls(vec![], cert_b, key_b) else {
        return;
    };
    assert_eq!(
        client(server.port, Limits::LAB)
            .call(&TARGET, &pinned_request(&cert_a))
            .unwrap_err(),
        CallError::PinMismatch
    );
    assert!(server.requests().is_empty());
}

#[test]
fn pinned_der_with_wrong_key_fails() {
    let (cert_a, _) = cert_pair("fake.invalid");
    let (_, key_b) = cert_pair("fake.invalid");
    let Some(server) = FakeServer::tls_with_wrong_key(vec![], cert_a.clone(), key_b) else {
        return;
    };
    assert_eq!(
        client(server.port, Limits::LAB)
            .call(&TARGET, &pinned_request(&cert_a))
            .unwrap_err(),
        CallError::Tls
    );
    assert!(server.requests().is_empty());
}

#[test]
fn plain_http_to_tls_endpoint_fails() {
    let (cert, _) = cert_pair("fake.invalid");
    let Some(server) =
        FakeServer::plain_greeting(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
    else {
        return;
    };
    let result = client(server.port, common::short_limits()).call(&TARGET, &pinned_request(&cert));
    assert!(
        matches!(result, Err(CallError::Tls | CallError::Malformed(_))),
        "{result:?}"
    );
    assert!(server.requests().is_empty());
}

#[test]
fn handshake_only_sends_nothing() {
    let (cert, key) = cert_pair("fake.invalid");
    let pin = PinnedCert::from_der(&cert).unwrap();
    let Some(server) = FakeServer::tls(vec![], cert, key) else {
        return;
    };
    let mut client = client(server.port, Limits::LAB);
    assert_eq!(client.handshake(&TARGET, &pin), Ok(()));
    assert!(server.requests().is_empty());
    assert_eq!(client.log().len(), 1);
    assert!(client.log()[0].pinned);
}

#[test]
fn pin_from_pem() {
    let (cert, _) = cert_pair("fake.invalid");
    let pem = pem(&cert);
    assert_eq!(
        CertificateDer::from_pem_slice(pem.as_bytes())
            .unwrap()
            .as_ref(),
        cert
    );
    assert!(PinnedCert::from_pem(pem.as_bytes()).is_ok());
    assert_eq!(
        PinnedCert::from_pem(format!("{pem}{pem}").as_bytes()).unwrap_err(),
        PinError::NotOneCertificate
    );
    assert_eq!(
        PinnedCert::from_pem(format!("{pem}-----BEGIN PRIVATE KEY-----").as_bytes()).unwrap_err(),
        PinError::PrivateKey
    );
    assert_eq!(PinnedCert::from_pem(b"").unwrap_err(), PinError::Empty);
    assert_eq!(
        PinnedCert::from_der(&[0; 16385]).unwrap_err(),
        PinError::TooBig
    );
    assert_eq!(
        PinnedCert::from_pem(b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n")
            .unwrap_err(),
        PinError::NotDer
    );
    assert_eq!(
        PinnedCert::from_der(b"\x30\x03\x02\x01\x00").unwrap_err(),
        PinError::NotDer
    );
}

#[allow(clippy::indexing_slicing)]
fn pem(bytes: &[u8]) -> String {
    let mut data = String::from("-----BEGIN CERTIFICATE-----\n");
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        data.push(char::from(TABLE[usize::from(a >> 2)]));
        data.push(char::from(TABLE[usize::from(((a & 3) << 4) | (b >> 4))]));
        data.push(if chunk.len() > 1 {
            char::from(TABLE[usize::from(((b & 15) << 2) | (c >> 6))])
        } else {
            '='
        });
        data.push(if chunk.len() > 2 {
            char::from(TABLE[usize::from(c & 63)])
        } else {
            '='
        });
    }
    data.push_str("\n-----END CERTIFICATE-----\n");
    data
}
