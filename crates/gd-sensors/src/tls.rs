use crate::{
    dial::DeadlineStream,
    http::{CallError, io_error},
    target::LabHost,
};
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, Error,
    SignatureScheme, StreamOwned,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{
        CryptoProvider, ring::default_provider, verify_tls12_signature, verify_tls13_signature,
    },
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
    server::ParsedCertificate,
};
use std::{
    fmt,
    io::{self, Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

const MAX_CERT_BYTES: usize = 16 * 1024;

/// An exact leaf certificate pin for one lab service.
#[derive(Clone)]
pub struct PinnedCert(Arc<CertificateDer<'static>>);

impl fmt::Debug for PinnedCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PinnedCert(<certificate>)")
    }
}

/// Why a certificate could not be pinned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PinError {
    /// The input was empty.
    Empty,
    /// The input exceeded the certificate size limit.
    TooBig,
    /// PEM did not contain exactly one certificate block and optional whitespace.
    NotOneCertificate,
    /// The PEM text referred to private key material.
    PrivateKey,
    /// The input did not decode to an X.509 DER certificate.
    NotDer,
}

impl PinnedCert {
    /// Parses a bounded X.509 DER certificate as an exact leaf pin.
    pub fn from_der(der: &[u8]) -> Result<Self, PinError> {
        check_size(der)?;
        let cert = CertificateDer::from(der);
        ParsedCertificate::try_from(&cert).map_err(|_| PinError::NotDer)?;
        Ok(Self(Arc::new(CertificateDer::from(der.to_vec()))))
    }

    /// Decodes exactly one PEM certificate. Refuses private key text.
    pub fn from_pem(pem: &[u8]) -> Result<Self, PinError> {
        check_size(pem)?;
        if pem
            .windows(b"PRIVATE KEY".len())
            .any(|w| w == b"PRIVATE KEY")
        {
            return Err(PinError::PrivateKey);
        }
        let pem = pem.trim_ascii();
        if pem.is_empty() {
            return Err(PinError::Empty);
        }
        let text = std::str::from_utf8(pem).map_err(|_| PinError::NotDer)?;
        let (first, rest) = text.split_once('\n').ok_or(PinError::NotOneCertificate)?;
        let (body, last) = rest.rsplit_once('\n').ok_or(PinError::NotOneCertificate)?;
        if first.strip_suffix('\r').unwrap_or(first) != "-----BEGIN CERTIFICATE-----"
            || last != "-----END CERTIFICATE-----"
            || body.contains("-----")
        {
            return Err(PinError::NotOneCertificate);
        }
        let der = CertificateDer::from_pem_slice(pem).map_err(|_| PinError::NotDer)?;
        Self::from_der(der.as_ref())
    }
}

fn check_size(bytes: &[u8]) -> Result<(), PinError> {
    if bytes.is_empty() {
        return Err(PinError::Empty);
    }
    if bytes.len() > MAX_CERT_BYTES {
        return Err(PinError::TooBig);
    }
    Ok(())
}

#[derive(Debug)]
struct PinVerifier {
    pin: PinnedCert,
    provider: Arc<CryptoProvider>,
    mismatch: Arc<AtomicBool>,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if end_entity.as_ref() == self.pin.0.as_ref().as_ref() {
            return Ok(ServerCertVerified::assertion());
        }
        self.mismatch.store(true, Ordering::Relaxed);
        Err(Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            cert,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub(crate) struct TlsStream(StreamOwned<ClientConnection, DeadlineStream>);

fn client_connection(
    host: LabHost,
    pin: &PinnedCert,
) -> Result<(ClientConnection, Arc<AtomicBool>), CallError> {
    let provider = Arc::new(default_provider());
    let mismatch = Arc::new(AtomicBool::new(false));
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|_| CallError::Tls)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinVerifier {
            pin: pin.clone(),
            provider,
            mismatch: mismatch.clone(),
        }))
        .with_no_client_auth();
    let name = ServerName::try_from(host.name()).map_err(|_| CallError::Tls)?;
    let conn = ClientConnection::new(Arc::new(config), name).map_err(|_| CallError::Tls)?;
    Ok((conn, mismatch))
}

impl TlsStream {
    pub(crate) fn connect(
        socket: DeadlineStream,
        host: LabHost,
        pin: &PinnedCert,
    ) -> Result<Self, CallError> {
        let (conn, mismatch) = client_connection(host, pin)?;
        let mut stream = StreamOwned::new(conn, socket);
        stream.conn.complete_io(&mut stream.sock).map_err(|error| {
            if mismatch.load(Ordering::Relaxed) {
                CallError::PinMismatch
            } else {
                io_error(error, CallError::Tls)
            }
        })?;
        Ok(Self(stream))
    }
}

impl Read for TlsStream {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        // The HTTP framing still has to be complete. A TLS peer that omits
        // close_notify supplies EOF to the same framing reader as plain TCP.
        match self.0.read(bytes) {
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(0),
            result => result,
        }
    }
}

impl Write for TlsStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{
        ServerConfig, ServerConnection,
        pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
        server::{ClientHello, ResolvesServerCert},
        sign::CertifiedKey,
    };

    #[derive(Debug)]
    struct TestLeaf(Arc<CertifiedKey>);

    impl ResolvesServerCert for TestLeaf {
        fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    #[test]
    fn tls_peer_must_present_the_pin_and_prove_possession() {
        let make_cert =
            || rcgen::generate_simple_self_signed(vec!["fake.invalid".to_owned()]).unwrap();
        let a = make_cert();
        let b = make_cert();
        let pin = PinnedCert::from_der(a.cert.der()).unwrap();
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            for (leaf, signing_key, expected) in [
                (&a.cert, &a.signing_key, Ok(())),
                (&b.cert, &b.signing_key, Err(CallError::PinMismatch)),
                (&a.cert, &b.signing_key, Err(CallError::Tls)),
            ] {
                let provider = Arc::new(default_provider());
                let key =
                    PrivateKeyDer::from(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));
                let key = provider.key_provider.load_private_key(key).unwrap();
                let resolver = TestLeaf(Arc::new(CertifiedKey::new(vec![leaf.der().clone()], key)));
                let config = ServerConfig::builder_with_provider(provider)
                    .with_protocol_versions(&[version])
                    .unwrap()
                    .with_no_client_auth()
                    .with_cert_resolver(Arc::new(resolver));
                let mut server = ServerConnection::new(Arc::new(config)).unwrap();
                let (mut client, mismatch) = client_connection(LabHost::Lnd, &pin).unwrap();
                let result = exchange_handshake(&mut client, &mut server).map_err(|_| {
                    if mismatch.load(Ordering::Relaxed) {
                        CallError::PinMismatch
                    } else {
                        CallError::Tls
                    }
                });
                assert_eq!(result, expected, "{version:?}");
                assert_eq!(
                    server.reader().read(&mut [0; 8]).unwrap_err().kind(),
                    io::ErrorKind::WouldBlock
                );
            }
        }
    }

    fn exchange_handshake(
        client: &mut ClientConnection,
        server: &mut ServerConnection,
    ) -> Result<(), Error> {
        while client.is_handshaking() || server.is_handshaking() {
            let mut from_client = Vec::new();
            client.write_tls(&mut from_client).unwrap();
            let mut input = from_client.as_slice();
            while !input.is_empty() {
                server.read_tls(&mut input).unwrap();
                server.process_new_packets()?;
            }

            let mut from_server = Vec::new();
            server.write_tls(&mut from_server).unwrap();
            let mut input = from_server.as_slice();
            while !input.is_empty() {
                client.read_tls(&mut input).unwrap();
                client.process_new_packets()?;
            }
            assert!(
                !from_client.is_empty() || !from_server.is_empty(),
                "handshake stopped making progress"
            );
        }
        Ok(())
    }
}
