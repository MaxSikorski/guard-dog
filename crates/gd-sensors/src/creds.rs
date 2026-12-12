//! The narrow credentials the lab scan may send, each proved before use.
//!
//! A macaroon and a rune are proved narrow offline when they are built; a
//! Bitcoin Core login is checked for the cookie user here and proved narrow
//! online by its canaries before its version is read. None of these types can
//! be cloned, printed or serialised: `Debug` writes `<redacted>`, and every
//! secret byte is wiped when its value is dropped. A credential leaves only as
//! the header of a request to its one reviewed destination
//! (`table::CREDENTIAL_ROUTES`), after that destination gated as its product.

use crate::base64;
use crate::http::{Auth, BasicAuth, HeaderSecret};
use crate::identify::Gated;
use crate::table::{CREDENTIAL_ROUTES, CredentialKind};
use crate::tls::{PinError, PinnedCert};
use gd_core::privilege::bitcoind::BitcoindRefusal;
use gd_core::privilege::macaroon::{self, MacaroonRefusal};
use gd_core::privilege::rune::{self, RuneRefusal};
use std::fmt;
use zeroize::Zeroizing;

/// Whitespace that hex text and the end of a rune may carry; the same set the
/// privilege checks skip.
fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

/// The credentials one scan may use. Built empty, then given each credential
/// the user supplied.
pub struct SensorCredentials {
    bitcoind: Option<BitcoindLogin>,
    lnd: Option<LndAccess>,
    cln: Option<ClnAccess>,
}

impl SensorCredentials {
    /// No credentials: only products with a public version reply are read.
    pub fn none() -> Self {
        Self {
            bitcoind: None,
            lnd: None,
            cln: None,
        }
    }

    /// Adds the Bitcoin Core login, replacing any earlier one.
    pub fn with_bitcoind(mut self, login: BitcoindLogin) -> Self {
        self.bitcoind = Some(login);
        self
    }

    /// Adds the LND macaroon and certificate, replacing any earlier ones.
    pub fn with_lnd(mut self, access: LndAccess) -> Self {
        self.lnd = Some(access);
        self
    }

    /// Adds the Core Lightning rune and certificate, replacing any earlier ones.
    pub fn with_cln(mut self, access: ClnAccess) -> Self {
        self.cln = Some(access);
        self
    }

    /// The pinned certificate given with a credential, if any.
    pub(crate) fn pin(&self, kind: CredentialKind) -> Option<&PinnedCert> {
        match kind {
            CredentialKind::LndMacaroon => self.lnd.as_ref().map(|access| &access.pin),
            CredentialKind::ClnRune => self.cln.as_ref().map(|access| &access.pin),
            CredentialKind::None | CredentialKind::BitcoindLogin => None,
        }
    }

    /// The validated RPC user, borrowed only for the privilege check.
    pub(crate) fn bitcoind_user(&self) -> Option<&str> {
        std::str::from_utf8(&self.bitcoind.as_ref()?.user).ok()
    }

    /// The header for the gated entry's credential on `call`, as (form,
    /// descriptor). `None` unless the target and the call are that credential's
    /// reviewed route and the credential was given. Checked before any request
    /// bytes exist.
    pub(crate) fn auth_for(&self, gated: &Gated<'_>, call: (&str, &str)) -> Option<Auth> {
        if !routed(gated, call) {
            return None;
        }
        match gated.row().credential {
            CredentialKind::None => None,
            CredentialKind::BitcoindLogin => {
                let login = self.bitcoind.as_ref()?;
                BasicAuth::new(&login.user, &login.password)
                    .ok()
                    .map(Auth::Basic)
            }
            CredentialKind::LndMacaroon => HeaderSecret::new(&self.lnd.as_ref()?.macaroon_hex)
                .ok()
                .map(Auth::Macaroon),
            CredentialKind::ClnRune => HeaderSecret::new(&self.cln.as_ref()?.rune)
                .ok()
                .map(Auth::Rune),
        }
    }

    /// Does `text` carry any given credential, in a form it was sent in or
    /// was given in? Such text never enters a fact. Compared in memory only.
    pub(crate) fn echoed_in(&self, text: &str) -> bool {
        let bytes = text.as_bytes();
        if let Some(login) = &self.bitcoind {
            let mut pair = Zeroizing::new(Vec::with_capacity(
                login.user.len() + 1 + login.password.len(),
            ));
            pair.extend_from_slice(&login.user);
            pair.push(b':');
            pair.extend_from_slice(&login.password);
            let mut wire = Zeroizing::new(Vec::with_capacity(4 * pair.len().div_ceil(3)));
            base64::encode(&pair, &mut wire);
            if [login.password.as_slice(), pair.as_slice(), wire.as_slice()]
                .into_iter()
                .any(|needle| contains(bytes, needle))
            {
                return true;
            }
        }
        if let Some(access) = &self.lnd {
            let lower = Zeroizing::new(text.to_ascii_lowercase());
            if contains(lower.as_bytes(), &access.macaroon_hex) {
                return true;
            }
        }
        self.cln
            .as_ref()
            .is_some_and(|access| contains(bytes, &access.rune))
    }
}

/// Check the route without building or copying a credential.
pub(crate) fn routed(gated: &Gated<'_>, call: (&str, &str)) -> bool {
    let row = gated.row();
    gated.entry().id() == row.catalog_id
        && CREDENTIAL_ROUTES
            .iter()
            .find(|route| route.credential == row.credential)
            .is_some_and(|route| route.target == gated.target() && route.calls.contains(&call))
}

impl fmt::Debug for SensorCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// A Bitcoin Core RPC login. Proved narrow online, by its canaries, before
/// its version reply is read.
pub struct BitcoindLogin {
    user: Zeroizing<Vec<u8>>,
    password: Zeroizing<Vec<u8>>,
}

impl BitcoindLogin {
    /// Takes the user name and password. The full-access `__cookie__` user is
    /// refused before anything else, and both must fit a Basic header
    /// (1 to 256 printable ASCII bytes, no `:` in the user name).
    ///
    /// # Errors
    /// `Bitcoind(CookieLogin)` for the cookie user, `Shape` for anything that
    /// can't be sent.
    pub fn new(user: &[u8], password: &[u8]) -> Result<Self, CredentialRefusal> {
        if user == b"__cookie__" {
            return Err(CredentialRefusal::Bitcoind(BitcoindRefusal::CookieLogin));
        }
        BasicAuth::new(user, password).map_err(|_| CredentialRefusal::Shape)?;
        Ok(Self {
            user: Zeroizing::new(user.to_vec()),
            password: Zeroizing::new(password.to_vec()),
        })
    }
}

impl fmt::Debug for BitcoindLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// An LND macaroon proved to allow exactly `info:read`, and the certificate
/// LND's REST endpoint must present.
pub struct LndAccess {
    macaroon_hex: Zeroizing<Vec<u8>>,
    pin: PinnedCert,
}

impl LndAccess {
    /// Takes the macaroon (the file's bytes, or their hex text) and the
    /// node's certificate as PEM. The macaroon must pass
    /// `privilege::macaroon::check`. A binary macaroon is sent as its
    /// lower-case hex, byte for byte (never trimmed); hex text is sent with
    /// its whitespace removed, in lower case.
    ///
    /// # Errors
    /// `Macaroon` with the check's reason, `Shape` when the header form is
    /// over 4096 bytes, `Pin` when the certificate can't be pinned.
    pub fn new(macaroon: &[u8], cert_pem: &[u8]) -> Result<Self, CredentialRefusal> {
        macaroon::check(macaroon).map_err(CredentialRefusal::Macaroon)?;
        let macaroon_hex = if macaroon.first() == Some(&2) {
            let mut hex = Zeroizing::new(Vec::with_capacity(macaroon.len() * 2));
            for byte in macaroon {
                hex.push(hex_digit(byte >> 4));
                hex.push(hex_digit(byte & 0x0f));
            }
            hex
        } else {
            let mut hex = Zeroizing::new(Vec::with_capacity(macaroon.len()));
            hex.extend(
                macaroon
                    .iter()
                    .filter(|byte| !is_space(**byte))
                    .map(u8::to_ascii_lowercase),
            );
            hex
        };
        HeaderSecret::new(&macaroon_hex).map_err(|_| CredentialRefusal::Shape)?;
        let pin = PinnedCert::from_pem(cert_pem).map_err(CredentialRefusal::Pin)?;
        Ok(Self { macaroon_hex, pin })
    }
}

impl fmt::Debug for LndAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

fn hex_digit(nibble: u8) -> u8 {
    match nibble {
        0..=9 => b'0' + nibble,
        _ => b'a' + (nibble & 0x0f).saturating_sub(10),
    }
}

/// A Core Lightning rune proved to allow only `getinfo` with no parameters,
/// and the certificate clnrest must present.
pub struct ClnAccess {
    rune: Zeroizing<Vec<u8>>,
    pin: PinnedCert,
}

impl ClnAccess {
    /// Takes the rune and the node's certificate as PEM. Trailing whitespace
    /// is trimmed; what is left must fit a header before the rune is read,
    /// then pass `privilege::rune::check`.
    ///
    /// # Errors
    /// `Shape` for a rune that can't be sent in a header, `Rune` with the
    /// check's reason, `Pin` when the certificate can't be pinned.
    pub fn new(rune: &[u8], cert_pem: &[u8]) -> Result<Self, CredentialRefusal> {
        let end = rune
            .iter()
            .rposition(|byte| !is_space(*byte))
            .map_or(0, |last| last + 1);
        let trimmed = rune.get(..end).unwrap_or_default();
        HeaderSecret::new(trimmed).map_err(|_| CredentialRefusal::Shape)?;
        rune::check(rune).map_err(CredentialRefusal::Rune)?;
        let pin = PinnedCert::from_pem(cert_pem).map_err(CredentialRefusal::Pin)?;
        Ok(Self {
            rune: Zeroizing::new(trimmed.to_vec()),
            pin,
        })
    }
}

impl fmt::Debug for ClnAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Why a credential was refused. Holds no credential bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CredentialRefusal {
    /// The Bitcoin Core login was refused.
    Bitcoind(BitcoindRefusal),
    /// The macaroon is not narrow, or not one Guard Dog can read.
    Macaroon(MacaroonRefusal),
    /// The rune is not narrow, or not one Guard Dog can read.
    Rune(RuneRefusal),
    /// The certificate can't be pinned.
    Pin(PinError),
    /// The credential can't be sent as a header.
    Shape,
}

impl fmt::Display for CredentialRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bitcoind(refusal) => refusal.fmt(f),
            Self::Macaroon(refusal) => refusal.fmt(f),
            Self::Rune(refusal) => refusal.fmt(f),
            Self::Pin(error) => f.write_str(match error {
                PinError::Empty => "The certificate file is empty.",
                PinError::TooBig => "The certificate file is larger than 16 KiB.",
                PinError::NotOneCertificate => {
                    "The certificate file must hold exactly one certificate and nothing else."
                }
                PinError::PrivateKey => {
                    "The certificate file holds a private key. Give Guard Dog only the certificate."
                }
                PinError::NotDer => "The certificate could not be read.",
            }),
            Self::Shape => f.write_str(
                "this credential has characters Guard Dog can't send in a header, or is too long to send in one",
            ),
        }
    }
}

impl std::error::Error for CredentialRefusal {}
