//! Check alert text for details that should stay on the user's machine.
//!
//! The check recognizes shapes as programs print them. It does not decode
//! values, recognize deliberate disguises or look for seed phrases. Only
//! the key, address, payment, hex, key block and token checks are active
//! so far. This module does not yet guard the send path.

/// A reason to refuse a message, without any details from the message itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// A public or private extended key.
    ExtendedKey,
    /// A Nostr key or identifier.
    NostrKey,
    /// A Bitcoin address in Bech32 or Base58 form.
    BitcoinAddress,
    /// A Lightning invoice, payment reference or Cashu token.
    PaymentString,
    /// A long hex string or six colon-separated hex pairs.
    LongHex,
    /// The opening marker of a key or certificate block.
    KeyBlock,
    /// A credential or other secret token.
    SecretToken,
    /// A Tor onion service name.
    OnionName,
    /// An IPv4 or IPv6 address.
    IpAddress,
    /// A host with a port, a bare port with a colon or a local host name.
    HostPort,
    /// A link or email address.
    Link,
    /// An absolute or relative file path.
    FilePath,
    /// A bitcoin amount or currency symbol.
    Amount,
    /// A channel identifier in long or short form.
    ChannelId,
}

impl Shape {
    /// All reasons in refusal order, independent of where they occur in a message.
    pub const ALL: [Shape; 14] = [
        Self::ExtendedKey,
        Self::NostrKey,
        Self::BitcoinAddress,
        Self::PaymentString,
        Self::LongHex,
        Self::KeyBlock,
        Self::SecretToken,
        Self::OnionName,
        Self::IpAddress,
        Self::HostPort,
        Self::Link,
        Self::FilePath,
        Self::Amount,
        Self::ChannelId,
    ];

    /// The fixed description used in a refusal.
    pub fn name(self) -> &'static str {
        match self {
            Self::ExtendedKey => "an extended key",
            Self::NostrKey => "a Nostr key or id",
            Self::BitcoinAddress => "a Bitcoin address",
            Self::PaymentString => "a Lightning or Cashu payment string",
            Self::LongHex => "a long hex string",
            Self::KeyBlock => "a key or certificate block",
            Self::SecretToken => "a secret token",
            Self::OnionName => "an onion name",
            Self::IpAddress => "an IP address",
            Self::HostPort => "a host with a port or a local host name",
            Self::Link => "a link or email address",
            Self::FilePath => "a file path",
            Self::Amount => "a bitcoin amount",
            Self::ChannelId => "a channel id",
        }
    }

    /// A fixed sentence safe to show even when the message contains a secret.
    pub fn refusal(self) -> &'static str {
        match self {
            Self::ExtendedKey => {
                "a message held an extended key, which Guard Dog never sends through a relay; nothing was sent"
            }
            Self::NostrKey => {
                "a message held a Nostr key or id, which Guard Dog never sends through a relay; nothing was sent"
            }
            Self::BitcoinAddress => {
                "a message held a Bitcoin address, which Guard Dog never sends through a relay; nothing was sent"
            }
            Self::PaymentString => {
                "a message held a Lightning or Cashu payment string, which Guard Dog never sends through a relay; nothing was sent"
            }
            Self::LongHex => {
                "a message held a long hex string, which Guard Dog never sends through a relay; nothing was sent"
            }
            Self::KeyBlock => {
                "a message held a key or certificate block, which Guard Dog never sends through a relay; nothing was sent"
            }
            Self::SecretToken => {
                "a message held a secret token, which Guard Dog never sends through a relay; nothing was sent"
            }
            Self::OnionName => {
                "a message held an onion name, which Guard Dog never sends through a relay; nothing was sent"
            }
            Self::IpAddress => {
                "a message held an IP address, which Guard Dog never sends through a relay; nothing was sent"
            }
            Self::HostPort => {
                "a message held a host with a port or a local host name, which Guard Dog never sends through a relay; nothing was sent"
            }
            Self::Link => {
                "a message held a link or email address, which Guard Dog never sends through a relay; nothing was sent"
            }
            Self::FilePath => {
                "a message held a file path, which Guard Dog never sends through a relay; nothing was sent"
            }
            Self::Amount => {
                "a message held a bitcoin amount, which Guard Dog never sends through a relay; nothing was sent"
            }
            Self::ChannelId => {
                "a message held a channel id, which Guard Dog never sends through a relay; nothing was sent"
            }
        }
    }

    fn found_in(self, bytes: &[u8]) -> bool {
        match self {
            Self::ExtendedKey => extended_key(bytes),
            Self::NostrKey => nostr_key(bytes),
            Self::BitcoinAddress => bitcoin_address(bytes),
            Self::PaymentString => payment_string(bytes),
            Self::LongHex => long_hex(bytes),
            Self::KeyBlock => bytes
                .windows(b"-----BEGIN".len())
                .any(|window| window.eq_ignore_ascii_case(b"-----BEGIN")),
            Self::SecretToken => secret_token(bytes),
            Self::OnionName
            | Self::IpAddress
            | Self::HostPort
            | Self::Link
            | Self::FilePath
            | Self::Amount
            | Self::ChannelId => false,
        }
    }
}

/// Every shape found in the message, once each in [`Shape::ALL`] order.
pub fn shapes(text: &str) -> Vec<Shape> {
    let raw = text.as_bytes();
    let spaced = break_view(raw);
    Shape::ALL
        .into_iter()
        .filter(|shape| {
            let original = shape.found_in(raw);
            let escaped = spaced.as_deref().is_some_and(|view| shape.found_in(view));
            original || escaped
        })
        .collect()
}

/// Refuse the message for the first shape in [`Shape::ALL`] order, if any.
pub fn check(text: &str) -> Result<(), Shape> {
    match shapes(text).first() {
        Some(&shape) => Err(shape),
        None => Ok(()),
    }
}

// Terminal escaping can put a letter directly before a sensitive value.
// Keep the original view too, since a literal backslash can belong to a path.
fn break_view(raw: &[u8]) -> Option<Vec<u8>> {
    if !raw.contains(&b'\\') {
        return None;
    }
    let mut view = Vec::with_capacity(raw.len());
    for &byte in raw {
        if matches!(byte, b'n' | b'r' | b't')
            && let Some(slash @ b'\\') = view.last_mut()
        {
            *slash = b' ';
            view.push(b' ');
        } else {
            view.push(byte);
        }
    }
    Some(view)
}

fn base58(byte: &u8) -> bool {
    byte.is_ascii_alphanumeric() && !matches!(byte, b'0' | b'O' | b'I' | b'l')
}

fn bech(byte: &u8) -> bool {
    b"qpzry9x8gf2tvdw0s3jn54khce6mua7l".contains(&byte.to_ascii_lowercase())
}

fn word(byte: &u8) -> bool {
    byte.is_ascii_alphanumeric() || *byte == b'_'
}

fn token_dash(byte: &u8) -> bool {
    word(byte) || *byte == b'-'
}

fn base64(byte: &u8) -> bool {
    token_dash(byte) || matches!(byte, b'+' | b'/' | b'=')
}

// Each candidate gets only fixed-size lookaround. Check maximal runs
// separately with split so an arbitrarily long run is traversed just once.
fn at_any(bytes: &[u8], matches: impl Fn(&[u8], &[u8]) -> bool) -> bool {
    bytes.iter().enumerate().any(|(i, byte)| {
        byte.is_ascii()
            && bytes
                .split_at_checked(i)
                .is_some_and(|(before, rest)| matches(before, rest))
    })
}

fn body(bytes: &[u8], need: usize, class: fn(&u8) -> bool) -> bool {
    bytes.get(..need).is_some_and(|part| part.iter().all(class))
}

fn prefixed(bytes: &[u8], prefixes: &[&[u8]], need: usize, class: fn(&u8) -> bool) -> bool {
    prefixes.iter().any(|&prefix| {
        bytes
            .strip_prefix(prefix)
            .is_some_and(|rest| body(rest, need, class))
    })
}

fn prefixed_any_case(
    bytes: &[u8],
    prefixes: &[&[u8]],
    need: usize,
    class: fn(&u8) -> bool,
) -> bool {
    prefixes.iter().any(|prefix| {
        bytes
            .split_at_checked(prefix.len())
            .is_some_and(|(head, rest)| {
                head.eq_ignore_ascii_case(prefix) && body(rest, need, class)
            })
    })
}

fn extended_key(bytes: &[u8]) -> bool {
    at_any(bytes, |_, rest| {
        let Some((letter, tail)) = rest.split_first() else {
            return false;
        };
        b"xyztuvXYZTUV".contains(letter) && prefixed(tail, &[b"pub", b"prv"], 20, base58)
    })
}

fn nostr_key(bytes: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] = &[
        b"nsec1",
        b"npub1",
        b"note1",
        b"nprofile1",
        b"nevent1",
        b"naddr1",
        b"ncryptsec1",
    ];
    at_any(bytes, |_, rest| {
        matches!(rest.first(), Some(b'n' | b'N')) && prefixed_any_case(rest, PREFIXES, 20, bech)
    })
}

fn bitcoin_address(bytes: &[u8]) -> bool {
    at_any(bytes, |before, rest| {
        !before.last().is_some_and(u8::is_ascii_alphanumeric)
            && prefixed_any_case(rest, &[b"bc1", b"tb1", b"bcrt1"], 11, bech)
    }) || bytes.split(|byte| !base58(byte)).any(|run| {
        (26..=35).contains(&run.len())
            && matches!(run.first(), Some(b'1' | b'2' | b'3' | b'm' | b'n'))
    })
}

fn payment_string(bytes: &[u8]) -> bool {
    at_any(bytes, |before, rest| {
        if before.last().is_some_and(word) {
            return false;
        }
        prefixed_any_case(
            rest,
            &[b"lnbcrt", b"lnbc", b"lntbs", b"lntb", b"lnsb"],
            1,
            u8::is_ascii_digit,
        ) || prefixed_any_case(rest, &[b"lnurl1", b"lno1", b"lnr1", b"lni1"], 20, bech)
            || prefixed(rest, &[b"cashuA", b"cashuB"], 10, token_dash)
    })
}

fn long_hex(bytes: &[u8]) -> bool {
    bytes
        .split(|byte| !byte.is_ascii_hexdigit())
        .any(|run| run.len() >= 32)
        || at_any(bytes, |before, rest| {
            let Some((pairs, after)) = rest.split_at_checked(6 * 2 + 5) else {
                return false;
            };
            !before.last().is_some_and(u8::is_ascii_hexdigit)
                && !after.first().is_some_and(u8::is_ascii_hexdigit)
                && pairs
                    .split(|&byte| byte == b':')
                    .all(|pair| pair.len() == 2 && pair.iter().all(u8::is_ascii_hexdigit))
        })
}

fn mixed_token(bytes: &[u8]) -> bool {
    let mut count = 0_usize;
    let (mut upper, mut lower, mut digit) = (false, false, false);
    for byte in bytes {
        if !base64(byte) {
            count = 0;
            (upper, lower, digit) = (false, false, false);
            continue;
        }
        count += 1;
        upper |= byte.is_ascii_uppercase();
        lower |= byte.is_ascii_lowercase();
        digit |= byte.is_ascii_digit();
        if count >= 40 && upper && lower && digit {
            return true;
        }
    }
    false
}

// Alongside the mixed token rule, mirror the twelve pasted formats in
// gd-core's catalog_scan::token_end_at. Omit the catalog's named-secret
// and seed-word rules because ordinary alert prose can trigger them.
fn secret_token(bytes: &[u8]) -> bool {
    mixed_token(bytes)
        || bytes.split(|byte| !base58(byte)).any(|run| {
            // WIF and mini keys include their first letter or digit in the length.
            matches!(
                (run.first(), run.len()),
                (Some(b'5' | b'9'), 51) | (Some(b'K' | b'L' | b'c'), 52) | (Some(b'S'), 22 | 30)
            )
        })
        || at_any(bytes, token_at)
}

fn token_at(before: &[u8], rest: &[u8]) -> bool {
    match rest.first() {
        Some(b'A' | b'a') => {
            prefixed(rest, &[b"AgE", b"AgF"], 30, base64)
                || prefixed(rest, &[b"AKIA", b"ASIA"], 16, |byte| {
                    byte.is_ascii_uppercase() || byte.is_ascii_digit()
                })
                || prefixed(rest, &[b"AIza"], 35, token_dash)
                || prefixed_any_case(rest, &[b"age-secret-key-1"], 20, bech)
        }
        Some(b's' | b'S' | b'r' | b'R') => {
            (!before.last().is_some_and(word) && prefixed_any_case(rest, &[b"sk-"], 20, token_dash))
                || prefixed_any_case(
                    rest,
                    &[b"sk_live_", b"sk_test_", b"rk_live_", b"rk_test_"],
                    20,
                    u8::is_ascii_alphanumeric,
                )
        }
        Some(b'g' | b'G') => {
            prefixed_any_case(
                rest,
                &[b"ghp_", b"gho_", b"ghs_", b"ghu_", b"ghr_"],
                30,
                u8::is_ascii_alphanumeric,
            ) || prefixed_any_case(rest, &[b"github_pat_"], 20, word)
                || prefixed_any_case(rest, &[b"glpat-"], 20, token_dash)
        }
        Some(b'x') => prefixed(
            rest,
            &[b"xoxa-", b"xoxb-", b"xoxp-", b"xoxr-"],
            10,
            token_dash,
        ),
        Some(b'0'..=b'9') => telegram(before, rest),
        _ => false,
    }
}

fn telegram(before: &[u8], rest: &[u8]) -> bool {
    if before.last().is_some_and(u8::is_ascii_alphanumeric) && !before.ends_with(b"/bot") {
        return false;
    }
    let digits = rest
        .iter()
        .take(12)
        .take_while(|b| b.is_ascii_digit())
        .count();
    let Some([b':', tail @ ..]) = rest.get(digits..) else {
        return false;
    };
    digits >= 6 && body(tail, 35, token_dash) && !tail.get(35).is_some_and(token_dash)
}
