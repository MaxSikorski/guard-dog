//! The credential-shape scan that runs at compile time on every embedded
//! catalog file (`catalog_files.rs`) and again, on decoded values and on the decoded
//! document stream, when an entry is loaded.
//!
//! **The job of this scan is to catch honest accidents:** a contributor pasting a real seed phrase,
//! private key, nsec, xprv-style key, macaroon, API token, long hex secret or private address into a
//! catalog file. Deliberate obfuscation of one's own secret (TOML escapes inside it, splitting it
//! across a value and a comment or across several keys, repeated dotted-key tricks) is out of scope:
//! only that contributor could be harmed, and every catalog PR is reviewed.
//!
//! This layer is a byte-level backstop, not a TOML reader, and the run-time loader is the line
//! of defence. It joins exactly two things across separators: hex digits (in the folded view,
//! pieces of 4 or more) and seed words (rule S: whitespace, quotes, `#`, `\`, brackets, braces,
//! `:`, `,` and `;` separate words). Key and invoice prefixes (`nsec1`, `xpub`, `lnbc`, ...) and
//! the other token shapes (see [`has_token`]: macaroon bodies, `sk-`, Stripe, GitHub, GitLab, Slack,
//! AWS (`AKIA` and `ASIA`) and Google keys, WIF and mini private keys, named secrets, age keys,
//! and Telegram bot tokens) are matched contiguously in the raw view, in any case where the
//! format allows it. Both layers share the pasted-token
//! check. A quote, a `#` or an escape inside a prefix or body can break the byte-level match.
//! It may refuse harmless text. It does not decode TOML escapes, so a secret
//! written with `\u` escapes inside a string is caught by the run-time loader and the CI test
//! that loads every embedded file, not here. Someone who builds from a modified copy without
//! running the tests could embed such a file.
//!
//! Everything here is a `const fn` over bytes: no regex, no allocation, no
//! indexing, no slicing, so the compiler itself can run it. A catalog file with
//! a credential-shaped line stops the build before a binary exists, whether or
//! not anyone runs the tests. The fixed message of the build error never shows
//! file text; the line number is reported when an entry is loaded (the catalog test).
//!
//! Two views of the bytes, and a finding in either one fails the build:
//! 1. the *raw view*, the file as written: control bytes, 64 hex digits in a row,
//!    the token shapes in `scan_tokens`, and rule S (twelve seed-like words in a
//!    row; whitespace, quotes, `#`, `\`, brackets, braces, `:`, `,` and `;` separate
//!    words, so a seed split by a quote, a trailing comment or a line break is one run);
//! 2. the *folded view*, a copy in ASCII lower case in which every byte that is
//!    not `[a-z0-9]` (quotes, `#`, `\`, newlines, any other byte) is one single
//!    space. Long hex is joined over separators here; key and invoice prefixes are
//!    matched here without regard to case, but only contiguously (a separator inside
//!    the prefix, or between the prefix and its body other than the single one the
//!    format has, ends the match). The folded AWS prefixes are `akia` and `asia`. A match
//!    for a case-sensitive format such as an extended Base58 key is a deliberate over-match.
//!
//! Rule S stays on the raw view: in the folded view every `=` and `.` would
//! separate words too, and the ordinary words of a TOML file (`repo = "https://...`)
//! would add up to twelve in every catalog file.
//!
//! The rules are in `catalog/README.md`. The loader shares the seed, long-hex,
//! `nsec`, private-key-header and pasted-token functions, and scans its decoded document stream with
//! [`joined_prefix`], [`joined_hex_run`] and [`has_seed_run`]. Each rule is linear.

/// Largest text this scan accepts, in bytes; a bigger text reports line 1.
pub const MAX_SCAN_BYTES: usize = 32 * 1024;

const NONE: usize = usize::MAX;

// Byte classes.
const HEX: u8 = 0;
const B64: u8 = 1;
const B58: u8 = 2;
const BECH: u8 = 3;
const TOKEN_DASH: u8 = 4; // [A-Za-z0-9_-]
const ALNUM: u8 = 5;
const ALNUM_UNDER: u8 = 6;
const UPPER_DIGIT: u8 = 7;
const MIX: u8 = 8; // [A-Za-z0-9+=_-]
const ALPHA: u8 = 10;
const DIGIT: u8 = 11;

const fn is_word(c: u8) -> bool {
    matches!(c, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_')
}

const fn in_class(c: u8, class: u8) -> bool {
    match class {
        HEX => c.is_ascii_hexdigit(),
        B64 => {
            matches!(c, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' | b'_' | b'=' | b'-')
        }
        B58 => {
            matches!(c, b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z')
        }
        // The Bech32 data alphabet, in either case (a mixed spelling is invalid Bech32 and
        // is still shaped like a key).
        BECH => matches!(
            c.to_ascii_lowercase(),
            b'0' | b'2'..=b'9' | b'a' | b'c'..=b'h' | b'j'..=b'n' | b'p'..=b'z'
        ),
        TOKEN_DASH => matches!(c, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'),
        ALNUM => c.is_ascii_alphanumeric(),
        ALNUM_UNDER => is_word(c),
        UPPER_DIGIT => matches!(c, b'0'..=b'9' | b'A'..=b'Z'),
        MIX => matches!(c, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'=' | b'_' | b'-'),
        ALPHA => c.is_ascii_alphabetic(),
        DIGIT => c.is_ascii_digit(),
        _ => false,
    }
}

/// The byte at `i`, if there is one. Never panics, never indexes.
const fn at(b: &[u8], i: usize) -> Option<u8> {
    match b.split_at_checked(i) {
        Some((_, rest)) => match rest.first() {
            Some(x) => Some(*x),
            None => None,
        },
        None => None,
    }
}

/// Writes `v` at `i` when `i` is in range.
const fn set(buf: &mut [u8], i: usize, v: u8) {
    if let Some((_, rest)) = buf.split_at_mut_checked(i)
        && let Some(x) = rest.first_mut()
    {
        *x = v;
    }
}

/// The first `n` bytes of `b` (all of it when `n` is too big).
const fn head(b: &[u8], n: usize) -> &[u8] {
    match b.split_at_checked(n) {
        Some((h, _)) => h,
        None => b,
    }
}

const fn min(a: usize, b: usize) -> usize {
    if a < b { a } else { b }
}

/// How many bytes from `start` are in `class`, counting at most `cap`.
const fn count_class(v: &[u8], start: usize, class: u8, cap: usize) -> usize {
    let mut n = 0;
    while n < cap {
        match at(v, start + n) {
            Some(c) if in_class(c, class) => n += 1,
            _ => break,
        }
    }
    n
}

/// Does `v` hold `pat` at `i`? `fold` ignores ASCII case.
const fn starts_with(v: &[u8], i: usize, pat: &[u8], fold: bool) -> bool {
    let mut k = 0;
    while k < pat.len() {
        let (Some(a), Some(b)) = (at(v, i + k), at(pat, k)) else {
            return false;
        };
        let a = if fold { a.to_ascii_lowercase() } else { a };
        if a != b {
            return false;
        }
        k += 1;
    }
    true
}

/// Is the byte before `i` not a word byte (or is there none)?
const fn boundary_before(v: &[u8], i: usize) -> bool {
    match i.checked_sub(1) {
        None => true,
        Some(p) => match at(v, p) {
            Some(c) => !is_word(c),
            None => true,
        },
    }
}

/// Is the byte at `j` not a word byte (or is there none)?
const fn boundary_after(v: &[u8], j: usize) -> bool {
    match at(v, j) {
        Some(c) => !is_word(c),
        None => true,
    }
}

/// `prefix` at `i`, then at least `need` bytes of `class`: the index of the
/// byte that completes the minimal match, or `NONE`.
const fn prefix_run(v: &[u8], i: usize, prefix: &[u8], class: u8, need: usize) -> usize {
    if !starts_with(v, i, prefix, false) {
        return NONE;
    }
    let after = i + prefix.len();
    if count_class(v, after, class, need) == need {
        after + need - 1
    } else {
        NONE
    }
}

/// T5: `nsec1` then at least 20 Bech32 characters, all in any case: the index of the byte
/// that completes the minimal match, or `NONE`.
const fn nsec_end(v: &[u8], i: usize) -> usize {
    if !starts_with(v, i, b"nsec1", true) {
        return NONE;
    }
    let after = i + 5;
    if count_class(v, after, BECH, 20) == 20 {
        after + 19
    } else {
        NONE
    }
}

/// `prefix` (given in lower case) at `i` in any case, then at least `need` bytes of `class`: the
/// index of the byte that completes the minimal match, or `NONE`.
const fn prefix_run_any_case(v: &[u8], i: usize, prefix: &[u8], class: u8, need: usize) -> usize {
    if !starts_with(v, i, prefix, true) {
        return NONE;
    }
    let after = i + prefix.len();
    if count_class(v, after, class, need) == need {
        after + need - 1
    } else {
        NONE
    }
}

const fn wif_end_at(v: &[u8], i: usize) -> usize {
    if i > 0 && matches!(at(v, i - 1), Some(c) if in_class(c, B58)) {
        return NONE;
    }
    let c = at(v, i);
    let n = count_class(v, i, B58, 53);
    if (n == 51 && matches!(c, Some(b'5' | b'9')))
        || (n == 52 && matches!(c, Some(b'K' | b'L' | b'c')))
    {
        i + n - 1
    } else {
        NONE
    }
}

const fn telegram_end_at(v: &[u8], i: usize) -> usize {
    if i > 0
        && matches!(at(v, i - 1), Some(c) if c.is_ascii_alphanumeric())
        && !(i >= 4 && starts_with(v, i - 4, b"/bot", false))
    {
        return NONE;
    }
    let digits = count_class(v, i, DIGIT, 13);
    let colon = i + digits;
    if digits >= 6
        && digits <= 12
        && matches!(at(v, colon), Some(b':'))
        && count_class(v, colon + 1, TOKEN_DASH, 36) == 35
    {
        colon + 35
    } else {
        NONE
    }
}

const fn named_value_start(v: &[u8], mut start: usize, name: &[u8], escaped_quotes: bool) -> usize {
    loop {
        match at(v, start) {
            Some(b' ' | b'\t' | b'"' | b'\'') => start += 1,
            // The decoded stream escapes embedded double quotes to keep string boundaries.
            Some(b'\\') if escaped_quotes && matches!(at(v, start + 1), Some(b'"')) => start += 2,
            _ => break,
        }
    }
    if matches!(name, b"authorization") {
        if starts_with(v, start, b"bearer ", true) {
            return start + 7;
        }
        if starts_with(v, start, b"basic ", true) {
            return start + 6;
        }
    }
    if matches!(name, b"rpcauth") {
        let mut j = start;
        while matches!(at(v, j), Some(c) if c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
        {
            j += 1;
        }
        if j > start && matches!(at(v, j), Some(b':')) {
            return j + 1;
        }
    }
    start
}

const fn named_value_run(v: &[u8], start: usize) -> (usize, bool) {
    let mut j = start;
    let (mut letter, mut digit) = (false, false);
    while let Some(c) = at(v, j) {
        if !in_class(c, MIX) {
            break;
        }
        letter |= c.is_ascii_alphabetic();
        digit |= c.is_ascii_digit();
        j += 1;
        if j - start >= 16 && letter && digit {
            return (j, true);
        }
    }
    (j, false)
}

/// Check strings in a bracketed value. The loader supplies decoded strings with their
/// boundaries marked, and the compile-time guard sees the quotes as written.
const fn named_collection_run(
    v: &[u8],
    start: usize,
    name: &[u8],
    escaped_quotes: bool,
) -> (usize, bool) {
    let mut j = start + 1;
    let mut depth = 1;
    let mut unchecked = v.len();
    while let Some(c) = at(v, j) {
        j += 1;
        match c {
            b'[' | b'{' => depth += 1,
            b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            b'#' => {
                unchecked = min(unchecked, j - 1);
                while matches!(at(v, j), Some(byte) if byte != b'\n') {
                    j += 1;
                }
            }
            b'\'' | b'"' => {
                // This checks only the string's value start. A named assignment
                // inside the quotes still needs its own scan.
                unchecked = min(unchecked, j - 1);
                let value = j;
                while let Some(byte) = at(v, j) {
                    if byte == c {
                        break;
                    }
                    j += 1;
                    if c == b'"' && byte == b'\\' && j < v.len() {
                        j += 1;
                    }
                }
                let value_text = head(v, j);
                if j < v.len() {
                    j += 1;
                }
                let mut next = j;
                while matches!(at(v, next), Some(b' ' | b'\t')) {
                    next += 1;
                }
                if !matches!(at(v, next), Some(b'=' | b':')) {
                    let (end, found) = named_value_run(
                        value_text,
                        named_value_start(value_text, value, name, escaped_quotes),
                    );
                    if found {
                        return (end, true);
                    }
                }
            }
            _ => {}
        }
    }
    (min(j, unchecked), false)
}

/// Find the first key-like value after a secret-sounding name.
pub(crate) const fn named_secret_end(v: &[u8], stream: bool) -> Option<usize> {
    let mut i = 0;
    let mut comment_end = None;
    let mut line_quote = None;
    let mut escaped = false;
    let mut checked_through = 0;
    let mut collection_checked_through = 0;
    let mut authorization_checked_through = 0;
    let mut rpcauth_checked_through = 0;
    while let Some(first) = at(v, i) {
        let start = i;
        i += 1;
        if first == b'\n' {
            comment_end = None;
            line_quote = None;
            escaped = false;
        } else if comment_end.is_none() {
            // An earlier line cannot hide a comment. On this line, a hash
            // inside a quoted string must not truncate a later collection.
            match first {
                _ if escaped => escaped = false,
                b'\\' if matches!(line_quote, Some(b'"')) => escaped = true,
                b'\'' | b'"' if line_quote.is_none() => line_quote = Some(first),
                b'\'' | b'"' if matches!(line_quote, Some(quote) if quote == first) => {
                    line_quote = None;
                }
                b'#' if line_quote.is_none() => {
                    let mut end = i;
                    while matches!(at(v, end), Some(byte) if byte != b'\n') {
                        end += 1;
                    }
                    comment_end = Some(end);
                }
                _ => {}
            }
        }
        if !first.is_ascii_alphabetic()
            || (start > 0 && matches!(at(v, start - 1), Some(c) if c.is_ascii_alphanumeric()))
        {
            continue;
        }
        let mut names: &[&[u8]] = match first.to_ascii_lowercase() {
            b'a' => &[
                b"api_key",
                b"apikey",
                b"api_token",
                b"access_token",
                b"access_key",
                b"auth_token",
                b"auth",
                b"authorization",
                b"adminkey",
            ],
            b'b' => &[b"bearer"],
            b'c' => &[b"client_secret"],
            b'i' => &[b"inkey"],
            b'p' => &[b"private_key", b"password", b"passwd", b"pass"],
            b'r' => &[b"rpcpassword", b"rpcpass", b"rpcauth"],
            b's' => &[b"secret", b"secret_key"],
            b't' => &[b"token"],
            b'x' => &[b"x_api_key"],
            _ => continue,
        };
        while let Some((name, rest)) = names.split_first() {
            names = rest;
            let mut j = start;
            let mut spelling = *name;
            while let (Some(c), Some((wanted, remaining))) = (at(v, j), spelling.split_first()) {
                let c = if c == b'-' {
                    b'_'
                } else {
                    c.to_ascii_lowercase()
                };
                if c != *wanted {
                    break;
                }
                spelling = remaining;
                j += 1;
            }
            if !spelling.is_empty() {
                continue;
            }

            if matches!(at(v, j), Some(b'"' | b'\'')) {
                j += 1;
            }
            let after_name = j;
            while matches!(at(v, j), Some(b' ' | b'\t')) {
                j += 1;
            }
            let separator = at(v, j);
            if matches!(separator, Some(b':' | b'=')) {
                j += 1;
                while matches!(at(v, j), Some(b' ' | b'\t')) {
                    j += 1;
                }
            } else if matches!(*name, b"bearer") && matches!(at(v, after_name), Some(b' ')) {
                j = after_name + 1;
            } else {
                continue;
            }
            let escaped_quotes = stream && comment_end.is_none();
            if matches!(separator, Some(b'=')) && matches!(at(v, j), Some(b'[' | b'{')) {
                // Reuse only the contiguous portion a containing collection examined.
                let checked = match *name {
                    b"authorization" => &mut authorization_checked_through,
                    b"rpcauth" => &mut rpcauth_checked_through,
                    _ => &mut collection_checked_through,
                };
                if j >= *checked {
                    // A collection in a comment cannot cover any later line.
                    let collection = match comment_end {
                        Some(end) => head(v, end),
                        None => v,
                    };
                    let (end, found) = named_collection_run(collection, j, name, escaped_quotes);
                    if found {
                        return Some(end - 1);
                    }
                    *checked = end;
                }
                continue;
            }
            j = named_value_start(v, j, name, escaped_quotes);

            // A later value starting inside a failed run is a suffix of that run and
            // cannot pass either. It may still start past the run, after whitespace.
            if j < checked_through {
                continue;
            }
            let (end, found) = named_value_run(v, j);
            if found {
                return Some(end - 1);
            }
            checked_through = end;
        }
    }
    None
}

const fn mini_key_end_at(v: &[u8], i: usize) -> usize {
    if !matches!(at(v, i), Some(b'S'))
        || (i > 0 && matches!(at(v, i - 1), Some(c) if in_class(c, B58)))
    {
        return NONE;
    }
    let n = count_class(v, i, B58, 31);
    if n == 22 || n == 30 { i + n - 1 } else { NONE }
}

#[cfg(test)]
pub(crate) fn has_mini_key(v: &[u8]) -> bool {
    (0..v.len()).any(|i| mini_key_end_at(v, i) != NONE)
}

/// The well-known pasted token shapes (rules T3 and T8 to T10 and the later formats), matched
/// contiguously at `i`: the index of the byte that completes the minimal match, or `NONE`.
/// Both layers use this one function (the loader through [`has_token`]), so they agree.
///
/// - macaroon body: `AgE` or `AgF`, then 30 of `[A-Za-z0-9+/_=-]` (case kept);
/// - OpenAI-style `sk-`, then 20 of `[A-Za-z0-9_-]`, after a non-word byte, any case;
/// - Stripe-style `sk_live_`, `sk_test_`, `rk_live_`, `rk_test_`, then 20 letters or digits, any case;
/// - GitHub `ghp_`, `gho_`, `ghs_`, `ghu_`, `ghr_`, then 30 letters or digits, and `github_pat_`,
///   then 20 of `[A-Za-z0-9_]`, any case;
/// - GitLab `glpat-`, then 20 of `[A-Za-z0-9_-]`, any case;
/// - Slack `xoxa-`, `xoxb-`, `xoxp-`, `xoxr-`, then 10 of `[A-Za-z0-9_-]`;
/// - AWS `AKIA` or `ASIA`, then 16 capitals or digits, anywhere, no word boundary;
/// - Google `AIza`, then 35 of `[A-Za-z0-9_-]`;
/// - WIF private key: a maximal Base58 run of 51 bytes starting `5` or `9`, or 52 starting
///   `K`, `L` or `c`;
/// - Casascius mini private key: a maximal Base58 run of 22 or 30 bytes starting `S`;
/// - native age secret key: `AGE-SECRET-KEY-1` followed by 20 Bech32 bytes, any case;
/// - Telegram bot token: 6 to 12 digits, a colon and exactly 35 of `[A-Za-z0-9_-]`.
const fn token_end_at(v: &[u8], i: usize) -> usize {
    let mut best = NONE;
    let Some(c) = at(v, i) else { return NONE };
    if c.is_ascii_digit() {
        best = telegram_end_at(v, i);
    }
    match c {
        b'A' | b'a' => {
            best = min(
                best,
                prefix_run_any_case(v, i, b"age-secret-key-1", BECH, 20),
            );
            best = min(best, prefix_run(v, i, b"AgE", B64, 30));
            best = min(best, prefix_run(v, i, b"AgF", B64, 30));
            best = min(best, prefix_run(v, i, b"AIza", TOKEN_DASH, 35));
            if (starts_with(v, i, b"AKIA", false) || starts_with(v, i, b"ASIA", false))
                && count_class(v, i + 4, UPPER_DIGIT, 16) == 16
            {
                best = min(best, i + 19);
            }
        }
        b'x' => {
            let mut k = 0;
            while k < 4 {
                let kind: &[u8] = match k {
                    0 => b"xoxa-",
                    1 => b"xoxb-",
                    2 => b"xoxp-",
                    _ => b"xoxr-",
                };
                best = min(best, prefix_run(v, i, kind, TOKEN_DASH, 10));
                k += 1;
            }
        }
        b'g' | b'G' => {
            let mut k = 0;
            while k < 5 {
                let kind: &[u8] = match k {
                    0 => b"ghp_",
                    1 => b"gho_",
                    2 => b"ghs_",
                    3 => b"ghu_",
                    _ => b"ghr_",
                };
                best = min(best, prefix_run_any_case(v, i, kind, ALNUM, 30));
                k += 1;
            }
            best = min(
                best,
                prefix_run_any_case(v, i, b"github_pat_", ALNUM_UNDER, 20),
            );
            best = min(best, prefix_run_any_case(v, i, b"glpat-", TOKEN_DASH, 20));
        }
        b's' | b'S' | b'r' | b'R' => {
            if boundary_before(v, i) {
                best = min(best, prefix_run_any_case(v, i, b"sk-", TOKEN_DASH, 20));
            }
            best = min(best, prefix_run_any_case(v, i, b"sk_live_", ALNUM, 20));
            best = min(best, prefix_run_any_case(v, i, b"sk_test_", ALNUM, 20));
            best = min(best, prefix_run_any_case(v, i, b"rk_live_", ALNUM, 20));
            best = min(best, prefix_run_any_case(v, i, b"rk_test_", ALNUM, 20));
            best = min(best, mini_key_end_at(v, i));
        }
        b'5' | b'9' | b'K' | b'L' | b'c' => best = min(best, wif_end_at(v, i)),
        _ => {}
    }
    best
}

/// Does `v` hold a pasted token shape or named secret? The loader checks every decoded
/// value and key with this function.
pub(crate) const fn has_token(v: &[u8]) -> bool {
    let mut i = 0;
    while i < v.len() {
        if token_end_at(v, i) != NONE {
            return true;
        }
        i += 1;
    }
    named_secret_end(v, false).is_some()
}

/// The end of the earliest-ending prefix-shaped credential that starts at `i`
/// (rules T3 to T12), or `NONE`.
const fn prefix_hit(v: &[u8], i: usize, c: u8) -> usize {
    let mut best = token_end_at(v, i);
    match c {
        b'x' | b'y' | b'z' | b't' | b'u' | b'v' | b'X' | b'Y' | b'Z' | b'T' | b'U' | b'V' => {
            // T4: extended keys.
            let kind_ok =
                starts_with(v, i + 1, b"pub", false) || starts_with(v, i + 1, b"prv", false);
            if kind_ok && count_class(v, i + 4, B58, 20) == 20 {
                best = min(best, i + 23);
            }
        }
        b'n' | b'N' => {
            // T5: nsec1, in any case.
            best = min(best, nsec_end(v, i));
        }
        b'-' => {
            // T6: a private key block header.
            best = min(best, key_block_at(v, i));
        }
        b'c' => {
            // T7: Cashu tokens.
            if boundary_before(v, i) {
                best = min(best, prefix_run(v, i, b"cashuA", TOKEN_DASH, 10));
                best = min(best, prefix_run(v, i, b"cashuB", TOKEN_DASH, 10));
            }
        }
        b'l' | b'L' => {
            // T11: Lightning invoices (BOLT 11 may be spelled in upper case).
            if boundary_before(v, i) && starts_with(v, i, b"ln", true) {
                let mut k = 0;
                while k < 5 {
                    let net: &[u8] = match k {
                        0 => b"bcrt",
                        1 => b"bc",
                        2 => b"tbs",
                        3 => b"tb",
                        _ => b"sb",
                    };
                    if starts_with(v, i + 2, net, true)
                        && count_class(v, i + 2 + net.len(), DIGIT, 1) == 1
                    {
                        best = min(best, i + 2 + net.len());
                    }
                    k += 1;
                }
            }
        }
        // T12: onion addresses, any case, then a boundary.
        b'.' if starts_with(v, i, b".onion", true) && boundary_after(v, i + 6) => {
            best = min(best, i + 5);
        }
        _ => {}
    }
    best
}

/// The end of the first run of at least `need` hex digits, or `NONE`.
const fn hex_end(v: &[u8], need: usize) -> usize {
    let mut i = 0;
    let mut run = 0;
    while let Some(c) = at(v, i) {
        if in_class(c, HEX) {
            run += 1;
            if run == need {
                return i;
            }
        } else {
            run = 0;
        }
        i += 1;
    }
    NONE
}

/// Does `v` hold an `nsec1` key in any case? The loader's check is this function.
pub(crate) const fn has_nsec(v: &[u8]) -> bool {
    let mut i = 0;
    while i < v.len() {
        if nsec_end(v, i) != NONE {
            return true;
        }
        i += 1;
    }
    false
}

/// The end of the earliest-ending token credential (T1 or T2, T3 to T13) in
/// `v`, or `NONE`.
const fn scan_tokens(v: &[u8]) -> usize {
    let mut best = hex_end(v, 64);
    if let Some(end) = named_secret_end(v, false) {
        best = min(best, end);
    }
    let mut i = 0;
    let mut mix = 0;
    let (mut up, mut lo, mut dg) = (false, false, false);
    while i < v.len() {
        if i > best {
            break;
        }
        let Some(c) = at(v, i) else { break };
        // T13: a maximal run of 40 or more that mixes upper, lower and digits.
        if in_class(c, MIX) {
            mix += 1;
            up |= c.is_ascii_uppercase();
            lo |= c.is_ascii_lowercase();
            dg |= c.is_ascii_digit();
        } else {
            if mix >= 40 && up && lo && dg {
                best = min(best, i - 1);
            }
            mix = 0;
            (up, lo, dg) = (false, false, false);
        }
        best = min(best, prefix_hit(v, i, c));
        i += 1;
    }
    if mix >= 40 && up && lo && dg && i > 0 {
        best = min(best, i - 1);
    }
    best
}

// Unicode White_Space, the set used by char::is_whitespace.
const WHITE_SPACE: &[(u32, u32)] = &[
    (0x0020, 0x0020),
    (0x0009, 0x000d),
    (0x0085, 0x0085),
    (0x00a0, 0x00a0),
    (0x1680, 0x1680),
    (0x2000, 0x200a),
    (0x2028, 0x2029),
    (0x202f, 0x202f),
    (0x205f, 0x205f),
    (0x3000, 0x3000),
];

/// The byte width of a UTF-8 whitespace character at `i`, or zero.
const fn ws_len(t: &[u8], i: usize) -> usize {
    let Some(first) = at(t, i) else { return 0 };
    let (mut cp, width) = match first {
        0..=b' ' => (first as u32, 1),
        0xc2..=0xdf => ((first & 0x1f) as u32, 2),
        0xe0..=0xef => ((first & 0x0f) as u32, 3),
        // White_Space has no four-byte characters.
        _ => return 0,
    };
    let mut n = 1;
    while n < width {
        match at(t, i + n) {
            Some(b @ 0x80..=0xbf) => cp = (cp << 6) | (b & 0x3f) as u32,
            _ => return 0,
        }
        n += 1;
    }
    if width == 3 && cp < 0x800 {
        return 0;
    }
    let mut ranges = WHITE_SPACE;
    while let Some((&(start, end), rest)) = ranges.split_first() {
        if start <= cp && cp <= end {
            return width;
        }
        ranges = rest;
    }
    0
}

/// The end of a private key block header starting at `i`, or `NONE`.
const fn key_block_at(v: &[u8], i: usize) -> usize {
    if !starts_with(v, i, b"-----BEGIN", false) {
        return NONE;
    }
    let after = i + 10;
    let ws = ws_len(v, after);
    if ws == 0 {
        return NONE;
    }
    let mut pos = after + ws;
    while let Some(c) = at(v, pos) {
        if c == b'P' && starts_with(v, pos, b"PRIVATE", false) {
            pos += 7;
            let start = pos;
            let mut ws = ws_len(v, pos);
            while ws != 0 {
                pos += ws;
                ws = ws_len(v, pos);
            }
            if pos > start && starts_with(v, pos, b"KEY", false) {
                return pos + 2;
            }
        } else if c.is_ascii_uppercase() {
            pos += 1;
        } else {
            let ws = ws_len(v, pos);
            if ws == 0 {
                break;
            }
            pos += ws;
        }
    }
    NONE
}

pub(crate) const fn has_key_block(v: &[u8]) -> bool {
    let mut i = 0;
    while let Some(c) = at(v, i) {
        if c == b'-' && key_block_at(v, i) != NONE {
            return true;
        }
        i += 1;
    }
    false
}

// ---------- rule S: seed-word runs ----------

/// Separators of rule S. `#` is one, so a seed split by a trailing comment or written as `#`-led
/// lines inside a string is still one run. Every other punctuation byte (`=`, `.`, `-`, `/`)
/// stays inside its token and breaks the run, so TOML's own `key = "value"` lines never
/// add up to twelve words.
const fn is_sep(c: u8) -> bool {
    matches!(
        c,
        b'\\' | b',' | b';' | b'"' | b'\'' | b'[' | b']' | b'{' | b'}' | b':' | b'#' | 0
    )
}

const fn edge(v: &[u8], i: usize) -> bool {
    matches!(at(v, i), Some(c) if !in_class(c, TOKEN_DASH))
}

/// Rule S: the last byte of the twelfth seed-like word in the first run, or `NONE`.
const fn seed_end(v: &[u8]) -> usize {
    let mut i = 0;
    let mut count = 0;
    while let Some(c) = at(v, i) {
        let ws = ws_len(v, i);
        if ws != 0 || is_sep(c) {
            i += if ws == 0 { 1 } else { ws };
            continue;
        }
        let start = i;
        i += 1;
        while let Some(c) = at(v, i) {
            if is_sep(c) || ws_len(v, i) != 0 {
                break;
            }
            i += 1;
        }
        let len = i - start;
        let leading = count_class(v, start, ALPHA, 9);
        if leading >= 3 && leading <= 8 && leading == len {
            count += 1;
            if count == 12 {
                return i - 1;
            }
            continue;
        }
        let digits = count_class(v, start, DIGIT, 2);
        if digits >= 1
            && (len == digits || (len == digits + 1 && matches!(at(v, i - 1), Some(b'.' | b')'))))
        {
            continue;
        }
        if count == 11 && leading >= 3 && leading <= 8 && leading < len && edge(v, start + leading)
        {
            return start + leading - 1;
        }
        let mut trailing = 0;
        while trailing < 9 && trailing < len {
            if !matches!(at(v, i - trailing - 1), Some(c) if c.is_ascii_alphabetic()) {
                break;
            }
            trailing += 1;
        }
        count = if trailing >= 3 && trailing <= 8 && trailing < len && edge(v, i - trailing - 1) {
            1
        } else {
            0
        };
    }
    NONE
}

pub(crate) const fn has_seed_run(v: &[u8]) -> bool {
    seed_end(v) != NONE
}

// ---------- the folded view ----------

/// The shortest hex run that may be one piece of a long hex split by separators. A split key
/// is joined only when every piece is at least this long, so a version string, a date or a
/// short word (`a`, `be`, `2026`) ends a chain instead of adding to it. Four catches a key
/// cut into pieces of four digits or more. No shipped catalog file holds even a 12-digit chain
/// (checked by hand when the value was chosen), so prose does not come near 64.
pub(crate) const HEX_PIECE_MIN: usize = 4;

/// Writes the folded view of `t` into `out` and returns its length and the input byte that
/// produced folded byte `target` (`NONE` when out of range). A run of bytes that are not
/// `[a-z0-9]` is one space (it maps to the run's first byte); leading separators are dropped.
const fn build_folded(t: &[u8], out: &mut [u8], target: usize) -> (usize, usize) {
    let mut i = 0;
    let mut n = 0;
    let mut orig = NONE;
    let mut sep = true;
    while let Some(b) = at(t, i) {
        let c = b.to_ascii_lowercase();
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            set(out, n, c);
            if n == target {
                orig = i;
            }
            n += 1;
            sep = false;
        } else if !sep {
            set(out, n, b' ');
            if n == target {
                orig = i;
            }
            n += 1;
            sep = true;
        }
        i += 1;
    }
    (n, orig)
}

/// Is `i` the first byte of a space-separated token in the folded view?
const fn token_start(f: &[u8], i: usize) -> bool {
    match i.checked_sub(1) {
        None => true,
        Some(p) => matches!(at(f, p), Some(b' ')),
    }
}

/// Is the folded byte at `j` a token end (a space or the end)?
const fn token_end(f: &[u8], j: usize) -> bool {
    matches!(at(f, j), None | Some(b' '))
}

/// The end of the first hex run of at least 64 digits in the folded view, counting pieces
/// joined over single separators when each piece has at least [`HEX_PIECE_MIN`] digits, or `NONE`.
const fn folded_hex_end(f: &[u8]) -> usize {
    let mut i = 0;
    let mut total = 0; // digits in the finished pieces of the current chain
    let mut cur = 0; // digits in the piece being read
    while let Some(c) = at(f, i) {
        if c.is_ascii_hexdigit() {
            cur += 1;
            if total + cur >= 64 {
                return i;
            }
        } else if c == b' ' {
            total = if cur >= HEX_PIECE_MIN { total + cur } else { 0 };
            cur = 0;
        } else {
            total = 0;
            cur = 0;
        }
        i += 1;
    }
    NONE
}

/// A private key block header in the folded view: `begin`, up to three more words, then
/// `private key`. The end of the header, or `NONE`.
const fn folded_key_block_at(f: &[u8], i: usize) -> usize {
    if !token_start(f, i) || !starts_with(f, i, b"begin ", false) {
        return NONE;
    }
    let mut pos = i + 6;
    let mut words = 0;
    while words < 4 {
        if starts_with(f, pos, b"private key", false) && token_end(f, pos + 11) {
            return pos + 10;
        }
        while !token_end(f, pos) {
            pos += 1;
        }
        if at(f, pos).is_none() {
            return NONE;
        }
        pos += 1;
        words += 1;
    }
    NONE
}

/// Key and invoice prefixes at `i` in the folded view (see the module doc): the end of the
/// match, or `NONE`.
const fn folded_prefix_at(f: &[u8], i: usize) -> usize {
    let mut best = min(NONE, nsec_end(f, i));
    best = min(best, folded_key_block_at(f, i));
    // An extended key: x, y, z, t, u or v, then `pub` or `prv`, then 20 letters or digits.
    if let Some(c) = at(f, i)
        && matches!(c, b'x' | b'y' | b'z' | b't' | b'u' | b'v')
        && (starts_with(f, i + 1, b"pub", false) || starts_with(f, i + 1, b"prv", false))
        && count_class(f, i + 4, ALNUM, 20) == 20
    {
        best = min(best, i + 23);
    }
    if !token_start(f, i) {
        return best;
    }
    // A Lightning invoice: `ln`, the network, a digit.
    if starts_with(f, i, b"ln", false) {
        let mut k = 0;
        while k < 5 {
            let net: &[u8] = match k {
                0 => b"bcrt",
                1 => b"bc",
                2 => b"tbs",
                3 => b"tb",
                _ => b"sb",
            };
            if starts_with(f, i + 2, net, false) && count_class(f, i + 2 + net.len(), DIGIT, 1) == 1
            {
                best = min(best, i + 2 + net.len());
            }
            k += 1;
        }
    }
    // A Cashu token.
    if (starts_with(f, i, b"cashua", false) || starts_with(f, i, b"cashub", false))
        && count_class(f, i + 6, ALNUM, 8) == 8
    {
        best = min(best, i + 13);
    }
    // An AWS access key id.
    if (starts_with(f, i, b"akia", false) || starts_with(f, i, b"asia", false))
        && count_class(f, i + 4, ALNUM, 16) == 16
        && token_end(f, i + 20)
    {
        best = min(best, i + 19);
    }
    // A GitHub token (`ghp_` and its family; the `_` is a separator here).
    if starts_with(f, i, b"gh", false)
        && matches!(at(f, i + 2), Some(b'p' | b'o' | b's' | b'u'))
        && matches!(at(f, i + 3), Some(b' '))
        && count_class(f, i + 4, ALNUM, 30) == 30
    {
        best = min(best, i + 33);
    }
    // An `sk-` key.
    if starts_with(f, i, b"sk ", false) && count_class(f, i + 3, ALNUM, 20) == 20 {
        best = min(best, i + 22);
    }
    best
}

/// The end of the earliest finding in the folded view, or `NONE`.
const fn folded_end(f: &[u8]) -> usize {
    let mut best = folded_hex_end(f);
    let mut i = 0;
    while i < f.len() {
        if i > best {
            break;
        }
        best = min(best, folded_prefix_at(f, i));
        i += 1;
    }
    best
}

/// Does `v` hold long hex, as written or in the folded view? The loader's check is this function.
pub(crate) const fn has_long_hex(v: &[u8]) -> bool {
    if hex_end(v, 64) != NONE {
        return true;
    }
    if v.len() > MAX_SCAN_BYTES {
        return true;
    }
    let mut f = [0u8; MAX_SCAN_BYTES];
    let (n, _) = build_folded(v, &mut f, NONE);
    folded_hex_end(head(&f, n)) != NONE
}

// ---------- the joined view (the loader's decoded document stream) ----------

/// Does the joined view `j` (the decoded document stream with every byte that is not
/// `[A-Za-z0-9]` removed, case kept) hold a key, invoice or token prefix with enough body after
/// it? Every prefix is matched at any position and in any case (case-sensitive only where the
/// format is: `cashuA`, `cashuB`, `AKIA`, `ASIA`, `AgE`, `AgF`, Base58 bodies), because
/// the joined view has no word boundaries. This over-matches on purpose. The loader checks
/// `sk-` keys, `ghp_`-style GitHub tokens, WIF private keys and high-entropy tokens on each
/// decoded value and key.
pub(crate) const fn joined_prefix(j: &[u8]) -> bool {
    let mut i = 0;
    while let Some(c) = at(j, i) {
        if joined_prefix_at(j, i, c) {
            return true;
        }
        i += 1;
    }
    false
}

const fn joined_prefix_at(j: &[u8], i: usize, c: u8) -> bool {
    if nsec_end(j, i) != NONE {
        return true;
    }
    // An extended key.
    if matches!(
        c.to_ascii_lowercase(),
        b'x' | b'y' | b'z' | b't' | b'u' | b'v'
    ) && (starts_with(j, i + 1, b"pub", true) || starts_with(j, i + 1, b"prv", true))
        && count_class(j, i + 4, B58, 20) == 20
    {
        return true;
    }
    // A Lightning invoice: `ln`, the network, a digit.
    if starts_with(j, i, b"ln", true) {
        let mut k = 0;
        while k < 5 {
            let net: &[u8] = match k {
                0 => b"bcrt",
                1 => b"bc",
                2 => b"tbs",
                3 => b"tb",
                _ => b"sb",
            };
            if starts_with(j, i + 2, net, true) && count_class(j, i + 2 + net.len(), DIGIT, 1) == 1
            {
                return true;
            }
            k += 1;
        }
    }
    // A Cashu token.
    if (starts_with(j, i, b"cashuA", false) || starts_with(j, i, b"cashuB", false))
        && count_class(j, i + 6, ALNUM, 10) == 10
    {
        return true;
    }
    // A macaroon.
    if (starts_with(j, i, b"AgE", false) || starts_with(j, i, b"AgF", false))
        && count_class(j, i + 3, ALNUM, 30) == 30
    {
        return true;
    }
    // An AWS access key id.
    if (starts_with(j, i, b"AKIA", false) || starts_with(j, i, b"ASIA", false))
        && count_class(j, i + 4, UPPER_DIGIT, 16) == 16
    {
        return true;
    }
    if starts_with(j, i, b"githubpat", false) && count_class(j, i + 9, ALNUM, 20) == 20 {
        return true;
    }
    // A private key block header: `begin`, then `private key` within a few words.
    if starts_with(j, i, b"begin", true) {
        let mut k = i + 5;
        while k < i + 45 {
            if starts_with(j, k, b"privatekey", true) {
                return true;
            }
            k += 1;
        }
    }
    false
}

/// Does the joined view `j` hold a run of `need` hex digits? (`need` is 64 for a key, 40 for a
/// fingerprint-shaped string.)
pub(crate) const fn joined_hex_run(j: &[u8], need: usize) -> bool {
    hex_end(j, need) != NONE
}

/// T0: the first byte below 0x20 other than tab, newline and carriage return.
const fn control_byte(v: &[u8]) -> usize {
    let mut i = 0;
    while let Some(c) = at(v, i) {
        if c < 0x20 && c != b'\t' && c != b'\n' && c != b'\r' {
            return i;
        }
        i += 1;
    }
    NONE
}

/// 1-based line of the byte at `idx` in `t`.
const fn line_of(t: &[u8], idx: usize) -> usize {
    let mut line = 1;
    let mut i = 0;
    while i < idx {
        if matches!(at(t, i), Some(b'\n')) {
            line += 1;
        }
        i += 1;
    }
    line
}

const fn earliest(best: usize, line: usize) -> usize {
    if line != 0 && (best == 0 || line < best) {
        line
    } else {
        best
    }
}

/// The 1-based line of the first credential-shaped text in `text`, or 0 when none.
/// A `const fn`, so `catalog_files.rs` runs it at compile time on every embedded file.
/// At run time it uses one 32 KiB buffer on the stack.
#[must_use]
pub const fn credential_line(text: &str) -> usize {
    let t = text.as_bytes();
    if t.len() > MAX_SCAN_BYTES {
        return 1;
    }
    let mut best = 0;
    // The raw view.
    let end = min(min(control_byte(t), scan_tokens(t)), seed_end(t));
    if end != NONE {
        best = earliest(best, line_of(t, end));
    }
    // The folded view.
    let mut f = [0u8; MAX_SCAN_BYTES];
    let (n, _) = build_folded(t, &mut f, NONE);
    let end = folded_end(head(&f, n));
    if end != NONE {
        let (_, orig) = build_folded(t, &mut f, end);
        best = earliest(best, line_of(t, orig));
    }
    best
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn guard_whitespace_matches_char_is_whitespace() {
        for point in 0..=0x10ffff {
            let Some(ch) = char::from_u32(point) else {
                continue;
            };
            let mut bytes = [0; 4];
            let encoded = ch.encode_utf8(&mut bytes);
            let expected = if ch.is_whitespace() { encoded.len() } else { 0 };
            assert_eq!(
                ws_len(encoded.as_bytes(), 0),
                expected,
                "wrong whitespace classification for code point {point}"
            );
        }
    }

    #[test]
    fn the_folded_view_is_lower_case_alphanumerics_split_by_single_spaces() {
        let mut out = [0; MAX_SCAN_BYTES];
        let (len, orig) = build_folded(b"--Ab,\n\"C1\" # d_e\xc2\xa0f", &mut out, 2);
        assert!(head(&out, len) == b"ab c1 d e f", "wrong folded view");
        assert_eq!(orig, 4, "the separator after `ab` maps to its first byte");
    }
}
