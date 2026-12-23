//! Check the complete terminal text, the input boundary and where counts can go.

use gd_core::coin_list::{CoinListError, MAX_LIST_BYTES};
use gd_core::key_visibility::ScriptKind::{self, *};
use gd_core::privilege::Refusal;
use gd_notify::alert::CLOSING_LINES;
use gd_scan::ScanError;
use gd_scan::coins::{CoinsError, HOW_TO, report, report_with_euid};
use std::io::{self, Read};
use std::path::Path;

const A: &str = include_str!("coins_text/a.txt");
const B: &str = include_str!("coins_text/b.txt");
const C: &str = include_str!("coins_text/c.txt");
const D: &str = include_str!("coins_text/d.txt");
const HELP: &str = include_str!("coins_text/how_to.txt");

type Coin = (ScriptKind, Option<bool>);

fn list(coins: &[Coin]) -> String {
    let mut entries = Vec::new();
    for (kind, reused) in coins {
        let filler = if *reused == Some(true) { "cd" } else { "ab" };
        let script = match kind {
            P2pk => format!("2102{}ac", "22".repeat(32)),
            BareMultisig => format!("512102{}51ae", "22".repeat(32)),
            P2tr => format!("5120{}", "11".repeat(32)),
            P2pkh => format!("76a914{}88ac", filler.repeat(20)),
            P2sh => format!("a914{}87", filler.repeat(20)),
            P2wpkh => format!("0014{}", filler.repeat(20)),
            P2wsh => format!("0020{}", filler.repeat(32)),
            Anchor => "51024e73".into(),
            Unrecognized => String::new(),
        };
        let field = match reused {
            Some(value) => format!(r#","reused":{value}"#),
            None => String::new(),
        };
        entries.push(format!(r#"{{"scriptPubKey":"{script}"{field}}}"#));
    }
    format!("[{}]", entries.join(","))
}

fn samples() -> [(Vec<Coin>, bool, &'static str); 4] {
    let yes = Some(true);
    let no = Some(false);
    [
        (
            vec![
                (P2pk, no),
                (P2tr, no),
                (P2tr, no),
                (P2wpkh, yes),
                (P2pkh, no),
                (P2sh, no),
                (P2wpkh, no),
                (P2wpkh, no),
                (Unrecognized, no),
            ],
            false,
            A,
        ),
        (
            vec![
                (P2tr, no),
                (P2wsh, no),
                (P2wpkh, yes),
                (P2sh, yes),
                (P2pkh, no),
                (P2wpkh, no),
                (P2wpkh, no),
                (Anchor, no),
            ],
            true,
            B,
        ),
        (
            vec![(BareMultisig, None), (P2pkh, None), (P2wsh, None)],
            true,
            C,
        ),
        (vec![], false, D),
    ]
}

fn check(coins: &[Coin], claim: bool) -> Result<String, CoinsError> {
    report(list(coins).as_bytes(), false, claim)
}

#[test]
fn the_four_reports_are_the_reviewed_text() -> Result<(), CoinsError> {
    for (coins, claim, expected) in samples() {
        assert_eq!(check(&coins, claim)?, expected);
    }
    assert_eq!(HOW_TO, HELP);
    Ok(())
}

// Check the words independently of the counter's classifications.
#[derive(Clone, Copy)]
enum Reason {
    Script,
    Spend,
    Confirmed,
    Incomplete,
    Missing,
    Other,
    Keyless,
}

fn singles() -> impl Iterator<Item = (Coin, bool, &'static str, Reason)> {
    use Reason::*;
    // Reused true, false, absent. First without the claim, then with it.
    let shown = [Script; 6];
    let hashed = [Spend, Incomplete, Missing, Spend, Confirmed, Missing];
    [
        (P2pk, "Pay to public key (very old, no address)", shown),
        (BareMultisig, "Bare multisig (old, no address)", shown),
        (P2tr, "Taproot (bc1p addresses)", shown),
        (P2pkh, "Legacy (addresses starting with 1)", hashed),
        (
            P2sh,
            "Script or wrapped SegWit (addresses starting with 3)",
            hashed,
        ),
        (
            P2wpkh,
            "Native SegWit, single key (short bc1q addresses)",
            hashed,
        ),
        (
            P2wsh,
            "Native SegWit script, such as multisig (long bc1q addresses)",
            hashed,
        ),
        (Anchor, "", [Keyless; 6]),
        (Unrecognized, "", [Other; 6]),
    ]
    .into_iter()
    .flat_map(|(kind, label, answers)| {
        let flags = [false, true].into_iter().flat_map(|claim| {
            [Some(true), Some(false), None]
                .into_iter()
                .map(move |field| (field, claim))
        });
        flags
            .zip(answers)
            .map(move |((field, claim), answer)| ((kind, field), claim, label, answer))
    })
}

#[test]
fn every_answer_has_its_row_and_its_sentence() -> Result<(), CoinsError> {
    use Reason::*;
    let mut tested = 0;
    for (coin, claim, label, reason) in singles() {
        let text = check(&[coin], claim)?;
        let (heading, sentence) = match reason {
            Script => (
                "Key visible",
                "These types show the key as soon as a coin arrives:",
            ),
            Spend => (
                "Key visible",
                "Your wallet recorded an earlier spend from the same address. A spend shows the key, or a script\n  that nearly always holds it:",
            ),
            Confirmed => (
                "Key not seen through this script",
                "You said this wallet's history is complete, and it has no record of a spend from these addresses.\n  This covers the coin's own script only, the lock behind its address. The same key may be visible\n  in another way (see the list below).",
            ),
            Incomplete => (
                "Unknown",
                "Your wallet has no record of a spend from these addresses. That isn't proof, because it only\n  records spends while reuse tracking (avoid_reuse) is on:",
            ),
            Missing => (
                "Unknown",
                "The list doesn't show, for every coin, whether its address was spent from before. Bitcoin Core\n  only shows that while reuse tracking (avoid_reuse) is on:",
            ),
            Other => (
                "Unknown",
                "Guard Dog doesn't recognise the type of these coins: 1",
            ),
            Keyless => (
                "No key in the script",
                "These are anchor outputs. They have no key, and anyone can spend them.",
            ),
        };
        let mut summary = "Coins in the list: 1\n".to_owned();
        let mut group = format!("{heading}: 1\n");
        if heading == "Unknown" {
            group.push_str("  Guard Dog can't tell for these. Don't read unknown as good news.\n");
        }
        group.push_str(&format!("  {sentence}"));
        if !label.is_empty() {
            group.push_str(&format!("\n    {label}: 1"));
        }
        for name in [
            "Key visible",
            "Key not seen through this script",
            "Unknown",
            "No key in the script",
        ] {
            let present = name == heading;
            if matches!(name, "Key visible" | "Unknown")
                || present
                || (name == "Key not seen through this script" && claim && coin.1.is_some())
            {
                summary.push_str(&format!("  {name}: {}\n", usize::from(present)));
            }
            assert_eq!(
                text.matches(&format!("\n{name}:")).count(),
                usize::from(present)
            );
        }
        assert!(text.contains(&format!("\n{summary}\n")));
        assert!(text.contains(&format!("\n\n{group}\n\n")));
        assert_eq!(
            text.contains("\nWhat a visible key means\n"),
            heading == "Key visible"
        );
        assert_eq!(
            text.contains("\nGetting fewer unknowns\n"),
            matches!(reason, Incomplete | Missing)
        );
        tested += 1;
    }
    assert_eq!(tested, 54);
    Ok(())
}

#[test]
fn the_ignored_claim_is_said_out_loud() -> Result<(), CoinsError> {
    let note = "Guard Dog ignored --history-complete, because this list doesn't show reuse tracking (avoid_reuse)\nswitched on for every coin.";
    for (coins, ignored) in [
        (vec![], false),
        (vec![(P2tr, None), (P2tr, None)], true),
        (vec![(P2pkh, Some(false)), (P2tr, None)], true),
        (vec![(P2pkh, Some(false)), (P2tr, Some(true))], false),
    ] {
        for claim in [false, true] {
            let text = check(&coins, claim)?;
            let expected = usize::from(claim && ignored);
            assert_eq!(text.matches(note).count(), expected);
            assert_eq!(text.matches("Guard Dog ignored").count(), expected);
        }
    }
    Ok(())
}

fn all_reports() -> Result<Vec<String>, CoinsError> {
    samples()
        .into_iter()
        .map(|(coins, claim, _)| check(&coins, claim))
        .chain(singles().map(|(coin, claim, _, _)| check(&[coin], claim)))
        .collect()
}

fn errors() -> [(CoinsError, String); 8] {
    use CoinListError::*;
    use CoinsError::*;
    let bad = "Guard Dog can't read this as a coin list. It needs exactly what bitcoin-cli listunspent prints, from one wallet at a time. Nothing was counted.";
    [
        (NoList, format!("Guard Dog needs your coin list piped in.\n\n{}", HELP.trim_end_matches('\n'))),
        (CouldNotRead, "Guard Dog could not read the piped list. Nothing was counted.".into()),
        (List(Empty), "Nothing arrived. If bitcoin-cli printed an error, fix that first, then run the command again.".into()),
        (List(TooLarge), "The list is larger than 32 MiB, so Guard Dog stopped. Nothing was counted.".into()),
        (List(TooManyCoins), "The list has more than 20,000 coins, so Guard Dog stopped. Nothing was counted.".into()),
        (List(TooDeep), bad.into()),
        (List(NotACoinList), bad.into()),
        (Privilege(ScanError::Privilege(Refusal::RunningAsRoot)), Refusal::RunningAsRoot.to_string()),
    ]
}

#[test]
fn no_text_promises_safety_or_tells_anyone_to_act() -> Result<(), CoinsError> {
    let mut texts = all_reports()?;
    texts.push(HOW_TO.to_owned());
    texts.extend(errors().map(|(error, _)| error.to_string()));
    let closing = format!("\n\n{}\n", CLOSING_LINES.join("\n"));
    for text in texts {
        let body = text
            .strip_suffix(&closing)
            .unwrap_or(&text)
            .to_ascii_lowercase();
        assert!(
            body.bytes()
                .all(|b| b == b'\n' || (b' '..=b'~').contains(&b))
        );
        for word in body.split(|c: char| !c.is_ascii_alphanumeric()) {
            assert!(!matches!(
                word,
                "safe"
                    | "secure"
                    | "clean"
                    | "protected"
                    | "immune"
                    | "guaranteed"
                    | "quantum"
                    | "urgent"
                    | "move"
                    | "sweep"
                    | "transfer"
                    | "consolidate"
                    | "migrate"
                    | "sell"
                    | "withdraw"
            ));
        }
        // No schemes, host names or email addresses, even without a protocol.
        assert!(!body.contains("://") && !body.contains('@'));
        assert!(
            !body
                .split('.')
                .skip(1)
                .any(|rest| rest.starts_with(|c: char| c.is_ascii_alphanumeric()))
        );
        for scheme in [
            "http:",
            "https:",
            "ftp:",
            "ws:",
            "wss:",
            "nostr:",
            "bitcoin:",
            "lightning:",
            "mailto:",
            "tel:",
        ] {
            assert!(!body.contains(scheme));
        }
        for line in body.lines().map(str::trim_start) {
            if line.starts_with("key not seen") || line.starts_with("not seen") {
                assert!(line.contains("not seen through this script: "));
            }
        }
    }
    Ok(())
}

#[test]
fn every_report_says_what_it_cannot_see_and_ends_with_the_closing_lines()
-> Result<(), Box<dyn std::error::Error>> {
    let closing = format!("\n\n{}\n", CLOSING_LINES.join("\n"));
    let (_, limits) = D
        .split_once("\n\nThis check can't see:\n")
        .ok_or("missing limits")?;
    let limits = limits.strip_suffix(&closing).ok_or("missing ending")?;
    for text in all_reports()? {
        assert!(text.ends_with(&format!("\n\nThis check can't see:\n{limits}{closing}")));
        assert_eq!(text.matches("This check can't see:").count(), 1);
        for line in CLOSING_LINES {
            assert_eq!(text.matches(line).count(), 1);
        }
    }
    Ok(())
}

#[test]
fn error_sentences_are_the_reviewed_text() {
    for (error, expected) in errors() {
        assert_eq!(error.to_string(), expected);
    }
}

struct NeverRead;

impl Read for NeverRead {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        unreachable!("refusal must come before reading");
    }
}

#[test]
fn a_terminal_is_told_how_to_pipe_and_is_not_read() {
    let result = report(NeverRead, true, false);
    assert!(matches!(&result, Err(CoinsError::NoList)));
    assert_eq!(
        result.unwrap_err().to_string(),
        format!(
            "Guard Dog needs your coin list piped in.\n\n{}",
            HELP.trim_end_matches('\n')
        )
    );
}

#[test]
fn root_is_refused_before_anything_is_read() {
    for terminal in [false, true] {
        let result = report_with_euid(NeverRead, terminal, false, Some(0));
        assert!(matches!(
            result,
            Err(CoinsError::Privilege(ScanError::Privilege(
                Refusal::RunningAsRoot
            )))
        ));
    }
}

struct Endless(usize);

impl Read for Endless {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        assert!(
            bytes.len() <= MAX_LIST_BYTES + 1 - self.0,
            "reader exceeded its limit"
        );
        self.0 += bytes.len();
        bytes.fill(b' ');
        Ok(bytes.len())
    }
}

#[test]
fn an_endless_input_is_read_only_to_the_limit() {
    let mut reader = Endless(0);
    let result = report(&mut reader, false, false);
    assert!(matches!(
        result,
        Err(CoinsError::List(CoinListError::TooLarge))
    ));
    assert_eq!(reader.0, MAX_LIST_BYTES + 1);
}

#[test]
fn a_read_error_keeps_its_text_to_itself() {
    struct Broken;
    const MARK: &str = "invented-read-error-21354";
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other(MARK))
        }
    }
    // Even a complete array is unusable until the pipe ends normally.
    let error = report("[]".as_bytes().chain(Broken), false, false).unwrap_err();
    assert!(!error.to_string().contains(MARK));
    assert!(!format!("{error:?}").contains(MARK));
    assert!(matches!(error, CoinsError::CouldNotRead));
}

#[test]
fn nothing_from_the_list_is_printed() {
    let address = "invented-A18391";
    let label = "planted-L29783";
    let txid = "37".repeat(32);
    let amount = "0.58172946";
    let script = "ad".repeat(20);
    let redeem = "de".repeat(12);
    let witness = "ac".repeat(16);
    let desc = "invented-D83719";
    let parent = "invented-P73921";
    let name = "invented-N56193";
    let markers = [
        address, label, &txid, amount, &script, &redeem, &witness, desc, parent, name,
    ];
    let marked = format!(
        r#"{{
        "address":"{address}","label":"{label}","txid":"{txid}","amount":{amount},
        "scriptPubKey":"a914{script}87","redeemScript":"{redeem}","witnessScript":"{witness}",
        "desc":"{desc}","parent_descs":["{parent}"],"{name}":null,"reused":true
    }}"#
    );
    for (input, valid) in [
        (format!("[{marked}]"), true),
        (format!("[{marked},{{}}]"), false),
        (format!("[{marked}] {name}"), false),
        (
            format!("[{}]", marked.replace(":true", &format!(r#":"{label}""#))),
            false,
        ),
        (format!("[{}]", marked.replace(&script, label)), false),
        (
            format!(
                r#"[{marked},{{"scriptPubKey":"","extra":{}}}]"#,
                "[".repeat(9)
            ),
            false,
        ),
    ] {
        for claim in [false, true] {
            let result = report(input.as_bytes(), false, claim);
            assert_eq!(result.is_ok(), valid);
            let mut text = format!("{result:?}");
            match result {
                Ok(output) => text.push_str(&output),
                Err(error) => text.push_str(&error.to_string()),
            }
            for marker in markers {
                for part in marker.as_bytes().windows(8) {
                    assert!(!text.as_bytes().windows(8).any(|window| window == part));
                }
            }
        }
    }
}

#[test]
fn the_coin_code_names_no_network_file_or_environment() {
    fn check_source(source: &str, allowed: &[&str]) {
        let imports: Vec<_> = source
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("use "))
            .collect();
        assert_eq!(imports, allowed);
        for item in [
            "std::net",
            "std::fs",
            "std::env",
            "std::process",
            "std::thread",
            "std::time",
            "TcpStream",
            "UdpSocket",
            "rustix",
            "rustls",
            "crate::notify",
            "crate::lnd",
            "crate::preflight",
            "lnd_rest",
            "relay",
            "send_alerts",
            "print!",
            "println!",
            "eprint!",
            "eprintln!",
            "dbg!",
        ] {
            assert!(!source.contains(item), "unexpected {item}");
        }
    }
    check_source(
        include_str!("../src/coins.rs"),
        &[
            "use gd_core::Untrusted;",
            "use gd_core::coin_list::{CoinCounts, CoinListError, History, MAX_LIST_BYTES, count_coins};",
            "use gd_core::key_visibility::{KeyVisibility, ScriptKind, UnknownWhy};",
            "use gd_notify::alert::CLOSING_LINES;",
            "use std::fmt::{self, Write as _};",
            "use std::io::Read;",
        ],
    );
    check_source(
        include_str!("../../gd-core/src/coin_list.rs"),
        &[
            "use std::{cell::Cell, collections::BTreeMap, fmt};",
            "use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};",
            "use crate::Untrusted;",
            "use crate::key_visibility::{KeyVisibility, PastSpends, ScriptKind, key_visibility};",
        ],
    );
    check_source(
        include_str!("../../gd-core/src/key_visibility.rs"),
        &[
            "use KeyVisibility::*;",
            "use PastSpends::*;",
            "use ScriptKind::*;",
            "use UnknownWhy::*;",
        ],
    );
}

#[test]
fn coin_counts_never_reach_an_alert() -> io::Result<()> {
    fn check_tree(path: &Path) -> io::Result<()> {
        let kind = path.symlink_metadata()?.file_type();
        if kind.is_dir() {
            for entry in path.read_dir()? {
                check_tree(&entry?.path())?;
            }
        } else {
            assert!(kind.is_file());
            let source = std::fs::read_to_string(path)?;
            for item in ["coin_list", "key_visibility", "CoinCounts", "coins::"] {
                assert!(
                    !source.contains(item),
                    "unexpected {item} in {}",
                    path.display()
                );
            }
        }
        Ok(())
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    check_tree(&root.join("../gd-notify/src"))?;
    check_tree(&root.join("src/notify.rs"))
}
