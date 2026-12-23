//! Read a piped list once. Only aggregate counts and fixed text reach the report.

use gd_core::Untrusted;
use gd_core::coin_list::{CoinCounts, CoinListError, History, MAX_LIST_BYTES, count_coins};
use gd_core::key_visibility::{KeyVisibility, ScriptKind, UnknownWhy};
use gd_notify::alert::CLOSING_LINES;
use std::fmt::{self, Write as _};
use std::io::Read;

// Keep the four conditions identical in the report and the static help text.
macro_rules! history_conditions {
    () => {
        "    1. Reuse tracking (avoid_reuse) was switched on first.
    2. You then ran two full rescans in a row, both without an error. Each used
       rescanblockchain 0 with no stop height to check block 0 through the newest block
       and the current mempool (unconfirmed transactions).
       The wallet knew every address in this list before the second rescan started.
       A rescan can miss old spends from addresses it learns along the way.
    3. Since the first rescan started, no address, key or descriptor has been imported, and
       the wallet has not been restored from a backup.
    4. Reuse tracking has stayed on ever since.
"
    };
}

/// How to pipe one wallet's list and when to confirm its history.
pub const HOW_TO: &str = concat!(
    r#"Run this line as written in a shell such as Bash on your node. When it waits for input,
type your wallet name on one line and press Enter.

  (IFS= read -r wallet && bitcoin-cli -rpcwallet="$wallet" listunspent 0 9999999 '[]' true '{"include_immature_coinbase":true}') | guard-dog coins

Pipe the list straight in. It holds your addresses and your wallet's public keys, so don't save it
to a file and don't paste it into a website or a chat. Guard Dog reads it, prints counts and keeps
nothing. It needs no wallet login and uses no network.

Add --history-complete at the end only if all four are true for this wallet:
"#,
    history_conditions!(),
    "If you're not sure, leave it off. Coins Guard Dog can't tell about are counted as unknown.\n"
);

/// Why Guard Dog refused the entire coin check.
#[derive(Debug)]
pub enum CoinsError {
    /// The process failed the scanner's privilege check.
    Privilege(crate::ScanError),
    /// Standard input is a terminal.
    NoList,
    /// Reading the pipe failed. The system error can contain private text.
    CouldNotRead,
    /// The counter refused the input.
    List(CoinListError),
}

impl std::error::Error for CoinsError {}

impl fmt::Display for CoinsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Privilege(error) => error.fmt(f),
            Self::NoList => write!(
                f,
                "Guard Dog needs your coin list piped in.\n\n{}",
                HOW_TO.trim_end_matches('\n')
            ),
            Self::CouldNotRead => {
                f.write_str("Guard Dog could not read the piped list. Nothing was counted.")
            }
            Self::List(error) => error.fmt(f),
        }
    }
}

/// Refuse root and terminal input, then count one complete list from the pipe.
pub fn report(
    input: impl Read,
    input_is_terminal: bool,
    history_complete: bool,
) -> Result<String, CoinsError> {
    read_list(
        input,
        input_is_terminal,
        history_complete,
        crate::refuse_root,
    )
}

/// Run the same check with a supplied effective user id. For tests only.
#[cfg(feature = "test-support")]
pub fn report_with_euid(
    input: impl Read,
    input_is_terminal: bool,
    history_complete: bool,
    euid: Option<u32>,
) -> Result<String, CoinsError> {
    read_list(input, input_is_terminal, history_complete, || {
        crate::refuse_root_with_euid(euid)
    })
}

fn read_list(
    input: impl Read,
    input_is_terminal: bool,
    history_complete: bool,
    refuse_root: impl FnOnce() -> Result<(), crate::ScanError>,
) -> Result<String, CoinsError> {
    refuse_root().map_err(CoinsError::Privilege)?;
    if input_is_terminal {
        return Err(CoinsError::NoList);
    }
    let history = if history_complete {
        History::UserSaysComplete
    } else {
        History::NotConfirmed
    };
    // One byte past the limit distinguishes an oversized list from a complete one.
    let mut bytes = Vec::new();
    input
        .take((MAX_LIST_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| CoinsError::CouldNotRead)?;
    let counts = count_coins(&Untrusted::new(bytes), history).map_err(CoinsError::List)?;
    Ok(render(&counts, history_complete))
}

/// Show only counts, including why a history claim could not be used.
/// A different claim from the one supplied at counting time gets a refusal instead.
#[must_use]
pub fn render(counts: &CoinCounts, history_complete: bool) -> String {
    if history_complete != counts.history_claimed() {
        return "Guard Dog can't show these counts because the history confirmation changed. Run the check again.\n".into();
    }
    let mut out = format!(
        "Guard Dog coin check: which coins in your list have a public key people can already see\n\nCoins in the list: {}\n",
        counts.total()
    );
    if counts.total() == 0 {
        out.push_str("  The list was empty. That doesn't mean you have no coins: check the wallet name and the command
  (guard-dog coins --help shows it).
");
    } else {
        details(&mut out, counts);
    }
    out.push_str(
        "
This check can't see:
  - the same key used through another address type
  - an extended public key (xpub) or descriptor you shared with an app, a website or a person
  - the keys of announced Lightning channels, or coins held by LND, Core Lightning or other software
  - spends your wallet never marked, such as an unconfirmed spend that left the mempool
    before tracking began
  - coins missing from the list. Locked coins and coins being spent are never in it. Unconfirmed
    coins and new mining rewards are missing unless you asked for them (guard-dog coins --help has
    the command that asks). Every other wallet needs its own list.
  - whether the list is complete. A short or empty list doesn't mean there are no other coins.
Guard Dog used no network for this check, saved nothing and printed only counts.

",
    );
    for line in CLOSING_LINES {
        let _ = writeln!(out, "{line}");
    }
    out
}

const HISTORY_UNKNOWN: KeyVisibility = KeyVisibility::Unknown(UnknownWhy::HistoryNotKnown);
const OTHER_SCRIPT: KeyVisibility = KeyVisibility::Unknown(UnknownWhy::UnrecognizedScript);

fn details(out: &mut String, counts: &CoinCounts) {
    let visible = counts.with(KeyVisibility::Visible);
    let not_seen = counts.with(KeyVisibility::NotSeen);
    let uncertain = counts.with(HISTORY_UNKNOWN);
    let other = counts.with(OTHER_SCRIPT);
    let unknown = uncertain + other;
    let no_key = counts.with(KeyVisibility::NoKey);

    let _ = writeln!(out, "  Key visible: {visible}");
    if counts.history_used() {
        let _ = writeln!(out, "  Key not seen through this script: {not_seen}");
    }
    let _ = writeln!(out, "  Unknown: {unknown}");
    if no_key > 0 {
        let _ = writeln!(out, "  No key in the script: {no_key}");
    }
    if counts.history_claimed() && !counts.history_used() {
        out.push_str(
            "
Guard Dog ignored --history-complete, because this list doesn't show reuse tracking (avoid_reuse)
switched on for every coin.
",
        );
    }

    if visible > 0 {
        let _ = writeln!(out, "\nKey visible: {visible}");
        let on_arrival = |kind| {
            matches!(
                kind,
                ScriptKind::P2pk | ScriptKind::BareMultisig | ScriptKind::P2tr
            )
        };
        rows(
            out,
            counts,
            KeyVisibility::Visible,
            on_arrival,
            "  These types show the key as soon as a coin arrives:",
        );
        rows(out, counts, KeyVisibility::Visible, |kind| !on_arrival(kind),
            "  Your wallet recorded an earlier spend from the same address. A spend shows the key, or a script
  that nearly always holds it:");
    }
    if not_seen > 0 {
        let _ = writeln!(out, "\nKey not seen through this script: {not_seen}");
        rows(out, counts, KeyVisibility::NotSeen, |_| true,
            "  You said this wallet's history is complete. It has no reuse mark for these addresses.
  This covers the coin's own script only, the lock behind its address. The same key may be visible
  in another way (see the list below).");
    }
    if unknown > 0 {
        let _ = writeln!(out, "\nUnknown: {unknown}");
        out.push_str("  Guard Dog can't tell for these. Don't read unknown as good news.\n");
        let reason = if counts.reuse_field_on_every_coin() {
            "  Your wallet has no reuse mark for these addresses. That doesn't rule out a spend. Bitcoin Core
  only marks addresses while reuse tracking (avoid_reuse) is on:"
        } else {
            "  The list doesn't say for every coin whether its address has a reuse mark. Bitcoin Core
  only shows that while reuse tracking (avoid_reuse) is on:"
        };
        rows(out, counts, HISTORY_UNKNOWN, |_| true, reason);
        if other > 0 {
            let _ = writeln!(
                out,
                "  Guard Dog doesn't recognise the type of these coins: {other}"
            );
        }
    }
    if no_key > 0 {
        let _ = writeln!(out, "\nNo key in the script: {no_key}");
        out.push_str("  These are anchor outputs. They have no key, and anyone can spend them.\n");
    }

    if visible > 0 {
        out.push_str(
            "
What a visible key means
  A public key is the half of a key pair that others can see. It does not show your seed or your
  private key. It matters if someone finds a way to work out a private key from a public one.
",
        );
    }
    if uncertain > 0 {
        out.push_str(
            "
Getting fewer unknowns
  Guard Dog counts a key as not seen only when you confirm that all four are true for this wallet:
",
        );
        out.push_str(history_conditions!());
        out.push_str("  If you're sure of all four, run it again with --history-complete at the end. If you're not sure,
  leave it off. A pruned node can't do a full rescan, so there these coins stay unknown.
  Read about avoid_reuse before you switch it on: it also changes which coins Bitcoin Core picks
  when you pay, and the balance it shows.
");
    }
    out.push_str("\nAddress beginnings above are for Bitcoin's main network. Test networks use different ones.\n");
}

fn rows(
    out: &mut String,
    counts: &CoinCounts,
    answer: KeyVisibility,
    include: impl Fn(ScriptKind) -> bool,
    sentence: &str,
) {
    let mut introduction = Some(sentence);
    for kind in ScriptKind::ALL {
        let n = counts.count(kind, answer);
        if n == 0 || !include(kind) {
            continue;
        }
        let label = match kind {
            ScriptKind::P2pk => "Pay to public key (very old, no address)",
            ScriptKind::BareMultisig => "Bare multisig (old, no address)",
            ScriptKind::P2tr => "Taproot (bc1p addresses)",
            ScriptKind::P2pkh => "Legacy (addresses starting with 1)",
            ScriptKind::P2sh => "Script or wrapped SegWit (addresses starting with 3)",
            ScriptKind::P2wpkh => "Native SegWit, single key (short bc1q addresses)",
            ScriptKind::P2wsh => "Native SegWit script, such as multisig (long bc1q addresses)",
            ScriptKind::Anchor | ScriptKind::Unrecognized => continue,
        };
        if let Some(line) = introduction.take() {
            let _ = writeln!(out, "{line}");
        }
        let _ = writeln!(out, "    {label}: {n}");
    }
}
