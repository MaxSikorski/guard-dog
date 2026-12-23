//! The `guard-dog` command.

use clap::{
    Args, Parser, Subcommand,
    builder::{OsStringValueParser, TypedValueParser},
    error::ErrorKind,
};
use gd_scan::{lnd::scan_lnd, lnd_rest::LndRest, notify::send, report::render};
use std::{
    env,
    io::{self, IsTerminal, Write},
    net::SocketAddr,
    path::PathBuf,
    process::ExitCode,
};

/// The release number, and the exact source commit for release builds.
const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (",
    env!("GD_BUILD_SOURCE"),
    ")"
);
const MISSING_MACAROON: &str = "Give the path to an info:read macaroon with --lnd-macaroon. Bake it with: lncli bakemacaroon info:read --save_to <path>";

/// Guard Dog watches your self-hosted Bitcoin and Nostr setup and tells you,
/// privately, when something you run becomes dangerous.
#[derive(Parser)]
#[command(name = "guard-dog", version = VERSION, about, arg_required_else_help = true)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Check a local service's version against the built-in advisory list.
    Scan(ScanArgs),
    /// Count which coins in your Bitcoin Core wallet have a public key people can already see.
    Coins(CoinsArgs),
}

#[derive(Args)]
#[command(after_help = gd_scan::coins::HOW_TO)]
struct CoinsArgs {
    /// Say that this wallet's history is complete. Only if all four points below are true.
    #[arg(long)]
    history_complete: bool,
}

impl CoinsArgs {
    fn run(self) -> Result<u8, String> {
        let input = io::stdin().lock();
        let terminal = input.is_terminal();
        let text = gd_scan::coins::report(input, terminal, self.history_complete)
            .map_err(|err| err.to_string())?;
        let mut out = io::stdout().lock();
        out.write_all(text.as_bytes())
            .and_then(|()| out.flush())
            .map_err(output_error)?;
        Ok(0)
    }
}

fn output_error(_: io::Error) -> String {
    "Guard Dog could not write its scan output.".to_owned()
}

#[derive(Args)]
struct ScanArgs {
    /// Check the LND node on this machine.
    #[arg(long)]
    lnd: bool,
    /// LND's local REST address and port.
    #[arg(long, default_value = "127.0.0.1:8080", value_name = "ADDR")]
    lnd_rest: SocketAddr,
    /// LND's TLS certificate. Defaults to $HOME/.lnd/tls.cert.
    #[arg(long, value_name = "PATH")]
    lnd_tlscert: Option<PathBuf>,
    /// A macaroon baked with only info:read.
    #[arg(long, value_name = "PATH")]
    lnd_macaroon: Option<PathBuf>,
    /// Send findings to this Nostr public key through the demo relay.
    #[arg(long, value_name = "NPUB")]
    notify: Option<String>,
    /// Where to keep the notification key. Defaults to $XDG_STATE_HOME/guard-dog
    /// or $HOME/.local/state/guard-dog.
    #[arg(long, value_name = "PATH", value_parser = OsStringValueParser::new().map(PathBuf::from))]
    state_dir: Option<PathBuf>,
}

impl ScanArgs {
    fn run(self) -> Result<u8, String> {
        if !self.lnd {
            return Err("Say what to scan: guard-dog scan --lnd".to_owned());
        }
        if self
            .state_dir
            .as_ref()
            .is_some_and(|path| path.as_os_str().is_empty())
        {
            return Err("Give a non-empty folder for the sending key with --state-dir.".to_owned());
        }
        let notification = match self.notify {
            Some(recipient) => {
                let state_dir = self.state_dir.or_else(default_state_dir).ok_or_else(|| {
                    "Give a folder for the sending key with --state-dir; HOME is not set."
                        .to_owned()
                })?;
                Some((recipient, state_dir))
            }
            None => None,
        };
        let macaroon = self
            .lnd_macaroon
            .ok_or_else(|| MISSING_MACAROON.to_owned())?;
        let cert = self
            .lnd_tlscert
            .or_else(|| home().map(|dir| dir.join(".lnd/tls.cert")))
            .ok_or_else(|| {
                "Give LND's certificate path with --lnd-tlscert. HOME is not set.".to_owned()
            })?;
        let rest =
            LndRest::from_files(self.lnd_rest, &cert, &macaroon).map_err(|err| err.to_string())?;
        let report = scan_lnd(&rest).map_err(|err| err.to_string())?;
        let mut out = io::stdout().lock();
        out.write_all(render(&report).as_bytes())
            .and_then(|()| out.flush())
            .map_err(output_error)?;
        if let Some((recipient, state_dir)) = notification {
            let outcomes = send(&report, &recipient, &state_dir).map_err(|err| err.to_string())?;
            if outcomes.is_empty() {
                writeln!(out, "No message sent: nothing to report.").map_err(output_error)?;
            } else {
                let sent = outcomes.iter().filter(|outcome| outcome.accepted).count();
                let rejected = outcomes.len() - sent;
                writeln!(out, "Messages accepted by the demo relay: {sent}.")
                    .map_err(output_error)?;
                if rejected > 0 {
                    let noun = if rejected == 1 { "message" } else { "messages" };
                    return Err(format!("The demo relay rejected {rejected} {noun}."));
                }
            }
        }
        Ok(u8::from(report.has_affected_version()))
    }
}

fn home() -> Option<PathBuf> {
    env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn default_state_dir() -> Option<PathBuf> {
    env::var_os("XDG_STATE_HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| home().map(|dir| dir.join(".local/state")))
        .map(|dir| dir.join("guard-dog"))
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            let message = match error.kind() {
                ErrorKind::DisplayHelp
                | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
                | ErrorKind::DisplayVersion => error.exit(),
                ErrorKind::InvalidValue | ErrorKind::ValueValidation => {
                    "guard-dog: one of the values given is not valid (an address must be like 127.0.0.1:8080). Run guard-dog scan --help."
                }
                ErrorKind::UnknownArgument => {
                    "guard-dog: an argument was not recognised. Run guard-dog --help."
                }
                _ => "guard-dog: that command line was not understood. Run guard-dog --help.",
            };
            let _ = writeln!(io::stderr().lock(), "{message}");
            return ExitCode::from(2);
        }
    };
    let result = match cli.command {
        Command::Scan(scan) => scan.run(),
        Command::Coins(coins) => coins.run(),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            let _ = writeln!(io::stderr().lock(), "{error}");
            ExitCode::from(2)
        }
    }
}
