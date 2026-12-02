//! The `guard-dog` command.

use clap::{Args, Parser, Subcommand};
use gd_scan::{effective_uid, lnd::scan_lnd, lnd_rest::LndRest, notify::send, report::render};
use std::{
    env,
    io::{self, Write},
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
    #[arg(long, value_name = "PATH")]
    state_dir: Option<PathBuf>,
}

impl ScanArgs {
    fn run(self) -> Result<u8, String> {
        if !self.lnd {
            return Err("Say what to scan: guard-dog scan --lnd".to_owned());
        }
        let macaroon = self.lnd_macaroon.ok_or_else(|| {
            "Give the path to an info:read macaroon with --lnd-macaroon. Bake it with: lncli bakemacaroon info:read --save_to <path>".to_owned()
        })?;
        let cert = self
            .lnd_tlscert
            .or_else(|| home().map(|dir| dir.join(".lnd/tls.cert")))
            .ok_or_else(|| {
                "Give LND's certificate path with --lnd-tlscert. HOME is not set.".to_owned()
            })?;
        let rest =
            LndRest::from_files(self.lnd_rest, &cert, &macaroon).map_err(|err| err.to_string())?;
        let report = scan_lnd(&rest, effective_uid()).map_err(|err| err.to_string())?;
        let output_error = |_| "Guard Dog could not write its scan output.".to_owned();
        let mut out = io::stdout().lock();
        out.write_all(render(&report).as_bytes())
            .and_then(|()| out.flush())
            .map_err(output_error)?;
        if let Some(recipient) = self.notify {
            let state_dir = self
                .state_dir
                .or_else(default_state_dir)
                .unwrap_or_default();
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
    let Command::Scan(scan) = Cli::parse().command;
    match scan.run() {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            let _ = writeln!(io::stderr().lock(), "{error}");
            ExitCode::from(2)
        }
    }
}
