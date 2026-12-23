//! Run the real coin check with synthetic lists on a pipe.

use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
};

const REPORT_A: &str = include_str!("../../gd-scan/tests/coins_text/a.txt");
const REPORT_B: &str = include_str!("../../gd-scan/tests/coins_text/b.txt");
const HOW_TO: &str = include_str!("../../gd-scan/tests/coins_text/how_to.txt");
const BAD_LIST: &str = r#"[{"scriptPubKey":"51024e73","label":"label-canary"},{"address":"address-canary","scriptPubKey":"script-canary"}]"#;

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Scratch {
    fn new() -> io::Result<Self> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "coins-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }

    fn coins(&self, args: &[&str], list: &str) -> io::Result<Output> {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_guard-dog"));
        for name in [
            "HOME",
            "XDG_STATE_HOME",
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
            "TMPDIR",
        ] {
            cmd.env(name, &self.0);
        }
        let mut child = cmd
            .current_dir(&self.0)
            .arg("coins")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let written = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("missing input pipe"))?
            .write_all(list.as_bytes());
        let output = child.wait_with_output()?;
        // A refusal can close the pipe before the last byte is written.
        if let Err(error) = written
            && error.kind() != io::ErrorKind::BrokenPipe
        {
            return Err(error);
        }
        Ok(output)
    }
}

fn list(coins: &[(&str, bool)]) -> String {
    let txid = "ab".repeat(32);
    let entries = coins
        .iter()
        .enumerate()
        .map(|(vout, (script, reused))| {
            format!(
                r#"{{"txid":"{txid}","vout":{vout},"scriptPubKey":"{script}","reused":{reused}}}"#
            )
        })
        .collect::<Vec<_>>();
    format!("[{}]", entries.join(","))
}

fn samples() -> [String; 2] {
    let short = "aa".repeat(20);
    let long = "bb".repeat(32);
    let p2pk = format!("2102{long}ac");
    let p2tr = format!("5120{long}");
    let p2pkh = format!("76a914{short}88ac");
    let p2sh = format!("a914{short}87");
    let p2wpkh = format!("0014{short}");
    let reused_p2wpkh = format!("0014{}", "cc".repeat(20));
    let p2wsh = format!("0020{long}");
    [
        list(&[
            (&p2pk, false),
            (&p2tr, false),
            (&p2tr, false),
            (&reused_p2wpkh, true),
            (&p2pkh, false),
            (&p2sh, false),
            (&p2wpkh, false),
            (&p2wpkh, false),
            ("51", false),
        ]),
        list(&[
            (&p2tr, false),
            (&p2wsh, false),
            (&reused_p2wpkh, true),
            (&p2sh, true),
            (&p2pkh, false),
            (&p2wpkh, false),
            (&p2wpkh, false),
            ("51024e73", false),
        ]),
    ]
}

#[test]
fn coins_prints_the_reviewed_report() -> io::Result<()> {
    let scratch = Scratch::new()?;
    let [a, b] = samples();
    for (output, expected) in [
        (scratch.coins(&[], &a)?, REPORT_A),
        (scratch.coins(&["--history-complete"], &b)?, REPORT_B),
    ] {
        assert_eq!(output.status.code(), Some(0));
        assert!(output.stderr.is_empty());
        assert!(output.stdout == expected.as_bytes());
    }
    Ok(())
}

#[test]
fn coins_refuses_conflicting_marks_without_a_partial_report() -> io::Result<()> {
    let scratch = Scratch::new()?;
    let script = format!("0014{}", "ab".repeat(20));
    let conflicting = list(&[(&script, true), (&script, false), (&script, false)]);
    for args in [&["--history-complete"][..], &[]] {
        let output = scratch.coins(args, &conflicting)?;
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(output.stderr == b"Guard Dog can't read this as a coin list. It needs exactly what bitcoin-cli listunspent prints, from one wallet at a time. Nothing was counted.\n");
    }
    Ok(())
}

#[test]
fn coins_refuses_a_bad_list_without_echo() -> io::Result<()> {
    let scratch = Scratch::new()?;
    for (input, expected) in [
        (
            BAD_LIST,
            "Guard Dog can't read this as a coin list. It needs exactly what bitcoin-cli listunspent prints, from one wallet at a time. Nothing was counted.\n",
        ),
        (
            "",
            "Nothing arrived. If bitcoin-cli printed an error, fix that first, then run the command again.\n",
        ),
    ] {
        let output = scratch.coins(&[], input)?;
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(output.stderr == expected.as_bytes());
    }
    Ok(())
}

#[test]
fn coins_leaves_no_file() -> io::Result<()> {
    let scratch = Scratch::new()?;
    let [a, _] = samples();
    for (input, code) in [(a.as_str(), 0), (BAD_LIST, 2)] {
        let output = scratch.coins(&[], input)?;
        assert_eq!(output.status.code(), Some(code));
        assert!(fs::read_dir(&scratch.0)?.next().is_none());
    }
    Ok(())
}

#[test]
fn coins_help_has_the_command_and_the_four_points() -> io::Result<()> {
    let output = Scratch::new()?.coins(&["--help"], "")?;
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    assert!(String::from_utf8_lossy(&output.stdout).contains(HOW_TO));
    Ok(())
}

#[test]
fn coins_does_not_echo_an_unknown_argument() -> io::Result<()> {
    let output = Scratch::new()?.coins(&["--argument-canary"], "")?;
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(output.stderr == b"guard-dog: an argument was not recognised. Run guard-dog --help.\n");
    Ok(())
}
