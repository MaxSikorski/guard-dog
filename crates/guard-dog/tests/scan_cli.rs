//! Runs the real scan command against a local LND REST fixture.
#![allow(clippy::unwrap_used)]

use rcgen::generate_simple_self_signed;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use rustls_pki_types::PrivatePkcs8KeyDer;
use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn binary() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_guard-dog"));
    command.current_dir(root());
    command
}

fn scan(version: &'static str, scratch: &Scratch, extra_args: &[&str]) -> Output {
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let generated = generate_simple_self_signed(vec!["test.invalid".to_owned()]).unwrap();
    let config = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![generated.cert.der().clone()],
                PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()).into(),
            )
            .unwrap(),
    );
    fs::write(scratch.0.join("tls.cert"), generated.cert.pem()).unwrap();
    let id = b"\x03\x0a\x10FAKE-NONCE-01234\x12\x04fake\x1a\x0c\x0a\x04info\x12\x04read";
    let mut macaroon = vec![2, 2, id.len() as u8];
    macaroon.extend_from_slice(id);
    macaroon.extend([0, 0, 6, 32]);
    macaroon.extend([0xA5; 32]);
    fs::write(scratch.0.join("demo.macaroon"), macaroon).unwrap();
    let server = thread::spawn(move || {
        for body in [
            r#"{"state":"SERVER_ACTIVE"}"#.to_owned(),
            format!(r#"{{"version":"{version}"}}"#),
            r#"{"chains":[{"chain":"bitcoin","network":"signet"}]}"#.to_owned(),
        ] {
            let (tcp, _) = socket.accept().unwrap();
            let mut stream = StreamOwned::new(ServerConnection::new(config.clone()).unwrap(), tcp);
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") && head.len() < 1024 {
                let mut byte = [0];
                assert!(stream.read_exact(&mut byte).is_ok());
                head.extend(byte);
            }
            assert!(
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .is_ok()
            );
        }
    });
    let output = binary()
        .current_dir(&scratch.0)
        .args(["scan", "--lnd", "--lnd-rest"])
        .arg(address.to_string())
        .arg("--lnd-tlscert")
        .arg("tls.cert")
        .arg("--lnd-macaroon")
        .arg("demo.macaroon")
        .args(extra_args)
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&output.stdout).starts_with("Guard Dog scan:"));
    server.join().unwrap();
    output
}

fn scratch() -> Scratch {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "guard-dog-scan-cli-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&path).unwrap();
    Scratch(path)
}

#[test]
fn affected_scan_exits_one() {
    let out = scan("0.20.0-beta", &scratch(), &[]);
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("x_lightning-labs-2026-lnd-gossip-validation-barrier-stall"));
    assert!(text.contains("x_lightning-labs-2026-lnd-dns-bootstrap-type-assertion-panic"));
    assert!(text.contains("\nNot checked:\n"));
}

#[test]
fn scan_without_findings_exits_zero() {
    let out = scan("0.20.8-beta", &scratch(), &[]);
    assert_eq!(out.status.code(), Some(0));
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .contains("No advisory in Guard Dog's list names LND 0.20.8-beta.")
    );
}

#[test]
fn notify_requires_an_existing_state_dir() {
    let scratch = scratch();
    let state = "./missing-parent/state";
    let out = scan(
        "0.20.0-beta",
        &scratch,
        &["--notify", "unused", "--state-dir", state],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).trim_end()
            == format!(
                "Guard Dog keeps its sending key in {state}. Create that folder first: mkdir -p -m 700 {state}"
            )
    );
    assert!(!scratch.0.join("missing-parent").exists());
}

#[test]
fn missing_macaroon_prints_the_bake_command() {
    let out = binary().args(["scan", "--lnd"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .contains("lncli bakemacaroon info:read --save_to <path>")
    );
}

#[test]
fn clap_refuses_a_hostname() {
    let out = binary()
        .args(["scan", "--lnd", "--lnd-rest", "example.com:8080"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .contains("one of the values given is not valid")
    );
}

#[test]
fn parse_errors_do_not_echo_arguments() {
    for (extra, canary, expected) in [
        (
            Some("--lnd-rest"),
            "scan-review-canary-1",
            "guard-dog: one of the values given is not valid (an address must be like 127.0.0.1:8080). Run guard-dog scan --help.",
        ),
        (
            None,
            "scan-review-canary-2",
            "guard-dog: an argument was not recognised. Run guard-dog --help.",
        ),
    ] {
        let out = binary()
            .args(["scan", "--lnd"])
            .args(extra)
            .arg(canary)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(!String::from_utf8_lossy(&out.stdout).contains(canary));
        assert!(!String::from_utf8_lossy(&out.stderr).contains(canary));
        assert!(String::from_utf8_lossy(&out.stderr).trim_end() == expected);
    }
}

#[test]
fn help_and_version_exit_zero() {
    for (flag, text) in [("--help", "Usage: guard-dog"), ("--version", "guard-dog ")] {
        let out = binary().arg(flag).output().unwrap();
        assert_eq!(out.status.code(), Some(0));
        assert!(String::from_utf8_lossy(&out.stdout).contains(text));
    }
}
