//! The lab-only relay allowlist.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use gd_notify::relay::RelayUrl;

#[test]
fn only_the_lab_relay_on_port_7777_is_allowed() {
    let url = RelayUrl::parse("ws://strfry:7777").unwrap();
    assert!(url.host() == "strfry", "relay host");
    assert_eq!(url.port(), 7777, "relay port");
    for (index, host) in ["bitcoind", "lnd", "cln", "nutshell"]
        .into_iter()
        .enumerate()
    {
        assert!(
            RelayUrl::parse(&format!("ws://{host}:7777")).is_err(),
            "index {index}"
        );
    }
}

#[test]
fn everything_else_is_refused() {
    for (index, bad) in [
        "",
        "ws://strfry:7777/",
        "ws://strfry:7777/path",
        "ws://strfry:7778",
        "ws://strfry",
        "ws://strfry:",
        "ws://strfry:07777",
        "wss://strfry:7777",
        "http://strfry:7777",
        "ws://relay.damus.io:7777",
        "ws://127.0.0.1:7777",
        "ws://localhost:7777",
        "ws://[::1]:7777",
        "ws://10.0.0.5:7777",
        "ws://STRFRY:7777",
        "ws://strfry.:7777",
        "ws://strfry.example.com:7777",
        "ws://user@strfry:7777",
        "ws://user:pw@strfry:7777",
        "ws://strfry:7777?x=1",
        "ws://strfry:7777#x",
        " ws://strfry:7777",
        "ws://strfry:7777 ",
        "ws://strfry:7777\n",
        "ws://evil:7777@strfry:7777",
        "ws://strfry@evil:7777",
        "ws:///strfry:7777",
        "ws//strfry:7777",
        "WS://strfry:7777",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(RelayUrl::parse(bad).is_err(), "index {index}");
    }
}

#[test]
fn the_refusal_names_what_is_allowed() {
    let Err(err) = RelayUrl::parse("ws://relay.example:7777") else {
        panic!("refusal");
    };
    let text = err.to_string();
    assert!(text.contains("strfry"), "relay name");
    assert!(!text.contains("relay.example"), "echo");
}
