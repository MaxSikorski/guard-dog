//! Loopback tests for the bounded client.

mod common;

use common::{
    TARGET,
    certs::cert_pair,
    client,
    fake::{FakeServer, RECORDINGS, Reply, Rule, response},
    short_limits,
};
use gd_sensors::http::{
    Auth, AuthKind, BasicAuth, CallError, HeaderSecret, Limits, Method, Request,
};
use gd_sensors::tls::PinnedCert;
use std::time::{Duration, Instant};

#[allow(clippy::unwrap_used)]
fn get() -> Request {
    Request::get("/").unwrap()
}

#[test]
fn recording_head_reads_status_and_content_type() {
    use common::fake::parse_recorded_head;

    assert_eq!(
        parse_recorded_head("status = 401 # challenge\ncontent_type = 'application/json'\n"),
        Some((401, "application/json"))
    );
    assert_eq!(
        parse_recorded_head("content_type = \"application/nostr+json\"\nstatus = 200\n"),
        Some((200, "application/nostr+json"))
    );
    for invalid in [
        "status = 200\n",
        "status = 200\nstatus = 201\ncontent_type = 'application/json'\n",
        "status = 99\ncontent_type = 'application/json'\n",
        "status = 200\ncontent_type = 'application/json' invalid\n",
    ] {
        assert_eq!(parse_recorded_head(invalid), None);
    }
}

#[test]
fn every_recording_carries_its_recorded_head() {
    use common::fake::{parse_recorded_head, recorded_response};

    assert_eq!(RECORDINGS.len(), 7);
    for &(service, call, body, head) in RECORDINGS {
        let status = if (service, call) == ("cln", "getinfo") {
            201
        } else {
            200
        };
        assert!(
            parse_recorded_head(head) == Some((status, "application/json")),
            "{service}/{call}: head"
        );
        let expected = format!(
            "HTTP/1.1 {status} Recorded\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes();
        assert!(
            recorded_response(service, call) == expected,
            "{service}/{call}: reply"
        );
    }
}

#[test]
fn request_bytes_are_exact() {
    let (cert, key) = cert_pair("fake.invalid");
    let pin = PinnedCert::from_der(&cert).unwrap();
    let Some(server) = FakeServer::tls(vec![], cert, key) else {
        return;
    };
    let mut client = client(server.port, Limits::LAB);
    let basic = BasicAuth::new(b"regtest", b"unit-test").unwrap();
    let rune = HeaderSecret::new(b"fake_rune-=").unwrap();
    for request in [
        Request::get("/v1/info").unwrap(),
        Request::json_rpc("getnetworkinfo")
            .unwrap()
            .auth(Auth::Basic(basic)),
        Request::post_empty_object("/v1/getinfo")
            .unwrap()
            .auth(Auth::Rune(rune)),
    ] {
        assert_eq!(
            client
                .call(&TARGET, &request.pinned(pin.clone()))
                .unwrap()
                .status,
            404
        );
    }
    let requests = server.requests();
    let common = "Host: lnd:8080\r\nUser-Agent: guard-dog\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n";
    let rpc = r#"{"jsonrpc":"1.0","id":"gd","method":"getnetworkinfo","params":[]}"#;
    let expected = [
        format!("GET /v1/info HTTP/1.1\r\n{common}\r\n"),
        format!(
            "POST / HTTP/1.1\r\n{common}Content-Type: application/json\r\nContent-Length: {}\r\nAuthorization: Basic cmVndGVzdDp1bml0LXRlc3Q=\r\n\r\n{rpc}",
            rpc.len()
        ),
        format!(
            "POST /v1/getinfo HTTP/1.1\r\n{common}Content-Type: application/json\r\nContent-Length: 2\r\nRune: fake_rune-=\r\n\r\n{{}}"
        ),
    ];
    assert_eq!(
        requests
            .iter()
            .map(|seen| seen.bytes.as_slice())
            .collect::<Vec<_>>(),
        expected.iter().map(|s| s.as_bytes()).collect::<Vec<_>>()
    );
    assert_eq!(
        client
            .log()
            .iter()
            .map(|record| record.auth)
            .collect::<Vec<_>>(),
        [AuthKind::None, AuthKind::Basic, AuthKind::Rune]
    );
    assert!(
        client
            .log()
            .iter()
            .all(|record| record.pinned && record.outcome == Ok(404))
    );
    assert_eq!(client.log()[1].rpc_method, Some("getnetworkinfo"));
}

#[test]
fn reads_recorded_replies() {
    let mut rules = Vec::new();
    for &(service, call, _, _) in RECORDINGS {
        let (method, path, rpc_method) = match (service, call) {
            ("bitcoind", _) => (Method::Post, "/", Some(call)),
            ("cln", _) => (Method::Post, "/v1/getinfo", None),
            ("lnd", "state") => (Method::Get, "/v1/state", None),
            ("lnd", _) => (Method::Get, "/v2/versioner/version", None),
            ("nutshell", _) => (Method::Get, "/v1/info", None),
            ("strfry", _) => (Method::Get, "/", None),
            _ => panic!("unmapped recording"),
        };
        rules.push(Rule {
            method,
            path,
            rpc_method,
            needs_auth: AuthKind::None,
            reply: Reply::Recorded { service, call },
        });
    }
    let requests = rules
        .iter()
        .map(|rule| {
            if let Some(rpc) = rule.rpc_method {
                Request::json_rpc(rpc).unwrap()
            } else if rule.method == Method::Post {
                Request::post_empty_object(rule.path).unwrap()
            } else {
                Request::get(rule.path).unwrap()
            }
        })
        .collect::<Vec<_>>();
    let Some(server) = FakeServer::plain(rules) else {
        return;
    };
    let mut client = client(server.port, Limits::LAB);
    for (request, &(service, _, body, _)) in requests.iter().zip(RECORDINGS) {
        let reply = client.call(&TARGET, request).unwrap();
        // What the live lab sent (each call's recorded .head.toml): clnrest answers a
        // successful POST with 201 Created, and strfry serves NIP-11 as application/json.
        let status = if service == "cln" { 201 } else { 200 };
        assert_eq!(reply.status, status, "{service}");
        assert_eq!(reply.body.expose_untrusted().as_bytes(), body.as_bytes());
        assert_eq!(
            reply.content_type.unwrap().expose_untrusted(),
            "application/json"
        );
    }
}

#[test]
fn slow_server_times_out() {
    let Some(server) = FakeServer::plain(vec![Rule::get(
        "/",
        Reply::Drip {
            bytes: response("{}", "application/json"),
            every: Duration::from_millis(50),
        },
    )]) else {
        return;
    };
    let start = Instant::now();
    let result = client(server.port, short_limits()).call(&TARGET, &get());
    assert_eq!(result.unwrap_err(), CallError::Timeout);
    assert!(start.elapsed() < Duration::from_millis(450));
}

#[test]
fn silent_server_times_out() {
    let Some(server) = FakeServer::plain(vec![Rule::get("/", Reply::Silent)]) else {
        return;
    };
    assert_eq!(
        client(server.port, short_limits())
            .call(&TARGET, &get())
            .unwrap_err(),
        CallError::Timeout
    );
}

#[test]
fn endpoint_budget_spans_calls() {
    let Some(server) = FakeServer::plain(vec![Rule::get(
        "/",
        Reply::Delayed {
            bytes: response("{}", "application/json"),
            delay: Duration::from_millis(200),
        },
    )]) else {
        return;
    };
    let mut client = client(
        server.port,
        Limits {
            endpoint_total: Duration::from_millis(500),
            ..short_limits()
        },
    );
    for _ in 0..2 {
        assert!(client.call(&TARGET, &get()).is_ok());
    }
    assert_eq!(
        client.call(&TARGET, &get()).unwrap_err(),
        CallError::Timeout
    );
    assert_eq!(
        client.call(&TARGET, &get()).unwrap_err(),
        CallError::Timeout
    );
    assert_eq!(client.log().len(), 4);
}

#[test]
fn connect_refused_is_connect() {
    let Some(server) = FakeServer::plain(vec![]) else {
        return;
    };
    let mut client = client(server.port, short_limits());
    drop(server);
    assert_eq!(
        client.call(&TARGET, &get()).unwrap_err(),
        CallError::Connect
    );
}

#[test]
fn redirects_are_never_followed() {
    let Some(elsewhere) = FakeServer::plain(vec![]) else {
        return;
    };
    for status in [301, 302, 307, 308] {
        let Some(server) = FakeServer::plain(vec![Rule::get("/", Reply::Raw(format!(
            "HTTP/1.1 {status} Move\r\nLocation: http://127.0.0.1:{}/\r\nContent-Length: 100\r\n\r\n",
            elsewhere.port
        ).into_bytes()))]) else { return };
        let mut client = client(server.port, Limits::LAB);
        assert_eq!(
            client.call(&TARGET, &get()).unwrap_err(),
            CallError::Redirect { status }
        );
        assert_eq!(client.log()[0].outcome, Err(CallError::Redirect { status }));
    }
    assert_eq!(elsewhere.connections(), 0);
}

#[test]
fn no_cookies_and_no_extra_headers() {
    let Some(server) = FakeServer::plain(vec![Rule::get(
        "/",
        Reply::Raw(b"HTTP/1.1 200 OK\r\nSet-Cookie: fake=1\r\nContent-Length: 0\r\n\r\n".to_vec()),
    )]) else {
        return;
    };
    let mut client = client(server.port, Limits::LAB);
    for _ in 0..2 {
        client
            .call(&TARGET, &get().accept("application/nostr+json"))
            .unwrap();
    }
    for seen in server.requests() {
        assert_eq!(
            seen.headers
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>(),
            [
                "Host",
                "User-Agent",
                "Accept",
                "Accept-Encoding",
                "Connection"
            ]
        );
        assert_eq!(seen.headers[2].1, "application/nostr+json");
    }
}
