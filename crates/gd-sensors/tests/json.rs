//! Strict JSON checks are independent of sockets.

use gd_core::Untrusted;
use gd_sensors::json::{JsonError, MAX_JSON_DEPTH, field_str, parse_bounded};
use serde_json::Value;

fn parse(text: &str) -> Result<Value, JsonError> {
    parse_bounded(&Untrusted::new(text.to_owned()))
}

#[test]
fn strict_json() {
    assert_eq!(MAX_JSON_DEPTH, 32);
    for text in [
        r#"{"x":1,"x":2}"#,
        r#"{"result":[{"name":1,"\u006eame":2}]}"#,
    ] {
        assert_eq!(parse(text), Err(JsonError::DuplicateKey));
    }
    for depth in [32, 33] {
        for (open, close) in [("[", "]"), ("{\"x\":", "}")] {
            let text = format!("{}null{}", open.repeat(depth), close.repeat(depth));
            if depth == 32 {
                assert!(parse(&text).is_ok());
            } else {
                assert_eq!(parse(&text), Err(JsonError::TooDeep));
            }
        }
    }
    assert_eq!(parse("{} []"), Err(JsonError::TrailingData));
    assert_eq!(parse("{"), Err(JsonError::NotJson));
    assert_eq!(parse(&" ".repeat(65537)), Err(JsonError::NotJson));
    let value = parse(r#"{"result":{"subversion":"/Satoshi:32.1.0/","n":1,"a":["x"]}}"#).unwrap();
    assert_eq!(
        field_str(&value, "result.subversion"),
        Some("/Satoshi:32.1.0/")
    );
    for path in [
        "result.n",
        "result.a",
        "result.a.0",
        "result.missing",
        "result..subversion",
    ] {
        assert_eq!(field_str(&value, path), None);
    }
}
