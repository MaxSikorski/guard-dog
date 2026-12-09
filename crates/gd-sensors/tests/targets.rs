//! The fixed lab destination boundary.

use gd_sensors::{
    dial::is_lab_address,
    http::Limits,
    target::{LabHost, LabTarget, MAX_TARGETS, TargetError, parse_lab_targets},
};
use std::{fs, path::Path, time::Duration};
use yaml_rust2::YamlLoader;

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

#[test]
fn lab_targets_parse_only_lab_hosts() {
    let ports = [18443, 8080, 3010, 7777, 3338];
    let names = "bitcoind:18443,lnd:8080,cln:3010,strfry:7777,nutshell:3338";
    let expected: Vec<_> = LabHost::ALL
        .into_iter()
        .zip(ports)
        .map(|(host, port)| LabTarget { host, port })
        .collect();
    assert_eq!(parse_lab_targets(names), Ok(expected));
    for bad in [
        "localhost:1",
        "172.29.208.10:18443",
        "BITCOIND:18443",
        "bitcoind:018443",
        "bitcoind:0",
        "bitcoind:65536",
        "lnd:+1",
        "lnd:1,lnd:1",
        " ",
        "lnd:1,",
    ] {
        assert!(
            !parse_lab_targets(bad)
                .unwrap_err()
                .to_string()
                .contains(&format!("{bad:?}"))
        );
        if bad.len() > 1 {
            assert!(
                !parse_lab_targets(bad)
                    .unwrap_err()
                    .to_string()
                    .contains(bad)
            );
        }
    }
    assert_eq!(parse_lab_targets(""), Err(TargetError::Empty));
    let too_many = (1..=MAX_TARGETS + 1)
        .map(|p| format!("lnd:{p}"))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(parse_lab_targets(&too_many), Err(TargetError::TooMany));
    assert_eq!(
        parse_lab_targets("lnd:1,lnd:1"),
        Err(TargetError::Duplicate { index: 2 })
    );
}

#[test]
fn lab_hosts_equal_compose_addresses() {
    for file in ["lab/compose.yml", "lab/compose.old.yml"] {
        let path = Path::new(ROOT).join(file);
        if file.ends_with("old.yml") && !path.exists() {
            continue;
        }
        let docs = YamlLoader::load_from_str(&fs::read_to_string(path).unwrap()).unwrap();
        let services = docs[0]["services"].as_hash().unwrap();
        let addresses: Vec<_> = services
            .iter()
            .filter_map(|(name, service)| {
                let address = service["networks"]["lab"]["ipv4_address"].as_str()?;
                Some((name.as_str().unwrap(), address.parse().unwrap()))
            })
            .collect();
        assert_eq!(
            addresses,
            LabHost::ALL.map(|host| (host.name(), host.addr()))
        );
    }
}

#[test]
fn lab_dial_refuses_non_lab_addresses() {
    for (ip, allowed) in [
        ("172.29.208.2", true),
        ("172.29.208.14", true),
        ("172.29.208.254", true),
        ("::ffff:172.29.208.9", true),
        ("172.29.208.0", false),
        ("172.29.208.1", false),
        ("172.29.208.255", false),
        ("172.29.207.255", false),
        ("127.0.0.1", false),
        ("10.0.0.1", false),
        ("::1", false),
        ("::172.29.208.9", false),
    ] {
        assert_eq!(is_lab_address(ip.parse().unwrap()), allowed, "{ip}");
    }
}

#[test]
fn limits_are_the_lab_values() {
    let limits = Limits::LAB;
    assert_eq!(limits.connect, Duration::from_secs(5));
    assert_eq!(limits.total, Duration::from_secs(10));
    assert_eq!(limits.endpoint_total, Duration::from_secs(30));
    assert_eq!(limits.max_head_bytes, 8192);
    assert_eq!(limits.max_header_lines, 64);
    assert_eq!(limits.max_body_bytes, 65536);
}

#[test]
fn release_builds_have_no_loopback_dial() {
    let workspace = fs::read_to_string(Path::new(ROOT).join("Cargo.toml")).unwrap();
    for member in workspace
        .lines()
        .find(|line| line.starts_with("members = "))
        .unwrap()
        .split('"')
        .skip(1)
        .step_by(2)
    {
        let manifest = fs::read_to_string(Path::new(ROOT).join(member).join("Cargo.toml")).unwrap();
        for section in manifest.split("\n[") {
            let header = section.lines().next().unwrap_or_default();
            if !header.contains("dev-dependencies") {
                assert!(!section.contains("gd-sensors") || !section.contains("test-support"));
            }
        }
    }
    let dial = include_str!("../src/dial.rs");
    for item in [
        "pub struct LoopbackDial",
        "impl LoopbackDial",
        "impl Dial for LoopbackDial",
        "impl sealed::Sealed for LoopbackDial",
    ] {
        assert!(dial.contains(&format!(
            "#[cfg(any(test, feature = \"test-support\"))]\n{item}"
        )));
    }
}

#[test]
fn sensors_never_read_the_environment() {
    for file in fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("src")).unwrap() {
        let content = fs::read_to_string(file.unwrap().path()).unwrap();
        assert!(!content.contains("std::env") && !content.contains("env::var"));
    }
}
