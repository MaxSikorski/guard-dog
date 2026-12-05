//! Independent TCP reachability judge for the regtest lab bridge.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Command;

use yaml_rust2::{Yaml, YamlLoader};

const REFERENCE: &str = include_str!("../../../fixtures/exposure/nmap-lab.gnmap");
const EXPECTED: &str = include_str!("../../../fixtures/exposure/expected-ports.toml");
// The one scan the reference may come from: the judge's fixed argv (compose.judge.yml), five lab targets.
const SCAN_COMMAND: &str = "nmap --unprivileged -sT -Pn -n -p- --max-rate 1000 --host-timeout 15m -oG - 172.29.208.10 172.29.208.11 172.29.208.12 172.29.208.13 172.29.208.14";
const TARGETS: [(&str, Ipv4Addr); 5] = [
    ("bitcoind", Ipv4Addr::new(172, 29, 208, 10)),
    ("lnd", Ipv4Addr::new(172, 29, 208, 11)),
    ("cln", Ipv4Addr::new(172, 29, 208, 12)),
    ("strfry", Ipv4Addr::new(172, 29, 208, 13)),
    ("nutshell", Ipv4Addr::new(172, 29, 208, 14)),
];
type Listeners = BTreeSet<(Ipv4Addr, u16)>;

#[derive(Debug, PartialEq, Eq)]
enum Mismatch {
    MissingSeed(Ipv4Addr, u16),
    MissingResult(Ipv4Addr, u16),
    UnconfirmedResult(Ipv4Addr, u16),
}

#[test]
fn a_missing_reference_listener_fails() {
    let expected = expected_listeners(EXPECTED).unwrap();
    let reference = parse_reference(REFERENCE).unwrap();
    assert_eq!(compare(&expected, &reference, &reference), Ok(()));

    let host = TARGETS[2].1;
    let mut candidate = reference.clone();
    assert!(candidate.remove(&(host, 3010)));
    assert_eq!(
        compare(&expected, &reference, &candidate),
        Err(Mismatch::MissingResult(host, 3010))
    );

    let truncated_port_set = REFERENCE.replace("3010/open/tcp/////, ", "").replace(
        "Ports: 9735/open/tcp/////\tIgnored State: closed (65533)",
        "Ports: 9735/open/tcp/////\tIgnored State: closed (65534)",
    );
    let deficient_reference = parse_reference(&truncated_port_set).unwrap();
    assert_eq!(
        compare(&expected, &deficient_reference, &candidate),
        Err(Mismatch::MissingSeed(host, 3010))
    );
}

#[test]
fn extra_exposure_requires_independent_evidence() {
    let expected = expected_listeners(EXPECTED).unwrap();
    let reference = parse_reference(REFERENCE).unwrap();
    let host = TARGETS[3].1;
    let mut candidate = reference.clone();
    assert!(candidate.insert((host, 8080)));
    assert_eq!(
        compare(&expected, &reference, &candidate),
        Err(Mismatch::UnconfirmedResult(host, 8080))
    );

    let output = REFERENCE.replace(
        "7777/open/tcp/////\tIgnored State: closed (65534)",
        "7777/open/tcp/////, 8080/open/tcp//http-proxy///\tIgnored State: closed (65533)",
    );
    let independently_seen = parse_reference(&output).unwrap();
    assert_eq!(compare(&expected, &independently_seen, &candidate), Ok(()));
    assert_eq!(
        compare(&expected, &independently_seen, &reference),
        Err(Mismatch::MissingResult(host, 8080))
    );
}

#[test]
fn malformed_or_incomplete_reference_fails() {
    assert!(parse_reference(REFERENCE).is_ok());
    for (reason, output) in [
        ("missing trailer", REFERENCE.split("# Nmap done").next().unwrap().to_owned()),
        ("false trailer", REFERENCE.replace("5 IP addresses", "4 IP addresses")),
        ("truncated trailer", REFERENCE.replace("360.00 seconds", "360.00")),
        ("unknown field", REFERENCE.replace("Ports:", "Protocols:")),
        ("status without ports", REFERENCE.replace(
            "Host: 172.29.208.14 ()\tPorts: 3338/open/tcp/////\tIgnored State: closed (65534)\n",
            "",
        )),
        ("timed out host", REFERENCE.replace("Status: Up", "Status: Timeout")),
        ("foreign host", REFERENCE.replace("172.29.208.14 ()", "192.0.2.14 ()")),
        ("duplicate port", REFERENCE.replace("28333/open", "28332/open")),
        ("wrong protocol", REFERENCE.replace("8080/open/tcp", "8080/open/udp")),
        ("unaccounted port", REFERENCE.replace("closed (65532)", "closed (65531)")),
        ("unknown state", REFERENCE.replace("8080/open", "8080/maybe")),
        ("bad port record", REFERENCE.replace("8080/open/tcp//", "8080/open/tcp/")),
        ("trailing content", format!("{REFERENCE}unexpected\n")),
        ("another scan's command", REFERENCE.replacen(" -p- ", " -p 80 ", 1)),
        ("a made-up completion time", {
            let (body, trailer) = REFERENCE.trim_end().rsplit_once('\n').unwrap();
            let rest = trailer.split_once(" -- ").unwrap().1;
            format!("{body}\n# Nmap done at ? -- {rest}\n")
        }),
        ("a made-up start time", REFERENCE.replacen("Fri Dec  4 12:00:00 2026 as:", "? as:", 1)),
        ("an impossible clock", REFERENCE.replacen("12:00:00", "99:99:99", 1)),
        ("a tab-padded day", REFERENCE.replacen("Dec  4", "Dec\t 4", 1)),
        ("a missing version", REFERENCE.replacen("# Nmap 7.95 ", "# Nmap   ", 1)),
        ("a junk version", REFERENCE.replacen("# Nmap 7.95 ", "# Nmap x.y ", 1)),
        ("a listed port in the suppressed state", REFERENCE.replacen("8080/open/tcp", "8080/closed/tcp", 1)),
        ("a filtered port", REFERENCE.replacen("8080/open/tcp", "8080/filtered/tcp", 1)),
        ("filtered ports summarised", REFERENCE.replacen("Ignored State: closed", "Ignored State: filtered", 1)),
        ("ports out of order", {
            let line = REFERENCE.lines().find(|l| l.contains("18443/open")).unwrap();
            let (head, ports) = line.split_once("Ports: ").unwrap();
            let (ports, tail) = ports.split_once('\t').unwrap();
            let mut entries: Vec<&str> = ports.split(", ").collect();
            entries.reverse();
            REFERENCE.replacen(line, &format!("{head}Ports: {}\t{tail}", entries.join(", ")), 1)
        }),
        ("an end time that doesn't fit", REFERENCE.replacen("12:06:00", "11:59:59", 1)),
        ("a sixth target", REFERENCE.replacen(" 172.29.208.14\n", " 172.29.208.14 172.29.208.15\n", 1)),
    ] {
        assert!(parse_reference(&output).is_err(), "{reason}");
    }
}

#[test]
fn judge_target_cannot_escape_the_lab() {
    let lab = YamlLoader::load_from_str(include_str!("../../../lab/compose.yml")).unwrap();
    let judge =
        YamlLoader::load_from_str(include_str!("../../../lab/exposure/compose.judge.yml")).unwrap();
    let [lab] = lab.as_slice() else {
        panic!("expected one lab Compose document")
    };
    let [judge] = judge.as_slice() else {
        panic!("expected one judge Compose document")
    };
    assert_eq!(keys(judge), ["name", "networks", "services"].into());
    assert_eq!(keys(&judge["services"]), ["judge"].into());
    assert_eq!(keys(&judge["networks"]), ["lab"].into());
    let network = &judge["networks"]["lab"];
    assert_eq!(keys(network), ["external", "name"].into());
    assert_eq!(network["name"].as_str(), Some("gd-lab_lab"));
    assert_eq!(network["external"].as_bool(), Some(true));
    assert_eq!(lab["name"].as_str(), Some("gd-lab"));
    assert_eq!(lab["networks"]["lab"]["internal"].as_bool(), Some(true));
    assert_eq!(
        lab["networks"]["lab"]["driver_opts"]["com.docker.network.bridge.gateway_mode_ipv4"]
            .as_str(),
        Some("isolated")
    );

    let service = &judge["services"]["judge"];
    assert_eq!(
        keys(service),
        [
            "cap_drop",
            "command",
            "cpus",
            "entrypoint",
            "image",
            "mem_limit",
            "memswap_limit",
            "networks",
            "pids_limit",
            "read_only",
            "security_opt",
            "user"
        ]
        .into()
    );
    let image = service["image"].as_str().unwrap();
    let digest = image.strip_prefix("instrumentisto/nmap@sha256:").unwrap();
    assert!(digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(strings(&service["entrypoint"]), Some(vec!["nmap"]));
    assert_eq!(strings(&service["networks"]), Some(vec!["lab"]));
    assert_eq!(strings(&service["cap_drop"]), Some(vec!["ALL"]));
    assert_eq!(
        strings(&service["security_opt"]),
        Some(vec!["no-new-privileges:true"])
    );
    assert_eq!(service["read_only"].as_bool(), Some(true));
    assert_eq!(service["user"].as_str(), Some("65532:65532"));
    let addresses = TARGETS.map(|(_, address)| address.to_string());
    let mut command = vec![
        "--unprivileged",
        "-sT",
        "-Pn",
        "-n",
        "-p-",
        "--max-rate",
        "1000",
        "--host-timeout",
        "15m",
        "-oG",
        "-",
    ];
    for ((name, _), address) in TARGETS.into_iter().zip(&addresses) {
        assert_eq!(
            lab["services"][name]["networks"]["lab"]["ipv4_address"].as_str(),
            Some(address.as_str())
        );
        command.push(address);
    }
    assert_eq!(strings(&service["command"]), Some(command));

    let result = Command::new("bash")
        .arg(judge_script())
        .arg("192.0.2.14")
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
    assert_eq!(result.stderr, b"The exposure judge takes no arguments.\n");

    // Replace Docker with a function so these refusals exercise the real
    // wrapper without accessing a daemon or sending traffic.
    let fake_docker = r#"
docker() {
    case "$1 $2" in
        'network ls')
            if [[ "$CASE" != absent ]]; then printf '%s\n' gd-lab_lab; fi ;;
        'network inspect')
            if [[ "$CASE" == nonisolated ]]; then
                printf '%s\n' 'bridge false false gd-lab lab isolated 172.29.208.0/24'
            else
                printf '%s\n' 'bridge true false gd-lab lab isolated 172.29.208.0/24'
            fi ;;
        'container inspect')
            printf '%s\n' 'true gd-lab bitcoind bitcoind 172.29.208.15' ;;
        *) printf '%s\n' 'unexpected Docker call' ;;
    esac
}
export -f docker
exec bash "$1"
"#;
    // Run a copy of judge.sh and lib.sh in a private lab/ tree, so these offline cases never
    // touch the checkout's real lab/.lock (a running lab/up.sh or the live test would race them).
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let lab = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("exposure-judge-{}-{nanos}", std::process::id()));
    std::fs::create_dir(&lab).unwrap(); // fails if anything is already there
    let _cleanup = Remove(lab.clone());
    std::fs::create_dir(lab.join("exposure")).unwrap();
    std::fs::copy(judge_script(), lab.join("exposure/judge.sh")).unwrap();
    std::fs::copy(
        judge_script().with_file_name("../lib.sh"),
        lab.join("lib.sh"),
    )
    .unwrap();
    for (case, status, message) in [
        (
            "absent",
            77,
            "SKIPPED: the exposure judge needs the running regtest lab.\n",
        ),
        (
            "nonisolated",
            1,
            "The regtest lab bridge did not match the expected isolation and subnet.\n",
        ),
        (
            "changed-member",
            1,
            "A regtest lab container did not match its expected address.\n",
        ),
    ] {
        let result = Command::new("bash")
            .args(["-c", fake_docker, "judge-test"])
            .arg(lab.join("exposure/judge.sh"))
            .env("CASE", case)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(status), "{case}");
        assert!(result.stdout.is_empty(), "{case}");
        assert_eq!(result.stderr, message.as_bytes(), "{case}");
    }
}

#[test]
fn nmap_clock_and_version_forms() {
    for ok in [
        "Fri Dec  4 12:00:00 2026",
        "Mon Dec 14 09:05:00 2026",
        "Thu Dec 31 23:59:60 2026",
    ] {
        assert!(nmap_time(ok), "{ok}");
    }
    for bad in [
        "Fri Dec 4 12:00:00 2026",
        "Fri Dec 04 12:00:00 2026",
        "Fri Dec 32 12:00:00 2026",
        "Fri Dec  4 24:00:00 2026",
        "Fri Dec  0 12:00:00 2026",
    ] {
        assert!(!nmap_time(bad), "{bad}");
    }
    assert!(nmap_version("7.95") && nmap_version("7.97"));
    assert!(
        !nmap_version("")
            && !nmap_version(" ")
            && !nmap_version("7")
            && !nmap_version("7.95.1")
            && !nmap_version("x.y")
    );
}

#[test]
fn the_inventory_equals_the_baseline_fixture() {
    // Offline, the hand-kept list and the synthetic fixture must agree exactly, so a listener
    // dropped from expected-ports.toml alone fails here instead of weakening the live check.
    let expected = expected_listeners(EXPECTED).unwrap();
    let reference = parse_reference(REFERENCE).unwrap();
    assert_eq!(expected, reference);
}

#[test]
fn live_reference_covers_the_seeded_listeners() {
    match std::env::var("GD_LAB").as_deref() {
        Err(std::env::VarError::NotPresent) | Ok("" | "0") => {
            eprintln!("SKIPPED: set GD_LAB=1 to run the live exposure judge.");
            return;
        }
        Ok("1") => {}
        _ => panic!("GD_LAB must be 0 or 1"),
    }
    let result = Command::new("bash").arg(judge_script()).output().unwrap();
    // GD_LAB=1 means a lab is expected (as in two_backends.rs): a missing lab or
    // network fails here instead of passing without a reference.
    assert_ne!(
        result.status.code(),
        Some(77),
        "GD_LAB=1 but lab/exposure/judge.sh found no running regtest lab"
    );
    assert!(
        result.status.success(),
        "lab/exposure/judge.sh failed: {}",
        result.status
    );
    let reference = parse_reference(std::str::from_utf8(&result.stdout).unwrap()).unwrap();
    let expected = expected_listeners(EXPECTED).unwrap();
    assert_eq!(check_seed(&expected, &reference), Ok(()));
    // The live check is a minimum by design; listeners beyond the list are printed, not hidden.
    for (address, port) in reference.difference(&expected) {
        eprintln!(
            "NOTE: the live lab also answers on {address}:{port}, which expected-ports.toml does not list"
        );
    }
}

fn keys(yaml: &Yaml) -> BTreeSet<&str> {
    yaml.as_hash()
        .into_iter()
        .flat_map(|map| map.keys())
        .map(|key| key.as_str().unwrap_or("<non-string key>"))
        .collect()
}

fn strings(yaml: &Yaml) -> Option<Vec<&str>> {
    yaml.as_vec()?.iter().map(Yaml::as_str).collect()
}

fn judge_script() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab/exposure/judge.sh")
}

fn expected_listeners(input: &str) -> Result<Listeners, &'static str> {
    let mut inventory: BTreeMap<String, Vec<u16>> =
        toml::from_str(input).map_err(|_| "invalid expected listener inventory")?;
    let mut expected = Listeners::new();
    for (service, address) in TARGETS {
        let ports = inventory
            .remove(service)
            .ok_or("missing expected service")?;
        if ports.is_empty() {
            return Err("empty expected port list");
        }
        for port in ports {
            if port == 0 || !expected.insert((address, port)) {
                return Err("invalid or repeated expected port");
            }
        }
    }
    if !inventory.is_empty() {
        return Err("unknown expected service");
    }
    Ok(expected)
}

fn check_seed(expected: &Listeners, reference: &Listeners) -> Result<(), Mismatch> {
    if let Some(&(address, port)) = expected.difference(reference).next() {
        return Err(Mismatch::MissingSeed(address, port));
    }
    Ok(())
}

fn compare(
    expected: &Listeners,
    reference: &Listeners,
    candidate: &Listeners,
) -> Result<(), Mismatch> {
    check_seed(expected, reference)?;
    if let Some(&(address, port)) = reference.difference(candidate).next() {
        return Err(Mismatch::MissingResult(address, port));
    }
    if let Some(&(address, port)) = candidate.difference(reference).next() {
        return Err(Mismatch::UnconfirmedResult(address, port));
    }
    Ok(())
}

// nmap's own clock format, as in "Fri Dec  4 12:00:00 2026": weekday, month, a day that is
// " d" or "dd" (space-padded, never a tab or leading zero), hh:mm:ss in range, a four-digit year.
// Returns (month 1-12, day, [h, m, s], year); anything else is not nmap's output.
fn nmap_clock(time: &str) -> Option<(i64, i64, [i64; 3], i64)> {
    const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    if time.len() != 24 || !time.is_ascii() {
        return None;
    }
    let weekday = time.get(0..3)?;
    let month = time.get(4..7)?;
    let day = time.get(8..10)?;
    let clock = time.get(11..19)?;
    let year = time.get(20..24)?;
    let gaps = [
        time.get(3..4)?,
        time.get(7..8)?,
        time.get(10..11)?,
        time.get(19..20)?,
    ];
    if !DAYS.contains(&weekday) || gaps.iter().any(|gap| *gap != " ") {
        return None;
    }
    let month = i64::try_from(MONTHS.iter().position(|m| *m == month)? + 1).ok()?;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let day = match day.strip_prefix(' ') {
        Some(one) if one.len() == 1 && digits(one) && one != "0" => one.parse().ok()?,
        None if digits(day) && !day.starts_with('0') => day.parse().ok()?,
        _ => return None,
    };
    let mut hms = [0_i64; 3];
    let mut fields = clock.split(':');
    for (slot, max) in hms.iter_mut().zip([23, 59, 60]) {
        let field = fields.next()?;
        if field.len() != 2 || !digits(field) {
            return None;
        }
        *slot = field.parse().ok().filter(|n| *n <= max)?;
    }
    if fields.next().is_some() || !digits(year) || !(1..=31).contains(&day) {
        return None;
    }
    Some((month, day, hms, year.parse().ok()?))
}

fn nmap_time(time: &str) -> bool {
    nmap_clock(time).is_some()
}

// Seconds since 1970 for a time nmap_clock accepted (days from civil, Howard Hinnant's algorithm).
fn epoch_seconds(time: &str) -> Option<i64> {
    let (month, day, [h, m, s], year) = nmap_clock(time)?;
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + h * 3_600 + m * 60 + s)
}

// nmap's version token: digits, one dot, digits (for example 7.95).
fn nmap_version(version: &str) -> bool {
    version.split_once('.').is_some_and(|(major, minor)| {
        [major, minor].iter().all(|part| {
            !part.is_empty() && part.len() <= 3 && part.bytes().all(|b| b.is_ascii_digit())
        })
    })
}

// Accept only the grepable records emitted by the fixed numeric TCP connect scan.
// Status and Ports are separate host records in this format.
fn parse_reference(input: &str) -> Result<Listeners, &'static str> {
    let mut lines = input.lines();
    let header = lines
        .next()
        .and_then(|line| line.strip_prefix("# Nmap "))
        .and_then(|line| line.split_once(" scan initiated "))
        .filter(|(version, _)| nmap_version(version))
        .and_then(|(_, line)| line.split_once(" as: "))
        .filter(|(time, command)| nmap_time(time) && *command == SCAN_COMMAND);
    let Some((started, _)) = header.filter(|_| input.ends_with('\n')) else {
        return Err("invalid or incomplete nmap output");
    };

    let trailer = lines.next_back().ok_or("missing nmap completion line")?;
    let (finished, duration) = trailer
        .strip_prefix("# Nmap done at ")
        .and_then(|line| line.split_once(" -- 5 IP addresses (5 hosts up) scanned in "))
        .filter(|(time, _)| nmap_time(time))
        .and_then(|(time, duration)| {
            Some((time, duration.strip_suffix(" seconds")?.split_once('.')?))
        })
        .ok_or("invalid nmap completion line")?;
    let (whole, fraction) = duration;
    if whole.is_empty()
        || whole.len() > 6
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || fraction.len() != 2
        || !fraction.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("invalid nmap completion line");
    }
    // One scan: the completion time is the start time plus the reported duration (within a second).
    let elapsed: i64 = whole.parse().map_err(|_| "invalid nmap completion line")?;
    let (Some(end), Some(start)) = (epoch_seconds(finished), epoch_seconds(started)) else {
        return Err("invalid nmap time");
    };
    let gap = end - start - elapsed;
    if !(-1..=1).contains(&gap) {
        return Err("nmap start, end and duration disagree");
    }

    let mut up = BTreeSet::new();
    let mut scanned = BTreeSet::new();
    let mut listeners = Listeners::new();
    for line in lines {
        let (host, record) = line
            .strip_prefix("Host: ")
            .and_then(|line| line.split_once(" ()\t"))
            .ok_or("invalid nmap host record")?;
        let address = host
            .parse::<Ipv4Addr>()
            .map_err(|_| "invalid nmap host address")?;
        if !TARGETS.iter().any(|&(_, target)| target == address) {
            return Err("nmap output named a host outside the lab targets");
        }
        if record == "Status: Up" && up.insert(address) {
            continue;
        }
        let ports = record
            .strip_prefix("Ports: ")
            .ok_or("unexpected nmap host field")?;
        if !up.contains(&address) || !scanned.insert(address) {
            return Err("unexpected or repeated nmap port record");
        }
        parse_ports(address, ports, &mut listeners)?;
    }
    if scanned.len() != TARGETS.len() {
        return Err("missing nmap port records");
    }
    Ok(listeners)
}

fn parse_ports(
    address: Ipv4Addr,
    fields: &str,
    listeners: &mut Listeners,
) -> Result<(), &'static str> {
    let mut fields = fields.split('\t');
    let records = fields.next().ok_or("missing nmap ports field")?;
    let (_ignored_state, ignored_count) = match fields.next() {
        Some(field) => {
            let (state, count) = field
                .strip_prefix("Ignored State: ")
                .and_then(|value| value.split_once(" ("))
                .ok_or("unexpected nmap field after ports")?;
            // On the internal lab bridge nothing should be filtered: a filtered port is
            // inconclusive, so only "closed" may be summarised.
            if state != "closed" {
                return Err("unexpected ignored port state");
            }
            let count = usize::from(
                count
                    .strip_suffix(')')
                    .and_then(positive_number)
                    .ok_or("invalid ignored port count")?,
            );
            (Some(state), count)
        }
        None => (None, 0),
    };
    if fields.next().is_some() {
        return Err("unexpected nmap field after ports");
    }

    let mut seen = BTreeSet::new();
    for entry in records.split(", ").filter(|_| !records.is_empty()) {
        let parts: Vec<_> = entry.split('/').collect();
        let [port, state, "tcp", "", service, "", "", ""] = parts.as_slice() else {
            return Err("invalid nmap TCP port record");
        };
        if !service.bytes().all(|b| b.is_ascii_graphic() && b != b',') {
            return Err("invalid nmap service field");
        }
        let port = positive_number(port).ok_or("invalid nmap port number")?;
        if seen.last().is_some_and(|&last| last >= port) {
            return Err("nmap port records out of order or repeated");
        }
        seen.insert(port);
        // Only open ports are listed: closed ones are in the Ignored State count, and a
        // filtered or other state is inconclusive on the lab bridge.
        if *state != "open" {
            return Err("a listed port is not open");
        }
        listeners.insert((address, port));
    }
    // With more than one suppressed state nmap omits the aggregate counts
    // in grepable output. Treat that report as incomplete too.
    if seen.len() + ignored_count != usize::from(u16::MAX) {
        return Err("nmap output did not account for all TCP ports");
    }
    Ok(())
}

fn positive_number(value: &str) -> Option<u16> {
    (!value.is_empty() && !value.starts_with('0') && value.bytes().all(|b| b.is_ascii_digit()))
        .then(|| value.parse().ok())
        .flatten()
}
