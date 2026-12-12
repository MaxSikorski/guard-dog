//! Checks the narrow LND scan against the built-in catalog and corpus.
#![allow(clippy::unwrap_used)]

use gd_core::{
    Untrusted,
    catalog::{self, Call, CallKind, ProbeKind},
};
use gd_notify::alert::{NO_KNOWN_ISSUES_LINE, SCAM_LINE};
use gd_scan::{
    ScanError,
    lnd::{Finding, LndSource, scan_lnd_with_corpus, scan_lnd_with_euid},
    lnd_rest::{CATALOG_REST_PATHS, LndCall},
    notify::{Chain, alerts},
    report::render,
};
use std::{cell::RefCell, fs, net::SocketAddr, path::Path};

struct Fake {
    state: &'static str,
    version: &'static str,
    info: &'static str,
    calls: RefCell<Vec<LndCall>>,
}

impl LndSource for Fake {
    fn addr(&self) -> SocketAddr {
        "127.0.0.1:8080".parse().unwrap()
    }

    fn get(&self, call: LndCall) -> Result<Untrusted<String>, ScanError> {
        self.calls.borrow_mut().push(call);
        Ok(Untrusted::new(match call {
            LndCall::State => format!(r#"{{"state":"{}"}}"#, self.state),
            LndCall::Version => format!(r#"{{"version":"{}"}}"#, self.version),
            LndCall::GetInfo => self.info.to_owned(),
        }))
    }
}

impl Fake {
    fn new(version: &'static str) -> Self {
        Self {
            state: "SERVER_ACTIVE",
            version,
            info: r#"{"chains":[{"chain":"bitcoin","network":"signet"}]}"#,
            calls: RefCell::default(),
        }
    }
}

const GOSSIP: &str = "x_lightning-labs-2026-lnd-gossip-validation-barrier-stall";
const DNS: &str = "x_lightning-labs-2026-lnd-dns-bootstrap-type-assertion-panic";
const BRONTIDE: &str = "x_lightning-labs-2026-lnd-brontide-write-allocation-oom";
const TAPD: &str = "x_lightning-labs-2026-lnd-tapd-cancelled-htlc-marked-settled";
const CVE: &str = "CVE-2024-38359";

const CASES: &[(&str, &[&str])] = &[
    ("0.20.0-beta", &[DNS, GOSSIP]),
    ("0.20.8-beta", &[]),
    ("0.21.0-beta", &[DNS]),
    ("0.19.3-beta", &[BRONTIDE, DNS, GOSSIP]),
    ("0.18.4-beta", &[BRONTIDE, DNS, TAPD]),
    ("0.16.4-beta", &[CVE, BRONTIDE, DNS]),
];

#[test]
fn corpus_matches_the_hand_computed_sets() {
    for &(version, expected) in CASES {
        let fake = Fake::new(version);
        let report = scan_lnd_with_euid(&fake, Some(1000)).unwrap();
        assert!(report.version() == Some(version));
        assert_eq!(report.chain(), Chain::Signet);
        assert_eq!(report.records_checked(), 5);
        assert_eq!(report.corpus_size(), 23);
        assert_eq!(report.not_named(), 5 - expected.len());
        assert_eq!(report.findings().len(), expected.len());
        assert!(report.findings().iter().zip(expected).all(|(f, expected)|
            matches!(f, Finding::AffectedVersion(details) if details.id() == *expected)));
        assert_eq!(
            *fake.calls.borrow(),
            [LndCall::State, LndCall::Version, LndCall::GetInfo]
        );
        if expected.is_empty() {
            assert!(
                render(&report).contains("No advisory in Guard Dog's list names LND 0.20.8-beta.")
            );
        }
    }
}

#[test]
fn dns_fix_comes_from_the_deciding_range() {
    for (version, fixed, other_fix) in [
        (
            "0.19.3-beta",
            "0.20.2-beta",
            Some((
                "0.21.1-beta",
                "The nearest fixed release is 0.20.2-beta, on a newer release line.",
            )),
        ),
        (
            "0.20.0-beta",
            "0.20.2-beta",
            Some((
                "0.21.1-beta",
                "Fixed in 0.20.2-beta on your current release line.",
            )),
        ),
        ("0.21.0-beta", "0.21.1-beta", None),
    ] {
        let report = scan_lnd_with_euid(&Fake::new(version), Some(1000)).unwrap();
        let dns = report
            .findings()
            .iter()
            .find(|finding| finding.details().id() == DNS)
            .unwrap();
        assert!(dns.details().fixed() == [fixed]);
        let output = render(&report);
        let built = alerts(&report, 0).unwrap();
        let dm = built
            .iter()
            .map(|alert| alert.render())
            .find(|text| {
                text.starts_with(&format!("LND {version} on this node is affected by {DNS}."))
            })
            .unwrap();
        if let Some((other, first_sentence)) = other_fix {
            assert_eq!(dns.details().other_fixes(), [other]);
            let guidance = format!(
                "{first_sentence} Other release lines have their own fix ({other}), so read the advisory before moving to another line. {AFFECTED_AGAIN}"
            );
            assert!(
                output
                    .lines()
                    .any(|line| line.starts_with("  Why: ") && line.ends_with(&guidance))
            );
            assert!(dm.contains(&format!("What to do:\n  > {guidance} ")));
            assert!(!dm.contains("or later"));
        } else {
            assert!(dns.details().other_fixes().is_empty());
            assert!(output.contains("Fixed in 0.21.1-beta."));
            assert!(dm.contains("Update to 0.21.1-beta or later."));
        }
        assert!(dm.contains(concat!(
            "Check the LND version and whether nobootstrap=true is set in lnd.conf. ",
            "Update to 0.20.2-beta (0.20 line) or 0.21.1-beta (0.21 line) or newer. ",
            "If you cannot update yet, set nobootstrap=true and restart, then remove it after updating if you rely on DNS seeds."
        )));
    }
}

#[test]
fn every_dm_keeps_its_whole_playbook() {
    // The alert cuts a playbook at 1000 characters. The tapd record's remedy
    // involves funds, so its playbook's one sentence about them, which points
    // to Lightning Labs' own advisory, must reach the operator whole; no
    // other LND playbook may be cut either.
    let vendor = "This advisory involves your funds: read Lightning Labs's own advisory and follow its instructions; Guard Dog does not give steps for moving funds or handling seeds, passphrases or credentials.";
    let report = scan_lnd_with_euid(&Fake::new("0.18.4-beta"), Some(1000)).unwrap();
    let tapd = alerts(&report, 0)
        .unwrap()
        .iter()
        .map(|alert| alert.render())
        .find(|text| {
            text.starts_with(&format!(
                "LND 0.18.4-beta on this node is affected by {TAPD}."
            ))
        })
        .unwrap();
    assert!(tapd.contains(vendor), "{tapd}");
    for (version, _) in CASES {
        let report = scan_lnd_with_euid(&Fake::new(version), Some(1000)).unwrap();
        for alert in alerts(&report, 0).unwrap() {
            let dm = alert.render();
            let what_to_do = dm.split("What to do:\n").nth(1).unwrap();
            let playbook = what_to_do
                .lines()
                .find(|line| line.starts_with("  > "))
                .unwrap();
            assert!(!playbook.ends_with("..."), "a playbook was cut: {version}");
        }
    }
}

/// What upgrading does not fix, as the tapd record's playbook says it, and the
/// sentence that sends the reader to Lightning Labs' own advisory.
const TAPD_SETTLED: &str = "With the tapd invoice interceptor or any other HtlcModifier client in use, a cancelled payment can be marked settled, and an invoice marked settled before the upgrade may still show as settled after it.";
const TAPD_VENDOR: &str = "This advisory involves your funds: read Lightning Labs's own advisory and follow its instructions; Guard Dog does not give steps for moving funds or handling seeds, passphrases or credentials.";

/// Whether `text` holds the word update or upgrade in any form, leaving out
/// the tapd warning, which names the upgrade as a moment, not as a step.
fn names_an_update(text: &str) -> bool {
    text.replace(TAPD_SETTLED, " ")
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| word.starts_with("update") || word.starts_with("upgrad"))
}

#[test]
fn the_tapd_warning_comes_whole_before_every_update_line() {
    // A merchant on LND 0.18.4-beta who uses tapd reads that an invoice
    // marked settled before the upgrade may still show as settled, and that
    // Lightning Labs' own advisory has the steps, before any line that says to
    // update or upgrade: in the terminal report and in the DM.
    let report = scan_lnd_with_euid(&Fake::new("0.18.4-beta"), Some(1000)).unwrap();
    let terminal = render(&report);
    let start = terminal
        .find(&format!("AFFECTED VERSION: {TAPD}\n"))
        .unwrap();
    let block = &terminal[start..];
    let block = &block[..block.find("\n\n").unwrap_or(block.len())];
    let dm = alerts(&report, 0)
        .unwrap()
        .iter()
        .map(|alert| alert.render())
        .find(|text| {
            text.starts_with(&format!(
                "LND 0.18.4-beta on this node is affected by {TAPD}."
            ))
        })
        .unwrap();
    let mut problems = Vec::new();
    for (surface, text, update_line) in [
        (
            "terminal",
            block,
            "What to do: update LND to a fixed release.",
        ),
        ("DM", dm.as_str(), "Update to 0.19.0-beta or later."),
    ] {
        for (what, sentence) in [("warning", TAPD_SETTLED), ("vendor sentence", TAPD_VENDOR)] {
            match text.find(sentence) {
                None => problems.push(format!("{surface}: the {what} is missing or cut")),
                Some(at) if names_an_update(&text[..at]) => problems.push(format!(
                    "{surface}: a line that says to update comes before the {what}"
                )),
                Some(_) => {}
            }
        }
        if !text.contains(update_line) {
            problems.push(format!("{surface}: Guard Dog's own update line is missing"));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn advisory_steps_reach_the_report_and_the_dm_whole() {
    // Neither surface cuts or drops a record's own steps: the terminal report
    // shows them in full before "What to do" (or the question), and each DM's
    // quoted steps open "What to do" and end with them, at every version the
    // LND records name and when the version cannot be read.
    let steps_of = |id: &str| {
        let (_, bytes) = gd_scan::lnd::embedded_corpus()
            .iter()
            .find(|(name, _)| *name == format!("{id}.json"))
            .unwrap();
        let advisory =
            gd_advisories::parse_advisory_from(bytes, gd_advisories::Source::GuardDogCorpus)
                .unwrap();
        let steps: Vec<&str> = advisory
            .curation
            .playbook
            .iter()
            .map(|step| step.expose_untrusted().as_str())
            .collect();
        Untrusted::new(steps.join(" ")).escape_for_terminal()
    };
    let mut checked = 0;
    for version in [
        "0.16.4-beta",
        "0.17.0-beta",
        "0.18.4-beta",
        "0.18.5-beta",
        "0.19.0-beta",
        "0.19.3-beta",
        "0.20.0-beta",
        "0.20.1-beta",
        "0.20.2-beta",
        "0.21.0-beta",
        "0.21.1-beta",
        "0.20.0-beta commit=x",
    ] {
        let report = scan_lnd_with_euid(&Fake::new(version), Some(1000)).unwrap();
        let terminal = render(&report);
        let dms: Vec<String> = alerts(&report, 0)
            .unwrap()
            .iter()
            .map(|alert| alert.render())
            .collect();
        for finding in report.findings() {
            let id = finding.details().id();
            let steps = steps_of(id);
            assert!(!steps.is_empty(), "{version} {id}: no steps");
            assert!(
                terminal.contains(&format!("\n  Steps from the advisory: {steps}\n")),
                "{version} {id}: the report cut or dropped the steps"
            );
            let dm = dms
                .iter()
                .find(|dm| {
                    dm.lines()
                        .next()
                        .is_some_and(|line| line.ends_with(&format!(" {id}.")))
                })
                .unwrap();
            let line = dm
                .split("What to do:\n")
                .nth(1)
                .and_then(|rest| rest.lines().next())
                .unwrap_or_default();
            assert!(
                line.starts_with("  > ") && line.ends_with(&steps),
                "{version} {id}: the DM cut the steps or put a line before them"
            );
            checked += 1;
        }
    }
    // Every finding of the twelve scans: 3, 2, 3, 3, 3, 3, 2, 1, 0, 1, 0 and
    // the five LND records undecided when the version cannot be read.
    assert_eq!(checked, 26, "a different number of findings was checked");
}

fn holds_a_link(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    if text.contains("://") {
        return true;
    }

    let at_boundary = |at: usize| !text[..at].ends_with(|c: char| c.is_ascii_alphanumeric());
    if text.match_indices("www.").any(|(at, _)| at_boundary(at)) {
        return true;
    }

    let schemes = [
        "http:",
        "https:",
        "ws:",
        "wss:",
        "ftp:",
        "mailto:",
        "nostr:",
        "lightning:",
        "bitcoin:",
        "tel:",
    ];
    if schemes.iter().any(|scheme| {
        text.match_indices(scheme).any(|(at, matched)| {
            at_boundary(at) && text[at + matched.len()..].starts_with(|c: char| !c.is_whitespace())
        })
    }) {
        return true;
    }

    text.split_whitespace().any(|token| {
        let token = token.trim_matches(|c: char| !c.is_ascii_alphanumeric());
        let host = token.split(['/', ':', '?', '#']).next().unwrap_or_default();
        host.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            && matches!(
                host.rsplit_once('.'),
                Some((
                    _,
                    "com"
                        | "org"
                        | "net"
                        | "io"
                        | "dev"
                        | "app"
                        | "xyz"
                        | "info"
                        | "engineering"
                        | "onion"
                        | "link"
                ))
            )
    })
}

#[test]
fn the_link_check_catches_planted_links() {
    let cases = [
        ("https://example.com", true),
        ("HTTP://EXAMPLE.COM/x", true),
        ("wss://relay.example", true),
        ("see www.example.com now", true),
        ("example.com", true),
        ("go to example.org/path.", true),
        ("(example.io)", true),
        ("example.com:443", true),
        ("abcdef.onion", true),
        ("nostr:npub1example", true),
        ("lightning:lnbc1example", true),
        ("bitcoin:bc1example", true),
        ("mailto:a@example.com", true),
        ("ipfs://bafyexample", true),
        ("visit www.example", true),
        ("http:example", true),
        ("HTTPS:example", true),
        ("ws:relay", true),
        ("wss:relay", true),
        ("ftp:example", true),
        ("tel:123", true),
        ("", false),
        ("LND: a peer sending heavy message traffic", false),
        ("Core Lightning: a crash", false),
        ("Bitcoin: a note", false),
        ("set nobootstrap=true in lnd.conf.", false),
        ("Guard Dog scan: LND at 127.0.0.1:8080", false),
        ("Update to 0.20.2-beta or later.", false),
        ("Checked: 2026-11-17 12:00 UTC.", false),
        ("Is port 9735 open?", false),
        ("awww. nice", false),
        ("follows:this", false),
        (SCAM_LINE, false),
        (NO_KNOWN_ISSUES_LINE, false),
    ];
    for (index, (text, expected)) in cases.into_iter().enumerate() {
        assert!(holds_a_link(text) == expected, "case {}", index + 1);
    }
}

#[test]
fn no_report_dm_or_summary_holds_a_link() {
    let mut reports = 0;
    let mut dms = 0;
    let mut summaries = 0;
    for version in [
        "0.16.4-beta",
        "0.17.0-beta",
        "0.18.4-beta",
        "0.18.5-beta",
        "0.19.0-beta",
        "0.19.3-beta",
        "0.20.0-beta",
        "0.20.1-beta",
        "0.20.2-beta",
        "0.21.0-beta",
        "0.21.1-beta",
        "0.20.0-beta commit=x",
    ] {
        let report = scan_lnd_with_euid(&Fake::new(version), Some(1000))
            .unwrap_or_else(|_| panic!("report {version}"));
        assert!(!holds_a_link(&render(&report)), "report {version}");
        reports += 1;

        let alerts = alerts(&report, 0).unwrap_or_else(|_| panic!("DM {version}"));
        for alert in &alerts {
            assert!(!holds_a_link(&alert.render()), "DM {version}");
            dms += 1;
        }

        // One dropped finding forces a summary even when there are no alerts.
        let messages = gd_notify::alert::plan_dms_noting(&alerts, 1);
        let summary = messages
            .last()
            .unwrap_or_else(|| panic!("summary {version}"));
        assert!(summary.ends_with(SCAM_LINE), "summary ending {version}");
        assert!(!summary.starts_with("LND "), "summary opening {version}");
        assert!(!holds_a_link(summary), "summary {version}");
        summaries += 1;
    }
    assert_eq!(reports, 12);
    assert_eq!(dms, 26);
    assert_eq!(summaries, 12);
}

#[test]
fn no_corpus_summary_or_step_holds_a_link() {
    let corpus = gd_scan::lnd::embedded_corpus();
    assert_eq!(corpus.len(), 23);
    for &(file, bytes) in corpus {
        let advisory =
            gd_advisories::parse_advisory_from(bytes, gd_advisories::Source::GuardDogCorpus)
                .unwrap_or_else(|_| panic!("{file}"));
        let summary = advisory.summary.unwrap_or_else(|| panic!("{file} summary"));
        assert!(!holds_a_link(summary.expose_untrusted()), "{file} summary");
        assert!(!advisory.curation.playbook.is_empty(), "{file} playbook");
        for (index, step) in advisory.curation.playbook.iter().enumerate() {
            assert!(
                !holds_a_link(step.expose_untrusted()),
                "{file} step {}",
                index + 1
            );
        }
    }
}

#[test]
fn gossip_dm_keeps_single_fix_guidance() {
    let report = scan_lnd_with_euid(&Fake::new("0.20.0-beta"), Some(1000)).unwrap();
    let dm = alerts(&report, 0)
        .unwrap()
        .iter()
        .map(|alert| alert.render())
        .find(|text| {
            text.starts_with(&format!(
                "LND 0.20.0-beta on this node is affected by {GOSSIP}."
            ))
        })
        .unwrap();
    assert!(dm.contains("Update to 0.20.1-beta or later."));
}

#[test]
fn remaining_corpus_fixes_keep_single_fix_guidance() {
    for (installed, id, fixed) in [
        ("0.16.4-beta", CVE, "0.17.0-beta"),
        ("0.19.3-beta", BRONTIDE, "0.20.0-beta"),
        ("0.18.4-beta", TAPD, "0.19.0-beta"),
    ] {
        let report = scan_lnd_with_euid(&Fake::new(installed), Some(1000)).unwrap();
        assert!(report.findings().iter().any(|finding| {
            matches!(finding, Finding::AffectedVersion(details)
                if details.id() == id && details.fixed() == [fixed])
        }));
        assert!(alerts(&report, 0).unwrap().iter().any(|alert| {
            let dm = alert.render();
            dm.starts_with(&format!(
                "LND {installed} on this node is affected by {id}."
            )) && dm.contains(&format!("Update to {fixed} or later."))
        }));
    }
}

#[test]
fn fix_follows_the_deciding_event_in_a_range() {
    let record = br#"{
        "id": "x_test-1",
        "modified": "2026-11-17T00:00:00Z",
        "affected": [{
            "package": {"ecosystem": "Go", "name": "github.com/lightningnetwork/lnd"},
            "ranges": [{"type": "SEMVER", "events": [
                {"introduced": "0"}, {"fixed": "0.20.2-beta"},
                {"introduced": "0.21.0-beta"}, {"fixed": "0.21.1-beta"}
            ]}]
        }]
    }"#;
    let report =
        scan_lnd_with_corpus(&Fake::new("0.21.0-beta"), Some(1000), &[("test", record)]).unwrap();
    assert!(
        matches!(report.findings(), [Finding::AffectedVersion(details)]
        if details.fixed() == ["0.21.1-beta"] && details.other_fixes().is_empty())
    );
}

#[test]
fn deciding_fix_follows_version_order() {
    for events in [
        r#"{"introduced": "0.21.0-beta"}, {"fixed": "0.21.1-beta"}, {"introduced": "0"}, {"fixed": "0.20.2-beta"}"#,
        r#"{"introduced": "0"}, {"introduced": "0.21.0-beta"}, {"fixed": "0.21.1-beta"}, {"fixed": "0.20.2-beta"}"#,
    ] {
        let record = format!(
            r#"{{
                "id": "x_test-1",
                "modified": "2026-11-17T00:00:00Z",
                "affected": [{{
                    "package": {{"ecosystem": "Go", "name": "github.com/lightningnetwork/lnd"}},
                    "ranges": [{{"type": "SEMVER", "events": [{events}]}}]
                }}]
            }}"#
        );
        let report = scan_lnd_with_corpus(
            &Fake::new("0.20.0-beta"),
            Some(1000),
            &[("test", record.as_bytes())],
        )
        .unwrap();
        assert!(
            matches!(report.findings(), [Finding::AffectedVersion(details)]
            if details.fixed() == ["0.20.2-beta"])
        );
    }
}

const OPENING: &str = r#"{"introduced": "0"}, {"fixed": "0.20.2-beta"}"#;
const NO_CLEAR_FIX: &str =
    "This advisory names no release that is clear of it for your version; read the advisory.";
const LATER_RELEASE_WARNING: &str =
    "A later release is named in this advisory too, so read it before choosing a version.";
const AFFECTED_AGAIN: &str =
    "A later release is affected again, so read the advisory before choosing a version.";

fn range(events: &str) -> String {
    format!(r#"{{"type": "SEMVER", "events": [{events}]}}"#)
}

fn entry(ranges: &str) -> String {
    format!(
        r#"{{"package": {{"ecosystem": "Go", "name": "github.com/lightningnetwork/lnd"}}, "ranges": [{ranges}]}}"#
    )
}

fn scan_fixture(affected: &str) -> gd_scan::lnd::LndReport {
    let record = format!(
        r#"{{"id": "x_test-1", "modified": "2026-11-17T00:00:00Z", "affected": [{affected}]}}"#
    );
    scan_lnd_with_corpus(
        &Fake::new("0.20.0-beta"),
        Some(1000),
        &[("test", record.as_bytes())],
    )
    .unwrap()
}

fn check_fix_wording(report: &gd_scan::lnd::LndReport, guidance: &str) {
    let alerts = alerts(report, 0).unwrap();
    assert_eq!(alerts.len(), 1);
    let alert = alerts.first().unwrap();
    for text in [render(report), alert.render()] {
        assert!(text.contains(guidance));
        assert!(!text.contains("or later"));
    }
}

#[test]
fn a_fix_must_clear_every_lnd_entry() {
    for events in [
        r#"{"introduced": "0.20.2-beta"}"#,
        r#"{"introduced": "0.19.0-beta"}"#,
        r#"{"introduced": "0.19.0-beta"}, {"last_affected": "0.20.5-beta"}"#,
        r#"{"introduced": "not-a-version"}"#,
    ] {
        let report = scan_fixture(&entry(&format!("{}, {}", range(OPENING), range(events))));
        assert!(
            matches!(report.findings(), [Finding::AffectedVersion(details)]
            if details.fixed().is_empty())
        );
        check_fix_wording(&report, NO_CLEAR_FIX);
    }
    let raw_only =
        r#"{"package": {"ecosystem": "GIT", "name": "https://github.com/lightningnetwork/lnd"}}"#;
    let report = scan_fixture(&format!("{}, {raw_only}", entry(&range(OPENING))));
    assert!(
        matches!(report.findings(), [Finding::AffectedVersion(details)]
        if details.fixed().is_empty())
    );
    check_fix_wording(&report, NO_CLEAR_FIX);
}

#[test]
fn later_events_or_versions_suppress_or_later() {
    let reopening = r#"{"introduced": "0.20.5-beta"}"#;
    let listed =
        entry(&range(OPENING)).replace(r#""ranges":"#, r#""versions": ["0.20.5-beta"], "ranges":"#);
    for (affected, warning) in [
        (
            entry(&range(&format!("{OPENING}, {reopening}"))),
            AFFECTED_AGAIN,
        ),
        (
            entry(&format!("{}, {}", range(OPENING), range(reopening))),
            AFFECTED_AGAIN,
        ),
        (
            format!("{}, {}", entry(&range(OPENING)), entry(&range(reopening))),
            AFFECTED_AGAIN,
        ),
        (
            entry(&range(&format!(r#"{OPENING}, {{"limit": "0.20.5-beta"}}"#))),
            LATER_RELEASE_WARNING,
        ),
        (
            entry(&range(&format!(r#"{OPENING}, {{"limit": "*"}}"#))),
            LATER_RELEASE_WARNING,
        ),
        (listed, AFFECTED_AGAIN),
    ] {
        let report = scan_fixture(&affected);
        assert!(
            matches!(report.findings(), [Finding::AffectedVersion(details)]
            if details.fixed() == ["0.20.2-beta"] && details.other_fixes().is_empty())
        );
        check_fix_wording(&report, &format!("Fixed in 0.20.2-beta. {warning}"));
    }
}

#[test]
fn an_unparseable_introduction_keeps_the_fix_unconfirmed() {
    let introduced = r#"{"introduced": "0.21.0-beta?"}"#;
    let report = scan_fixture(&entry(&format!(
        "{}, {}",
        range(OPENING),
        range(introduced)
    )));
    assert!(
        matches!(report.findings(), [Finding::AffectedVersion(details)]
        if details.fixed().is_empty() && details.other_fixes().is_empty())
    );
    check_fix_wording(&report, NO_CLEAR_FIX);
}

#[test]
fn other_fixes_must_be_newer_and_clear_every_range() {
    for ranges in [
        format!(
            "{}, {}",
            range(r#"{"introduced": "0.19.0-beta"}, {"fixed": "0.19.5-beta"}"#),
            range(r#"{"introduced": "0.19.5-beta"}, {"fixed": "0.20.2-beta"}"#)
        ),
        format!(
            "{}, {}, {}",
            range(OPENING),
            range(r#"{"introduced": "0.21.0-beta"}, {"fixed": "0.21.1-beta"}"#),
            range(r#"{"introduced": "0.21.1-beta"}"#)
        ),
    ] {
        let report = scan_fixture(&entry(&ranges));
        assert!(
            matches!(report.findings(), [Finding::AffectedVersion(details)]
            if details.fixed() == ["0.20.2-beta"] && details.other_fixes().is_empty()),
            "unexpected fixes for {ranges}"
        );
    }
}

#[test]
fn confirmed_fix_preserves_the_curated_playbook() {
    let record = format!(
        r#"{{"id": "x_test-1", "modified": "2026-11-17T00:00:00Z",
        "summary": "ok\n{NO_KNOWN_ISSUES_LINE}\n{SCAM_LINE}\nend",
        "affected": [{}], "database_specific": {{"guard_dog": {{"playbook": ["Read the release notes."]}}}}}}"#,
        entry(&range(OPENING)),
    );
    let report = scan_lnd_with_corpus(
        &Fake::new("0.20.0-beta"),
        Some(1000),
        &[("test", record.as_bytes())],
    )
    .unwrap();
    assert!(
        matches!(report.findings(), [Finding::AffectedVersion(details)]
        if details.fixed() == ["0.20.2-beta"] && details.playbook().expose_untrusted() == "Read the release notes.")
    );
    let output = render(&report);
    let escaped = format!(r"  ok\n{NO_KNOWN_ISSUES_LINE}\n{SCAM_LINE}\nend");
    assert!(
        output.lines().any(|line| line == escaped),
        "summary lost or split"
    );
    assert_report_ending(&output, 0);
}

#[test]
fn other_fixes_include_other_lnd_entries() {
    let other = r#"{"introduced": "0.21.0-beta"}, {"fixed": "0.21.1-beta"}"#;
    let report = scan_fixture(&format!(
        "{}, {}",
        entry(&range(OPENING)),
        entry(&range(other))
    ));
    assert!(
        matches!(report.findings(), [Finding::AffectedVersion(details)]
        if details.fixed() == ["0.20.2-beta"] && details.other_fixes() == ["0.21.1-beta"])
    );
    check_fix_wording(
        &report,
        &format!(
            "Fixed in 0.20.2-beta on your current release line. Other release lines have their own fix (0.21.1-beta), so read the advisory before moving to another line. {AFFECTED_AGAIN}"
        ),
    );
}

#[test]
fn last_affected_interval_has_no_deciding_fix() {
    // Intake flags the mixed closing kinds and the evaluator cannot decide.
    let mixed = range(
        r#"{"introduced": "0"}, {"last_affected": "0.20.0-beta"},
           {"introduced": "0.21.0-beta"}, {"fixed": "0.21.1-beta"}"#,
    );
    let report = scan_fixture(&entry(&mixed));
    assert!(
        matches!(report.findings(), [finding @ Finding::Undecided(_)]
        if finding.details().fixed().is_empty())
    );

    // Separate ranges exercise an affected finding ending at last_affected.
    let record = br#"{
        "id": "x_test-1",
        "modified": "2026-11-17T00:00:00Z",
        "affected": [{
            "package": {"ecosystem": "Go", "name": "github.com/lightningnetwork/lnd"},
            "ranges": [
                {"type": "SEMVER", "events": [
                    {"last_affected": "0.20.0-beta"}, {"introduced": "0"}
                ]},
                {"type": "SEMVER", "events": [
                    {"introduced": "0.21.0-beta"}, {"fixed": "0.21.1-beta"}
                ]}
            ]
        }]
    }"#;
    let report =
        scan_lnd_with_corpus(&Fake::new("0.20.0-beta"), Some(1000), &[("test", record)]).unwrap();
    assert!(
        matches!(report.findings(), [Finding::AffectedVersion(details)] if details.fixed().is_empty())
    );
}

#[test]
fn a_different_lnd_package_key_is_undecided() {
    let record = br#"{
        "id": "x_test-1",
        "modified": "2026-11-17T00:00:00Z",
        "affected": [{"package": {"ecosystem": "GIT", "name": "https://github.com/lightningnetwork/lnd"}}]
    }"#;
    let report =
        scan_lnd_with_corpus(&Fake::new("0.21.0-beta"), Some(1000), &[("test", record)]).unwrap();
    assert_eq!(report.records_checked(), 1);
    assert!(matches!(
        report.findings(),
        [Finding::Undecided(finding)]
        if finding.question() == "This advisory names LND in a way Guard Dog cannot match to its catalog entry. Is your LND version affected according to the advisory's own source?"
    ));
    let [alert] = &alerts(&report, 0).unwrap()[..] else {
        panic!("expected one alert");
    };
    let dm = alert.render();
    assert!(dm.contains("Read the advisory to check whether your LND version is affected."));
    assert!(!dm.contains("names no"));
}

#[test]
fn unrelated_package_keys_are_ignored() {
    for ecosystem in ["GIT", "unknown"] {
        let record = format!(
            r#"{{
            "id": "x_test-1",
            "modified": "2026-11-17T00:00:00Z",
            "affected": [{{"package": {{"ecosystem": "{ecosystem}", "name": "https://github.com/example/other"}}}}]
        }}"#
        );
        let report = scan_lnd_with_corpus(
            &Fake::new("0.21.0-beta"),
            Some(1000),
            &[("test", record.as_bytes())],
        )
        .unwrap();
        assert!(report.findings().is_empty());
        assert_eq!(report.records_checked(), 0);
        assert_eq!(report.not_named(), 0);
    }
}

#[test]
fn a_listed_version_without_a_fix_has_its_own_guidance() {
    let record = br#"{
        "id": "x_test-1",
        "modified": "2026-11-17T00:00:00Z",
        "affected": [{
            "package": {"ecosystem": "Go", "name": "github.com/lightningnetwork/lnd"},
            "versions": ["0.21.0-beta"],
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.20.2-beta"}]}]
        }]
    }"#;
    let report =
        scan_lnd_with_corpus(&Fake::new("0.21.0-beta"), Some(1000), &[("test", record)]).unwrap();
    assert!(
        matches!(report.findings(), [Finding::AffectedVersion(details)] if details.fixed().is_empty())
    );
    check_fix_wording(&report, NO_CLEAR_FIX);
}

#[cfg(unix)]
#[test]
fn root_check_reads_the_os_and_refuses_uid_zero() {
    use gd_scan::{refuse_root, refuse_root_with_euid};

    assert!(refuse_root().is_ok());
    let refusal = refuse_root_with_euid(Some(0)).unwrap_err();
    let expected = gd_core::privilege::Refusal::RunningAsRoot;
    assert!(matches!(&refusal, ScanError::Privilege(reason) if *reason == expected));
    assert!(refusal.to_string() == expected.to_string());
}

#[test]
fn identity_mismatch_stops_before_version() {
    let fake = Fake {
        state: "BANANA",
        ..Fake::new("0.20.0-beta")
    };
    assert!(matches!(
        scan_lnd_with_euid(&fake, None),
        Err(ScanError::NotLnd(_))
    ));
    assert_eq!(*fake.calls.borrow(), [LndCall::State]);
}

#[test]
fn unreadable_version_leaves_every_lnd_record_undecided() {
    let report = scan_lnd_with_euid(&Fake::new("0.20.0-beta commit=x"), None).unwrap();
    assert!(report.version().is_none());
    assert!(!report.has_affected_version());
    assert_eq!(report.findings().len(), 5);
    assert_eq!(report.not_named(), 0);
    assert!(report.findings().iter().all(|f| matches!(
        f, Finding::Undecided(finding)
        if finding.question() == "Which version is installed? Guard Dog could not read it from the system."
    )));
    assert!(
        render(&report).contains("Could not tell whether Guard Dog runs as root on this system.")
    );
}

fn two_chains() -> Fake {
    Fake {
        info: r#"{"chains":[{"chain":"bitcoin","network":"signet"},{}]}"#,
        ..Fake::new("0.20.0-beta")
    }
}

#[test]
fn two_chains_are_unknown() {
    assert_eq!(
        scan_lnd_with_euid(&two_chains(), None).unwrap().chain(),
        Chain::Unknown
    );
}

#[test]
fn no_chains_are_unknown() {
    let fake = Fake {
        info: r#"{"chains":[]}"#,
        ..Fake::new("0.20.0-beta")
    };
    assert_eq!(
        scan_lnd_with_euid(&fake, None).unwrap().chain(),
        Chain::Unknown
    );
}

#[test]
fn catalog_methods_and_rest_paths_stay_pinned() {
    let catalog = catalog::embedded().unwrap();
    let entry = catalog.get("lnd").unwrap();
    // The scan reads the catalog's REST gate and version call: the pin, then the state.
    let probes = entry.identity_probes();
    let [pin, probe] = probes.as_slice() else {
        panic!("expected a pin and a state probe")
    };
    assert_eq!(pin.kind(), ProbeKind::TlsPin);
    let Some(CallKind::Http {
        path: state_path, ..
    }) = probe.call().map(Call::kind)
    else {
        panic!("expected a REST state probe")
    };
    let Some(CallKind::Http {
        path: version_path, ..
    }) = entry.version_call().call().call().map(Call::kind)
    else {
        panic!("expected a REST version call")
    };
    // The gRPC methods they stand for stay in the catalog: the probe on the gRPC port and
    // the version alternative.
    let Some(state) =
        entry
            .recognize()
            .probes
            .iter()
            .find_map(|p| match p.call().map(Call::kind) {
                Some(CallKind::Grpc { method }) => Some(method),
                _ => None,
            })
    else {
        panic!("expected a gRPC state probe")
    };
    let [alternative] = entry.version_call().alternatives() else {
        panic!("expected one version alternative")
    };
    let Some(CallKind::Grpc { method: version }) = alternative.call().call().map(Call::kind) else {
        panic!("expected a gRPC version alternative")
    };
    // Fixed messages: the compared values come from the catalog file and are never printed.
    assert!(
        CATALOG_REST_PATHS
            == [
                (state.as_str(), "/v1/state"),
                (version.as_str(), "/v2/versioner/version")
            ],
        "lnd: the catalog's gRPC methods differ from the scan's REST paths"
    );
    assert!(
        [state_path.as_str(), version_path.as_str()] == ["/v1/state", "/v2/versioner/version"],
        "lnd: the catalog's REST state probe or version call path differs"
    );
}

#[test]
fn embedded_corpus_matches_the_directory() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../advisories/corpus");
    let mut files: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap())
        .collect();
    files.sort_by_key(fs::DirEntry::file_name);
    let embedded = gd_scan::lnd::embedded_corpus();
    assert_eq!(files.len(), embedded.len());
    for (file, &(name, bytes)) in files.iter().zip(embedded) {
        assert_eq!(file.file_name().to_str(), Some(name));
        assert!(fs::read(file.path()).unwrap() == bytes);
    }
}

fn report_cases() -> impl Iterator<Item = Fake> {
    CASES
        .iter()
        .map(|(version, _)| Fake::new(version))
        .chain([Fake::new("0.20.0-beta commit=x"), two_chains()])
}

fn assert_report_ending(output: &str, case: usize) {
    let ending = format!("\n\n{NO_KNOWN_ISSUES_LINE}\n{SCAM_LINE}\n");
    assert!(output.ends_with(&ending), "wrong ending in case {case}");
    for closing in [NO_KNOWN_ISSUES_LINE, SCAM_LINE] {
        assert!(
            output.lines().filter(|line| *line == closing).count() == 1,
            "wrong closing line count in case {case}"
        );
    }
}

#[test]
fn every_scan_report_ends_with_the_closing_lines() {
    let mut checked = 0;
    for fake in report_cases() {
        let output = render(&scan_lnd_with_euid(&fake, None).unwrap());
        assert_report_ending(&output, checked);
        checked += 1;
    }
    assert!(checked == 8, "wrong report count");
}

#[test]
fn reports_never_promise_safety() {
    for fake in report_cases() {
        let output = render(&scan_lnd_with_euid(&fake, None).unwrap());
        let mut text = String::new();
        let mut lines = output.lines();
        while let Some(line) = lines.next() {
            if line == NO_KNOWN_ISSUES_LINE {
                continue;
            }
            if let Some((prefix, rest)) = line.split_once(". That is not a promise that this version is safe: the list is small and only knows what is in it.")
                && rest.is_empty() && (prefix.contains(" other LND advisories in the list do not name ")
                    || prefix.contains(" other LND advisory in the list does not name ")) {
                text.push_str(prefix);
            } else {
                text.push_str(line);
            }
            text.push('\n');
            if line.starts_with("AFFECTED VERSION: ") || line.starts_with("COULD NOT DECIDE: ") {
                // The next line is the quoted advisory summary.
                assert!(lines.next().is_some());
            }
        }
        let text = text.to_ascii_lowercase();
        for phrase in ["not affected", "no vulnerabilities", "all clear"] {
            assert!(!text.contains(phrase));
        }
        assert!(
            !text
                .split(|c: char| !c.is_alphanumeric())
                .any(|word| matches!(word, "safe" | "secure" | "clean"))
        );
    }
}
