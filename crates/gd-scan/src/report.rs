use crate::lnd::{BLIND_SPOTS, Finding, LndReport, NO_CLEAR_FIX};
use gd_core::Untrusted;
use gd_notify::alert::{CLOSING_LINES, Chain, PLAYBOOK_CAP};
use std::fmt::Write as _;

fn quote(text: &Untrusted<impl AsRef<str>>) -> String {
    text.escape_for_terminal().chars().take(200).collect()
}

/// A record's own steps, escaped for the terminal and cut at the alert's
/// playbook cap, ending in "..." when cut, so the report and the DM cut at
/// the same place. Only the first `PLAYBOOK_CAP + 1` characters are looked
/// at; escaping never shortens text, so that prefix decides the cut.
fn quote_steps(steps: &Untrusted<String>) -> String {
    let prefix: String = steps
        .expose_untrusted()
        .chars()
        .take(PLAYBOOK_CAP + 1)
        .collect();
    let escaped = Untrusted::new(prefix).escape_for_terminal();
    if escaped.chars().count() <= PLAYBOOK_CAP {
        return escaped;
    }
    let mut cut: String = escaped.chars().take(PLAYBOOK_CAP - 3).collect();
    cut.push_str("...");
    cut
}

/// Renders what the scan found and what it could not check. Each finding
/// shows its record's own steps before what to do, so what the steps say
/// upgrading does not fix is read before Guard Dog's update line.
pub fn render(report: &LndReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Guard Dog scan: LND at {}", report.addr());
    out.push_str("  Proved it is LND with the catalog's identity check (its state call).\n");
    let version = report.version().map(|value| quote(&Untrusted::new(value)));
    if let Some(version) = &version {
        let _ = writeln!(
            out,
            "  Version: {version}, read from LND's own version call."
        );
    } else {
        out.push_str("  Version: Guard Dog could not read it from LND's own version call.\n");
    }
    let chain = match report.chain() {
        Chain::Mainnet => "mainnet",
        Chain::Testnet => "testnet",
        Chain::Signet => "signet",
        Chain::Regtest => "regtest",
        Chain::Unknown => "unknown",
    };
    let _ = writeln!(out, "  Chain: {chain}.");
    let _ = writeln!(
        out,
        "  Checked against {} LND advisories in Guard Dog's built-in list ({} records, a fixed snapshot).",
        report.records_checked(),
        report.corpus_size()
    );

    for finding in report.findings() {
        let details = finding.details();
        let id = quote(&Untrusted::new(details.id()));
        let summary = quote(details.summary());
        let steps = if details.steps().byte_len() == 0 {
            String::new()
        } else {
            format!(
                "  Steps from the advisory: {}\n",
                quote_steps(details.steps())
            )
        };
        match finding {
            Finding::AffectedVersion(_) => {
                let _ = writeln!(out, "\nAFFECTED VERSION: {id}\n  {summary}");
                let version = version.as_deref().unwrap_or("unknown");
                let _ = write!(
                    out,
                    "  Why: LND {version} is inside the version range this advisory lists."
                );
                if let Some(guidance) = details.fix_guidance(report.version()) {
                    let _ = write!(out, " {guidance}");
                } else if let Some(fixed) = details.fixed().first() {
                    let _ = write!(out, " Fixed in {fixed}.");
                }
                out.push_str("\n  Not checked: the advisory's other conditions (settings, exposure, add-ons). Read the advisory before acting.\n");
                out.push_str(&steps);
                if details.fixed().is_empty() {
                    let _ = writeln!(out, "  What to do: {NO_CLEAR_FIX}");
                } else {
                    out.push_str("  What to do: update LND to a fixed release.\n");
                }
            }
            Finding::Undecided(finding) => {
                let question = quote(&Untrusted::new(finding.question()));
                let _ = write!(out, "\nCOULD NOT DECIDE: {id}\n  {summary}\n{steps}");
                let _ = writeln!(out, "  Question: {question}");
            }
        }
    }
    if let Some(version) = version {
        if report.findings().is_empty() {
            let _ = writeln!(
                out,
                "\nNo advisory in Guard Dog's list names LND {version}."
            );
        } else if report.not_named() > 0 {
            let (noun, verb) = if report.not_named() == 1 {
                ("advisory", "does")
            } else {
                ("advisories", "do")
            };
            let _ = writeln!(
                out,
                "\n{} other LND {noun} in the list {verb} not name {version}. That is not a promise that this version is safe: the list is small and only knows what is in it.",
                report.not_named()
            );
        }
    }
    out.push_str("\nNot checked:\n");
    for spot in &BLIND_SPOTS {
        let _ = writeln!(out, "  - {spot}");
    }
    let _ = writeln!(
        out,
        "  - Guard Dog's advisory list is a fixed snapshot of {} records; anything newer is not in it.",
        report.corpus_size()
    );
    for spot in report.blind_spots().iter().skip(BLIND_SPOTS.len()) {
        let _ = writeln!(out, "  - {spot}");
    }
    out.push('\n');
    for line in CLOSING_LINES {
        let _ = writeln!(out, "{line}");
    }
    out
}
