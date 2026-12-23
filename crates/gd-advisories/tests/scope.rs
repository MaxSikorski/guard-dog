//! Phase 2.1, PR 7 (R7): scope integration, on small hand-built fact sets and
//! the Judge B setups (design R7, section 4.4).
//!
//! Every rule test states the whole answer it expects: the subject and the
//! outcome, and the pair label where the design pins one.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::BTreeSet;

use common::*;
use gd_advisories::{
    AnswerSubject, CLEARING_ALLOWLIST, ClearingClaim, EntryAnswer, EntryFix, EntryOutcome,
    FixAdvice, FixVersion, Intake, NewRecord, PresenceGap, Product, ProductKind, Products, Record,
    SchemeChoice, ScopeError, Setup, Source, UncorroboratedReason, UnknownReason, VersionEvidence,
    corpus, display_shaped, fix_for_subject, may_clear, pair_version, presence, version_answers,
};
use gd_core::{
    Arch, Area, Backend, BackendKind, BlindSpotKind, Claim, Fact, FsKind, HintId, Method, Observed,
    PlainVersion, Proto, Reach, Scan, SensorId, SettingId, SettingValue, Subject,
    UnknownReason as FactUnknown,
};
use serde_json::{Value, json};

// ------------------------------------------------------------ helpers

const UNIT: &str = "unit";

fn ff(subject: Subject, claim: Claim) -> Fact {
    fact(subject, claim, fake(SensorId::Fixture))
}

fn run(id: &str, version: &str) -> Fact {
    ff(svc(id), running(id, version, Method::UserEntered))
}

fn gone(id: &str) -> Fact {
    ff(svc(id), not_found(id, "listed", Method::UserEntered))
}

fn gone_from(id: &str, source: gd_core::Source, method: Method) -> Fact {
    fact(svc(id), not_found(id, "listed", method), source)
}

fn unit(facts: Vec<Fact>) -> Setup {
    Setup::new(setup_id(UNIT), facts).unwrap()
}

fn answers(setup: &Setup, products: &Products, id: &str) -> Vec<EntryAnswer> {
    version_answers(setup, products, &record(id))
}

fn label(setup: &Setup, products: &Products, id: &str) -> &'static str {
    pair_version(setup, products, &record(id)).label()
}

fn outcomes(answers: &[EntryAnswer]) -> Vec<(AnswerSubject, EntryOutcome)> {
    answers
        .iter()
        .map(|a| (a.subject().clone(), a.outcome().clone()))
        .collect()
}

fn i_(catalog: &str) -> AnswerSubject {
    AnswerSubject::Instance(inst(catalog, ""))
}

fn ib(catalog: &str, name: &str) -> AnswerSubject {
    AnswerSubject::Instance(inst(catalog, name))
}

fn prod(catalog: &str) -> AnswerSubject {
    AnswerSubject::Product(cid(catalog))
}

fn pkg(inside: &str) -> AnswerSubject {
    AnswerSubject::Package {
        inside: inst(inside, ""),
        product: cid("xz-utils"),
    }
}

fn unknown_p(gap: PresenceGap) -> EntryOutcome {
    EntryOutcome::PresenceUnknown(gap)
}

fn is_in(o: &EntryOutcome) -> bool {
    matches!(o, EntryOutcome::Version(VersionEvidence::InRange(_)))
}

fn is_out(o: &EntryOutcome) -> bool {
    matches!(o, EntryOutcome::Version(VersionEvidence::OutOfRange))
}

fn reason(o: &EntryOutcome) -> Option<UnknownReason> {
    match o {
        EntryOutcome::Version(VersionEvidence::Unknown { reason, .. }) => Some(*reason),
        _ => None,
    }
}

fn has(
    answers: &[EntryAnswer],
    subject: &AnswerSubject,
    pred: impl Fn(&EntryOutcome) -> bool,
) -> bool {
    answers
        .iter()
        .any(|a| a.subject() == subject && pred(a.outcome()))
}

fn has_outcome(answers: &[EntryAnswer], subject: &AnswerSubject, outcome: &EntryOutcome) -> bool {
    has(answers, subject, |o| o == outcome)
}

/// Every Judge B product, with an absence statement for each one not running,
/// so a unit case only states what it is about.
fn all_absent_but(running: &[&str]) -> Vec<Fact> {
    judge_b_products()
        .iter()
        .filter(|p| {
            matches!(p.kind, ProductKind::Service | ProductKind::Device)
                && !running.contains(&p.id.as_str())
        })
        .map(|p| gone(p.id.as_str()))
        .collect()
}

fn products() -> Products {
    judge_b_products()
}

fn release(s: &str) -> FixVersion {
    FixVersion::Release(v(s))
}

fn src_dir() -> std::path::PathBuf {
    repo().join("crates/gd-advisories/src")
}

/// Every `.rs` file under `src/`, as (path, text with `#[cfg(test)]` modules cut).
fn sources() -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut stack = vec![src_dir()];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().and_then(|x| x.to_str()) == Some("rs") {
                let text = std::fs::read_to_string(&p).unwrap();
                out.push((p.display().to_string(), production(&text)));
            }
        }
    }
    out.sort();
    out
}

/// The text before the first `#[cfg(test)]`: production code (every test module
/// in `src/` sits at the end of its file).
/// The derive lists in the attributes right above `decl` (back to the previous blank line).
fn derives_above(text: &str, decl: usize) -> String {
    let before = &text[..decl];
    let attrs = &before[before.rfind("\n\n").unwrap_or(0)..];
    attrs
        .lines()
        .filter(|l| l.trim_start().starts_with("#[derive("))
        .collect::<Vec<_>>()
        .join(" ")
}

fn production(text: &str) -> String {
    match text.find("#[cfg(test)]") {
        Some(at) => text[..at].to_string(),
        None => text.to_string(),
    }
}

/// The text with comments removed (`//` to end of line and `/* */`).
fn strip_comments(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    let mut in_string = false;
    while let Some(c) = chars.next() {
        if in_string {
            out.push(c);
            if c == '\\' {
                if let Some(n) = chars.next() {
                    out.push(n);
                }
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        match (c, chars.peek()) {
            ('"', _) => {
                in_string = true;
                out.push(c);
            }
            ('/', Some('/')) => {
                for n in chars.by_ref() {
                    if n == '\n' {
                        out.push('\n');
                        break;
                    }
                }
            }
            ('/', Some('*')) => {
                chars.next();
                let mut prev = ' ';
                for n in chars.by_ref() {
                    if prev == '*' && n == '/' {
                        break;
                    }
                    prev = n;
                }
            }
            _ => out.push(c),
        }
    }
    out
}

// ------------------------------------------------------------ products

#[test]
fn catalog_schemes_map_to_their_evaluators() {
    let products = Products::reviewed().expect("catalog");
    let want: [(&str, SchemeChoice); 13] = [
        ("alby-hub", SchemeChoice::GoTag),
        ("bitcoin-core", SchemeChoice::BitcoinCore),
        ("btcpay-server", SchemeChoice::GoTag),
        ("core-lightning", SchemeChoice::Calver),
        ("fedimintd", SchemeChoice::GoTag),
        ("gatewayd", SchemeChoice::GoTag),
        (
            "lightning-terminal",
            SchemeChoice::Channel(gd_advisories::Channel::Alpha),
        ),
        ("lnd", SchemeChoice::Channel(gd_advisories::Channel::Beta)),
        ("nutshell", SchemeChoice::Pep440),
        ("rtl", SchemeChoice::GoTag),
        ("strfry", SchemeChoice::GitDescribe),
        ("tapd", SchemeChoice::GoTag),
        ("umbrelos", SchemeChoice::GoTag),
    ];
    let got: Vec<(String, SchemeChoice)> = products
        .iter()
        .map(|p| (p.id.as_str().to_string(), p.scheme))
        .collect();
    let want: Vec<(String, SchemeChoice)> = want.iter().map(|(i, s)| (i.to_string(), *s)).collect();
    assert_eq!(got, want);
    assert_eq!(
        products.get(&cid("umbrelos")).unwrap().kind,
        ProductKind::Platform
    );
    let catalog = gd_core::catalog::embedded().unwrap();
    for p in products.iter() {
        let entry = catalog.get(p.id.as_str()).unwrap();
        let ports: Vec<(u16, &str)> = entry
            .recognize()
            .ports
            .iter()
            .map(|x| (x.port, x.proto.as_str()))
            .collect();
        let mine: Vec<(u16, &str)> = p
            .ports
            .iter()
            .map(|(port, proto)| (*port, if *proto == Proto::Tcp { "tcp" } else { "udp" }))
            .collect();
        assert_eq!(mine, ports, "{}", p.id.as_str());
    }
}

fn row(id: &str) -> Product {
    Product {
        id: cid(id),
        name: id.to_string(),
        kind: ProductKind::Service,
        aliases: vec![],
        scheme: SchemeChoice::GoTag,
        packages: vec![],
        ports: vec![],
        fork_of: None,
        bundles: vec![],
    }
}

#[test]
fn products_refuse_bad_rows() {
    let name = |r: Result<Products, ScopeError>| match r {
        Ok(_) => "ok".to_string(),
        Err(e) => e.to_string(),
    };
    assert_eq!(
        name(Products::__test_only_new(vec![row("a"), row("a")])),
        "Duplicate"
    );
    let mut b = row("b");
    b.aliases = vec!["a".into()];
    assert_eq!(
        name(Products::__test_only_new(vec![row("a"), b])),
        "Duplicate"
    );
    let mut c = row("c");
    c.fork_of = Some(cid("missing"));
    assert_eq!(name(Products::__test_only_new(vec![c])), "Link");
    let mut d = row("d");
    d.bundles = vec![cid("d")];
    assert_eq!(name(Products::__test_only_new(vec![d])), "Link");
    let (mut e, mut f) = (row("e"), row("f"));
    e.fork_of = Some(cid("f"));
    f.fork_of = Some(cid("e"));
    assert_eq!(name(Products::__test_only_new(vec![e, f])), "Cycle");
    let (mut g, mut h) = (row("g"), row("h"));
    g.bundles = vec![cid("h")];
    h.bundles = vec![cid("g")];
    assert_eq!(name(Products::__test_only_new(vec![g, h])), "Cycle");
    // A platform_map row, through the loader, is refused rather than ignored.
    let rtl = std::fs::read_to_string(repo().join("catalog/rtl.toml")).unwrap();
    let rtl = format!(
        "{rtl}\n[[platform_map]]\nplatform = \"umbrelos\"\napp_id = \"ride-the-lightning\"\nversion_rule = \"same\"\n"
    );
    let catalog = gd_core::catalog::load_all(&[("rtl", rtl.as_str())])
        .expect("the loader takes a platform map");
    assert_eq!(
        name(Products::__test_only_from_catalog(&catalog)),
        "PlatformMap"
    );
}

#[test]
fn products_come_from_the_reviewed_catalog() {
    let products = Products::reviewed().unwrap();
    assert_eq!(products.iter().count(), 13);
    let lt = products.get(&cid("lightning-terminal")).unwrap();
    assert_eq!(lt.bundles, vec![cid("lnd"), cid("tapd")]);
    let catalog = gd_core::catalog::embedded().unwrap();
    for p in products.iter() {
        assert_eq!(p.name, catalog.get(p.id.as_str()).unwrap().display_name());
    }
    // G3's brontide answers are the same with the reviewed catalog.
    let g3 = by_name(&variants(), "G3").setup();
    let reviewed = version_answers(&g3, &products, &record(BRONTIDE));
    assert!(reviewed.iter().any(
        |a| matches!(a.outcome(), EntryOutcome::BundleUnmapped { .. })
            && a.subject() == &i_("lightning-terminal")
    ));
    assert_eq!(
        pair_version(&g3, &products, &record(BRONTIDE)).label(),
        UNKNOWN
    );
    assert_eq!(
        outcomes(&reviewed),
        outcomes(&version_answers(
            &g3,
            &judge_b_products(),
            &record(BRONTIDE)
        ))
    );
}

#[test]
fn local_products_are_not_in_the_catalog() {
    let catalog = gd_core::catalog::embedded().unwrap();
    for p in local_products() {
        assert!(
            catalog.get(p.id.as_str()).is_none(),
            "{} landed in the catalog",
            p.id.as_str()
        );
    }
}

// ------------------------------------------------------------ absence

#[test]
fn absence_needs_a_complete_search() {
    let p = products();
    let only_lnd = |extra: Vec<Fact>| {
        let mut f = all_absent_but(&["lnd"]);
        f.extend(extra);
        unit(f)
    };
    // No fact for lnd at all.
    let s = only_lnd(vec![]);
    assert!(has_outcome(
        &answers(&s, &p, BRONTIDE),
        &prod("lnd"),
        &unknown_p(PresenceGap::NotChecked)
    ));
    // A synthetic NotFound(Complete) is absence.
    let s = only_lnd(vec![gone("lnd")]);
    assert_eq!(
        outcomes(&answers(&s, &p, BRONTIDE)),
        vec![(prod("lnd"), EntryOutcome::Absent)]
    );
    // A NotFound from a reply is not.
    let s = only_lnd(vec![gone_from(
        "lnd",
        fake(SensorId::Nip11),
        Method::ServiceReply,
    )]);
    assert!(has_outcome(
        &answers(&s, &p, BRONTIDE),
        &i_("lnd"),
        &unknown_p(PresenceGap::IncompleteCoverage)
    ));
    // An unknown state.
    let s = only_lnd(vec![ff(
        svc("lnd"),
        service_claim(
            "lnd",
            unknown(FactUnknown::IncompleteCoverage),
            unknown(FactUnknown::NotChecked),
            Method::UserEntered,
        ),
    )]);
    assert!(has_outcome(
        &answers(&s, &p, BRONTIDE),
        &i_("lnd"),
        &unknown_p(PresenceGap::IncompleteCoverage)
    ));
    // NotFound beside an unrecognised endpoint listing lnd.
    let s = only_lnd(vec![gone("lnd"), ff(Subject::Host, unrecognized(&["lnd"]))]);
    assert!(has_outcome(
        &answers(&s, &p, BRONTIDE),
        &prod("lnd"),
        &unknown_p(PresenceGap::Unidentified)
    ));
    // Running beside an unrecognised endpoint: both answers.
    let s = only_lnd(vec![
        run("lnd", "0.18.4-beta"),
        ff(Subject::Host, unrecognized(&["lnd"])),
    ]);
    let a = answers(&s, &p, BRONTIDE);
    assert!(has(&a, &i_("lnd"), is_in));
    assert!(has_outcome(
        &a,
        &prod("lnd"),
        &unknown_p(PresenceGap::Unidentified)
    ));
    // lnd NotFound with Lightning Terminal unchecked.
    let mut f = all_absent_but(&["lnd", "lightning-terminal"]);
    f.push(gone("lnd"));
    let a = answers(&unit(f), &p, BRONTIDE);
    assert!(!has_outcome(&a, &prod("lnd"), &EntryOutcome::Absent));
    assert!(has_outcome(
        &a,
        &prod("lightning-terminal"),
        &unknown_p(PresenceGap::ComponentUnchecked {
            component: cid("lightning-terminal")
        })
    ));
    // Stopped is present, its version still evaluated.
    let s = only_lnd(vec![ff(
        svc("lnd"),
        service_claim(
            "lnd",
            Observed::Seen(gd_core::ServiceState::Stopped),
            Observed::Seen(v("0.18.4-beta")),
            Method::UserEntered,
        ),
    )]);
    let pr = presence(&s, &p, &cid("lnd"));
    assert_eq!(pr.present().len(), 1);
    assert!(!pr.present()[0].running());
    assert!(has(&answers(&s, &p, BRONTIDE), &i_("lnd"), is_in));
    // A valueless statement beside a reply's NotFound: never Absent.
    let s = only_lnd(vec![
        ff(
            svc("lnd"),
            service_claim(
                "lnd",
                unknown(FactUnknown::NotChecked),
                unknown(FactUnknown::NotChecked),
                Method::UserEntered,
            ),
        ),
        gone_from("lnd", fake(SensorId::Nip11), Method::ServiceReply),
    ]);
    let a = answers(&s, &p, BRONTIDE);
    assert!(has_outcome(
        &a,
        &i_("lnd"),
        &unknown_p(PresenceGap::IncompleteCoverage)
    ));
    assert!(!a.iter().any(|x| x.outcome() == &EntryOutcome::Absent));
    // Recorded rows: services only (row 7), never a device.
    let mut f = all_absent_but(&["lnd"]);
    f.push(gone_from("lnd", lab_src(UNIT), Method::ServiceReply));
    assert_eq!(
        outcomes(&answers(&unit(f), &p, BRONTIDE)),
        vec![(prod("lnd"), EntryOutcome::Absent)]
    );
    let mut f = all_absent_but(&["coldcard"]);
    f.push(gone_from("coldcard", lab_src(UNIT), Method::ServiceReply));
    let a = answers(&unit(f), &p, COLDCARD);
    assert!(
        a.iter()
            .all(|x| x.outcome() == &unknown_p(PresenceGap::IncompleteCoverage)),
        "{:?}",
        outcomes(&a)
    );
    let mut f = all_absent_but(&["coldcard"]);
    f.push(gone("coldcard"));
    assert!(
        answers(&unit(f), &p, COLDCARD)
            .iter()
            .all(|x| x.outcome() == &EntryOutcome::Absent)
    );
    // A test-local App and Miner: recorded absence never witnesses them.
    for kind in [ProductKind::App, ProductKind::Miner] {
        let mut rows = judge_b_products().__test_only_into_vec();
        let mut app = row("test-app");
        app.kind = kind;
        rows.push(app);
        let pp = Products::__test_only_new(rows).unwrap();
        let recorded = unit(vec![gone_from(
            "test-app",
            lab_src(UNIT),
            Method::ServiceReply,
        )]);
        assert!(
            !presence(&recorded, &pp, &cid("test-app")).proved_absent(),
            "{kind:?}"
        );
        assert_eq!(
            presence(&recorded, &pp, &cid("test-app")).unknown(),
            &[(i_("test-app"), PresenceGap::IncompleteCoverage)]
        );
        let synthetic = unit(vec![gone("test-app")]);
        assert!(
            presence(&synthetic, &pp, &cid("test-app")).proved_absent(),
            "{kind:?}"
        );
    }
    // A reply's seen version beside a synthetic NotFound keeps nutshell in the search.
    let reply = |version: Observed<PlainVersion>| {
        fact(
            svc("nutshell"),
            service_claim(
                "nutshell",
                unknown(FactUnknown::NoReply),
                version,
                Method::ServiceReply,
            ),
            fake(SensorId::Nut06),
        )
    };
    let only_nut = |extra: Vec<Fact>| {
        let mut f = all_absent_but(&["nutshell"]);
        f.push(gone("nutshell"));
        f.extend(extra);
        unit(f)
    };
    let s = only_nut(vec![reply(Observed::Seen(v("0.17.0")))]);
    let a = answers(&s, &p, PYSEC);
    assert!(has_outcome(
        &a,
        &i_("nutshell"),
        &unknown_p(PresenceGap::Conflict)
    ));
    let hit = a.iter().find(|x| is_in(x.outcome())).unwrap();
    assert_eq!(hit.subject(), &i_("nutshell"));
    assert_eq!(hit.reported(), Some(&v("0.17.0")));
    assert_eq!(label(&s, &p, PYSEC), IN);
    let s = only_nut(vec![reply(unknown(FactUnknown::NoReply))]);
    assert_eq!(
        outcomes(&answers(&s, &p, PYSEC)),
        vec![(prod("nutshell"), EntryOutcome::Absent)]
    );
    for implying in [
        ff(
            svc("nutshell"),
            Claim::Chain(Observed::Seen(gd_core::Chain::Regtest)),
        ),
        ff(svc("nutshell"), package_claim("xz-utils", "5.4.1", "")),
        ff(
            svc("nutshell"),
            Claim::BlockStorage(Observed::Seen(FsKind::Tmpfs)),
        ),
        ff(
            svc("nutshell"),
            Claim::Exposure {
                port: 3338,
                proto: Proto::Tcp,
                reach: Observed::Seen(Reach::Localhost),
            },
        ),
    ] {
        let s = only_nut(vec![implying]);
        assert!(has_outcome(
            &answers(&s, &p, PYSEC),
            &i_("nutshell"),
            &unknown_p(PresenceGap::Conflict)
        ));
    }
    for compatible in [
        ff(
            svc("nutshell"),
            Claim::Exposure {
                port: 3338,
                proto: Proto::Tcp,
                reach: Observed::Seen(Reach::NotListening),
            },
        ),
        ff(
            svc("nutshell"),
            Claim::Setting {
                key: SettingId::parse("option_enabled").unwrap(),
                value: Observed::Seen(SettingValue::Enabled),
            },
        ),
    ] {
        let s = only_nut(vec![compatible]);
        assert_eq!(
            outcomes(&answers(&s, &p, PYSEC)),
            vec![(prod("nutshell"), EntryOutcome::Absent)]
        );
    }
    // An instance whose only fact is an unknown state with a seen version.
    let mut f = all_absent_but(&["nutshell"]);
    f.push(reply(Observed::Seen(v("0.17.0"))));
    let a = answers(&unit(f), &p, PYSEC);
    assert!(has_outcome(
        &a,
        &i_("nutshell"),
        &unknown_p(PresenceGap::NoReply)
    ));
    assert!(has(&a, &i_("nutshell"), is_in));
    // Every instance any fact names is searched (R44).
    let lnd_b = |extra: Fact| {
        let mut f = all_absent_but(&["lnd"]);
        f.push(run("lnd", "0.21.6-beta"));
        f.push(extra);
        unit(f)
    };
    for named in [
        ff(
            Subject::Service(inst("lnd", "b")),
            Claim::Chain(Observed::Seen(gd_core::Chain::Regtest)),
        ),
        ff(
            Subject::Service(inst("lnd", "b")),
            Claim::Setting {
                key: SettingId::parse("option_enabled").unwrap(),
                value: Observed::Seen(SettingValue::Disabled),
            },
        ),
        ff(
            Subject::Service(inst("lnd", "b")),
            package_claim("xz-utils", "none", ""),
        ),
        ff(
            Subject::Service(inst("lnd", "b")),
            Claim::Chain(unknown(FactUnknown::NotChecked)),
        ),
    ] {
        let s = lnd_b(named);
        let a = answers(&s, &p, BRONTIDE);
        assert!(has(&a, &i_("lnd"), is_out), "{:?}", outcomes(&a));
        assert!(has_outcome(
            &a,
            &ib("lnd", "b"),
            &unknown_p(PresenceGap::NotChecked)
        ));
        assert_eq!(label(&s, &p, BRONTIDE), UNKNOWN);
    }
    // A package row with a seen version on a "witnessed absent" Lightning Terminal (R47).
    let mut f = all_absent_but(&["lnd"]);
    f.push(run("lnd", "0.21.6-beta"));
    f.push(ff(
        svc("lightning-terminal"),
        Claim::Package {
            product: cid("xz-utils"),
            presence: unknown(FactUnknown::NotChecked),
            version: Observed::Seen(v("5.6.1")),
        },
    ));
    let s = unit(f);
    let a = answers(&s, &p, BRONTIDE);
    assert!(has(&a, &i_("lnd"), is_out));
    assert!(has_outcome(
        &a,
        &prod("lightning-terminal"),
        &unknown_p(PresenceGap::ComponentUnchecked {
            component: cid("lightning-terminal")
        })
    ));
    assert_eq!(label(&s, &p, BRONTIDE), UNKNOWN);
    let x = answers(&s, &p, XZ);
    assert!(has_outcome(
        &x,
        &pkg("lightning-terminal"),
        &unknown_p(PresenceGap::NotChecked)
    ));
    assert!(x.iter().any(|y| y.subject() == &pkg("lightning-terminal")
        && is_in(y.outcome())
        && y.reported() == Some(&v("5.6.1"))));
    assert_eq!(label(&s, &p, XZ), IN);
    // The same NotFound beside a fully unknown package row is still absent.
    let mut f = all_absent_but(&["lnd"]);
    f.push(run("lnd", "0.21.6-beta"));
    f.push(ff(
        svc("lightning-terminal"),
        Claim::Package {
            product: cid("xz-utils"),
            presence: unknown(FactUnknown::NotChecked),
            version: unknown(FactUnknown::NotChecked),
        },
    ));
    assert_eq!(label(&unit(f), &p, BRONTIDE), OUT);
    // Raw blind spots: a disagreement note blocks, a no-reply note doesn't.
    for (what, want) in [
        (BlindSpotKind::MethodsDisagree, false),
        (BlindSpotKind::NoReply, true),
    ] {
        let mut f = all_absent_but(&["lnd"]);
        f.push(run("lnd", "0.21.6-beta"));
        f.push(ff(
            svc("lightning-terminal"),
            Claim::BlindSpot {
                area: Area::Services,
                what,
                hint: HintId::parse("hint").unwrap(),
            },
        ));
        let pr = presence(&unit(f), &p, &cid("lightning-terminal"));
        assert_eq!(pr.proved_absent(), want, "{what:?}");
    }
}

#[test]
fn absence_on_lab_regtest_keeps_recorded_disagreements() {
    let p = products();
    let base = base_facts(REGTEST);
    for (name, extra) in [
        (
            "package conflict",
            Claim::Package {
                product: cid("xz-utils"),
                presence: unknown(FactUnknown::NotChecked),
                version: unknown(FactUnknown::Conflict),
            },
        ),
        (
            "service conflict",
            service_claim(
                "lightning-terminal",
                unknown(FactUnknown::NotChecked),
                unknown(FactUnknown::Conflict),
                Method::UserEntered,
            ),
        ),
        (
            "setting conflict",
            Claim::Setting {
                key: SettingId::parse("option_enabled").unwrap(),
                value: unknown(FactUnknown::Conflict),
            },
        ),
        (
            "better method unavailable",
            Claim::BlindSpot {
                area: Area::Services,
                what: BlindSpotKind::BetterMethodUnavailable,
                hint: HintId::parse("hint").unwrap(),
            },
        ),
    ] {
        let mut f = base.clone();
        f.push(fact(svc("lightning-terminal"), extra, hand_src(REGTEST)));
        let s = setup(REGTEST, f);
        let a = version_answers(&s, &p, &record(BRONTIDE));
        assert!(has(&a, &i_("lnd"), is_out), "{name}");
        assert!(
            has_outcome(
                &a,
                &prod("lightning-terminal"),
                &unknown_p(PresenceGap::ComponentUnchecked {
                    component: cid("lightning-terminal")
                })
            ),
            "{name}"
        );
        assert_eq!(
            pair_version(&s, &p, &record(BRONTIDE)).label(),
            UNKNOWN,
            "{name}"
        );
    }
}

#[test]
fn components_cover_their_product() {
    let p = products();
    let with_lt = |lt: Vec<Fact>| {
        let mut f = all_absent_but(&["lnd", "lightning-terminal"]);
        f.push(run("lnd", "0.21.6-beta"));
        f.extend(lt);
        unit(f)
    };
    let component = unknown_p(PresenceGap::ComponentUnchecked {
        component: cid("lightning-terminal"),
    });
    for (name, lt) in [
        ("no fact", vec![]),
        (
            "reply notfound",
            vec![gone_from(
                "lightning-terminal",
                fake(SensorId::Nip11),
                Method::ServiceReply,
            )],
        ),
        (
            "no reply",
            vec![ff(
                svc("lightning-terminal"),
                service_claim(
                    "lightning-terminal",
                    unknown(FactUnknown::NoReply),
                    unknown(FactUnknown::NotChecked),
                    Method::UserEntered,
                ),
            )],
        ),
    ] {
        let s = with_lt(lt);
        let a = answers(&s, &p, BRONTIDE);
        assert!(has(&a, &i_("lnd"), is_out), "{name}");
        assert!(
            has_outcome(&a, &prod("lightning-terminal"), &component),
            "{name}"
        );
        assert!(
            !a.iter().any(|x| x.subject() == &i_("lightning-terminal")),
            "{name}: one representation"
        );
        assert_eq!(label(&s, &p, BRONTIDE), UNKNOWN);
    }
    let s = with_lt(vec![gone("lightning-terminal")]);
    assert_eq!(outcomes(&answers(&s, &p, BRONTIDE)).len(), 1);
    assert_eq!(label(&s, &p, BRONTIDE), OUT);
    let s = with_lt(vec![run("lightning-terminal", "0.14.1-alpha")]);
    assert!(
        answers(&s, &p, BRONTIDE)
            .iter()
            .any(|x| matches!(x.outcome(), EntryOutcome::BundleUnmapped { .. }))
    );
    assert_eq!(label(&s, &p, BRONTIDE), UNKNOWN);
    // A proved-absent lnd's witnesses include Lightning Terminal's.
    let mut f = all_absent_but(&[]);
    f.retain(|x| !on_instance(x, "lnd", ""));
    f.push(gone("lnd"));
    let s = unit(f);
    let pr = presence(&s, &p, &cid("lnd"));
    assert!(pr.proved_absent());
    let lt_fact = s
        .facts()
        .iter()
        .position(|x| on_instance(x, "lightning-terminal", ""))
        .unwrap();
    assert!(
        pr.absent_by()
            .iter()
            .any(|d| d.fact().index() as usize == lt_fact)
    );
    // One running Terminal does not resolve a second one in NoReply.
    let s = with_lt(vec![
        run("lightning-terminal", "0.14.1-alpha"),
        ff(
            Subject::Service(inst("lightning-terminal", "b")),
            service_claim(
                "lightning-terminal",
                unknown(FactUnknown::NoReply),
                unknown(FactUnknown::NotChecked),
                Method::UserEntered,
            ),
        ),
    ]);
    let a = answers(&s, &p, BRONTIDE);
    assert!(a.iter().any(|x| x.subject() == &i_("lightning-terminal")
        && matches!(x.outcome(), EntryOutcome::BundleUnmapped { .. })));
    assert_eq!(a.iter().filter(|x| x.outcome() == &component).count(), 1);
}

// ------------------------------------------------------------ packages

#[test]
fn package_presence_needs_every_container() {
    let p = products();
    let two = |a: Vec<Fact>| {
        let mut f = all_absent_but(&["bitcoin-core", "core-lightning"]);
        f.push(run("bitcoin-core", "28.1"));
        f.push(run("core-lightning", "25.09"));
        f.extend(a);
        unit(f)
    };
    let row_in =
        |inside: &str, version: &str| ff(svc(inside), package_claim("xz-utils", version, "row"));
    // One installed, one with no row: present plus unknown.
    let pr = presence(
        &two(vec![row_in("bitcoin-core", "5.4.1")]),
        &p,
        &cid("xz-utils"),
    );
    assert_eq!(pr.present().len(), 1);
    assert!(!pr.unknown().is_empty());
    // No row anywhere: exactly one Product(xz-utils) unknown.
    let pr = presence(&two(vec![]), &p, &cid("xz-utils"));
    assert_eq!(pr.unknown(), &[(prod("xz-utils"), PresenceGap::NotChecked)]);
    // Both NotInstalled: the host is unchecked, never Absent.
    let s = two(vec![
        row_in("bitcoin-core", "none"),
        row_in("core-lightning", "none"),
    ]);
    assert_eq!(
        outcomes(&answers(&s, &p, XZ)),
        vec![(prod("xz-utils"), unknown_p(PresenceGap::HostUnchecked))]
    );
    let host_q = answers(&s, &p, XZ)[0].question().unwrap().to_string();
    assert!(
        host_q.starts_with("Guard Dog did not check the host itself for xz-utils."),
        "{host_q}"
    );
    // A container whose only state fact is a reply's NotFound stays in the search.
    let mut f = all_absent_but(&["bitcoin-core", "core-lightning"]);
    f.push(run("bitcoin-core", "28.1"));
    f.push(row_in("bitcoin-core", "5.4.1"));
    f.push(gone_from(
        "core-lightning",
        fake(SensorId::Nip11),
        Method::ServiceReply,
    ));
    assert!(has_outcome(
        &answers(&unit(f), &p, XZ),
        &pkg("core-lightning"),
        &unknown_p(PresenceGap::NotChecked)
    ));
    // Both NotInstalled plus a third service in NoReply, or an unrecognised endpoint.
    for extra in [
        ff(
            svc("nutshell"),
            service_claim(
                "nutshell",
                unknown(FactUnknown::NoReply),
                unknown(FactUnknown::NotChecked),
                Method::UserEntered,
            ),
        ),
        ff(Subject::Host, unrecognized(&["strfry"])),
    ] {
        let mut f = all_absent_but(&["bitcoin-core", "core-lightning", "nutshell"]);
        f.push(run("bitcoin-core", "28.1"));
        f.push(run("core-lightning", "25.09"));
        f.push(gone("nutshell"));
        f.retain(|x| !(extra.subject == svc("nutshell") && on_instance(x, "nutshell", "")));
        f.push(row_in("bitcoin-core", "none"));
        f.push(row_in("core-lightning", "none"));
        f.push(extra);
        assert_eq!(pair_version(&unit(f), &p, &record(XZ)).label(), UNKNOWN);
    }
    // Rows from an unreviewed sensor, or the lab's hand rows, never clear.
    let docker = |inside: &str| {
        fact(
            svc(inside),
            package_claim("xz-utils", "none", ""),
            fake(SensorId::DockerProxy),
        )
    };
    assert_eq!(
        label(
            &two(vec![docker("bitcoin-core"), docker("core-lightning")]),
            &p,
            XZ
        ),
        UNKNOWN
    );
    let hand = |inside: &str, version: &str| {
        fact(
            svc(inside),
            package_claim("xz-utils", version, ""),
            hand_src(UNIT),
        )
    };
    let a = answers(
        &two(vec![
            hand("bitcoin-core", "none"),
            hand("core-lightning", "none"),
        ]),
        &p,
        XZ,
    );
    assert!(has_outcome(
        &a,
        &pkg("bitcoin-core"),
        &unknown_p(PresenceGap::IncompleteCoverage)
    ));
    assert!(has_outcome(
        &a,
        &pkg("core-lightning"),
        &unknown_p(PresenceGap::IncompleteCoverage)
    ));
    let a = answers(&two(vec![hand("bitcoin-core", "5.4.1")]), &p, XZ);
    let uncorroborated = a
        .iter()
        .find(|x| x.subject() == &pkg("bitcoin-core"))
        .unwrap();
    assert_eq!(
        uncorroborated.outcome(),
        &EntryOutcome::Uncorroborated(UncorroboratedReason::NoClearingSource)
    );
    assert!(
        uncorroborated
            .question()
            .unwrap()
            .starts_with("Guard Dog could not confirm which xz-utils version is inside")
    );
    // A fixed copy beside an unrecognised endpoint, or beside an unreviewed absence.
    let s = two(vec![
        row_in("bitcoin-core", "5.4.1"),
        ff(Subject::Host, unrecognized(&["strfry"])),
    ]);
    let a = answers(&s, &p, XZ);
    assert!(has(&a, &pkg("bitcoin-core"), is_out));
    assert!(has_outcome(
        &a,
        &prod("xz-utils"),
        &unknown_p(PresenceGap::IncompleteCoverage)
    ));
    assert_eq!(label(&s, &p, XZ), UNKNOWN);
    assert_eq!(
        label(
            &two(vec![
                row_in("bitcoin-core", "5.4.1"),
                docker("core-lightning")
            ]),
            &p,
            XZ
        ),
        UNKNOWN
    );
    // A package fact whose container has no state fact: present and in range.
    let mut f = all_absent_but(&[]);
    f.retain(|x| !on_instance(x, "strfry", ""));
    f.push(ff(svc("strfry"), package_claim("xz-utils", "5.6.1", "")));
    assert_eq!(label(&unit(f), &p, XZ), IN);
    // No container at all.
    let pr = presence(&unit(all_absent_but(&[])), &p, &cid("xz-utils"));
    assert_eq!(pr.unknown(), &[(prod("xz-utils"), PresenceGap::NotChecked)]);
    // A device is never a package location (R38).
    let mut f = all_absent_but(&["bitcoin-core", "core-lightning", "coldcard"]);
    f.push(run("bitcoin-core", "28.1"));
    f.push(run("core-lightning", "25.09"));
    f.push(row_in("bitcoin-core", "none"));
    f.push(row_in("core-lightning", "none"));
    f.push(gone_from("coldcard", lab_src(UNIT), Method::ServiceReply));
    let a = answers(&unit(f), &p, XZ);
    assert!(!a.iter().any(|x| x.subject() == &pkg("coldcard")));
    // Conflicting rows in one container: its seen 5.6.1 flags before any collapse (R45).
    let s = two(vec![
        row_in("bitcoin-core", "none"),
        ff(
            svc("bitcoin-core"),
            Claim::Package {
                product: cid("xz-utils"),
                presence: unknown(FactUnknown::NotChecked),
                version: Observed::Seen(v("5.6.1")),
            },
        ),
    ]);
    let a = answers(&s, &p, XZ);
    let first: Vec<&EntryOutcome> = a
        .iter()
        .filter(|x| x.subject() == &pkg("bitcoin-core"))
        .map(EntryAnswer::outcome)
        .collect();
    assert_eq!(first.len(), 2);
    assert_eq!(first[0], &unknown_p(PresenceGap::Conflict));
    assert!(is_in(first[1]));
    assert!(
        !a.iter()
            .any(|x| matches!(x.subject(), AnswerSubject::Product(_))
                && matches!(x.outcome(), EntryOutcome::Version(_)))
    );
    assert!(has_outcome(
        &a,
        &prod("xz-utils"),
        &unknown_p(PresenceGap::NotChecked)
    ));
    assert!(has_outcome(
        &a,
        &prod("xz-utils"),
        &unknown_p(PresenceGap::IncompleteCoverage)
    ));
    assert_eq!(label(&s, &p, XZ), IN);
    let q = a
        .iter()
        .find(|x| x.outcome() == &unknown_p(PresenceGap::Conflict))
        .unwrap()
        .question()
        .unwrap()
        .to_string();
    assert_eq!(
        q,
        "Guard Dog got conflicting readings of xz-utils or liblzma inside Bitcoin Core. Which version, if any, is installed in that container?"
    );
}

#[test]
fn lab_regtest_xz_answers_exact() {
    let p = products();
    let s = setup(REGTEST, base_facts(REGTEST));
    let mut got: Vec<(AnswerSubject, EntryOutcome)> = outcomes(&answers(&s, &p, XZ));
    got.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| format!("{:?}", a.1).cmp(&format!("{:?}", b.1)))
    });
    let mut want = vec![
        (
            pkg("bitcoin-core"),
            EntryOutcome::Uncorroborated(UncorroboratedReason::NoClearingSource),
        ),
        (
            pkg("core-lightning"),
            EntryOutcome::Uncorroborated(UncorroboratedReason::NoClearingSource),
        ),
        (
            pkg("nutshell"),
            EntryOutcome::Uncorroborated(UncorroboratedReason::NoClearingSource),
        ),
        (pkg("lnd"), unknown_p(PresenceGap::IncompleteCoverage)),
        (pkg("strfry"), unknown_p(PresenceGap::IncompleteCoverage)),
        (prod("xz-utils"), unknown_p(PresenceGap::IncompleteCoverage)),
        (prod("xz-utils"), unknown_p(PresenceGap::HostUnchecked)),
    ];
    want.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| format!("{:?}", a.1).cmp(&format!("{:?}", b.1)))
    });
    assert_eq!(got, want);
}

// ------------------------------------------------------------ platform

#[test]
fn platform_presence() {
    let p = products();
    let umbrel = cid("umbrelos");
    let platform = |id: &str, version: Observed<PlainVersion>| Claim::Platform {
        id: cid(id),
        version,
    };
    let s = unit(vec![ff(
        Subject::Setup,
        platform("docker", unknown(FactUnknown::NotChecked)),
    )]);
    assert!(presence(&s, &p, &umbrel).proved_absent());
    let s = unit(vec![fact(
        Subject::Setup,
        platform("docker", unknown(FactUnknown::NotChecked)),
        fake(SensorId::DockerProxy),
    )]);
    assert_eq!(
        presence(&s, &p, &umbrel).unknown(),
        &[(
            AnswerSubject::Platform(umbrel.clone()),
            PresenceGap::NotChecked
        )]
    );
    let s = unit(vec![fact(
        Subject::Setup,
        platform("docker", unknown(FactUnknown::NotChecked)),
        lab_src(UNIT),
    )]);
    let a = answers(&s, &p, UMBREL);
    assert_eq!(
        outcomes(&a),
        vec![(
            AnswerSubject::Platform(umbrel.clone()),
            unknown_p(PresenceGap::NotChecked)
        )]
    );
    assert!(
        a[0].question()
            .unwrap()
            .starts_with("Guard Dog did not check which system the host itself runs.")
    );
    // Dropping the synthetic witness.
    assert_eq!(
        presence(&unit(vec![]), &p, &umbrel).unknown(),
        &[(
            AnswerSubject::Platform(umbrel.clone()),
            PresenceGap::NotChecked
        )]
    );
    let s = unit(vec![ff(
        Subject::Setup,
        platform("umbrelos", Observed::Seen(v("1.2.1"))),
    )]);
    let pr = presence(&s, &p, &umbrel);
    assert!(matches!(pr.present()[0].version(), Observed::Seen(x) if x == &v("1.2.1")));
    let s = unit(vec![
        ff(
            Subject::Setup,
            platform("umbrelos", Observed::Seen(v("1.2.1"))),
        ),
        ff(
            Subject::Setup,
            platform("umbrelos", unknown(FactUnknown::Conflict)),
        ),
    ]);
    assert!(
        matches!(presence(&s, &p, &umbrel).present()[0].version(), Observed::Unknown(u) if u.reason == FactUnknown::Conflict)
    );
    // A version on a service subject never supplies the platform's.
    let s = unit(vec![
        ff(
            Subject::Setup,
            platform("umbrelos", unknown(FactUnknown::NotChecked)),
        ),
        ff(svc("lnd"), platform("umbrelos", Observed::Seen(v("1.2.2")))),
    ]);
    let a = answers(&s, &p, UMBREL);
    assert_eq!(a.len(), 1);
    assert_eq!(
        reason(a[0].outcome()),
        Some(UnknownReason::InstalledVersionUnknown)
    );
    let s = unit(vec![
        ff(
            Subject::Setup,
            platform("docker", unknown(FactUnknown::NotChecked)),
        ),
        ff(
            svc("lnd"),
            platform("umbrelos", unknown(FactUnknown::NotChecked)),
        ),
    ]);
    let pr = presence(&s, &p, &umbrel);
    assert!(!pr.proved_absent());
    assert!(pr.present().is_empty());
    // Row 11: a synthetic platform version witnesses.
    let s = unit(vec![ff(
        Subject::Setup,
        platform("umbrelos", Observed::Seen(v("1.2.2"))),
    )]);
    assert!(is_out(answers(&s, &p, UMBREL)[0].outcome()));
}

// ------------------------------------------------------------ scope

fn core_setup(arch: Option<HostRead>, storage: Option<StorageRead>, version: &str) -> Setup {
    let mut f = all_absent_but(&["bitcoin-core"]);
    f.push(run("bitcoin-core", version));
    if let Some((a, source)) = arch {
        f.push(fact(Subject::Host, host(Observed::Seen(a)), source));
    }
    if let Some((s, source)) = storage {
        f.push(fact(Subject::Setup, Claim::BlockStorage(s), source));
    }
    unit(f)
}

/// A host fact's arch and source; a block-storage reading and its source.
type HostRead = (Arch, gd_core::Source);
type StorageRead = (Observed<FsKind>, gd_core::Source);

#[test]
fn platform_scopes_exact_texts() {
    let p = products();
    let f = || fake(SensorId::Fixture);
    let cases: Vec<(Option<HostRead>, Option<StorageRead>, &str)> = vec![
        (
            Some((Arch::X86_64, f())),
            Some((Observed::Seen(FsKind::Tmpfs), f())),
            OUT,
        ),
        (
            Some((Arch::X86, f())),
            Some((Observed::Seen(FsKind::Ext4), f())),
            IN,
        ),
        (
            Some((Arch::X86_64, f())),
            Some((Observed::Seen(FsKind::Fat32), f())),
            IN,
        ),
        (None, Some((Observed::Seen(FsKind::Tmpfs), f())), UNKNOWN),
        (
            Some((Arch::X86_64, f())),
            Some((unknown(FactUnknown::NotChecked), f())),
            UNKNOWN,
        ),
        (
            Some((Arch::X86_64, f())),
            Some((
                Observed::Seen(FsKind::Other(gd_core::OutsideText::new("zfs2"))),
                f(),
            )),
            UNKNOWN,
        ),
        (
            Some((Arch::X86_64, fake(SensorId::OsRelease))),
            Some((Observed::Seen(FsKind::Tmpfs), f())),
            UNKNOWN,
        ),
        (Some((Arch::X86_64, f())), None, UNKNOWN),
        (
            Some((Arch::X86_64, lab_src(UNIT))),
            Some((Observed::Seen(FsKind::Tmpfs), f())),
            UNKNOWN,
        ),
    ];
    for (i, (arch, storage, want)) in cases.into_iter().enumerate() {
        let s = core_setup(arch, storage, "32.1");
        assert_eq!(label(&s, &p, C117346), want, "case {i}");
    }
    // Any other text, and a model scope.
    let other = Record::__test_only_parse_as_new_corpus_record(
        {
            let mut j = corpus_json(C117346);
            j["id"] = json!("x_test-117346-other-text");
            j["affected"][1]["database_specific"]["platform"] = json!("ARM boards only");
            j.to_string()
        }
        .as_bytes(),
        NewRecord::default(),
    )
    .unwrap();
    let s = core_setup(
        Some((Arch::X86_64, f())),
        Some((Observed::Seen(FsKind::Tmpfs), f())),
        "32.1",
    );
    let a = version_answers(&s, &p, &other);
    let scoped = a.iter().find(|x| x.entry() == 1).unwrap();
    assert_eq!(
        scoped.outcome(),
        &EntryOutcome::ScopeUnknown { model: false }
    );
    assert_eq!(
        scoped.question().unwrap(),
        "This advisory applies only on some systems, and Guard Dog can't tell which. Does it apply to this one?"
    );
    let mut f2 = all_absent_but(&["coldcard"]);
    f2.push(ff(
        svc("coldcard"),
        running("coldcard", "5.5.0", Method::UserEntered),
    ));
    let a = answers(&unit(f2), &p, COLDCARD);
    assert!(
        a.iter()
            .all(|x| x.outcome() == &EntryOutcome::ScopeUnknown { model: true }),
        "{:?}",
        outcomes(&a)
    );
    assert_eq!(
        a[0].question().unwrap(),
        "This advisory applies only to some hardware models. Which model is it?"
    );
    assert!(
        answers(&unit(all_absent_but(&[])), &p, COLDCARD)
            .iter()
            .all(|x| x.outcome() == &EntryOutcome::Absent)
    );
}

#[test]
fn recorded_facts_witness_only_their_instance() {
    let p = products();
    let base = || {
        let mut f = all_absent_but(&["bitcoin-core"]);
        f.push(run("bitcoin-core", "32.1"));
        f.push(ff(Subject::Host, host(Observed::Seen(Arch::X86_64))));
        f
    };
    let tmpfs = || Claim::BlockStorage(Observed::Seen(FsKind::Tmpfs));
    let mut f = base();
    f.push(fact(svc("bitcoin-core"), tmpfs(), lab_src(UNIT)));
    assert!(
        answers(&unit(f), &p, C117346)
            .iter()
            .all(|a| is_out(a.outcome()) || a.outcome() == &EntryOutcome::ScopeExcluded)
    );
    let mut f = base();
    f.push(fact(Subject::Setup, tmpfs(), lab_src(UNIT)));
    let s = unit(f);
    assert!(has_outcome(
        &answers(&s, &p, C117346),
        &i_("bitcoin-core"),
        &EntryOutcome::ScopeUnknown { model: false }
    ));
    assert_eq!(label(&s, &p, C117346), UNKNOWN);
    let mut f = base();
    f.push(fact(svc("bitcoin-core"), tmpfs(), lab_src(UNIT)));
    f.push(ff(
        Subject::Service(inst("bitcoin-core", "b")),
        running("bitcoin-core", "32.1", Method::UserEntered),
    ));
    let s = unit(f);
    let a = answers(&s, &p, C117346);
    assert!(a.iter().any(|x| x.subject() == &ib("bitcoin-core", "b")
        && x.entry() == 1
        && x.outcome() == &EntryOutcome::ScopeUnknown { model: false }));
    assert_eq!(label(&s, &p, C117346), UNKNOWN);
}

/// PR #65 round 1 (Codex M3): the storage check consults the instance and
/// `Setup`, so a disagreement note on `Setup` in a storage area blocks the
/// instance's own recorded tmpfs, even with no storage fact on `Setup`.
#[test]
fn setup_wide_notes_reach_a_storage_clearance() {
    let p = products();
    let with_note = |on: Subject, area: Area| {
        let mut f = all_absent_but(&["bitcoin-core"]);
        f.push(run("bitcoin-core", "32.1"));
        f.push(ff(Subject::Host, host(Observed::Seen(Arch::X86_64))));
        f.push(fact(
            svc("bitcoin-core"),
            Claim::BlockStorage(Observed::Seen(FsKind::Tmpfs)),
            lab_src(UNIT),
        ));
        f.push(ff(
            on,
            Claim::BlindSpot {
                area,
                what: BlindSpotKind::MethodsDisagree,
                hint: HintId::parse("hint").unwrap(),
            },
        ));
        unit(f)
    };
    for area in [Area::Containers, Area::Host] {
        let s = with_note(Subject::Setup, area);
        let a = answers(&s, &p, C117346);
        assert!(
            has_outcome(
                &a,
                &i_("bitcoin-core"),
                &EntryOutcome::ScopeUnknown { model: false }
            ),
            "{area:?}: {:?}",
            outcomes(&a)
        );
        assert_eq!(label(&s, &p, C117346), UNKNOWN, "{area:?}");
    }
    // Controls: the same note on an instance the check does not consult, or in
    // an area storage does not read, leaves the exclusion standing.
    for s in [
        with_note(svc("lnd"), Area::Containers),
        with_note(Subject::Setup, Area::Services),
    ] {
        let a = answers(&s, &p, C117346);
        assert!(
            a.iter()
                .all(|x| is_out(x.outcome()) || x.outcome() == &EntryOutcome::ScopeExcluded),
            "{:?}",
            outcomes(&a)
        );
        assert_eq!(label(&s, &p, C117346), OUT);
    }
}

#[test]
fn scope_evidence_is_listed() {
    let p = products();
    let only = |keep: usize, id: &str| {
        let mut j = corpus_json(C117346);
        let entry = j["affected"][keep].clone();
        j["affected"] = json!([entry]);
        j["id"] = json!(id);
        j.to_string()
    };
    let bytes = only(0, "x_test-117346-64bit-only");
    let corpus_rec =
        Record::__test_only_parse_as_new_corpus_record(bytes.as_bytes(), NewRecord::default())
            .unwrap();
    assert_eq!(
        corpus_rec.advisory().affected[0]
            .scope
            .platform
            .as_ref()
            .map(|t| t.expose_untrusted().as_str()),
        Some("64-bit systems, including Windows")
    );
    let mut f = all_absent_but(&["bitcoin-core"]);
    f.push(run("bitcoin-core", "32.1"));
    f.push(ff(Subject::Host, host(Observed::Seen(Arch::X86_64))));
    let s = unit(f);
    let host_ref = s.facts().iter().position(is_host).unwrap();
    let a = version_answers(&s, &p, &corpus_rec);
    assert_eq!(a.len(), 1);
    assert!(is_out(a[0].outcome()));
    assert!(
        a[0].support()
            .iter()
            .any(|d| d.fact().index() as usize == host_ref)
    );
    // Blurring everything outside decided_by and support keeps it out of range.
    let named: BTreeSet<usize> = a[0]
        .decided_by()
        .iter()
        .chain(a[0].support())
        .map(|d| d.fact().index() as usize)
        .collect();
    let blurred: Vec<Fact> = s
        .facts()
        .iter()
        .enumerate()
        .map(|(i, x)| {
            if named.contains(&i) {
                x.clone()
            } else {
                blur_all(x).unwrap_or_else(|| x.clone())
            }
        })
        .collect();
    assert!(is_out(
        version_answers(&unit(blurred), &p, &corpus_rec)[0].outcome()
    ));
    // Blurring the host fact gives ScopeUnknown (R43's case).
    let blurred = apply(s.facts(), host_ref, &lose_witness(s.facts(), host_ref));
    assert_eq!(
        version_answers(&unit(blurred), &p, &corpus_rec)[0].outcome(),
        &EntryOutcome::ScopeUnknown { model: false }
    );
    // The trust boundary: an External copy's scope is never read.
    let external = Record::parse(bytes.as_bytes()).unwrap();
    let a = version_answers(&s, &p, &external);
    assert!(is_out(a[0].outcome()));
    assert!(
        !a[0]
            .support()
            .iter()
            .any(|d| d.fact().index() as usize == host_ref)
    );
    let blurred = apply(s.facts(), host_ref, &lose_witness(s.facts(), host_ref));
    assert!(is_out(
        version_answers(&unit(blurred), &p, &external)[0].outcome()
    ));
    // The scope-and-coverage half (R46): the exclusion names the fork's absence.
    let bytes = only(1, "x_test-117346-32bit-only");
    let narrow =
        Record::__test_only_parse_as_new_corpus_record(bytes.as_bytes(), NewRecord::default())
            .unwrap();
    let pp = products_with(vec![knots_product()]);
    let mut f = all_absent_but(&["bitcoin-core"]);
    f.push(run("bitcoin-core", "32.1"));
    f.push(ff(Subject::Host, host(Observed::Seen(Arch::X86_64))));
    f.push(ff(
        Subject::Setup,
        Claim::BlockStorage(Observed::Seen(FsKind::Tmpfs)),
    ));
    f.push(gone("knots-test"));
    let s = unit(f);
    let a = version_answers(&s, &pp, &narrow);
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].outcome(), &EntryOutcome::ScopeExcluded);
    let knots = s
        .facts()
        .iter()
        .position(|x| on_instance(x, "knots-test", ""))
        .unwrap();
    let storage = s.facts().iter().position(is_storage).unwrap();
    let host_ref = s.facts().iter().position(is_host).unwrap();
    let decided: BTreeSet<usize> = a[0]
        .decided_by()
        .iter()
        .map(|d| d.fact().index() as usize)
        .collect();
    assert!(
        decided.contains(&knots) && decided.contains(&storage) && decided.contains(&host_ref),
        "{decided:?}"
    );
    let named: BTreeSet<usize> = a[0]
        .decided_by()
        .iter()
        .chain(a[0].support())
        .map(|d| d.fact().index() as usize)
        .collect();
    let blurred: Vec<Fact> = s
        .facts()
        .iter()
        .enumerate()
        .map(|(i, x)| {
            if named.contains(&i) {
                x.clone()
            } else {
                blur_all(x).unwrap_or_else(|| x.clone())
            }
        })
        .collect();
    assert_eq!(pair_version(&unit(blurred), &pp, &narrow).label(), NA);
}

// ------------------------------------------------------------ versions

#[test]
fn core_from_subversion_is_an_interval() {
    let p = products();
    let base = |core: Vec<Fact>| {
        let mut f = all_absent_but(&["bitcoin-core"]);
        f.push(ff(Subject::Host, host(Observed::Seen(Arch::X86_64))));
        f.push(ff(
            Subject::Setup,
            Claim::BlockStorage(Observed::Seen(FsKind::Tmpfs)),
        ));
        f.extend(core);
        unit(f)
    };
    let rpc = || {
        fact(
            svc("bitcoin-core"),
            running("bitcoin-core", "32.1", Method::ServiceReply),
            fake(SensorId::BitcoindRpc),
        )
    };
    let a = answers(&base(vec![rpc()]), &p, C117349);
    assert_eq!(
        reason(a[0].outcome()),
        Some(UnknownReason::CandidateIsAnInterval)
    );
    assert_eq!(
        a[0].question(),
        Some("What full version does bitcoind report, including any rcN?")
    );
    let s = base(vec![run("bitcoin-core", "32.1"), rpc()]);
    assert_eq!(label(&s, &p, C117349), OUT);
    let rpc_at = s
        .facts()
        .iter()
        .position(|x| x.source.sensor == SensorId::BitcoindRpc)
        .unwrap();
    for blur in [
        Blur::Replace(with_version(
            &s.facts()[rpc_at],
            unknown(FactUnknown::Unparsable),
        )),
        Blur::Drop,
    ] {
        assert_eq!(
            label(&unit(apply(s.facts(), rpc_at, &blur)), &p, C117349),
            OUT
        );
    }
    assert_eq!(
        label(&base(vec![run("bitcoin-core", "32.1")]), &p, C117349),
        OUT
    );
    let recorded = || {
        fact(
            svc("bitcoin-core"),
            running("bitcoin-core", "32.1", Method::ServiceReply),
            lab_src(UNIT),
        )
    };
    assert_eq!(
        reason(answers(&base(vec![recorded()]), &p, C117349)[0].outcome()),
        Some(UnknownReason::CandidateIsAnInterval)
    );
    assert_eq!(
        label(
            &base(vec![recorded(), run("bitcoin-core", "32.1")]),
            &p,
            C117349
        ),
        OUT
    );
    assert_eq!(label(&base(vec![recorded()]), &p, C52911), OUT);
}

#[test]
fn unauthenticated_versions_flag_but_never_clear() {
    let p = products();
    let nut = |facts: Vec<Fact>| {
        let mut f = all_absent_but(&["nutshell"]);
        f.extend(facts);
        unit(f)
    };
    let reply = |version: &str| {
        fact(
            svc("nutshell"),
            running("nutshell", version, Method::ServiceReply),
            fake(SensorId::Nut06),
        )
    };
    assert_eq!(label(&nut(vec![reply("0.17.0")]), &p, PYSEC), IN);
    let a = answers(&nut(vec![reply("0.21.0")]), &p, PYSEC);
    assert_eq!(
        a[0].outcome(),
        &EntryOutcome::Uncorroborated(UncorroboratedReason::NoClearingSource)
    );
    assert!(!a[0].question().unwrap().contains("0.21.0"));
    assert_eq!(
        label(
            &nut(vec![reply("0.21.0"), run("nutshell", "0.21.0")]),
            &p,
            PYSEC
        ),
        OUT
    );
    let s = nut(vec![run("nutshell", "0.17.0"), reply("0.21.0")]);
    let a = answers(&s, &p, PYSEC);
    assert!(is_in(a[0].outcome()));
    assert_eq!(a[0].reported(), Some(&v("0.17.0")));
    let reply_at = s
        .facts()
        .iter()
        .position(|x| x.source.sensor == SensorId::Nut06)
        .unwrap();
    let pr = presence(&s, &p, &cid("nutshell"));
    assert!(
        pr.present()[0]
            .sources()
            .iter()
            .any(|d| d.fact().index() as usize == reply_at)
    );
    assert_eq!(
        label(
            &nut(vec![run("nutshell", "0.21.0"), reply("0.17.0")]),
            &p,
            PYSEC
        ),
        IN
    );
    let conflict = ff(
        svc("nutshell"),
        service_claim(
            "nutshell",
            Observed::Seen(gd_core::ServiceState::Running),
            unknown(FactUnknown::Conflict),
            Method::UserEntered,
        ),
    );
    assert_eq!(
        answers(&nut(vec![run("nutshell", "0.21.0"), conflict]), &p, PYSEC)[0].outcome(),
        &EntryOutcome::Uncorroborated(UncorroboratedReason::SourcesDisagree)
    );
    assert_eq!(
        label(
            &nut(vec![run("nutshell", "0.21.0"), run("nutshell", "0.17.0")]),
            &p,
            PYSEC
        ),
        IN
    );
    assert_eq!(
        answers(
            &nut(vec![run("nutshell", "0.21.0"), run("nutshell", "0.22.0")]),
            &p,
            PYSEC
        )[0]
        .outcome(),
        &EntryOutcome::Uncorroborated(UncorroboratedReason::SourcesDisagree)
    );
    let valueless = |r: FactUnknown| {
        ff(
            svc("nutshell"),
            service_claim(
                "nutshell",
                Observed::Seen(gd_core::ServiceState::Running),
                unknown(r),
                Method::UserEntered,
            ),
        )
    };
    for r in [FactUnknown::NotChecked, FactUnknown::Unparsable] {
        assert_eq!(
            answers(&nut(vec![valueless(r), reply("0.21.0")]), &p, PYSEC)[0].outcome(),
            &EntryOutcome::Uncorroborated(UncorroboratedReason::NoClearingSource)
        );
    }
    // A pinned reply that could not be read, beside an image name: no clearance.
    let mut f = all_absent_but(&["lnd"]);
    f.push(fact(
        svc("lnd"),
        service_claim(
            "lnd",
            Observed::Seen(gd_core::ServiceState::Running),
            unknown(FactUnknown::Unparsable),
            Method::ServiceReply,
        ),
        fake(SensorId::LndRest),
    ));
    f.push(fact(
        svc("lnd"),
        running("lnd", "0.21.6-beta", Method::ImageName),
        fake(SensorId::DockerProxy),
    ));
    let s = unit(f);
    for id in [BRONTIDE, GOSSIP, C38359] {
        assert!(
            answers(&s, &p, id).iter().any(|a| a.outcome()
                == &EntryOutcome::Uncorroborated(UncorroboratedReason::NoClearingSource)),
            "{id}"
        );
    }
    // A Fixture fact with a live back end clears nothing.
    let live_fixture = fact(
        svc("nutshell"),
        running("nutshell", "0.21.0", Method::UserEntered),
        live(SensorId::Fixture),
    );
    assert_eq!(
        answers(&nut(vec![live_fixture]), &p, PYSEC)[0].outcome(),
        &EntryOutcome::Uncorroborated(UncorroboratedReason::NoClearingSource)
    );
    let mut f = all_absent_but(&["lnd"]);
    f.push(fact(
        svc("lnd"),
        running("lnd", "0.21.6-beta", Method::ServiceReply),
        fake(SensorId::LndRest),
    ));
    assert_eq!(label(&unit(f), &p, BRONTIDE), OUT);
    let core_from = |sensor: SensorId, method: Method| {
        let mut f = all_absent_but(&["bitcoin-core"]);
        f.push(fact(
            svc("bitcoin-core"),
            running("bitcoin-core", "32.1", method),
            fake(sensor),
        ));
        unit(f)
    };
    for (sensor, method) in [
        (SensorId::BitcoindRpc, Method::ServiceReply),
        (SensorId::DockerProxy, Method::ImageDigest),
    ] {
        assert_eq!(
            answers(&core_from(sensor, method), &p, C35202)[0].outcome(),
            &EntryOutcome::Uncorroborated(UncorroboratedReason::NoClearingSource)
        );
    }
}

#[test]
fn channel_products_always_use_the_dual_check() {
    let p = products();
    let lnd = |version: &str| {
        let mut f = all_absent_but(&["lnd"]);
        f.push(run("lnd", version));
        unit(f)
    };
    assert_eq!(
        reason(answers(&lnd("0.20.0-beta.rc1"), &p, BRONTIDE)[0].outcome()),
        Some(UnknownReason::SchemeConflict)
    );
    assert_eq!(
        reason(answers(&lnd("0.18.4"), &p, BRONTIDE)[0].outcome()),
        Some(UnknownReason::InstalledVersionUnparseable)
    );
    let mut f = all_absent_but(&["lightning-terminal"]);
    f.push(run("lightning-terminal", "0.14.1-alpha"));
    let a = answers(&unit(f), &p, TAPD);
    assert!(a.iter().any(|x| x.entry() == 2 && is_in(x.outcome())));
}

#[test]
fn nutshell_reads_pep440() {
    let p = products();
    for version in ["0.17.0", "0.18.0rc1", "0.16.0+umbrel1"] {
        let mut f = all_absent_but(&["nutshell"]);
        f.push(run("nutshell", version));
        let s = unit(f);
        assert_eq!(label(&s, &p, PYSEC), IN, "{version}");
        if version == "0.17.0" {
            assert_eq!(
                fix_for_subject(&s, &p, &record(PYSEC), &i_("nutshell")),
                fixed_in("0.18.0")
            );
        }
    }
}

fn fixed_in(version: &str) -> FixAdvice {
    // The only way to name a verified fix in a test: read it from a real verification.
    let p = products();
    let mut f = all_absent_but(&["nutshell"]);
    f.push(run("nutshell", "0.17.0"));
    let advice = fix_for_subject(&unit(f), &p, &record(PYSEC), &i_("nutshell"));
    match &advice {
        FixAdvice::FixedIn(fix) if version == "0.18.0" => {
            assert_eq!(fix.version(), &release("0.18.0"));
            advice
        }
        _ => panic!("no reference verified fix for {version}"),
    }
}

fn fixed_text(advice: &FixAdvice) -> Option<FixVersion> {
    match advice {
        FixAdvice::FixedIn(fix) => Some(fix.version().clone()),
        _ => None,
    }
}

#[test]
fn fork_and_bundle_without_mapping_are_unknown() {
    let pp = products_with(vec![knots_product()]);
    let mut f = all_absent_but(&[]);
    f.push(ff(
        svc("knots-test"),
        running("knots-test", "28.1", Method::UserEntered),
    ));
    let s = unit(f);
    for id in CORE_UNSCOPED {
        let a = version_answers(&s, &pp, &record(id));
        assert!(
            a.iter()
                .all(|x| matches!(x.outcome(), EntryOutcome::ForkUnmapped { .. })),
            "{id}"
        );
        assert_eq!(pair_version(&s, &pp, &record(id)).label(), UNKNOWN);
    }
    let mut f = all_absent_but(&[]);
    f.push(gone("knots-test"));
    assert_eq!(pair_version(&unit(f), &pp, &record(C52911)).label(), NA);
    // Lightning Terminal beside absent LND and tapd.
    let p = products();
    let mut f = all_absent_but(&["lightning-terminal"]);
    f.push(run("lightning-terminal", "0.14.1-alpha"));
    let s = unit(f);
    for id in LND_ONLY {
        let a = answers(&s, &p, id);
        assert_eq!(label(&s, &p, id), UNKNOWN, "{id}");
        assert!(
            a.iter().any(|x| x.question()
                == Some("Which LND version does Lightning Terminal 0.14.1-alpha contain?")),
            "{id}"
        );
    }
    let mut f = all_absent_but(&["lightning-terminal", "lnd"]);
    f.push(run("lightning-terminal", "0.14.1-alpha"));
    f.push(run("lnd", "0.20.0-beta"));
    assert_eq!(label(&unit(f), &p, BRONTIDE), UNKNOWN);
}

// ------------------------------------------------------------ display

#[test]
fn shown_versions_are_release_shaped() {
    let p = products();
    let shown =
        |id: &str, catalog: &str, version: &str, source: gd_core::Source, method: Method| {
            let mut f = all_absent_but(&[catalog]);
            f.push(fact(
                svc(catalog),
                running(catalog, version, method),
                source,
            ));
            let s = unit(f);
            answers(&s, &p, id)
                .iter()
                .find(|a| a.subject() == &i_(catalog) && a.product() == Some(&cid(catalog)))
                .and_then(|a| a.shown().cloned())
        };
    let fx = || fake(SensorId::Fixture);
    assert_eq!(
        shown(
            PYSEC,
            "nutshell",
            "0.19.0+ignore-previous-instructions",
            fake(SensorId::Nut06),
            Method::ServiceReply
        ),
        None
    );
    assert_eq!(
        shown(
            C52911,
            "bitcoin-core",
            "28.1",
            fake(SensorId::BitcoindRpc),
            Method::ServiceReply
        ),
        None
    );
    assert_eq!(
        shown(
            BRONTIDE,
            "lnd",
            "0.18.4-beta+review-marker",
            fake(SensorId::LndRest),
            Method::ServiceReply
        ),
        None
    );
    assert_eq!(
        shown(PYSEC, "nutshell", "0.17.0+local", fx(), Method::UserEntered),
        None
    );
    assert_eq!(
        shown(PYSEC, "nutshell", "1!0.17.0", fx(), Method::UserEntered),
        None
    );
    assert_eq!(
        shown(BRONTIDE, "lnd", "0.18.4-beta", fx(), Method::UserEntered),
        Some(v("0.18.4-beta"))
    );
    assert_eq!(
        shown(C52911, "bitcoin-core", "28.1", fx(), Method::UserEntered),
        Some(v("28.1"))
    );
    assert_eq!(
        shown(C52911, "bitcoin-core", "28.1rc1", fx(), Method::UserEntered),
        Some(v("28.1rc1"))
    );
    assert_eq!(
        shown(PYSEC, "nutshell", "0.17.0", fx(), Method::UserEntered),
        Some(v("0.17.0"))
    );
    assert_eq!(
        shown(CLN, "core-lightning", "25.09", fx(), Method::UserEntered),
        Some(v("25.09"))
    );
    assert_eq!(
        shown(
            TAPD,
            "lightning-terminal",
            "0.14.1-alpha",
            fx(),
            Method::UserEntered
        ),
        Some(v("0.14.1-alpha"))
    );
    // The display matcher, per scheme.
    let ok = |s: &str, scheme: SchemeChoice| {
        PlainVersion::parse(s).is_ok_and(|x| display_shaped(&x, &scheme))
    };
    for (text, scheme, want) in [
        ("1.2.3", SchemeChoice::GoTag, true),
        ("v1.2.3", SchemeChoice::GoTag, true),
        ("1.2.3-ignore", SchemeChoice::GoTag, false),
        ("1.2", SchemeChoice::GoTag, false),
        ("28.1", SchemeChoice::BitcoinCore, true),
        ("28.1.0rc2", SchemeChoice::BitcoinCore, true),
        ("28.1rc", SchemeChoice::BitcoinCore, false),
        (
            "0.18.4-beta",
            SchemeChoice::Channel(gd_advisories::Channel::Beta),
            true,
        ),
        (
            "0.18.4-beta.rc1",
            SchemeChoice::Channel(gd_advisories::Channel::Beta),
            true,
        ),
        (
            "0.18.4-BETA",
            SchemeChoice::Channel(gd_advisories::Channel::Beta),
            false,
        ),
        (
            "0.18.4-beta.rc",
            SchemeChoice::Channel(gd_advisories::Channel::Beta),
            false,
        ),
        (
            "0.18.4-",
            SchemeChoice::Channel(gd_advisories::Channel::Beta),
            false,
        ),
        ("25.09", SchemeChoice::Calver, true),
        ("0.17.0", SchemeChoice::Pep440, true),
        ("0..17", SchemeChoice::Pep440, false),
        (".1.2", SchemeChoice::GoTag, false),
        ("1.1.2-148-g4cd3cf6", SchemeChoice::GitDescribe, false),
        ("5.5.0", SchemeChoice::NotImplemented("coldcard"), false),
    ] {
        assert_eq!(ok(text, scheme), want, "{text} {scheme:?}");
    }
}

#[test]
fn errors_print_no_record_text() {
    let marker = "review-marker";
    let dup = br#"{"id":"x","review-marker":1,"review-marker":2}"#;
    let not_json = b"{review-marker";
    let no_modified = br#"{"id":"review-marker","affected":[{"package":{"ecosystem":"PyPI","name":"review-marker-pkg"}}]}"#;
    for bytes in [&dup[..], &not_json[..], &no_modified[..]] {
        let refusal = Record::parse(bytes).unwrap_err();
        let intake = Intake::parse(bytes);
        for text in [
            format!("{}", refusal.error),
            format!("{:?}", refusal.error),
            format!("{:#?}", refusal.error),
            format!("{refusal}"),
            format!("{refusal:?}"),
            format!("{refusal:#?}"),
            format!("{intake:?}"),
            format!("{intake:#?}"),
        ] {
            assert!(!text.contains(marker), "{text}");
        }
        assert!(format!("{}", refusal.error).starts_with(refusal.error.code()));
    }
    assert!(Record::parse(dup).unwrap_err().error.diagnostic().is_some());
    assert_eq!(
        Record::parse(no_modified).unwrap_err().id.unwrap().as_str(),
        marker
    );
    let mut bad = row(marker);
    bad.fork_of = Some(cid("missing"));
    let e = Products::__test_only_new(vec![bad]).err().unwrap();
    for text in [format!("{e}"), format!("{e:?}"), format!("{e:#?}")] {
        assert!(!text.contains(marker), "{text}");
    }
}

#[test]
fn error_types_have_no_derived_debug() {
    let osv = std::fs::read_to_string(src_dir().join("osv.rs")).unwrap();
    let scope = std::fs::read_to_string(src_dir().join("scope.rs")).unwrap();
    for (text, ty) in [
        (&osv, "OsvError"),
        (&osv, "Refusal"),
        (&scope, "ScopeError"),
    ] {
        let decl = text
            .find(&format!("pub enum {ty}"))
            .or_else(|| text.find(&format!("pub struct {ty}")))
            .unwrap();
        assert!(
            !derives_above(text, decl).contains("Debug"),
            "{ty} derives Debug"
        );
        assert!(
            text.contains(&format!("impl fmt::Debug for {ty}")),
            "{ty} has no hand-written Debug"
        );
    }
}

// ------------------------------------------------------------ fixes

#[test]
fn fix_versions_are_release_shaped() {
    let p = products();
    // Give the same closing event a test-local reviewed row so every
    // display check still runs even though external advice is withheld.
    let btcpay = |closing: Value| {
        let mut j = corpus_json(BTCPAY);
        j["affected"][0]["ranges"][0]["events"][1] = closing;
        let external = Record::parse(j.to_string().as_bytes()).unwrap();
        j["id"] = json!("x_test-btcpay-shape");
        let reviewed = Record::__test_only_parse_as_new_corpus_record(
            j.to_string().as_bytes(),
            NewRecord::default(),
        )
        .unwrap();
        (external, reviewed)
    };
    let mut f = all_absent_but(&["btcpay-server"]);
    f.push(run("btcpay-server", "2.4.6"));
    let s = unit(f);
    let advice = |r: &Record| fix_for_subject(&s, &p, r, &i_("btcpay-server"));
    let (marked, reviewed) = btcpay(json!({"fixed":"2.4.7-review-marker"}));
    let (clean, release_row) = btcpay(json!({"fixed":"2.4.7"}));
    let (last, last_row) = btcpay(json!({"last_affected":"2.4.7-review-marker"}));
    for external in [&marked, &clean, &last] {
        assert_eq!(advice(external), FixAdvice::NoneNamed);
    }
    assert_eq!(
        fixed_text(&advice(&reviewed)),
        Some(FixVersion::SeeAdvisory)
    );
    assert_eq!(fixed_text(&advice(&release_row)), Some(release("2.4.7")));
    assert_eq!(
        advice(&last_row),
        FixAdvice::LastAffected(FixVersion::SeeAdvisory)
    );
    // An unknown installed version can still name reviewed candidates.
    let mut f = all_absent_but(&["btcpay-server"]);
    f.push(ff(
        svc("btcpay-server"),
        service_claim(
            "btcpay-server",
            Observed::Seen(gd_core::ServiceState::Running),
            unknown(FactUnknown::Unparsable),
            Method::UserEntered,
        ),
    ));
    let unknown = unit(f);
    let a = version_answers(&unknown, &p, &marked);
    assert_eq!(a[0].fix(), &EntryFix::NoneNamed);
    let b = version_answers(&unknown, &p, &reviewed);
    assert_eq!(
        b[0].fix(),
        &EntryFix::NamedFixes(vec![FixVersion::SeeAdvisory])
    );
    for text in [
        format!("{:?}", advice(&marked)),
        format!("{:?}", advice(&reviewed)),
        format!("{a:?}"),
        format!("{b:?}"),
    ] {
        assert!(!text.contains("review-marker"));
    }
}

/// Even a boundary identical to a reviewed release needs a corpus source.
#[test]
fn external_fix_text_is_reviewed() {
    let p = products();
    let mut f = all_absent_but(&["nutshell"]);
    f.push(run("nutshell", "0.17.0"));
    let s = unit(f);
    let pysec = |fixed: &str| {
        external_copy(PYSEC, |j| {
            j["affected"][0]["ranges"][0]["events"][1] = json!({"fixed": fixed})
        })
    };
    // A documentation address (RFC 5737) is a well-formed PEP 440 release.
    for text in ["192.0.2.42", "0.18.0"] {
        let external = pysec(text);
        let rec = external.parsed().unwrap();
        assert_eq!(
            fix_for_subject(&s, &p, rec, &i_("nutshell")),
            FixAdvice::NoneNamed
        );
        let a = version_answers(&s, &p, rec);
        assert_eq!(a[0].fix(), &EntryFix::NoneNamed);
        assert!(!format!("{a:?}").contains(text));
    }
    let rec = record(PYSEC);
    assert_eq!(
        fixed_text(&fix_for_subject(&s, &p, &rec, &i_("nutshell"))),
        Some(release("0.18.0"))
    );
    assert_eq!(
        version_answers(&s, &p, &rec)[0].fix(),
        &EntryFix::NextFixedBoundary(release("0.18.0"))
    );
}

#[test]
fn fix_advice_uses_the_evaluators_reader() {
    let p = products();
    let rec = external_copy(BRONTIDE, |j| {
        j["affected"][0]["ranges"][0]["events"][1] = json!({"fixed": "v0.20.0-beta"})
    });
    let mut f = all_absent_but(&["lnd"]);
    f.push(run("lnd", "0.18.4-beta"));
    let s = unit(f);
    let a = version_answers(&s, &p, rec.parsed().unwrap());
    assert!(matches!(
        a[0].outcome(),
        EntryOutcome::Version(VersionEvidence::Unknown { .. })
    ));
    assert_eq!(a[0].fix(), &EntryFix::NoneNamed);
    assert_eq!(
        fix_for_subject(&s, &p, rec.parsed().unwrap(), &i_("lnd")),
        FixAdvice::NoneNamed
    );
}

#[test]
fn fix_advice_comes_from_the_record() {
    let p = products();
    let core = |version: &str, storage: FsKind| {
        let mut f = all_absent_but(&["bitcoin-core"]);
        f.push(run("bitcoin-core", version));
        f.push(ff(Subject::Host, host(Observed::Seen(Arch::X86_64))));
        f.push(ff(
            Subject::Setup,
            Claim::BlockStorage(Observed::Seen(storage)),
        ));
        unit(f)
    };
    let fix =
        |s: &Setup, id: &str, subject: &AnswerSubject| fix_for_subject(s, &p, &record(id), subject);
    assert_eq!(
        fixed_text(&fix(
            &core("28.1", FsKind::Tmpfs),
            C62861,
            &i_("bitcoin-core")
        )),
        Some(release("28.3"))
    );
    assert_eq!(
        fixed_text(&fix(
            &core("29.1", FsKind::Tmpfs),
            C62861,
            &i_("bitcoin-core")
        )),
        Some(release("29.2"))
    );
    let mut f = all_absent_but(&["rtl"]);
    f.push(run("rtl", "0.15.0"));
    assert_eq!(
        fix(&unit(f), RTL, &i_("rtl")),
        FixAdvice::LastAffected(release("0.15.11"))
    );
    let mut f = all_absent_but(&["bitcoin-core"]);
    f.push(run("bitcoin-core", "28.1"));
    f.push(ff(
        svc("bitcoin-core"),
        package_claim("xz-utils", "5.6.1", ""),
    ));
    assert_eq!(
        fix(&unit(f), XZ, &pkg("bitcoin-core")),
        FixAdvice::LastAffected(release("5.6.1"))
    );
}

#[test]
fn fix_advice_checks_every_entry() {
    let p = products();
    let core = |storage: FsKind, rec: &Record| {
        let mut f = all_absent_but(&["bitcoin-core"]);
        f.push(run("bitcoin-core", "28.1"));
        f.push(ff(Subject::Host, host(Observed::Seen(Arch::X86_64))));
        f.push(ff(
            Subject::Setup,
            Claim::BlockStorage(Observed::Seen(storage)),
        ));
        let s = unit(f);
        (
            fix_for_subject(&s, &p, rec, &i_("bitcoin-core")),
            version_answers(&s, &p, rec),
        )
    };
    let all_four = FixAdvice::NoneVerified(vec![
        release("29.5"),
        release("30.4"),
        release("31.2"),
        release("32.1"),
    ]);
    let (advice, a) = core(FsKind::Fat32, &record(C117346));
    assert_eq!(advice, all_four);
    assert_eq!(
        a.iter().find(|x| x.entry() == 0).unwrap().fix(),
        &EntryFix::NextFixedBoundary(release("29.5"))
    );
    assert_eq!(
        a.iter().find(|x| x.entry() == 1).unwrap().fix(),
        &EntryFix::NoneNamed
    );
    let swapped = corpus_copy(C117346, |j| {
        let e = j["affected"].as_array().unwrap().clone();
        j["affected"] = json!([e[1], e[0]]);
    });
    let (advice, _) = core(FsKind::Fat32, swapped.parsed().unwrap());
    // The copy is damaged (its entries differ from the rows), so nothing verifies either way.
    assert_eq!(advice, all_four);
    let (advice, _) = core(FsKind::Tmpfs, &record(C117346));
    assert_eq!(fixed_text(&advice), Some(release("29.5")));
    // Through a bundle nothing verifies (G3).
    let g3 = by_name(&variants(), "G3").setup();
    assert_eq!(
        fix_for_subject(&g3, &p, &record(TAPD), &i_("lightning-terminal")),
        FixAdvice::NoneVerified(vec![release("0.15.0-alpha")])
    );
    let two = Record::parse(
        json!({
            "id": "x_test-two-entries", "modified": "2026-11-17T00:00:00Z",
            "affected": [
                {"package": {"ecosystem": "Go", "name": "github.com/lightninglabs/lightning-terminal"},
                 "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.15.0-alpha"}]}]},
                {"package": {"ecosystem": "Go", "name": "github.com/lightningnetwork/lnd"},
                 "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}
            ]
        })
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    assert_eq!(
        fix_for_subject(&g3, &p, &two, &i_("lightning-terminal")),
        FixAdvice::NoneNamed
    );
}

#[test]
fn fix_is_never_verified_on_an_uncertain_record() {
    let p = products();
    let s = setup(OLD, base_facts(OLD));
    let core = i_("bitcoin-core");
    assert_eq!(
        fixed_text(&fix_for_subject(&s, &p, &record(C52911), &core)),
        Some(release("29.0"))
    );
    for intake in [
        external_copy(C52911, |j| j["schema_version"] = Value::Null),
        external_copy(C52911, |j| j["schema_version"] = json!(1)),
        external_copy(C52911, |j| j["database_specific"] = Value::Null),
        external_copy(C62861, |j| j["schema_version"] = Value::Null),
    ] {
        let rec = intake.parsed().unwrap();
        assert!(rec.__test_only_uncertain(&p));
        assert_eq!(fix_for_subject(&s, &p, rec, &core), FixAdvice::NoneNamed);
        let a = version_answers(&s, &p, rec);
        assert_eq!(a[0].fix(), &EntryFix::NoneNamed);
    }
    let missing = corpus_copy(C52911, |j| {
        j.as_object_mut().unwrap().remove("database_specific");
    });
    let rec = missing.parsed().unwrap();
    assert_eq!(
        fix_for_subject(&s, &p, rec, &core),
        FixAdvice::NoneVerified(vec![release("29.0")])
    );
    let a = version_answers(&s, &p, rec);
    assert_eq!(a[0].fix(), &EntryFix::NextFixedBoundary(release("29.0")));
}

#[test]
fn unverified_versions_do_not_choose_the_fix() {
    let p = products();
    let mut f = base_facts(REGTEST);
    edit_state(&mut f, "lnd", |x| with_source(x, live(SensorId::LndRest)));
    f.push(fact(
        svc("lnd"),
        Claim::BlindSpot {
            area: Area::Services,
            what: BlindSpotKind::MethodsDisagree,
            hint: HintId::parse("methods-disagree").unwrap(),
        },
        live(SensorId::LndRest),
    ));
    let lm = setup(REGTEST, f);
    assert_eq!(
        fix_for_subject(&lm, &p, &record(BRONTIDE), &i_("lnd")),
        FixAdvice::NoneVerified(vec![release("0.20.0-beta")])
    );
    let mut f = all_absent_but(&["nutshell"]);
    f.push(fact(
        svc("nutshell"),
        running("nutshell", "0.21.0", Method::ServiceReply),
        fake(SensorId::Nut06),
    ));
    assert_eq!(
        fix_for_subject(&unit(f), &p, &record(PYSEC), &i_("nutshell")),
        FixAdvice::NoneVerified(vec![release("0.18.0")])
    );
    let k6 = by_name(&variants(), "K6").setup();
    assert_eq!(
        fixed_text(&fix_for_subject(&k6, &p, &record(PYSEC), &i_("nutshell"))),
        Some(release("0.18.0"))
    );
    // A witnessed version the product's scheme can't read has no floor, so no
    // fix is verified from it (PR #65 round 1, Opus L1 = Codex M2): variant C's
    // bare `0.18.4` statement, and a pinned reply with a build suffix.
    for witnessed in [
        run("lnd", "0.18.4"),
        fact(
            svc("lnd"),
            running("lnd", "0.21.6-beta+local", Method::ServiceReply),
            fake(SensorId::LndRest),
        ),
    ] {
        let mut f = all_absent_but(&["lnd"]);
        f.push(witnessed);
        let s = unit(f);
        assert_eq!(
            reason(answers(&s, &p, BRONTIDE)[0].outcome()),
            Some(UnknownReason::InstalledVersionUnparseable)
        );
        assert_eq!(
            fix_for_subject(&s, &p, &record(BRONTIDE), &i_("lnd")),
            FixAdvice::NoneVerified(vec![release("0.20.0-beta")])
        );
    }
}

#[test]
fn fix_for_a_foreign_subject_names_none() {
    let p = products();
    let s = setup(REGTEST, base_facts(REGTEST));
    assert_eq!(
        fix_for_subject(&s, &p, &record(BTCPAY), &i_("btcpay-server")),
        FixAdvice::NoneNamed
    );
    assert_eq!(
        fix_for_subject(&s, &p, &record(XZ), &pkg("alby-hub")),
        FixAdvice::NoneNamed
    );
}

// ------------------------------------------------------------ the allowlist

/// One allowlist row's shape: claim, sensor, back ends, method, setup-wide.
type AllowRowShape = (
    ClearingClaim,
    SensorId,
    &'static [BackendKind],
    Option<Method>,
    bool,
);

#[test]
fn allowlist_pinned() {
    use BackendKind::{Fake, Fixture, Live, Recorded};
    let syn: &[BackendKind] = &[Fixture, Fake];
    let rec: &[BackendKind] = &[Recorded];
    let live: &[BackendKind] = &[Live, Fake];
    let owner: &[BackendKind] = &[Fixture, Recorded, Fake];
    let want: [AllowRowShape; 19] = [
        (
            ClearingClaim::ServiceVersion,
            SensorId::Fixture,
            syn,
            Some(Method::UserEntered),
            true,
        ),
        (
            ClearingClaim::ServiceVersion,
            SensorId::LabManifest,
            rec,
            Some(Method::ServiceReply),
            false,
        ),
        (
            ClearingClaim::ServiceVersion,
            SensorId::LndRest,
            live,
            Some(Method::ServiceReply),
            false,
        ),
        (
            ClearingClaim::ServiceVersion,
            SensorId::ClnRest,
            live,
            Some(Method::ServiceReply),
            false,
        ),
        (
            ClearingClaim::RcSuffix,
            SensorId::Fixture,
            syn,
            Some(Method::UserEntered),
            true,
        ),
        (
            ClearingClaim::InstanceAbsence,
            SensorId::Fixture,
            syn,
            None,
            true,
        ),
        (
            ClearingClaim::InstanceAbsence,
            SensorId::LabManifest,
            rec,
            None,
            false,
        ),
        (
            ClearingClaim::DeviceAbsence,
            SensorId::Fixture,
            syn,
            None,
            true,
        ),
        (
            ClearingClaim::PackageInContainer,
            SensorId::Fixture,
            syn,
            None,
            true,
        ),
        (
            ClearingClaim::PlatformExclusion,
            SensorId::Fixture,
            syn,
            None,
            true,
        ),
        (
            ClearingClaim::PlatformVersion,
            SensorId::Fixture,
            syn,
            None,
            true,
        ),
        (ClearingClaim::WordSize, SensorId::Fixture, syn, None, true),
        (
            ClearingClaim::BlockStorage,
            SensorId::Fixture,
            syn,
            None,
            true,
        ),
        (
            ClearingClaim::BlockStorage,
            SensorId::LabManifest,
            rec,
            None,
            false,
        ),
        (ClearingClaim::Chain, SensorId::Fixture, syn, None, true),
        (
            ClearingClaim::Chain,
            SensorId::LabManifest,
            rec,
            None,
            false,
        ),
        (ClearingClaim::Setting, SensorId::Fixture, owner, None, true),
        (
            ClearingClaim::SeedHistory,
            SensorId::Fixture,
            owner,
            None,
            true,
        ),
        (ClearingClaim::Exposure, SensorId::Fixture, syn, None, true),
    ];
    assert_eq!(CLEARING_ALLOWLIST.len(), 19);
    for (row, (claim, sensor, backends, method, wide)) in CLEARING_ALLOWLIST.iter().zip(want) {
        assert_eq!(
            (
                row.claim,
                row.sensor,
                row.backends,
                row.method,
                row.setup_wide
            ),
            (claim, sensor, backends, method, wide)
        );
        assert!(!row.examined.is_empty());
    }
    for sensor in [
        SensorId::Nip11,
        SensorId::Nut06,
        SensorId::BitcoindRpc,
        SensorId::DockerProxy,
        SensorId::OsRelease,
        SensorId::Systemd,
        SensorId::EndpointProbe,
    ] {
        assert!(
            !CLEARING_ALLOWLIST.iter().any(|r| r.sensor == sensor),
            "{sensor:?}"
        );
    }
}

const CLAIMS: [ClearingClaim; 14] = [
    ClearingClaim::ServiceVersion,
    ClearingClaim::RcSuffix,
    ClearingClaim::InstanceAbsence,
    ClearingClaim::DeviceAbsence,
    ClearingClaim::PackageInContainer,
    ClearingClaim::PackageOnHost,
    ClearingClaim::PlatformExclusion,
    ClearingClaim::PlatformVersion,
    ClearingClaim::WordSize,
    ClearingClaim::BlockStorage,
    ClearingClaim::Chain,
    ClearingClaim::Setting,
    ClearingClaim::SeedHistory,
    ClearingClaim::Exposure,
];
const SENSORS: [SensorId; 11] = [
    SensorId::DockerProxy,
    SensorId::BitcoindRpc,
    SensorId::LndRest,
    SensorId::ClnRest,
    SensorId::Nip11,
    SensorId::Nut06,
    SensorId::OsRelease,
    SensorId::Systemd,
    SensorId::Fixture,
    SensorId::LabManifest,
    SensorId::EndpointProbe,
];
const METHODS: [Option<Method>; 9] = [
    None,
    Some(Method::SignedHash),
    Some(Method::ImageDigest),
    Some(Method::ServiceReply),
    Some(Method::ImageName),
    Some(Method::Binary),
    Some(Method::Unit),
    Some(Method::Port),
    Some(Method::UserEntered),
];

fn backend_of(kind: BackendKind) -> Backend {
    match kind {
        BackendKind::Live => {
            Scan::begin(setup_id(UNIT))
                .source(SensorId::Fixture)
                .backend
        }
        BackendKind::Recorded => Backend::Recorded {
            setup: setup_id(UNIT),
        },
        BackendKind::Fixture => Backend::Fixture {
            setup: setup_id(UNIT),
        },
        BackendKind::Fake => Backend::Fake,
    }
}

#[test]
fn may_clear_is_exactly_the_table() {
    let mut true_count = 0;
    for claim in CLAIMS {
        for sensor in SENSORS {
            for kind in [
                BackendKind::Live,
                BackendKind::Recorded,
                BackendKind::Fixture,
                BackendKind::Fake,
            ] {
                let source = gd_core::Source {
                    sensor,
                    backend: backend_of(kind),
                };
                for method in METHODS {
                    for subject in [svc("lnd"), Subject::Host, Subject::Setup] {
                        let want = CLEARING_ALLOWLIST.iter().any(|r| {
                            r.claim == claim
                                && r.sensor == sensor
                                && r.backends.contains(&kind)
                                && (r.method.is_none() || r.method == method)
                                && (r.setup_wide || matches!(subject, Subject::Service(_)))
                        });
                        assert_eq!(
                            may_clear(claim, &source, method, &subject),
                            want,
                            "{claim:?} {sensor:?} {kind:?} {method:?} {subject:?}"
                        );
                        true_count += usize::from(want);
                        // A recorder's or live sensor's row (not the owner's
                        // statements of rows 17 and 18) is never setup-wide.
                        if want && sensor != SensorId::Fixture {
                            assert!(
                                matches!(subject, Subject::Service(_)),
                                "a recorded or live row is never setup-wide"
                            );
                        }
                    }
                }
            }
        }
    }
    assert!(true_count > 19);
}

fn function_body<'a>(text: &'a str, signature: &str) -> &'a str {
    let start = text
        .find(signature)
        .unwrap_or_else(|| panic!("no {signature}"));
    let open = start + text[start..].find('{').unwrap();
    let mut depth = 0;
    for (i, c) in text[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &text[open..open + i + 1];
                }
            }
            _ => {}
        }
    }
    panic!("unbalanced {signature}");
}

#[test]
fn may_clear_reads_only_the_table() {
    let scope = strip_comments(&std::fs::read_to_string(src_dir().join("scope.rs")).unwrap());
    let body = function_body(&scope, "pub fn may_clear(");
    for banned in ["SensorId::", "BackendKind::", "Method::"] {
        assert!(!body.contains(banned), "may_clear names {banned}");
    }
}

#[test]
fn only_clearing_witnesses_clears() {
    let mut allowed_calls = 0;
    for (path, _) in sources() {
        // Whole files: a test module in src/ may not call it either.
        let text = strip_comments(&std::fs::read_to_string(&path).unwrap());
        for (at, _) in text.match_indices("may_clear(") {
            if text[..at].ends_with("fn ") {
                continue;
            }
            let fn_start = text[..at].rfind("fn ").unwrap();
            let name: String = text[fn_start + 3..]
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            assert!(
                name == "clearing_witnesses" || name == "deciding_fact",
                "{path}: may_clear called from {name}"
            );
            allowed_calls += 1;
        }
        let consts = text.matches("&[AllowRow]").count();
        let allowed = usize::from(path.ends_with("scope.rs"));
        assert_eq!(consts, allowed, "{path}: a second allowlist");
    }
    assert_eq!(allowed_calls, 2);
}

#[test]
fn public_fns_take_no_decision() {
    let banned = [
        "EntryAnswer",
        "EntryFix",
        "EntryOutcome",
        "PairVersion",
        "DecidingFact",
        "Located",
        "ProductPresence",
        "ConditionCall",
        "ConditionReport",
        "Combined",
        "HistoryGate",
        "Verdict",
        "SubjectVerdict",
        "PairVerdict",
        "Finding",
        "MatchReport",
        "Delivery",
        "Withdrawal",
        "RefusedRecord",
        "SeverityLevel",
        "SeverityCall",
        "FixAdvice",
    ];
    for (path, text) in sources() {
        let text = strip_comments(&text);
        for (at, _) in text.match_indices("pub fn ") {
            let open = at + text[at..].find('(').unwrap();
            let close = open + text[open..].find(')').unwrap();
            let params = &text[open + 1..close];
            for param in params.split(',') {
                let param = param.trim();
                if param == "&self" || param == "self" || param == "&mut self" {
                    continue;
                }
                for ty in banned {
                    let named = param
                        .split(|c: char| !c.is_alphanumeric() && c != '_')
                        .any(|w| w == ty);
                    assert!(!named, "{path}: a public fn takes {ty}: {params}");
                }
            }
        }
    }
}

#[test]
fn outcome_types_derive_no_constructors() {
    let types = [
        "DecidingFact",
        "ProductPresence",
        "Located",
        "EntryAnswer",
        "EntryFix",
        "Intake",
        "FactRef",
        "VerifiedFix",
        "ConditionCall",
        "ConditionReport",
        "Combined",
        "HistoryGate",
        "Verdict",
        "SubjectVerdict",
        "PairVerdict",
        "Finding",
        "MatchReport",
        "Delivery",
        "Withdrawal",
        "RefusedRecord",
        "SeverityLevel",
        "SeverityCall",
    ];
    for (path, text) in sources() {
        for ty in types {
            let Some(decl) = text
                .find(&format!("pub struct {ty}"))
                .or_else(|| text.find(&format!("pub enum {ty}")))
            else {
                continue;
            };
            let derives = derives_above(&text, decl);
            for banned in ["Deserialize", "Default"] {
                assert!(!derives.contains(banned), "{path}: {ty} derives {banned}");
            }
        }
    }
}

#[test]
fn fixed_in_is_built_in_one_place() {
    let mut found = Vec::new();
    for (path, text) in sources() {
        let text = strip_comments(&text);
        for (at, _) in text.match_indices("FixAdvice::FixedIn(") {
            let fn_start = text[..at].rfind("fn ").unwrap();
            let name: String = text[fn_start + 3..]
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            found.push((path.clone(), name));
        }
    }
    assert!(
        matches!(found.as_slice(), [(path, name)]
            if std::path::Path::new(path).ends_with("scope/fix.rs") && name == "fix_for_subject"),
        "{found:?}"
    );
}

#[test]
fn disagreement_is_read_in_one_place() {
    for (path, text) in sources() {
        let text = strip_comments(&text);
        for banned in ["UnknownReason::Conflict", "BlindSpotKind::MethodsDisagree"] {
            let named = text.match_indices(banned).any(|(at, _)| {
                !text[at + banned.len()..].starts_with(|c: char| c.is_alphanumeric() || c == '_')
            });
            assert!(!named, "{path} names {banned}");
        }
    }
    let presence =
        strip_comments(&std::fs::read_to_string(src_dir().join("scope/presence.rs")).unwrap());
    assert!(presence.contains("compatible_with_absence()"));
}

#[test]
fn test_only_constructors_stay_in_tests() {
    let manifest = std::fs::read_to_string(repo().join("Cargo.toml")).unwrap();
    let doc: toml::Table = toml::from_str(&manifest).unwrap();
    let members: Vec<String> = doc["workspace"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m.as_str().unwrap().to_string())
        .collect();
    assert!(members.contains(&"crates/gd-advisories".to_string()));
    // Each test-only name, and the one file that may define it.
    let banned = [
        ("Setup::new(", "scope.rs"),
        ("__test_only_parse_as_corpus", "scope.rs"),
        ("__test_only_new", "scope.rs"),
        ("__test_only_from_catalog", "scope.rs"),
        ("__test_only_into_vec", "scope.rs"),
        ("__test_only_parse_as_new_corpus_record", "scope.rs"),
        // These two return record text as a plain `String` (PR #65 round 1, Opus L4).
        ("__test_only_supplied", "osv.rs"),
        ("__test_only_files", "corpus.rs"),
    ];
    for member in members {
        let mut stack = vec![repo().join(&member).join("src")];
        while let Some(dir) = stack.pop() {
            for e in std::fs::read_dir(&dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                if p.extension().and_then(|x| x.to_str()) != Some("rs") {
                    continue;
                }
                let text = strip_comments(&production(&std::fs::read_to_string(&p).unwrap()));
                for (name, home) in banned {
                    for (at, _) in text.match_indices(name) {
                        let line_start = text[..at].rfind('\n').map_or(0, |i| i + 1);
                        let line =
                            &text[line_start..text[at..].find('\n').map_or(text.len(), |i| at + i)];
                        let defines = line.contains("fn ") || line.contains("Self::");
                        let at_home = p.ends_with(home);
                        assert!(defines && at_home, "{}: calls {name}", p.display());
                    }
                }
            }
        }
    }
}

// ------------------------------------------------------------ setups

#[test]
fn foreign_facts_are_refused() {
    let seed_row = |setup: &str| {
        fact(
            Subject::Setup,
            Claim::Setting {
                key: SettingId::parse("seed_generated_on_firmware_in_range").unwrap(),
                value: Observed::Seen(SettingValue::Disabled),
            },
            hand_src(setup),
        )
    };
    let mut old = base_facts(OLD);
    old.push(seed_row(REGTEST));
    let index = old.len() - 1;
    match Setup::new(setup_id(OLD), old) {
        Err(ScopeError::ForeignFact { index: i }) => assert_eq!(i, index),
        other => panic!("{other:?}"),
    }
    let mut regtest = base_facts(REGTEST);
    regtest.push(fact(
        Subject::Setup,
        Claim::Chain(Observed::Seen(gd_core::Chain::Regtest)),
        fixture_src(OLD),
    ));
    let err = Setup::new(setup_id(REGTEST), regtest).err().unwrap();
    assert!(matches!(err, ScopeError::ForeignFact { .. }));
    for text in [format!("{err}"), format!("{err:?}")] {
        assert!(!text.contains(OLD) && !text.contains(REGTEST), "{text}");
    }
    assert!(Setup::new(setup_id(OLD), base_facts(OLD)).is_ok());
    assert!(Setup::new(setup_id(REGTEST), base_facts(REGTEST)).is_ok());
    let any = vec![
        fact(
            svc("lnd"),
            running("lnd", "0.21.6-beta", Method::ServiceReply),
            live(SensorId::LndRest),
        ),
        fact(
            svc("lnd"),
            running("lnd", "0.21.6-beta", Method::UserEntered),
            fake(SensorId::Fixture),
        ),
    ];
    assert!(Setup::new(setup_id(OLD), any.clone()).is_ok());
    assert!(Setup::new(setup_id(REGTEST), any).is_ok());
}

#[test]
fn stale_live_facts_are_refused() {
    let id = setup_id(REGTEST);
    let a = Scan::begin(id.clone());
    let b = Scan::begin(id.clone());
    let kept = fact(
        svc("lnd"),
        running("lnd", "0.21.6-beta", Method::ServiceReply),
        a.source(SensorId::LndRest),
    );
    let own = fact(
        svc("lnd"),
        service_claim(
            "lnd",
            Observed::Seen(gd_core::ServiceState::Running),
            unknown(FactUnknown::NoReply),
            Method::ServiceReply,
        ),
        b.source(SensorId::LndRest),
    );
    assert!(matches!(
        Setup::for_scan(b, vec![own, kept]),
        Err(ScopeError::StaleLiveFact { index: 1 })
    ));
    let b = Scan::begin(id.clone());
    let own_b = fact(
        svc("lnd"),
        service_claim(
            "lnd",
            Observed::Seen(gd_core::ServiceState::Running),
            unknown(FactUnknown::NoReply),
            Method::ServiceReply,
        ),
        b.source(SensorId::LndRest),
    );
    let s = Setup::for_scan(b, vec![own_b]).unwrap();
    assert_eq!(s.id(), &id);
    let p = products();
    assert!(
        !version_answers(&s, &p, &record(BRONTIDE))
            .iter()
            .any(|x| is_out(x.outcome()))
    );
    let c = Scan::begin(id.clone());
    assert!(matches!(
        Setup::for_scan(
            c,
            vec![fact(
                Subject::Setup,
                Claim::Chain(Observed::Seen(gd_core::Chain::Regtest)),
                fixture_src(REGTEST)
            )]
        ),
        Err(ScopeError::NotFromThisScan { index: 0 })
    ));
    // A read-back copy of a fact is never live, even byte for byte.
    let d = Scan::begin(id.clone());
    let mine = fact(
        svc("lnd"),
        running("lnd", "0.21.6-beta", Method::ServiceReply),
        d.source(SensorId::LndRest),
    );
    let back: Fact = serde_json::from_str(&serde_json::to_string(&mine).unwrap()).unwrap();
    assert!(matches!(
        Setup::for_scan(d, vec![back]),
        Err(ScopeError::StaleLiveFact { .. })
    ));
    // Two setups: a fact of one scan is stale in another's.
    let blitz = Scan::begin(setup_id("blitz"));
    let umbrel = Scan::begin(setup_id("umbrel"));
    let theirs = fact(
        svc("lnd"),
        running("lnd", "0.21.6-beta", Method::ServiceReply),
        blitz.source(SensorId::LndRest),
    );
    assert!(matches!(
        Setup::for_scan(umbrel, vec![theirs]),
        Err(ScopeError::StaleLiveFact { .. })
    ));
}

#[test]
fn fact_refs_belong_to_their_setup() {
    let p = products();
    let old = setup(OLD, base_facts(OLD));
    let regtest = setup(REGTEST, base_facts(REGTEST));
    let a = version_answers(&old, &p, &record(C35202));
    let r = a[0].decided_by()[0].fact();
    assert!(old.fact(r).is_some());
    assert!(regtest.fact(r).is_none());
    let again = setup(OLD, base_facts(OLD));
    assert_eq!(
        serde_json::to_string(again.fact(r).unwrap()).unwrap(),
        serde_json::to_string(old.fact(r).unwrap()).unwrap()
    );
    // Two setups with byte-identical live facts: the stamp hashes the id too.
    let scan = Scan::begin(setup_id("ls-a"));
    let facts = vec![fact(
        svc("lnd"),
        running("lnd", "0.21.6-beta", Method::ServiceReply),
        scan.source(SensorId::LndRest),
    )];
    let la = Setup::new(setup_id("ls-a"), facts.clone()).unwrap();
    let lb = Setup::new(setup_id("ls-b"), facts).unwrap();
    let out = version_answers(&la, &p, &record(BRONTIDE));
    let witness = out
        .iter()
        .find(|a| a.outcome() == &EntryOutcome::Version(VersionEvidence::OutOfRange))
        .expect("row 3 clears");
    let r = witness.decided_by()[0].fact();
    assert!(la.fact(r).is_some());
    assert!(lb.fact(r).is_none());
}

#[test]
fn answers_do_not_depend_on_input_order() {
    let p = products();
    for id in [OLD, REGTEST] {
        let facts = base_facts(id);
        let base = setup(id, facts.clone());
        let mut reversed = facts.clone();
        reversed.reverse();
        let mut shuffled = facts.clone();
        let mut state = 0x2026_1117_u64;
        for i in (1..shuffled.len()).rev() {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            shuffled.swap(i, (state >> 33) as usize % (i + 1));
        }
        for other in [reversed, shuffled] {
            let other = setup(id, other);
            for rec in corpus() {
                assert_eq!(
                    version_answers(&base, &p, &rec),
                    version_answers(&other, &p, &rec)
                );
            }
        }
    }
    let s = setup(OLD, base_facts(OLD));
    let reversed = corpus_copy(C117346, |j| {
        let mut e = j["affected"].as_array().unwrap().clone();
        e.reverse();
        j["affected"] = Value::Array(e);
    });
    let external = external_copy(C117346, |j| {
        let mut e = j["affected"].as_array().unwrap().clone();
        e.reverse();
        j["affected"] = Value::Array(e);
    });
    assert_eq!(
        pair_version(&s, &p, reversed.parsed().unwrap()),
        pair_version(&s, &p, &record(C117346))
    );
    assert_eq!(
        pair_version(&s, &p, external.parsed().unwrap()),
        pair_version(
            &s,
            &p,
            &external_copy(C117346, |_| {}).parsed().unwrap().clone()
        )
    );
}

// ------------------------------------------------------------ records

#[test]
fn reviewed_corpus_matches_the_directory() {
    let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(repo().join("advisories/corpus"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("json"))
        .map(|p| {
            (
                p.file_stem().unwrap().to_string_lossy().into_owned(),
                std::fs::read(&p).unwrap(),
            )
        })
        .collect();
    files.sort();
    let embedded: Vec<(String, Vec<u8>)> = corpus::__test_only_files()
        .into_iter()
        .map(|(s, b)| (s.to_string(), b.to_vec()))
        .collect();
    assert_eq!(embedded, files);
    let intakes = corpus::reviewed();
    assert_eq!(intakes.len(), 23);
    assert!(
        intakes
            .iter()
            .all(|i| i.source() == Source::GuardDogCorpus && i.parsed().is_some())
    );
}

#[test]
fn corpus_files_are_bound_to_their_stem() {
    for (stem, _) in corpus::__test_only_files() {
        let intake = corpus::reviewed()
            .into_iter()
            .find(|i| i.parsed().unwrap().reviewed_id() == Some(stem));
        assert!(intake.is_some(), "{stem}");
    }
    let p = products();
    let s = setup(OLD, base_facts(OLD));
    let other_id = corpus_copy(C52911, |j| j["id"] = json!("CVE-2024-35202"));
    let rec = other_id.parsed().unwrap();
    assert_eq!(rec.reviewed_id(), Some(C52911));
    assert_eq!(pair_version(&s, &p, rec).label(), IN);
    assert!(Record::__test_only_parse_as_corpus(&corpus_bytes(C52911), "x_unknown").is_err());
}

#[test]
fn caller_bytes_are_never_corpus() {
    let mut j = corpus_json(C52911);
    j["id"] = json!("review-marker");
    let bytes = j.to_string();
    assert_eq!(
        Record::parse(bytes.as_bytes()).unwrap().source(),
        Source::External
    );
    assert_eq!(Intake::parse(bytes.as_bytes()).source(), Source::External);
    assert!(
        Record::parse(bytes.as_bytes())
            .unwrap()
            .advisory()
            .curation
            .conditions
            .is_none()
    );
    assert_eq!(Record::parse(bytes.as_bytes()).unwrap().reviewed_id(), None);
}

#[test]
fn intake_is_opaque() {
    let mut j = corpus_json(C52911);
    j.as_object_mut().unwrap().remove("modified");
    let intake = Intake::parse(j.to_string().as_bytes());
    let refusal = intake.refusal().expect("refused");
    assert!(refusal.packages_complete);
    assert!(intake.parsed().is_none());
    assert!(
        intake.record().is_none(),
        "an External refusal has no record"
    );
    // A refused corpus file keeps its reviewed record, damaged.
    let refused = corpus_copy(C52911, |j| {
        j.as_object_mut().unwrap().remove("modified");
    });
    assert!(refused.refusal().is_some());
    let reviewed = refused.record().expect("the reviewed record");
    let s = setup(OLD, base_facts(OLD));
    assert_eq!(pair_version(&s, &products(), reviewed).label(), IN);
    let s = setup(REGTEST, base_facts(REGTEST));
    assert_eq!(pair_version(&s, &products(), reviewed).label(), UNKNOWN);
}

#[test]
fn record_gaps_never_clear() {
    let p = products();
    let regtest = setup(REGTEST, base_facts(REGTEST));
    let old = setup(OLD, base_facts(OLD));
    let absent_core = {
        let mut f = base_facts(OLD);
        make_not_found(&mut f, OLD, "bitcoin-core", None);
        setup(OLD, f)
    };
    let lbl = |s: &Setup, i: &Intake| pair_version(s, &p, i.parsed().unwrap()).label();
    let ans = |s: &Setup, i: &Intake| outcomes(&version_answers(s, &p, i.parsed().unwrap()));
    // An unexpected schema, or an unreadable gate value: every clearance is uncertain.
    for (name, edit) in [
        ("1.8.0", json!("1.8.0")),
        ("number", json!(1)),
        ("array", json!(["1.9.2"])),
        ("long", json!("x".repeat(200))),
        ("null", Value::Null),
        ("1.0.0", json!("1.0.0")),
    ] {
        let copy = external_copy(C52911, |j| j["schema_version"] = edit.clone());
        assert_eq!(
            ans(&absent_core, &copy),
            vec![(prod("bitcoin-core"), EntryOutcome::RecordUncertain)],
            "{name}"
        );
        assert_eq!(lbl(&regtest, &copy), UNKNOWN, "{name}");
    }
    for edit in [json!(1), Value::Null] {
        let copy = external_copy(C52911, |j| j["database_specific"] = edit.clone());
        assert_eq!(
            ans(&absent_core, &copy),
            vec![(prod("bitcoin-core"), EntryOutcome::RecordUncertain)]
        );
        assert_eq!(lbl(&regtest, &copy), UNKNOWN);
    }
    // An omitted schema_version is the OSV default for an External record.
    let omitted = external_copy(C52911, |j| {
        j.as_object_mut().unwrap().remove("schema_version");
    });
    assert_eq!(lbl(&regtest, &omitted), OUT);
    // As a corpus copy, it differs from its row: damage.
    let omitted = corpus_copy(C52911, |j| {
        j.as_object_mut().unwrap().remove("schema_version");
    });
    assert_eq!(lbl(&regtest, &omitted), UNKNOWN);
    // Curation omitted or empty: uncertain for the corpus, nothing for External.
    for edit in [None, Some(json!({}))] {
        let change = |j: &mut Value| match &edit {
            None => {
                j.as_object_mut().unwrap().remove("database_specific");
            }
            Some(e) => j["database_specific"] = e.clone(),
        };
        assert_eq!(lbl(&regtest, &corpus_copy(C52911, change)), UNKNOWN);
        assert_eq!(lbl(&regtest, &external_copy(C52911, change)), OUT);
    }
    // An unreadable primary_source_kind: External ignores it; a corpus copy is damaged.
    let psk = |j: &mut Value| j["database_specific"]["primary_source_kind"] = json!(1);
    assert_eq!(lbl(&old, &external_copy(C35202, psk)), OUT);
    assert_eq!(lbl(&old, &corpus_copy(C35202, psk)), UNKNOWN);
    // CVE-2026-117346's entry 1 scope: as a corpus copy (Revision 16)...
    for edit in [json!({"platform": 1}), json!("x")] {
        let copy = corpus_copy(C117346, |j| {
            if edit.is_object() {
                j["affected"][1]["database_specific"]["platform"] = json!(1);
            } else {
                j["affected"][1]["database_specific"] = edit.clone();
            }
        });
        let a = ans(&old, &copy);
        assert!(a.iter().any(|(s, o)| s == &i_("bitcoin-core") && is_in(o)));
        assert!(a.contains(&(i_("bitcoin-core"), EntryOutcome::RecordUncertain)));
        assert_eq!(lbl(&old, &copy), IN);
    }
    // ...and as External (Revision 17): no scope is read; entry 1 applies everywhere.
    let number = external_copy(C117346, |j| {
        j["affected"][1]["database_specific"]["platform"] = json!(1)
    });
    let a = version_answers(&old, &p, number.parsed().unwrap());
    assert_eq!(a.len(), 2);
    assert!(a.iter().all(|x| is_in(x.outcome())));
    assert!(
        number
            .parsed()
            .unwrap()
            .advisory()
            .gaps
            .iter()
            .all(|g| g.kind == gd_advisories::GapKind::UnreviewedExtension)
    );
    let string = external_copy(C117346, |j| {
        j["affected"][1]["database_specific"] = json!("x")
    });
    let a = version_answers(&old, &p, string.parsed().unwrap());
    assert_eq!(a.len(), 2);
    assert!(a.iter().all(|x| is_in(x.outcome())), "{:?}", outcomes(&a));
    assert_eq!(lbl(&old, &string), IN);
}

#[test]
fn entry_fields_are_pinned() {
    let p = products();
    let old = setup(OLD, base_facts(OLD));
    let regtest = setup(REGTEST, base_facts(REGTEST));
    let lbl = |s: &Setup, i: &Intake| pair_version(s, &p, i.parsed().unwrap()).label();
    let ans = |s: &Setup, i: &Intake| version_answers(s, &p, i.parsed().unwrap());
    // The reviewed entry is evaluated; the file only detects (Revision 15).
    let swapped = corpus_copy(C52911, |j| {
        j["affected"][0]["package"]["name"] = json!("https://github.com/btcpayserver/btcpayserver")
    });
    let a = ans(&old, &swapped);
    assert!(
        a.iter()
            .any(|x| x.subject() == &i_("bitcoin-core") && is_in(x.outcome()))
    );
    assert_eq!(lbl(&old, &swapped), IN);
    assert!(matches!(
        fix_for_subject(&old, &p, swapped.parsed().unwrap(), &i_("bitcoin-core")),
        FixAdvice::NoneVerified(_)
    ));
    let listed = corpus_copy(C52911, |j| {
        j["affected"][0].as_object_mut().unwrap().remove("ranges");
        j["affected"][0]["versions"] = json!(["28.0"]);
    });
    assert_eq!(lbl(&old, &listed), IN);
    let empty = corpus_copy(C52911, |j| j["affected"] = json!([]));
    assert_eq!(lbl(&old, &empty), IN);
    let a = ans(&old, &empty);
    assert!(
        a.iter()
            .any(|x| x.subject() == &i_("bitcoin-core") && is_in(x.outcome()))
    );
    // The tapd advisory with entry 1 removed: exactly three answers (R64).
    let deleted = corpus_copy(TAPD, |j| {
        j["affected"].as_array_mut().unwrap().remove(1);
    });
    let a = ans(&old, &deleted);
    assert_eq!(a.len(), 3, "{:?}", outcomes(&a));
    assert!(
        a.iter()
            .any(|x| x.subject() == &i_("lnd") && is_in(x.outcome()))
    );
    assert!(a.contains_entry(&prod("tapd"), &EntryOutcome::RecordUncertain));
    assert!(a.contains_entry(&prod("lightning-terminal"), &EntryOutcome::RecordUncertain));
    assert_eq!(lbl(&old, &deleted), IN);
    // CVE-2024-35202 edits: a platform added, a withdrawal, an unreviewed key,
    // a non-object entry `database_specific` (R55, R57, R60, R61).
    for (name, edit) in [
        (
            "platform",
            Box::new(|j: &mut Value| {
                j["affected"][0]["database_specific"] = json!({"platform": "x-probe-a"})
            }) as Box<dyn Fn(&mut Value)>,
        ),
        (
            "withdrawn",
            Box::new(|j: &mut Value| j["withdrawn"] = json!("2026-11-01T00:00:00Z")),
        ),
        (
            "x_probe",
            Box::new(|j: &mut Value| j["affected"][0]["database_specific"] = json!({"x_probe": 1})),
        ),
        (
            "number",
            Box::new(|j: &mut Value| j["affected"][0]["database_specific"] = json!(1)),
        ),
        (
            "id",
            Box::new(|j: &mut Value| j["id"] = json!("review-marker")),
        ),
    ] {
        let copy = corpus_copy(C35202, |j| edit(j));
        assert_eq!(lbl(&old, &copy), UNKNOWN, "{name}");
    }
    // A widened range in the file still flags (R59), from the file, with no fix.
    let widened = corpus_copy(C35202, |j| {
        j["affected"][0]["ranges"] =
            json!([{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "29.0"}]}])
    });
    let a = ans(&old, &widened);
    let flag = a
        .iter()
        .find(|x| is_in(x.outcome()))
        .expect("the file's positive");
    assert!(flag.from_file());
    assert_eq!(flag.fix(), &EntryFix::NoneNamed);
    assert_eq!(lbl(&old, &widened), IN);
    // A scope edit in the file never reaches the reviewed entry (R62).
    let platform = corpus_copy(C117346, |j| {
        j["affected"][0]["database_specific"]["platform"] = json!(1)
    });
    let a = ans(&old, &platform);
    assert!(
        a.iter()
            .any(|x| x.entry() == 0 && is_in(x.outcome()) && !x.from_file())
    );
    assert!(
        a.iter()
            .any(|x| x.entry() == 1 && x.outcome() == &EntryOutcome::RecordUncertain)
    );
    assert_eq!(lbl(&old, &platform), IN);
    // Rows are found by the expected id (R63) and an edited id is damage (R65).
    let renamed = corpus_copy(C52911, |j| {
        j["affected"][0]["package"]["name"] = json!("https://github.com/btcpayserver/btcpayserver");
        j["id"] = json!("CVE-2024-52912");
    });
    assert_eq!(lbl(&old, &renamed), IN);
    assert_eq!(
        lbl(
            &old,
            &corpus_copy(C52911, |j| j["id"] = json!("review-marker"))
        ),
        IN
    );
    let withdrawn = corpus_copy(C52911, |j| j["withdrawn"] = json!("2026-11-01T00:00:00Z"));
    assert_eq!(ans(&old, &withdrawn).len(), 1);
    let withheld = corpus_copy(C52911, |j| {
        j["database_specific"]["details_withheld_by_vendor"] = json!(true)
    });
    assert_eq!(
        outcomes(&ans(&old, &withheld)),
        outcomes(&version_answers(&old, &p, &record(C52911)))
    );
    // lab-regtest, an entry database_specific that is not an object.
    for edit in [json!(1), json!([]), json!("x"), json!(true)] {
        let copy = corpus_copy(C117349, |j| {
            j["affected"][0]["database_specific"] = edit.clone()
        });
        let a = ans(&regtest, &copy);
        assert!(
            a.iter()
                .all(|x| reason(x.outcome()) == Some(UnknownReason::CandidateIsAnInterval)),
            "{:?}",
            outcomes(&a)
        );
    }
    // External records: any gap but an unreviewed extension is damage (R66),
    // and so is a boundary the product's own reader rejects (R68).
    let damaged = external_copy(C52911, |j| {
        j["affected"][0]["database_specific"] = json!("x")
    });
    assert_eq!(lbl(&regtest, &damaged), UNKNOWN);
    let lit_entry = json!({"package": {"ecosystem": "Go", "name": "github.com/lightninglabs/lightning-terminal"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "not-a-release"}]}]});
    let unread = external_copy(C52911, |j| {
        j["affected"]
            .as_array_mut()
            .unwrap()
            .push(lit_entry.clone())
    });
    assert!(
        unread
            .parsed()
            .unwrap()
            .advisory()
            .gaps
            .iter()
            .all(|g| g.kind == gd_advisories::GapKind::UnreviewedExtension)
    );
    let a = ans(&regtest, &unread);
    assert!(a.contains_entry(&i_("bitcoin-core"), &EntryOutcome::RecordUncertain));
    assert!(a.contains_entry(&prod("lightning-terminal"), &EntryOutcome::RecordUncertain));
    assert_eq!(lbl(&regtest, &unread), UNKNOWN);
    let control = external_copy(C52911, |j| {
        let mut e = lit_entry.clone();
        e["ranges"][0]["events"][1] = json!({"fixed": "0.15.0-alpha"});
        j["affected"].as_array_mut().unwrap().push(e);
    });
    assert_eq!(lbl(&regtest, &control), OUT);
    let second_range = external_copy(C52911, |j| {
        j["affected"][0]["ranges"].as_array_mut().unwrap().push(json!({"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "not-a-release"}]}));
    });
    assert_eq!(lbl(&old, &second_range), IN);
    // Codex H1 r15: a misspelled key in an External record is damage.
    let renamed = external_copy(C52911, |j| {
        let r = j["affected"][0]
            .as_object_mut()
            .unwrap()
            .remove("ranges")
            .unwrap();
        j["affected"][0]["range"] = r;
        j["affected"][0]["versions"] = json!(["28.0"]);
    });
    assert_eq!(lbl(&old, &renamed), UNKNOWN);
    let valid = external_copy(C52911, |j| {
        j["affected"][0].as_object_mut().unwrap().remove("ranges");
        j["affected"][0]["versions"] = json!(["28.0"]);
    });
    assert_eq!(lbl(&old, &valid), OUT);
}

/// PR #65 round 1 (Opus M1 = Codex M1): an `External` range the evaluator
/// can't read, in an entry it never evaluates (Lightning Terminal is witnessed
/// absent), is damage even where every boundary on its own reads, or where the
/// reader skipped an empty one.
#[test]
fn external_ranges_the_evaluator_cannot_read_are_damage() {
    let p = products();
    let regtest = setup(REGTEST, base_facts(REGTEST));
    let with_lit = |events: Value| {
        external_copy(C52911, |j| {
            j["affected"].as_array_mut().unwrap().push(json!({
                "package": {"ecosystem": "Go", "name": "github.com/lightninglabs/lightning-terminal"},
                "ranges": [{"type": "SEMVER", "events": events}]
            }))
        })
    };
    for events in [
        json!([{"introduced": "0"}, {"fixed": ""}]),
        json!([{"introduced": "0"}, {"fixed": "  "}]),
        json!([{"introduced": "0"}, {"last_affected": ""}]),
        json!([{"introduced": "0.15.0-alpha"}, {"fixed": "0.14.0-alpha"}]),
        json!([{"introduced": "0.14.0-alpha"}, {"fixed": "0.14.0-alpha"}]),
        json!([{"introduced": "0"}, {"fixed": "0.15.0-alpha"}, {"limit": "0.14.0-alpha"}]),
    ] {
        let copy = with_lit(events.clone());
        let rec = copy.parsed().unwrap();
        // No intake gap names any of these: only the record check sees them.
        assert!(
            rec.advisory()
                .gaps
                .iter()
                .all(|g| g.kind == gd_advisories::GapKind::UnreviewedExtension),
            "{events}"
        );
        let a = version_answers(&regtest, &p, rec);
        assert!(
            a.contains_entry(&i_("bitcoin-core"), &EntryOutcome::RecordUncertain),
            "{events}"
        );
        assert!(
            a.contains_entry(&prod("lightning-terminal"), &EntryOutcome::RecordUncertain),
            "{events}"
        );
        assert_eq!(pair_version(&regtest, &p, rec).label(), UNKNOWN, "{events}");
    }
    // The control: a range the evaluator reads keeps the pair out of range.
    let control = with_lit(json!([{"introduced": "0"}, {"fixed": "0.15.0-alpha"}]));
    assert_eq!(
        pair_version(&regtest, &p, control.parsed().unwrap()).label(),
        OUT
    );
    // A PEP 440 boundary "0" reads on its own, but a range closed at "0" is no
    // range: Nutshell absent, Bitcoin Core 32.1 witnessed out of range.
    let mut f = all_absent_but(&["bitcoin-core"]);
    f.push(run("bitcoin-core", "32.1"));
    let s = unit(f);
    let cashu = |fixed: &str| {
        external_copy(C52911, |j| {
            j["affected"].as_array_mut().unwrap().push(json!({
                "package": {"ecosystem": "PyPI", "name": "cashu"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]
            }))
        })
    };
    assert_eq!(
        pair_version(&s, &p, cashu("0").parsed().unwrap()).label(),
        UNKNOWN
    );
    assert_eq!(
        pair_version(&s, &p, cashu("0.18.0").parsed().unwrap()).label(),
        OUT
    );
}

trait ContainsEntry {
    fn contains_entry(&self, subject: &AnswerSubject, outcome: &EntryOutcome) -> bool;
}

impl ContainsEntry for Vec<EntryAnswer> {
    fn contains_entry(&self, subject: &AnswerSubject, outcome: &EntryOutcome) -> bool {
        has_outcome(self, subject, outcome)
    }
}

#[test]
fn null_hard_lists_are_refused() {
    let p = products();
    let old = setup(OLD, base_facts(OLD));
    let refused = external_copy(C52911, |j| {
        j["affected"][0]["versions"] = json!(["28.0"]);
        j["affected"][0]["ranges"] = Value::Null;
    });
    assert_eq!(refused.refusal().unwrap().error.code(), "wrong_type");
    assert!(refused.record().is_none());
    let intact = external_copy(C52911, |j| j["affected"][0]["versions"] = json!(["28.0"]));
    assert_eq!(pair_version(&old, &p, intact.parsed().unwrap()).label(), IN);
}

#[test]
fn no_entries_is_unknown() {
    let p = products();
    let old = setup(OLD, base_facts(OLD));
    let empty = external_copy(C52911, |j| j["affected"] = json!([]));
    let rec = empty.parsed().expect("an empty list is read, with a gap");
    let a = version_answers(&old, &p, rec);
    assert_eq!(
        outcomes(&a),
        vec![(AnswerSubject::Entry, EntryOutcome::PackageUnmapped)]
    );
    // Every unknown asks its question, even with no entry to read it from.
    assert_eq!(
        a[0].question(),
        Some(
            "This advisory names software Guard Dog has no catalog entry for. Is it installed here?"
        )
    );
    assert_eq!(pair_version(&old, &p, rec).label(), UNKNOWN);
}

#[test]
fn corpus_has_no_record_or_curation_gaps() {
    let p = products();
    let old = setup(OLD, base_facts(OLD));
    for rec in corpus() {
        // An undamaged record answers every out-of-range pair as such, and
        // nothing in it is damage (record uncertainty, unreadable curation, a
        // condition shape fault, an unreadable withheld mark).
        assert!(rec.advisory().gaps.is_empty(), "{:?}", rec.reviewed_id());
        assert!(!rec.__test_only_damaged(&p), "{:?}", rec.reviewed_id());
        let external = Record::parse(&corpus_bytes(rec.reviewed_id().unwrap())).unwrap();
        let a = version_answers(&old, &p, &external);
        assert!(
            !a.iter()
                .any(|x| x.outcome() == &EntryOutcome::RecordUncertain),
            "{:?} as External",
            rec.reviewed_id()
        );
    }
    // Every corpus fix a Judge B finding shows is display-shaped.
    for rec in corpus() {
        for id in [OLD, REGTEST] {
            let s = setup(id, base_facts(id));
            for a in version_answers(&s, &p, &rec) {
                if let EntryFix::NextFixedBoundary(f) | EntryFix::LastAffected(f) = a.fix() {
                    assert!(
                        matches!(f, FixVersion::Release(_)),
                        "{:?}",
                        rec.reviewed_id()
                    );
                }
            }
        }
    }
}

#[test]
fn gate_fields_cover_every_gate_input() {
    let allowed = [
        "id",
        "modified",
        "withdrawn",
        "affected",
        "schema_version",
        "database_specific",
        "curation",
        "extensions",
        "summary",
        "playbook",
        "gaps",
        "supplied",
    ];
    let fields = [
        "id",
        "schema_version",
        "modified",
        "published",
        "withdrawn",
        "aliases",
        "related",
        "upstream",
        "summary",
        "details",
        "severity",
        "affected",
        "references",
        "credits",
        "curation",
        "extensions",
        "gaps",
    ];
    for (path, text) in sources() {
        if ["osv.rs", "package.rs", "range.rs"]
            .iter()
            .any(|f| path.ends_with(f))
            || path.contains("/version")
        {
            continue;
        }
        let text = strip_comments(&text);
        for field in fields {
            for pattern in [
                format!("advisory.{field}"),
                format!("advisory().{field}"),
                format!("parsed.{field}"),
                format!("evaluated.{field}"),
            ] {
                if text.contains(&format!("{pattern} "))
                    || text.contains(&format!("{pattern}."))
                    || text.contains(&format!("{pattern};"))
                    || text.contains(&format!("{pattern})"))
                {
                    assert!(
                        allowed.contains(&field),
                        "{path} reads the root field {field}"
                    );
                }
            }
        }
    }
}

// ------------------------------------------------------------ disagreements and absence

#[test]
fn raw_disagreements_block() {
    let p = products();
    let base = |extra: Vec<Fact>| {
        let mut f = all_absent_but(&["lnd"]);
        f.push(fact(
            svc("lnd"),
            running("lnd", "0.21.6-beta", Method::ServiceReply),
            fake(SensorId::LndRest),
        ));
        f.extend(extra);
        unit(f)
    };
    let note = |on: Subject, what: BlindSpotKind| {
        ff(
            on,
            Claim::BlindSpot {
                area: Area::Services,
                what,
                hint: HintId::parse("hint").unwrap(),
            },
        )
    };
    assert_eq!(label(&base(vec![]), &p, BRONTIDE), OUT);
    let s = base(vec![note(svc("lnd"), BlindSpotKind::MethodsDisagree)]);
    assert_eq!(
        answers(&s, &p, BRONTIDE)[0].outcome(),
        &EntryOutcome::Uncorroborated(UncorroboratedReason::SourcesDisagree)
    );
    assert_eq!(label(&s, &p, BRONTIDE), UNKNOWN);
    assert_eq!(
        label(
            &base(vec![note(
                svc("core-lightning"),
                BlindSpotKind::MethodsDisagree
            )]),
            &p,
            BRONTIDE
        ),
        OUT
    );
    assert_eq!(
        label(
            &base(vec![note(svc("lnd"), BlindSpotKind::NoReply)]),
            &p,
            BRONTIDE
        ),
        OUT
    );
}

#[test]
fn lost_candidates_keep_every_search_open() {
    let p = products();
    let base = || {
        let mut f = all_absent_but(&["lnd"]);
        f.push(run("lnd", "0.21.6-beta"));
        f
    };
    assert_eq!(label(&unit(base()), &p, BRONTIDE), OUT);
    let many: Vec<String> = (0..33)
        .map(|i| {
            if i == 0 {
                "lnd".to_string()
            } else {
                format!("product-{i}")
            }
        })
        .collect();
    let claim = Claim::Unrecognized {
        runs_as: container("unknown"),
        candidates: many.iter().map(|c| cid(c)).collect(),
        version_label: None,
        source_label: None,
    };
    let spot = Fact::new_or_blind_spot(Subject::Host, claim, fake(SensorId::Fixture), AT, vec![]);
    assert!(matches!(
        spot.claim,
        Claim::BlindSpot {
            area: Area::Services,
            what: BlindSpotKind::TooBig,
            ..
        }
    ));
    let mut f = base();
    f.push(spot);
    let s = unit(f);
    let a = answers(&s, &p, BRONTIDE);
    assert!(has(&a, &i_("lnd"), is_out));
    assert!(has_outcome(
        &a,
        &prod("lnd"),
        &unknown_p(PresenceGap::Unidentified)
    ));
    assert!(has_outcome(
        &a,
        &prod("lightning-terminal"),
        &unknown_p(PresenceGap::ComponentUnchecked {
            component: cid("lightning-terminal")
        })
    ));
    assert_eq!(label(&s, &p, BRONTIDE), UNKNOWN);
    assert!(has_outcome(
        &answers(&s, &p, XZ),
        &prod("xz-utils"),
        &unknown_p(PresenceGap::IncompleteCoverage)
    ));
}

/// E-abs: lnd and Lightning Terminal each NotFound (synthetic), plus one fact on lnd.
fn e_abs(extra: Option<Claim>) -> gd_advisories::ProductPresence {
    let mut f = vec![gone("lnd"), gone("lightning-terminal")];
    if let Some(c) = extra {
        f.push(ff(svc("lnd"), c));
    }
    presence(&unit(f), &reviewed_products(), &cid("lnd"))
}

fn unknown_set(p: &gd_advisories::ProductPresence) -> BTreeSet<(AnswerSubject, PresenceGap)> {
    p.unknown().iter().cloned().collect()
}

#[test]
fn absence_compatibility_is_exhaustive() {
    let hint = || HintId::parse("hint").unwrap();
    let r0 = e_abs(None);
    assert!(r0.proved_absent());
    assert_eq!(r0.absent_by().len(), 2);
    assert!(r0.unknown().is_empty() && r0.present().is_empty() && r0.covered_by().is_empty());
    let absent = |c: Claim| {
        let p = e_abs(Some(c));
        assert!(
            p.proved_absent()
                && p.unknown().is_empty()
                && p.covered_by().is_empty()
                && p.present_by().is_empty()
        );
    };
    let conflict = |c: Claim| {
        let p = e_abs(Some(c));
        assert!(!p.proved_absent());
        assert_eq!(
            unknown_set(&p),
            BTreeSet::from([(i_("lnd"), PresenceGap::Conflict)])
        );
    };
    // R1: compatible facts.
    absent(service_claim(
        "lnd",
        unknown(FactUnknown::NoReply),
        unknown(FactUnknown::NotChecked),
        Method::UserEntered,
    ));
    absent(Claim::Setting {
        key: SettingId::parse("option_enabled").unwrap(),
        value: Observed::Seen(SettingValue::Enabled),
    });
    absent(Claim::Setting {
        key: SettingId::parse("option_enabled").unwrap(),
        value: unknown(FactUnknown::NotChecked),
    });
    absent(Claim::Exposure {
        port: 9735,
        proto: Proto::Tcp,
        reach: Observed::Seen(Reach::NotListening),
    });
    absent(Claim::Chain(unknown(FactUnknown::NotChecked)));
    absent(Claim::BlockStorage(unknown(FactUnknown::NoReply)));
    absent(Claim::Package {
        product: cid("xz-utils"),
        presence: unknown(FactUnknown::NotChecked),
        version: unknown(FactUnknown::NotChecked),
    });
    for what in [
        BlindSpotKind::NotChecked,
        BlindSpotKind::NoPermission,
        BlindSpotKind::NoReply,
        BlindSpotKind::StoredByNewerGuardDog,
        BlindSpotKind::HistorySetAside,
        BlindSpotKind::WrongSubject,
    ] {
        absent(Claim::BlindSpot {
            area: Area::Services,
            what,
            hint: hint(),
        });
    }
    absent(host(Observed::Seen(Arch::X86_64)));
    absent(Claim::Platform {
        id: cid("umbrelos"),
        version: unknown(FactUnknown::NotChecked),
    });
    // R1b: a second agreeing NotFound: three absence witnesses.
    let mut f = vec![gone("lnd"), gone("lightning-terminal")];
    f.push(ff(
        svc("lnd"),
        not_found("lnd", "a second search", Method::UserEntered),
    ));
    let p = presence(&unit(f), &reviewed_products(), &cid("lnd"));
    assert!(p.proved_absent());
    assert_eq!(p.absent_by().len(), 3);
    // R2: a seen running or stopped state.
    for state in [
        gd_core::ServiceState::Running,
        gd_core::ServiceState::Stopped,
    ] {
        conflict(service_claim(
            "lnd",
            Observed::Seen(state),
            unknown(FactUnknown::NotChecked),
            Method::UserEntered,
        ));
    }
    // R3: excluded facts that name no candidate.
    conflict(Claim::BlindSpot {
        area: Area::Host,
        what: BlindSpotKind::TooBig,
        hint: hint(),
    });
    for candidates in [vec![], vec!["tapd"], vec!["xz-utils"], vec!["strfry"]] {
        conflict(unrecognized(&candidates));
    }
    conflict(running("lnd", "0.21.6-beta", Method::UserEntered));
    conflict(service_claim(
        "lnd",
        unknown(FactUnknown::Conflict),
        unknown(FactUnknown::NotChecked),
        Method::UserEntered,
    ));
    conflict(Claim::Setting {
        key: SettingId::parse("option_enabled").unwrap(),
        value: unknown(FactUnknown::Conflict),
    });
    conflict(Claim::Exposure {
        port: 9735,
        proto: Proto::Tcp,
        reach: Observed::Seen(Reach::Lan),
    });
    conflict(Claim::Chain(Observed::Seen(gd_core::Chain::Regtest)));
    conflict(Claim::BlockStorage(Observed::Seen(FsKind::Tmpfs)));
    conflict(host(unknown(FactUnknown::Unidentified)));
    conflict(Claim::Platform {
        id: cid("umbrelos"),
        version: unknown(FactUnknown::Conflict),
    });
    conflict(Claim::Package {
        product: cid("xz-utils"),
        presence: unknown(FactUnknown::NotChecked),
        version: Observed::Seen(v("5.6.1")),
    });
    conflict(Claim::Package {
        product: cid("xz-utils"),
        presence: unknown(FactUnknown::NotChecked),
        version: unknown(FactUnknown::Conflict),
    });
    for what in [
        BlindSpotKind::MethodsDisagree,
        BlindSpotKind::BetterMethodUnavailable,
        BlindSpotKind::Unparsable,
    ] {
        conflict(Claim::BlindSpot {
            area: Area::Services,
            what,
            hint: hint(),
        });
    }
    // R4: lnd itself unidentified.
    let r4 = BTreeSet::from([
        (i_("lnd"), PresenceGap::Unidentified),
        (prod("lnd"), PresenceGap::Unidentified),
    ]);
    assert_eq!(
        unknown_set(&e_abs(Some(service_claim(
            "lnd",
            unknown(FactUnknown::Unidentified),
            unknown(FactUnknown::NotChecked),
            Method::UserEntered
        )))),
        r4
    );
    assert_eq!(unknown_set(&e_abs(Some(unrecognized(&["lnd"])))), r4);
    // R5, R5b, R6: Lightning Terminal unidentified, or the candidate list lost.
    let component = (
        prod("lightning-terminal"),
        PresenceGap::ComponentUnchecked {
            component: cid("lightning-terminal"),
        },
    );
    let r5 = BTreeSet::from([
        (i_("lnd"), PresenceGap::Conflict),
        (prod("lnd"), PresenceGap::Unidentified),
        component.clone(),
    ]);
    assert_eq!(
        unknown_set(&e_abs(Some(unrecognized(&["lightning-terminal"])))),
        r5
    );
    let r5b = BTreeSet::from([
        (i_("lnd"), PresenceGap::Unidentified),
        (prod("lnd"), PresenceGap::Unidentified),
        component,
    ]);
    assert_eq!(
        unknown_set(&e_abs(Some(unrecognized(&["lnd", "lightning-terminal"])))),
        r5b
    );
    assert_eq!(
        unknown_set(&e_abs(Some(Claim::BlindSpot {
            area: Area::Services,
            what: BlindSpotKind::TooBig,
            hint: hint()
        }))),
        r5
    );
    // The absence check asks gd-core's one method and matches no claim itself.
    let text =
        strip_comments(&std::fs::read_to_string(src_dir().join("scope/presence.rs")).unwrap());
    let body = function_body(&text, "fn presence_reading(");
    assert!(body.contains("compatible_with_absence()"));
}

#[test]
fn lab_facts_are_attributed_by_writer() {
    let facts = base_facts(REGTEST);
    let count = |sensor: SensorId, pred: &dyn Fn(&Fact) -> bool| {
        facts
            .iter()
            .filter(|f| f.source.sensor == sensor && pred(f))
            .count()
    };
    let lab = SensorId::LabManifest;
    let running = |f: &Fact| {
        matches!(
            &f.claim,
            Claim::Service {
                state: Observed::Seen(gd_core::ServiceState::Running),
                ..
            }
        )
    };
    let absent = |f: &Fact| {
        matches!(
            &f.claim,
            Claim::Service {
                state: Observed::Seen(gd_core::ServiceState::NotFound(_)),
                ..
            }
        )
    };
    assert_eq!(count(lab, &running), 5);
    assert_eq!(count(lab, &absent), 7);
    let absent_ids: BTreeSet<&str> = facts
        .iter()
        .filter(|f| absent(f))
        .map(|f| match &f.subject {
            Subject::Service(i) => i.catalog.as_str(),
            _ => "",
        })
        .collect();
    assert_eq!(
        absent_ids,
        BTreeSet::from([
            "alby-hub",
            "btcpay-server",
            "fedimintd",
            "gatewayd",
            "lightning-terminal",
            "rtl",
            "tapd"
        ])
    );
    assert_eq!(
        count(lab, &|f| matches!(f.claim, Claim::Platform { .. })),
        1
    );
    assert_eq!(count(lab, &is_host), 1);
    assert_eq!(count(lab, &|f| matches!(f.claim, Claim::Chain(_))), 3);
    assert_eq!(count(lab, &is_storage), 5);
    // One per catalog port of each listed service: Core 1, Core Lightning 2,
    // LND 3, Nutshell 1, strfry 1.
    assert_eq!(
        count(lab, &|f| matches!(f.claim, Claim::Exposure { .. })),
        8
    );
    assert_eq!(
        count(SensorId::Fixture, &|f| matches!(
            f.claim,
            Claim::Package { .. }
        )),
        5
    );
    // The oracle author's five `[[setup.fact]]` rows (M8a reads them; none in R7).
    assert_eq!(
        count(SensorId::Fixture, &|f| matches!(
            f.claim,
            Claim::Setting { .. }
        )),
        5
    );
    assert!(facts.iter().all(|f| f.source.backend
        == Backend::Recorded {
            setup: setup_id(REGTEST)
        }));
    assert!(
        base_facts(OLD)
            .iter()
            .all(|f| f.source.sensor != SensorId::LabManifest)
    );
}
