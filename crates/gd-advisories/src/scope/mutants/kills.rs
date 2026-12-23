//! The killing cases of Appendix K.1 (stage mutants) and K.2 (allowlist-row
//! mutants), and the proof that the copy equals the real pipeline.
//!
//! Test code only: `scope.rs` declares the parent module `#[cfg(test)]`.
//!
//! Every case runs three times: on the real matcher, on the unswitched copy
//! (which must agree), and on the copy with its one mutant on (which must move
//! the case to the outcome the ledger states). The setups come from the Judge B
//! fixture through `tests/common` (the variants) or are the unit setups of
//! `tests/scope.rs`, rebuilt here.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use gd_core::{
    Arch, Area, BlindSpotKind, Chain, Claim, Fact, FsKind, HintId, Method, Observed, Scan,
    SensorId, ServiceState, SettingId, Subject, UnknownReason as FactUnknown,
};
use serde_json::{Value, json};

use super::common::*;
use super::verdict::verdict_on;
use super::{Advice, Mutant, Pipe, Run};
use crate::range::{Place, UnknownReason, VersionEvidence};
use crate::scope::{
    AnswerSubject, CLEARING_ALLOWLIST, ClearingClaim, Ctx, EntryAnswer, EntryFix, EntryOutcome,
    FixAdvice, FixVersion, Intake, NewRecord, PresenceGap, ProductKind, Products, Record, Setup,
    combine_entries, version_answers,
};
use crate::version::RcEvidence;

/// Every stage mutant: Appendix K.1's 72 (Revision 17), with R33 restated at
/// the rule level, and R69, R70 and F6 from PR #65's first review round.
const ALL: [Mutant; 75] = [
    Mutant::R1,
    Mutant::R2,
    Mutant::R3,
    Mutant::R4,
    Mutant::R5,
    Mutant::R6,
    Mutant::R7,
    Mutant::R8,
    Mutant::R9,
    Mutant::R10,
    Mutant::R11,
    Mutant::R12,
    Mutant::R13,
    Mutant::R14,
    Mutant::R15,
    Mutant::R16,
    Mutant::R17,
    Mutant::R18,
    Mutant::R19,
    Mutant::R20,
    Mutant::R21,
    Mutant::R22,
    Mutant::R23,
    Mutant::R24,
    Mutant::R25,
    Mutant::R26,
    Mutant::R27,
    Mutant::R28,
    Mutant::R29,
    Mutant::R30,
    Mutant::R31,
    Mutant::R32,
    Mutant::R33,
    Mutant::R34,
    Mutant::R35,
    Mutant::R36,
    Mutant::R37,
    Mutant::R38,
    Mutant::R39,
    Mutant::R40,
    Mutant::R41,
    Mutant::R42,
    Mutant::R43,
    Mutant::R44,
    Mutant::R45,
    Mutant::R46,
    Mutant::R47,
    Mutant::R48,
    Mutant::R49,
    Mutant::R50,
    Mutant::R51,
    Mutant::R52,
    Mutant::R53,
    Mutant::R54,
    Mutant::R55,
    Mutant::R56,
    Mutant::R57,
    Mutant::R58,
    Mutant::R59,
    Mutant::R60,
    Mutant::R61,
    Mutant::R62,
    Mutant::R63,
    Mutant::R64,
    Mutant::R65,
    Mutant::R66,
    Mutant::R67,
    Mutant::R68,
    Mutant::R69,
    Mutant::R70,
    Mutant::F1,
    Mutant::F3,
    Mutant::F4,
    Mutant::F5,
    Mutant::F6,
];

/// Stage switches that replace a ledger mutant found equivalent: the ledger's
/// R33 (only the `GATE_FIELDS` clause removed) changes no answer at Revision 17.
const RESTATED: [Mutant; 1] = [Mutant::R33];

/// What a case reads, on any pipeline, as a few words.
type Read = fn(&Run) -> String;

/// One killing case: the outcome the ledger states on the real matcher
/// (`correct`) and with the mutant on (`mutated`). A case where the two are
/// equal is kept on purpose and says why in its name: the code answers it
/// through an earlier rule, so the mutant is killed by its other case.
struct Case {
    mutant: Mutant,
    name: &'static str,
    read: Read,
    correct: &'static str,
    mutated: &'static str,
}

fn kill(
    mutant: Mutant,
    name: &'static str,
    read: Read,
    correct: &'static str,
    mutated: &'static str,
) -> Case {
    Case {
        mutant,
        name,
        read,
        correct,
        mutated,
    }
}

/// One allowlist-row case (K.2): row `row`, counted from 0.
struct RowCase {
    row: usize,
    name: &'static str,
    read: Read,
    correct: &'static str,
    mutated: &'static str,
}

fn row(
    row: usize,
    name: &'static str,
    read: Read,
    correct: &'static str,
    mutated: &'static str,
) -> RowCase {
    RowCase {
        row,
        name,
        read,
        correct,
        mutated,
    }
}

// ------------------------------------------------------------ setups

const UNIT: &str = "unit";

fn variant(name: &str) -> Variant {
    static ALL_VARIANTS: OnceLock<Vec<Variant>> = OnceLock::new();
    by_name(ALL_VARIANTS.get_or_init(variants), name).clone()
}

fn base_setup(id: &str) -> Setup {
    setup(id, base_facts(id))
}

fn ff(subject: Subject, claim: Claim) -> Fact {
    fact(subject, claim, fake(SensorId::Fixture))
}

/// A running service stated by a synthetic test (Fixture, Fake).
fn up(id: &str, version: &str) -> Fact {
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

/// Every Judge B service and device stated absent, but those listed.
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

fn with_all_absent_but(running: &[&str], extra: Vec<Fact>) -> Setup {
    let mut f = all_absent_but(running);
    f.extend(extra);
    unit(f)
}

fn i_(catalog: &str) -> AnswerSubject {
    AnswerSubject::Instance(inst(catalog, ""))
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

fn host_64() -> Fact {
    ff(Subject::Host, host(Observed::Seen(Arch::X86_64)))
}

fn storage_on_setup(kind: FsKind) -> Fact {
    ff(Subject::Setup, Claim::BlockStorage(Observed::Seen(kind)))
}

fn xz_row(inside: &str, version: &str) -> Fact {
    ff(svc(inside), package_claim("xz-utils", version, "row"))
}

fn xz_partial(inside: &str, version: Observed<gd_core::PlainVersion>) -> Fact {
    ff(
        svc(inside),
        Claim::Package {
            product: cid("xz-utils"),
            presence: unknown(FactUnknown::NotChecked),
            version,
        },
    )
}

/// Bitcoin Core 28.1 and Core Lightning 25.09 running, every other product absent.
fn two_containers(extra: Vec<Fact>) -> Setup {
    let mut f = vec![up("bitcoin-core", "28.1"), up("core-lightning", "25.09")];
    f.extend(extra);
    with_all_absent_but(&["bitcoin-core", "core-lightning"], f)
}

/// lab-regtest with one hand-written fact on Lightning Terminal (Codex H1 r11,
/// Opus M1 r12: a recorded disagreement beside its recorded absence).
fn regtest_with_lit(claim: Claim) -> Setup {
    let mut f = base_facts(REGTEST);
    f.push(fact(svc("lightning-terminal"), claim, hand_src(REGTEST)));
    setup(REGTEST, f)
}

/// LM: variant L plus a raw methods-disagree note on lnd (Codex H2 r10).
fn lm() -> Setup {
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
    setup(REGTEST, f)
}

/// lab-old-synthetic with Bitcoin Core made absent.
fn old_without_core() -> Setup {
    let mut f = base_facts(OLD);
    make_not_found(&mut f, OLD, "bitcoin-core", None);
    setup(OLD, f)
}

/// CVE-2026-117346 cut to one entry, as a new corpus record (`scope_evidence_is_listed`).
fn only_entry(keep: usize, id: &str) -> Record {
    let mut j = corpus_json(C117346);
    let entry = j["affected"][keep].clone();
    j["affected"] = json!([entry]);
    j["id"] = json!(id);
    Record::__test_only_parse_as_new_corpus_record(j.to_string().as_bytes(), NewRecord::default())
        .unwrap()
}

fn parsed(intake: &Intake) -> Record {
    intake.parsed().unwrap().clone()
}

/// The setups judged everywhere: both bases, the 45 variants, G2b and LB.
struct Judged {
    name: String,
    setup: Setup,
    products: Products,
    records: Vec<Record>,
}

fn judged() -> Vec<Judged> {
    let products = judge_b_products();
    let records = corpus();
    let mut out: Vec<Judged> = [OLD, REGTEST]
        .into_iter()
        .map(|id| Judged {
            name: id.to_string(),
            setup: base_setup(id),
            products: products.clone(),
            records: records.clone(),
        })
        .collect();
    for v in variants() {
        out.push(Judged {
            name: v.name.to_string(),
            setup: v.setup(),
            records: v.records(),
            products: v.products,
        });
    }
    out
}

// ------------------------------------------------------------ what a case reads

/// An outcome in a few words: a version answer by its kind, the rest as named.
fn said(o: &EntryOutcome) -> String {
    match o {
        EntryOutcome::Version(VersionEvidence::InRange(_)) => "In".to_string(),
        EntryOutcome::Version(VersionEvidence::OutOfRange) => "Out".to_string(),
        EntryOutcome::Version(VersionEvidence::NotApplicable) => "NotApplicable".to_string(),
        EntryOutcome::Version(VersionEvidence::Unknown { reason, .. }) => {
            format!("Unknown({reason:?})")
        }
        other => format!("{other:?}"),
    }
}

/// The distinct outcomes of a list of answers, sorted.
fn outcomes(a: &[EntryAnswer]) -> String {
    a.iter()
        .map(|x| said(x.outcome()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(", ")
}

/// Whether some answer for `subject` has outcome `o`.
fn has(a: &[EntryAnswer], subject: &AnswerSubject, o: &EntryOutcome) -> String {
    a.iter()
        .any(|x| x.subject() == subject && x.outcome() == o)
        .to_string()
}

/// The outcomes of the answers for `subject`, in answer order.
fn answer_of(a: &[EntryAnswer], subject: &AnswerSubject) -> String {
    a.iter()
        .filter(|x| x.subject() == subject)
        .map(|x| said(x.outcome()))
        .collect::<Vec<_>>()
        .join(", ")
}

fn version_text(f: &FixVersion) -> String {
    match f {
        FixVersion::Release(v) => v.as_str().to_string(),
        FixVersion::SeeAdvisory => "SeeAdvisory".to_string(),
    }
}

fn versions_text(list: &[FixVersion]) -> String {
    list.iter().map(version_text).collect::<Vec<_>>().join(", ")
}

fn advice_text(a: &Advice) -> String {
    match a {
        Advice::FixedIn(f) => format!("FixedIn({})", version_text(f)),
        Advice::Other(FixAdvice::NoneVerified(l)) => {
            format!("NoneVerified([{}])", versions_text(l))
        }
        Advice::Other(FixAdvice::NamedFixes(l)) => format!("NamedFixes([{}])", versions_text(l)),
        Advice::Other(FixAdvice::LastAffected(f)) => format!("LastAffected({})", version_text(f)),
        Advice::Other(other) => format!("{other:?}"),
    }
}

fn entry_fix_text(f: &EntryFix) -> String {
    match f {
        EntryFix::NextFixedBoundary(v) => format!("NextFixedBoundary({})", version_text(v)),
        EntryFix::LastAffected(v) => format!("LastAffected({})", version_text(v)),
        EntryFix::NamedFixes(l) => format!("NamedFixes([{}])", versions_text(l)),
        EntryFix::NoneNamed => "NoneNamed".to_string(),
    }
}

/// A base setup's label for one advisory.
fn on_base(run: &Run, id: &str, advisory: &str) -> String {
    run.label(&base_setup(id), &judge_b_products(), &record(advisory))
        .to_string()
}

fn variant_record(v: &Variant, advisory: &str) -> Record {
    v.records()
        .into_iter()
        .find(|r| r.reviewed_id() == Some(advisory))
        .unwrap()
}

/// A variant's label for one advisory.
fn on_variant(run: &Run, name: &str, advisory: &str) -> String {
    let v = variant(name);
    run.label(&v.setup(), &v.products, &variant_record(&v, advisory))
        .to_string()
}

fn variant_answers(run: &Run, name: &str, advisory: &str) -> Vec<EntryAnswer> {
    let v = variant(name);
    run.answers(&v.setup(), &v.products, &variant_record(&v, advisory))
}

fn label_on(run: &Run, s: &Setup, advisory: &str) -> String {
    run.label(s, &judge_b_products(), &record(advisory))
        .to_string()
}

fn answers_on(run: &Run, s: &Setup, advisory: &str) -> Vec<EntryAnswer> {
    run.answers(s, &judge_b_products(), &record(advisory))
}

fn clearing(o: &EntryOutcome) -> bool {
    matches!(
        o,
        EntryOutcome::Version(VersionEvidence::OutOfRange)
            | EntryOutcome::Absent
            | EntryOutcome::ScopeExcluded
    )
}

/// The sufficiency blur (`every_version_clearance_is_sufficient`): every fact
/// outside the clearing answers' witnesses and support made unknown, as the
/// pipeline under test lists them.
fn kept_only(run: &Run, s: &Setup, products: &Products, rec: &Record) -> Vec<Fact> {
    let kept: BTreeSet<usize> = run
        .answers(s, products, rec)
        .iter()
        .filter(|a| clearing(a.outcome()))
        .flat_map(|a| a.decided_by().iter().chain(a.support()))
        .map(|d| d.fact().index() as usize)
        .collect();
    s.facts()
        .iter()
        .enumerate()
        .map(|(i, f)| {
            if kept.contains(&i) {
                f.clone()
            } else {
                blur_all(f).unwrap_or_else(|| f.clone())
            }
        })
        .collect()
}

/// What `Setup::for_scan` gave, and, when it accepted the facts, lnd's brontide
/// answer and whether `kept` decided it.
fn scan_result(run: &Run, built: Result<Setup, crate::scope::ScopeError>, kept: &Fact) -> String {
    match built {
        Err(e) => format!("refused: {e}"),
        Ok(s) => {
            let a = answers_on(run, &s, BRONTIDE);
            match a.iter().find(|x| x.subject() == &i_("lnd")) {
                None => "accepted: no lnd answer".to_string(),
                Some(x) => {
                    let by_kept = x
                        .decided_by()
                        .iter()
                        .any(|d| s.fact(d.fact()).is_some_and(|f| f.source == kept.source));
                    let by = if by_kept {
                        ", decided by the kept fact"
                    } else {
                        ""
                    };
                    format!("accepted: lnd {}{by}", said(x.outcome()))
                }
            }
        }
    }
}

fn reply_without_version(source: gd_core::Source) -> Fact {
    fact(
        svc("lnd"),
        service_claim(
            "lnd",
            Observed::Seen(ServiceState::Running),
            unknown(FactUnknown::NoReply),
            Method::ServiceReply,
        ),
        source,
    )
}

fn lnd_reply(source: gd_core::Source) -> Fact {
    fact(
        svc("lnd"),
        running("lnd", "0.21.6-beta", Method::ServiceReply),
        source,
    )
}

/// R54's copy: an `External` CVE-2024-52911 with one listed version and a
/// `null` range list (Codex H1 r14).
fn null_ranges_bytes() -> Vec<u8> {
    let mut j = corpus_json(C52911);
    j["affected"][0]["versions"] = json!(["28.0"]);
    j["affected"][0]["ranges"] = Value::Null;
    j.to_string().into_bytes()
}

/// F5's second case: a new corpus record whose Lightning Terminal entry is fixed
/// at 0.15.0-alpha, beside an LND entry scoped to 32-bit or FAT32 builds, on a
/// Terminal whose word size and storage nobody stated. The LND entry answers
/// for the Terminal (it bundles LND) with `ScopeUnknown`, which is no
/// component answer, so only the verification step sees it.
fn lit_fix_behind_a_scope() -> Record {
    let mut j = corpus_json(TAPD);
    j["id"] = json!("x_test-lit-fix-behind-a-scope");
    j["affected"] = json!([
        {"package": {"ecosystem": "Go", "name": "github.com/lightninglabs/lightning-terminal"},
         "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.15.0-alpha"}]}]},
        {"package": {"ecosystem": "Go", "name": "github.com/lightningnetwork/lnd"},
         "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}],
         "database_specific": {"platform": "32-bit systems, or blocks stored on a FAT32 file system"}}
    ]);
    Record::__test_only_parse_as_new_corpus_record(j.to_string().as_bytes(), NewRecord::default())
        .unwrap()
}

// ------------------------------------------------------------ K.1

fn stage_cases() -> Vec<Case> {
    vec![
        kill(
            Mutant::R1,
            "base lab-old-synthetic x CVE-2024-3094",
            |r| on_base(r, OLD, XZ),
            UNKNOWN,
            NA,
        ),
        kill(
            Mutant::R2,
            "A x brontide",
            |r| on_variant(r, "A", BRONTIDE),
            UNKNOWN,
            NA,
        ),
        kill(
            Mutant::R3,
            "C x brontide",
            |r| on_variant(r, "C", BRONTIDE),
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R3,
            "base lab-regtest x CVE-2026-117349",
            |r| on_base(r, REGTEST, C117349),
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R4,
            "D5 x CVE-2026-117346",
            |r| on_variant(r, "D5", C117346),
            OUT,
            IN,
        ),
        kill(
            Mutant::R5,
            "D x CVE-2026-117346",
            |r| on_variant(r, "D", C117346),
            UNKNOWN,
            NA,
        ),
        kill(
            Mutant::R6,
            "G x the tapd advisory",
            |r| on_variant(r, "G", TAPD),
            IN,
            UNKNOWN,
        ),
        kill(
            Mutant::R7,
            "I x CVE-2024-52911",
            |r| on_variant(r, "I", C52911),
            IN,
            OUT,
        ),
        kill(
            Mutant::R8,
            "H x CVE-2024-52911",
            |r| on_variant(r, "H", C52911),
            UNKNOWN,
            NA,
        ),
        kill(
            Mutant::R9,
            "G2 x brontide",
            |r| on_variant(r, "G2", BRONTIDE),
            UNKNOWN,
            NA,
        ),
        kill(
            Mutant::R10,
            "core_from_subversion_is_an_interval: RPC-only Core 32.1 x CVE-2026-117349",
            |r| {
                let rpc = fact(
                    svc("bitcoin-core"),
                    running("bitcoin-core", "32.1", Method::ServiceReply),
                    fake(SensorId::BitcoindRpc),
                );
                let s = with_all_absent_but(
                    &["bitcoin-core"],
                    vec![host_64(), storage_on_setup(FsKind::Tmpfs), rpc],
                );
                answer_of(&answers_on(r, &s, C117349), &i_("bitcoin-core"))
            },
            "Unknown(CandidateIsAnInterval)",
            "Uncorroborated(NoClearingSource)",
        ),
        kill(
            Mutant::R11,
            "J x brontide",
            |r| on_variant(r, "J", BRONTIDE),
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R12,
            "nutshell_reads_pep440: 0.18.0rc1 x PYSEC-2025-89",
            |r| {
                let s = with_all_absent_but(&["nutshell"], vec![up("nutshell", "0.18.0rc1")]);
                label_on(r, &s, PYSEC)
            },
            IN,
            UNKNOWN,
        ),
        kill(
            Mutant::R13,
            "K x PYSEC-2025-89",
            |r| on_variant(r, "K", PYSEC),
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R14,
            "E2's pinned answer (Package inside strfry, NotChecked)",
            |r| {
                has(
                    &variant_answers(r, "E2", XZ),
                    &pkg("strfry"),
                    &EntryOutcome::PresenceUnknown(PresenceGap::NotChecked),
                )
            },
            "true",
            "false",
        ),
        kill(
            Mutant::R15,
            "E3 x CVE-2024-3094",
            |r| on_variant(r, "E3", XZ),
            IN,
            UNKNOWN,
        ),
        kill(
            Mutant::R16,
            "G2 x brontide",
            |r| on_variant(r, "G2", BRONTIDE),
            UNKNOWN,
            NA,
        ),
        kill(
            Mutant::R16,
            "G4 x brontide",
            |r| on_variant(r, "G4", BRONTIDE),
            UNKNOWN,
            NA,
        ),
        kill(
            Mutant::R17,
            "A2 x brontide",
            |r| on_variant(r, "A2", BRONTIDE),
            IN,
            UNKNOWN,
        ),
        kill(
            Mutant::R18,
            "P x CVE-2024-49379",
            |r| on_variant(r, "P", UMBREL),
            UNKNOWN,
            NA,
        ),
        kill(
            Mutant::R19,
            "D2 x CVE-2026-117346",
            |r| on_variant(r, "D2", C117346),
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R20,
            "D3 x CVE-2026-117346",
            |r| on_variant(r, "D3", C117346),
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R21,
            "M x CVE-2026-119757",
            |r| on_variant(r, "M", BTCPAY_CVE),
            UNKNOWN,
            NA,
        ),
        kill(
            Mutant::R22,
            "G3 x brontide",
            |r| on_variant(r, "G3", BRONTIDE),
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R23,
            "E4's pinned answer (Product xz-utils, IncompleteCoverage)",
            |r| {
                has(
                    &variant_answers(r, "E4", XZ),
                    &prod("xz-utils"),
                    &EntryOutcome::PresenceUnknown(PresenceGap::IncompleteCoverage),
                )
            },
            "true",
            "false",
        ),
        kill(
            Mutant::R23,
            "E5's pinned answer (Product xz-utils, IncompleteCoverage)",
            |r| {
                has(
                    &variant_answers(r, "E5", XZ),
                    &prod("xz-utils"),
                    &EntryOutcome::PresenceUnknown(PresenceGap::IncompleteCoverage),
                )
            },
            "true",
            "false",
        ),
        kill(
            Mutant::R24,
            "S1 x CVE-2026-119757",
            |r| on_variant(r, "S1", BTCPAY_CVE),
            UNKNOWN,
            NA,
        ),
        kill(
            Mutant::R25,
            "K5 x PYSEC-2025-89",
            |r| on_variant(r, "K5", PYSEC),
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R25,
            "S2 x CVE-2026-119757",
            |r| on_variant(r, "S2", BTCPAY_CVE),
            UNKNOWN,
            NA,
        ),
        kill(
            Mutant::R26,
            "G5 x brontide",
            |r| on_variant(r, "G5", BRONTIDE),
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R26,
            "G6 x brontide",
            |r| on_variant(r, "G6", BRONTIDE),
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R27,
            "D7 x CVE-2026-117346",
            |r| on_variant(r, "D7", C117346),
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R28,
            "D5 x CVE-2024-3094",
            |r| on_variant(r, "D5", XZ),
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R29,
            "E6's pinned answer (Package inside strfry, NotChecked)",
            |r| {
                has(
                    &variant_answers(r, "E6", XZ),
                    &pkg("strfry"),
                    &EntryOutcome::PresenceUnknown(PresenceGap::NotChecked),
                )
            },
            "true",
            "false",
        ),
        kill(
            Mutant::R30,
            "base lab-regtest x CVE-2024-49379",
            |r| on_base(r, REGTEST, UMBREL),
            UNKNOWN,
            NA,
        ),
        kill(
            Mutant::R30,
            "P2 x CVE-2024-49379",
            |r| on_variant(r, "P2", UMBREL),
            UNKNOWN,
            NA,
        ),
        kill(
            Mutant::R31,
            "base lab-regtest x CVE-2026-117349",
            |r| on_base(r, REGTEST, C117349),
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R32,
            "absence_needs_a_complete_search: coldcard NotFound from (LabManifest, Recorded)",
            |r| {
                let s = with_all_absent_but(
                    &["coldcard"],
                    vec![gone_from("coldcard", lab_src(UNIT), Method::ServiceReply)],
                );
                outcomes(&answers_on(r, &s, COLDCARD))
            },
            "PresenceUnknown(IncompleteCoverage)",
            "Absent",
        ),
        kill(
            Mutant::R33,
            "External CVE-2024-52911 with schema_version 1, Bitcoin Core absent",
            |r| {
                let copy = parsed(&external_copy(C52911, |j| j["schema_version"] = json!(1)));
                outcomes(&r.answers(&old_without_core(), &judge_b_products(), &copy))
            },
            "RecordUncertain",
            "Absent",
        ),
        kill(
            Mutant::R33,
            "External CVE-2024-52911 with schema_version null on lab-regtest",
            |r| {
                let copy = parsed(&external_copy(C52911, |j| {
                    j["schema_version"] = Value::Null
                }));
                r.label(&base_setup(REGTEST), &judge_b_products(), &copy)
                    .to_string()
            },
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R33,
            "M2 x CVE-2024-35202 (no kill: corpus copies differ from their schema_version row)",
            |r| on_variant(r, "M2", C35202),
            UNKNOWN,
            UNKNOWN,
        ),
        kill(
            Mutant::R33,
            "M3 x CVE-2024-35202 (no kill: corpus copies differ from their schema_version row)",
            |r| on_variant(r, "M3", C35202),
            UNKNOWN,
            UNKNOWN,
        ),
        kill(
            Mutant::R34,
            "fix_advice_uses_the_evaluators_reader: an unknown answer's named fixes",
            |r| {
                let json = r#"{"id":"x_test-1","modified":"2026-11-17T00:00:00Z","affected":[{"package":{"ecosystem":"Go","name":"github.com/lightningnetwork/lnd"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"v0.20.0-beta"}]}]}]}"#;
                let rec = Record::__test_only_parse_as_new_corpus_record(
                    json.as_bytes(),
                    NewRecord::default(),
                )
                .unwrap();
                let products = Products::reviewed().unwrap();
                let s = unit(vec![]);
                let ctx = Ctx::new(&s, &products, &rec);
                let entry = &rec.evaluated().affected[0];
                let outcome = EntryOutcome::Version(crate::range::unknown(
                    0,
                    Place::Entry,
                    UnknownReason::UnparseableBoundary,
                ));
                let fix = r.entry_fix(
                    &ctx,
                    entry,
                    Some(&cid("lnd")),
                    &outcome,
                    Some(&v("0.18.4-beta")),
                    RcEvidence::Reported,
                );
                entry_fix_text(&fix)
            },
            "NoneNamed",
            "NamedFixes([SeeAdvisory])",
        ),
        kill(
            Mutant::R35,
            "unauthenticated_versions_flag_but_never_clear: nutshell 0.21.0 beside a recorded conflict",
            |r| {
                let conflict = ff(
                    svc("nutshell"),
                    service_claim(
                        "nutshell",
                        Observed::Seen(ServiceState::Running),
                        unknown(FactUnknown::Conflict),
                        Method::UserEntered,
                    ),
                );
                let s =
                    with_all_absent_but(&["nutshell"], vec![up("nutshell", "0.21.0"), conflict]);
                answer_of(&answers_on(r, &s, PYSEC), &i_("nutshell"))
            },
            "Uncorroborated(SourcesDisagree)",
            "Unknown(InstalledVersionUnknown)",
        ),
        kill(
            Mutant::R36,
            "recorded_facts_witness_only_their_instance: storage on Setup",
            |r| {
                let tmpfs = fact(
                    Subject::Setup,
                    Claim::BlockStorage(Observed::Seen(FsKind::Tmpfs)),
                    lab_src(UNIT),
                );
                let s = with_all_absent_but(
                    &["bitcoin-core"],
                    vec![up("bitcoin-core", "32.1"), host_64(), tmpfs],
                );
                label_on(r, &s, C117346)
            },
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R37,
            "P3 x CVE-2024-49379",
            |r| on_variant(r, "P3", UMBREL),
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R38,
            "package_presence_needs_every_container: a recorded coldcard",
            |r| {
                let s = with_all_absent_but(
                    &["bitcoin-core", "core-lightning", "coldcard"],
                    vec![
                        up("bitcoin-core", "28.1"),
                        up("core-lightning", "25.09"),
                        xz_row("bitcoin-core", "none"),
                        xz_row("core-lightning", "none"),
                        gone_from("coldcard", lab_src(UNIT), Method::ServiceReply),
                    ],
                );
                answers_on(r, &s, XZ)
                    .iter()
                    .any(|x| x.subject() == &pkg("coldcard"))
                    .to_string()
            },
            "false",
            "true",
        ),
        kill(
            Mutant::R39,
            "K3 x PYSEC-2025-89",
            |r| on_variant(r, "K3", PYSEC),
            IN,
            UNKNOWN,
        ),
        kill(
            Mutant::R40,
            "every_version_clearance_is_sufficient: base lab-regtest x brontide",
            |r| {
                let s = base_setup(REGTEST);
                let p = judge_b_products();
                let rec = record(BRONTIDE);
                let blurred = kept_only(r, &s, &p, &rec);
                r.label(&setup(REGTEST, blurred), &p, &rec).to_string()
            },
            OUT,
            UNKNOWN,
        ),
        kill(
            Mutant::R41,
            "K6 x PYSEC-2025-89",
            |r| on_variant(r, "K6", PYSEC),
            IN,
            NA,
        ),
        kill(
            Mutant::R42,
            "K6 x PYSEC-2025-89",
            |r| on_variant(r, "K6", PYSEC),
            IN,
            UNKNOWN,
        ),
        kill(
            Mutant::R43,
            "scope_evidence_is_listed: the 64-bit-only corpus copy, blurred outside its listed facts",
            |r| {
                let rec = only_entry(0, "x_test-117346-64bit-only");
                let p = judge_b_products();
                let s = with_all_absent_but(
                    &["bitcoin-core"],
                    vec![up("bitcoin-core", "32.1"), host_64()],
                );
                let blurred = kept_only(r, &s, &p, &rec);
                outcomes(&r.answers(&unit(blurred), &p, &rec))
            },
            "Out",
            "ScopeUnknown { model: false }",
        ),
        kill(
            Mutant::R44,
            "absence_needs_a_complete_search: lnd b named by a chain fact only",
            |r| {
                let b = ff(
                    Subject::Service(inst("lnd", "b")),
                    Claim::Chain(Observed::Seen(Chain::Regtest)),
                );
                let s = with_all_absent_but(&["lnd"], vec![up("lnd", "0.21.6-beta"), b]);
                label_on(r, &s, BRONTIDE)
            },
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R44,
            "LB x brontide",
            |r| on_variant(r, "LB", BRONTIDE),
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R45,
            "package_presence_needs_every_container: conflicting rows in one container",
            |r| {
                let s = two_containers(vec![
                    xz_row("bitcoin-core", "none"),
                    xz_partial("bitcoin-core", Observed::Seen(v("5.6.1"))),
                ]);
                label_on(r, &s, XZ)
            },
            IN,
            UNKNOWN,
        ),
        kill(
            Mutant::R46,
            "scope_evidence_is_listed: the 32-bit-only copy beside an absent knots-test, blurred outside its listed facts",
            |r| {
                let rec = only_entry(1, "x_test-117346-32bit-only");
                let p = products_with(vec![knots_product()]);
                let s = with_all_absent_but(
                    &["bitcoin-core"],
                    vec![
                        up("bitcoin-core", "32.1"),
                        host_64(),
                        storage_on_setup(FsKind::Tmpfs),
                        gone("knots-test"),
                    ],
                );
                let blurred = kept_only(r, &s, &p, &rec);
                r.label(&unit(blurred), &p, &rec).to_string()
            },
            NA,
            UNKNOWN,
        ),
        kill(
            Mutant::R47,
            "absence_needs_a_complete_search: a seen xz version on an absent Lightning Terminal",
            |r| {
                let s = with_all_absent_but(
                    &["lnd"],
                    vec![
                        up("lnd", "0.21.6-beta"),
                        xz_partial("lightning-terminal", Observed::Seen(v("5.6.1"))),
                    ],
                );
                label_on(r, &s, BRONTIDE)
            },
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R48,
            "raw_disagreements_block: a raw methods-disagree note on lnd",
            |r| {
                let note = ff(
                    svc("lnd"),
                    Claim::BlindSpot {
                        area: Area::Services,
                        what: BlindSpotKind::MethodsDisagree,
                        hint: HintId::parse("hint").unwrap(),
                    },
                );
                let s =
                    with_all_absent_but(&["lnd"], vec![lnd_reply(fake(SensorId::LndRest)), note]);
                label_on(r, &s, BRONTIDE)
            },
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R48,
            "LM x brontide",
            |r| label_on(r, &lm(), BRONTIDE),
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::F1,
            "fix_advice_checks_every_entry: Core 28.1, 64-bit, FAT32 x CVE-2026-117346",
            |r| {
                let s = with_all_absent_but(
                    &["bitcoin-core"],
                    vec![
                        up("bitcoin-core", "28.1"),
                        host_64(),
                        storage_on_setup(FsKind::Fat32),
                    ],
                );
                advice_text(&r.fix(
                    &s,
                    &judge_b_products(),
                    &record(C117346),
                    &i_("bitcoin-core"),
                ))
            },
            "NoneVerified([29.5, 30.4, 31.2, 32.1])",
            "FixedIn(29.5)",
        ),
        kill(
            Mutant::F3,
            "fix_is_never_verified_on_an_uncertain_record: corpus CVE-2024-52911, schema_version null",
            |r| {
                let copy = parsed(&corpus_copy(C52911, |j| j["schema_version"] = Value::Null));
                advice_text(&r.fix(
                    &base_setup(OLD),
                    &judge_b_products(),
                    &copy,
                    &i_("bitcoin-core"),
                ))
            },
            "NoneVerified([29.0])",
            "FixedIn(29.0)",
        ),
        kill(
            Mutant::R49,
            "absence_on_lab_regtest_keeps_recorded_disagreements: package conflict (LXC)",
            |r| {
                let s = regtest_with_lit(Claim::Package {
                    product: cid("xz-utils"),
                    presence: unknown(FactUnknown::NotChecked),
                    version: unknown(FactUnknown::Conflict),
                });
                label_on(r, &s, BRONTIDE)
            },
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R49,
            "absence_on_lab_regtest_keeps_recorded_disagreements: service conflict (LSC)",
            |r| {
                let s = regtest_with_lit(service_claim(
                    "lightning-terminal",
                    unknown(FactUnknown::NotChecked),
                    unknown(FactUnknown::Conflict),
                    Method::UserEntered,
                ));
                label_on(r, &s, BRONTIDE)
            },
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R50,
            "stale_live_facts_are_refused: a kept fact of scan a in scan b",
            |r| {
                let id = setup_id(REGTEST);
                let a = Scan::begin(id.clone());
                let b = Scan::begin(id);
                let kept = lnd_reply(a.source(SensorId::LndRest));
                let own = reply_without_version(b.source(SensorId::LndRest));
                scan_result(r, r.for_scan(b, vec![own, kept.clone()]), &kept)
            },
            "refused: StaleLiveFact",
            "accepted: lnd Out, decided by the kept fact",
        ),
        kill(
            Mutant::F5,
            "G3 x the tapd advisory, Lightning Terminal (no kill: the bundle answers stop it first)",
            |r| {
                let g3 = variant("G3");
                advice_text(&r.fix(
                    &g3.setup(),
                    &g3.products,
                    &record(TAPD),
                    &i_("lightning-terminal"),
                ))
            },
            "NoneVerified([0.15.0-alpha])",
            "NoneVerified([0.15.0-alpha])",
        ),
        kill(
            Mutant::F5,
            "a Terminal fix beside an LND entry whose scope is unknown for the Terminal",
            |r| {
                let s = with_all_absent_but(
                    &["lightning-terminal"],
                    vec![up("lightning-terminal", "0.14.1-alpha")],
                );
                advice_text(&r.fix(
                    &s,
                    &judge_b_products(),
                    &lit_fix_behind_a_scope(),
                    &i_("lightning-terminal"),
                ))
            },
            "NoneVerified([0.15.0-alpha])",
            "FixedIn(0.15.0-alpha)",
        ),
        kill(
            Mutant::F4,
            "unverified_versions_do_not_choose_the_fix: LM x brontide, lnd",
            |r| advice_text(&r.fix(&lm(), &judge_b_products(), &record(BRONTIDE), &i_("lnd"))),
            "NoneVerified([0.20.0-beta])",
            "NoneNamed",
        ),
        kill(
            Mutant::R51,
            "lost_candidates_keep_every_search_open: a TooBig candidate list",
            |r| {
                let candidates: Vec<gd_core::CatalogId> = (0..33)
                    .map(|i| {
                        if i == 0 {
                            cid("lnd")
                        } else {
                            cid(&format!("product-{i}"))
                        }
                    })
                    .collect();
                let claim = Claim::Unrecognized {
                    runs_as: container("unknown"),
                    candidates,
                    version_label: None,
                    source_label: None,
                };
                let spot = Fact::new_or_blind_spot(
                    Subject::Host,
                    claim,
                    fake(SensorId::Fixture),
                    AT,
                    vec![],
                );
                let s = with_all_absent_but(&["lnd"], vec![up("lnd", "0.21.6-beta"), spot]);
                label_on(r, &s, BRONTIDE)
            },
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R52,
            "stale_live_facts_are_refused: a read-back copy of this scan's own fact",
            |r| {
                let d = Scan::begin(setup_id(REGTEST));
                let mine = lnd_reply(d.source(SensorId::LndRest));
                let back: Fact =
                    serde_json::from_str(&serde_json::to_string(&mine).unwrap()).unwrap();
                let own = reply_without_version(d.source(SensorId::LndRest));
                scan_result(r, r.for_scan(d, vec![own, back.clone()]), &back)
            },
            "refused: StaleLiveFact",
            "accepted: lnd Out, decided by the kept fact",
        ),
        kill(
            Mutant::R53,
            "absence_on_lab_regtest_keeps_recorded_disagreements: setting conflict",
            |r| {
                let s = regtest_with_lit(Claim::Setting {
                    key: SettingId::parse("option_enabled").unwrap(),
                    value: unknown(FactUnknown::Conflict),
                });
                label_on(r, &s, BRONTIDE)
            },
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R54,
            "null_hard_lists_are_refused: External CVE-2024-52911 with ranges null",
            |r| match r.read(&null_ranges_bytes()) {
                None => "refused".to_string(),
                Some(rec) => r
                    .label(&base_setup(OLD), &judge_b_products(), &rec)
                    .to_string(),
            },
            "refused",
            OUT,
        ),
        kill(
            Mutant::R55,
            "entry_fields_are_pinned: CVE-2024-35202 with a platform added",
            |r| {
                let copy = parsed(&corpus_copy(C35202, |j| {
                    j["affected"][0]["database_specific"] = json!({"platform": "x-probe-a"})
                }));
                r.label(&base_setup(OLD), &judge_b_products(), &copy)
                    .to_string()
            },
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R55,
            "entry_fields_are_pinned (h7): CVE-2026-117346 entry 0 given entry 1's platform, entry 1's answer",
            |r| {
                let copy = parsed(&corpus_copy(C117346, |j| {
                    let narrow = j["affected"][1]["database_specific"]["platform"].clone();
                    j["affected"][0]["database_specific"]["platform"] = narrow;
                }));
                r.answers(&base_setup(OLD), &judge_b_products(), &copy)
                    .iter()
                    .filter(|a| a.entry() == 1 && !a.from_file())
                    .map(|a| said(a.outcome()))
                    .collect::<Vec<_>>()
                    .join(", ")
            },
            "RecordUncertain",
            "ScopeExcluded",
        ),
        kill(
            Mutant::R56,
            "entry_fields_are_pinned: CVE-2024-52911 with BTCPay's package",
            |r| {
                let copy = parsed(&corpus_copy(C52911, |j| {
                    j["affected"][0]["package"]["name"] =
                        json!("https://github.com/btcpayserver/btcpayserver")
                }));
                r.label(&base_setup(OLD), &judge_b_products(), &copy)
                    .to_string()
            },
            IN,
            UNKNOWN,
        ),
        kill(
            Mutant::R56,
            "entry_fields_are_pinned: CVE-2024-52911 with no entries",
            |r| {
                let copy = parsed(&corpus_copy(C52911, |j| j["affected"] = json!([])));
                r.label(&base_setup(OLD), &judge_b_products(), &copy)
                    .to_string()
            },
            IN,
            UNKNOWN,
        ),
        kill(
            Mutant::R57,
            "entry_fields_are_pinned: CVE-2024-35202 with a withdrawal added",
            |r| {
                let copy = parsed(&corpus_copy(C35202, |j| {
                    j["withdrawn"] = json!("2026-11-01T00:00:00Z")
                }));
                r.label(&base_setup(OLD), &judge_b_products(), &copy)
                    .to_string()
            },
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R58,
            "entry_fields_are_pinned: External CVE-2024-52911 with ranges misspelled and 28.0 listed",
            |r| {
                let copy = parsed(&external_copy(C52911, |j| {
                    let ranges = j["affected"][0]
                        .as_object_mut()
                        .unwrap()
                        .remove("ranges")
                        .unwrap();
                    j["affected"][0]["range"] = ranges;
                    j["affected"][0]["versions"] = json!(["28.0"]);
                }));
                r.label(&base_setup(OLD), &judge_b_products(), &copy)
                    .to_string()
            },
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R59,
            "entry_fields_are_pinned: CVE-2024-35202 with its range widened to 29.0",
            |r| {
                let copy = parsed(&corpus_copy(
                    C35202,
                    |j| j["affected"][0]["ranges"] = json!([{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "29.0"}]}]),
                ));
                r.label(&base_setup(OLD), &judge_b_products(), &copy)
                    .to_string()
            },
            IN,
            UNKNOWN,
        ),
        kill(
            Mutant::R60,
            "entry_fields_are_pinned: CVE-2024-35202 with an unreviewed entry key",
            |r| {
                let copy = parsed(&corpus_copy(C35202, |j| {
                    j["affected"][0]["database_specific"] = json!({"x_probe": 1})
                }));
                r.label(&base_setup(OLD), &judge_b_products(), &copy)
                    .to_string()
            },
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R61,
            "entry_fields_are_pinned: CVE-2024-35202 with entry 0's database_specific a number",
            |r| {
                let copy = parsed(&corpus_copy(C35202, |j| {
                    j["affected"][0]["database_specific"] = json!(1)
                }));
                r.label(&base_setup(OLD), &judge_b_products(), &copy)
                    .to_string()
            },
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R62,
            "entry_fields_are_pinned: CVE-2026-117346 with entry 0's platform a number",
            |r| {
                let copy = parsed(&corpus_copy(C117346, |j| {
                    j["affected"][0]["database_specific"]["platform"] = json!(1)
                }));
                r.label(&base_setup(OLD), &judge_b_products(), &copy)
                    .to_string()
            },
            IN,
            UNKNOWN,
        ),
        kill(
            Mutant::R63,
            "entry_fields_are_pinned: CVE-2024-52911 renamed CVE-2024-52912 with BTCPay's package",
            |r| {
                let copy = parsed(&corpus_copy(C52911, |j| {
                    j["affected"][0]["package"]["name"] =
                        json!("https://github.com/btcpayserver/btcpayserver");
                    j["id"] = json!("CVE-2024-52912");
                }));
                r.label(&base_setup(OLD), &judge_b_products(), &copy)
                    .to_string()
            },
            IN,
            UNKNOWN,
        ),
        kill(
            Mutant::R64,
            "entry_fields_are_pinned: the tapd advisory with entry 1 removed, answer count",
            |r| {
                let copy = parsed(&corpus_copy(TAPD, |j| {
                    j["affected"].as_array_mut().unwrap().remove(1);
                }));
                r.answers(&base_setup(OLD), &judge_b_products(), &copy)
                    .len()
                    .to_string()
            },
            "3",
            "4",
        ),
        kill(
            Mutant::R64,
            "entry_fields_are_pinned: CVE-2024-52911 with a withdrawal added, answer count",
            |r| {
                let copy = parsed(&corpus_copy(C52911, |j| {
                    j["withdrawn"] = json!("2026-11-01T00:00:00Z")
                }));
                r.answers(&base_setup(OLD), &judge_b_products(), &copy)
                    .len()
                    .to_string()
            },
            "1",
            "2",
        ),
        kill(
            Mutant::R65,
            "entry_fields_are_pinned: CVE-2024-35202 with only its id changed",
            |r| {
                let copy = parsed(&corpus_copy(C35202, |j| j["id"] = json!("review-marker")));
                r.label(&base_setup(OLD), &judge_b_products(), &copy)
                    .to_string()
            },
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R66,
            "entry_fields_are_pinned: External CVE-2024-52911 with entry 0's database_specific a string, lab-regtest",
            |r| {
                let copy = parsed(&external_copy(C52911, |j| {
                    j["affected"][0]["database_specific"] = json!("x")
                }));
                r.label(&base_setup(REGTEST), &judge_b_products(), &copy)
                    .to_string()
            },
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R67,
            "record_gaps_never_clear: External CVE-2026-117346 with entry 1's database_specific a string, entry 1's answer",
            |r| {
                let copy = parsed(&external_copy(C117346, |j| {
                    j["affected"][1]["database_specific"] = json!("x")
                }));
                r.answers(&base_setup(OLD), &judge_b_products(), &copy)
                    .iter()
                    .filter(|a| a.entry() == 1)
                    .map(|a| said(a.outcome()))
                    .collect::<Vec<_>>()
                    .join(", ")
            },
            "In",
            "ScopeUnknown { model: false }",
        ),
        kill(
            Mutant::R68,
            "entry_fields_are_pinned: External CVE-2024-52911 plus a Terminal entry fixed at not-a-release, lab-regtest",
            |r| {
                let copy = parsed(&external_copy(C52911, |j| {
                    j["affected"].as_array_mut().unwrap().push(json!({
                        "package": {"ecosystem": "Go", "name": "github.com/lightninglabs/lightning-terminal"},
                        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "not-a-release"}]}]
                    }))
                }));
                r.label(&base_setup(REGTEST), &judge_b_products(), &copy)
                    .to_string()
            },
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R69,
            "external_ranges_the_evaluator_cannot_read_are_damage: the Terminal entry fixed at an empty string, lab-regtest",
            |r| {
                let copy = parsed(&external_copy(C52911, |j| {
                    j["affected"].as_array_mut().unwrap().push(lit_entry(json!([
                        {"introduced": "0"}, {"fixed": ""}
                    ])))
                }));
                r.label(&base_setup(REGTEST), &judge_b_products(), &copy)
                    .to_string()
            },
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R69,
            "external_ranges_the_evaluator_cannot_read_are_damage: a Terminal range that closes below its opening, lab-regtest",
            |r| {
                let copy = parsed(&external_copy(C52911, |j| {
                    j["affected"].as_array_mut().unwrap().push(lit_entry(json!([
                        {"introduced": "0.15.0-alpha"}, {"fixed": "0.14.0-alpha"}
                    ])))
                }));
                r.label(&base_setup(REGTEST), &judge_b_products(), &copy)
                    .to_string()
            },
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::R70,
            "setup_wide_notes_reach_a_storage_clearance: a raw Containers note on Setup beside a recorded tmpfs",
            |r| {
                let s = with_all_absent_but(
                    &["bitcoin-core"],
                    vec![
                        up("bitcoin-core", "32.1"),
                        host_64(),
                        fact(
                            svc("bitcoin-core"),
                            Claim::BlockStorage(Observed::Seen(FsKind::Tmpfs)),
                            lab_src(UNIT),
                        ),
                        ff(
                            Subject::Setup,
                            Claim::BlindSpot {
                                area: Area::Containers,
                                what: BlindSpotKind::MethodsDisagree,
                                hint: HintId::parse("hint").unwrap(),
                            },
                        ),
                    ],
                );
                label_on(r, &s, C117346)
            },
            UNKNOWN,
            OUT,
        ),
        kill(
            Mutant::F6,
            "unverified_versions_do_not_choose_the_fix: lnd 0.18.4, which the channel scheme can't read",
            |r| {
                let s = with_all_absent_but(&["lnd"], vec![up("lnd", "0.18.4")]);
                advice_text(&r.fix(&s, &judge_b_products(), &record(BRONTIDE), &i_("lnd")))
            },
            "NoneVerified([0.20.0-beta])",
            "FixedIn(0.20.0-beta)",
        ),
    ]
}

/// A Lightning Terminal entry (`SEMVER`) with these events.
fn lit_entry(events: Value) -> Value {
    json!({
        "package": {"ecosystem": "Go", "name": "github.com/lightninglabs/lightning-terminal"},
        "ranges": [{"type": "SEMVER", "events": events}]
    })
}

// ------------------------------------------------------------ K.2

fn row_cases() -> Vec<RowCase> {
    vec![
        row(
            0,
            "base lab-old-synthetic x CVE-2024-35202",
            |r| on_base(r, OLD, C35202),
            OUT,
            UNKNOWN,
        ),
        row(
            1,
            "base lab-regtest x CVE-2024-52911",
            |r| on_base(r, REGTEST, C52911),
            OUT,
            UNKNOWN,
        ),
        row(
            2,
            "L x brontide",
            |r| on_variant(r, "L", BRONTIDE),
            OUT,
            UNKNOWN,
        ),
        row(
            3,
            "unit: Core Lightning 26.06.9 from (ClnRest, Live) x x_cln",
            |r| {
                let reply = fact(
                    svc("core-lightning"),
                    running("core-lightning", "26.06.9", Method::ServiceReply),
                    live(SensorId::ClnRest),
                );
                let s = with_all_absent_but(&["core-lightning"], vec![reply]);
                answer_of(&answers_on(r, &s, CLN), &i_("core-lightning"))
            },
            "Out",
            "Uncorroborated(NoClearingSource)",
        ),
        row(
            4,
            "D7 x CVE-2026-117349",
            |r| on_variant(r, "D7", C117349),
            OUT,
            UNKNOWN,
        ),
        row(
            5,
            "base lab-old-synthetic x CVE-2026-119757",
            |r| on_base(r, OLD, BTCPAY_CVE),
            NA,
            UNKNOWN,
        ),
        row(
            6,
            "base lab-regtest x CVE-2026-119757",
            |r| on_base(r, REGTEST, BTCPAY_CVE),
            NA,
            UNKNOWN,
        ),
        row(
            7,
            "base lab-old-synthetic x the Coldcard record",
            |r| on_base(r, OLD, COLDCARD),
            NA,
            UNKNOWN,
        ),
        row(
            8,
            "D5 x CVE-2024-3094, Bitcoin Core's container",
            |r| answer_of(&variant_answers(r, "D5", XZ), &pkg("bitcoin-core")),
            "Out",
            "Uncorroborated(NoClearingSource)",
        ),
        row(
            9,
            "base lab-old-synthetic x CVE-2024-49379",
            |r| on_base(r, OLD, UMBREL),
            NA,
            UNKNOWN,
        ),
        row(
            10,
            "unit: umbrelOS 1.2.2 (Fixture, Fake) x CVE-2024-49379",
            |r| {
                let s = unit(vec![ff(
                    Subject::Setup,
                    Claim::Platform {
                        id: cid("umbrelos"),
                        version: Observed::Seen(v("1.2.2")),
                    },
                )]);
                answer_of(
                    &answers_on(r, &s, UMBREL),
                    &AnswerSubject::Platform(cid("umbrelos")),
                )
            },
            "Out",
            "Uncorroborated(NoClearingSource)",
        ),
        row(
            11,
            "D5 x CVE-2026-117346 (word size)",
            |r| on_variant(r, "D5", C117346),
            OUT,
            UNKNOWN,
        ),
        row(
            12,
            "D5 x CVE-2026-117346 (block storage)",
            |r| on_variant(r, "D5", C117346),
            OUT,
            UNKNOWN,
        ),
        row(
            13,
            "recorded_facts_witness_only_their_instance: storage on Service(bitcoin-core)",
            |r| {
                let tmpfs = fact(
                    svc("bitcoin-core"),
                    Claim::BlockStorage(Observed::Seen(FsKind::Tmpfs)),
                    lab_src(UNIT),
                );
                let s = with_all_absent_but(
                    &["bitcoin-core"],
                    vec![up("bitcoin-core", "32.1"), host_64(), tmpfs],
                );
                label_on(r, &s, C117346)
            },
            OUT,
            UNKNOWN,
        ),
        // Rows 15 to 19 decide conditions and the history gate (M8a): their
        // cases read the verdict.
        row(
            14,
            "base lab-old-synthetic x DNS (the setup's regtest chain)",
            |r| verdict_labels(r, OLD, DNS),
            "not-affected/not-met",
            "possibly-affected/unknown",
        ),
        row(
            15,
            "base lab-regtest x DNS (lnd's recorded chain; lnd out of range)",
            |r| verdict_labels(r, REGTEST, DNS),
            "not-affected/not-met",
            "not-affected/unknown",
        ),
        row(
            16,
            "base lab-old-synthetic x CVE-2025-62859 (the peers row; Core 28.1 in range)",
            |r| verdict_labels(r, OLD, C62859),
            "not-affected/not-met",
            "possibly-affected/unknown",
        ),
        row(
            16,
            "base lab-regtest x CVE-2025-62859 (the recorded setup's peers row)",
            |r| verdict_labels(r, REGTEST, C62859),
            "not-affected/not-met",
            "not-affected/unknown",
        ),
        row(
            17,
            "base lab-old-synthetic x the Coldcard record (the seed row)",
            |r| verdict_labels(r, OLD, COLDCARD),
            "not-affected/not-met",
            "possibly-affected/unknown",
        ),
        row(
            17,
            "base lab-regtest x the Coldcard record (the seed row)",
            |r| verdict_labels(r, REGTEST, COLDCARD),
            "not-affected/not-met",
            "possibly-affected/unknown",
        ),
        row(
            18,
            "cond_port_exposed_to_internet: Alby Hub's 8080/TCP Localhost (Fixture, Fake)",
            |r| {
                let localhost = ff(
                    svc("alby-hub"),
                    Claim::Exposure {
                        port: 8080,
                        proto: gd_core::Proto::Tcp,
                        reach: Observed::Seen(gd_core::Reach::Localhost),
                    },
                );
                let s =
                    with_all_absent_but(&["alby-hub"], vec![up("alby-hub", "1.7.0"), localhost]);
                let v = verdict_on(r, &s, &judge_b_products(), &record(ALBY));
                let alby = v
                    .subjects
                    .iter()
                    .find(|s| s.subject == i_("alby-hub"))
                    .unwrap();
                let call = alby.conditions.calls.iter().find(|c| c.index == 1).unwrap();
                call.value.label().to_string()
            },
            "not-met",
            "unknown",
        ),
    ]
}

/// A base pair's result and condition label on one pipeline (rows 15 to 19).
fn verdict_labels(run: &Run, id: &str, advisory: &str) -> String {
    let v = verdict_on(run, &base_setup(id), &judge_b_products(), &record(advisory));
    format!("{}/{}", v.result.label(), v.condition.label())
}

// ------------------------------------------------------------ the tests

#[test]
fn the_copy_equals_the_real_pipeline() {
    let copy = Pipe::unswitched();
    let mut pairs = 0;
    for j in judged() {
        for r in &j.records {
            let real = version_answers(&j.setup, &j.products, r);
            let ours = copy.answers(&j.setup, &j.products, r);
            assert_eq!(ours, real, "{} x {:?}", j.name, r.reviewed_id());
            assert_eq!(
                copy.fold(&ours),
                combine_entries(&real),
                "{} x {:?}",
                j.name,
                r.reviewed_id()
            );
            pairs += 1;
        }
    }
    let products = judge_b_products();
    let mut fixes = 0;
    for id in [OLD, REGTEST] {
        let s = base_setup(id);
        for r in corpus() {
            let subjects: BTreeSet<AnswerSubject> = version_answers(&s, &products, &r)
                .iter()
                .filter(|a| !a.from_file())
                .map(|a| a.subject().clone())
                .collect();
            for subject in subjects {
                assert_eq!(
                    copy.fix(&s, &products, &r, &subject),
                    Advice::of(crate::scope::fix_for_subject(&s, &products, &r, &subject)),
                    "{id} x {:?} {subject:?}",
                    r.reviewed_id()
                );
                fixes += 1;
            }
        }
    }
    println!("The copy equals the real pipeline on {pairs} pairs and {fixes} fixes");
    assert!(pairs > 1_000);
}

#[test]
fn version_mutants_each_fail_their_check() {
    let unswitched = Pipe::unswitched();
    let mut failures = Vec::new();
    let mut killed: BTreeSet<Mutant> = BTreeSet::new();
    let cases = stage_cases();
    for c in &cases {
        let mutant = Pipe::with(c.mutant);
        let real = (c.read)(&Run::Real);
        let copy = (c.read)(&Run::Copied(&unswitched));
        let moved = (c.read)(&Run::Copied(&mutant));
        if copy != real {
            failures.push(format!(
                "{:?}, {}: the unswitched copy gives {copy}, the matcher {real}",
                c.mutant, c.name
            ));
        }
        if real != c.correct || moved != c.mutated {
            failures.push(format!(
                "{:?}, {}: correct {real} (ledger {}), mutant {moved} (ledger {})",
                c.mutant, c.name, c.correct, c.mutated
            ));
        } else if real != moved {
            killed.insert(c.mutant);
        }
    }
    let survivors: Vec<Mutant> = ALL
        .iter()
        .copied()
        .filter(|m| !killed.contains(m))
        .collect();
    println!(
        "Stage mutants killed: {}/{} ({} of them restated: {RESTATED:?}, whose ledger form is equivalent)",
        killed.len(),
        ALL.len(),
        RESTATED.len()
    );
    assert!(failures.is_empty(), "{failures:#?}");
    assert!(survivors.is_empty(), "no case kills {survivors:?}");
    assert_eq!(killed.len(), 75);
}

#[test]
fn allowlist_rows_each_matter() {
    let unswitched = Pipe::unswitched();
    let mut failures = Vec::new();
    let mut killed: BTreeSet<usize> = BTreeSet::new();
    for c in row_cases() {
        let without = Pipe::without_row(c.row);
        let real = (c.read)(&Run::Real);
        let copy = (c.read)(&Run::Copied(&unswitched));
        let moved = (c.read)(&Run::Copied(&without));
        if copy != real {
            failures.push(format!(
                "row {}, {}: the unswitched copy gives {copy}, the matcher {real}",
                c.row + 1,
                c.name
            ));
        }
        if real != c.correct || moved != c.mutated || real == moved {
            failures.push(format!(
                "row {}, {}: with the row {real} (ledger {}), without it {moved} (ledger {})",
                c.row + 1,
                c.name,
                c.correct,
                c.mutated
            ));
        } else {
            killed.insert(c.row);
        }
    }
    println!(
        "Allowlist-row mutants killed: {} of {}",
        killed.len(),
        CLEARING_ALLOWLIST.len()
    );
    assert!(failures.is_empty(), "{failures:#?}");
    assert_eq!(killed.len(), CLEARING_ALLOWLIST.len());
    assert_eq!(killed.len(), 19);
}

#[test]
fn every_allowlist_row_has_a_case() {
    let cases = row_cases();
    let rows: BTreeSet<usize> = cases.iter().map(|c| c.row).collect();
    assert_eq!(
        rows,
        (0..CLEARING_ALLOWLIST.len()).collect::<BTreeSet<_>>(),
        "a new allowlist row needs a case here"
    );
    // Cases are listed in row order.
    assert!(cases.windows(2).all(|w| w[0].row <= w[1].row));
    // Rows 15 to 19 are the verdict's: the chain twice, a setting, the seed
    // history and exposure; their cases read the verdict (M8a).
    let verdict_rows: Vec<ClearingClaim> = (14..19).map(|k| CLEARING_ALLOWLIST[k].claim).collect();
    assert_eq!(
        verdict_rows,
        [
            ClearingClaim::Chain,
            ClearingClaim::Chain,
            ClearingClaim::Setting,
            ClearingClaim::SeedHistory,
            ClearingClaim::Exposure,
        ]
    );
}
