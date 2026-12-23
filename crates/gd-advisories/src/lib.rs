//! Guard Dog's advisory intake.
//!
//! Phase 2.1, step 1: OSV 1.9.2 records become bounded typed data with their
//! provenance and explicit gaps ([`parse_advisory`]), and package names get one
//! canonical form ([`canonical_package`]). This crate is pure: no network, no
//! files, no clock, no subprocess, no AI. Range evaluation ([`evaluate_entry`]) and the
//! SemVer, Go tag, Bitcoin Core, channel, CalVer, git-describe and PEP 440
//! schemes are here; the product dispatch ([`version_answers`], [`pair_version`])
//! is the one entry point the scanner uses, the conditions of Guard Dog's own
//! advisories are read in three values ([`evaluate_conditions`]), and the
//! verdict says affected, possibly affected or not affected, per subject and
//! for the pair ([`match_pair`], [`verdicts`]). [`severity()`] reads the vendor's
//! rating from a reviewed advisory. [`findings`] attaches delivery and fix
//! advice to each subject at risk. No public function accepts an outcome.
//!
//! Outcomes are read-only: nothing outside this crate can build one, edit one,
//! or call the folds that make one.
//!
//! ```compile_fail
//! // An answer can't be built with a literal.
//! let a = gd_advisories::EntryAnswer { entry: 0 };
//! ```
//!
//! ```compile_fail
//! // A witness can't be built with a literal.
//! let d = gd_advisories::DecidingFact { clears: true };
//! ```
//!
//! ```compile_fail
//! // Presence can't be built with a literal.
//! let p = gd_advisories::ProductPresence { proved_absent: true };
//! ```
//!
//! ```compile_fail
//! // A located item can't be built with a literal.
//! let l = gd_advisories::Located { running: true };
//! ```
//!
//! ```compile_fail
//! // A verified fix can't be built outside the crate.
//! let f = gd_advisories::VerifiedFix { version: gd_advisories::FixVersion::SeeAdvisory };
//! ```
//!
//! ```compile_fail
//! // A field of an answer can't be assigned.
//! fn edit(mut a: gd_advisories::EntryAnswer) { a.outcome = gd_advisories::EntryOutcome::Absent; }
//! ```
//!
//! ```compile_fail
//! // A witness's field can't be assigned.
//! fn edit(mut d: gd_advisories::DecidingFact) { d.clears = true; }
//! ```
//!
//! ```compile_fail
//! // Presence's field can't be assigned.
//! fn edit(mut p: gd_advisories::ProductPresence) { p.proved_absent = true; }
//! ```
//!
//! ```compile_fail
//! // A located item's field can't be assigned.
//! fn edit(mut l: gd_advisories::Located) { l.running = true; }
//! ```
//!
//! ```compile_fail
//! // The fold is crate-private.
//! let v = gd_advisories::combine_entries(&[]);
//! ```
//!
//! ```compile_fail
//! // The clearing gate is crate-private.
//! let _ = gd_advisories::clearing_witnesses;
//! ```
//!
//! ```compile_fail
//! // An intake is built only by its own constructors.
//! let i = gd_advisories::Intake { inner: todo!() };
//! ```
//!
//! ```compile_fail
//! // One scan builds one setup: the scan is consumed.
//! let id = gd_core::SetupId::parse("lab-regtest").unwrap();
//! let scan = gd_core::Scan::begin(id);
//! let a = gd_advisories::Setup::for_scan(scan, Vec::new());
//! let b = gd_advisories::Setup::for_scan(scan, Vec::new());
//! ```
//!
//! ```compile_fail
//! // A condition call can't be built with a literal.
//! let c = gd_advisories::ConditionCall { index: 0 };
//! ```
//!
//! ```compile_fail
//! // A condition report's verdict can't be assigned.
//! fn edit(mut r: gd_advisories::ConditionReport) { r.required = gd_advisories::Tri::True; }
//! ```
//!
//! ```compile_fail
//! // A condition call's value can't be assigned.
//! fn edit(mut c: gd_advisories::ConditionCall) { c.value = gd_advisories::Tri::False; }
//! ```
//!
//! ```compile_fail
//! // The verdict fold is crate-private.
//! let _ = gd_advisories::combine;
//! ```
//!
//! ```compile_fail
//! // A fold result can't be built with a literal.
//! let c = gd_advisories::Combined { result: gd_advisories::Verdict::NotAffected };
//! ```
//!
//! ```compile_fail
//! // A fold result's verdict can't be assigned.
//! fn edit(mut c: gd_advisories::Combined) { c.result = gd_advisories::Verdict::NotAffected; }
//! ```
//!
//! ```compile_fail
//! // A history gate can't be built with a literal.
//! let h = gd_advisories::HistoryGate { state: todo!() };
//! ```
//!
//! ```compile_fail
//! // A subject verdict can't be built with a literal.
//! let v = gd_advisories::SubjectVerdict { cleared_by: Vec::new() };
//! ```
//!
//! ```compile_fail
//! // A pair verdict can't be built with a literal.
//! let v = gd_advisories::PairVerdict { questions: Vec::new() };
//! ```
//!
//! ```compile_fail
//! // A pair verdict's result can't be assigned.
//! fn edit(mut v: gd_advisories::PairVerdict) { v.result = gd_advisories::Verdict::NotAffected; }
//! ```
//!
//! ```compile_fail
//! // A caller can't make a severity call.
//! let s = gd_advisories::SeverityCall { level: gd_advisories::SeverityLevel::Low, stated: true };
//! ```
//!
//! ```compile_fail
//! // A caller can't lower the level.
//! fn edit(mut s: gd_advisories::SeverityCall) { s.level = gd_advisories::SeverityLevel::Low; }
//! ```
//!
//! ```compile_fail
//! // A caller can't mark a rating as stated.
//! fn edit(mut s: gd_advisories::SeverityCall) { s.stated = true; }
//! ```
//!
//! ```compile_fail
//! // The sendable advisory id cannot be replaced with a local id.
//! fn edit(mut f: gd_advisories::Finding) { f.shown_advisory = f.advisory().cloned(); }
//! ```
//!
//! ```compile_fail
//! // The caller cannot suppress findings by editing the report.
//! fn edit(mut r: gd_advisories::MatchReport) { r.findings.clear(); }
//! ```
//!
//! ```compile_fail
//! // Only the matcher decides whether to honour a withdrawal.
//! fn edit(mut w: gd_advisories::Withdrawal) { w.honoured = true; }
//! ```
//!
//! ```compile_fail
//! // A caller cannot change the provenance of a refusal.
//! fn edit(mut r: gd_advisories::RefusedRecord) { r.source = gd_advisories::Source::GuardDogCorpus; }
//! ```
//!
//! ```compile_fail
//! // A borrowed scan is not a scan.
//! let id = gd_core::SetupId::parse("lab-regtest").unwrap();
//! let scan = gd_core::Scan::begin(id);
//! let a = gd_advisories::Setup::for_scan(&scan, Vec::new());
//! ```

mod condition;
pub mod corpus;
mod finding;
mod matcher;
mod osv;
mod package;
mod pins;
mod range;
mod scope;
mod severity;
mod version;

pub use condition::{
    CONDITION_NAMES, ConditionCall, ConditionName, ConditionReport, ConditionScope, SUBJECTS,
    SubjectRow, condition_setting, evaluate_conditions, setting_key,
};
pub use finding::{Delivery, Finding, MatchReport, RefusedRecord, Withdrawal, findings};
pub use matcher::{
    Combined, HISTORY_BOUND, HistoryGate, PairVerdict, SubjectVerdict, Verdict, WITHHELD_BY_VENDOR,
    history_gate, match_pair, verdicts, withheld,
};
pub use osv::{
    Advisory, AdvisoryId, AffectedEntry, Curation, Event, Gap, GapKind, MAX_AFFECTED, MAX_DEPTH,
    MAX_GAPS, MAX_RANGES_AND_EVENTS, MAX_RECORD_BYTES, MAX_VERSION_BYTES, MAX_VERSIONS, OsvError,
    Package, Range, RangeKind, Reference, ReferenceKind, Refusal, Scope, Severity, SeverityKind,
    Source, Timestamp, parse_advisory, parse_advisory_from,
};
pub use package::{Ecosystem, MAX_PACKAGE_NAME, PackageError, PackageKey, canonical_package};
pub use range::{Location, Place, UnknownReason, VersionEvidence, evaluate_entry};
pub use scope::{
    AllowRow, AnswerSubject, CLEARING_ALLOWLIST, ClearingClaim, Component, DecidingFact,
    EntryAnswer, EntryFix, EntryOutcome, FactRef, FixAdvice, FixVersion, GATE_FIELDS, Intake,
    Located, NewRecord, PairVersion, PresenceGap, Product, ProductKind, ProductPresence, Products,
    Record, SchemeChoice, ScopeError, Setup, Tri, UncorroboratedReason, VerifiedFix,
    display_shaped, fix_for_subject, may_clear, pair_version, presence, rc_evidence,
    version_answers,
};
pub use severity::{SeverityCall, SeverityLevel, severity};
pub use version::{
    BitcoinCore, Calver, Candidate, Channel, ChannelScheme, ChannelVersion, ClnVersion, Commit,
    CoreVersion, Described, GitDescribe, GoTag, Pep440, Pep440Version, RcEvidence, SemVer,
    SemVerVersion, TagVersion, VersionError, VersionScheme, evaluate_channel_entry,
};

// The stage mutants (`scope::mutants`, unit tests only) read the Judge B
// fixture through the integration tests' own reader, which names this crate.
#[cfg(test)]
extern crate self as gd_advisories;
