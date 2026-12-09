//! Guard Dog's reviewed advisory corpus, compiled in: the only production
//! source of [`Source::GuardDogCorpus`](crate::Source) records. Provenance is
//! conferred here, never passed in by a caller.
//!
//! The list is the 23 files of `advisories/corpus/`, sorted;
//! `reviewed_corpus_matches_the_directory` checks names and bytes.

use crate::scope::Intake;

macro_rules! file {
    ($stem:literal) => {
        (
            $stem,
            include_bytes!(concat!("../../../advisories/corpus/", $stem, ".json")) as &[u8],
        )
    };
}

/// (stem, bytes) of every corpus file, sorted by stem. The stem is the id the
/// file must carry.
pub(crate) const FILES: &[(&str, &[u8])] = &[
    file!("CVE-2024-3094"),
    file!("CVE-2024-35202"),
    file!("CVE-2024-38359"),
    file!("CVE-2024-49379"),
    file!("CVE-2024-52911"),
    file!("CVE-2024-52922"),
    file!("CVE-2025-46598"),
    file!("CVE-2025-62859"),
    file!("CVE-2025-62861"),
    file!("CVE-2026-117346"),
    file!("CVE-2026-117349"),
    file!("CVE-2026-119757"),
    file!("GHSA-wj92-jhwh-85j5"),
    file!("PYSEC-2025-89"),
    file!("x_alby-hub-2026-09-internet-exposed-takeover"),
    file!("x_btcpay-2026-v2.4.7-85-security-findings"),
    file!("x_cln-2026-v26.06.8-unspecified-vulnerabilities"),
    file!("x_coinkite-2026-07-coldcard-weak-seed-entropy"),
    file!("x_fedimint-2026-v0.11.2-security-fixes"),
    file!("x_lightning-labs-2026-lnd-brontide-write-allocation-oom"),
    file!("x_lightning-labs-2026-lnd-dns-bootstrap-type-assertion-panic"),
    file!("x_lightning-labs-2026-lnd-gossip-validation-barrier-stall"),
    file!("x_lightning-labs-2026-lnd-tapd-cancelled-htlc-marked-settled"),
];

/// Every reviewed record, parsed as Guard Dog's corpus with its file stem as the
/// expected id. A refused file is still an intake (with its reviewed record).
pub fn reviewed() -> Vec<Intake> {
    FILES
        .iter()
        .map(|(stem, bytes)| Intake::from_corpus_file(bytes, stem))
        .collect()
}

/// Test accessor: the embedded files as (stem, bytes), for the check that they
/// equal the directory.
#[doc(hidden)]
pub fn __test_only_files() -> Vec<(&'static str, &'static [u8])> {
    FILES.to_vec()
}
