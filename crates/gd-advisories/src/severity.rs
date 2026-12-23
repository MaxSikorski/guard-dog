//! Vendor severity for a reviewed advisory. OSV scores play no part in it.

use serde_json::Value;

use crate::osv::Source;
use crate::scope::{Products, Record, record_damaged, severity_unreadable};

/// In finding order, most urgent first. Unknown precedes Medium and Low.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeverityLevel {
    /// Critical, including tier T1.
    Critical,
    /// High, including tier T2.
    High,
    /// No trustworthy rating in a form Guard Dog understands.
    Unknown,
    /// Medium.
    Medium,
    /// Low.
    Low,
}

/// The read-only severity decision for one advisory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeverityCall {
    level: SeverityLevel,
    stated: bool,
}

impl SeverityCall {
    pub(crate) const UNKNOWN: Self = Self {
        level: SeverityLevel::Unknown,
        stated: false,
    };

    /// The level used to sort findings.
    pub fn level(&self) -> SeverityLevel {
        self.level
    }

    /// Whether the vendor supplied a usable rating.
    pub fn stated(&self) -> bool {
        self.stated
    }

    /// Whether this severity qualifies for an individual alert.
    pub fn sends_alert(&self) -> bool {
        match self.level {
            SeverityLevel::Critical | SeverityLevel::High | SeverityLevel::Unknown => true,
            SeverityLevel::Medium | SeverityLevel::Low => false,
        }
    }
}

/// Rank an advisory from the vendor's own words, tier and counts. External
/// records and damaged copies cannot justify a quieter alert.
pub fn severity(record: &Record, products: &Products) -> SeverityCall {
    if record.source() != Source::GuardDogCorpus
        || severity_unreadable(record)
        || record_damaged(record, products)
    {
        return SeverityCall::UNKNOWN;
    }
    match read_vendor_severity(record) {
        Some(level) => SeverityCall {
            level,
            stated: true,
        },
        None => SeverityCall::UNKNOWN,
    }
}

/// Take the most severe rating among the fields present. An unreadable field
/// invalidates the result even when another field already says Critical.
fn read_vendor_severity(record: &Record) -> Option<SeverityLevel> {
    use SeverityLevel::{Critical, High, Low, Medium};

    // expose_untrusted: exact match against reviewed literals, never printed or stored.
    let fields = record.advisory().extensions.expose_untrusted();
    let mut best = None;
    for (key, value) in fields {
        let level = match key.as_str() {
            "vendor_severity" => match value.as_str()? {
                "Critical" => Critical,
                "High" => High,
                "Medium" => Medium,
                "Low" => Low,
                _ => return None,
            },
            "vendor_severity_tier" => match value.as_str()? {
                "T1" => Critical,
                "T2" => High,
                _ => return None,
            },
            "vendor_severity_counts" => read_counts(value)?,
            _ => continue,
        };
        best = Some(best.map_or(level, |previous| level.min(previous)));
    }
    best
}

/// Validate every key and count, including zero counts. An empty or all-zero
/// table gives no rating.
fn read_counts(counts: &Value) -> Option<SeverityLevel> {
    let mut best = None;
    for (key, count) in counts.as_object()? {
        let level = match key.as_str() {
            "critical" => SeverityLevel::Critical,
            "high" => SeverityLevel::High,
            "medium" => SeverityLevel::Medium,
            "low" => SeverityLevel::Low,
            _ => return None,
        };
        if count.as_u64()? > 0 {
            best = Some(best.map_or(level, |previous| level.min(previous)));
        }
    }
    best
}
