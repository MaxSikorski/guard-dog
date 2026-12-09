//! Conditions (design M8a, section 5.2): what else must hold on a setup for one
//! of Guard Dog's own advisories to apply, read from its curation and decided
//! in three values, for the whole setup or one answer subject.
//!
//! Two rules shape every call:
//! - **Every False is a clearing decision.** It comes only from
//!   `clearing_witnesses` (a reviewed source bound to the subject, carrying the
//!   value being decided, with no consulted fact disagreeing) or from a
//!   witnessed absence, and names its witnesses. Over an empty set of facts,
//!   ports, instances or tokens the value is Unknown.
//! - **The rows decide, the file only detects.** A corpus record's conditions
//!   are compared with its reviewed rows (`REVIEWED_FIELDS`) before anything
//!   reads them; an item that differs, or that this version can't read, is an
//!   `Unreadable` call, never True or False, and the record is damaged.
//!
//! No outside text reaches a question: the fill-ins are catalog display names,
//! integer ports and labels from [`SUBJECTS`].

use std::collections::BTreeSet;

use gd_core::{
    CatalogId, Chain, Claim, Fact, InstanceRef, Observed, Proto, Reach, SettingId, SettingValue,
    Subject, Untrusted, WordSize,
};
use serde_json::Value;

use crate::osv::Source;
use crate::pins;
use crate::scope::{
    AnswerSubject, Blocked, ClearingClaim, Component, Ctx, DecidingFact, Located, Products,
    Reading, Record, Setup, Tri, clearing_witnesses, curation_unreadable, facts_where, fat32,
    instances_in_scope, merged, name_of, presence_question, reading, word_size,
};

// ------------------------------------------------------------ names

/// The condition names Guard Dog reads, and `Unreadable`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConditionName {
    /// `service_running`: the named service runs here.
    ServiceRunning,
    /// `chain`: the node is on one of the listed chains.
    Chain,
    /// `package_installed`: the named package is installed.
    PackageInstalled,
    /// `accepts_inbound_p2p`: the node accepts inbound peer connections.
    AcceptsInboundP2p,
    /// `p2p_inbound_or_outbound_peers`: the node has any peer connection.
    P2pInboundOrOutboundPeers,
    /// `port_exposed_to_internet`: a port (or any port) is reachable from the internet.
    PortExposedToInternet,
    /// `option_enabled`: the named option is on.
    OptionEnabled,
    /// `option_disabled`: the named option is not set.
    OptionDisabled,
    /// `node_builds_block_templates`: the node builds block templates.
    NodeBuildsBlockTemplates,
    /// `platform`: the system is one of the listed platforms.
    Platform,
    /// `backend_in_use`: the named service uses the named backend.
    BackendInUse,
    /// `web_ui_reachable_from_internet`: the web interface is reachable from the internet.
    WebUiReachableFromInternet,
    /// `feature_enabled`: the named feature is on.
    FeatureEnabled,
    /// `multi_store_server`: the server hosts stores for more than one merchant.
    MultiStoreServer,
    /// `hardware_model`: the hardware wallet is one of the listed models.
    HardwareModel,
    /// `owner_may_open_untrusted_links`: the owner may open a link from someone else.
    OwnerMayOpenUntrustedLinks,
    /// `seed_generated_on_firmware_in_range`: a seed used here came from affected firmware.
    SeedGeneratedOnFirmwareInRange,
    /// `seed_built_with_50_or_more_dice_rolls`: the seed was made with enough dice rolls.
    SeedBuiltWith50OrMoreDiceRolls,
    /// `payment_state_trusted_for_fulfilment`: goods are released as soon as an invoice shows paid.
    PaymentStateTrustedForFulfilment,
    /// A name or shape this version can't read. Always Unknown, never True or False.
    Unreadable,
}

/// The 19 names, in the order of [`ConditionName`], as the corpus spells them.
pub const CONDITION_NAMES: [&str; 19] = [
    "service_running",
    "chain",
    "package_installed",
    "accepts_inbound_p2p",
    "p2p_inbound_or_outbound_peers",
    "port_exposed_to_internet",
    "option_enabled",
    "option_disabled",
    "node_builds_block_templates",
    "platform",
    "backend_in_use",
    "web_ui_reachable_from_internet",
    "feature_enabled",
    "multi_store_server",
    "hardware_model",
    "owner_may_open_untrusted_links",
    "seed_generated_on_firmware_in_range",
    "seed_built_with_50_or_more_dice_rolls",
    "payment_state_trusted_for_fulfilment",
];

/// [`CONDITION_NAMES`] as names, in the same order.
const NAMES: [ConditionName; 19] = [
    ConditionName::ServiceRunning,
    ConditionName::Chain,
    ConditionName::PackageInstalled,
    ConditionName::AcceptsInboundP2p,
    ConditionName::P2pInboundOrOutboundPeers,
    ConditionName::PortExposedToInternet,
    ConditionName::OptionEnabled,
    ConditionName::OptionDisabled,
    ConditionName::NodeBuildsBlockTemplates,
    ConditionName::Platform,
    ConditionName::BackendInUse,
    ConditionName::WebUiReachableFromInternet,
    ConditionName::FeatureEnabled,
    ConditionName::MultiStoreServer,
    ConditionName::HardwareModel,
    ConditionName::OwnerMayOpenUntrustedLinks,
    ConditionName::SeedGeneratedOnFirmwareInRange,
    ConditionName::SeedBuiltWith50OrMoreDiceRolls,
    ConditionName::PaymentStateTrustedForFulfilment,
];

impl ConditionName {
    /// The name as the corpus spells it; `unreadable` for [`ConditionName::Unreadable`].
    pub fn as_str(self) -> &'static str {
        NAMES
            .iter()
            .zip(CONDITION_NAMES)
            .find(|(n, _)| **n == self)
            .map_or("unreadable", |(_, s)| s)
    }

    fn parse(text: &str) -> Option<Self> {
        CONDITION_NAMES
            .iter()
            .zip(NAMES)
            .find(|(s, _)| **s == text)
            .map(|(_, n)| n)
    }

    /// Whether a condition-backed setting decides it, and whether its key
    /// names a subject from [`SUBJECTS`].
    fn setting(self) -> Option<Keyed> {
        match self {
            Self::AcceptsInboundP2p
            | Self::P2pInboundOrOutboundPeers
            | Self::NodeBuildsBlockTemplates
            | Self::MultiStoreServer
            | Self::OwnerMayOpenUntrustedLinks
            | Self::SeedGeneratedOnFirmwareInRange
            | Self::SeedBuiltWith50OrMoreDiceRolls
            | Self::PaymentStateTrustedForFulfilment => Some(Keyed::NameAlone),
            Self::OptionEnabled
            | Self::OptionDisabled
            | Self::BackendInUse
            | Self::FeatureEnabled
            | Self::HardwareModel => Some(Keyed::WithSubject),
            Self::ServiceRunning
            | Self::Chain
            | Self::PackageInstalled
            | Self::PortExposedToInternet
            | Self::Platform
            | Self::WebUiReachableFromInternet
            | Self::Unreadable => None,
        }
    }
}

/// How a setting-backed name's key is formed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Keyed {
    NameAlone,
    WithSubject,
}

// ------------------------------------------------------------ subjects

/// One reviewed condition subject: the advisory text a condition names, the
/// slug its setting key carries, and the label a question shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubjectRow {
    /// The condition name.
    pub name: &'static str,
    /// The advisory text, exactly (for `hardware_model`, the `any_of` list joined with `,`).
    pub text: &'static str,
    /// The setting key's slug (`package_installed`: the package's product id; it has no key).
    pub slug: &'static str,
    /// The label a question shows: the whole proposition an owner's answer clears.
    pub label: &'static str,
    /// Whether the call's own `service` proved absent makes it False: `Some(true)`;
    /// `Some(false)` when any client counts, so only the owner's setup-wide
    /// statement may make it False; `None` where absence plays no part.
    pub absence_clears: Option<bool>,
}

/// The reviewed subjects (design M8a, section 5.2). A subject not listed reads
/// Unknown with the generic question.
pub const SUBJECTS: &[SubjectRow] = &[
    SubjectRow {
        name: "option_enabled",
        text: "-blocksonly",
        slug: "blocksonly",
        label: "-blocksonly",
        absence_clears: Some(true),
    },
    SubjectRow {
        name: "option_enabled",
        text: "invoice HTLC interceptor (or any HtlcModifier RPC client)",
        slug: "htlc_interceptor",
        label: "any program that intercepts LND's invoice HTLCs (an HtlcModifier client: tapd, Lightning Terminal or anything else)",
        absence_clears: Some(false),
    },
    SubjectRow {
        name: "option_disabled",
        text: "nobootstrap",
        slug: "nobootstrap",
        label: "nobootstrap",
        absence_clears: Some(true),
    },
    SubjectRow {
        name: "backend_in_use",
        text: "lnd",
        slug: "lnd",
        label: "LND",
        absence_clears: Some(true),
    },
    SubjectRow {
        name: "backend_in_use",
        text: "eclair",
        slug: "eclair",
        label: "Eclair",
        absence_clears: Some(true),
    },
    SubjectRow {
        name: "feature_enabled",
        text: "NUT-14 hash-locked tokens",
        slug: "nut14",
        label: "NUT-14 hash-locked tokens",
        absence_clears: Some(true),
    },
    SubjectRow {
        name: "package_installed",
        text: "xz-utils or liblzma",
        slug: "xz-utils",
        label: "xz-utils or liblzma",
        absence_clears: None,
    },
    SubjectRow {
        name: "hardware_model",
        text: "Mk2,Mk3,Mk4,Mk5,Q",
        slug: "coldcard_mk2_q",
        label: "a Coldcard Mk2, Mk3, Mk4, Mk5 or Q",
        absence_clears: None,
    },
];

fn subject_row(name: &str, text: Option<&str>) -> Option<&'static SubjectRow> {
    SUBJECTS
        .iter()
        .find(|r| r.name == name && Some(r.text) == text)
}

/// The setting key of a setting-backed condition: `name` alone when the name
/// takes no subject, else `"{name}__{slug}"` from [`SUBJECTS`]. `None` for an
/// unknown name, a name that is not setting-backed (`package_installed`
/// included), a subject-taking name with no or an unknown subject, and a
/// subject given to a name that takes none.
pub fn setting_key(name: &str, subject: Option<&str>) -> Option<SettingId> {
    let key = match ConditionName::parse(name)?.setting()? {
        Keyed::NameAlone if subject.is_none() => name.to_string(),
        Keyed::NameAlone => return None,
        Keyed::WithSubject => format!("{name}__{}", subject_row(name, subject)?.slug),
    };
    SettingId::parse(&key).ok()
}

/// The only way code outside tests may build a condition-backed setting: its
/// key, and `Enabled` when the condition as written holds, else `Disabled`.
pub fn condition_setting(
    name: &str,
    subject: Option<&str>,
    holds: bool,
) -> Option<(SettingId, SettingValue)> {
    let value = if holds {
        SettingValue::Enabled
    } else {
        SettingValue::Disabled
    };
    setting_key(name, subject).map(|k| (k, value))
}

// ------------------------------------------------------------ outcomes

/// Whose conditions these are: the whole setup (Judge B's `condition` label)
/// or one answer subject.
#[derive(Clone, Copy, Debug)]
pub enum ConditionScope<'a> {
    /// Every instance in scope, folded: any True is True, every one False is False.
    Setup,
    /// One subject: its own instance's facts and the setup-wide ones.
    Subject(&'a AnswerSubject),
}

/// One condition's call. Read-only: built only inside this crate.
#[derive(Clone, Debug)]
pub struct ConditionCall {
    index: usize,
    name: ConditionName,
    raw_name: Untrusted<String>,
    required: bool,
    value: Tri,
    deciding: Vec<DecidingFact>,
    question: Option<String>,
}

impl ConditionCall {
    /// Its index in the record's `guard_dog.conditions` (0 for a whole list
    /// that could not be read).
    pub fn index(&self) -> usize {
        self.index
    }
    /// The name, or `Unreadable`.
    pub fn name(&self) -> ConditionName {
        self.name
    }
    /// The `fact` text as written, for a renderer to escape; never compared.
    pub fn raw_name(&self) -> &Untrusted<String> {
        &self.raw_name
    }
    /// Whether the advisory needs it (from the reviewed rows, never the file).
    pub fn required(&self) -> bool {
        self.required
    }
    /// Whether it holds.
    pub fn value(&self) -> Tri {
        self.value
    }
    /// The facts read: exactly the witnesses when False (never empty then),
    /// the facts that made it hold when True.
    pub fn deciding(&self) -> &[DecidingFact] {
        &self.deciding
    }
    /// The question, exactly when the value is Unknown.
    pub fn question(&self) -> Option<&str> {
        self.question.as_deref()
    }
}

/// Every condition of one record, in record order, for one scope. Read-only.
#[derive(Clone, Debug)]
pub struct ConditionReport {
    calls: Vec<ConditionCall>,
    required: Tri,
}

impl ConditionReport {
    /// Every call, required or not, in record order.
    pub fn calls(&self) -> &[ConditionCall] {
        &self.calls
    }
    /// The AND of the required calls (True for an `External` record, which
    /// reads no conditions).
    pub fn required(&self) -> Tri {
        self.required
    }
}

// ------------------------------------------------------------ reading

/// One condition item's arguments, read only after it equals its rows.
#[derive(Clone, Debug)]
pub(crate) struct Parsed {
    pub(crate) name: ConditionName,
    pub(crate) service: Option<String>,
    pub(crate) any_of: Vec<String>,
    /// The `option`, `value`, `feature` or `package` text.
    pub(crate) text: Option<String>,
    pub(crate) port: Option<u16>,
    /// The port's reviewed protocol (`PORT_PROTOCOLS`, by index).
    pub(crate) proto: Option<Proto>,
}

/// One item of the shape pass: `parsed` is `None` for an `Unreadable` call.
pub(crate) struct ShapeItem {
    pub(crate) index: usize,
    pub(crate) raw_name: Untrusted<String>,
    pub(crate) required: bool,
    pub(crate) parsed: Option<Parsed>,
}

impl ShapeItem {
    fn unreadable(index: usize, raw: String, required: bool) -> Self {
        ShapeItem {
            index,
            raw_name: Untrusted::new(raw),
            required,
            parsed: None,
        }
    }
}

/// Every structural check of a record's conditions that needs no catalog, in
/// one pass; `damaged` is set exactly when a check gives a corpus record an
/// `Unreadable` call.
pub(crate) struct ConditionShapes {
    pub(crate) items: Vec<ShapeItem>,
    pub(crate) damaged: bool,
}

/// The one shape reader (`read_conditions` and `record_damaged` both use it).
/// An `External` record's curation is data: no items. A corpus record's
/// unreadable curation, missing or non-array conditions, or an empty list is
/// one required `Unreadable` call. Each item is compared with its reviewed rows
/// in every field and read only when equal; its required-ness always comes from
/// the rows (`OPTIONAL_CONDITIONS`), an item with no rows is required, and a row
/// whose item is missing is an `Unreadable` call too.
pub(crate) fn read_condition_shapes(record: &Record) -> ConditionShapes {
    if record.source() != Source::GuardDogCorpus {
        return ConditionShapes {
            items: Vec::new(),
            damaged: false,
        };
    }
    let whole = || ConditionShapes {
        items: vec![ShapeItem::unreadable(0, String::new(), true)],
        damaged: true,
    };
    if curation_unreadable(record) {
        return whole();
    }
    // expose_untrusted: compared with the reviewed rows and literals; only the
    // `fact` text is kept, as `Untrusted`, for a renderer; never printed here.
    let list = record
        .advisory()
        .curation
        .conditions
        .as_ref()
        .and_then(|c| c.expose_untrusted().as_array());
    let Some(list) = list.filter(|l| !l.is_empty()) else {
        return whole();
    };
    let rows = record.rows();
    let optional: Vec<usize> = pins::optional_conditions(rows)
        .into_iter()
        .map(|(c, _)| c)
        .collect();
    let ports = pins::port_protocols(rows);
    let mut items = Vec::new();
    let mut damaged = false;
    for index in 0..list.len().max(pins::condition_count(rows)) {
        let required = !optional.contains(&index);
        let Some(item) = list.get(index) else {
            damaged = true;
            items.push(ShapeItem::unreadable(index, String::new(), required));
            continue;
        };
        let raw = item
            .get("fact")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let parsed = if pins::condition_differs(rows, index, item) {
            None
        } else {
            parse_item(item)
        };
        match parsed {
            Some(mut parsed) => {
                parsed.proto = ports
                    .iter()
                    .find(|(c, port, _)| *c == index && Some(*port) == parsed.port)
                    .map(|(_, _, proto)| *proto);
                items.push(ShapeItem {
                    index,
                    raw_name: Untrusted::new(raw),
                    required,
                    parsed: Some(parsed),
                });
            }
            None => {
                damaged = true;
                items.push(ShapeItem::unreadable(index, raw, required));
            }
        }
    }
    ConditionShapes { items, damaged }
}

fn text_of(v: &Value) -> Option<String> {
    v.as_str().filter(|s| !s.is_empty()).map(str::to_string)
}

/// An item's shape: an object with a known `fact`, only the keys every name
/// allows (`fact`, `required`, `note`, `effect`, `service`) and its own, each
/// of the right type, and every required argument present and non-empty.
fn parse_item(item: &Value) -> Option<Parsed> {
    use ConditionName as N;
    let o = item.as_object()?;
    let name = ConditionName::parse(o.get("fact")?.as_str()?)?;
    let own: Option<&str> = match name {
        N::Chain | N::Platform | N::HardwareModel => Some("any_of"),
        N::OptionEnabled | N::OptionDisabled => Some("option"),
        N::BackendInUse => Some("value"),
        N::FeatureEnabled => Some("feature"),
        N::PackageInstalled => Some("package"),
        N::PortExposedToInternet => Some("port"),
        N::ServiceRunning
        | N::AcceptsInboundP2p
        | N::P2pInboundOrOutboundPeers
        | N::NodeBuildsBlockTemplates
        | N::WebUiReachableFromInternet
        | N::MultiStoreServer
        | N::OwnerMayOpenUntrustedLinks
        | N::SeedGeneratedOnFirmwareInRange
        | N::SeedBuiltWith50OrMoreDiceRolls
        | N::PaymentStateTrustedForFulfilment
        | N::Unreadable => None,
    };
    for (key, v) in o {
        let ok = match key.as_str() {
            "fact" => true,
            "required" => v.is_boolean(),
            "note" | "effect" => v.is_string(),
            "service" => text_of(v).is_some(),
            k => own == Some(k),
        };
        if !ok {
            return None;
        }
    }
    let mut parsed = Parsed {
        name,
        service: o.get("service").and_then(text_of),
        any_of: Vec::new(),
        text: None,
        port: None,
        proto: None,
    };
    match own {
        Some("any_of") => {
            let list = o.get("any_of")?.as_array()?;
            parsed.any_of = list.iter().map(text_of).collect::<Option<Vec<_>>>()?;
            if parsed.any_of.is_empty() {
                return None;
            }
        }
        Some("port") => {
            if let Some(v) = o.get("port") {
                let port = v.as_u64().and_then(|p| u16::try_from(p).ok());
                parsed.port = Some(port.filter(|p| *p >= 1)?);
            }
        }
        Some(key) => parsed.text = Some(text_of(o.get(key)?)?),
        None => {}
    }
    if matches!(name, N::ServiceRunning | N::BackendInUse) && parsed.service.is_none() {
        return None;
    }
    Some(parsed)
}

// ------------------------------------------------------------ evaluating

const GENERIC: &str =
    "This advisory has a condition Guard Dog can't check yet. Does it apply to this setup?";
pub(crate) const HISTORY: &str = "Was any wallet seed used in this setup created on a Coldcard Mk2, Mk3, Mk4, Mk5 or Q with affected firmware, at any time, even if that device is gone?";
const INTERCEPTOR: &str = "Does any program use LND's invoice HTLC interceptor here (tapd, Lightning Terminal or any other HtlcModifier client)?";
const CHAIN: &str = "Which chain is this node on: main, testnet3, testnet4, signet or regtest?";

/// The chains a `chain` token may name, and their spelling.
fn chain_name(c: Chain) -> &'static str {
    match c {
        Chain::Main => "main",
        Chain::Testnet3 => "testnet3",
        Chain::Testnet4 => "testnet4",
        Chain::Signet => "signet",
        Chain::Regtest => "regtest",
    }
}

const CHAINS: [Chain; 5] = [
    Chain::Main,
    Chain::Testnet3,
    Chain::Testnet4,
    Chain::Signet,
    Chain::Regtest,
];

/// One call's value before it becomes a [`ConditionCall`].
struct Outcome {
    value: Tri,
    deciding: Vec<DecidingFact>,
    question: Option<String>,
}

impl Outcome {
    fn holds(deciding: Vec<DecidingFact>) -> Self {
        Outcome {
            value: Tri::True,
            deciding,
            question: None,
        }
    }
    /// False with its witnesses; with none it is Unknown (binding rule 2).
    fn fails(witnesses: Vec<DecidingFact>) -> Self {
        if witnesses.is_empty() {
            return Self::ask(GENERIC.to_string());
        }
        Outcome {
            value: Tri::False,
            deciding: witnesses,
            question: None,
        }
    }
    fn ask(question: String) -> Self {
        Outcome {
            value: Tri::Unknown,
            deciding: Vec::new(),
            question: Some(question),
        }
    }
}

/// Whose facts a call reads as witnesses (design section 2.2).
#[derive(Clone, Copy)]
enum Bound<'a> {
    /// An instance's own facts and the setup-wide ones.
    Instance(&'a InstanceRef),
    /// The setup-wide facts only (a platform subject; the setup scope with no
    /// instance in scope).
    SetupOnly,
    /// None: a `Product` or `Entry` subject has no instance, so no fact is
    /// bound to it; setup-wide facts are read only to flag.
    Nothing,
}

impl<'a> Bound<'a> {
    fn of(subject: &'a AnswerSubject) -> Self {
        match subject {
            AnswerSubject::Instance(i) | AnswerSubject::Package { inside: i, .. } => {
                Bound::Instance(i)
            }
            AnswerSubject::Platform(_) => Bound::SetupOnly,
            AnswerSubject::Product(_) | AnswerSubject::Entry => Bound::Nothing,
        }
    }
    /// Whether a fact on `s` is consulted: it may flag, and it may block.
    fn consults(self, s: &Subject) -> bool {
        match self {
            Bound::Instance(i) => {
                *s == Subject::Setup || matches!(s, Subject::Service(x) if x == i)
            }
            Bound::SetupOnly | Bound::Nothing => *s == Subject::Setup,
        }
    }
    /// The selector a bound call hands `clearing_witnesses`: every fact on a
    /// consulted subject, whatever its claim (the call's reader picks the
    /// claim), so a disagreement note on any consulted subject is read even
    /// where that subject holds no fact of the claim (section 2.1, step 1).
    fn consults_fact(self, f: &Fact) -> bool {
        self.consults(&f.subject)
    }
    /// Whether a fact on `s` may be a witness.
    fn binds(self, s: &Subject) -> bool {
        !matches!(self, Bound::Nothing) && self.consults(s)
    }
    /// The decision's own subject.
    fn subject(self) -> Subject {
        match self {
            Bound::Instance(i) => Subject::Service(i.clone()),
            Bound::SetupOnly | Bound::Nothing => Subject::Setup,
        }
    }
    fn instance(self) -> Option<&'a InstanceRef> {
        match self {
            Bound::Instance(i) => Some(i),
            Bound::SetupOnly | Bound::Nothing => None,
        }
    }
}

fn setting_reading<'f>(f: &'f Fact, key: &SettingId) -> Option<Reading<'f, SettingValue>> {
    match &f.claim {
        Claim::Setting { key: k, value } if k == key => Some(reading(value)),
        _ => None,
    }
}

fn enabled(f: &Fact, key: &SettingId) -> bool {
    matches!(&f.claim, Claim::Setting { key: k, value: Observed::Seen(SettingValue::Enabled) } if k == key)
}

/// The facts the rule reads for one call, and its parsed arguments.
struct Call<'c, 'a> {
    ctx: &'c Ctx<'a>,
    parsed: &'c Parsed,
    /// The named service, resolved (`None` when the call names none).
    service: Option<CatalogId>,
}

impl Call<'_, '_> {
    fn setup(&self) -> &Setup {
        self.ctx.setup
    }

    fn svc(&self) -> Option<&str> {
        self.service.as_ref().map(|s| name_of(self.ctx.products, s))
    }

    /// The setting key's subject text: the option, value or feature, or the
    /// `any_of` list joined for `hardware_model`.
    fn subject_text(&self) -> Option<String> {
        match self.parsed.name {
            ConditionName::HardwareModel => Some(self.parsed.any_of.join(",")),
            _ => self.parsed.text.clone(),
        }
    }

    fn row(&self) -> Option<&'static SubjectRow> {
        subject_row(self.parsed.name.as_str(), self.subject_text().as_deref())
    }

    /// The question this call asks when it is Unknown for no special reason.
    fn question(&self) -> String {
        use ConditionName as N;
        let label = self.row().map(|r| r.label);
        let fixed = |s: &str| s.to_string();
        match (self.parsed.name, label, self.svc()) {
            (N::ServiceRunning, ..) => self.running_question(),
            (N::Chain, ..) => fixed(CHAIN),
            (N::PackageInstalled, Some(l), _) => format!(
                "Which {l} version, if any, is installed where these services run, or on the host?"
            ),
            (N::AcceptsInboundP2p, ..) => fixed("Does this node accept inbound peer connections?"),
            (N::P2pInboundOrOutboundPeers, ..) => {
                fixed("Does this node have any peer connections, inbound or outbound?")
            }
            (N::PortExposedToInternet, ..) => match self.parsed.port {
                Some(port) => format!("Can port {port} be reached from the internet?"),
                None => fixed("Can this service be reached from the internet?"),
            },
            (N::OptionEnabled, Some(_), _)
                if self.row().is_some_and(|r| r.absence_clears == Some(false)) =>
            {
                fixed(INTERCEPTOR)
            }
            (N::OptionEnabled, Some(l), Some(s)) => format!("Is {l} turned on for {s}?"),
            (N::OptionEnabled, Some(l), None) => format!("Is {l} turned on on this node?"),
            (N::OptionDisabled, Some(l), Some(s)) => format!("Is the option {l} set on {s}?"),
            (N::OptionDisabled, Some(l), None) => {
                format!("Is the option {l} set on this node?")
            }
            (N::NodeBuildsBlockTemplates, ..) => fixed(
                "Does this node build block templates (mining, or getblocktemplate for a pool)?",
            ),
            (N::Platform, ..) => {
                fixed("Is this a 32-bit or Windows system, or are the blocks stored on FAT32?")
            }
            (N::BackendInUse, Some(l), Some(s)) => format!("Does {s} use {l} as its backend?"),
            (N::WebUiReachableFromInternet, ..) => {
                fixed("Can this service's web interface be reached from the internet?")
            }
            (N::FeatureEnabled, Some(l), Some(s)) => format!("Is {l} enabled on {s}?"),
            (N::FeatureEnabled, Some(l), None) => format!("Is {l} enabled on this node?"),
            (N::MultiStoreServer, ..) => {
                fixed("Does this server host stores for more than one merchant?")
            }
            (N::HardwareModel, Some(_), _) => fixed(
                "Which hardware wallet model and firmware track do you use, and which device created your seed?",
            ),
            (N::OwnerMayOpenUntrustedLinks, ..) => fixed(
                "Might you open a link someone else sent you while logged in to this node's dashboard?",
            ),
            (N::SeedGeneratedOnFirmwareInRange, ..) => fixed(HISTORY),
            (N::SeedBuiltWith50OrMoreDiceRolls, ..) => {
                fixed("Was the seed made with 50 or more private dice rolls?")
            }
            (N::PaymentStateTrustedForFulfilment, ..) => {
                fixed("Do you release goods or credit as soon as an invoice shows paid?")
            }
            // A subject not in the table, or a name this version can't read.
            (
                N::PackageInstalled
                | N::OptionEnabled
                | N::OptionDisabled
                | N::BackendInUse
                | N::FeatureEnabled
                | N::HardwareModel
                | N::Unreadable,
                ..,
            ) => fixed(GENERIC),
        }
    }

    /// The `service_running` question for the named service.
    fn running_question(&self) -> String {
        let Some(p) = &self.service else {
            return GENERIC.to_string();
        };
        let products = self.ctx.products;
        let svc = name_of(products, p);
        let presence = self.ctx.presence(p);
        let present = presence.present();
        let bundle = present.iter().find_map(|l| match (l.via(), l.subject()) {
            (Some(Component::Bundle { .. }), AnswerSubject::Instance(c)) => Some(c),
            _ => None,
        });
        if !present.is_empty() && bundle.is_none() && present.iter().all(|l| !l.running()) {
            return format!("{svc} is installed but stopped. Will it be started again?");
        }
        if let Some(c) = bundle {
            let bname = name_of(products, &c.catalog);
            return format!("Does {bname} run its own {svc} here?");
        }
        match presence.unknown().first() {
            Some((subject, gap)) => presence_question(products, subject, Some(p), gap),
            None => format!("Is {svc} running here? Guard Dog did not check for it."),
        }
    }

    fn evaluate(&self, scope: ConditionScope) -> Outcome {
        use ConditionName as N;
        let name = self.parsed.name;
        match name {
            N::ServiceRunning => return self.service_running(scope),
            N::PackageInstalled => return self.package_installed(scope),
            N::SeedGeneratedOnFirmwareInRange => return self.seed_history(),
            N::Unreadable => return Outcome::ask(GENERIC.to_string()),
            _ => {}
        }
        if name.setting().is_some() {
            let Some(key) = setting_key(name.as_str(), self.subject_text().as_deref()) else {
                return Outcome::ask(GENERIC.to_string());
            };
            if self.row().is_some_and(|r| r.absence_clears == Some(false)) {
                return self.any_client(&key);
            }
        }
        let bound = match scope {
            ConditionScope::Subject(s) => return self.by_bound(Bound::of(s)),
            ConditionScope::Setup => self.instances_in_scope(),
        };
        // The setup-wide fold: any True is True; every instance in scope False
        // (or, with none in scope, a setup-wide witness) is False.
        if bound.is_empty() {
            return self.by_bound(Bound::SetupOnly);
        }
        let outcomes: Vec<Outcome> = bound
            .iter()
            .map(|i| self.by_bound(Bound::Instance(i)))
            .collect();
        let pick = |want: Tri| {
            let lists: Vec<&[DecidingFact]> = outcomes
                .iter()
                .filter(|o| o.value == want)
                .map(|o| o.deciding.as_slice())
                .collect();
            merged(&lists)
        };
        if outcomes.iter().any(|o| o.value == Tri::True) {
            Outcome::holds(pick(Tri::True))
        } else if outcomes.iter().all(|o| o.value == Tri::False) {
            Outcome::fails(pick(Tri::False))
        } else {
            let question = outcomes.into_iter().find_map(|o| o.question);
            Outcome::ask(question.unwrap_or_else(|| self.question()))
        }
    }

    /// The instances the setup-wide scope reads: those of the named service,
    /// or, for a call naming none, of every product of the record's packages.
    fn instances_in_scope(&self) -> BTreeSet<InstanceRef> {
        let setup = self.setup();
        let products = self.ctx.products;
        match &self.service {
            Some(p) => instances_in_scope(setup, products, p),
            None => self
                .ctx
                .record
                .evaluated()
                .affected
                .iter()
                .filter_map(|e| e.package.key.as_ref().ok())
                .flat_map(|k| products.for_package(k))
                .flat_map(|p| instances_in_scope(setup, products, &p.id))
                .collect(),
        }
    }

    fn by_bound(&self, b: Bound) -> Outcome {
        use ConditionName as N;
        match self.parsed.name {
            N::Chain => self.chain(b),
            N::PortExposedToInternet | N::WebUiReachableFromInternet => self.exposure(b),
            N::Platform => self.platform(b),
            _ => match setting_key(self.parsed.name.as_str(), self.subject_text().as_deref()) {
                Some(key) => self.setting(&key, b),
                None => Outcome::ask(GENERIC.to_string()),
            },
        }
    }

    /// The named service's absence witnesses, when its row says absence
    /// clears and it is proved absent.
    fn absent_by(&self) -> Option<Vec<DecidingFact>> {
        if self.row()?.absence_clears != Some(true) {
            return None;
        }
        let presence = self.ctx.presence(self.service.as_ref()?);
        presence
            .proved_absent()
            .then(|| presence.absent_by().to_vec())
    }

    /// A setting: True when a consulted fact says it holds; False only with a
    /// `Setting` witness bound to the subject, or the named service proved
    /// absent where its row allows it.
    fn setting(&self, key: &SettingId, b: Bound) -> Outcome {
        let setup = self.setup();
        let on = facts_where(setup, ClearingClaim::Setting, |f| {
            b.consults_fact(f) && enabled(f, key)
        });
        let absent = self.absent_by();
        if !on.is_empty() {
            return match (absent, self.parsed.name, self.row(), self.svc()) {
                (Some(_), ConditionName::OptionEnabled, Some(r), Some(s)) => Outcome::ask(format!(
                    "Guard Dog was told {} is on, but did not find {s}. Is {s} running here?",
                    r.label
                )),
                (Some(_), ..) => Outcome::ask(self.question()),
                (None, ..) => Outcome::holds(on),
            };
        }
        match clearing_witnesses(
            ClearingClaim::Setting,
            setup,
            |f| b.consults_fact(f),
            |f| b.binds(&f.subject),
            |f| setting_reading(f, key),
            |v| *v == SettingValue::Disabled,
            |x, y| x == y,
            &b.subject(),
        ) {
            Ok(w) => Outcome::fails(w),
            Err(_) => match absent {
                Some(by) => Outcome::fails(by),
                None => Outcome::ask(self.question()),
            },
        }
    }

    /// An any-client row: every fact with the key anywhere is consulted (any
    /// client on makes it hold for every subject); only the owner's setup-wide
    /// statement may make it False.
    fn any_client(&self, key: &SettingId) -> Outcome {
        self.setup_statement(ClearingClaim::Setting, key)
    }

    /// The seed history: a statement about every seed used in this setup,
    /// bound to the setup for every subject form; a device's own fact is
    /// consulted and blocks.
    fn seed_history(&self) -> Outcome {
        match setting_key(self.parsed.name.as_str(), None) {
            Some(key) => self.setup_statement(ClearingClaim::SeedHistory, &key),
            None => Outcome::ask(GENERIC.to_string()),
        }
    }

    fn setup_statement(&self, claim: ClearingClaim, key: &SettingId) -> Outcome {
        let setup = self.setup();
        let on = facts_where(setup, claim, |f| enabled(f, key));
        if !on.is_empty() {
            return Outcome::holds(on);
        }
        match owner_statement(setup, claim, key) {
            Ok(w) => Outcome::fails(w),
            Err(_) => Outcome::ask(self.question()),
        }
    }

    fn chain(&self, b: Bound) -> Outcome {
        let setup = self.setup();
        let tokens = &self.parsed.any_of;
        let listed = |c: &Chain| tokens.iter().any(|t| t == chain_name(*c));
        let flags = facts_where(
            setup,
            ClearingClaim::Chain,
            |f| matches!(&f.claim, Claim::Chain(Observed::Seen(c)) if listed(c)),
        );
        if !flags.is_empty() {
            return Outcome::holds(flags);
        }
        let known = tokens
            .iter()
            .all(|t| CHAINS.iter().any(|c| chain_name(*c) == t));
        let cleared = known.then(|| {
            clearing_witnesses(
                ClearingClaim::Chain,
                setup,
                |f| b.consults_fact(f),
                |f| b.binds(&f.subject),
                |f| match &f.claim {
                    Claim::Chain(c) => Some(reading(c)),
                    _ => None,
                },
                |c| !listed(c),
                |x, y| x == y,
                &b.subject(),
            )
        });
        match cleared {
            Some(Ok(w)) => Outcome::fails(w),
            _ => Outcome::ask(self.question()),
        }
    }

    /// Reach from the internet: a call with a port reads that port on its
    /// reviewed protocol (both without a row); a call without reads every port
    /// in scope on both. Only an instance's own synthetic reading clears; the
    /// host may flag.
    fn exposure(&self, b: Bound) -> Outcome {
        let setup = self.setup();
        let protos: &[Proto] = match (self.parsed.port, self.parsed.proto) {
            (Some(_), Some(Proto::Tcp)) => &[Proto::Tcp],
            (Some(_), Some(Proto::Udp)) => &[Proto::Udp],
            _ => &[Proto::Tcp, Proto::Udp],
        };
        let want = self.parsed.port;
        let instance = b.instance();
        let mine =
            move |s: &Subject| instance.is_some_and(|i| matches!(s, Subject::Service(x) if x == i));
        let flags = facts_where(setup, ClearingClaim::Exposure, |f| {
            (f.subject == Subject::Host || mine(&f.subject))
                && matches!(&f.claim, Claim::Exposure { port, proto, reach: Observed::Seen(Reach::Internet | Reach::Tunnel) }
                    if want.is_none_or(|w| w == *port) && protos.contains(proto))
        });
        if !flags.is_empty() {
            return Outcome::holds(flags);
        }
        let Some(i) = instance else {
            return Outcome::ask(self.question());
        };
        let ports: BTreeSet<u16> = match want {
            Some(port) => BTreeSet::from([port]),
            None => setup
                .facts()
                .iter()
                .filter(|f| mine(&f.subject))
                .filter_map(|f| match &f.claim {
                    Claim::Exposure { port, .. } => Some(*port),
                    _ => None,
                })
                .collect(),
        };
        if ports.is_empty() {
            return Outcome::ask(self.question());
        }
        let mut witnesses = Vec::new();
        for port in &ports {
            for proto in protos {
                let found = clearing_witnesses(
                    ClearingClaim::Exposure,
                    setup,
                    |f| {
                        mine(&f.subject)
                            && matches!(&f.claim, Claim::Exposure { port: p, proto: q, .. } if p == port && q == proto)
                    },
                    |_| true,
                    |f| match &f.claim {
                        Claim::Exposure { reach, .. } => Some(reading(reach)),
                        _ => None,
                    },
                    |r| matches!(r, Reach::NotListening | Reach::Localhost),
                    |x, y| x == y,
                    &Subject::Service(i.clone()),
                );
                match found {
                    Ok(w) => witnesses.extend(w),
                    Err(_) => return Outcome::ask(self.question()),
                }
            }
        }
        Outcome::fails(merged(&[&witnesses]))
    }

    /// Platform tokens: any True is True; every one False, each with its own
    /// witness, is False. `32-bit` is the word size (a statement about the
    /// instance's executable), `fat32-block-storage` the block storage; any
    /// other token is never decided.
    fn platform(&self, b: Bound) -> Outcome {
        let setup = self.setup();
        let mut values = Vec::new();
        let mut witnesses: Vec<DecidingFact> = Vec::new();
        let mut support: Vec<DecidingFact> = Vec::new();
        for token in &self.parsed.any_of {
            let (tri, w, s) = match token.as_str() {
                "32-bit" => match word_size(setup, WordSize::Bits32) {
                    (Tri::False, ..) if b.instance().is_none() => {
                        (Tri::Unknown, Vec::new(), Vec::new())
                    }
                    found => found,
                },
                "fat32-block-storage" => fat32(setup, b.instance()),
                _ => (Tri::Unknown, Vec::new(), Vec::new()),
            };
            values.push(tri);
            witnesses.extend(w);
            support.extend(s);
        }
        let value = values.iter().fold(Tri::False, |acc, t| acc.or(*t));
        match value {
            Tri::True => Outcome::holds(merged(&[&support])),
            Tri::False => Outcome::fails(merged(&[&witnesses])),
            Tri::Unknown => Outcome::ask(self.question()),
        }
    }

    /// `service_running`: an instance of the service (or a fork) answers for
    /// itself and is never False; otherwise any running instance (a bundle
    /// never counts) makes it hold, and only the service proved absent makes it
    /// False.
    fn service_running(&self, scope: ConditionScope) -> Outcome {
        let Some(p) = &self.service else {
            return Outcome::ask(GENERIC.to_string());
        };
        let products = self.ctx.products;
        let presence = self.ctx.presence(p);
        let forks: Vec<&CatalogId> = products.forks_of(p).into_iter().map(|q| &q.id).collect();
        let own = match scope {
            ConditionScope::Subject(
                AnswerSubject::Instance(i) | AnswerSubject::Package { inside: i, .. },
            ) if i.catalog == *p || forks.contains(&&i.catalog) => Some(i),
            ConditionScope::Subject(_) | ConditionScope::Setup => None,
        };
        if let Some(i) = own {
            let subject = AnswerSubject::Instance(i.clone());
            if let Some(item) = presence.present().iter().find(|l| l.subject() == &subject) {
                return if item.running() {
                    Outcome::holds(item.present_by().to_vec())
                } else {
                    let svc = name_of(products, p);
                    Outcome::ask(format!(
                        "{svc} is installed but stopped. Will it be started again?"
                    ))
                };
            }
            let question = presence
                .unknown()
                .iter()
                .find(|(s, _)| s == &subject)
                .map(|(s, gap)| presence_question(products, s, Some(p), gap));
            return Outcome::ask(question.unwrap_or_else(|| self.running_question()));
        }
        let running: Vec<&[DecidingFact]> = presence
            .present()
            .iter()
            .filter(|l| l.running() && !is_bundle(l))
            .map(Located::present_by)
            .collect();
        if !running.is_empty() {
            return Outcome::holds(merged(&running));
        }
        if presence.proved_absent() {
            return Outcome::fails(presence.absent_by().to_vec());
        }
        Outcome::ask(self.running_question())
    }

    /// `package_installed`: True when the package is installed where the call
    /// looks. A subject with a container (an instance, or a package inside
    /// one) looks only in that container, whose own package facts are the
    /// only ones that speak for its files (section 5.2: `Package { inside: r }`
    /// reads as `Instance(r)`; section 2.2); the setup-wide report and the
    /// subjects with no container look at every present item. Its False arm
    /// (the package proved absent) is unreachable until a host package claim
    /// exists (design section 7): nothing examines the host, so a package is
    /// never proved absent.
    fn package_installed(&self, scope: ConditionScope) -> Outcome {
        let row = self.row();
        let Some(id) = row.and_then(|r| CatalogId::parse(r.slug).ok()) else {
            return Outcome::ask(GENERIC.to_string());
        };
        let presence = self.ctx.presence(&id);
        let container = match scope {
            ConditionScope::Subject(
                AnswerSubject::Instance(r) | AnswerSubject::Package { inside: r, .. },
            ) => Some(r),
            ConditionScope::Subject(_) | ConditionScope::Setup => None,
        };
        if let Some(r) = container {
            let own: Vec<&[DecidingFact]> = presence
                .present()
                .iter()
                .filter(
                    |l| matches!(l.subject(), AnswerSubject::Package { inside, .. } if inside == r),
                )
                .map(Located::present_by)
                .collect();
            if !own.is_empty() {
                return Outcome::holds(merged(&own));
            }
        } else if !presence.present().is_empty() {
            return Outcome::holds(presence.present_by().to_vec());
        }
        if presence.proved_absent() {
            return Outcome::fails(presence.absent_by().to_vec());
        }
        Outcome::ask(self.question())
    }
}

/// The owner's setup-wide statement that `key` does not hold, for `claim`:
/// every fact with the key, on any subject, is consulted (an instance's or a
/// device's own fact may block, never witness), and only a `Setup` fact may
/// witness. The one reader the any-client rows, the seed-history condition and
/// the verdict's history gate share.
pub(crate) fn owner_statement(
    setup: &Setup,
    claim: ClearingClaim,
    key: &SettingId,
) -> Result<Vec<DecidingFact>, Blocked> {
    clearing_witnesses(
        claim,
        setup,
        |f| setting_reading(f, key).is_some(),
        |f| f.subject == Subject::Setup,
        |f| setting_reading(f, key),
        |v| *v == SettingValue::Disabled,
        |x, y| x == y,
        &Subject::Setup,
    )
}

fn is_bundle(l: &Located) -> bool {
    matches!(l.via(), Some(Component::Bundle { .. }))
}

/// One call while the report is built: the call, its resolved service and its
/// arguments (`None` for an `Unreadable` call).
struct Working {
    call: ConditionCall,
    service: Option<CatalogId>,
    parsed: Option<Parsed>,
}

/// Every condition of `record` for `scope`, in record order, with the AND of
/// the required calls. An `External` record reads no conditions: an empty
/// report with `required` True (its verdict rests on version and presence).
pub fn evaluate_conditions(
    setup: &Setup,
    products: &Products,
    record: &Record,
    scope: ConditionScope,
) -> ConditionReport {
    evaluate_conditions_in(&Ctx::new(setup, products, record), scope)
}

/// [`evaluate_conditions`] in a pass that already has its context: the
/// verdict shares one per pair with the version answers.
pub(crate) fn evaluate_conditions_in(ctx: &Ctx, scope: ConditionScope) -> ConditionReport {
    let (products, record) = (ctx.products, ctx.record);
    let mut work: Vec<Working> = Vec::new();
    for item in read_condition_shapes(record).items {
        let named = item.parsed.as_ref().and_then(|p| p.service.as_ref());
        let service = named
            .and_then(|s| products.resolve(s))
            .map(|q| q.id.clone());
        // A well-formed service no product resolves (catalog drift): a
        // required Unreadable call, though not damage.
        let unresolved = named.is_some() && service.is_none();
        let parsed = item.parsed.filter(|_| !unresolved);
        let outcome = match &parsed {
            Some(p) => Call {
                ctx,
                parsed: p,
                service: service.clone(),
            }
            .evaluate(scope),
            None => Outcome::ask(GENERIC.to_string()),
        };
        work.push(Working {
            call: ConditionCall {
                index: item.index,
                name: parsed
                    .as_ref()
                    .map_or(ConditionName::Unreadable, |p| p.name),
                raw_name: item.raw_name,
                required: item.required || unresolved,
                value: outcome.value,
                deciding: outcome.deciding,
                question: outcome.question,
            },
            service,
            parsed,
        });
    }
    sibling_rule(ctx, &mut work, scope);
    if let ConditionScope::Subject(AnswerSubject::Product(_) | AnswerSubject::Entry) = scope {
        // No condition fact is bound to a subject with no instance, so nothing
        // may be False for it (binding rule 3); the seed history is the one
        // statement bound to the setup for every subject form.
        for w in &mut work {
            if w.call.value != Tri::False
                || w.call.name == ConditionName::SeedGeneratedOnFirmwareInRange
            {
                continue;
            }
            let question = match &w.parsed {
                Some(p) => Call {
                    ctx,
                    parsed: p,
                    service: w.service.clone(),
                }
                .question(),
                None => GENERIC.to_string(),
            };
            w.call.value = Tri::Unknown;
            w.call.deciding.clear();
            w.call.question = Some(question);
        }
    }
    let calls: Vec<ConditionCall> = work.into_iter().map(|w| w.call).collect();
    let required = calls
        .iter()
        .filter(|c| c.required)
        .fold(Tri::True, |acc, c| acc.and(c.value));
    ConditionReport { calls, required }
}

/// The sibling rule (the Fedimint record): for each reviewed sibling relation
/// (`SIBLING_CONDITIONS`, never the parse) whose service q is not proved
/// absent, a required `service_running(p)` with p not q that is False becomes
/// Unknown, for q's own subjects and the setup-wide report alike.
fn sibling_rule(ctx: &Ctx, work: &mut [Working], scope: ConditionScope) {
    for (_, q_text) in pins::sibling_conditions(ctx.record.rows()) {
        let q = ctx.products.resolve(&q_text).map(|q| q.id.clone());
        if q.as_ref().is_some_and(|q| ctx.presence(q).proved_absent()) {
            continue;
        }
        let applies = match scope {
            ConditionScope::Setup => true,
            ConditionScope::Subject(AnswerSubject::Instance(i)) => q.as_ref() == Some(&i.catalog),
            ConditionScope::Subject(AnswerSubject::Product(id)) => q.as_ref() == Some(id),
            ConditionScope::Subject(_) => false,
        };
        if !applies {
            continue;
        }
        for w in work.iter_mut() {
            let fires = w.call.name == ConditionName::ServiceRunning
                && w.call.required
                && w.call.value == Tri::False
                && w.service.is_some()
                && w.service != q;
            if !fires {
                continue;
            }
            let question = match (&w.service, &q) {
                (Some(p), Some(q)) => {
                    let (p, q) = (name_of(ctx.products, p), name_of(ctx.products, q));
                    format!(
                        "This advisory is about {p}, and it says {q} may be affected too. Guard Dog could not rule out {q} here. Does the fix apply to it?"
                    )
                }
                _ => GENERIC.to_string(),
            };
            w.call.value = Tri::Unknown;
            w.call.deciding.clear();
            w.call.question = Some(question);
        }
    }
}

#[cfg(test)]
pub(crate) mod testing {
    //! Test-only builders for the verdict's unit tests (`matcher.rs`).

    use super::{ConditionReport, Tri};

    /// A report with no calls whose required AND is `required`.
    pub(crate) fn report(required: Tri) -> ConditionReport {
        ConditionReport {
            calls: Vec::new(),
            required,
        }
    }
}
