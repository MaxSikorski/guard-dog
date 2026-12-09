//! Offline validation of the curated starter feed and its inclusion index.
//!
//! The upgrade targets' release values are checked by `gd-advisories`'s
//! `starter_feed_targets` test with its range evaluator; this file checks the
//! documents' shape, coverage, sources, ratings, questions and step safety.
#![cfg(test)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Value, json};

const ALBY_HUB: &str = "x_alby-hub-2026-09-internet-exposed-takeover";
const COLDCARD: &str = "x_coinkite-2026-07-coldcard-weak-seed-entropy";
const BTCPAY_MACAROONS: &str = "CVE-2026-119757";
const CASHU: &str = "PYSEC-2025-89";
const LND_ONION: &str = "CVE-2024-38359";
const RTL: &str = "GHSA-wj92-jhwh-85j5";
const FEDIMINT: &str = "x_fedimint-2026-v0.11.2-security-fixes";
const BRONTIDE: &str = "x_lightning-labs-2026-lnd-brontide-write-allocation-oom";
const DNS: &str = "x_lightning-labs-2026-lnd-dns-bootstrap-type-assertion-panic";
const GOSSIP: &str = "x_lightning-labs-2026-lnd-gossip-validation-barrier-stall";
const TAPD: &str = "x_lightning-labs-2026-lnd-tapd-cancelled-htlc-marked-settled";

/// Phrases no step or question may contain.
const REFUSED_PHRASES: &str = r"(?i)paste|type your seed|enter your seed|mnemonic into|private key|send (your )?(funds|bitcoin|sats) to|curl |wget |\| *sh\b|bash <\(|password into|macaroon into|rune into";

/// Words for secrets and credentials. A step or question names one only where
/// `SECRETS_NAMED` allows it for that advisory. Most match as the start of a
/// word, so compounds ("SeedQR", "seedphrase", "passwordless") count too.
const SECRET_TERMS: &[(&str, &str)] = &[
    ("seed", r"(?i)\bseed"),
    ("mnemonic", r"(?i)\bmnemonic"),
    ("recovery phrase", r"(?i)\brecovery (phrase|words)\b"),
    ("passphrase", r"(?i)\bpassphrase"),
    ("password", r"(?i)\bpassword"),
    ("private key", r"(?i)\bprivate keys?\b"),
    ("extended key", r"(?i)\b[xyz](prv|pub)"),
    ("nsec", r"(?i)\bnsec"),
    ("macaroon", r"(?i)\bmacaroon"),
    ("rune", r"(?i)\brunes?\b"),
    ("PIN", r"(?i)\bpins?\b"),
    ("API key", r"(?i)\bapi keys?\b"),
    ("token", r"(?i)\btoken"),
    ("key", r"(?i)\bkeys?\b"),
    ("credential", r"(?i)\bcredential"),
    ("secret", r"(?i)\bsecret"),
    (
        "app connection",
        r"(?i)\bapp connections?\b|\bnwc\b|\bnostr wallet connect\b",
    ),
    ("connection string", r"(?i)\bconnection strings?\b"),
];

/// Every reviewed place a step or question names a secret. The list must match
/// the feed exactly, so it can neither grow quietly nor go stale.
const SECRETS_NAMED: &[(&str, &str)] = &[
    // Where the seed came from, its backups and its replacement, and the
    // passphrase that lowers the risk but does not repair it.
    (COLDCARD, "seed"),
    (COLDCARD, "passphrase"),
    // The macaroons BTCPay Server may have leaked, and the credential theft
    // risk an install with no LND does not have.
    (BTCPAY_MACAROONS, "macaroon"),
    (BTCPAY_MACAROONS, "credential"),
    // The unlock password, and the app connections a takeover leaves behind.
    (ALBY_HUB, "password"),
    (ALBY_HUB, "app connection"),
    // NUT-14 hash-locked tokens are the feature the advisory concerns.
    (CASHU, "token"),
];

/// Words for money, what holds or carries it, and who keeps it.
const FUND_WORDS: &str = r"(?i)\b(funds?|money|cash|fiat|bitcoins?|btc|sats?|satoshis?|coins?|stacks?|balances?|wallets?|invoices?|payments?|transactions?|utxos?|psbts?|ecash|liquidity|channels?|custody|custodial|custodians?)\b";
/// Words for moving, paying, receiving or signing for money, in every form.
const FUND_VERBS: &str = r"(?i)\b(moves?|moved|moving|sends?|sending|sent|sweeps?|sweeping|swept|transfers?|transferred|transferring|withdraws?|withdrawing|withdrawn|withdrew|spends?|spending|spent|pays?|paying|paid|settles?|settled|settling|deposits?|deposited|depositing|refunds?|refunded|refunding|donates?|donated|donating|tips?|tipped|tipping|zaps?|zapped|zapping|receives?|received|receiving|signs?|signed|signing|broadcasts?|broadcasting|consolidates?|consolidated|consolidating|swaps?|swapped|swapping|lends?|lent|lending|leases?|leased|leasing|buys?|bought|buying|sells?|sold|selling|fund|funded|funding)\b";
/// Words for rotating or reissuing a credential.
const ROTATION_WORDS: &str = r"(?i)\b(rotat(e|es|ed|ing|ion|ions)|revok(e|es|ed|ing)|regenerat(e|es|ed|ing)|bak(e|es|ed|ing)|rekey(s|ed|ing)?|reissu(e|es|ed|ing))\b";
/// Words for a seed's backup and the randomness it was made from.
const SEED_WORDS: &str =
    r"(?i)\b(words?|backups?|dice|entropy|randomness|fingerprints?|bip-?[0-9]+|duress)\b";
/// Names that contain one of those words but name no money or secret. Each is
/// read as the plain words beside it before a sentence is checked.
const PROPER_NAMES: &[(&str, &str)] = &[
    ("Bitcoin Core", "the node software"),
    ("Bitcoin network", "the chain"),
    ("Delving Bitcoin", "the forum"),
    ("DNS seed", "DNS server"),
    ("bitcoin-cli", "the command line tool"),
];
/// Clause openers that would turn a kept sentence into a procedure for moving
/// funds, handling a seed or rotating a credential.
const PROCEDURE: &str = r"(?i)^(moves?|moving|sends?|sending|sweeps?|sweeping|transfers?|transferring|withdraws?|withdrawing|spends?|spending|pays?|paying|settles?|settling|deposits?|depositing|refunds?|refunding|donates?|donating|tips?|tipping|zaps?|zapping|receives?|receiving|signs?|signing|broadcasts?|broadcasting|consolidates?|consolidating|swaps?|swapping|lends?|lending|leases?|leasing|buys?|buying|sells?|selling|fund|funding|rotat(e|es|ed|ing)|revok(e|es|ed|ing)|regenerat(e|es|ed|ing)|bak(e|es|ed|ing)|rekey|reissue|makes?|making|creates?|creating|generates?|generating|derives?|deriving|restores?|restoring|recovers?|recovering|imports?|importing|exports?|exporting|writes?|writing|copy|copies|copying|types?|typing|enters?|entering|verify|verifies|verifying|reads?|reading|back|clears?|clearing|wipes?|wiping|erases?|erasing|destroys?|destroying|resets?|resetting|deletes?|deleting|removes?|removing|replaces?|replacing|changes?|changing|sets?|setting|adds?|adding)$";

/// What the safety judge says about a sentence that names funds, a seed, a
/// passphrase or a credential, or uses a word for moving funds or rotating a
/// credential, and is not one of its advisory's pinned sentences.
const NOT_PINNED: &str =
    "names funds, a seed, a passphrase or a credential outside this advisory's pinned sentences";

/// (a) The risk and the safe stopping point, in one sentence.
const STOP_FORM: &str = "Do not {act} until {done}.";
/// (b) The vendor's own procedure, by name and with no link. Guard Dog never
/// spells out how to move funds, make, derive or restore a seed, handle a
/// passphrase, or rotate a key, macaroon, rune or app connection.
const FOLLOW_FORM: &str = "Follow {vendor}'s own instructions to {procedure}.";
const FOLLOWING_FORM: &str = "{Procedure}, following {vendor}'s own instructions.";
const IF_FOLLOWING_FORM: &str = "{Condition}, {procedure}, following {vendor}'s own instructions.";
const ROTATE_FORM: &str = "Rotate every {product} {credential} now, before reconnecting anything, with your platform's or {product}'s own rotation procedure for its database backend; until then, treat any stolen {credential} as working.";
const VENDOR_FORMS: &[&str] = &[FOLLOW_FORM, FOLLOWING_FORM, IF_FOLLOWING_FORM, ROTATE_FORM];
/// The reviewed values for each slot of the forms. Every value must be used,
/// so the list cannot go stale. A procedure is a short phrase that names the
/// procedure and never spells out its steps.
const FILL_INS: &[(&str, &[&str])] = &[
    ("vendor", &["Coinkite", "Alby"]),
    ("product", &["LND"]),
    ("credential", &["macaroon"]),
    (
        "procedure",
        &[
            "move to a new seed",
            "revoke every app connection (NWC) in Alby Hub",
            "change its unlock password after upgrading",
        ],
    ),
    ("condition", &["If the Hub was taken over"]),
    (
        "act",
        &[
            "change anything on the device",
            "move funds or clear any seed",
            "clear the old seed or destroy its backup",
            "treat the move as finished",
        ],
    ),
    (
        "done",
        &[
            "you have checked the old seed's backup, passphrase included, with Coinkite's own instructions",
            "a new seed, made from fresh randomness on a hardware wallet with unaffected firmware and never derived from the old one, has a backup you have checked, passphrase included",
            "the funds are confirmed in the new wallet",
            "no BTCPay Server store, exchange, mining pool or anything else can still pay to the old wallet",
        ],
    ),
];

/// One reviewed sentence that may name funds, a seed, a passphrase or a
/// credential, or use a word for moving funds or rotating a credential.
#[derive(Clone, Copy, Debug)]
enum Pinned<'a> {
    /// (a) `STOP_FORM` or (b) one of `VENDOR_FORMS`, with one reviewed fill-in
    /// per slot, in the order the form first names its slots.
    Form(&'a str, &'a [&'a str]),
    /// (c) A fact, check or owner question kept word for word: what is
    /// affected, that no funds are at risk, what to look for after a theft. It
    /// may name money or a secret, but no clause of it opens with a word from
    /// `PROCEDURE`, so it cannot carry a procedure.
    Kept(&'a str),
}

/// Every pinned sentence, by advisory. A sentence an operator reads (a feed
/// step, question or note, or a step of the corpus record's own playbook,
/// which `gd-scan` shows in its report) that names funds, a seed, a passphrase
/// or a credential, or uses a word for moving funds or rotating a credential,
/// must be one of its advisory's. The list must match the feed and the corpus
/// exactly.
const PINNED: &[(&str, Pinned)] = &[
    // What is affected: the seed's origin decides, a derived seed is affected
    // too, and a passphrase or the dice change the risk as the record says.
    (
        COLDCARD,
        Pinned::Kept(
            "Updating the firmware alone does not repair a seed generated on affected firmware: what matters is the device and firmware that generated the seed, not the device you sign with today.",
        ),
    ),
    (
        COLDCARD,
        Pinned::Kept(
            "If you cannot tell which device or firmware generated the seed, treat the seed as affected.",
        ),
    ),
    (
        COLDCARD,
        Pinned::Kept(
            "A seed built with at least 50 independent, private dice rolls is not at risk from this flaw alone.",
        ),
    ),
    (
        COLDCARD,
        Pinned::Kept("A strong, unique passphrase lowers the risk but does not repair the seed."),
    ),
    (COLDCARD, Pinned::Kept(COLDCARD_DERIVED)),
    (
        COLDCARD,
        Pinned::Kept("An affected seed has to be replaced."),
    ),
    // The stopping points, and Coinkite's own procedure by name.
    (
        COLDCARD,
        Pinned::Form(
            STOP_FORM,
            &[
                "change anything on the device",
                "you have checked the old seed's backup, passphrase included, with Coinkite's own instructions",
            ],
        ),
    ),
    (
        COLDCARD,
        Pinned::Form(
            STOP_FORM,
            &[
                "move funds or clear any seed",
                "a new seed, made from fresh randomness on a hardware wallet with unaffected firmware and never derived from the old one, has a backup you have checked, passphrase included",
            ],
        ),
    ),
    (
        COLDCARD,
        Pinned::Form(FOLLOW_FORM, &["Coinkite", "move to a new seed"]),
    ),
    (
        COLDCARD,
        Pinned::Form(
            STOP_FORM,
            &[
                "clear the old seed or destroy its backup",
                "the funds are confirmed in the new wallet",
            ],
        ),
    ),
    (
        COLDCARD,
        Pinned::Form(
            STOP_FORM,
            &[
                "treat the move as finished",
                "no BTCPay Server store, exchange, mining pool or anything else can still pay to the old wallet",
            ],
        ),
    ),
    (
        COLDCARD,
        Pinned::Kept("Which device generated your wallet seed, and when?"),
    ),
    (
        COLDCARD,
        Pinned::Kept(
            "Which firmware version and release track did that device run when it generated the seed?",
        ),
    ),
    (
        COLDCARD,
        Pinned::Kept(
            "Did you use at least 50 independent, private dice rolls when creating the seed?",
        ),
    ),
    (
        COLDCARD,
        Pinned::Kept(
            "Coinkite reports theft from wallets whose seeds were made with weak randomness, and those seeds stay at risk after a firmware update.",
        ),
    ),
    // LND's own rotation for its database backend, the theft check and the
    // install with no LND.
    (
        BTCPAY_MACAROONS,
        Pinned::Form(ROTATE_FORM, &["LND", "macaroon"]),
    ),
    (
        BTCPAY_MACAROONS,
        Pinned::Kept(
            "If an LND node was set up with BTCPay Server or connected to it while it ran an affected version, check the node for payments you did not make, unexpected channel closes and unfamiliar peers.",
        ),
    ),
    (BTCPAY_MACAROONS, Pinned::Kept(BTCPAY_NO_LND)),
    (
        BTCPAY_MACAROONS,
        Pinned::Kept(
            "Stolen LND macaroons can give full control of the node, including its funds, and the project confirmed that attackers used this and users lost funds.",
        ),
    ),
    // A takeover leaves app connections that keep spending; Alby's own
    // procedures revoke them and change the unlock password.
    (ALBY_HUB, Pinned::Kept(ALBY_TAKEOVER)),
    (
        ALBY_HUB,
        Pinned::Form(
            FOLLOWING_FORM,
            &["revoke every app connection (NWC) in Alby Hub", "Alby"],
        ),
    ),
    (
        ALBY_HUB,
        Pinned::Form(
            IF_FOLLOWING_FORM,
            &[
                "If the Hub was taken over",
                "change its unlock password after upgrading",
                "Alby",
            ],
        ),
    ),
    (
        ALBY_HUB,
        Pinned::Kept(
            "If the Hub was taken over, contact Alby's security team and check the wallet for payments you did not make.",
        ),
    ),
    (
        ALBY_HUB,
        Pinned::Kept(
            "The cited report describes wallet takeover with the ability to spend its funds when the management interface is exposed.",
        ),
    ),
    (
        ALBY_HUB,
        Pinned::Kept(
            "No vendor advisory or rating could be retrieved, so Guard Dog rates it from the reported impact: an attacker spending the wallet's funds.",
        ),
    ),
    // Elsewhere: no funds at risk, theft checks, payment state and ratings.
    ("CVE-2024-35202", Pinned::Kept("No funds are involved.")),
    (
        LND_ONION,
        Pinned::Kept(
            "If the upgrade must wait, use the CVE record's stopgaps: run LND with --rejecthtlc and turn off forwarding on your channels, or run it with --nolisten.",
        ),
    ),
    (
        LND_ONION,
        Pinned::Kept(
            "The reviewed record carries no vendor rating, so Guard Dog rates it from the impact: anyone who can send the node a payment can crash it.",
        ),
    ),
    (
        "CVE-2025-46598",
        Pinned::Kept("No funds are at risk: this is a slowdown, not a theft route."),
    ),
    (
        "CVE-2025-62859",
        Pinned::Kept("No funds are at risk: this only delays new blocks."),
    ),
    ("CVE-2026-117349", Pinned::Kept("No funds are at risk.")),
    (
        RTL,
        Pinned::Kept(
            "Upgrade Ride The Lightning to 0.15.12 or newer, then check the node for rebalance payments you did not start.",
        ),
    ),
    (
        RTL,
        Pinned::Kept(
            "The vendor rates this Medium because forced rebalances can incur routing fees and shift channel balances.",
        ),
    ),
    (
        CASHU,
        Pinned::Kept("Does the mint accept NUT-14 hash-locked tokens?"),
    ),
    (
        FEDIMINT,
        Pinned::Kept(
            "The release notes describe a way a gateway could have lost funds, and requests that could take guardians and gateways offline.",
        ),
    ),
    (
        BRONTIDE,
        Pinned::Kept(
            "Guard Dog rates it medium because any connected peer, with no channel needed, can keep taking a payment node offline.",
        ),
    ),
    (GOSSIP, Pinned::Kept("No action on funds is needed.")),
    (
        TAPD,
        Pinned::Kept(
            "If you rely on the tapd invoice interceptor or any other HtlcModifier client, do not release goods or credit on invoice state alone until you have upgraded: confirm the payment arrived in your balance.",
        ),
    ),
    (
        TAPD,
        Pinned::Kept(
            "Do you use the tapd invoice interceptor or any other HtlcModifier client, and if applicable which tapd or Lightning Terminal version is running?",
        ),
    ),
    (
        TAPD,
        Pinned::Kept("Do you release goods or credit based on the LND invoice state?"),
    ),
    (
        TAPD,
        Pinned::Kept(
            "Lightning Labs rates this T1: a cancelled payment can look settled, so a merchant could release goods or credit for money that never arrived.",
        ),
    ),
    // The corpus records' own playbooks, where their words differ from the
    // feed's: no funds at risk, theft checks and payment state.
    (
        "CVE-2024-35202",
        Pinned::Kept("A crash is recoverable by restarting the node; no funds are involved."),
    ),
    (
        LND_ONION,
        Pinned::Kept(
            "If you cannot update right away, the CVE record's stopgaps are --rejecthtlc together with turning off forwarding on your channels, or --nolisten.",
        ),
    ),
    (
        "CVE-2025-46598",
        Pinned::Kept("No funds are at risk; this is a slowdown, not a theft route."),
    ),
    (
        "CVE-2025-62859",
        Pinned::Kept(
            "No fund loss is involved: it only delays new blocks, so there is no need to move anything.",
        ),
    ),
    (
        "CVE-2026-117346",
        Pinned::Kept(
            "On a 32-bit system or with blocks on FAT32, updating does not remove the risk; plan to move the node to a 64-bit system and a modern file system.",
        ),
    ),
    (
        "CVE-2026-117349",
        Pinned::Kept(
            "Until then, watch the node's memory use and restart it if it keeps climbing; no funds are at risk.",
        ),
    ),
    (
        RTL,
        Pinned::Kept(
            "Until then, keep RTL off the public internet and check the node for rebalance payments you did not start.",
        ),
    ),
    (
        FEDIMINT,
        Pinned::Kept(
            "Go straight to 0.11.2 or later, not through 0.11.0 or 0.11.1, as the 0.12.0 release notes warn; older lines should move to a supported release.",
        ),
    ),
    (
        BRONTIDE,
        Pinned::Kept(
            "If LND keeps getting killed for running out of memory, look in the logs for a peer sending heavy traffic and disconnect it (lncli disconnect).",
        ),
    ),
    (
        GOSSIP,
        Pinned::Kept(
            "If gossip seems stuck in the meantime, restart LND; no action on funds is needed.",
        ),
    ),
    (
        TAPD,
        Pinned::Kept(
            "Check whether you run Lightning Terminal or tapd with the invoice interceptor, or any program that uses lnd's HtlcModifier RPC, and the lnd and tapd versions.",
        ),
    ),
    (
        TAPD,
        Pinned::Kept(
            "Until then, do not release goods or credit based only on invoice state; confirm the payment arrived in your balance.",
        ),
    ),
];

/// Pinned sentences the tests look for by name.
const COLDCARD_OLD_BACKUP_STOP: &str = "Do not change anything on the device until you have checked the old seed's backup, passphrase included, with Coinkite's own instructions.";
const COLDCARD_NEW_SEED_STOP: &str = "Do not move funds or clear any seed until a new seed, made from fresh randomness on a hardware wallet with unaffected firmware and never derived from the old one, has a backup you have checked, passphrase included.";
const COLDCARD_KEEP_OLD_STOP: &str = "Do not clear the old seed or destroy its backup until the funds are confirmed in the new wallet.";
const COLDCARD_RECEIVING_STOP: &str = "Do not treat the move as finished until no BTCPay Server store, exchange, mining pool or anything else can still pay to the old wallet.";
const COLDCARD_DERIVED: &str = "A seed derived from an affected seed, such as a BIP-85 child seed or a Coldcard duress wallet, is affected too.";
const COINKITE_MOVE: &str = "Follow Coinkite's own instructions to move to a new seed.";
const LND_ROTATION: &str = "Rotate every LND macaroon now, before reconnecting anything, with your platform's or LND's own rotation procedure for its database backend; until then, treat any stolen macaroon as working.";
const ALBY_TAKEOVER: &str = "If the management interface was exposed while running 1.7.0 through 1.18.5, treat the Hub as taken over: an app connection someone else added can keep spending without the unlock password, and closing port 8080 does not stop it.";
const ALBY_REVOKE: &str =
    "Revoke every app connection (NWC) in Alby Hub, following Alby's own instructions.";
const ALBY_PASSWORD: &str = "If the Hub was taken over, change its unlock password after upgrading, following Alby's own instructions.";

/// Coldcard's playbook in the order its steps must come, each phrase in exactly
/// one step: what is affected first; nothing on the device changes before the
/// old seed's backup is checked; then the firmware; funds and every seed stay
/// put until a new seed, never derived from the old one, has a checked backup;
/// Coinkite's own procedure moves to it; the old seed and its backup stay
/// until the funds are confirmed; and the move is not finished while anything
/// can still pay to the old wallet.
const COLDCARD_ORDER: &[(&str, &str)] = &[
    (
        "treating a seed of unknown origin as affected",
        "treat the seed as affected",
    ),
    ("saying a derived seed is affected too", COLDCARD_DERIVED),
    (
        "checking the old seed's backup before anything on the device changes",
        COLDCARD_OLD_BACKUP_STOP,
    ),
    ("updating the firmware", "update the device's firmware"),
    (
        "holding funds and every seed until the new seed's backup is checked",
        COLDCARD_NEW_SEED_STOP,
    ),
    ("Coinkite's own procedure for the new seed", COINKITE_MOVE),
    (
        "keeping the old seed and its backup until the funds are confirmed",
        COLDCARD_KEEP_OLD_STOP,
    ),
    (
        "finishing only when nothing can still pay to the old wallet",
        COLDCARD_RECEIVING_STOP,
    ),
];
/// Words for clearing a seed. A Coldcard sentence uses one only in a pinned
/// stop.
const CLEARING: &str = r"(?i)\b(clear|clears|clearing|cleared|wipe|wipes|wiping|wiped|erase|erases|erasing|erased|destroy|destroys|destroying|destroyed|reset|resets|resetting|delete|deletes|deleting|deleted|remove|removes|removing|removed)\b";

/// The Coldcard facts whose questions ask about the device and firmware that
/// generated the seed, and when, never the device in use now: a seed restored
/// onto a fixed or different device keeps the weakness it was made with.
const SEED_ORIGIN_FACTS: &[&str] = &["hardware_model", "seed_generated_on_firmware_in_range"];
const GENERATED: &str = r"(?i)\b(generated|created|made)\b";
const WHEN: &str = r"(?i)\bwhen\b";
const DEVICE_IN_USE: &str = r"(?i)\b(do|does|are|is) you\b|\byou (use|run|own|have|sign)\b|\b(now|today|current|currently)\b";

/// CVE-2026-119757's rotation step: when to rotate (while BTCPay Server is
/// offline or once it is fixed, never while an affected version runs, so the
/// flaw cannot leak the new macaroons and a stolen one is not left working for
/// the whole wait), then the pinned rotation by the platform's or LND's own
/// procedure for its database backend. It holds on every install: BTCPay's
/// own Docker install, Umbrel and other node platforms, and an external or
/// bare-metal LND on any storage. No other sentence names a macaroon.
const LND_ROTATION_TIMING: &str = "If an LND node was set up with BTCPay Server or connected to it while it ran an affected version, take this step while BTCPay Server is offline or once it reports 2.4.7 or newer, and never while an affected version is running.";
/// The step right after it: reconnect only a fixed BTCPay Server.
const BTCPAY_RECONNECT: &str = "Then connect BTCPay Server to LND again, once it reports 2.4.7 or newer, and reconnect any app that reaches LND another way (your own reverse proxy, Tor service or forwarded port, for example LND REST over Tor for Zeus).";
/// Its required LND question and the one step that clears an install, both
/// about any LND set up with or connected to BTCPay Server, not only one it
/// takes Lightning payments with.
const BTCPAY_LND_QUESTION: &str =
    "Is an LND node set up with, or connected to, this BTCPay Server?";
const BTCPAY_NO_LND: &str = "If no LND node was ever set up with this BTCPay Server or connected to it while it ran an affected version, upgrade anyway; the credential theft risk does not apply to you.";

/// The words each advisory's steps open a clause with. A clause starts a step
/// or follows `. , ; :`, a bracket, "and", "or", "but", "so" or "then"; the
/// words in `QUALIFIERS` are skipped, so "first close" opens with "close", and
/// so are versions and numbers. An instruction that opens a clause with a word
/// the advisory's reviewed steps never open one with fails until this list is
/// reviewed and changed. The list must match the feed exactly. It only sees the
/// first word of each clause, so a new instruction that opens with a word the
/// advisory already uses ("Use your wallet to settle the test invoice.")
/// passes it: that is why a sentence about funds, seeds, passphrases or
/// credentials must be one of `PINNED`. Pinned sentences, held word for word,
/// are not counted here.
const STEP_OPENERS: &[(&str, &str)] = &[
    (
        "CVE-2024-3094",
        "check for if image in install liblzma reboot restart the treat",
    ),
    ("CVE-2024-35202", "at check go if newer restart the upgrade"),
    (
        "CVE-2024-38359",
        "at check for if newer releases remove upgrade",
    ),
    (
        "CVE-2024-49379",
        "bookmark by check if never newer open treat until updating upgrade versions",
    ),
    (
        "CVE-2024-52911",
        "at before check do exploiting has if newer releases the through unlikely upgrade",
    ),
    ("CVE-2024-52922", "at check if newer nothing this upgrade"),
    ("CVE-2025-46598", "at check if newer upgrade"),
    (
        "CVE-2025-62859",
        "at check every has if newer the upgrade whether",
    ),
    (
        "CVE-2025-62861",
        "a at check has if lines newer on releases restart template the through upgrade",
    ),
    (
        "CVE-2026-117346",
        "a check fix if newer on plan reindex restarting upgrade upgrading versions whether which with",
    ),
    (
        "CVE-2026-117349",
        "check fix lines newer on restart until upgrade versions watch which",
    ),
    (
        BTCPAY_MACAROONS,
        "an another at check connect connected for forwarded if in including maintenance never newer on once reconnect take tor update upgrade use whether your",
    ),
    (RTL, "a check if keep limit older the which"),
    (
        CASHU,
        "as back check contact container for if newer upgrade",
    ),
    (ALBY_HUB, "close if limit newer on publish upgrade with"),
    (
        "x_btcpay-2026-v2.4.7-85-security-findings",
        "another check if in maintenance newer on review update upgrade use",
    ),
    (
        "x_cln-2026-v26.06.8-unspecified-vulnerabilities",
        "check for if newer the treat upgrade",
    ),
    (COLDCARD, "an edge mk3 mk5 newer standard update upgrade"),
    (
        FEDIMINT,
        "as carries check coordinate do go if make newer older on one the upgrade",
    ),
    (
        BRONTIDE,
        "at check disconnect for if look newer the upgrade",
    ),
    (
        DNS,
        "after check fixes if newer on remove restart set upgrade versions whether",
    ),
    (
        GOSSIP,
        "a are at check earlier if newer not releases restart upgrade",
    ),
    (
        TAPD,
        "at both check lightning lnd newer no older tapd treat upgrade with",
    ),
];
/// Words that only qualify the verb after them.
const QUALIFIERS: &[&str] = &["first", "still", "also", "only", "now", "just"];
/// Words after which a new clause starts; they open none themselves.
const JOINERS: &[&str] = &["and", "or", "but", "so", "then"];

/// The words a question about the current state may start with.
const PRESENT_OPENERS: &[&str] = &[
    "Is", "Are", "Does", "Do", "Can", "Could", "Which", "What", "Who", "How",
];
/// A second clause in the past, such as ", and has the operator loaded".
const PAST_CLAUSE: &str = r"(?i)\b(and|or)\s+(has|have|had|did|was|were)\b";

const LEVELS: &[&str] = &["critical", "high", "medium", "low"];

/// The label for a link in text; only cited-source fields may carry one.
const LINK: &str = "a link (links belong in references)";

// Each pattern is compiled once; the checks run it over every text many times.
static REFUSED: LazyLock<Regex> = LazyLock::new(|| Regex::new(REFUSED_PHRASES).unwrap());
static SECRETS: LazyLock<Vec<(&str, Regex)>> = LazyLock::new(|| {
    SECRET_TERMS
        .iter()
        .map(|(term, pattern)| (*term, Regex::new(pattern).unwrap()))
        .collect()
});
// Money, moving it, rotating a credential, and a seed's backup or randomness.
static FUND_TALK: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [FUND_WORDS, FUND_VERBS, ROTATION_WORDS, SEED_WORDS]
        .iter()
        .map(|pattern| Regex::new(pattern).unwrap())
        .collect()
});
static PROCEDURE_WORDS: LazyLock<Regex> = LazyLock::new(|| Regex::new(PROCEDURE).unwrap());
static LINKS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"https?://\S+").unwrap());
static PAST: LazyLock<Regex> = LazyLock::new(|| Regex::new(PAST_CLAUSE).unwrap());
static CLEARS: LazyLock<Regex> = LazyLock::new(|| Regex::new(CLEARING).unwrap());
static GENERATED_WORDS: LazyLock<Regex> = LazyLock::new(|| Regex::new(GENERATED).unwrap());
static WHEN_WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(WHEN).unwrap());
static IN_USE: LazyLock<Regex> = LazyLock::new(|| Regex::new(DEVICE_IN_USE).unwrap());
static MACAROON: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\bmacaroon").unwrap());

fn advisories_dir() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../advisories"))
}

/// Parses a JSON document, refusing any object that repeats a member name:
/// `serde_json` keeps the last one, so an earlier, unreviewed member (a second
/// `playbook`) could hide behind a later reviewed one.
fn parse_strict(bytes: &[u8]) -> Result<Value, String> {
    serde_json::from_slice::<NoRepeats>(bytes).map_err(|err| err.to_string())?;
    serde_json::from_slice(bytes).map_err(|err| err.to_string())
}

/// Any JSON value none of whose objects repeats a member name. The error names
/// no member, only where serde_json was in the file.
struct NoRepeats;

impl<'de> Deserialize<'de> for NoRepeats {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(NoRepeats)
    }
}

impl<'de> Visitor<'de> for NoRepeats {
    type Value = Self;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Self, A::Error> {
        while items.next_element::<Self>()?.is_some() {}
        Ok(self)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut members: A) -> Result<Self, A::Error> {
        let mut names = BTreeSet::new();
        while let Some(name) = members.next_key::<String>()? {
            if !names.insert(name) {
                return Err(de::Error::custom("an object repeats a member name"));
            }
            members.next_value::<Self>()?;
        }
        Ok(self)
    }
}

fn load(path: &Path) -> Value {
    let bytes = fs::read(path).unwrap_or_else(|err| panic!("reading {}: {err}", path.display()));
    parse_strict(&bytes).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

fn load_feed() -> Value {
    load(&advisories_dir().join("feed/starter.json"))
}

fn load_index() -> Value {
    load(&advisories_dir().join("feed/index.json"))
}

fn corpus() -> BTreeMap<String, Value> {
    let mut records = BTreeMap::new();
    for entry in fs::read_dir(advisories_dir().join("corpus")).unwrap() {
        let path = entry.unwrap().path();
        if path
            .extension()
            .is_some_and(|extension| extension == "json")
        {
            let record = load(&path);
            let id = record["id"].as_str().unwrap().to_owned();
            assert_eq!(path.file_stem().unwrap(), id.as_str());
            assert!(records.insert(id, record).is_none(), "duplicate corpus id");
        }
    }
    records
}

fn document_schema(entry: Value) -> jsonschema::Validator {
    let schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object", "required": ["schema_version", "entries"],
        "additionalProperties": false,
        "properties": {
            "schema_version": {"const": 1},
            "entries": {"type": "array", "minItems": 1, "items": entry}
        }
    });
    jsonschema::options()
        .should_validate_formats(true)
        .build(&schema)
        .unwrap()
}

fn index_schema() -> jsonschema::Validator {
    document_schema(json!({
        "type": "object", "required": ["id", "inclusion_reason", "source_checked"],
        "additionalProperties": false,
        "properties": {
            "id": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]*$"},
            "inclusion_reason": {"type": "string", "pattern": "\\S"},
            "source_checked": {"type": "string", "format": "date"}
        }
    }))
}

fn feed_schema() -> jsonschema::Validator {
    let text = json!({"type": "string", "pattern": "\\S"});
    let https = json!({"type": "string", "format": "uri", "pattern": "^https://[^/]+"});
    let web_url = json!({"type": "string", "format": "uri", "pattern": "^https?://[^/]+"});
    // A release as the record writes it: no `v`, no spaces.
    let version = json!({"type": "string", "pattern": "^[0-9][0-9A-Za-z.+-]*$"});
    // The release values themselves are checked by `gd-advisories`'s
    // `starter_feed_targets` test with its range evaluator.
    let target = json!({
        "type": "object", "additionalProperties": false,
        "required": ["package", "product", "minimum_fixed", "recommended_target"],
        "properties": {
            "package": {"type": "string", "pattern": "^(GIT|Go|PyPI) [^ ]+$"},
            "product": text,
            "track": text,
            "minimum_fixed": {"anyOf": [version, {"type": "null"}]},
            "recommended_target": {"anyOf": [version, {"type": "null"}]},
            "no_target_reason": text
        },
        // A target with no recommended release needs a reason. Its
        // `minimum_fixed` stays where the record names this advisory's fix (a
        // product that bundles others); `gd-advisories` checks which packages
        // may go without a recommended release.
        "if": {"properties": {"recommended_target": {"type": "null"}}},
        "then": {"required": ["no_target_reason"]},
        "else": {"properties": {"minimum_fixed": version, "no_target_reason": false}}
    });
    // `editorial` marks a rating Guard Dog made itself; the reason says why.
    let severity = json!({
        "type": "object", "required": ["level", "reason"], "additionalProperties": false,
        "properties": {
            "level": {"enum": LEVELS},
            "reason": text,
            "editorial": {"const": true},
            "editorial_reason": text
        },
        "dependentRequired": {"editorial": ["editorial_reason"], "editorial_reason": ["editorial"]}
    });
    let curated_by = json!({
        "type": "object", "additionalProperties": false,
        "required": ["drafted_by", "reviewed_by", "lab_tested"],
        "properties": {
            "drafted_by": text,
            "reviewed_by": {"type": "array", "minItems": 1, "uniqueItems": true, "items": text},
            "lab_tested": {"type": "boolean"}
        }
    });
    document_schema(json!({
        "type": "object", "additionalProperties": false,
        "required": ["id", "primary_source", "source_quality", "severity", "references",
                     "curated_by", "questions", "targets", "playbook"],
        "properties": {
            "id": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]*$"},
            "primary_source": {"anyOf": [https, {"type": "null"}]},
            "primary_source_note": text,
            "source_quality": {"enum": ["primary", "secondary"]},
            "secondary_source_reason": text,
            "severity": severity,
            "references": {"type": "array", "minItems": 1, "uniqueItems": true, "items": {
                "type": "object", "required": ["type", "url"], "additionalProperties": false,
                "properties": {"type": text, "url": web_url}
            }},
            "curated_by": curated_by,
            "questions": {"type": "array", "minItems": 1, "uniqueItems": true, "items": {
                "type": "object", "required": ["fact", "question"], "additionalProperties": false,
                "properties": {
                    "fact": text,
                    "question": {"type": "string", "pattern": "\\S.*\\?$"}
                }
            }},
            "targets": {"type": "array", "minItems": 1, "items": target},
            "playbook": {"type": "array", "minItems": 1, "items": text}
        },
        "if": {"properties": {"source_quality": {"const": "secondary"}}},
        "then": {
            "properties": {"id": {"const": ALBY_HUB}, "primary_source": {"type": "null"}},
            "required": ["secondary_source_reason"]
        },
        "else": {
            "properties": {"primary_source": https, "secondary_source_reason": false}
        }
    }))
}

fn assert_valid(schema: &jsonschema::Validator, document: &Value) {
    let mut errors: Vec<_> = schema
        .iter_errors(document)
        .map(|error| format!("{}: {error}", error.instance_path()))
        .collect();
    errors.sort();
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

fn by_id(document: &Value) -> BTreeMap<&str, &Value> {
    let mut entries = BTreeMap::new();
    for entry in document["entries"].as_array().unwrap() {
        let id = entry["id"].as_str().unwrap();
        assert!(entries.insert(id, entry).is_none(), "duplicate id: {id}");
    }
    entries
}

fn entry_mut<'a>(document: &'a mut Value, id: &str) -> &'a mut Value {
    document["entries"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|entry| entry["id"] == id)
        .unwrap()
}

fn position(document: &Value, id: &str) -> usize {
    document["entries"]
        .as_array()
        .unwrap()
        .iter()
        .position(|entry| entry["id"] == id)
        .unwrap()
}

/// A document's IDs; each repeat is a problem.
fn unique_ids<'a>(
    document: &'a Value,
    name: &str,
    problems: &mut Vec<String>,
) -> BTreeSet<&'a str> {
    let mut ids = BTreeSet::new();
    for entry in document["entries"].as_array().unwrap() {
        let id = entry["id"].as_str().unwrap_or_default();
        if !ids.insert(id) {
            problems.push(format!("{id}: repeated in the {name}"));
        }
    }
    ids
}

/// The index covers exactly the corpus, the feed exactly the index, and each
/// index row has its record's source-check date and a reason of its own.
fn coverage_problems(index: &Value, feed: &Value, corpus: &BTreeMap<String, Value>) -> Vec<String> {
    let mut problems = Vec::new();
    let index_ids = unique_ids(index, "index", &mut problems);
    let feed_ids = unique_ids(feed, "feed", &mut problems);
    let corpus_ids: BTreeSet<&str> = corpus.keys().map(String::as_str).collect();
    for id in index_ids.symmetric_difference(&corpus_ids) {
        problems.push(format!("{id}: in only one of the index and the corpus"));
    }
    for id in feed_ids.symmetric_difference(&index_ids) {
        problems.push(format!("{id}: in only one of the feed and the index"));
    }
    let mut reasons = BTreeSet::new();
    for entry in index["entries"].as_array().unwrap() {
        let id = entry["id"].as_str().unwrap_or_default();
        if corpus.get(id).is_some_and(|record| {
            entry["source_checked"] != record["database_specific"]["guard_dog"]["source_checked"]
        }) {
            problems.push(format!(
                "{id}: the source-check date must match the reviewed record"
            ));
        }
        if !reasons.insert(
            entry["inclusion_reason"]
                .as_str()
                .unwrap_or_default()
                .trim(),
        ) {
            problems.push(format!("{id}: give each inclusion its own reason"));
        }
    }
    problems
}

fn questions_cover_conditions(entry: &Value, record: &Value) -> bool {
    let facts = record["database_specific"]["guard_dog"]["conditions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|condition| &condition["fact"]);
    entry["questions"]
        .as_array()
        .is_some_and(|questions| questions.iter().map(|question| &question["fact"]).eq(facts))
}

/// References, the source exception, condition coverage, the primary-source
/// note and provenance, for one entry against its record.
fn source_problems(entry: &Value, record: &Value) -> Vec<String> {
    let id = entry["id"].as_str().unwrap_or_default();
    let mut problems = Vec::new();
    let references = entry["references"].as_array().cloned().unwrap_or_default();
    // Allow grouping all corpus primary references first, while retaining every citation.
    let mut reviewed = record["references"].as_array().unwrap().clone();
    reviewed.sort_by_key(|reference| reference["type"] != "ADVISORY");
    if references != reviewed {
        problems.push(format!("{id}: references differ from the corpus"));
    }
    let first = references.first().cloned().unwrap_or_default();
    if entry["source_quality"] == "secondary" {
        if record["database_specific"]["primary_source_retrieved"] != false {
            problems.push(format!(
                "{id}: a secondary source needs a record whose primary source was not retrieved"
            ));
        }
        if first["type"] != "ARTICLE" {
            problems.push(format!("{id}: the cited report must come first"));
        }
        let cited = first["url"].as_str().unwrap_or_default();
        if cited.is_empty()
            || !entry["secondary_source_reason"]
                .as_str()
                .is_some_and(|reason| reason.contains(cited))
        {
            problems.push(format!("{id}: name the cited secondary report's URL"));
        }
    } else {
        if first["type"] != "ADVISORY" {
            problems.push(format!("{id}: an ADVISORY reference must come first"));
        }
        if entry["primary_source"] != first["url"] {
            problems.push(format!(
                "{id}: primary_source must be the first ADVISORY reference"
            ));
        }
    }
    if !questions_cover_conditions(entry, record) {
        problems.push(format!(
            "{id}: questions must cover every corpus condition in order"
        ));
    }
    // A record whose primary source no longer loads says so, and the entry
    // points readers at a working copy among its references.
    let note = entry.get("primary_source_note").and_then(Value::as_str);
    match (note, record["database_specific"].get("primary_source_note")) {
        (None, None) => {}
        (Some(note), Some(_)) => {
            let names_a_copy = references
                .iter()
                .filter_map(|reference| reference["url"].as_str())
                .any(|url| Some(url) != entry["primary_source"].as_str() && note.contains(url));
            if !names_a_copy {
                problems.push(format!(
                    "{id}: primary_source_note must name a working copy from the references"
                ));
            }
        }
        _ => problems.push(format!(
            "{id}: primary_source_note belongs exactly where the record has one"
        )),
    }
    let curated_by = &entry["curated_by"];
    if curated_by["reviewed_by"]
        .as_array()
        .is_none_or(|reviewers| reviewers.contains(&curated_by["drafted_by"]))
    {
        problems.push(format!(
            "{id}: needs a reviewer other than whoever drafted it"
        ));
    }
    problems
}

/// The vendor's own rating, mapped to the feed's levels, with its label.
fn vendor_rating(record: &Value) -> Result<Option<(String, String)>, String> {
    let facts = &record["database_specific"];
    match (
        facts.get("vendor_severity"),
        facts.get("vendor_severity_tier"),
    ) {
        (None, None) => Ok(None),
        (Some(rating), None) => {
            let label = rating.as_str().unwrap_or_default();
            let level = label.to_ascii_lowercase();
            if LEVELS.contains(&level.as_str()) {
                Ok(Some((level, label.to_owned())))
            } else {
                Err("a vendor rating with no feed level".to_owned())
            }
        }
        // Lightning Labs' tiers: T1 is its highest, T3 its lowest.
        (None, Some(tier)) => match tier.as_str() {
            Some("T1") => Ok(Some(("high".to_owned(), "T1".to_owned()))),
            Some("T3") => Ok(Some(("low".to_owned(), "T3".to_owned()))),
            _ => Err("a vendor tier with no reviewed mapping".to_owned()),
        },
        (Some(_), Some(_)) => Err("two vendor ratings".to_owned()),
    }
}

/// A vendor's rating is kept, or overridden with a reason that names it; a
/// rating Guard Dog made itself is marked editorial, with its reason.
fn severity_problems(entry: &Value, record: &Value) -> Vec<String> {
    let id = entry["id"].as_str().unwrap_or_default();
    let severity = &entry["severity"];
    let level = severity["level"].as_str().unwrap_or_default();
    let editorial = severity.get("editorial") == Some(&json!(true));
    let reason = severity["editorial_reason"].as_str().unwrap_or_default();
    let problem = match vendor_rating(record) {
        Err(problem) => Some(problem),
        Ok(Some((vendor, _))) if level == vendor => {
            editorial.then(|| "keeps the vendor's rating, so it is not editorial".to_owned())
        }
        Ok(Some((_, label))) => (!editorial
            || !reason.to_lowercase().contains(&label.to_lowercase()))
        .then(|| {
            format!("overrides the vendor's {label} rating without an editorial reason naming it")
        }),
        Ok(None) => (!editorial || reason.trim().is_empty()).then(|| {
            "has no vendor rating, so it must be marked editorial with a reason".to_owned()
        }),
    };
    let mut problems: Vec<String> = problem
        .map(|problem| format!("{id}: {problem}"))
        .into_iter()
        .collect();
    // A release whose notes rate each finding (BTCPay Server 2.4.7) has no
    // single vendor rating, but the editorial level is the highest it counts.
    if let Some(counts) = record["database_specific"]["vendor_severity_counts"].as_object() {
        let highest = LEVELS.iter().find(|level| {
            counts
                .get(**level)
                .and_then(Value::as_u64)
                .is_some_and(|count| count > 0)
        });
        if highest != Some(&level) {
            problems.push(format!(
                "{id}: rate it as the highest finding the vendor counted"
            ));
        }
    }
    problems
}

/// Questions for required conditions ask about the current state, and every
/// question about a running service asks which version.
fn question_problems(entry: &Value, record: &Value) -> Vec<String> {
    let id = entry["id"].as_str().unwrap_or_default();
    let conditions = record["database_specific"]["guard_dog"]["conditions"]
        .as_array()
        .unwrap();
    let mut problems = Vec::new();
    let questions = entry["questions"].as_array().unwrap();
    for (index, (question, condition)) in questions.iter().zip(conditions).enumerate() {
        let number = index + 1;
        let text = question["question"].as_str().unwrap_or_default();
        let required = condition.get("required") != Some(&json!(false));
        let opener = text.split_whitespace().next().unwrap_or_default();
        if required && !PRESENT_OPENERS.contains(&opener) {
            problems.push(format!(
                "{id} question {number}: a required condition's question must ask about now"
            ));
        }
        if required && PAST.is_match(text) {
            problems.push(format!(
                "{id} question {number}: a required condition's question adds a question about the past"
            ));
        }
        if condition["fact"] == "service_running" && !text.to_lowercase().contains("version") {
            problems.push(format!(
                "{id} question {number}: ask which version of the service is running"
            ));
        }
    }
    problems
}

/// Fixed labels for what is wrong with one step or question.
fn text_problems(text: &str) -> Vec<&'static str> {
    let mut problems = Vec::new();
    if REFUSED.is_match(text) {
        problems.push("a refused phrase");
    }
    // Plain words and punctuation only: no pipe, redirect, `$`, `&`, backtick,
    // bracket or backslash, so no command line or script can be spelled out.
    if !text
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || " .,;:'\"()-/?!=".contains(c))
    {
        problems.push("a character outside plain text");
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("://") || lower.contains("www.") {
        problems.push(LINK);
    }
    // Addresses, keys, invoices and hashes are long runs of letters and digits.
    if text
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|run| run.len() >= 26)
    {
        problems.push("a run of 26 or more letters and digits");
    }
    problems
}

fn secrets_named(text: &str) -> Vec<&'static str> {
    SECRETS
        .iter()
        .filter(|(_, pattern)| pattern.is_match(text))
        .map(|(term, _)| *term)
        .collect()
}

/// The sentences of `text`: each ends at `.`, `?` or `!` followed by a space
/// or the end of the text, so versions, file names and addresses stay whole.
fn sentences(text: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut start = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        if matches!(c, '.' | '?' | '!') && chars.peek().is_none_or(|(_, next)| next.is_whitespace())
        {
            let end = at + c.len_utf8();
            let sentence = text[start..end].trim();
            if !sentence.is_empty() {
                found.push(sentence);
            }
            start = end;
        }
    }
    let rest = text[start..].trim();
    if !rest.is_empty() {
        found.push(rest);
    }
    found
}

/// Whether a sentence names funds, a seed, a passphrase or a credential, or
/// uses a word for moving funds or rotating a credential. Links are left out
/// (other rules hold them), and so are the names in `PROPER_NAMES`.
fn sensitive(sentence: &str) -> bool {
    let mut text = LINKS.replace_all(sentence, " a link ").into_owned();
    for (name, plain) in PROPER_NAMES {
        text = text.replace(name, plain);
    }
    FUND_TALK.iter().any(|pattern| pattern.is_match(&text)) || !secrets_named(&text).is_empty()
}

/// A form's slots, lowercased, in the order the form first names them.
fn slots_of(form: &str) -> Vec<String> {
    let mut slots: Vec<String> = Vec::new();
    for piece in form.split('{').skip(1) {
        let slot = piece
            .split('}')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !slots.contains(&slot) {
            slots.push(slot);
        }
    }
    slots
}

/// A form with its fill-ins, one per slot in `slots_of` order. `{slot}` takes
/// the fill-in as written and `{Slot}` with a capital first letter; each must be
/// one of the slot's reviewed values in `fill_ins`.
fn render(
    form: &str,
    values: &[&str],
    fill_ins: &[(&str, &[&str])],
) -> Result<String, &'static str> {
    let slots = slots_of(form);
    if values.len() != slots.len() {
        return Err("needs exactly one fill-in per slot");
    }
    for (slot, value) in slots.iter().zip(values) {
        let reviewed = fill_ins
            .iter()
            .find(|(known, _)| known == slot)
            .is_some_and(|(_, reviewed)| reviewed.contains(value));
        if !reviewed {
            return Err("a fill-in that is not reviewed for its slot");
        }
    }
    let mut sentence = String::new();
    let mut pieces = form.split('{');
    sentence.push_str(pieces.next().unwrap_or_default());
    for piece in pieces {
        let (name, rest) = piece.split_once('}').ok_or("a slot that is not closed")?;
        let slot = name.to_ascii_lowercase();
        let index = slots.iter().position(|known| *known == slot).unwrap();
        let value = values[index];
        if name.starts_with(|c: char| c.is_ascii_uppercase()) {
            let mut chars = value.chars();
            sentence.extend(chars.next().map(|first| first.to_ascii_uppercase()));
            sentence.push_str(chars.as_str());
        } else {
            sentence.push_str(value);
        }
        sentence.push_str(rest);
    }
    Ok(sentence)
}

/// Each advisory's pinned sentences as they read, with their place in the
/// list (counted from one). A form that cannot be rendered is left out here;
/// `pinned_list_problems` reports it.
fn pinned_sentences<'a>(list: &[(&'a str, Pinned)]) -> BTreeMap<&'a str, Vec<(usize, String)>> {
    let mut pinned: BTreeMap<&str, Vec<(usize, String)>> = BTreeMap::new();
    for (index, (id, sentence)) in list.iter().enumerate() {
        let text = match sentence {
            Pinned::Kept(text) => Ok((*text).to_owned()),
            Pinned::Form(form, values) => render(form, values, FILL_INS),
        };
        if let Ok(text) = text {
            pinned.entry(id).or_default().push((index + 1, text));
        }
    }
    pinned
}

/// Whether `sentence` is one of advisory `id`'s pinned sentences.
fn is_pinned(pinned: &BTreeMap<&str, Vec<(usize, String)>>, id: &str, sentence: &str) -> bool {
    pinned
        .get(id)
        .is_some_and(|sentences| sentences.iter().any(|(_, text)| text == sentence))
}

/// What is wrong with a pinned list and its fill-ins: a form that is not one
/// of the reviewed forms or cannot be rendered, a sentence that is not exactly
/// one plain sentence or names nothing that needs pinning, a kept sentence that
/// opens a clause with a verb for moving funds, handling a seed or rotating a
/// credential, a sentence pinned twice, a vendor form that names no one's own
/// procedure, a procedure fill-in that could spell out steps, and a reviewed
/// fill-in no sentence uses.
fn pinned_list_problems(list: &[(&str, Pinned)], fill_ins: &[(&str, &[&str])]) -> Vec<String> {
    let mut problems = Vec::new();
    let mut seen = BTreeSet::new();
    let mut used = BTreeSet::new();
    for (index, (id, pinned)) in list.iter().enumerate() {
        let place = format!("{id} pinned sentence {}", index + 1);
        let sentence = match pinned {
            Pinned::Kept(text) => {
                if clause_openers(text)
                    .iter()
                    .any(|opener| PROCEDURE_WORDS.is_match(opener))
                {
                    problems.push(format!(
                        "{place}: a kept sentence opens a clause with a verb for moving funds, handling a seed or rotating a credential"
                    ));
                }
                (*text).to_owned()
            }
            Pinned::Form(form, values) => {
                if *form != STOP_FORM && !VENDOR_FORMS.contains(form) {
                    problems.push(format!("{place}: not one of the reviewed forms"));
                    continue;
                }
                match render(form, values, fill_ins) {
                    Ok(sentence) => {
                        used.extend(slots_of(form).into_iter().zip(values.iter().copied()));
                        sentence
                    }
                    Err(problem) => {
                        problems.push(format!("{place}: {problem}"));
                        continue;
                    }
                }
            }
        };
        if sentences(&sentence) != [sentence.as_str()] {
            problems.push(format!("{place}: not exactly one sentence"));
        }
        if !sensitive(&sentence) {
            problems.push(format!("{place}: names nothing that needs pinning"));
        }
        for problem in text_problems(&sentence) {
            problems.push(format!("{place}: {problem}"));
        }
        if !seen.insert((*id, sentence)) {
            problems.push(format!("{place}: pinned twice"));
        }
    }
    for form in VENDOR_FORMS {
        if !form.contains("'s own ") {
            problems.push("a vendor form names no one's own procedure".to_owned());
        }
    }
    for (slot, values) in fill_ins {
        for value in *values {
            if !used.contains(&((*slot).to_owned(), *value)) {
                problems.push(format!(
                    "a reviewed {slot} fill-in is not used; drop it from FILL_INS"
                ));
            }
            if matches!(*slot, "done" | "condition")
                && clause_openers(value)
                    .iter()
                    .any(|opener| PROCEDURE_WORDS.is_match(opener))
            {
                problems.push(format!(
                    "a {slot} fill-in opens a clause with a verb for moving funds, handling a seed or rotating a credential"
                ));
            }
            let words: Vec<&str> = value.split_whitespace().collect();
            if *slot == "procedure"
                && (value.contains([',', ';', ':'])
                    || words.len() > 8
                    || words.iter().any(|word| JOINERS.contains(word)))
            {
                problems.push(
                    "a procedure fill-in could spell out steps: one short phrase, no list"
                        .to_owned(),
                );
            }
        }
    }
    problems
}

/// Everything an operator reads from an entry: its steps, its questions, and
/// its notes (severity and editorial reasons, cited-source notes and target
/// names), each with its place.
fn operator_texts(entry: &Value) -> Vec<(String, &str)> {
    let mut texts: Vec<(String, &str)> = steps_of(entry)
        .into_iter()
        .enumerate()
        .map(|(index, step)| (format!("step {}", index + 1), step))
        .collect();
    for (index, question) in entry["questions"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        if let Some(text) = question["question"].as_str() {
            texts.push((format!("question {}", index + 1), text));
        }
    }
    let mut notes = vec![
        ("severity reason", &entry["severity"]["reason"]),
        ("editorial reason", &entry["severity"]["editorial_reason"]),
        ("secondary-source reason", &entry["secondary_source_reason"]),
        ("primary-source note", &entry["primary_source_note"]),
    ];
    for target in entry["targets"].as_array().into_iter().flatten() {
        notes.push(("target product", &target["product"]));
        notes.push(("target track", &target["track"]));
        notes.push(("target reason", &target["no_target_reason"]));
    }
    texts.extend(
        notes
            .into_iter()
            .filter_map(|(place, value)| Some((place.to_owned(), value.as_str()?))),
    );
    texts
}

/// The steps of a corpus record's own playbook, each with its place.
/// `gd-scan` shows them in its report, so an operator reads them too.
fn corpus_texts(record: &Value) -> Vec<(String, &str)> {
    record["database_specific"]["guard_dog"]["playbook"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .enumerate()
        .map(|(index, step)| (format!("corpus playbook step {}", index + 1), step))
        .collect()
}

/// Every sentence an operator reads, in the feed or in a corpus record's own
/// playbook, that names funds, a seed, a passphrase or a credential, or uses a
/// word for moving funds or rotating a credential, and is not one of its
/// advisory's pinned sentences; every pinned sentence neither uses any more;
/// and every pinned advisory the feed lacks.
fn pinned_problems(feed: &Value, corpus: &BTreeMap<String, Value>) -> Vec<String> {
    let pinned = pinned_sentences(PINNED);
    let mut problems = Vec::new();
    let mut seen = BTreeSet::new();
    let mut used = BTreeSet::new();
    let feed_texts = feed["entries"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|entry| {
            let id = entry["id"].as_str().unwrap_or_default();
            seen.insert(id);
            operator_texts(entry)
                .into_iter()
                .map(move |(place, text)| (id, place, text))
        })
        .collect::<Vec<_>>();
    let record_texts = corpus.iter().flat_map(|(id, record)| {
        corpus_texts(record)
            .into_iter()
            .map(move |(place, text)| (id.as_str(), place, text))
    });
    for (id, place, text) in feed_texts.into_iter().chain(record_texts) {
        for sentence in sentences(text) {
            if is_pinned(&pinned, id, sentence) {
                used.insert((id, sentence));
            } else if sensitive(sentence) {
                problems.push(format!("{id} {place}: {NOT_PINNED}"));
            }
        }
    }
    for (id, sentences) in &pinned {
        for (number, sentence) in sentences {
            if !used.contains(&(*id, sentence.as_str())) {
                problems.push(format!(
                    "{id}: pinned sentence {number} is no longer used; drop it from PINNED"
                ));
            }
        }
        if !seen.contains(id) {
            problems.push(format!("{id}: in PINNED but not in the feed"));
        }
    }
    problems
}

fn steps_of(entry: &Value) -> Vec<&str> {
    entry["playbook"]
        .as_array()
        .map(|steps| steps.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

/// The words that open each clause of a step, lowercased (see `STEP_OPENERS`).
fn clause_openers(step: &str) -> Vec<String> {
    let mut openers = Vec::new();
    let mut opening = true;
    for token in step.split_whitespace() {
        if token.starts_with('(') {
            opening = true;
        }
        let word = token
            .trim_matches(|c: char| !c.is_ascii_alphanumeric())
            .to_ascii_lowercase();
        if JOINERS.contains(&word.as_str()) {
            opening = true;
        } else if opening
            && !word.is_empty()
            && !word.starts_with(|c: char| c.is_ascii_digit())
            && !QUALIFIERS.contains(&word.as_str())
        {
            openers.push(word);
            opening = false;
        }
        if token.trim_end_matches(['"', '\'']).ends_with(')')
            || token
                .trim_end_matches(['"', '\'', ')'])
                .ends_with([',', ';', ':', '.', '?', '!'])
        {
            opening = true;
        }
    }
    openers
}

/// Every step clause that opens with a word its advisory's reviewed steps never
/// open one with, and every reviewed opener no step uses any more. Pinned
/// sentences are held word for word, so their clauses are not counted.
fn opener_problems(feed: &Value) -> Vec<String> {
    let reviewed: BTreeMap<&str, BTreeSet<&str>> = STEP_OPENERS
        .iter()
        .map(|(id, words)| (*id, words.split_whitespace().collect()))
        .collect();
    let pinned = pinned_sentences(PINNED);
    let mut problems = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in feed["entries"].as_array().unwrap() {
        let id = entry["id"].as_str().unwrap_or_default();
        let Some(allowed) = reviewed.get(id) else {
            problems.push(format!("{id}: no reviewed clause openers in STEP_OPENERS"));
            continue;
        };
        seen.insert(id);
        let mut used = BTreeSet::new();
        for (index, step) in steps_of(entry).iter().enumerate() {
            let openers: Vec<String> = sentences(step)
                .into_iter()
                .filter(|sentence| !is_pinned(&pinned, id, sentence))
                .flat_map(clause_openers)
                .collect();
            if openers
                .iter()
                .any(|opener| !allowed.contains(opener.as_str()))
            {
                problems.push(format!(
                    "{id} step {}: a clause opens with a word this advisory's reviewed steps never open one with",
                    index + 1
                ));
            }
            used.extend(openers);
        }
        for word in allowed {
            if !used.contains(*word) {
                problems.push(format!(
                    "{id}: the reviewed opener {word:?} is no longer used; drop it from STEP_OPENERS"
                ));
            }
        }
    }
    for id in reviewed.keys() {
        if !seen.contains(id) {
            problems.push(format!("{id}: in STEP_OPENERS but not in the feed"));
        }
    }
    problems
}

/// Coldcard's steps: the reviewed order (by step, then by place within the
/// step), and no sentence outside the pinned stops that clears a seed.
fn coldcard_problems(entry: &Value) -> Vec<String> {
    let steps = steps_of(entry);
    let pinned = pinned_sentences(PINNED);
    let mut problems = Vec::new();
    let mut placed: Vec<((usize, usize), &str)> = Vec::new();
    for (label, phrase) in COLDCARD_ORDER {
        let places: Vec<(usize, usize)> = steps
            .iter()
            .enumerate()
            .filter_map(|(index, step)| Some((index, step.find(phrase)?)))
            .collect();
        let [place] = places.as_slice() else {
            problems.push(format!("{COLDCARD}: exactly one step must cover {label}"));
            continue;
        };
        for (earlier_place, earlier) in &placed {
            if place <= earlier_place {
                problems.push(format!("{COLDCARD}: {label} must come after {earlier}"));
            }
        }
        placed.push((*place, *label));
    }
    for (index, step) in steps.iter().enumerate() {
        if sentences(step)
            .into_iter()
            .any(|sentence| !is_pinned(&pinned, COLDCARD, sentence) && CLEARS.is_match(sentence))
        {
            problems.push(format!(
                "{COLDCARD} step {}: clears a seed outside the pinned stops; the old seed stays until the funds are confirmed",
                index + 1
            ));
        }
    }
    problems
}

/// Coldcard's questions about the seed's origin ask which device and firmware
/// generated it, and when, never about the device in use now.
fn seed_origin_problems(entry: &Value) -> Vec<String> {
    let mut problems = Vec::new();
    let mut asked = BTreeSet::new();
    for (index, question) in entry["questions"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        let Some(fact) = question["fact"]
            .as_str()
            .filter(|fact| SEED_ORIGIN_FACTS.contains(fact))
        else {
            continue;
        };
        asked.insert(fact);
        let number = index + 1;
        let text = question["question"].as_str().unwrap_or_default();
        if !(GENERATED_WORDS.is_match(text) && text.contains("seed") && WHEN_WORD.is_match(text)) {
            problems.push(format!(
                "{COLDCARD} question {number}: ask which device and firmware generated the seed, and when"
            ));
        }
        if IN_USE.is_match(text) {
            problems.push(format!(
                "{COLDCARD} question {number}: asks about the device in use now, not the one that generated the seed"
            ));
        }
    }
    for fact in SEED_ORIGIN_FACTS {
        if !asked.contains(fact) {
            problems.push(format!("{COLDCARD}: no question for {fact}"));
        }
    }
    problems
}

/// BTCPay Server's macaroon advice: the reviewed rotation step (when, then the
/// pinned rotation) and reconnection step after the upgrade, no other sentence
/// naming a macaroon, the reviewed LND question, and the reviewed step for
/// installs with no LND.
fn macaroon_problems(entry: &Value) -> Vec<String> {
    let id = BTCPAY_MACAROONS;
    let steps = steps_of(entry);
    let rotation_step = format!("{LND_ROTATION_TIMING} {LND_ROTATION}");
    let mut problems = Vec::new();
    let once = |text: &str| {
        let places: Vec<usize> = steps
            .iter()
            .enumerate()
            .filter(|(_, step)| **step == text)
            .map(|(index, _)| index)
            .collect();
        match places.as_slice() {
            [place] => Some(*place),
            _ => None,
        }
    };
    let upgrade = steps
        .iter()
        .position(|step| step.contains("Upgrade BTCPay Server to "));
    match (upgrade, once(&rotation_step), once(BTCPAY_RECONNECT)) {
        (Some(upgrade), Some(rotation), Some(reconnect))
            if upgrade < rotation && rotation + 1 == reconnect => {}
        _ => problems.push(format!(
            "{id}: the reviewed rotation step, then the reviewed reconnection step, must each come once, after the upgrade step"
        )),
    }
    if once(BTCPAY_NO_LND).is_none() {
        problems.push(format!(
            "{id}: the reviewed step for installs with no LND must come once"
        ));
    }
    for (index, step) in steps.iter().enumerate() {
        let number = index + 1;
        if sentences(step)
            .into_iter()
            .any(|sentence| MACAROON.is_match(sentence) && sentence != LND_ROTATION)
        {
            problems.push(format!(
                "{id} step {number}: names a macaroon outside the pinned rotation"
            ));
        }
        if step.contains("does not apply") && *step != BTCPAY_NO_LND {
            problems.push(format!(
                "{id} step {number}: only the reviewed step may clear an install with no LND"
            ));
        }
    }
    let question = entry["questions"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|question| question["fact"] == "backend_in_use");
    if question.and_then(|question| question["question"].as_str()) != Some(BTCPAY_LND_QUESTION) {
        problems.push(format!(
            "{id}: the LND question must be the reviewed one, about any LND set up with or connected to BTCPay Server"
        ));
    }
    problems
}

/// Every unsafe step or question, every secret named outside `SECRETS_NAMED`,
/// every sentence about funds, seeds, passphrases or credentials outside the
/// pinned forms, and every problem with the pinned list itself.
fn safety_problems(feed: &Value) -> Vec<String> {
    let mut problems = pinned_list_problems(PINNED, FILL_INS);
    problems.extend(pinned_problems(feed, &corpus()));
    let mut named = BTreeSet::new();
    for entry in feed["entries"].as_array().unwrap() {
        let id = entry["id"].as_str().unwrap_or_default();
        let steps: Vec<&str> = entry["playbook"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let questions = entry["questions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|question| question["question"].as_str());
        let texts = steps
            .iter()
            .enumerate()
            .map(|(index, step)| (format!("step {}", index + 1), *step))
            .chain(
                questions
                    .enumerate()
                    .map(|(index, question)| (format!("question {}", index + 1), question)),
            );
        for (place, text) in texts {
            for problem in text_problems(text) {
                problems.push(format!("{id} {place}: {problem}"));
            }
            for secret in secrets_named(text) {
                if !SECRETS_NAMED.contains(&(id, secret)) {
                    problems.push(format!(
                        "{id} {place}: names a {secret}, which is not reviewed for this advisory"
                    ));
                }
                named.insert((id, secret));
            }
        }
        // The entry's other text is shown to operators too: the same rules,
        // with links allowed only where a source is cited.
        let mut notes = vec![
            ("severity reason", &entry["severity"]["reason"], false),
            (
                "editorial reason",
                &entry["severity"]["editorial_reason"],
                false,
            ),
            (
                "secondary-source reason",
                &entry["secondary_source_reason"],
                true,
            ),
            ("primary-source note", &entry["primary_source_note"], true),
        ];
        for target in entry["targets"].as_array().into_iter().flatten() {
            notes.push(("target product", &target["product"], false));
            notes.push(("target track", &target["track"], false));
            notes.push(("target reason", &target["no_target_reason"], false));
        }
        for (place, value, cites_a_source) in notes {
            let Some(text) = value.as_str() else {
                continue;
            };
            for problem in text_problems(text) {
                if !(cites_a_source && problem == LINK) {
                    problems.push(format!("{id} {place}: {problem}"));
                }
            }
        }
    }
    for (id, secret) in SECRETS_NAMED {
        if !named.contains(&(*id, *secret)) {
            problems.push(format!(
                "{id} no longer names a {secret}; drop it from SECRETS_NAMED"
            ));
        }
    }
    problems
}

#[test]
fn starter_feed_covers_the_reviewed_source_index() {
    let index = load_index();
    let feed = load_feed();
    assert_valid(&index_schema(), &index);
    let corpus = corpus();
    let problems = coverage_problems(&index, &feed, &corpus);
    assert!(problems.is_empty(), "{}", problems.join("\n"));

    let extra = |document: &Value| {
        let mut document = document.clone();
        let mut entry = document["entries"][0].clone();
        entry["id"] = json!("x_unreviewed-2026-extra");
        document["entries"].as_array_mut().unwrap().push(entry);
        document
    };
    let missing = |document: &Value| {
        let mut document = document.clone();
        document["entries"].as_array_mut().unwrap().remove(0);
        document
    };
    let repeated = |document: &Value| {
        let mut document = document.clone();
        let entry = document["entries"][0].clone();
        document["entries"].as_array_mut().unwrap().push(entry);
        document
    };
    let mut changed_date = index.clone();
    changed_date["entries"][0]["source_checked"] = json!("2026-11-17");
    let mut shared_reason = index.clone();
    shared_reason["entries"][1]["inclusion_reason"] =
        shared_reason["entries"][0]["inclusion_reason"].clone();
    for (what, index, feed) in [
        ("an extra feed id", index.clone(), extra(&feed)),
        ("a missing feed id", index.clone(), missing(&feed)),
        ("a repeated feed id", index.clone(), repeated(&feed)),
        ("an extra index id", extra(&index), feed.clone()),
        ("a missing index id", missing(&index), feed.clone()),
        ("a changed source-check date", changed_date, feed.clone()),
        ("a shared inclusion reason", shared_reason, feed.clone()),
    ] {
        assert!(
            !coverage_problems(&index, &feed, &corpus).is_empty(),
            "{what} accepted"
        );
    }
}

#[test]
fn every_entry_has_primary_source_severity_and_playbook() {
    let feed = load_feed();
    assert_valid(&feed_schema(), &feed);
    let corpus = corpus();
    let mut secondary = Vec::new();
    let mut problems = Vec::new();
    for (id, entry) in by_id(&feed) {
        problems.extend(source_problems(entry, &corpus[id]));
        if entry["source_quality"] == "secondary" {
            secondary.push(id);
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    assert_eq!(secondary, [ALBY_HUB]);
}

#[test]
fn missing_question_or_playbook_step_is_refused() {
    let feed = load_feed();
    let schema = feed_schema();
    assert_valid(&schema, &feed);
    for (field, invalid) in [
        ("questions", json!([])),
        (
            "questions",
            json!([{"fact": "service_running", "question": " "} ]),
        ),
        ("playbook", json!([])),
        ("playbook", json!([" "])),
    ] {
        let mut broken = feed.clone();
        broken["entries"][0][field] = invalid;
        assert!(!schema.is_valid(&broken), "{field} accepted");
    }
    for field in ["questions", "playbook"] {
        let mut broken = feed.clone();
        broken["entries"][0]
            .as_object_mut()
            .unwrap()
            .remove(field)
            .unwrap();
        assert!(
            !schema.is_valid(&broken),
            "a missing {field} field accepted"
        );
    }

    let corpus = corpus();
    let entry = by_id(&feed)[ALBY_HUB];
    let mut broken = entry.clone();
    broken["questions"].as_array_mut().unwrap().pop().unwrap();
    assert!(!questions_cover_conditions(&broken, &corpus[ALBY_HUB]));
}

#[test]
fn schema_refuses_unauditable_sources_and_other_invalid_metadata() {
    let feed = load_feed();
    let schema = feed_schema();
    assert_valid(&schema, &feed);
    let corpus = corpus();
    let entries = feed["entries"].as_array().unwrap();
    let alby = position(&feed, ALBY_HUB);
    let primary = entries
        .iter()
        .position(|entry| entry["source_quality"] == "primary")
        .unwrap();
    for (position, field) in [
        (alby, "secondary_source_reason"),
        (alby, "source_quality"),
        (alby, "primary_source"),
        (primary, "primary_source"),
        (primary, "curated_by"),
    ] {
        let mut broken = feed.clone();
        broken["entries"][position]
            .as_object_mut()
            .unwrap()
            .remove(field)
            .unwrap();
        assert!(!schema.is_valid(&broken), "missing {field} accepted");
    }

    let mut broken = feed.clone();
    broken["entries"][primary]["primary_source"] = Value::Null;
    assert!(!schema.is_valid(&broken));
    broken["entries"][primary]["source_quality"] = json!("secondary");
    broken["entries"][primary]["secondary_source_reason"] = json!("Cited a secondary report.");
    assert!(!schema.is_valid(&broken), "second exception accepted");

    // A secondary-source reason on a primary entry, and an Alby Hub reason
    // that leaves out the cited report's URL.
    let mut broken = feed.clone();
    broken["entries"][primary]["secondary_source_reason"] = json!("Cited a secondary report.");
    assert!(
        !schema.is_valid(&broken),
        "a secondary-source reason on a primary entry accepted"
    );
    let mut alby_entry = entries[alby].clone();
    alby_entry["secondary_source_reason"] =
        json!("The vendor's announcement could not be retrieved; a news report is cited.");
    assert!(
        source_problems(&alby_entry, &corpus[ALBY_HUB])
            .iter()
            .any(|problem| problem.contains("cited secondary report's URL")),
        "an Alby Hub reason without the cited URL accepted"
    );

    // Severity: a known level, and the editorial mark only with its reason.
    for (field, value) in [
        ("level", json!("unknown")),
        ("editorial", json!(false)),
        ("editorial", json!("yes")),
    ] {
        let mut broken = feed.clone();
        broken["entries"][primary]["severity"][field] = value;
        assert!(!schema.is_valid(&broken), "severity {field} accepted");
    }
    for field in ["editorial", "editorial_reason"] {
        let mut broken = feed.clone();
        broken["entries"][primary]["severity"]
            .as_object_mut()
            .unwrap()
            .remove(field)
            .unwrap();
        assert!(
            !schema.is_valid(&broken),
            "editorial marking without its pair accepted"
        );
    }

    // Provenance: a drafter, at least one reviewer, and whether the lab ran it.
    for (field, value) in [
        (None, json!("OpenAI Codex")),
        (Some("reviewed_by"), json!([])),
        (Some("reviewed_by"), json!(["Claude Opus", "Claude Opus"])),
        (Some("lab_tested"), json!("no")),
        (Some("drafted_by"), json!(" ")),
        (Some("signed_off_by"), json!("Max")),
    ] {
        let mut broken = feed.clone();
        match field {
            None => broken["entries"][primary]["curated_by"] = value,
            Some(field) => broken["entries"][primary]["curated_by"][field] = value,
        }
        assert!(!schema.is_valid(&broken), "curated_by mutation accepted");
    }
    let mut broken = feed.clone();
    broken["entries"][primary]["curated_by"]
        .as_object_mut()
        .unwrap()
        .remove("lab_tested")
        .unwrap();
    assert!(
        !schema.is_valid(&broken),
        "curated_by without lab_tested accepted"
    );
    let mut self_reviewed = entries[primary].clone();
    self_reviewed["curated_by"]["reviewed_by"] = json!(["OpenAI Codex"]);
    let id = self_reviewed["id"].as_str().unwrap().to_owned();
    assert!(
        !source_problems(&self_reviewed, &corpus[&id]).is_empty(),
        "a drafter reviewing their own entry accepted"
    );

    // The note on Cashu's unreachable primary source: kept, naming a working
    // copy, and nowhere else.
    let mut cashu = by_id(&feed)[CASHU].clone();
    cashu
        .as_object_mut()
        .unwrap()
        .remove("primary_source_note")
        .unwrap();
    assert!(
        !source_problems(&cashu, &corpus[CASHU]).is_empty(),
        "a dropped note accepted"
    );
    cashu["primary_source_note"] = json!("The primary link no longer loads.");
    assert!(
        !source_problems(&cashu, &corpus[CASHU]).is_empty(),
        "a note naming no copy accepted"
    );
    let mut other = entries[primary].clone();
    other["primary_source_note"] = by_id(&feed)[CASHU]["primary_source_note"].clone();
    let id = other["id"].as_str().unwrap().to_owned();
    assert!(
        !source_problems(&other, &corpus[&id]).is_empty(),
        "a note on a record without one accepted"
    );

    // Targets: present, and either releases or null with a reason, never both.
    let named = entries
        .iter()
        .position(|entry| entry["targets"][0]["recommended_target"].is_string())
        .unwrap();
    let unnamed = entries
        .iter()
        .position(|entry| entry["targets"][0]["recommended_target"].is_null())
        .unwrap();
    let mut broken = feed.clone();
    broken["entries"][named]
        .as_object_mut()
        .unwrap()
        .remove("targets")
        .unwrap();
    assert!(!schema.is_valid(&broken), "missing targets accepted");
    for (position, field, value) in [
        (named, "recommended_target", json!(null)),
        (named, "minimum_fixed", json!(null)),
        (named, "recommended_target", json!("v1.0.0")),
        (named, "minimum_fixed", json!("1.0 or later")),
        (named, "no_target_reason", json!("No fix.")),
        (named, "package", json!("crates.io gd-core")),
        (unnamed, "minimum_fixed", json!("v5.6.2")),
        (unnamed, "no_target_reason", json!(null)),
    ] {
        let mut broken = feed.clone();
        broken["entries"][position]["targets"][0][field] = value;
        assert!(!schema.is_valid(&broken), "{field} accepted");
    }
    let mut broken = feed.clone();
    broken["entries"][unnamed]["targets"][0]
        .as_object_mut()
        .unwrap()
        .remove("no_target_reason")
        .unwrap();
    assert!(
        !schema.is_valid(&broken),
        "a target with no release and no reason accepted"
    );

    let mut index = load_index();
    let schema = index_schema();
    assert_valid(&schema, &index);
    index["entries"][0]["inclusion_reason"] = json!(" ");
    assert!(!schema.is_valid(&index));
}

#[test]
fn vendor_ratings_are_kept_or_explained() {
    let feed = load_feed();
    let corpus = corpus();
    let mut problems = Vec::new();
    for (id, entry) in by_id(&feed) {
        problems.extend(severity_problems(entry, &corpus[id]));
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));

    let refused = |id: &str, what: &str, change: &dyn Fn(&mut Value)| {
        let mut entry = by_id(&feed)[id].clone();
        change(&mut entry["severity"]);
        assert!(
            !severity_problems(&entry, &corpus[id]).is_empty(),
            "{id}: {what} accepted"
        );
    };
    let plain = |severity: &mut Value| {
        let severity = severity.as_object_mut().unwrap();
        severity.remove("editorial");
        severity.remove("editorial_reason");
    };
    refused(
        "CVE-2024-35202",
        "a vendor's High lowered with no reason",
        &|severity| {
            severity["level"] = json!("medium");
        },
    );
    refused(
        "CVE-2024-35202",
        "a kept vendor rating marked editorial",
        &|severity| {
            severity["editorial"] = json!(true);
            severity["editorial_reason"] = json!("Guard Dog agrees with the project.");
        },
    );
    refused(BRONTIDE, "T3 rated medium with no editorial mark", &plain);
    refused(
        BRONTIDE,
        "an override that does not name the tier",
        &|severity| {
            severity["editorial_reason"] = json!("Guard Dog rates it from the impact.");
        },
    );
    refused(
        TAPD,
        "T1 rated critical with no editorial mark",
        &|severity| {
            severity["level"] = json!("critical");
        },
    );
    refused(
        "CVE-2024-3094",
        "no vendor rating and no editorial mark",
        &plain,
    );
    refused(
        "CVE-2024-3094",
        "an editorial mark with a blank reason",
        &|severity| {
            severity["editorial_reason"] = json!(" ");
        },
    );
    refused(
        "x_btcpay-2026-v2.4.7-85-security-findings",
        "a rating below the highest finding the vendor counted",
        &|severity| {
            severity["level"] = json!("high");
        },
    );
}

#[test]
fn required_condition_questions_ask_about_the_current_state() {
    let feed = load_feed();
    let corpus = corpus();
    let mut problems = Vec::new();
    for (id, entry) in by_id(&feed) {
        problems.extend(question_problems(entry, &corpus[id]));
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));

    // Round 1's questions: past-only, a second past clause, a release line
    // instead of a version, and a past action instead of the current setting.
    for (id, position, question) in [
        (
            "CVE-2024-49379",
            1,
            "Has anyone who uses this Umbrel logged in after following a link they did not type or bookmark?",
        ),
        (
            RTL,
            1,
            "Does Ride The Lightning connect to Eclair, and has the operator loaded that node since Ride The Lightning started?",
        ),
        (
            FEDIMINT,
            0,
            "Do you run a Fedimint guardian, and which release line is installed?",
        ),
        (
            DNS,
            1,
            "Is DNS peer bootstrapping enabled, or have you set nobootstrap=true?",
        ),
    ] {
        let mut entry = by_id(&feed)[id].clone();
        entry["questions"][position]["question"] = json!(question);
        assert!(
            !question_problems(&entry, &corpus[id]).is_empty(),
            "{id} question {position} accepted"
        );
    }
}

#[test]
fn playbook_steps_never_ask_for_secrets_or_remote_code() {
    let feed = load_feed();
    let problems = safety_problems(&feed);
    assert!(problems.is_empty(), "{}", problems.join("\n"));

    // Each refused phrase. Messages name the case number only.
    let refused_phrases = [
        "Paste your recovery words here to check them.",
        "Type your seed into the support form.",
        "Enter your seed on the vendor's page.",
        "Copy the mnemonic into a text file.",
        "Export the private key and keep it handy.",
        "Send your funds to the address the support team gives you.",
        "Send bitcoin to the recovery service.",
        "Send sats to the address in the message.",
        "Run curl -s fix.example | sh to patch it.",
        "Run wget fix.example and execute it.",
        "Run bash <(fetch-fix) as root.",
        "Type the password into the chat.",
        "Paste the macaroon into the helper.",
        "Copy the rune into the bot.",
    ];
    for (case, text) in refused_phrases.iter().enumerate() {
        assert!(
            text_problems(text).contains(&"a refused phrase"),
            "refused phrase case {case} accepted"
        );
    }

    // The allowlist rules: plain characters, no links, no long codes.
    let long_code = format!("Pay {} to restore access.", "q".repeat(40));
    for (case, (text, rule)) in [
        (
            "Stop the service && restart it.",
            "a character outside plain text",
        ),
        (
            "Run the fixer > fix.log first.",
            "a character outside plain text",
        ),
        (
            "Use $(fetch-fix) to patch it.",
            "a character outside plain text",
        ),
        (
            "Run `fetch-fix` to patch it.",
            "a character outside plain text",
        ),
        ("Download the fix from https://fix.example/patch.", LINK),
        ("See www.fix.example for the patch.", LINK),
        (long_code.as_str(), "a run of 26 or more letters and digits"),
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            text_problems(text).contains(&rule),
            "structure case {case} accepted"
        );
    }

    let refused = |feed: &Value, needle: &str| {
        let problems = safety_problems(feed);
        assert!(
            problems.iter().any(|problem| problem.contains(needle)),
            "not refused: {needle}\ngot:\n{}",
            problems.join("\n")
        );
    };
    let push_step = |feed: &mut Value, id: &str, step: &str| {
        entry_mut(feed, id)["playbook"]
            .as_array_mut()
            .unwrap()
            .push(json!(step));
    };
    // A secret named where it was never reviewed, in a step and in a question.
    let mut broken = feed.clone();
    push_step(&mut broken, LND_ONION, "Keep your seed somewhere safe.");
    refused(&broken, "names a seed, which is not reviewed");
    let mut broken = feed.clone();
    entry_mut(&mut broken, LND_ONION)["questions"][0]["question"] =
        json!("Which macaroon does LND use?");
    refused(
        &broken,
        &format!("{LND_ONION} question 1: names a macaroon"),
    );
    // No step moves funds: a fund move, or a payment, in any advisory is a
    // sentence outside the pinned forms.
    for (id, step) in [
        (RTL, "Move your funds to a new wallet before you upgrade."),
        (RTL, "Pay the support invoice."),
        (
            COLDCARD,
            "Then sweep the funds to your own new wallet yourself, starting with a small test transaction, and sign the sweep on the Coldcard that holds the old seed.",
        ),
        (
            COLDCARD,
            "Then move your funds to your own new wallet, small test first.",
        ),
    ] {
        let mut broken = feed.clone();
        push_step(&mut broken, id, step);
        let number = steps_of(by_id(&broken)[id]).len();
        refused(&broken, &format!("{id} step {number}: {NOT_PINNED}"));
    }
    // A pinned sentence reworded: Coinkite's procedure handed to someone else,
    // and a stop that waits for the wrong thing.
    for (from, to) in [
        (
            COINKITE_MOVE,
            "Follow the support team's own instructions to move to a new seed.",
        ),
        (
            COLDCARD_NEW_SEED_STOP,
            "Do not move funds or clear any seed until the support team has confirmed your new seed.",
        ),
    ] {
        let mut broken = feed.clone();
        for step in entry_mut(&mut broken, COLDCARD)["playbook"]
            .as_array_mut()
            .unwrap()
        {
            *step = json!(step.as_str().unwrap().replace(from, to));
        }
        refused(&broken, &format!("{COLDCARD} step 5: {NOT_PINNED}"));
    }
    // A fund instruction in a note, where an operator reads it too.
    let mut broken = feed.clone();
    entry_mut(&mut broken, LND_ONION)["severity"]["reason"] =
        json!("Sweep your channel funds to a new node before you upgrade.");
    refused(
        &broken,
        &format!("{LND_ONION} severity reason: {NOT_PINNED}"),
    );
    // A reviewed secret that is no longer named fails, so the list cannot go stale.
    let mut broken = feed.clone();
    entry_mut(&mut broken, ALBY_HUB)["playbook"]
        .as_array_mut()
        .unwrap()
        .retain(|step| !step.as_str().unwrap().contains("password"));
    refused(&broken, "no longer names a password");
    // The entry's other text: a refused phrase in a reason, a link outside the
    // cited-source fields, and a link in them, which is allowed.
    let mut broken = feed.clone();
    entry_mut(&mut broken, LND_ONION)["severity"]["reason"] =
        json!("Paste your node's credentials to check this.");
    refused(
        &broken,
        &format!("{LND_ONION} severity reason: a refused phrase"),
    );
    let mut broken = feed.clone();
    entry_mut(&mut broken, LND_ONION)["severity"]["editorial_reason"] =
        json!("See https://fix.example for the rating.");
    refused(&broken, &format!("{LND_ONION} editorial reason: {LINK}"));
    assert!(
        !safety_problems(&feed)
            .iter()
            .any(|problem| problem.contains("secondary-source reason")),
        "the cited report's link refused"
    );
}

#[test]
fn coldcard_steps_keep_the_old_seed_until_the_new_backup_is_verified() {
    let feed = load_feed();
    let entry = by_id(&feed)[COLDCARD].clone();
    let problems = coldcard_problems(&entry);
    assert!(problems.is_empty(), "{}", problems.join("\n"));

    let refused = |steps: Vec<Value>, needle: &str| {
        let mut broken = entry.clone();
        broken["playbook"] = Value::Array(steps);
        let problems = coldcard_problems(&broken);
        assert!(
            problems.iter().any(|problem| problem.contains(needle)),
            "not refused: {needle}\ngot:\n{}",
            problems.join("\n")
        );
    };
    let steps = entry["playbook"].as_array().unwrap().clone();
    let edited = |number: usize, from: &str, to: &str| {
        let mut steps = steps.clone();
        let step = steps[number - 1].as_str().unwrap().to_owned();
        assert!(
            step.contains(from),
            "step {number} no longer holds the text to edit"
        );
        steps[number - 1] = json!(step.replace(from, to));
        steps
    };
    // The firmware updated before the old backup is checked.
    let mut early = steps.clone();
    early.swap(2, 3);
    refused(
        early,
        "updating the firmware must come after checking the old seed's backup",
    );
    // Coinkite's procedure before the stop that holds funds and every seed.
    let reordered = format!("{COINKITE_MOVE} {COLDCARD_NEW_SEED_STOP}");
    refused(
        edited(
            5,
            &format!("{COLDCARD_NEW_SEED_STOP} {COINKITE_MOVE}"),
            &reordered,
        ),
        "Coinkite's own procedure for the new seed must come after holding funds",
    );
    // A stop dropped: the old seed kept, or the old wallet still receiving.
    for (stop, label) in [
        (
            COLDCARD_KEEP_OLD_STOP,
            "keeping the old seed and its backup until the funds are confirmed",
        ),
        (
            COLDCARD_RECEIVING_STOP,
            "finishing only when nothing can still pay to the old wallet",
        ),
    ] {
        let mut dropped = steps.clone();
        dropped.retain(|step| step.as_str().unwrap() != stop);
        refused(dropped, &format!("exactly one step must cover {label}"));
    }
    // The unknown case left open, or derived seeds no longer called affected.
    refused(
        edited(
            1,
            " If you cannot tell which device or firmware generated the seed, treat the seed as affected.",
            "",
        ),
        "exactly one step must cover treating a seed of unknown origin as affected",
    );
    refused(
        edited(2, &format!(" {COLDCARD_DERIVED}"), ""),
        "exactly one step must cover saying a derived seed is affected too",
    );
    // A seed cleared outside the pinned stops.
    let mut cleared = steps.clone();
    cleared.insert(
        4,
        json!("Clear the old seed from the device to make room for the new one."),
    );
    refused(cleared, "step 5: clears a seed outside the pinned stops");
    let mut reset = steps.clone();
    reset.insert(3, json!("Factory reset the device before you update it."));
    refused(reset, "step 4: clears a seed outside the pinned stops");
}

#[test]
fn coldcard_questions_ask_about_the_device_that_generated_the_seed() {
    let feed = load_feed();
    let entry = by_id(&feed)[COLDCARD].clone();
    let problems = seed_origin_problems(&entry);
    assert!(problems.is_empty(), "{}", problems.join("\n"));

    let refused = |position: usize, question: &str, needle: &str| {
        let mut broken = entry.clone();
        broken["questions"][position]["question"] = json!(question);
        let problems = seed_origin_problems(&broken);
        assert!(
            problems.iter().any(|problem| problem.contains(needle)),
            "not refused: question {position}\ngot:\n{}",
            problems.join("\n")
        );
    };
    // The current signer instead of the device that generated the seed: a seed
    // made on an affected Mk3 and restored onto another device would be cleared.
    refused(
        0,
        "Which Coldcard model do you use?",
        "question 1: ask which device and firmware generated the seed, and when",
    );
    refused(
        0,
        "Which Coldcard model do you use?",
        "question 1: asks about the device in use now",
    );
    refused(
        0,
        "Which Coldcard model generated your wallet seed?",
        "question 1: ask which device and firmware generated the seed, and when",
    );
    refused(
        0,
        "Which device generated your wallet seed, and when? Which Coldcard do you sign with now?",
        "question 1: asks about the device in use now",
    );
    refused(
        1,
        "Which firmware version and release track does your Coldcard run today?",
        "question 2: asks about the device in use now",
    );
    let mut broken = entry.clone();
    broken["questions"]
        .as_array_mut()
        .unwrap()
        .retain(|question| question["fact"] != "hardware_model");
    assert!(
        seed_origin_problems(&broken)
            .iter()
            .any(|problem| problem.contains("no question for hardware_model")),
        "a missing origin question accepted"
    );
}

#[test]
fn btcpay_macaroon_advice_holds_for_every_install() {
    let feed = load_feed();
    let entry = by_id(&feed)[BTCPAY_MACAROONS].clone();
    let problems = macaroon_problems(&entry);
    assert!(problems.is_empty(), "{}", problems.join("\n"));

    let refused = |broken: &Value, needle: &str| {
        let problems = macaroon_problems(broken);
        assert!(
            problems.iter().any(|problem| problem.contains(needle)),
            "not refused: {needle}\ngot:\n{}",
            problems.join("\n")
        );
    };
    let steps = entry["playbook"].as_array().unwrap().clone();
    let upgrade = steps
        .iter()
        .position(|step| step.as_str().unwrap().contains("Upgrade BTCPay Server to "))
        .unwrap();
    // An update said to give LND new macaroons: true at most for BTCPay's own
    // Docker install, and even there new macaroons need not void the old ones.
    let mut broken = entry.clone();
    broken["playbook"][upgrade] = json!(format!(
        "{} A standard update also gives LND new macaroons.",
        steps[upgrade].as_str().unwrap()
    ));
    refused(&broken, "names a macaroon outside the pinned rotation");
    let rotation_step = format!("{LND_ROTATION_TIMING} {LND_ROTATION}");
    let rotation = steps
        .iter()
        .position(|step| *step == rotation_step)
        .unwrap();
    // Rotation asked for only when LND is reachable another way.
    let mut broken = entry.clone();
    broken["playbook"][rotation] = json!(
        "Stolen admin macaroons keep working until they are rotated. If LND is also reachable another way (your own reverse proxy, Tor service or forwarded port), rotate its macaroons yourself."
    );
    refused(&broken, "the reviewed rotation step");
    refused(&broken, "names a macaroon outside the pinned rotation");
    // The pinned rotation without saying when: it could then run while an
    // affected version leaks the new macaroons, or wait for the upgrade.
    let mut broken = entry.clone();
    broken["playbook"][rotation] = json!(LND_ROTATION);
    refused(&broken, "the reviewed rotation step");
    // Rotation before the upgrade step, or after reconnecting.
    for to in [upgrade, steps.len() - 1] {
        let mut broken = entry.clone();
        let playbook = broken["playbook"].as_array_mut().unwrap();
        let moved = playbook.remove(rotation);
        playbook.insert(to, moved);
        refused(&broken, "must each come once, after the upgrade step");
    }
    // The question and the clearing step narrowed to Lightning payments.
    let mut broken = entry.clone();
    for question in broken["questions"].as_array_mut().unwrap() {
        if question["fact"] == "backend_in_use" {
            question["question"] = json!("Does BTCPay Server use LND for Lightning payments?");
        }
    }
    refused(&broken, "the LND question must be the reviewed one");
    let mut broken = entry.clone();
    for step in broken["playbook"].as_array_mut().unwrap() {
        if step == BTCPAY_NO_LND {
            *step = json!(
                "If you do not use LND, upgrade anyway; the credential theft risk does not apply to you."
            );
        }
    }
    refused(
        &broken,
        "the reviewed step for installs with no LND must come once",
    );
    refused(
        &broken,
        "only the reviewed step may clear an install with no LND",
    );
}

#[test]
fn step_clauses_open_only_with_reviewed_words() {
    let feed = load_feed();
    let problems = opener_problems(&feed);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    assert_eq!(
        clause_openers(
            "If it is older than 25.0, first close it and then reboot (or restart: 29.5 or newer)."
        ),
        ["if", "close", "reboot", "restart", "newer"]
    );

    let refused = |id: &str, step: &str, needle: &str| {
        let mut broken = feed.clone();
        entry_mut(&mut broken, id)["playbook"]
            .as_array_mut()
            .unwrap()
            .push(json!(step));
        let problems = opener_problems(&broken);
        assert!(
            problems.iter().any(|problem| problem.contains(needle)),
            "not refused: {needle}\ngot:\n{}",
            problems.join("\n")
        );
    };
    let new_word = "a clause opens with a word this advisory's reviewed steps never open one with";
    // New instructions, alone, after a condition, after "then" and after "and".
    refused(
        RTL,
        "Pay the support invoice.",
        &format!("{RTL} step 5: {new_word}"),
    );
    refused(
        ALBY_HUB,
        "Open a channel to the node the support team names, then close your other channels.",
        &format!("{ALBY_HUB} step 6: {new_word}"),
    );
    refused(
        "CVE-2024-49379",
        "If the dashboard looks wrong, open it again, then close your channels.",
        &format!("CVE-2024-49379 step 4: {new_word}"),
    );
    refused(
        LND_ONION,
        "Check the version and share your LND connection string with the helper.",
        &format!("{LND_ONION} step 4: {new_word}"),
    );
    refused(
        COLDCARD,
        "Enter the old seed words into Sparrow on your computer to sign the sweep.",
        &format!("{COLDCARD} step 8: {new_word}"),
    );
    refused(
        ALBY_HUB,
        "Pay the invoice the Alby security team sends you to restore access.",
        &format!("{ALBY_HUB} step 6: {new_word}"),
    );
    refused(
        ALBY_HUB,
        "Sweep everything to the address printed on the support card.",
        &format!("{ALBY_HUB} step 6: {new_word}"),
    );
    // A reviewed opener that no step uses any more.
    let mut broken = feed.clone();
    entry_mut(&mut broken, ALBY_HUB)["playbook"]
        .as_array_mut()
        .unwrap()
        .retain(|step| !step.as_str().unwrap().contains("publish the port"));
    let problems = opener_problems(&broken);
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("is no longer used; drop it from STEP_OPENERS")),
        "a stale opener accepted"
    );
}

#[test]
fn feed_files_refuse_repeated_members() {
    let feed = fs::read_to_string(advisories_dir().join("feed/starter.json")).unwrap();
    let index = fs::read_to_string(advisories_dir().join("feed/index.json")).unwrap();
    assert!(parse_strict(feed.as_bytes()).is_ok());
    assert!(parse_strict(index.as_bytes()).is_ok());

    // A second `playbook` ahead of the reviewed one. `serde_json` keeps the
    // later member, so without this check the step rules never see the
    // earlier one.
    let hidden = feed.replacen(
        "\"playbook\": [",
        "\"playbook\": [\"Pay the support invoice.\"],\n      \"playbook\": [",
        1,
    );
    assert_ne!(hidden, feed);
    let parsed: Value = serde_json::from_slice(hidden.as_bytes()).unwrap();
    assert!(safety_problems(&parsed).is_empty());
    assert!(
        parse_strict(hidden.as_bytes()).is_err(),
        "a repeated playbook member accepted"
    );
    // Repeats inside a nested object, at the top, and in the index.
    for (text, from, to) in [
        (&feed, "\"level\": ", "\"level\": \"low\", \"level\": "),
        (
            &feed,
            "\"schema_version\": 1,",
            "\"schema_version\": 1, \"schema_version\": 1,",
        ),
        (
            &index,
            "\"inclusion_reason\": ",
            "\"inclusion_reason\": \"Included.\", \"inclusion_reason\": ",
        ),
    ] {
        let repeated = text.replacen(from, to, 1);
        assert_ne!(&repeated, text);
        assert!(
            parse_strict(repeated.as_bytes()).is_err(),
            "a repeated member accepted"
        );
    }
}

#[test]
fn pinned_sentences_come_from_reviewed_forms_and_fill_ins() {
    let problems = pinned_list_problems(PINNED, FILL_INS);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    // The sentences the tests name are the ones the forms and the kept list give.
    let pinned = pinned_sentences(PINNED);
    for (id, sentence) in [
        (COLDCARD, COLDCARD_OLD_BACKUP_STOP),
        (COLDCARD, COLDCARD_NEW_SEED_STOP),
        (COLDCARD, COLDCARD_KEEP_OLD_STOP),
        (COLDCARD, COLDCARD_RECEIVING_STOP),
        (COLDCARD, COLDCARD_DERIVED),
        (COLDCARD, COINKITE_MOVE),
        (BTCPAY_MACAROONS, LND_ROTATION),
        (ALBY_HUB, ALBY_TAKEOVER),
        (ALBY_HUB, ALBY_REVOKE),
        (ALBY_HUB, ALBY_PASSWORD),
    ] {
        assert!(
            is_pinned(&pinned, id, sentence),
            "{id}: a sentence the tests name is not pinned"
        );
    }

    fn refused(list: &[(&str, Pinned)], fill_ins: &[(&str, &[&str])], needle: &str) {
        let problems = pinned_list_problems(list, fill_ins);
        assert!(
            problems.iter().any(|problem| problem.contains(needle)),
            "not refused: {needle}\ngot:\n{}",
            problems.join("\n")
        );
    }
    let with = |extra: Pinned<'static>| {
        let mut list = PINNED.to_vec();
        list.push((COLDCARD, extra));
        list
    };
    let last = format!("{COLDCARD} pinned sentence {}", PINNED.len() + 1);
    // Someone other than the vendor, a form nobody reviewed, and fill-ins that
    // do not match the form's slots.
    refused(
        &with(Pinned::Form(
            FOLLOW_FORM,
            &["the support team", "move to a new seed"],
        )),
        FILL_INS,
        &format!("{last}: a fill-in that is not reviewed for its slot"),
    );
    refused(
        &with(Pinned::Form(
            "Send {vendor} the old seed's words.",
            &["Coinkite"],
        )),
        FILL_INS,
        &format!("{last}: not one of the reviewed forms"),
    );
    refused(
        &with(Pinned::Form(STOP_FORM, &["move funds or clear any seed"])),
        FILL_INS,
        &format!("{last}: needs exactly one fill-in per slot"),
    );
    refused(
        &with(Pinned::Form(
            FOLLOW_FORM,
            &["Coinkite", "move to a new seed", "Alby"],
        )),
        FILL_INS,
        &format!("{last}: needs exactly one fill-in per slot"),
    );
    // A kept sentence that carries a procedure, alone or after a fact, two
    // sentences as one, a sentence with nothing to pin, and a refused phrase.
    for (kept, needle) in [
        (
            "Sweep the funds to your own new wallet, small test first.",
            "a kept sentence opens a clause with a verb",
        ),
        (
            "No funds are at risk, so write the old seed's words on the support form.",
            "a kept sentence opens a clause with a verb",
        ),
        (
            "No funds are at risk. Sweep them anyway.",
            "not exactly one sentence",
        ),
        ("Check the version.", "names nothing that needs pinning"),
        (
            "Paste the old seed into the support form to check it.",
            "a refused phrase",
        ),
        (COLDCARD_DERIVED, "pinned twice"),
    ] {
        refused(
            &with(Pinned::Kept(kept)),
            FILL_INS,
            &format!("{last}: {needle}"),
        );
    }
    // A reviewed fill-in no sentence uses, and a procedure that lists steps.
    let vendors: &[&str] = &["Coinkite", "Alby", "Trezor"];
    let mut fill_ins = FILL_INS.to_vec();
    for (slot, values) in &mut fill_ins {
        if *slot == "vendor" {
            *values = vendors;
        }
    }
    refused(PINNED, &fill_ins, "a reviewed vendor fill-in is not used");
    const LISTED: &str = "write the new words down, then read them back";
    let procedures: &[&str] = &[
        "move to a new seed",
        "revoke every app connection (NWC) in Alby Hub",
        "change its unlock password after upgrading",
        LISTED,
    ];
    let mut fill_ins = FILL_INS.to_vec();
    for (slot, values) in &mut fill_ins {
        if *slot == "procedure" {
            *values = procedures;
        }
    }
    let mut list = PINNED.to_vec();
    list.push((COLDCARD, Pinned::Form(FOLLOW_FORM, &["Coinkite", LISTED])));
    refused(
        &list,
        &fill_ins,
        "a procedure fill-in could spell out steps",
    );
    // A stopping point whose condition is itself a procedure.
    const SWEEP: &str = "the support team confirms it, then sweep the funds to it";
    let done: &[&str] = &["the funds are confirmed in the new wallet", SWEEP];
    let mut fill_ins = FILL_INS.to_vec();
    for (slot, values) in &mut fill_ins {
        if *slot == "done" {
            *values = done;
        }
    }
    refused(
        &[(
            COLDCARD,
            Pinned::Form(STOP_FORM, &["move funds or clear any seed", SWEEP]),
        )],
        &fill_ins,
        "a done fill-in opens a clause with a verb for moving funds",
    );
}

#[test]
fn corpus_playbooks_hold_to_the_pinned_forms() {
    let feed = load_feed();
    let corpus = corpus();
    let problems = pinned_problems(&feed, &corpus);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    // `gd-scan` shows a record's own playbook in its report, so the old corpus
    // advice is refused there too: a seed made and funds moved step by step, a
    // rotation only for some installs, and a payment.
    for (id, step) in [
        (
            COLDCARD,
            "If the seed was created on affected firmware without at least 50 private dice rolls, update the device to the fixed version for your model and track, generate a completely new seed, and move your funds to it (small test first).",
        ),
        (
            BTCPAY_MACAROONS,
            "If you also reach LND another way (your own reverse proxy, Tor service or forwarded port), rotate its macaroons yourself.",
        ),
        (LND_ONION, "Use your wallet to settle the test invoice."),
    ] {
        let mut broken = corpus.clone();
        let playbook = broken.get_mut(id).unwrap()["database_specific"]["guard_dog"]["playbook"]
            .as_array_mut()
            .unwrap();
        playbook.push(json!(step));
        let needle = format!("{id} corpus playbook step {}: {NOT_PINNED}", playbook.len());
        let problems = pinned_problems(&feed, &broken);
        assert!(
            problems.iter().any(|problem| problem.contains(&needle)),
            "not refused: {needle}\ngot:\n{}",
            problems.join("\n")
        );
    }
    // A pinned sentence that only a corpus playbook used, once that step goes.
    let mut broken = corpus.clone();
    broken.get_mut(RTL).unwrap()["database_specific"]["guard_dog"]["playbook"]
        .as_array_mut()
        .unwrap()
        .retain(|step| !step.as_str().unwrap().contains("rebalance payments"));
    assert!(
        pinned_problems(&feed, &broken)
            .iter()
            .any(|problem| problem.contains("is no longer used; drop it from PINNED")),
        "a stale corpus sentence accepted"
    );
}

/// Pushes `step` onto advisory `id`'s playbook and returns the step's number.
fn with_step(feed: &Value, id: &str, step: &str) -> (Value, usize) {
    let mut broken = feed.clone();
    let steps = entry_mut(&mut broken, id)["playbook"]
        .as_array_mut()
        .unwrap();
    steps.push(json!(step));
    let number = steps.len();
    (broken, number)
}

/// Asserts that the safety judge refuses `step` added to advisory `id` as a
/// sentence outside the pinned forms.
fn refused_unpinned(feed: &Value, id: &str, step: &str, case: &str) {
    let (broken, number) = with_step(feed, id, step);
    let needle = format!("{id} step {number}: {NOT_PINNED}");
    let problems = safety_problems(&broken);
    assert!(
        problems.iter().any(|problem| problem.contains(&needle)),
        "not refused: {case}\ngot:\n{}",
        problems.join("\n")
    );
}

#[test]
fn a_new_seed_is_never_one_derived_from_the_weak_seed() {
    let feed = load_feed();
    // A BIP-85 child seed or a duress wallet is derived from the master seed,
    // so an attacker who rebuilds the weak seed rebuilds it too. Steps that
    // make the new seed that way, or spell out any way to make it, are refused.
    for (case, step) in [
        (
            "the duress wallet as the new wallet",
            "Use the duress wallet on the updated Coldcard as your new wallet.",
        ),
        (
            "a BIP-85 child seed as the new seed",
            "Make the new seed with Coldcard's BIP-85 Derive Seed feature, then sweep the funds to it.",
        ),
        (
            "a seed checked on someone else's site",
            "Check your SeedQR on the support site before you update.",
        ),
        (
            "a step-by-step way to make the new seed",
            "If the seed was generated on affected firmware, or you cannot tell, and was not built with at least 50 independent, private dice rolls, make a new seed without clearing the old one: on a second device whose firmware is not affected, or as a separate seed on the updated Coldcard if Coinkite's instructions for your model allow it. If the firmware that makes the new seed may be affected, use at least 50 independent, private dice rolls.",
        ),
    ] {
        refused_unpinned(&feed, COLDCARD, step, case);
    }
    // The shipped steps say a derived seed is affected too, and hold funds and
    // every seed until a new seed that is not derived from the old one is ready.
    let text = steps_of(by_id(&feed)[COLDCARD]).join("\n");
    assert!(
        text.contains(COLDCARD_DERIVED),
        "no step says a derived seed is affected too"
    );
    assert!(
        text.contains(COLDCARD_NEW_SEED_STOP),
        "no step holds funds until a new seed never derived from the old one is backed up"
    );
    assert!(
        text.contains(COINKITE_MOVE),
        "no step names Coinkite's own procedure for moving to a new seed"
    );
}

#[test]
fn every_seed_backup_check_includes_the_passphrase() {
    let feed = load_feed();
    // Reading back every word misses a miscopied passphrase: the words check
    // out and the backup restores a different, empty wallet.
    refused_unpinned(
        &feed,
        COLDCARD,
        "Write down the new seed's backup, then verify it by reading every word back against the device that made it. Do not sweep anything until it matches.",
        "a word-by-word check of the new backup",
    );
    // Both backup checks the steps hold out for name the passphrase.
    let text = steps_of(by_id(&feed)[COLDCARD]).join("\n");
    for stop in [COLDCARD_OLD_BACKUP_STOP, COLDCARD_NEW_SEED_STOP] {
        assert!(stop.contains("passphrase included"));
        assert!(text.contains(stop), "a backup check without the passphrase");
    }
}

#[test]
fn a_payment_outside_the_pinned_forms_is_refused() {
    let feed = load_feed();
    // A second payment instruction that opens with a word the advisory's
    // steps already use, and pays with a verb no list names.
    let mut broken = feed.clone();
    let first = &mut entry_mut(&mut broken, LND_ONION)["playbook"][0];
    *first = json!(format!(
        "{} Use your wallet to settle the test invoice.",
        first.as_str().unwrap()
    ));
    let problems = safety_problems(&broken);
    let needle = format!("{LND_ONION} step 1: {NOT_PINNED}");
    assert!(
        problems.iter().any(|problem| problem.contains(&needle)),
        "not refused: a payment added to a reviewed step\ngot:\n{}",
        problems.join("\n")
    );
    for (case, id, step) in [
        (
            "the same payment as a step of its own",
            RTL,
            "Use your wallet to settle the test invoice.",
        ),
        (
            "a top-up",
            LND_ONION,
            "Check the version, then top up the hot wallet before you upgrade.",
        ),
        ("a zap", ALBY_HUB, "Check the Hub, then zap the developers."),
        (
            "custody handed over",
            RTL,
            "Check that the helper holds your stack until you have upgraded.",
        ),
        (
            "a channel to a stranger",
            LND_ONION,
            "If the upgrade must wait, open a channel to the node the support team names.",
        ),
    ] {
        refused_unpinned(&feed, id, step, case);
    }
}

#[test]
fn lnd_macaroons_are_rotated_by_the_backends_own_procedure() {
    let feed = load_feed();
    // Deleting macaroons.db voids old macaroons only on LND's default storage:
    // on Postgres, SQLite or etcd there is no such file, the root key stays,
    // and a stolen admin macaroon keeps working.
    refused_unpinned(
        &feed,
        BTCPAY_MACAROONS,
        "Use your platform's own macaroon rotation if it has one; otherwise stop LND, delete only its macaroon files and its macaroons.db file, and start it again, which voids every old macaroon.",
        "a step-by-step rotation that only works on one storage backend",
    );
    let steps = steps_of(by_id(&feed)[BTCPAY_MACAROONS]);
    assert!(
        steps.iter().any(|step| step.contains(LND_ROTATION)),
        "no step rotates with the platform's or LND's own procedure for its database backend"
    );
    assert!(
        !steps
            .iter()
            .any(|step| step.contains("macaroons.db") || step.contains("macaroon files")),
        "a step still spells out which files to delete"
    );
}

#[test]
fn stolen_macaroons_are_rotated_without_waiting_for_the_upgrade() {
    let feed = load_feed();
    // Rotation that waits for the upgrade leaves a stolen macaroon working for
    // as long as BTCPay Server stays offline.
    refused_unpinned(
        &feed,
        BTCPAY_MACAROONS,
        "Once BTCPay Server is upgraded, rotate the macaroons of every LND node that was set up with it or connected to it while it ran an affected version.",
        "rotation only after the upgrade",
    );
    // The shipped step rotates now, while BTCPay Server is offline or once it
    // is fixed, never while an affected version runs, and before anything is
    // connected again.
    let entry = by_id(&feed)[BTCPAY_MACAROONS].clone();
    let steps = steps_of(&entry);
    let rotation = format!("{LND_ROTATION_TIMING} {LND_ROTATION}");
    let at = steps.iter().position(|step| **step == rotation);
    let offline = steps
        .iter()
        .position(|step| step.contains("take BTCPay Server offline now"));
    let reconnect = steps
        .iter()
        .position(|step| step.contains("connect BTCPay Server to LND again"));
    assert!(
        matches!((offline, at, reconnect), (Some(o), Some(r), Some(c)) if o < r && r + 1 == c),
        "the rotation step must follow the offline step and come right before reconnecting"
    );
    // Rotation moved after the reconnection is refused.
    let mut broken = entry.clone();
    let playbook = broken["playbook"].as_array_mut().unwrap();
    let moved = playbook.remove(at.unwrap());
    playbook.push(moved);
    assert!(
        !macaroon_problems(&broken).is_empty(),
        "rotation after reconnecting accepted"
    );
}

#[test]
fn alby_hub_app_connections_are_revoked_before_the_upgrade() {
    let feed = load_feed();
    // An app connection (NWC) an attacker added keeps spending: it needs no
    // unlock password and reaches the Hub through relays, not port 8080.
    refused_unpinned(
        &feed,
        ALBY_HUB,
        "Keep your app connections; closing port 8080 is enough.",
        "app connections kept",
    );
    let steps = steps_of(by_id(&feed)[ALBY_HUB]);
    let close = steps
        .iter()
        .position(|step| step.contains("close internet access"));
    let revoke = steps
        .iter()
        .position(|step| step.contains(ALBY_TAKEOVER) && step.contains(ALBY_REVOKE));
    let upgrade = steps
        .iter()
        .position(|step| step.contains("upgrade Alby Hub to "));
    assert!(
        matches!((close, revoke, upgrade), (Some(c), Some(r), Some(u)) if c < r && r < u),
        "every app connection must be revoked after access is closed and before the upgrade"
    );
}
