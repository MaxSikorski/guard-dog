# Starter-feed schema

Both JSON documents have an integer `schema_version` of `1` and a nonempty
`entries` array. The documents use closed objects, and no object repeats a
member name (a JSON reader would keep only the last one, so an earlier,
unreviewed member could hide behind it). IDs are case-sensitive and unique
within each file. The index, starter feed, and historical corpus must
have the same set of IDs. Ranges and conditions come from the reviewed OSV
record with that ID.

## Inclusion index

| Field | Value |
|---|---|
| `id` | ID of the reviewed OSV record and starter entry. |
| `inclusion_reason` | A record-specific explanation of which operator or dependency the advisory concerns and why it belongs in the feed. |
| `source_checked` | The OSV record's `database_specific.guard_dog.source_checked` calendar date, written as `YYYY-MM-DD`. |

To audit an inclusion, follow the ID to the corpus record and compare the
reason with the recorded impact, applicability and cited evidence. Version 1
covers corpus entries. Adding a source outside the reviewed corpus requires
reviewing and updating the coverage rules and documenting its provenance.

## Starter entries

| Field | Value |
|---|---|
| `id` | ID from the inclusion index. |
| `severity` | Object with a `level` of `critical`, `high`, `medium`, or `low` and a plain-English `reason`. Where the record carries the vendor's own rating (`vendor_severity`, or Lightning Labs' `vendor_severity_tier`, where T1 is high and T3 is low), the level keeps it. A rating Guard Dog made itself, or one that departs from the vendor's, adds `"editorial": true` and an `editorial_reason`, and a departure names the vendor's rating in that reason. A kept vendor rating is never marked editorial. Where the notes rate each finding instead (`vendor_severity_counts`), the editorial level is the highest one they count. |
| `primary_source` | HTTPS URL of the first `ADVISORY` reference. The Alby Hub exception uses JSON `null`. |
| `primary_source_note` | Only where the record has `database_specific.primary_source_note`: says the primary source no longer loads, and names a working copy from `references`. |
| `source_quality` | `primary` for sourced advisories or `secondary` for the documented Alby Hub exception. |
| `secondary_source_reason` | Required for Alby Hub and forbidden elsewhere. Explain why the primary source is unavailable and include the cited secondary report's URL. |
| `references` | Nonempty array of the corpus's `{type, url}` web references, with `ADVISORY` references first. The Alby Hub entry starts with its `ARTICLE` reference. Supporting references retain their corpus URLs, including the XZ Utils record's HTTP archive link. |
| `curated_by` | Object: `drafted_by` (who wrote the entry), `reviewed_by` (one or more reviewers, never the drafter) and `lab_tested` (whether its playbook was run in the regtest or signet lab). |
| `questions` | One `{fact, question}` object for each corpus condition, including optional conditions, in corpus order. Use the condition's exact `fact` and ask a plain-English question ending in `?`. The order distinguishes repeated facts with different meanings. A question for a required condition asks about the current state: it starts with Is, Are, Does, Do, Can, Could, Which, What, Who or How, and adds no second clause in the past ("and has the operator loaded..."). A question about a running service asks which version. |
| `targets` | One object per package the OSV record names, below. |
| `playbook` | Nonempty array of plain-English steps in the order an operator should take them. Array positions give the step numbers, starting at one for display. Advice about moving funds, seeds, passphrases or credentials appears only in the pinned sentences described below. |

## Upgrade targets

| Field | Value |
|---|---|
| `package` | The OSV package as `<ECOSYSTEM> <name>`, the way a catalog entry's `osv_packages` writes it. |
| `track` | Coldcard firmware only: the record entry's `model`. Each model and track has its own fixed firmware, so each gets its own target. |
| `product` | The name the playbook uses for it. |
| `minimum_fixed` | The smallest release this record names as fixed (a `fixed` event or a `fixed_in` item) from which every later release is fixed too. For an advisory fixed on several release lines, that is the newest line's fix: an older line's fix leaves the newer lines' affected releases above it. |
| `recommended_target` | The highest release any feed entry names as fixed for the package. No feed entry may still flag it, so following one entry's steps never lands on a release another entry warns about. `null` for a product that bundles packages other entries flag (below). |
| `no_target_reason` | Only when `recommended_target` is `null`: why no release is recommended. Where the record names no fixed release (XZ Utils), `minimum_fixed` is `null` too; a product that bundles others keeps the `minimum_fixed` its record names. |

A step names a target as "Upgrade *product* to *recommended_target* or newer
(at least *minimum_fixed* fixes this advisory)", without the parenthesis when
the two are the same release. A target with a `minimum_fixed` but no
`recommended_target` is named as "With *product*, at least *minimum_fixed*
fixes this advisory, but no *product* release is known yet ...", and the step
goes on to say what to check instead. A version right after "to", "install"
or "use", or followed by "or newer" or "or later", must be the
`recommended_target` of the product the step names last before it (with one
product, that one), and a version right after "at least" must be its
`minimum_fixed`. Every version a step names comes from the record or the
targets. Older lines' fixes may be named, but never as the target.

Each package is checked in the version scheme its catalog entry names, with the
range evaluator in `gd-advisories`. Three reviewed exceptions are pinned in
that test:

- CVE-2026-117346's entry for 32-bit systems and blocks on FAT32 has no fix.
  The recommended target must still be affected there, and a step says that
  upgrading alone does not remove the risk.
- Coldcard firmware has no catalog scheme and one fix per model and track.
  Each track's target is that track's own fixed release, compared as text and
  never across tracks.
- XZ Utils has no catalog scheme, and its record names no fixed release: the
  fix is each distribution's own package. Its target is `null` with a
  `no_target_reason`, and its steps name no version as a target.

A product whose catalog entry `bundles` others ships its own copies of them:
Lightning Terminal bundles LND and tapd. The test reads that relation from the
catalog. Where a feed entry flags a bundled package, no reviewed record names
which of its versions a release ships, so the evaluator cannot clear any
release of the product. Its target has no `recommended_target` and gives a
`no_target_reason`, it keeps the `minimum_fixed` its record names, and a step
says plainly that no clean release is known yet. Lightning Terminal
0.15.0-alpha is the first release with the tapd advisory's fixes, but nothing
reviewed says which LND it bundles beyond carrying LND's 0.19.0-beta fix, and
other entries still flag every LND release before 0.20.2-beta.

## Money, seeds, passphrases and credentials

Guard Dog's playbooks never give a step-by-step procedure for moving funds,
for making, deriving or restoring a seed, for handling a passphrase, or for
rotating a key, macaroon, rune or app connection. One wrong or missing detail
in such a procedure loses money: a seed derived from the weak one, a
passphrase copied wrong, a rotation that only works on one database backend.
The vendor's own procedure is the one its makers keep up to date. Such advice
is written only in pinned sentences, in three forms:

- (a) The risk and the safe stopping point, in one sentence: "Do not *act*
  until *condition*." For example: "Do not move funds or clear any seed until
  a new seed, made from fresh randomness on a hardware wallet with unaffected
  firmware and never derived from the old one, has a backup you have checked,
  passphrase included."
- (b) The vendor's own procedure, by name and with no link: "Follow
  Coinkite's own instructions to move to a new seed.", "Revoke every app
  connection (NWC) in Alby Hub, following Alby's own instructions.", "Rotate
  every LND macaroon now, before reconnecting anything, with your platform's
  or LND's own rotation procedure for its database backend; until then, treat
  any stolen macaroon as working."
- (c) A fact, check or owner question, kept word for word: what is affected,
  that no funds are at risk, what to look for after a theft ("check the node
  for payments you did not make"). It may name money or a secret, but no
  clause of it opens with a verb for moving funds, handling a seed or
  rotating a credential, so it cannot carry a procedure.

Forms (a) and (b) are templates in
[`starter_feed.rs`](../crates/gd-core/tests/starter_feed.rs). Their slots (the
vendor, the product, the credential, the procedure's name, a condition, what
not to do and the stopping point) take only reviewed fill-ins, and every
reviewed fill-in must be used. A procedure's name is one short phrase, never a
list of steps.

The test reads every sentence an operator sees: steps, questions, severity and
editorial reasons, cited-source notes (with their links left out) and target
names in the feed, and the steps of each corpus record's own playbook, which
`gd-scan` shows in its LND scan report. A sentence that names money (funds,
bitcoin, sats, wallet, invoice, payment, balance, channel, stack, custody), a
seed or its backup or randomness, a passphrase or another credential, or uses
a word for moving funds (move, send, sweep, pay, settle, zap, receive, sign
and others) or rotating a credential (rotate, revoke, bake and others), must
be one of its advisory's pinned sentences, word for word. A sentence ends at
`.`, `?` or `!` followed by a space, so versions and file names stay whole.
The pinned list must match the feed and the corpus exactly, so it can neither
grow quietly nor go stale. That is why no step in the feed moves funds: there
is no transfer step at all.

## What steps and questions may say

Steps and questions are advice people act on, so `starter_feed.rs` holds them
to allowlists, not just a list of bad phrases:

- Plain words and punctuation only: letters, digits, spaces and
  `. , ; : ' " ( ) - / ? ! =`. No pipe, redirect, `$`, `&`, backtick, bracket
  or backslash, so no command line or script can be spelled out. No links
  (they belong in `references`), and no run of 26 or more letters and digits,
  the shape of an address, key, invoice or hash.
- A secret or credential (seed, mnemonic, recovery words, passphrase,
  password, private, extended or other key, nsec, macaroon, rune, PIN, API
  key, token, credential, secret, app connection, connection string) is named
  only where the test's reviewed list allows it for that advisory: where a
  Coldcard seed came from, its backups and replacement, and its passphrase;
  the macaroons BTCPay Server may have leaked and its credential theft risk;
  Alby Hub's unlock password and app connections; and the NUT-14 tokens the
  Cashu advisory is about. The list must match the feed exactly, so it can
  neither grow quietly nor go stale.
- Each clause of a step opens with a word that advisory's reviewed steps
  already open a clause with. A clause starts a step or follows `. , ; :`, a
  bracket, "and", "or", "but", "so" or "then"; "first", "still", "also",
  "only", "now" and "just" are skipped, and so are versions and numbers.
  Pinned sentences are held word for word and not counted. A new instruction
  that opens with a new word fails until the reviewed list in the test is
  changed, and the list must match the feed exactly. The rule only sees the
  first word of each clause: a new instruction that opens with a word the
  advisory already uses ("Use your wallet to settle the test invoice.")
  passes it, which is why sentences about money, seeds, passphrases and
  credentials are pinned whole (above).
- Coldcard's steps come in a fixed order: a seed of unknown origin is treated
  as affected, and so is one derived from an affected seed (a BIP-85 child
  seed or a duress wallet); nothing on the device changes until the old
  seed's backup, passphrase included, is checked with Coinkite's own
  instructions; then the firmware is updated; funds and every seed stay put
  until a new seed, made from fresh randomness on a hardware wallet with
  unaffected firmware and never derived from the old one, has a checked
  backup, passphrase included; Coinkite's own procedure moves to it; the old
  seed and its backup stay until the funds are confirmed in the new wallet;
  and the move is not finished while anything can still pay to the old
  wallet. No other sentence clears a seed. Its questions about the seed ask
  which device and firmware generated it, and when, never which device is in
  use now: a seed restored onto a fixed or different device keeps the
  weakness it was made with.
- BTCPay Server's macaroon advice (CVE-2026-119757) holds on every install:
  BTCPay's own Docker install, Umbrel and other node platforms, and an
  external or bare-metal LND on any database backend. The rotation step says
  when: while BTCPay Server is offline or once it reports 2.4.7 or newer, and
  never while an affected version is running, so a stolen macaroon is not
  left working for the whole wait and the flaw cannot leak the new ones. It
  then rotates every LND macaroon with the platform's or LND's own procedure
  for its database backend (deleting `macaroons.db` only works on LND's
  default storage; on Postgres, SQLite or etcd there is no such file). The
  next step connects BTCPay Server again, once it reports 2.4.7 or newer.
  Only the pinned rotation names a macaroon. The LND question and the step
  that clears an install with no LND cover any LND set up with or connected
  to BTCPay Server.
- Alby Hub: a Hub whose management interface was exposed while it ran an
  affected version is treated as taken over, and every app connection (NWC)
  is revoked with Alby's own procedure after access is closed and before the
  upgrade. A connection an attacker added keeps spending without the unlock
  password, and closing port 8080 does not stop it.
- None of these phrases appears: "paste", "type your seed", "enter your seed",
  "mnemonic into", "private key", "send your funds to" (or bitcoin, or sats),
  `curl`, `wget`, a pipe into `sh`, `bash <(`, "password into", "macaroon
  into", "rune into".

An entry's other text (severity reasons, notes, target names) follows the same
character, length and phrase rules, and the pinned-sentence rule above. Links
are allowed only in `secondary_source_reason` and `primary_source_note`.

The JSON Schema and cross-file checks live in
[`starter_feed.rs`](../crates/gd-core/tests/starter_feed.rs), and the target
checks in
[`starter_feed_targets.rs`](../crates/gd-advisories/tests/starter_feed_targets.rs).
Both run offline. Questions and playbooks are operator-facing text. Guard Dog
takes no action from them.
