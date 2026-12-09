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
| `playbook` | Nonempty array of plain-English steps in the order an operator should take them. Array positions give the step numbers, starting at one for display. |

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

## What steps and questions may say

Steps and questions are advice people act on, so `starter_feed.rs` holds them
to allowlists, not just a list of bad phrases:

- Plain words and punctuation only: letters, digits, spaces and
  `. , ; : ' " ( ) - / ? ! =`. No pipe, redirect, `$`, `&`, backtick, bracket
  or backslash, so no command line or script can be spelled out. No links
  (they belong in `references`), and no run of 26 or more letters and digits,
  the shape of an address, key, invoice or hash.
- A secret or credential (seed, mnemonic, recovery words, passphrase,
  password, private or extended key, nsec, macaroon, rune, PIN, API key,
  token) is named only where the test's reviewed list allows it for that
  advisory: keeping and replacing a Coldcard seed, rotating the macaroons
  BTCPay Server may have leaked, changing Alby Hub's unlock password, and the
  NUT-14 tokens the Cashu advisory is about. The list must match the feed
  exactly, so it can neither grow quietly nor go stale.
- Exactly one step in the feed moves funds: Coldcard's transfer to your own
  new wallet, small test first, signed on the Coldcard that holds the old
  seed. The test holds it word for word and in its place (step 7). Paying
  someone or an invoice counts as moving funds.
- Each clause of a step opens with a word that advisory's reviewed steps
  already open a clause with. A clause starts a step or follows `. , ; :`, a
  bracket, "and", "or", "but", "so" or "then"; "first", "still", "also",
  "only", "now" and "just" are skipped, and so are versions and numbers. A new
  kind of instruction (pay an invoice, open a channel, share a connection
  string, enter seed words) opens a clause with a new word, so it fails until
  the reviewed list in the test is changed. The list must match the feed
  exactly.
- Coldcard's steps come in a fixed order: a seed of unknown origin is treated
  as affected; the old seed's backup is checked before anything on the device
  changes; then the firmware is updated; the new seed is made without
  clearing the old one; its backup is read back; only then come the transfer
  and, last, keeping the old seed and backup until the transfer is confirmed.
  No step clears a seed. Its questions about the seed ask which device and
  firmware generated it, and when, never which device is in use now: a seed
  restored onto a fixed or different device keeps the weakness it was made
  with.
- BTCPay Server's macaroon advice (CVE-2026-119757) is held word for word,
  because it must hold on every install: BTCPay's own Docker install, Umbrel
  and other node platforms, and an external or bare-metal LND. Stolen admin
  macaroons keep working until you rotate them, no update is counted on to do
  it, and rotation comes after the upgrade. Only the rotation and
  reconnection steps name a macaroon. The LND question and the step that
  clears an install with no LND cover any LND set up with or connected to
  BTCPay Server.
- None of these phrases appears: "paste", "type your seed", "enter your seed",
  "mnemonic into", "private key", "send your funds to" (or bitcoin, or sats),
  `curl`, `wget`, a pipe into `sh`, `bash <(`, "password into", "macaroon
  into", "rune into".

An entry's other text (severity reasons, notes, target names) follows the same
character, length and phrase rules. Links are allowed only in
`secondary_source_reason` and `primary_source_note`.

The JSON Schema and cross-file checks live in
[`starter_feed.rs`](../crates/gd-core/tests/starter_feed.rs), and the target
checks in
[`starter_feed_targets.rs`](../crates/gd-advisories/tests/starter_feed_targets.rs).
Both run offline. Questions and playbooks are operator-facing text. Guard Dog
takes no action from them.
