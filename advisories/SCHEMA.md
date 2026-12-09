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
| `playbook` | Nonempty array of plain-English steps in the order an operator should take them. Array positions give the step numbers, starting at one for display. Guard Dog gives no steps for funds, seeds, passphrases, invoices or credentials: an advisory whose remedy involves them says only what is affected, how to check the version and the upgrade target, plus one sentence that points to the vendor's own advisory (below). |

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

Guard Dog gives no steps for moving funds, for making, deriving or restoring
a seed, for handling a passphrase or an invoice, or for rotating a key,
macaroon, rune or app connection: no stopping point, no timing and no
procedure. Each round of review of such steps found another way a wrong or
missing detail loses money (a seed derived from the weak one, a passphrase
copied wrong, a rotation that only works on one database backend, a stop that
lets the old backup go too early), and the vendor's own advisory is the one
its makers keep current.

Five advisories have a remedy that involves funds, seeds, passphrases,
invoices or credentials: Coldcard, CVE-2026-119757 (BTCPay Server and LND
macaroons), Alby Hub, Ride The Lightning and the tapd record. Each of their
playbooks, in the feed and in the corpus, says only:

- what is affected, including what upgrading does not fix: a seed made on
  affected firmware, a macaroon already stolen, an app connection a takeover
  added, an invoice already marked settled;
- how to check the version;
- the upgrade target;
- and one sentence, once, before the upgrade step: "This advisory involves
  your *thing*: read *vendor*'s own advisory and follow its instructions;
  Guard Dog does not give steps for moving funds or handling seeds,
  passphrases or credentials." Where the vendor published no advisory of its
  own (Alby Hub, whose record cites a news report), the sentence names the
  vendor's own instructions instead, never an advisory the reader cannot
  find: "This advisory involves your *thing*: follow *vendor*'s own
  instructions; Guard Dog does not give steps for moving funds or handling
  seeds, passphrases or credentials."

*thing* is one of funds, seed, credentials, or funds and credentials, and
*vendor* is the advisory's own vendor. Both come from a reviewed table in
[`starter_feed.rs`](../crates/gd-core/tests/starter_feed.rs). The owner
questions of these advisories ask only for facts the matcher needs (versions,
which device generated the seed, whether a service is exposed), never for an
action, and their inclusion reasons hold no stopping point or timing.

The test holds this deterministically. In each playbook of a money advisory,
the vendor sentence comes exactly once and before the first upgrade step, and
each reviewed fact about what upgrading does not fix comes exactly once, also
before the first upgrade step, so `gd-scan`'s report and alerts show it
before any line that says to update. The test picks the sentence's form from
the documents: the vendor's own advisory only where the feed entry is a
primary-source entry that names its primary source and the record cites an
`ADVISORY` reference without saying its primary source could not be
retrieved; anything else, a missing entry or record included, needs the
vendor's own instructions. No other sentence uses a stopping-point or timing
word ("do not", "until", "once", "then", "first", "now" and others), and no
clause opens with an instruction other than check, update, upgrade, or treat
(a seed of unknown origin as affected). The vendor sentence, in either form,
appears in no other text.

Outside the vendor sentence, a sentence an operator reads that names money
(funds, bitcoin, sats, wallet, invoice, payment, balance, channel, fee,
address, payout, derivation, descriptor and others), a seed or its backup, a
passphrase or another credential, or uses a word for moving funds or
rotating a credential, must be one of its advisory's kept sentences, word for
word. The words count when they are glued into a command name too
(`sendcoins`, `dumpprivkey`, `createrune`). A kept sentence is a reviewed
fact, check or question: no clause of it opens with a verb for moving funds,
handling a seed or rotating a credential, and it never says "you can",
"please" or "do not". The kept list must match the documents exactly, so it
can neither grow quietly nor go stale. Outside the money advisories, no step
or question uses a word for moving funds or rotating a credential at all.

The test reads every text an operator sees: steps, questions, severity and
editorial reasons, cited-source notes (with their links left out) and target
names in the feed; inclusion reasons in the index; and each corpus record's
own playbook and summary, which `gd-scan` shows in its LND scan report and
alerts. A sentence ends at `.`, `?` or `!` followed by a space, so versions
and file names stay whole. A corpus record's `details` describe the source
and are never shown as advice; they are pinned by hash.

## No text says something is safe

Guard Dog never claims safety: no known issues is not the same as secure. No
text an operator reads, the corpus `details` included, says that a node, a
seed or funds are safe, secure, protected, fine or not affected, that nothing
(or no funds) is at risk or involved, that nothing needs doing, that you do
not need to act or there is nothing to worry about, that something cannot be
lost or stolen or is not vulnerable, or that an attack only slows or delays
the node. Such a sentence clears risk without
knowing what depends on the node: a stall "that only delays new blocks" can
make a Lightning node whose only chain monitor it is miss a deadline. Where
the vendor's own fact says a seed or a setup is outside the flaw (Coldcard
seeds built with at least 50 private dice rolls), the question asks for that
fact and the matcher decides; the playbook does not say the seed is not at
risk. Risk that is stated, not cleared, stays ("those seeds stay at risk",
"upgrading alone does not remove the risk", "a restart does not protect
you"), and so do the vendor's own range facts ("earlier releases are not
affected"). The test refuses the words and phrases in `ASSURANCE` in
[`starter_feed.rs`](../crates/gd-core/tests/starter_feed.rs) anywhere in that
text.

Nor does a text say, in Guard Dog's own voice, that no money is or was lost
("there is no fund loss", "no funds were lost") or that a node comes back on
its own ("the node restarts cleanly once the attacker disconnects", "recovers
on its own", "a clean restart"). A peer that can kill a node can do it again
at every restart and keep it offline past a deadline. A report stays when the
sentence opens by naming its source ("The project says no federation was
affected and no funds were lost."); only its first clause counts as the
source's, so a source named later, by name or after "According to" does not.
The source never clears the forms in `ASSURANCE`. Losses stated ("users lost
funds") and restarts the operator makes ("restart LND to clear it") stay. The
test holds this with `LOSS_OR_RECOVERY` and `ATTRIBUTION` in the same file.

## Every text is reviewed by hash

The word lists only see what they list. So the test also keeps a reviewed
table of the sha256 of each advisory's text, part by part: the feed playbook,
the feed questions, the rest of the feed entry (severity, reasons, notes,
targets, references, provenance), the index entry, and the corpus record's
own playbook, summary and details. Change one word anywhere and the test
fails, naming the advisory and the part and giving the new hash, until the
table (`REVIEWED_TEXT` in
[`starter_feed.rs`](../crates/gd-core/tests/starter_feed.rs)) is updated in
the same commit. Every wording change is then in front of a reviewer, and the
word lists, kept sentences and opener lists stay as a second line. The hash
is taken over a canonical form (object members sorted, strings written as
JSON), so it depends on the words, not on how a file is laid out.

## What steps and questions may say

Steps and questions are advice people act on, so `starter_feed.rs` holds them
to allowlists, not just a list of bad phrases. The rules cover each corpus
record's own playbook as well as the feed:

- Plain words and punctuation only: letters, digits, spaces and
  `. , ; : ' " ( ) - / ? ! =`. No pipe, redirect, `$`, `&`, backtick, bracket
  or backslash, so no command line or script can be spelled out. No links
  (they belong in `references`), and no run of 26 or more letters and digits,
  the shape of an address, key, invoice or hash.
- A secret or credential (seed, mnemonic, recovery words, passphrase,
  password, private, extended or other key, nsec, macaroon, rune, PIN, API
  key, token, credential, secret, app connection, connection string or
  details, an unlock, login or pairing code, an access file) is named outside
  the vendor sentence only where the test's reviewed list allows it for that
  advisory: which Coldcard seeds are affected and the passphrase that does not
  repair one; the macaroon a BTCPay Server theft leaves working; Alby Hub's
  unlock password and the app connections a takeover leaves; and the NUT-14
  tokens the Cashu advisory is about. Cashu's tokens are a feature, not a
  credential; any other advisory that names a secret must be a money
  advisory. The list must match the documents exactly, so it can neither grow
  quietly nor go stale.
- Each clause of a step opens with a word that advisory's reviewed steps
  already open a clause with, in the feed or in its corpus playbook. A clause
  starts a step or follows `. , ; :`, a bracket, "and", "or", "but", "so" or
  "then"; "first", "still", "also", "only", "now" and "just" are skipped, and
  so are versions and numbers. Kept and vendor sentences are held word for
  word and not counted. A new instruction that opens with a new word fails
  until the reviewed list in the test is changed, and the list must match the
  documents exactly. The rule only sees the first word of each clause: a new
  instruction that opens with a word the advisory already uses ("Use your
  wallet to settle the test invoice.") passes it, which is why sentences
  about money, seeds, passphrases and credentials are pinned whole (above)
  and every text is pinned by hash.
- Coldcard's questions about the seed ask which device and firmware
  generated it, and when, never which device is in use now: a seed restored
  onto a fixed or different device keeps the weakness it was made with.
- None of these phrases appears: "paste", "type your seed", "enter your seed",
  "mnemonic into", "private key", "send your funds to" (or bitcoin, or sats),
  `curl`, `wget`, a pipe into `sh`, `bash <(`, "password into", "macaroon
  into", "rune into".

An entry's other text (severity reasons, notes, target names), the index's
inclusion reasons and the corpus summaries follow the same character, length
and phrase rules, and the kept-sentence rule above. Links are allowed only in
`secondary_source_reason` and `primary_source_note`.

The JSON Schema and cross-file checks live in
[`starter_feed.rs`](../crates/gd-core/tests/starter_feed.rs), and the target
checks in
[`starter_feed_targets.rs`](../crates/gd-advisories/tests/starter_feed_targets.rs).
Both run offline. Questions and playbooks are operator-facing text. Guard Dog
takes no action from them.
