# Advisories

Real security advisories, written as OSV JSON, used as raw material for Judge B (does Guard Dog report every advisory that applies, and nothing that doesn't?). This is the plain-English guide to how the corpus is collected and checked.

## What is here

| Path | What |
|---|---|
| `corpus/<id>.json` | One reviewed OSV advisory per file, named after its `id`. |
| `schema/osv-schema-1.9.2.json` | The OSV JSON schema every file is checked against (vendored, below). |
| [`feed/index.json`](feed/index.json) | Reviewed advisory IDs, the reason each belongs in the starter feed, and the corpus source-check date. |
| [`feed/starter.json`](feed/starter.json) | Operator questions, severity, ordered playbooks, and sources for those IDs. See the [feed schema](SCHEMA.md). |

`crates/gd-core/tests/advisory_corpus.rs` checks every file in sorted order with no network:

- the corpus is exactly the reviewed list of ids in the test (`EXPECTED_IDS`), so a deleted, renamed or unreviewed file fails;
- every record is valid against the schema, with its date and web-address formats checked too;
- the file name equals `id`, and there is an `https` primary-source reference;
- a plain-English playbook of 2 to 4 steps, and a real `source_checked` date;
- well-formed ranges, and the word "unknown" in the note on every `introduced: "0"`.

Mutation checks show the validator and these rules reject broken records, so a pass means something.

## Starter feed

The starter feed covers all 23 reviewed corpus records. The in-repo spike d notes in the catalog identify publication channels and blind spots, with no additional reviewed advisory records to include. Each feed entry links by ID to its index entry and its OSV record. The historical corpus has its own validation and grading.

Alby Hub is the sole secondary-source exception because the vendor announcement could not be retrieved, so its feed entry sets `primary_source` to `null`, sets `source_quality` to `secondary`, and names The Hacker News report in `secondary_source_reason`.

Guard Dog gives no steps for moving funds, for making, deriving or restoring a seed, for handling a passphrase or an invoice, or for rotating a key, macaroon, rune or app connection: no stopping point, no timing and no procedure. One wrong or missing detail in such a step loses money, and the vendor's own advisory is the one its makers keep current. The five advisories whose remedy involves funds, seeds, passphrases, invoices or credentials (Coldcard, CVE-2026-119757, Alby Hub, Ride The Lightning and the tapd record) say only what is affected, including what upgrading does not fix, how to check the version and the upgrade target, plus one sentence before the upgrade step: "This advisory involves your seed: read Coinkite's own advisory and follow its instructions; Guard Dog does not give steps for moving funds or handling seeds, passphrases or credentials." (with that advisory's own words for what it involves and whose advisory to read). Alby published no advisory of its own, so the Alby Hub sentence names Alby's own instructions instead: "This advisory involves your funds and credentials: follow Alby's own instructions; Guard Dog does not give steps for moving funds or handling seeds, passphrases or credentials." What upgrading does not fix comes before the upgrade step too. Their owner questions ask only for facts, never for an action. The same rule holds for each record's own playbook in `corpus/`, which `gd-scan` shows in its LND scan report and alerts. Every operator-facing text, in the feed, the index and the corpus, is also pinned by its sha256, so any change of wording fails the test until the reviewed table is updated in the same commit. [SCHEMA.md](SCHEMA.md#money-seeds-passphrases-and-credentials) has the rule and how the test holds it.

No text says something is safe. No text an operator reads, in the feed, the index or the corpus, says that a node, a seed or funds are safe or secure, that no funds are at risk or involved, or that nothing needs doing: no known issues is not the same as secure, and such a sentence clears risk without knowing what depends on the node. Nor does Guard Dog say in its own voice that no money is lost or that a node comes back on its own; a sentence that opens by naming its source ("The project says ...") may report it. Risk that is stated stays, and so do the vendor's own range facts. [SCHEMA.md](SCHEMA.md#no-text-says-something-is-safe) has the rule.

Every entry names an upgrade target for each package: the highest release any feed entry names as fixed, checked by the range evaluator against every entry, so following one entry's steps never lands on a release another entry still flags. The exception is a product that bundles packages other entries flag: Lightning Terminal ships its own LND, and no reviewed record names which LND a release carries, so the feed recommends no Lightning Terminal release and its step says plainly that no clean one is known yet. The entry also names the first release that fixes its own advisory on every line.

### Starter-feed curation checklist

- [ ] Read the primary source and put primary references first. Record any gap in the available evidence.
- [ ] Check the affected range and fixed versions against the project's own release notes. Record uncertainty where the available sources leave the range open.
- [ ] Write the conditions that affect applicability or risk in the OSV record. Add a plain-English question for each condition so an operator can resolve unknowns locally, asking about how things are now, not only what happened before.
- [ ] Keep the vendor's own rating, or mark the rating editorial and say why. Write the reason for inclusion in the index. Keep the source-check date tied to the reviewed record.
- [ ] Write the steps in the order an operator should take them. Never ask for a secret or spell out a command line or link. If the remedy involves funds, seeds, passphrases, invoices or credentials, write only what is affected, how to check the version and the upgrade target, plus the one sentence that points to the vendor's own advisory, or to its own instructions where it published none ([SCHEMA.md](SCHEMA.md) has the rules). Never write that something is safe, or that nothing is at risk or needs doing. Where possible, verify the playbook in the regtest or signet lab and record it in `curated_by.lab_tested`.
- [ ] Read every changed text in full, then copy the new hashes the test prints into `REVIEWED_TEXT` in the same commit.
- [ ] Name each package's targets as [SCHEMA.md](SCHEMA.md) describes, and phrase the upgrade step around them.
- [ ] Record who drafted the entry and who reviewed it in `curated_by`; the reviewer is never the drafter.
- [ ] Have a second person review the sources, ranges, questions and playbook before merging. Run `cargo test --locked -p gd-core --test starter_feed` for the offline schema and cross-file checks, and `cargo test --locked -p gd-advisories --test starter_feed_targets` for the upgrade targets.

## The vendored schema

| | |
|---|---|
| Source | https://raw.githubusercontent.com/ossf/osv-schema/v1.9.2/validation/schema.json |
| Repository and tag | https://github.com/ossf/osv-schema, tag `v1.9.2` (released 2026-10-13, 34 days before it was vendored on 2026-11-16) |
| License | Apache-2.0 (verified against the repository's `LICENSE` and GitHub's license data) |
| SHA-256 | `15b10dbb4c4e31c7aae11d22cdd991a9a374758db7c8389e62b3cc37cac92653` |

The file is unchanged from the tag. To update it, vendor a tag at least 14 days old, record the new URL and hash here, re-run the test, and fix any record that no longer validates.

## How a record is written

- Standard OSV fields: `id`, `modified`, `published`, `aliases`, `summary`, `details`, `affected`, `references`. `details` is a paraphrase in plain words; text from outside is data, never copied in as instructions.
- `modified` is the day we last curated the record (2026-11-16 for the first batch). `published` is the date of the primary source (the `ADVISORY` reference); where a CVE or OSV record came later, or the date comes from somewhere else, `database_specific.published_basis` says so.
- IDs: the CVE, GHSA or PYSEC id when one exists; otherwise `x_<project>-<year>-<slug>`, which the schema allows for ids without an assigned prefix.
- Ranges: where the source gives no start version, `introduced` is `"0"` and the entry's `database_specific.range_note` says the start is unknown (with the word "unknown"; the test checks it). Each range is an `introduced` followed by one `fixed` or `last_affected`, never two in a row. Where a project fixes several release lines, each line gets its own range and the note says which `.0` starts are structural placeholders. Where a fix doesn't cover every platform, a second entry for the same package names the platforms that stay affected in `database_specific.platform`, with no fixed version. Where a project has no package registry, the package is `ecosystem: "GIT"` with the upstream repository address as the name, and ranges are release versions (the sources give no commit hashes). Version strings are as the source writes them; per-service normalisation (`v` prefixes, `-beta`, `6.6.0QX`) belongs to the matcher in Phase 2.
- `database_specific.guard_dog`: `conditions` (facts that must be true, beyond the version; **draft format, finalized in Phase 2.2**; a `chain` fact has `any_of`, the chains it applies to, each one of `main`, `testnet3`, `testnet4`, `signet`, `regtest` (the test refuses any other name), and is read from the setup's own `chain`), `playbook` (what to do, in plain English), `source_checked` (the date we last read the primary source).
- Other `database_specific` keys record how the source was read (`primary_source_kind`, `no_cve`, `vendor_severity`, `details_withheld_by_vendor`, `primary_source_retrieved`).

## Curation checklist

Before a record goes in:

1. **Primary source.** The project's own advisory page, GitHub Security Advisory or release notes, plus the OSV.dev record where one exists. A news report is allowed only when the project's announcement can't be fetched, and then the record says so (`primary_source_retrieved: false`).
2. **No guessed ranges.** Every version, date and id is in a cited source. If the source gives no range, mark it unknown in `database_specific`; never fill it in.
3. **Plain-English playbook.** 2 to 4 steps a non-expert can follow, with no instructions copied from the source. `gd-scan` shows it in its LND scan report and alerts, so it follows the starter feed's rule: no steps for funds, seeds, passphrases, invoices or credentials, only what is affected, the version check, the upgrade and the vendor sentence ([SCHEMA.md](SCHEMA.md#money-seeds-passphrases-and-credentials)). Its playbook, summary and details are pinned by hash. Both rules are checked by `cargo test --locked -p gd-core --test starter_feed`.
4. **`source_checked` date.** The day the source was last read.
5. **Nothing undisclosed.** If an item looks like a vulnerability the project has not disclosed, write nothing about it and flag it to Max as a possible embargo item.
6. Add the id to `EXPECTED_IDS` in the test, then run `cargo test --locked -p gd-core --test advisory_corpus`.

## What is not here yet

Judge B step 3, the expected result for each recorded setup and advisory pair (affected, not affected, possibly affected, plus the question that would settle it), waits for Judge A's recorded setups. Step 5, the judge itself, waits for the Phase 2 matcher. Until then Judge B is the corpus and its validation test.
