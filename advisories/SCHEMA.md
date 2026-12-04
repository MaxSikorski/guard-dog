# Starter-feed schema

Both JSON documents have an integer `schema_version` of `1` and a nonempty
`entries` array. The documents use closed objects. IDs are case-sensitive and
unique within each file. The index, starter feed, and historical corpus must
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
| `severity` | Object with a `level` of `critical`, `high`, `medium`, or `low` and a plain-English `reason`. Use the recorded vendor rating where it maps to these levels. Explain an editorial rating when the corpus has no comparable vendor rating. |
| `primary_source` | HTTPS URL of the first `ADVISORY` reference. The Alby Hub exception uses JSON `null`. |
| `source_quality` | `primary` for sourced advisories or `secondary` for the documented Alby Hub exception. |
| `secondary_source_reason` | Required for Alby Hub and forbidden elsewhere. Explain why the primary source is unavailable and include the cited secondary report's URL. |
| `references` | Nonempty array of the corpus's `{type, url}` web references, with `ADVISORY` references first. The Alby Hub entry starts with its `ARTICLE` reference. Supporting references retain their corpus URLs, including the XZ Utils record's HTTP archive link. |
| `curated_by` | Name of the person or agent who prepared the feed entry for review. |
| `questions` | One `{fact, question}` object for each corpus condition, including optional conditions, in corpus order. Use the condition's exact `fact` and ask a plain-English question ending in `?`. The order distinguishes repeated facts with different meanings. |
| `playbook` | Nonempty array of plain-English steps in the order an operator should take them. Array positions give the step numbers, starting at one for display. |

The JSON Schema and cross-file checks live in
[`starter_feed.rs`](../crates/gd-core/tests/starter_feed.rs) and run offline.
Questions and playbooks are operator-facing text. Guard Dog takes no action
from them.
