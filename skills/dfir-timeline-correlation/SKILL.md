---
name: dfir-timeline-correlation
description: "Reconstruct incident timelines across host, network, cloud and application evidence (타임라인 분석). Use when consolidating logs or testing an event sequence with clock skew and uncertain coverage."
license: MIT
---

# Incident timeline correlation (타임라인 분석)

## Inputs and boundaries
- Work from authorized copies or scoped exports. Inventory evidence sources, record IDs, parser versions, collection/occurrence times, timezone, precision and coverage. Do not upload timelines to an external platform without approval; keep originals unchanged.

## Workflow
1. Preserve each raw timestamp exactly as observed. Record its meaning: creation, modification, occurrence, receipt, ingestion, indexed or acquisition. Convert only timestamps with a known timezone to UTC; record unknown timezone, precision and clock skew rather than inventing a UTC instant.
2. Map rows to a simple event schema: evidence_id, record_ref, host_or_resource, observed_time_raw, time_basis, utc_time_or_unknown, uncertainty, event_type, observed_fact and parser/version. Preserve source association and duplicates until deduplication is justified.
3. Parse using installed, compatible tools (such as Plaso with an explicitly selected parser preset). Check parser coverage, skipped records and processing warnings. Rebuilding an index cannot repair missing source events.
4. Sort known events in UTC, preserve ties/uncertainty intervals, and flag ordering that cannot be determined. Correlate by stable IDs and scoped joins, not time proximity alone. If one timestamp describes later ingestion, do not mistake it for occurrence time.
5. Compare hypotheses with independent evidence, mark gaps and distinguish confirmed sequence from possible sequence. For a permitted local Timesketch import, map message, datetime and timestamp description explicitly, retain source record references, and verify compatibility before import.

## Output
Return a structured timeline, with known and unknown time representations, coverage matrix, competing hypotheses, verified sequence, missing evidence and suggested next source. No invented time, identity or event.

## Sources (checked 2026-12-31)
- [Plaso log2timeline guide](https://plaso.readthedocs.io/en/stable/sources/user/Using-log2timeline.html) — timezone inference, parser configuration and extraction metadata.
- [Timesketch CSV/JSONL import](https://timesketch.org/guides/user/import-from-json-csv/) — required event fields and explicit mapping.
- Repository: [evidence handling](../../forensics/evidence-handling.md), [analyst resources](../../blue-team-analyst-resources.md).
