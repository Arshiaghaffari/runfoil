# ADR 0001: Capture-scoped evidence identity

- Status: accepted (2026-12-04); amended 2026-12-04 (capture-ID derivation, see
  "Amendment: runfoil-capture-id/1")

## Context

Investigations compare runs. PIDs, TIDs, file descriptors and timestamps are reused across
runs and even within one run, so they cannot identify an observation or a process outside
the capture that recorded it. Every finding must still point at the exact input line that
supports it.

## Decision

- A capture is identified by `cap-` plus the first 16 hex digits of a SHA-256 derived from
  the digest of the raw input bytes consumed, the parse limits and the redaction policy
  (`runfoil-capture-id/1`, see the amendment below; the original decision used the raw
  input digest alone). Different bytes give different capture IDs; re-importing the same
  bytes with the same limits and redaction policy gives the same ID, which is correct
  because it is the same observation recorded the same way.
- Events are identified by `e<seq>`, the 1-based position in source order of the event's
  first line. An unfinished/resumed pair is one event with two source spans. Events carry
  source spans (line, byte start, byte end) so any ID resolves to exact raw input bytes.
- Process instances are `p<N>` in order of first appearance. A PID that reappears after its
  exit record becomes a new instance with `generation + 1`.
- Cross-document references use `<capture_id>:<local_id>`. A local ID never identifies
  anything across captures; cross-capture matching uses only normalized behavior keys
  (ADR 0003).

## Amendment: runfoil-capture-id/1

### Context

The same raw input imported with different parse limits or a different redaction policy
produces different evidence: a lower `max_events` or `max_input_bytes` stops earlier, a
lower `max_string_bytes` or `max_elements` truncates arguments differently, and the
redaction flags decide which values are kept. With the ID derived from the input digest
alone, those different documents shared one capture ID, so a capture-qualified reference
(`cap-…:e12`), a baseline or a diff could silently resolve against a document that does
not contain what was referenced. Verify also could not tell an edited or hand-made capture
ID from a derived one: any syntactically valid ID passed.

### Decision

- The capture ID is `cap-` plus the first 16 hex digits of the SHA-256 of this UTF-8
  preimage, one `key=value` line per item, each ending in `\n`:
  `runfoil-capture-id/1`, `source_sha256=<hex>`, every `limits` field in declaration order
  (`max_input_bytes`, `max_line_bytes`, `max_events`, `max_pending_calls`,
  `max_processes`, `max_nesting`, `max_elements`, `max_string_bytes`, `max_warnings`,
  `max_evidence_bytes`), then `redaction_profile=<profile>`, `payloads=<bool>`,
  `env_values=<bool>`, `home_paths=<bool>`. The redaction count is not part of it: it is a
  result of the import, not a setting. The implementation is
  `runfoil_core::ids::derive_capture_id`.
- Every input of the derivation is persisted in the evidence (`capture.source.sha256`,
  `limits`, `capture.redaction`), so `verify` recomputes the ID and reports
  `inconsistent_metadata` at `/capture/capture_id` when it differs.

### Consequences

- Re-importing the same raw input with the same limits and redaction policy reproduces the
  same capture ID (and, with `SOURCE_DATE_EPOCH`, the same bytes). Re-importing it with any
  other limit or policy yields a different capture ID, so references, baselines and diffs
  never conflate the two documents.
- A document cannot keep its capture ID after its limits or redaction policy are edited;
  editing them requires re-deriving the ID, which changes every qualified reference.
- The derivation is public and unkeyed: it makes honest documents self-consistent, not
  tamper-evident. Integrity still comes from the manifest digest (ADR 0002), and origin is
  still not established.
- Evidence written by development builds that derived the ID from the input digest alone
  fails verification (`inconsistent_metadata`); re-import the raw trace. No released
  version used the old derivation, so the evidence format version is unchanged.
- The preimage decodes uniquely: every item except the redaction profile has a fixed
  syntax (digits, hex or `true`/`false`), and the profile is the only free text, framed by
  the limit lines before it and exactly three flag lines after it, so two different
  inputs, limit sets or policies never share a preimage.

## Alternatives considered

- Random UUIDs per capture: unique, but re-imports would not be reproducible and the ID
  would carry no link to the bytes.
- Content hashes per event: stable across re-imports but collide for repeated identical
  calls and say nothing about position.
- PID/timestamp composites: not unique (reuse, missing or coarse timestamps).
- (Amendment) Keeping the input-digest-only ID and comparing limits and policy wherever IDs
  are matched: every consumer (diff, baseline, references) would need the same extra rule,
  and a qualified reference by itself would stay ambiguous.

## Consequences

- IDs are deterministic, so `SOURCE_DATE_EPOCH` imports are byte-for-byte reproducible.
- The 64-bit capture ID prefix is an identifier, not an integrity check; integrity comes
  from the full digest in the manifest (ADR 0002).
- Re-numbering events requires a new evidence format version.

## Migration cost

None today (first version). A future format that changes event ID syntax must keep
accepting `e<seq>` references from v1 diagnoses, baselines and exports or declare a break
in the changelog.
