# Outputs: reports, inspection and the JSONL export

Runfoil presents one verified evidence file and what was derived from it (runtime state,
diagnosis, graph summary, and optionally a semantic diff, a baseline comparison and a
fingerprint). Every output is built by `runfoil-report` from one validated input. This
document describes each format, what it promises, and what may change between versions.

| Output | Identifier | For | Stable interface? |
| --- | --- | --- | --- |
| Terminal text | none | people at a terminal | no: wording and layout may change |
| Markdown report | none | tickets, reviews, chat | sections yes, wording no |
| HTML report | none | offline viewing in a browser | no |
| Report JSON | `runfoil-report/1` | programs | yes, `schemas/report.v1.schema.json` |
| Inspection | `runfoil-inspect/1` | `runfoil inspect` (text or JSON) | JSON yes, text no |
| JSONL export | `runfoil-export/1` | SIEMs, search engines, scripts | yes, `schemas/export.v1.schema.json` |

Examples generated from a neutral synthetic trace (not from the acceptance fixtures):
`schemas/examples/report.v1.example.json` and `schemas/examples/export.v1.example.jsonl`.
A test compares them with what the current code produces and validates them against the
schemas. Run the `runfoil-report` tests with `RUNFOIL_BLESS_EXAMPLES=1` to regenerate them
after an intended format change.

## 1. What every output has in common

### Input validation

Before anything is rendered, the input is checked. A mismatch is an error. Nothing is
rendered from inconsistent input.

* The verification report must describe the same evidence bytes: same SHA-256, same length
  and same capture ID. A failed integrity or structure check is refused
  (`verification_failed`, exit code 3).
* The claimed status must match the verification. **Verified** requires a passing manifest
  check. **Unverified** is only accepted when no manifest exists. Unverified is the explicit
  "allow unverified" path, and every output labels it UNVERIFIED. Evidence that has a
  manifest can never be presented as unverified.
* The diagnosis, runtime state, graph summary, fingerprint and baseline comparison must have
  been derived from this capture. A diff must have this capture on one of its sides
  (`capture_mismatch`, exit code 2). Each of them names the capture it was derived from, and
  that capture ID must equal the evidence's exactly. For the runtime state this means that a
  runtime of another capture is refused even when it has the same processes and the same
  number of events (for example the same workload with other PIDs); the runtime must also
  have one entry per process record and no operation beyond the last event.

### Verification is reported as four separate checks

| Check | Meaning |
| --- | --- |
| Integrity | The evidence bytes match the SHA-256 and length in the detached manifest (`pass`, `fail`, `not_checked`) |
| Structure | The document is a valid `runfoil-evidence/1` file |
| Completeness | Whether the capture and the parse were complete or partial, with reasons |
| Provenance | Always `not_established`. The manifest digest is an **unkeyed SHA-256**. It proves the evidence is consistent with the manifest, not who produced it. Anyone able to replace both files can produce another consistent pair. |

### Identifiers

| Identifier | Syntax | Scope |
| --- | --- | --- |
| Capture ID | `cap-` + 16 lowercase hex digits | derived from the raw input digest, the parse limits and the redaction policy |
| Event ID | `e1`, `e2`, ... (sequence number) | one capture |
| Process ID | `p1`, `p2`, ... | one capture |
| Qualified reference | `<capture_id>:<local id>`, for example `cap-085b1f3cbeda6e72:e10` | global |
| Finding ID | `<rule id>@<anchor event>`, for example `RF-D002@e10` | one capture and rule set |

Event and process IDs follow document order. The same trace imported with the same options
gives the same capture ID and the same event and process IDs; the same trace imported with
other parse limits or another redaction policy gets another capture ID, because its events
may be numbered differently. Two equivalent runs with different PIDs, file descriptors and
timestamps get different capture IDs but the same local event and process IDs when their
system calls line up. Every supporting reference in every output is qualified
and resolves to an event of the evidence. Each event lists its **source spans**: the 1-based
line plus the byte range in the raw input, as `line:byte_start-byte_end`. An unfinished call
and its resumed line form one event with two spans, for example `14:1642-1695, 21:2307-2417`.
`runfoil inspect --event eN` (or a qualified reference) prints the event and its spans. That
is how a reader checks a statement against the trace.

### Bounds

Each output holds a bounded amount. When a bound cuts content, the output says so and gives
a count ("N more not shown"). The report JSON and the export also carry the count as a field.

| Bound | Default | Applies to |
| --- | --- | --- |
| `max_rendered_findings` | 200 | findings in every report format and in the export |
| `max_refs_per_finding` | 50 | supporting references per finding and per symptom |
| Process rows | 500 | process tables in text, Markdown, HTML and report JSON (the export has every process) |
| List items | 64 | assumptions, alternatives, missing context and next steps per finding |
| Text field | 8192 characters | finding text fields, cut with `…` and flagged (`truncated`) |
| Recommended checks | 50 | general checks always kept, finding steps fill the rest |
| Verification errors | 20 | errors listed, total always given |
| `inspect` argument summary | 2048 characters, depth 16 | `args_summary` of an event |

The first two come from `AnalysisLimits` and are recorded in the export header. Findings
that the analysis itself suppressed are counted separately (`suppressed_by_analysis`).

### Determinism

The same input gives byte-identical output. There are no clocks, random values or hash-map
iteration order. Collections are kept in document or rank order, or sorted.

### Escaping of untrusted text

Paths, arguments, process names, finding statements, file names and every other string that
comes from a trace or a derived document are **untrusted**. They are escaped where they are
written:

| Format | Rule |
| --- | --- |
| Terminal text | `sanitize_terminal`: every control, bidirectional or invisible formatting character (newline, tab and ESC included) becomes a visible `\u{XX}` escape. No ANSI sequences are ever emitted. |
| Markdown | `escape_markdown`: controls as above, and every ASCII punctuation character is backslash-escaped. Untrusted text never appears inside code fences, code spans, link or image syntax, or raw HTML. Table pipes are escaped. Only the report's own headings exist. Identifiers that Runfoil itself generates and that consist only of ASCII letters, digits, `-`, `:` and `@` (capture IDs, event IDs, finding IDs, enum values) are written verbatim, so they can be searched and copied. |
| HTML | `escape_html` for text and attribute values. Inline CSS only, no `<script>`, no external URLs, fonts or images, no forms, and a Content-Security-Policy of `default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; form-action 'none'; base-uri 'none'`. The file works offline. |
| JSON (report, inspection, export, and every other JSON document Runfoil writes or prints: evidence, manifest, verification report, baseline files, fingerprint, diff, diagnosis, graph, baseline inspection and comparison) | Standard JSON escaping. In addition, every character that `runfoil_core::text::is_dangerous` reports (Unicode categories Cc, Zl and Zp and every Cf format character: DEL, C1 controls, bidirectional controls and isolates, zero-width characters, U+2028/U+2029, U+FEFF, the soft hyphen, tag characters and the other format characters) is written as a `\uXXXX` escape, as a surrogate pair outside the Basic Multilingual Plane (`runfoil_core::json`). The only raw control character left is the structural line feed of pretty output. Every line can be printed on a terminal and still decodes to the original value. A baseline's `content_sha256` is unaffected, because it is computed from the decoded values. |

### Privacy

All outputs are built from the redacted evidence. They never contain raw trace lines. The
evidence itself never stores I/O payloads (they are replaced by their length) or environment
values (they are dropped). Arguments recognized as secrets (for example `--password=...`)
are replaced at import. Redaction is pattern-based, as every report states under
Limitations: a secret in an unrecognized position or shape can remain. Home directory names
are kept by the default redaction profile. Tests plant a dummy secret in the acceptance
fixtures and check that no output (text, Markdown, HTML, report JSON, export, inspection of
every event) contains it, in any of the encodings listed below.

**Searching outputs for a value that must not leak.** Each format encodes text in its own
way, so a plain search can miss a value that is there:

| Output | How a value such as `RUNFOIL_DUMMY_SECRET_x&y` is written |
| --- | --- |
| Terminal text | as is (controls and invisible characters as `\u{XX}`) |
| Markdown report | every ASCII punctuation character is backslash-escaped: `RUNFOIL\_DUMMY\_SECRET\_x\&y`. `grep DUMMY_SECRET report.md` finds nothing. |
| HTML report | `&`, `<`, `>`, `"` and `'` as entities: `RUNFOIL_DUMMY_SECRET_x&amp;y` |
| JSON (report, inspection, export) | JSON string escapes (`\"`, `\\`, `\uXXXX`) |
| Evidence and export arguments | a non-UTF-8 string is stored as `{"t": "bytes", "hex": "..."}`, lowercase hex of its bytes |

Search for every form, or search a JSON output after decoding it. Two tools do this:
`scripts/check-export.py --forbid VALUE` checks an export for the value as given, its
Markdown- and HTML-escaped forms, and its bytes inside hex-encoded values (section 7). The
acceptance runner's secret scan (`docs/ACCEPTANCE.md`) searches every artifact it produces
for the plain, lowercase-hex, Markdown-escaped, HTML-escaped and JSON-escaped forms of each
secret value. The Markdown- and HTML-escaped forms that `--forbid` checks escape exactly the
characters of `runfoil_core::text::is_dangerous`: a fixed Unicode 16 list carried in the
script as `DANGEROUS_RANGES` and kept equal by tests, independent of the Python
interpreter's Unicode version.

## 2. Terminal text

A compact, line-oriented view: a header block (capture, verification line and statement,
evidence and input digests, source, producer, timestamps, redaction, scope), then parser
coverage, processes, findings, graph summary, baseline comparison, semantic diff,
fingerprint, limitations and recommended checks. Each finding starts with a header that
states its severity and confidence classes. A diagnosis names the confidence of its
observation (the finding's own `confidence`) and of its root cause (`root_cause.confidence`)
separately; any other finding reads `[severity info, confidence verified] RULE observation:
...`:

```text
  1. [severity high, observation verified, root cause hypothesis] RF-D002 diagnosis: Missing configuration file: /etc/sample/sampled.conf
     id          RF-D002@e10
     outcome     failed ENOENT
     root cause  (hypothesis) ...
     evidence    cap-085b1f3cbeda6e72:e10 (line 10), cap-085b1f3cbeda6e72:e17 (line 18), ...
```

The terminal text is for people. Do not parse it.

## 3. Markdown report

Sections, in this order (a section without content says so, it is not dropped):

1. **Scope**: what the trace can and cannot show, digests, sizes, event and process counts,
   first and last timestamp.
2. **Environment**: source kind and file name, producer, creation time, timestamp format,
   platform (live capture only), redaction profile and counts.
3. **Verification status**: VERIFIED or UNVERIFIED with the four checks in one table, and
   the plain statement that an unkeyed digest proves consistency only.
4. **Parser coverage**: full line, byte, event and warning accounting, each with its unit,
   and whether the line accounting identity holds.
5. **Process summary**: one row per process instance (PID, generation, parent and relation,
   executable, role, tasks, exit, event range). The executable is the program of the
   process's **last** successful exec, a whole-lifetime label: events before that exec ran
   under an earlier image. The role lists every image of the process in order (`a>b`), so it
   shows which image was current when. The report adds no image label for a single event
   of its own; a finding statement that names a process comes from the analysis. When the
   evidence records an empty program path (`execveat(fd, "", ..., AT_EMPTY_PATH)`, as
   `fexecve` issues it), the executable shown is the image that runtime reconstruction
   resolved from the descriptor. An empty-path exec that could not be resolved, or a
   completed exec whose program path the evidence does not record (an orphaned resumed
   `execve`), is shown as `? (image unknown)`, the graph's label; `-` means the process had
   no successful exec of its own. An executable is never shown empty. The JSON formats
   (report, inspection, export) have `null` in both cases. With `--redact-home`, a relative
   or `..` executable path is shown with the home user component as `[USER]` (section 7).
6. **Ranked diagnoses and observations**: an introduction that states once "Severity and
   confidence are independent." followed by "A diagnosis states the confidence of its
   observation and the confidence of its root cause separately.", then per finding a
   header line under its title (`Diagnosis: severity <s>, observation <c>, root cause <rc>`
   or `Observation: severity <s>, confidence <c>`), the statement, target, outcome, errno,
   severity, confidence (labelled `Observation confidence` for a diagnosis), root-cause
   statement with its own `(<rc> confidence)`, why it matters, supporting evidence as
   `capture_id:eN (line N)`, grouped symptoms and the coverage-limited flag.
7. **Alternatives and missing context**: assumptions, alternative explanations and missing
   context per finding.
8. **Baseline comparison** (when a comparison is supplied): deviations by category and the
   trust statement. A baseline records what its source runs showed. It is not proof that
   they were good.
9. **Semantic diff** and **Graph summary** and **Fingerprint** (when supplied).
10. **Limitations**: stable codes with statements, for example `unverified_evidence`,
    `capture_partial`, `parse_partial`, `findings_not_shown`, `references_not_shown`,
    `redaction_pattern_based`.
11. **Recommended checks**: finding next steps in rank order, plus general checks. The last
    general check is always the `runfoil inspect --event` check.

Section titles and their order are stable within a major version of the tool. The prose is
not.

## 4. HTML report

The same sections as the Markdown report in a single static file with inline CSS (light and
dark color schemes). There is no script, nothing is loaded from the network, and it renders
the same offline. Findings are `<article>` elements with `id="finding-N"`; the header line
of section 3 item 6 is a `<p class="meta">` right after the finding's `<h3>`.

## 5. Report JSON (`runfoil-report/1`)

```text
{ "format": "runfoil-report", "format_version": 1, "tool", "scope", "environment",
  "verification", "coverage", "processes", "findings", "graph", "baseline", "diff",
  "fingerprint", "limitations", "recommended_checks" }
```

`graph`, `baseline`, `diff` and `fingerprint` are `null` when not supplied. Every evidence
reference is an object `{ "ref": "<capture_id>:eN", "event": "eN", "resolved": true,
"source": [spans] }`. `resolved` is `false`, with no spans, if the reference does not name an
event of this evidence. A process row's `executable` is a non-empty string or `null`
(section 3); the report and export schemas require at least one character. Schema:
`schemas/report.v1.schema.json` (draft 2020-12, closed objects).

## 6. Inspection (`runfoil-inspect/1`)

`runfoil inspect` has two views, as text or JSON:

* **summary**: capture identity, verification (status, integrity, structure), source and
  input digest, producer, timestamp format, redaction, completeness, the full accounting,
  retained parser warnings and the process list (bounded to 500 rows). The process list has
  no roles; its executable follows the process-table rule of section 3 (runtime state is
  reconstructed only when an exec's program path is empty).
* **event** (`--event eN` or `--event <capture_id>:eN`): event ID and qualified reference,
  sequence number, process and PID, task, kind, family, name, outcome, errno and its text,
  return value, a bounded argument summary, timestamp, duration, parse quality, confidence,
  redaction flag, notes and source spans (`line:byte_start-byte_end`).

Errors have stable classes: `invalid_event_reference` (not `eN` with N >= 1),
`foreign_event_reference` (qualified with another capture ID), `event_not_found`, plus the
input validation classes above. Untrusted text in error messages is sanitized and bounded.

## 7. JSONL export (`runfoil-export/1`)

One JSON object per line, UTF-8, `\n` line endings, final newline. Every line starts with
`{"schema":"runfoil-export/1","record":"<type>",` and carries `capture_id`, so a line
makes sense on its own. Records appear in this order:

| Record | Count | Content |
| --- | --- | --- |
| `header` | 1 | tool, evidence and input digests and sizes, source, producer, creation time, timestamp format, verification (`status`, `overall`, `integrity`, `structure`, `provenance`), completeness, redaction, live capture summary or `null`, event and process counts, the rendering limits in force |
| `process` | one per process instance | `process_id`, `ref`, PID, generation, tasks, parent and relation, executable (the program of the last successful exec; for an empty program path, the image resolved by runtime reconstruction; `null` when there was no successful exec of its own or its image is unknown, where the tables show `-` or `? (image unknown)`; never empty), role, first and last event, exec events, exit |
| `event` | one per event | `event_id`, `ref`, `seq`, `process_id`, task, `source` spans, `timestamp` (raw, kind, micros), `time` (RFC 3339 UTC, only for epoch timestamps, otherwise `null`), kind, family, name, outcome, errno, return value, redacted arguments, duration, parse quality, confidence, redaction flag, notes, and `op`: the runtime interpretation (operation kind, resolved path and how it was resolved, endpoint, descriptor, byte count, child process) or `null` |
| `finding` | at most `max_rendered_findings`, rank order | `finding_id`, rank, rule ID and version, kind, severity, confidence, outcome, errno, title, statement, target, why it matters, root cause, `supporting_events` (qualified, at most `max_refs_per_finding`) and `supporting_events_total`, symptoms, assumptions, alternatives, missing context, next steps, coverage-limited flag |
| `accounting` | 1 | parser accounting, whether the line identity holds, warning counts by code, runtime notes |
| `trailer` | 1 | record counts by type, `records_total` (trailer included), `findings_total`, `findings_not_exported` |

Consumers can check completeness with the trailer. The records must match its counts, and
the header's `event_count` and `process_count` must match the records. A missing trailer
means the export was cut short.

Natural keys for idempotent ingestion: `ref` for processes and events,
`capture_id` + `finding_id` for findings, and `capture_id` + `record` for the others.

The export contains **no raw trace lines** and no unredacted values. The arguments are the
evidence's already-redacted arguments. With `--redact-home`, a path argument that names a
home user only after the runtime joins it (a relative path such as `../alice/x` whose
working directory is another user's home directory, or `alice` under `/home`) is exported
with exactly the components that the event's resolved operation path shows as `[USER]`
replaced, and that event's `redacted` is `true`. The `sun_path` of an `AF_UNIX` socket
address in the event's arguments (the address of `connect`, `bind` and `sendto`, and
`msg_name` of `sendmsg`/`recvmsg`), including a relative one, is rewritten the same way
against the socket path the runtime resolved for the event (`op.endpoint`), so a user name
the join reveals never appears. An absolute path whose `..` moves a component under `/home/`
needs no rewrite: import redaction already reads it lexically (`/home/bob/../carol` is
recorded as `/home/[USER]/../[USER]`). The process `executable` (also in the report and
inspection JSON and the process tables) is treated the same way against the runtime's
resolved image. Every other component stays as recorded; without `--redact-home` nothing
changes. A relative path whose working directory is unknown cannot be joined and stays as
recorded (`docs/LIMITATIONS.md`).

Validate an export with `scripts/check-export.py` (Python standard library only), which
checks every rule above and can refuse planted strings:

```sh
python3 -I scripts/check-export.py --forbid 'value-that-must-not-leak' export.jsonl
```

`--forbid` matches the value as given (raw line and decoded strings), its Markdown- and
HTML-escaped forms, and its bytes inside `{"t": "bytes", "hex": ...}` values. A record of
the wrong shape is reported as invalid for its line, never as a traceback. check-export.py
also checks that `finding_id` has the form `<rule_id>@<event_id>` or `<rule_id>@capture`
(optionally `#<n>`), names its own `rule_id` and is unique, and that `rule_version`,
`kind`, `severity`, `confidence`, `title`, `statement` and `coverage_limited` have their
schema types. Records are not held in memory. `--bulk` is streamed to a private temporary
file next to OUT and linked to OUT only when the whole export is valid. OUT is never
overwritten. Exit status: 0
valid, 1 invalid, 2 usage or I/O error. See `docs/INTEGRATIONS.md` for the details and for
ingestion recipes.

## 8. Stability guarantees

For `runfoil-report/1`, `runfoil-export/1` and `runfoil-inspect/1` JSON:

* **Stable:** format names and versions, record types and their order, field names, field
  types and nullability, the meaning of each field, identifier syntax, enum values (all
  `snake_case`), key order within a record, and the presence of the header and trailer.
* **Versioned:** adding, removing or renaming a field, adding an enum value, or changing a
  type or meaning increments the version (`runfoil-export/2`). The schemas are closed
  (`additionalProperties: false`), so a validator catches any drift. A consumer should check
  `schema` / `format_version` and refuse versions it does not know.
* **Not stable:** human-readable text inside string fields (statements, titles, limitation
  and check wording), the terminal text, the Markdown and HTML prose and styling, and the
  specific findings a new rule set produces for the same trace (`rule_version` and the
  diagnosis `ruleset_version` identify them).

The terminal text, Markdown and HTML are for people. Programs should use the JSON formats.
