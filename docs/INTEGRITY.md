# Evidence integrity and verification

This document is the public contract for Runfoil evidence bundles: how they are written,
what the detached manifest covers, what `runfoil verify` checks, and — just as important —
what a passing verification does **not** prove. The implementation is the
`runfoil-evidence` crate; machine-readable schemas are in [`schemas/`](../schemas/) with
validated examples in [`schemas/examples/`](../schemas/examples/).

| Contract | Format name / version | Schema |
| --- | --- | --- |
| Evidence document | `runfoil-evidence` / 1 | `schemas/evidence.v1.schema.json` |
| Detached manifest | `runfoil-manifest` / 1 | `schemas/manifest.v1.schema.json` |
| Verification report | `runfoil-verify` / 1 | `schemas/verify.v1.schema.json` |

All three schemas are JSON Schema draft 2020-12 and use only local `$ref`s (no network
resolution).

## 1. Bundle layout and file-name selection

A bundle is two files in the same directory:

| File | Name |
| --- | --- |
| Evidence | chosen by the caller, e.g. `evidence.json` |
| Manifest | the evidence file name plus `.manifest.json`, e.g. `evidence.json.manifest.json` |

* The manifest name is derived from the evidence path only (same directory, base name +
  `.manifest.json`). A caller may name a different manifest path explicitly; nothing else
  selects it.
* The evidence base name must be a valid UTF-8 single path component (not empty, `.` or
  `..`), and the evidence path must end in it literally: a path ending in `/`, `/.` or
  `/..` (`x/`, `x/.`, `//`, `/./`) names no file, even where the platform's path functions
  read `x/` and `x/.` as `x`. The writer refuses other names with `invalid_output` before
  anything is staged or an existing manifest is removed.
* The manifest records the evidence base name in `evidence.file` **as data**. Verification
  compares it with the base name of the file actually being verified; it never opens a path
  taken from a manifest (see section 5).
* Renaming a committed evidence file breaks the bundle on purpose: the default manifest is
  no longer found (`missing_manifest`), and a manifest named explicitly reports the name
  mismatch (`inconsistent_metadata`).

## 2. Encoding of the evidence file

The evidence file is produced by one serializer, deterministically:

* UTF-8 JSON, no byte-order mark;
* pretty-printed with two-space indentation and LF (`\n`) line endings, never CR;
* exactly one trailing LF after the closing brace;
* field order fixed by the model; every collection is an array in document order (no
  maps), so identical documents produce identical bytes;
* hardened: every control character inside a string is JSON-escaped (`\n`, `\u001b`, and
  also DEL and the C1 controls as `\u007f`, `\u009b`, …), and so are U+2028/U+2029 and every
  Unicode format character (bidirectional overrides and isolates, zero-width characters,
  the byte-order mark, soft hyphen, tag characters, …), as `\uXXXX` (a surrogate pair
  outside the Basic Multilingual Plane). None is ever written raw, so a terminal, pager or
  editor showing the file never receives them; other non-ASCII characters are written as
  UTF-8. The escapes decode to exactly the same strings;
* every optional field is written, as `null` when absent.

The manifest and the verification report use the same encoding. The manifest digest covers
the hardened bytes as written (section 3).

Readers are strict about content and lenient only about absent optional fields (read as
`null`). Unknown fields and duplicate keys are rejected. JSON nesting deeper than 128
levels is rejected as malformed.

**Reader ceilings.** Before the typed parse builds anything, one streaming pass over the
bytes runs the version gate (section 8) and measures every event's `args` without
materializing them: an argument list or container (the `args` list itself, a flag set, an
array, a struct, a call's arguments) with more than 65,536 elements, or an argument string
longer than 1,048,576 bytes, is a `schema_violation` at `/events/<i>/args`, whatever the
document's own limits claim. Such a document is never parsed into memory. Tighter,
per-document bounds come from the persisted limits (section 5).

The same pass also bounds the lists whose typed form is larger than their JSON text: an
event with more than 18 notes (one per defined note code) or a note longer than 64 bytes
(`/events/<i>/notes`), more than 64 completeness reasons or a reason longer than 64 bytes,
more than 4,096 `capture.live.argv` entries or more than 256 `capture.live.tracer_options`
entries is a `schema_violation` (`runfoil_evidence::MAX_EVENT_NOTES`,
`MAX_COMPLETENESS_REASONS`, `MAX_LIVE_ARGV_ELEMENTS`, `MAX_LIVE_TRACER_OPTIONS`). It also
counts the events, processes and warnings, measures the widest argument array and reads
`limits.max_events`, `max_processes`, `max_warnings` and `max_elements`. A document that
exceeds its own limits there, or whose processes list more `exec_events` entries in total
than it holds events, is `inconsistent_metadata` with the same message and location
structural validation uses, and is not parsed into memory.

The two ceilings are `runfoil_core::limits::MAX_ARG_ELEMENTS` (65,536) and
`MAX_ARG_STRING_BYTES` (1,048,576); `runfoil_evidence::MAX_ARG_ELEMENTS` and
`MAX_ARG_STRING_BYTES` are defined from them. Every import entry point lowers
`max_elements` and `max_string_bytes` to these values before parsing
(`ParseLimits::clamped`) and records the lowered values, so import, live capture, the CLI
and `verify` share one value, and import never records argument bounds that `verify`
rejects.

## 3. Manifest v1 and its digest preimage

```json
{ "format": "runfoil-manifest", "format_version": 1,
  "evidence": { "file": "evidence.json", "sha256": "<64 lowercase hex>", "bytes": 1234,
                "format": "runfoil-evidence", "format_version": 1 },
  "capture_id": "cap-0123456789abcdef", "event_count": 31, "process_count": 2,
  "completeness": { "capture": "complete", "parse": "complete", "reasons": [] },
  "producer": { "name": "runfoil", "version": "0.1.0" },
  "digest_preimage": "exact-file-bytes" }
```

* **Preimage:** `evidence.sha256` is the SHA-256 of the **exact bytes of the evidence file
  as persisted** — the hardened encoding of section 2, including indentation, LF newlines
  and the trailing LF. There is no canonicalization: re-indenting, re-ordering keys, converting newlines or adding a byte
  order mark changes the digest. `evidence.bytes` is the length of the same bytes.
* `capture_id`, `event_count`, `process_count` and `completeness` repeat the document's
  values so that a consumer can see what was committed; verify checks that they agree.
* `producer` is the tool that wrote the manifest.
* The manifest itself is serialized with the same conventions as the evidence file. It is
  limited to 64 KiB; anything larger is rejected as `malformed_manifest` without parsing.

**Where redaction sits.** Redaction runs on every event before the document is serialized,
so the manifest covers the *redacted* bytes. The raw trace is never persisted;
`capture.source.sha256` records the digest of the raw input that was read, which can only
be checked by someone who still holds that raw input.

## 4. Writing a bundle: commit protocol

The manifest is the **commit point**. Steps:

0. An evidence path that does not end in a literal file name (section 1) is refused
   first, in both modes (`invalid_output`). **Refuse mode (default):** if the evidence
   path *or* the manifest path exists —
   including a symlink or a dangling symlink — abort before anything is written. Then, in
   both modes, serialize the evidence straight into a private temporary file in the
   destination directory (mode `0600`), hashing and counting the bytes as they are
   written; the document text is never held in memory. A directory at the evidence path is
   refused here (`invalid_output`). If the evidence grows past 1 GiB — the read limit of
   `verify` and of the analysis commands — writing stops at the first write past the
   limit, the temporary file (never more than 1 GiB) is removed and the writer refuses
   with `evidence_too_large` (a bundle that its own readers refuse is never produced;
   import with lower limits instead). The manifest is built from the digest and length
   computed while writing. Nothing under a final name has changed yet: with Replace, the
   existing bundle is still committed.
1. **Replace mode only:** remove an existing manifest ("uncommit"). This never follows a
   symlink and never removes a directory.
2. Publish the evidence file (hard link for Refuse, `rename` for Replace).
3. Write the manifest with exclusive creation, in both modes.
4. Check the commit: the manifest at the final name must still be the file this writer
   created, holding its bytes, and the evidence at the final name — read again through
   the bounded regular-file reader — must have the SHA-256 and length the manifest
   records. If the evidence differs, the writer removes the manifest, only if it is still
   the file it created, and reports `concurrent_writer`. If the writer cannot read back its
   own manifest or evidence (a permission or I/O error, while the file at the path is still
   the one it published, identified by device and inode), no other writer was observed: it
   removes its manifest the same way and fails with `write_failed`, saying that the bundle
   was not committed. It reports `concurrent_writer` only for a change it observed.

   Device and inode tell apart files that exist at the same time. They cannot tell this
   writer's manifest from a file another writer creates after deleting it if that file
   reuses the freed inode number, which Linux file systems do at once. The byte comparison
   still detects a replacement with other content; what remains is a replacement with
   identical bytes (harmless) and, if this writer then withdraws its manifest, the removal
   of that replacement. This needs two writers racing on the same output path.

Each file is written to a private temporary file in the destination directory (mode
`0600`), flushed with `fsync`, then published atomically (hard link for exclusive
creation, `rename` for replacement). A symlink at a destination is never written through:
Refuse aborts, Replace swaps the directory entry and leaves the link target untouched.

**File systems without hard links** (exFAT, FAT, some network shares). Exclusive creation
falls back to creating the final name with `O_CREAT | O_EXCL` (mode `0600`) and writing the
bytes there. It is still exclusive — it fails if anything exists at the destination, and of
two concurrent writers only one succeeds — but not atomic: an interrupted writer can leave
a prefix of the bytes under the final name. Because the manifest is written last, the
bundle still fails closed: a partial manifest does not parse (`malformed_manifest`), and
evidence without a complete manifest is never presented as committed. On a write error the
fallback removes the partial file if it is still the one it created.

Interrupted writers therefore leave one of these states; only the last one verifies, and
it is the committed bundle:

| Interrupted after | On disk | `verify` |
| --- | --- | --- |
| step 0 | at most the staged evidence in a hidden `.<name>.tmp-*` file; final names untouched | unchanged state (with Replace, the old bundle still verifies) |
| step 1 (Replace) | old evidence, no manifest | `missing_manifest` — not committed |
| step 2 | new evidence, no manifest | `missing_manifest` — not committed |
| during a write | at most a hidden `.<name>.tmp-*` file; final names untouched | unchanged state |
| during a write, no hard links | a prefix of the evidence (no manifest), or complete evidence and a prefix of the manifest | `missing_manifest`, or `malformed_manifest` for a manifest cut before its closing brace — not committed |
| step 3 or 4 | new evidence + new manifest | pass — committed |

**Concurrent writers.** There is no lock. The manifest is created exclusively, so two
writers cannot both commit the same bundle at once. With Refuse exactly one succeeds and
the others write nothing under the final names. A writer that finds a manifest re-created
under it, or whose evidence was replaced by another writer before its check in step 4,
reports `concurrent_writer` and leaves no manifest of its own behind. Racing Replace
writers can therefore *all* fail, in which case the bundle is left uncommitted
(`missing_manifest`); retry with one writer. A writer's success means only that, at its
step-4 check, its manifest was in place and the evidence on disk had the digest and length
that manifest records. Another Replace writer of the same path can still change the bundle
after that check: if it removes the manifest (step 1) after the check, the bundle becomes
that writer's (or stays uncommitted if it fails too); if it removed the manifest before the
check and publishes its evidence (step 2) after it, the earlier writer's manifest is left
next to different evidence, the later writer fails with `concurrent_writer`, and `verify`
reports `hash_mismatch` (and `length_mismatch` when the lengths differ). In every
interleaving a mixed pair fails verification; it never passes. Closing this window would
need a lock held from step 1 to the end of step 4 (an advisory `flock` on a sibling lock
file). Runfoil does not take one, because that needs `File::lock` (Rust 1.89, above the
minimum supported Rust version 1.88) or `unsafe` code. To get dependable results, give
each bundle path a single writer.

**Writer errors** (`BundleError::class()` gives the stable error class, which the CLI
reports; exit code 2):

| Class | Meaning | On disk |
| --- | --- | --- |
| `evidence_too_large` | the serialized evidence grew past the 1 GiB read limit while being written to its temporary file (step 0) | nothing under the final names; the temporary file is removed; with Replace the old bundle stays committed |
| `output_exists` | Refuse mode found the evidence or manifest path already present | nothing written |
| `concurrent_writer` | another writer changed the bundle while this one was writing (steps 3–4) | this writer's manifest absent; its evidence may remain, uncommitted |
| `invalid_output` | the evidence path has no usable base name, or the evidence path is a directory | nothing written (with Replace the old manifest is not removed) |
| `write_failed` | an I/O error while writing, or the old manifest could not be removed (Replace) | a failure while staging the evidence (step 0) leaves an existing bundle committed and at most a hidden temporary file; a later failure leaves at most uncommitted evidence or a hidden temporary file |
| `write_failed` (cannot read back) | the writer could not read back its own manifest or evidence in step 4 | this writer's manifest removed (if removing it failed, the message says the bundle may still verify); its evidence may remain, uncommitted |
| `serialize_failed` | the document could not be serialized (not expected for the evidence model) | nothing written |

**The writer does not validate the document.** `write_bundle` commits the document it is
given. A document that fails structural validation, or whose manifest `parse_manifest`
would reject (a capture ID without capture-ID syntax, unsorted or invalid completeness
reason codes, or so many reason codes that the manifest is larger than 64 KiB), is
committed as given, and `verify` then fails it. Library callers can ask in advance with
`try_build_manifest`, which refuses exactly what `parse_manifest` would reject: first a
serialized manifest over 64 KiB (`malformed_manifest` at `manifest:`), then the field
rules. Documents produced by the strace importer always meet the manifest rules.

## 5. What `verify` does

**Inputs.** `verify` opens exactly two paths: the evidence path it was given (refused if
larger than the caller's limit; the bound is checked before allocation) and the manifest
path it was given or derived per section 1. It never opens a path recorded inside a
manifest. Symlinks named directly by the caller are followed like any file the caller
names.

**Checks, kept in four separate results:**

| Result | Values | Checks |
| --- | --- | --- |
| `integrity` | `pass` / `fail` / `not_checked` | manifest readable and valid; evidence byte length; SHA-256 over the exact bytes; recorded file name equals the actual base name |
| `structure` | `pass` / `fail` / `not_checked` | JSON syntax; format/version gate; argument ceilings (section 2); typed schema; all relationships (below); capture-ID derivation; manifest counts, capture ID, completeness and evidence version agree with the document |
| `completeness` | `complete` / `partial` / `unknown` / `not_checked` | copied from the document (`capture`, `parse`, `reasons`); never inferred by verify |
| `provenance` | always `not_established` | see section 6 |

`status` is `pass` **only if integrity and structure both pass**. Completeness never
changes `status`. `integrity` is `not_checked` when no manifest exists or the evidence
could not be read; `structure` is `not_checked` only when the evidence could not be read.

**Structural rules** (all declared relationships):

* event IDs are `e<seq>`, unique, and `seq` strictly increases in document order;
* each event has one or two source spans (`schema_violation` otherwise); spans are
  well-formed (1-based lines,
  `byte_start ≤ byte_end`), increasing and non-overlapping within an event, and inside the
  consumed input (`line ≤ input_lines`, `byte_end ≤ bytes_read`);
* `event.process` exists; process IDs are `p<N>`, unique, and numbered `p1`, `p2`, … in
  document order (`processes[i].id == p{i+1}`); another order or a gap is
  `schema_violation` at `/processes/<i>/id`; `(pid, generation)` is unique;
* `first_event`, `last_event`, every `exec_events[]`, `exit.event`, `parent.event` and
  `live.child_exit.event` exist;
* first, last, exec and exit events belong to their process; `first_event` does not come
  after `last_event`; `exit.event` is an `exit`/`killed` record matching `exit.kind`;
* `exec_events` lists every `execve`/`execveat` syscall record attributed to the process,
  each once, in `seq` order: an entry out of order or repeated is `schema_violation`; an
  entry that is not such a record, or such a record its process does not list, is
  `inconsistent_metadata`; `tasks` holds each task ID once (`schema_violation`);
* stop accounting: `accounting.truncated` is true exactly when `stop_reason` is not `eof`;
  a truncated document has `completeness.capture = partial`; `completeness.reasons`
  contains the stop reason's code (`limit_max_input_bytes`, `limit_max_events`,
  `limit_max_evidence_bytes`, `read_error`) and no other of those four codes. Any other
  combination is `inconsistent_metadata` (`/accounting/truncated`,
  `/capture/completeness/capture`, `/capture/completeness/reasons`);
* `parent.process` exists, differs from the process, and parent links form no cycle;
  `parent.event` belongs to the parent; a `parent.event` without a `parent.process` is
  inconsistent;
* qualified references `cap-…:eN` / `cap-…:pN` naming another capture are
  `foreign_reference`; naming this capture they resolve like local references;
* accounting: `events_total == len(events)`,
  `events_complete + events_partial + events_unknown_syscall == events_total`,
  `warnings_retained == len(warnings) <= warnings_total`,
  `input_lines == blank_lines + lines_parsed + tracer_message_lines + lines_malformed +
  lines_dropped`; stored events, processes and warnings do not exceed the persisted limits;
* arguments respect the persisted limits, as the parser that recorded them does: no
  argument list, flag set, array, struct or call holds more than `limits.max_elements`
  elements; no argument string (string, number or hex literal, symbol, expression, flag
  name, descriptor path, field name, call name) is longer than `limits.max_string_bytes`
  bytes (field and call names may always keep one byte, as the parser does), and no
  `bytes` argument decodes to more; containers (array, struct, call) nest no
  deeper than `min(limits.max_nesting, 30)` (an `in_out` pair is not a level). A violation
  is `inconsistent_metadata` at the top-level argument that contains it
  (`/events/<i>/args/<j>`), or at `/events/<i>/args` for a too-long argument list;
* the capture ID is the `runfoil-capture-id/1` derivation (ADR 0001) of
  `capture.source.sha256`, every `limits` field and the redaction policy (`profile`,
  `payloads`, `env_values`, `home_paths`; not the redaction count); any other capture ID —
  including one that is syntactically valid, or one left unchanged after the limits or the
  policy were edited — is `inconsistent_metadata` at `/capture/capture_id`. The check is
  skipped only when the capture ID or the source digest already fails its syntax rule;
* `live` is present if and only if `source.kind == live_capture`;
* syntax: capture ID `cap-` + 16 lowercase hex digits, SHA-256 digests 64 lowercase hex
  digits, `created_at` RFC 3339, `source.name` a base name, reason/warning/note codes
  snake_case, event notes one of the codes listed in EVIDENCE_MODEL.md "Event notes",
  sorted and unique, completeness reasons sorted and unique, `bytes` arguments lowercase hex;
* `failed` events carry an errno.

**Report.** `runfoil-verify/1` (see `schemas/verify.v1.schema.json`) records the evidence
base name, the actual SHA-256 and length, the manifest name and presence, the declared
versions (even when unsupported), the four results, `errors_total` and up to 1000
`errors[]`. Each error has a `class`, a fixed-template `message` and an optional
`location`: a JSON pointer into the evidence (`/processes/1/parent/event`) or `manifest:`
plus a JSON pointer into the manifest (`manifest:/evidence/sha256`). Messages never contain
text taken from the evidence or manifest other than identifiers that passed strict ID
syntax checks; file names in the report are sanitized for terminals.

## 6. What a passing verification proves — and what it does not

A pass establishes **consistency**: the evidence bytes you supplied are exactly the bytes
described by the manifest you supplied, and the document is structurally sound.

It does **not** establish **trusted origin or custody**:

* The digest is unkeyed. Anyone who can replace the evidence file can also replace the
  manifest, and produce another consistent pair that passes verification.
* The capture-ID derivation is public and unkeyed too: it binds the ID to the recorded
  input digest, limits and redaction policy so that honest documents cannot disagree about
  them, but anyone can compute it for an edited document.
* A pass says nothing about whether the trace was complete, whether the traced program was
  the one you think, or whether the host was trustworthy.
* Trusted origin requires independent evidence: a digest recorded out of band (ticket,
  signed message, write-once storage), a detached signature, or controlled custody of the
  files. Detached signatures are not part of v1.

For this reason `provenance.status` is always `not_established` in v1.

**Verified analysis.** Commands that analyze evidence read the evidence file once, verify
exactly those bytes, and parse those same bytes, so a displayed "verified" status always
describes what was analyzed (no time-of-check/time-of-use gap between verification and
parsing). Evidence without a manifest is refused unless the operator explicitly allows
unverified evidence; it is then marked UNVERIFIED (structure must still pass). Evidence
whose integrity or structure fails is always refused.

## 7. Partial bundles

A cleanly written bundle of an incomplete trace (unfinished calls at end of input,
processes without an exit record, malformed or dropped lines, truncated input) is a
**valid** bundle: integrity and structure pass, `status` is `pass`, and `completeness`
reports `partial` with the document's reason codes, e.g.
`["partial_events", "process_without_exit", "unfinished_at_eof"]`. Consumers must present
results from such evidence as coverage-limited; an absence in a partial trace is not
evidence of absence.

## 8. Legacy and unknown versions

* Before any typed parsing, the reader checks `format` and `format_version` (the version
  gate). A missing or non-string `format`, or a missing or non-integer `format_version`, is
  `malformed_evidence` / `malformed_manifest`. Any other format name or version — older or
  newer — is `unsupported_evidence_version` / `unsupported_manifest_version`, **never**
  `schema_violation`, even if the rest of the document would also violate the v1 schema.
* This build reads exactly `runfoil-evidence/1` and `runfoil-manifest/1`. No earlier
  Runfoil evidence format exists, so there is no legacy migration; an unsupported document
  is reported, never silently reinterpreted or upgraded.
* A v1 manifest may describe a later evidence version (`evidence.format_version ≥ 1`); the
  evidence itself is then gated as above, and the manifest's recorded version must equal
  the document's.
* The report shows the declared version that was rejected (`evidence.format_version`,
  `manifest.format_version`).

## 9. Error classes

| Class | Meaning | Fails |
| --- | --- | --- |
| `unreadable_input` | evidence or manifest could not be opened/read, is not a regular file, or exceeds the size limit. The CLI maps it to exit 2 for `verify` and for every analysis command (`inspect`, `diagnose`, `report`, `export`, `graph`, `diff`, `fingerprint`, `baseline create` and `baseline compare`), including when a manifest exists but is not a regular file or cannot be read, also with `--allow-unverified`. A manifest that does not exist is `missing_manifest` (exit 3) | — (operational) |
| `missing_manifest` | no manifest exists: the bundle is not committed | integrity (`not_checked`) |
| `malformed_manifest` | manifest is not JSON, larger than 64 KiB, or does not match the v1 structure/field syntax | integrity |
| `unsupported_manifest_version` | manifest format name or version is not `runfoil-manifest/1` | integrity |
| `malformed_evidence` | evidence is not JSON (or nested too deeply), or its format/version fields are missing or mistyped | structure |
| `unsupported_evidence_version` | evidence format name or version is not `runfoil-evidence/1` | structure |
| `hash_mismatch` | SHA-256 of the evidence bytes differs from the manifest | integrity |
| `length_mismatch` | evidence length differs from the manifest | integrity |
| `schema_violation` | typed schema or field syntax violated (unknown/missing fields, wrong types, ID syntax, process records not numbered `p1`, `p2`, … in document order, …), or an argument list or string past the reader ceilings (section 2) | structure |
| `duplicate_event_id` | two events share an ID | structure |
| `duplicate_process_id` | two process records share an ID | structure |
| `dangling_reference` | a reference names an event/process that does not exist | structure |
| `foreign_reference` | a qualified reference names another capture | structure |
| `inconsistent_metadata` | accounting, counts, completeness, ownership, parent links, the recorded file name, or `live` disagree with what they describe; the capture ID is not derived from the source digest, limits and redaction policy; arguments exceed the persisted limits | structure (integrity for the file name) |

## 10. Exit codes

| Code | `verify` | Analysis commands |
| --- | --- | --- |
| 0 | `status: pass` | evidence verified (or explicitly allowed unverified) and analysis ran |
| 2 | an input could not be read (`unreadable_input`) | the evidence file could not be read, or a manifest exists but is not a regular file or cannot be read (`unreadable_input`, also with `--allow-unverified`) |
| 3 | any other verification failure | analysis refused: missing manifest (not allowed), or failed integrity/structure |

The traced program's own exit status is never mapped onto Runfoil's exit code.

## 11. Limits

| Limit | Value | Behavior |
| --- | --- | --- |
| Evidence size | caller-chosen (library default 1 GiB) | larger files are refused before allocation (`unreadable_input`) |
| Evidence written | 1 GiB (the library default read limit) | the writer refuses larger evidence while writing it, before anything under the final names changes (`evidence_too_large`, exit 2) |
| Argument elements | 65,536 per list or container (hard, `runfoil_core::limits::MAX_ARG_ELEMENTS`); `limits.max_elements` (per document; import lowers a larger value to 65,536 and records it) | `schema_violation` before the typed parse; `inconsistent_metadata` (before the typed parse) |
| Event notes | 18 per event (`MAX_EVENT_NOTES`), each at most 64 bytes | `schema_violation` before the typed parse |
| Completeness reasons | 64 (`MAX_COMPLETENESS_REASONS`), each at most 64 bytes | `schema_violation` before the typed parse |
| Live argv / tracer options | 4,096 / 256 entries | `schema_violation` before the typed parse |
| Events, processes, warnings, `exec_events` entries | `limits.max_events`, `max_processes`, `max_warnings` (per document); `exec_events` entries at most the number of events | `inconsistent_metadata` before the typed parse |
| Argument string | 1,048,576 bytes (hard, `runfoil_core::limits::MAX_ARG_STRING_BYTES`); `limits.max_string_bytes` (per document; import lowers a larger value to 1,048,576 and records it) | `schema_violation` before the typed parse; `inconsistent_metadata` |
| Argument nesting | `min(limits.max_nesting, 30)` containers | `inconsistent_metadata` |
| Manifest size | 64 KiB | larger manifests are `malformed_manifest` |
| JSON nesting | 128 levels | deeper input is `malformed_evidence` / `malformed_manifest` |
| Errors retained in a report | 1000 | all errors are counted in `errors_total` |
