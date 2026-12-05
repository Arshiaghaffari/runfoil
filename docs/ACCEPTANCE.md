# Offline acceptance runner

`runfoil-acceptance` drives a given `runfoil` binary as a black box against the packaged
acceptance fixtures and reports, check by check, whether that binary meets mission items 1
to 6. Each check has a stable ID, names the mission item it covers, and ends in `PASS` or
`FAIL` with short, sanitized evidence.

The runner is independent of the code under test:

* It links none of the Runfoil crates. It starts the binary given by `--cli` as a child
  process and reads its exit codes, standard output, standard error and the files it
  writes. Its own dependencies are `serde_json`, `sha2`, `jsonschema` (default features off,
  so no network schema retrieval) and `tempfile`.
* It reads nothing from the repository except the `--fixtures` directory and, when given,
  the `--schemas` directory. It therefore runs the same from a source checkout and from an
  extracted release archive.
* It computes line and byte offsets, digests and manifests itself. It never asks the CLI
  under test to confirm its own answers.

The source is `crates/runfoil-acceptance/`.

## Running it

### From the repository

From `<repo>`:

```sh
export CARGO_TARGET_DIR="$HOME/.cache/runfoil/target"
cargo build --release --locked -p runfoil -p runfoil-acceptance
"$CARGO_TARGET_DIR/release/runfoil-acceptance" \
  --cli "$CARGO_TARGET_DIR/release/runfoil" \
  --fixtures fixtures/acceptance --schemas schemas
```

Without `CARGO_TARGET_DIR`, the binaries are in `target/release/`. Add `--format json` for
the machine-readable report.

### From an extracted archive

From the root of an extracted archive (layout `bin/`, `docs/`, `fixtures/`, `schemas/`,
`scripts/`, `README.md`):

```sh
bin/runfoil-acceptance --cli bin/runfoil --fixtures fixtures/acceptance --schemas schemas
```

`scripts/smoke-archive.sh DIST_DIR` runs this command after it extracts the archive into a
fresh, empty directory. Building an archive is described in
[INSTALLATION.md](INSTALLATION.md#the-candidate-archive).

### Options

```text
runfoil-acceptance --cli PATH --fixtures DIR [--schemas DIR] [--work DIR] [--keep-work] [--format text|json]
```

| Option | Meaning |
| --- | --- |
| `--cli PATH` | The `runfoil` binary under test. The path is canonicalized, and the exact bytes of the file are hashed. |
| `--fixtures DIR` | Directory with `labels.json`, `notewell-good.strace`, `notewell-changed.strace` and `notewell-good-renumbered.strace`. |
| `--schemas DIR` | Validate every JSON output that has a schema against `DIR/<kind>.v1.schema.json` and report one check per kind. Without this option the schema checks are not run, and they are absent from the report. They are not counted as passes. |
| `--work DIR` | Create the private work directory inside `DIR`. The default is the system temporary directory (`$TMPDIR` or `/tmp`). |
| `--keep-work` | Keep the work directory and print its path on standard error. |
| `--format text\|json` | Report format. The default is `text`. |
| `-h`, `--help` / `-V`, `--version` | Print the usage text or the runner's version. |

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Every check passed. |
| 1 | At least one check failed. Every independent check still ran; the report lists each failure with its reason. |
| 2 | Usage or environment error, and no report was printed: a missing or bad argument, a `--cli` path that is missing, not a regular file or not executable, an unreadable fixtures or schemas directory, a missing or unreadable fixture file, a `labels.json` that is not JSON, or a work directory that could not be created with mode 0700. Fixtures, schemas, raw inputs and `--cli` must be regular files: a FIFO, device, directory or file larger than its limit (64 MiB for inputs, 1 GiB for the binary) is refused with exit 2 and a message that names the file and says `not a regular file` or `larger than N bytes` (for a fixture, `fixture NAME is unreadable: not a regular file`). Exit 2 also follows a printed report when the `--cli` file changed or became unreadable during the run, because the reported digest would then not identify the binary that ran. |

The exit codes of `runfoil` itself are what the checks examine. For example, a check may
require `runfoil diff` to exit 1 or `runfoil verify` to exit 3. Those codes are never passed
through as the runner's own exit code.

## What one run does

1. **Identify the inputs.** The runner canonicalizes the `--cli` path, records the SHA-256
   and size of the binary's bytes, and records the first line that `runfoil version` prints.
   It also records the SHA-256 of each of the four fixture files. The report shows exactly
   which binary ran against which fixtures.
2. **Create a private work directory.** The directory has a random name
   (`runfoil-acceptance-XXXXXX`) and mode 0700. Inside it are `out/` (the CLI's working
   directory and every persisted artifact), `inputs/` (generated input variants) and
   `tamper/` (corrupted bundle copies), all with mode 0700. Files that the runner writes
   itself are created exclusively with mode 0600. The directory is removed at the end
   unless `--keep-work` is given.
3. **Run the CLI with a fixed environment.** Each invocation gets an empty environment
   except `PATH=/usr/bin:/bin`, `LC_ALL=C`, `TZ=UTC` and
   `SOURCE_DATE_EPOCH=1733300000`. Standard input is `/dev/null`, the working directory is
   `out/`, and each invocation has a 120-second timeout.
4. **Run every check.** A check whose prerequisite failed (for example, everything that
   needs the good evidence when its import failed) fails with a reason that names the
   prerequisite. Independent checks always run, and a panic inside one check is recorded as
   that check's failure.
5. **Validate schemas** (with `--schemas`), then print the report.

Evidence and failure text is sanitized. The work directory path becomes `<work>`, the
fixtures path becomes `<fixtures>` and the home directory becomes `$HOME`. Control and
non-ASCII characters are escaped, and each text is limited to 600 characters. Secret
values never appear in it: the secret scan reports a needle label such as `secret#1-hex`
and a byte offset, not the value.

## Report formats

Text (the `cli:` line carries the canonical path; it is shortened here):

```text
runfoil-acceptance 0.1.0
cli: $HOME/.cache/runfoil/target/release/runfoil sha256 <64 hex digits> bytes <size>
cli version: runfoil 0.1.0
PASS M1-IMPORT-GOOD import notewell-good.strace: exit 0, evidence and manifest created with mode 0600, manifest digest matches the file
...
FAIL <ID> <description>: <reason>
...
summary: N passed, M failed
```

JSON (`--format json`). Members appear in this order:

```json
{
  "format": "runfoil-acceptance",
  "format_version": 1,
  "cli": {"path": "...", "sha256": "...", "bytes": 0, "version": "runfoil 0.1.0"},
  "fixtures": [{"file": "labels.json", "sha256": "..."}],
  "checks": [
    {"id": "M1-IMPORT-GOOD", "item": 1, "status": "PASS",
     "description": "...", "evidence": "..."}
  ],
  "summary": {"passed": 0, "failed": 0}
}
```

The `fixtures` array is sorted by file name. For a failed check, `evidence` holds
`FAIL: <reason>`. Checks are listed in mission-item order, and the schema checks (`S-*`)
come last.

## Inputs the runner generates

All generated inputs are written to `inputs/`. The packaged fixtures are never modified.

* **PID variant** (`notewell-changed-pidswap.strace`): a copy of the changed fixture whose
  task IDs are rewritten, in order of first appearance, to the good fixture's task IDs
  (4310 to 4242, 4311 to 4243). Only whole decimal tokens that equal a task ID are
  replaced. Timestamps, addresses and longer numbers are left alone.
* **Renamed variant** (`quillbox-changed.strace`): the changed fixture with every
  occurrence of `notewell` replaced by `quillbox`. The replacement has the same length, so
  line offsets keep their structure. This variant shows that nothing in the CLI is
  hard-coded to the fixture's product name.
* **Hostile-text variant** (`hostile-text.strace`): a short, benign trace of one process
  (`/usr/bin/true`) that opens three made-up paths under `/srv/runfoil-acceptance/`. The
  paths carry a bidirectional override, a zero-width space, isolates, a C1 control, a byte
  order mark, a tag character, a line separator, a soft hyphen, DEL and ESC. Two lines use
  strace's octal escapes and one carries the characters as raw UTF-8 bytes. It is imported
  as `hostile.json` and used by `M2-HARDENED-EVIDENCE` and `M3-HARDENED-BASELINE`.
* **Re-imports of the good fixture** (`good-again.json` with the default options and
  `good-max-line.json` with `--max-line-bytes 65535`): the input file is the packaged
  fixture itself, so nothing is written to `inputs/` for them. They are used by
  `M2-ID-OPTIONS`.
* **Tampered bundles** (`tamper/<case>/good.json` and `good.json.manifest.json`): copies of
  the good evidence bundle, changed as described under mission item 6.

## The checks

Line numbers are 1-based lines of the raw fixture files, as in `labels.json`. A "qualified
reference" is `cap-<16 hex>:e<N>`. To resolve an event means to find it in the evidence
document and to compare every recorded source span (`line`, `byte_start`, `byte_end`) with
the line offsets that the runner computes from the raw fixture bytes. The comparison is
exact. A line ends at `\n`, a preceding `\r` is excluded, and there is no off-by-one
tolerance anywhere.

### Mission item 1: import and hand labels

| ID | What it proves |
| --- | --- |
| `M1-IMPORT-GOOD`, `M1-IMPORT-CHANGED`, `M1-IMPORT-RENUMBERED` | `runfoil import strace FIXTURE -o NAME.json` exits 0 and writes nothing to standard output. It creates the evidence file and `NAME.json.manifest.json`, both with mode 0600. The evidence is `runfoil-evidence/1` with a valid capture ID. The manifest's `evidence.sha256` and `evidence.bytes` match the file bytes, and its `capture_id`, `evidence.file`, `event_count` and `process_count` match the document. |
| `M1-LABELS-GOOD`, `M1-LABELS-CHANGED` | Every hand-labelled observation in `labels.json` resolves to exactly one event at exactly the labelled line or line pair. That event has the labelled syscall, outcome, errno and target. A target is matched as a path, as `fd N (PATH)` for an annotated descriptor, or as `ADDRESS:PORT` for a socket address. Exit labels must resolve to the exit record of the right process with the labelled code, and that record must be the process's `exit.event`. |
| `M1-ROOT-EXIT` | For all three fixtures, the root process (the one without a parent) has `exit.kind` `exited` with the labelled `root_exit_code` (0, 78 and 0). Its exit event exists. |

### Mission item 2: verification, evidence resolution and PID separation

| ID | What it proves |
| --- | --- |
| `M2-VERIFY-GOOD`, `M2-VERIFY-CHANGED`, `M2-VERIFY-RENUMBERED` | `runfoil verify` exits 0 and prints `PASS` in text form. With `--format json` it exits 0 and reports `status`, `integrity.status` and `structure.status` `pass`, the right capture ID, `errors_total` 0, and an `evidence.sha256` equal to the runner's own digest of the file. |
| `M2-ID-OPTIONS` | The capture ID depends on the parse options as well as the input bytes. The good fixture is imported twice more. With the default options the capture ID equals the first import's. With `--max-line-bytes 65535` (one below the default, and still above the longest fixture line, which the check confirms) the capture ID differs, although the events (their IDs, in order) are the same. Both imports verify with exit 0 and `status` `pass`. |
| `M2-HARDENED-EVIDENCE` | The hostile-text variant imports, and neither the evidence nor its manifest contains a raw dangerous character: no control character other than the structural line feed, and no bidirectional, zero-width, separator, format, byte order mark, tag or C1 character. The runner's own copy of the dangerous-character list mirrors the one the CLI uses for escaping. Each planted path still decodes from the evidence JSON to exactly the original text, at least one `\u202e` escape is present (so the check cannot pass by dropping the paths), and `verify` passes. |
| `M2-RESOLVE-SUPPORTING` | Every supporting and symptom event ID that `runfoil diagnose --format json` reports for the changed and the good run is resolved with `runfoil inspect EVIDENCE --event ID --format json`. The reported spans equal the evidence spans and the runner's raw line offsets. `inspect --event CAP:ID --source FIXTURE --format json` prints each raw line byte for byte, untruncated. |
| `M2-RESOLVE-PAIR` | Each labelled unfinished/resumed `wait4` pair (good lines 23+29, changed lines 14+21) is one event with exactly two spans on exactly those lines, resolved through `inspect` as above. |
| `M2-PID-VARIANT` | The PID variant imports as a separate capture. Its capture ID differs from the good capture's, and its process records carry the same PIDs as the good capture (4242 and 4243). |
| `M2-PID-DIFF` | `runfoil diff good.json pidswap.json --format json` exits 1. Every reference on the left side names the good capture and every reference on the right side names the variant, and each one resolves in its own capture. Every qualified reference in the output belongs to one of the two sides. The root exits stay apart: left `exited 0`, right `exited 78`. |
| `M2-PID-BASELINE` | `runfoil baseline compare baseline.json pidswap.json --format json` exits 1. Every qualified reference in the output names the variant's capture and resolves there. The deviations (category, kind, actor, operation, target) are identical to those of the changed run, so PIDs do not matter. The observed root exit is only `exited 78`. |
| `M2-PID-DIAGNOSIS` | The variant's diagnosis cites only events that resolve in the variant. Its finding IDs equal the changed run's. The termination cited by the top finding is the variant's own exit 78. The variant's Markdown report cites only the variant's capture, and each `(line N)` annotation matches the event's first span. |
| `M2-PID-HISTORIES` | In the good capture and in the variant, every event's spans match that capture's own raw bytes. Each process record's events cover exactly the input lines of that process's own task IDs. Its `first_event`, `last_event`, `exit.event` and `exec_events` belong to it, and its parent event exists. Every record of each capture's export carries that capture's ID. Identical PIDs in the two captures therefore do not join their process histories. |
| `M2-PID-FOREIGN-REF` | `runfoil inspect A.json --event <B's capture ID>:e1` exits 2 with `error[foreign_event_reference]` and prints nothing, in both directions. |

### Mission item 3: explicit baseline and comparison

| ID | What it proves |
| --- | --- |
| `M3-BASELINE-CREATE` | `runfoil baseline create -o baseline.json good.json` (the good evidence only) exits 0 and writes a file with mode 0600. The baseline has exactly one source: the good capture, with its evidence digest and `manifest: verified`. It has at least one behavior. |
| `M3-BASELINE-INSPECT` | `runfoil baseline inspect` exits 0 in text and JSON form. It reports `content_verified: true` with the file's `content_sha256`, the same source, and the same number of behaviors as the baseline file. |
| `M3-HARDENED-BASELINE` | `runfoil baseline create -o baseline-hostile.json hostile.json` exits 0, and the baseline contains no raw dangerous character. At least one planted path decodes from a string in it, so the check cannot pass on an empty baseline, and `baseline inspect` reports the content as verified. The file is validated against `baseline.v1.schema.json` with the other baseline. |
| `M3-COMPARE-CHANGED` | `runfoil baseline compare baseline.json changed.json` exits 1 in text and JSON form. The deviations include a `new_execution` of `/usr/bin/logger` cited at changed line 15. They also include an `outcome_changed` deviation for `/etc/notewell/notewell.conf`, from `completed` in the baseline to `failed` `ENOENT` observed, cited at changed line 11. The expected deviations are taken from `expected_vs_good` in `labels.json`. |
| `M3-COMPARE-RENUMBERED` | The renumbered run (other PIDs, timestamps shifted by 86400.5 s, renumbered descriptors, other pointers and ephemeral port) compares with exit 0 and zero deviations, in text and JSON form. |
| `M3-DIFF-CHANGED` | `runfoil diff good.json changed.json` exits 1. The logger execution is `added`, and the configuration open is `modified` from `completed` (left references resolve in the good capture) to `failed ENOENT` (right references resolve in the changed capture). |
| `M3-DIFF-RENUMBERED` | `runfoil diff good.json renumbered.json` exits 0 with nothing added, removed or modified. |

### Mission item 4: diagnosis and reports

| ID | What it proves |
| --- | --- |
| `M4-DIAGNOSE-CHANGED` | The top finding (rank 1) of `runfoil diagnose changed.json --format json` has kind `diagnosis`, target `/etc/notewell/notewell.conf`, errno `ENOENT`, outcome `failed` and confidence `verified`. It has a root cause with a statement and a confidence from `expected_diagnosis.root_cause_confidence_one_of` (`correlated` or `hypothesis`). Exactly one finding carries a root cause. Every supporting and symptom event resolves, and the first supporting event is the labelled failed open at line 11. |
| `M4-REPORT-MARKDOWN` | `runfoil report changed.json --format markdown -o report-changed.md` exits 0, prints nothing and writes mode 0600. The top finding's section contains its errno, outcome, confidence, root-cause confidence and target. Every qualified reference in the report names the changed capture and resolves, each `(line N)` annotation is the event's first line, and every supporting event of the top finding is cited. |
| `M4-REPORT-JSON` | `report --format json` (with and without `--baseline baseline.json`) reports `verification.status` `verified`. Its top finding has the same ID, errno, outcome, confidence, root-cause confidence and target as the diagnosis. Every evidence reference object resolves, has `resolved: true`, and has spans equal to the evidence's. |
| `M4-REPORT-FORMATS` | Text, HTML, Markdown and JSON reports for the good and the changed run are written with `-o`, and none is empty. The HTML contains no `<script`. The Markdown report on standard output is byte-identical to the `-o` file. |
| `M4-NEGATIVE-CONTROL` | `runfoil diagnose good.json` produces no finding of kind `diagnosis` and no root cause, although the good run contains a failed probe. The failed optional probe of `/home/alice/.notewell.local.conf` (`ENOENT`, good line 14) is cited by a finding of kind `observation` with no root cause. A missing file alone is therefore not presented as a root cause when startup succeeds. |
| `M4-RENAMED` | The renamed variant imports, and neither its evidence nor its diagnosis contains `notewell`. Its top finding is a diagnosis of `/etc/quillbox/quillbox.conf` with `ENOENT`, `failed` and a root cause, and its supporting events resolve. |
| `M4-RULES-CATALOG` | Every finding of every diagnosis produced in the run has a rule ID and version listed by `runfoil rules --format json`, and its finding ID starts with `<rule ID>@`. |

### Mission item 5: export, graph, fingerprints and privacy

| ID | What it proves |
| --- | --- |
| `M5-EXPORT-RECORDS` | `runfoil export EVIDENCE -o FILE` (good and changed) exits 0, prints nothing and writes mode 0600. Every line parses, starts with `{"schema":"runfoil-export/1","record":"` and carries the capture ID. The record order is header, process\*, event\*, finding\*, accounting, trailer. Process and event IDs equal the evidence's, in order, and finding IDs equal the diagnosis's. Each `ref` is `<capture>:<id>`, event spans equal the evidence's, and finding references resolve. The header counts and the trailer's per-record counts and `records_total` match the records. |
| `M5-EXPORT-DETERMINISTIC` | Two exports to files and one export to standard output are byte-identical. |
| `M5-EXPORT-PRIVACY` | The export header records payload and environment-value redaction. Every event on a labelled secret line is marked `redacted` and contains no secret value. No data-transfer call (`read`, `write`, `sendto`, `recvfrom`, `pread64`, `pwrite64`) stores its buffer as a string or bytes, and at least one payload is replaced by a `payload` redaction marker. No raw trace line of 24 bytes or more appears verbatim in the export. |
| `M5-GRAPH-EDGE` | `runfoil graph good.json --format json -o FILE` links the root process to `exe:/usr/bin/gzip`, either directly or by a `spawned` edge to a child process followed by an `executed` edge. The cited events resolve, the spawn edge cites the labelled `clone` line 22, and the exec edge cites the labelled `execve` line 24. DOT output is written as well. |
| `M5-FINGERPRINT-EQUAL` | `runfoil fingerprint good.json --compare renumbered.json` exits 0 and reports `equal: true`, with the same fingerprint on both sides and as the standalone fingerprint. The text form says `EQUAL`. Comparing against a saved fingerprint document also exits 0. |
| `M5-FINGERPRINT-DIFFERENT` | `runfoil fingerprint good.json --compare changed.json` exits 1 and reports `equal: false` with two distinct fingerprints. The text form says `DIFFERENT`. |
| `M5-SECRET-SCAN` | No persisted or rendered artifact contains a secret (see below). |

### Mission item 6: tampering and refusal

Every case starts from fresh copies of the good bundle in `tamper/<case>/` and runs
`runfoil verify PATH --format json`.

| ID | Change | Required result |
| --- | --- | --- |
| `M6-ONE-BYTE` | One byte is changed: the first one-digit process exit code (in the good run, 0 becomes 7). The copy is still valid JSON and has the same length. | Exit 3, `integrity` `fail`, class `hash_mismatch`. The text form also exits 3. |
| `M6-REMOVED-EVENT` | The event that a process record references (`/processes/1/parent/event`, `e22` in the good run) is removed from `events`. The manifest is unchanged. | Exit 3, `integrity` `fail`, `hash_mismatch` or `length_mismatch`. |
| `M6-REMOVED-EVENT-RECOMPUTED` | The same removal, with the manifest's `evidence.sha256`, `evidence.bytes`, `event_count` and `process_count` recomputed. | Exit 3, `integrity` `pass`, `structure` `fail`, `dangling_reference` at exactly the referencing pointer. The verifier also reports `inconsistent_metadata`, because the evidence's own `accounting.events_total` is left unchanged on purpose. |
| `M6-MALFORMED-MANIFEST` | The manifest is cut to half its length. | Exit 3, first error class `malformed_manifest`. |
| `M6-UNSUPPORTED-MANIFEST` | The manifest's `format_version` is set to 2. | Exit 3, first error class `unsupported_manifest_version`. |
| `M6-MISSING-MANIFEST` | There is no manifest. | Exit 3, first error class `missing_manifest`. |
| `M6-DANGLING-REFERENCE` | A process's parent-event reference is pointed at a nonexistent event (`e22` becomes `e1032`). Digest, length and counts are recomputed. | Exit 3, `integrity` `pass`, `structure` `fail`. The only error class is `dangling_reference`, located at exactly that reference. |
| `M6-CAPTURE-ID-EDITED` | The last hex digit of `/capture/capture_id` is changed (the result is still a valid capture ID). The manifest's digest, length and counts are recomputed, and its `capture_id` is set to the edited value, so the manifest and the evidence agree with each other. | Exit 3, `status` `fail`, `integrity` `pass`, and the classes include `inconsistent_metadata`: the capture ID no longer derives from the recorded input digest, parse limits and redaction policy. The text form also exits 3. |
| `M6-RECOMPUTE-CONTROL` | A consistent rewrite: one letter of `capture.source.name` is changed and the manifest recomputed. | Exit 0, `status` `pass`. |
| `M6-ANALYSIS-REFUSES` | The bundles from `M6-ONE-BYTE` and `M6-DANGLING-REFERENCE` are passed to `diagnose --format json` and `report --format markdown`. | Exit 3, nothing on standard output, `error[hash_mismatch]` or `error[dangling_reference]`. |

The control check shows that the runner's manifest recomputation reproduces the digest
preimage exactly. The preimage is the exact bytes of the evidence file
([INTEGRITY.md](INTEGRITY.md), section 3). The control also illustrates that an unkeyed
digest proves consistency, not origin: anyone who can rewrite a bundle can recompute its
manifest. The tampering helpers parse the JSON with byte spans and splice new bytes into
place, without re-serializing the document. Every byte that a case does not mean to change
stays identical, whatever layout the producer used.

### Schema checks (with `--schemas`)

Every JSON document that the run produces and that has a schema is validated with the
`jsonschema` crate (draft 2020-12; the schema itself is checked against the meta-schema
first). There is one check per kind. A kind fails if its schema file is missing or invalid,
if any of its documents is invalid, or if the run produced no document of that kind.

| ID | Schema | Documents | Item |
| --- | --- | --- | --- |
| `S-EVIDENCE` | `evidence.v1.schema.json` | all imported evidence documents, including the re-imports and the hostile-text variant | 1 |
| `S-MANIFEST` | `manifest.v1.schema.json` | all manifests written by `import` | 1 |
| `S-VERIFY` | `verify.v1.schema.json` | every `verify --format json` report, passing and failing | 2 |
| `S-DIFF` | `diff.v1.schema.json` | every `diff --format json` output | 3 |
| `S-BASELINE` | `baseline.v1.schema.json` | both baseline files | 3 |
| `S-DIAGNOSIS` | `diagnosis.v1.schema.json` | every `diagnose --format json` output | 4 |
| `S-REPORT` | `report.v1.schema.json` | every `report --format json` output | 4 |
| `S-RULES` | `rules.v1.schema.json` | `rules --format json` | 4 |
| `S-GRAPH` | `graph.v1.schema.json` | every `graph --format json` output | 5 |
| `S-FINGERPRINT` | `fingerprint.v1.schema.json` | the standalone fingerprint and both sides of each comparison | 5 |
| `S-EXPORT` | `export.v1.schema.json` | each line of each export | 5 |

`baseline compare`, `baseline inspect`, `inspect` and the comparison wrapper of
`fingerprint --compare` have no schema in `schemas/`, so their outputs are checked only by
the checks above.

## The secret scan

The fixtures contain one dummy credential: the `dummy_secret` value in `labels.json`. It
appears as a `--password=` argument, as a `token=` line in a configuration file read, and
as a `Bearer` value in a `sendto` payload. This document does not repeat the value, so a
search of the repository for it finds only the fixtures and the labels.

* **Needles:** the `dummy_secret` value, plus every value after `--password=`, `token=`
  and `Bearer ` on each labelled secret line (each labelled line must yield a value) and on
  any other line of an imported input. In the current fixtures every such value is the
  `dummy_secret` value. Each distinct value is searched in every form in which an output
  could carry it:

  | Form | Label suffix | Where it would appear |
  | --- | --- | --- |
  | as given (UTF-8 bytes) | none | text output, JSON without escapes |
  | lowercase hex of the UTF-8 bytes | `-hex` | the `hex` member of a `{"t":"bytes"}` value, which the evidence model uses for non-UTF-8 strings |
  | Markdown-escaped | `-markdown` | the Markdown report and other Markdown output, where ASCII punctuation is backslash-escaped (`_` becomes `\_`) |
  | HTML-escaped | `-html` | the HTML report (`&`, `<`, `>`, `"` and `'` as entities) |
  | JSON-escaped | `-json` | hardened JSON, where dangerous characters are `\uXXXX` escapes |

  A form that is byte-identical to an earlier form of the same value is searched once. For
  the `dummy_secret` value, which has underscores but no HTML-special or dangerous
  character, that leaves three needles: as given, hex and Markdown-escaped. A hit reports
  the needle label (for example `secret#1-markdown`), the artifact and the byte offset,
  never the value.
* **Scope:** every file in `out/`. That covers evidence, manifests, the baseline, diffs,
  baseline comparisons and inspections, diagnoses (JSON and text), reports in Markdown,
  HTML, JSON and text, exports, graphs (JSON and DOT), fingerprints and the rule catalog.
  The scope also includes the standard output and standard error of every `runfoil`
  invocation. Before scanning, the runner renders the summary and every single event of the
  good and the changed evidence with `runfoil inspect` in text and JSON, so those views are
  scanned too.
* **Excluded by design:** `inspect --source FIXTURE` prints raw input lines unredacted, so
  its output is not scanned (the raw inputs contain the secret by construction). The
  generated inputs in `inputs/` are raw traces too. The tampered copies in `tamper/` are
  derived from the scanned `out/good.json`.
* **Sanity check:** the scan fails if the `dummy_secret` value does not occur in the raw
  inputs, because a scan for a value that was never there would prove nothing.
* **Not searched:** other encodings, such as Base64 or URL encoding, and a value split
  across lines or table cells.

## What a passing run does not show

* The fixtures are synthetic and hand-written in strace output syntax. A pass says nothing
  about real traces with forms that these fixtures do not contain
  ([LIMITATIONS.md](LIMITATIONS.md)).
* Live capture (`runfoil capture`, Linux and strace) is not exercised. The runner is
  offline only.
* The checks compare the CLI with hand labels. A fact on which the labels and the CLI agree
  but which is wrong would pass. The labels were written before the analyzer existed, and
  they are exact: there is no tolerance in line numbers.
* File-mode checks (0600 and 0700) apply on Unix only. On other platforms the import
  evidence says that modes were not checked.

## Tests of the runner

```sh
CARGO_TARGET_DIR="$HOME/.cache/runfoil/target" cargo test -p runfoil-acceptance --locked
```

* Unit tests cover the runner's own helpers: the span-recording JSON parser and byte
  splicing (`jspan`), tampering and manifest recomputation (`tamper`), line and span
  resolution and task prefixes (`lines`), resolution of labelled observations and target
  matching (`checks`), secret extraction and scanning (`scan`), schema validation
  (`schema`), qualified-reference parsing, PID token rewriting and sanitizing (`util`), and
  argument parsing and report rendering (`main`).
* `crates/runfoil-acceptance/tests/end_to_end.rs` builds the workspace's `runfoil` binary
  with the cargo that runs the test (`$CARGO build --locked -p runfoil`, same target
  directory) and takes the executable path from cargo's JSON messages. It then runs the
  whole runner against that binary in JSON and text form, with `--schemas`. The test
  requires exit 0 and every check `PASS`, checks the recorded binary and fixture digests,
  and checks that the work directory was removed. It then runs the runner against a
  stand-in CLI that fails every command. That run must exit 1, run the same checks in the
  same order and fail all of them, and keep a 0700 work directory with `--keep-work`. A
  second test covers the exit-2 cases. Neither test can skip: if the binary cannot be built
  or located, the test fails.

## Recorded run

On 2026-12-04 the runner was run on macOS arm64 (aarch64-apple-darwin) against a release
`runfoil 0.1.0`. The binary was built from this workspace with
`cargo build --release --locked -p runfoil -p runfoil-acceptance`, with `CARGO_TARGET_DIR`
set to a directory under `$HOME/.cache/runfoil/`. The command was the one under "From the
repository", in both `--format text` and `--format json`. The text run printed
`summary: 61 passed, 0 failed` (50 mission checks and 11 schema checks), the JSON run
reported `"summary": {"passed": 61, "failed": 0}`, and both exited 0. The command under
"From an extracted archive", run in a copy of `bin/`, `fixtures/acceptance/` and `schemas/`
outside the repository (not an archive built by `scripts/package.sh`), also printed
`summary: 61 passed, 0 failed` and exited 0. The binary's SHA-256 differs between builds, so
it is not recorded here; each report prints it.

On 2026-12-05 the runner also ran on Linux, in the CI workflow on GitHub-hosted
`ubuntu-24.04` x86_64 runners (run 47557962530): the archive smoke test ran the command under
"From an extracted archive" with the `bin/runfoil` extracted from the licensed
`x86_64-unknown-linux-gnu` and `x86_64-unknown-linux-musl` archives, and each run reported
61 passed, 0 failed
([record](engineering/VERIFICATION.md#linux-and-reproducibility-pass-code-tree-df34bc29-2026-12-05)).

The same runner was also pointed at a `runfoil` built before the capture-ID and
JSON-hardening changes. `M2-ID-OPTIONS`, `M2-HARDENED-EVIDENCE`, `M3-HARDENED-BASELINE`,
`M6-CAPTURE-ID-EDITED` and `S-EVIDENCE` failed there (the last because that build's
evidence lacks the `max_evidence_bytes` limit), which shows that these checks detect the
old behavior. A stand-in CLI that appends the Markdown-escaped `dummy_secret` value to every
Markdown report fails `M5-SECRET-SCAN` with `secret#1-markdown` hits.
