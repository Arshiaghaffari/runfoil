# Command-line reference

This page is the reference for the `runfoil` binary (crate `crates/runfoil-cli`). The
option listings are the program's own `--help` output, copied verbatim. An integration test
(`crates/runfoil-cli/tests/docs.rs`) fails when a listing here no longer matches the
binary. The output formats are described in `docs/OUTPUTS.md`, `docs/BASELINES.md`,
`docs/DETECTION_ENGINE.md` and `docs/INTEGRITY.md`. Live capture is described in
`docs/CAPTURE.md`.

```sh
runfoil import strace trace.txt -o evidence.json   # or: runfoil capture -o evidence.json -- ./app
runfoil verify evidence.json
runfoil diagnose evidence.json
runfoil report evidence.json --format markdown -o report.md
runfoil diff good.json evidence.json
runfoil baseline create -o known-good.json good-1.json good-2.json
runfoil baseline compare known-good.json evidence.json
```

Contents:

* [Conventions](#conventions): [standard streams](#standard-streams),
  [exit codes](#exit-codes), [distinguishing outcomes](#distinguishing-outcomes),
  [evidence inputs and verification](#evidence-inputs-and-verification),
  [output files](#output-files), [SOURCE_DATE_EPOCH](#source_date_epoch),
  [determinism](#determinism), [error classes](#error-classes)
* Commands: [capture](#capture), [import strace](#import-strace), [inspect](#inspect),
  [verify](#verify), [diagnose](#diagnose), [report](#report), [export](#export),
  [graph](#graph), [diff](#diff), [fingerprint](#fingerprint),
  [baseline create](#baseline-create), [baseline inspect](#baseline-inspect),
  [baseline compare](#baseline-compare), [rules](#rules), [doctor](#doctor),
  [version](#version), [completions](#completions)

## Top-level help

```text
Evidence-first Linux runtime diagnostics and defensive investigation.

Runfoil imports strace output (or captures it live) into versioned, redacted evidence with a detached SHA-256 manifest, verifies it, and derives runtime state, process/resource graphs, rule-based findings and diagnoses, semantic diffs, fingerprints, explicit baselines, reports and a native JSONL export.

Usage: runfoil <COMMAND>

Commands:
  capture      Run a program under strace and write redacted evidence plus its manifest
  import       Import existing trace output as evidence
  inspect      Show the capture summary, accounting and processes, or one event
  verify       Verify evidence against its detached manifest (integrity, structure, completeness)
  diagnose     Rank rule-based findings and diagnoses with their supporting events
  report       Write an investigation report (Markdown, text, static HTML or JSON)
  export       Write the native JSONL export (runfoil-export/1)
  graph        Write the process/resource graph (JSON or Graphviz DOT)
  diff         Compare two captures behavior by behavior (exit 1 when they differ)
  fingerprint  Compute a behavioral fingerprint, optionally comparing it with another
  baseline     Create, inspect and compare explicit baselines
  rules        List the rule catalog (runfoil-rules/1)
  doctor       Report platform and live-capture readiness (never changes host settings)
  version      Show the tool version and every format, profile and algorithm version
  completions  Print a shell completion script
  help         Print this message or the help of the given subcommand(s)

Options:
  -h, --help
          Print help (see a summary with '-h')

  -V, --version
          Print version

Exit codes:
  0  success; no differences; verification passed
  1  differences or baseline deviations found (diff, baseline compare, fingerprint --compare)
  2  usage or operational error (bad arguments, unreadable input, refused overwrite)
  3  verification failed, or analysis refused unverified/invalid evidence
  4  capture stopped early (timeout, output limit, interrupt) or tracer failed;
     partial evidence written
  5  tracer unavailable, ptrace denied, or launch failed; no evidence written
The traced program's own exit status is never Runfoil's exit code.
```

`runfoil help <command>` and `runfoil <command> --help` print the same text as the
listings below. `-h` prints a shorter summary.

## Conventions

### Standard streams

* **Standard output** carries only the command's result: the report, the JSON document,
  the JSONL export, the DOT graph, the completion script. Machine-readable output on
  standard output is exactly one document (or one JSONL stream) and nothing else. When
  `-o FILE` is given, the result goes to the file and standard output stays empty.
* **Standard error** carries every human-readable message. Every line starts with
  `runfoil: `. Errors have the form `runfoil: error[<class>]: <message>`, followed by
  indented detail lines. Warnings start with `runfoil: warning: `.
* Runfoil itself never prints colors or other terminal escape sequences, on either
  stream. Untrusted text (paths, arguments, tracer messages, names from documents) is
  sanitized before it reaches the terminal: control, bidirectional and zero-width
  characters are shown as escapes such as `\u{1b}`. In JSON output the same characters are
  written as `\uXXXX` escapes, so a JSON document printed to a terminal cannot carry raw
  escape sequences either. The one exception is the traced program of `runfoil capture`:
  its standard output and standard error pass through unchanged and unsanitized, escape
  sequences included, exactly as if it ran without Runfoil.
* A closed standard output (for example `runfoil export e.json | head -1`) is not an
  error: Runfoil stops writing and exits as it would have otherwise.
* The traced program of `runfoil capture` inherits standard input and standard output.
  Its standard error is forwarded unchanged (tracer messages are filtered out), so
  capture is the one command whose standard error can contain lines without the
  `runfoil: ` prefix. See [capture](#capture).

Usage errors use the same format, with the clap usage text as detail lines:

```text
runfoil: error[usage]: the following required arguments were not provided:
runfoil:     --output <EVIDENCE>
runfoil:   Usage: runfoil import strace --output <EVIDENCE> <INPUT>
runfoil:   For more information, try '--help'.
```

### Exit codes

Every command uses this table.

| Code | Meaning |
| --- | --- |
| 0 | Success; no differences; verification passed |
| 1 | Differences or baseline deviations found (`diff`, `baseline compare`, `fingerprint --compare`) |
| 2 | Usage or operational error (bad arguments, unreadable input, refused overwrite) |
| 3 | Verification failed, or analysis refused unverified/invalid evidence |
| 4 | Capture stopped early (timeout, output limit, interrupt) or the tracer failed; partial evidence written |
| 5 | Tracer unavailable, ptrace denied, or launch failed; no evidence written |

Per command:

| Command | 0 | 1 | 2 | 3 | 4 | 5 |
| --- | --- | --- | --- | --- | --- | --- |
| `capture` | capture complete | - | operational | - | stopped early, partial evidence | no evidence |
| `import strace` | evidence written | - | operational | - | - | - |
| `inspect` | printed | - | operational, `event_not_found` | refused evidence, `source_mismatch` | - | - |
| `verify` | pass | - | an input could not be read | verification failed | - | - |
| `diagnose`, `report`, `export`, `graph` | written | - | operational | refused evidence or baseline, `capture_id_collision` (`report --baseline`) | - | - |
| `diff` | no differences | differences | operational | refused evidence, `capture_id_collision` | - | - |
| `fingerprint` | computed; equal with `--compare` | different with `--compare` | operational, `options_mismatch` | refused evidence or document | - | - |
| `baseline create` | written | - | operational, `duplicate_source`, `limit_exceeded` | refused evidence, `capture_id_collision` | - | - |
| `baseline inspect` | content verified | - | operational | invalid baseline | - | - |
| `baseline compare` | no deviations | deviations | operational, `options_mismatch` | refused evidence or baseline, `capture_id_collision` | - | - |
| `rules`, `version`, `completions` | printed | - | usage | - | - | - |
| `doctor` | always | - | usage | - | - | - |

### Distinguishing outcomes

A caller can tell three kinds of result apart by the exit code alone:

* **Operational failure** (2, 3, 5): the question was not answered. 2 means the request
  could not be carried out (bad arguments, unreadable input, refused overwrite); 3 means
  the input was read but refused as evidence (failed verification, missing manifest,
  invalid or unsupported document); 5 means live capture could not start. Standard output
  is empty in these cases, except for `verify`, which prints its verification report for
  exit code 3 because that report is the answer. The error class on standard error says
  what failed.
* **Differences found** (1): the comparison ran and found differences or deviations. The
  full result is on standard output (or in the `-o` file). 1 is never used for an error.
* **The traced program's exit status** is never Runfoil's exit code. A program that exits
  with 78 under `runfoil capture` yields exit code 0 when the capture completed. The
  program's status is in the evidence (`capture.live.child_exit`, see [capture](#capture))
  and in the capture summary on standard error:
  `runfoil: capture finished: completion child_exited; traced program exited with code 78 (event e24)`.

```sh
runfoil diff good.json new.json --format json > diff.json
case $? in
  0) echo "same behavior" ;;
  1) echo "behavior changed; see diff.json" ;;
  *) echo "diff did not run" >&2; exit 2 ;;
esac
```

### Evidence inputs and verification

Every command that analyzes evidence (`inspect`, `diagnose`, `report`, `export`, `graph`,
`diff`, `fingerprint`, `baseline create`, `baseline compare`) verifies it first, exactly as
`runfoil verify` does: the evidence bytes must match the SHA-256 digest and length in the
detached manifest, and the document must pass the structural validator
(`docs/INTEGRITY.md`).

* The manifest is `EVIDENCE.manifest.json` next to the evidence file, or the file given
  with `--manifest PATH` (`--left-manifest`/`--right-manifest` for `diff`,
  `--compare-manifest` for the other side of `fingerprint --compare`).
* **No manifest:** the command exits 3 with `error[missing_manifest]` naming the evidence
  file, unless `--allow-unverified` is given. With `--allow-unverified` the evidence is
  analyzed and labeled UNVERIFIED: a warning on standard error, a first line
  `UNVERIFIED evidence …` in text output, a `Verification: UNVERIFIED` line in Markdown,
  text and HTML reports, a `// UNVERIFIED …` comment as the first line of DOT output,
  `verification.status = "unverified"` in report JSON and in the export header record, and
  `verification = "unverified"` (a string field) in inspection JSON. The diagnosis, graph,
  diff, fingerprint and baseline comparison JSON formats have closed schemas without a
  verification field; for them the label is on standard error only.
* **A manifest that does not match** (tampered or truncated evidence, wrong manifest,
  malformed or unsupported manifest, invalid structure, unknown evidence version) is
  always refused with exit code 3 and the first error's class, for example
  `error[hash_mismatch]` or `error[unsupported_evidence_version]`. The message names the
  evidence file (`evidence <path> failed verification; …`), so a command that reads
  several inputs (`diff`, `baseline create`, `fingerprint --compare`) says which one was
  refused. `--allow-unverified`
  does not override this; it only permits the absence of a manifest.
* **A manifest that cannot be read** (it exists but is not a regular file, such as a FIFO,
  socket, device or directory, or it cannot be opened) is an input that could not be read,
  not a verification result: every command, `verify` included, exits 2 with
  `error[unreadable_input]` naming the manifest path, and writes nothing to standard
  output. `--allow-unverified`
  does not change this, because it only permits an absent manifest. A FIFO or device is
  refused without being opened in a way that could block.
* Evidence files larger than 1 GiB are refused (`unreadable_input`).
* Baselines accept only verified evidence (`baseline create` has no
  `--allow-unverified`).

### Output files

Every file Runfoil writes (evidence, manifest, `-o` outputs of `report`, `export` and
`graph`, baselines) follows one contract:

* **Overwrite refusal.** An existing path is never replaced unless `--force` is given:
  the command exits 2 with `error[output_exists]` and leaves the existing file untouched.
  Anything at the path counts as existing, including a symbolic link and a dangling
  symbolic link. The check runs before any work: before the input is read, before
  analysis, and for `capture` before the tracer is started. `import strace` and `capture`
  check both the evidence path and `EVIDENCE.manifest.json`. Only "not found" counts as
  absent: any other error while looking up the path (permission denied on a directory, a
  name that is too long, a path component that is not a directory) is reported as
  `error[invalid_output]` at that point.
* **Destination checks.** Before any input is read, any analysis runs or the tracer is
  started, and also with `--force`, every command that writes a file (`import strace`,
  `capture`, and `-o` of `report`, `export`, `graph` and `baseline create`) checks that
  the path ends in a file name (not in `/`, `/.` or `/..`) that is valid UTF-8 and fits
  in 255 bytes (the file name limit of common Linux and macOS file systems), that its
  directory exists, is a directory and accepts new files (a hidden probe file
  `.runfoil-probe-<pid>-<n>-<hex>` is created and removed at once), and that the path is
  not a directory. `import strace` and `capture` check `EVIDENCE.manifest.json` the same
  way; its name adds `.manifest.json`, so the evidence file name can have at most 241
  bytes. A failure is `error[invalid_output]` (exit 2), and no existing file is touched.
* **Inputs are never replaced.** An output path that is one of the files the command
  reads (the evidence, its manifest, a `--baseline` file, the trace given to
  `import strace`, or a hard link to one of them) is refused with `error[invalid_output]`,
  also with `--force`, before any work is done. Without `--force` such a path is refused
  as `output_exists` anyway.
* **`--force`** replaces the file atomically (rename over the directory entry). A symbolic
  link at the destination is replaced, never followed. A directory is never replaced
  (`error[invalid_output]`).
* **Permissions.** Files are created with mode `0600` (owner read and write only) on Unix,
  whatever the umask.
* **Atomicity.** Bytes are written to a hidden temporary file in the destination
  directory, flushed to disk, and only then published under the final name. An
  interrupted run leaves at most a hidden `.<name>.tmp-*` file, never a partial file under
  the final name. When that temporary name would exceed 255 bytes (or the file system
  refuses it), it is `.<first 32 bytes of name>.tmp-*` instead. Two concurrent writers
  without `--force` cannot both succeed. One exception: on file systems without hard links
  (exFAT, FAT, some network shares), a write without `--force` falls back to exclusive
  creation at the final name (`O_CREAT|O_EXCL`). That is still exclusive but not atomic:
  an interruption can leave a prefix of the file under the final name
  (`docs/INTEGRITY.md`).
* **Evidence bundles.** The evidence is first written to a hidden temporary file; then
  the evidence file is published and the manifest is created last, exclusively. A bundle
  without its manifest is not committed and verifies as `missing_manifest`
  (`docs/INTEGRITY.md#4-writing-a-bundle-commit-protocol`). With `--force` an existing
  manifest is removed only after the new evidence is staged and just before it is
  published, so an interrupted replacement never leaves an old manifest next to new
  evidence.
* The output written to a file is byte-identical to what the same command prints to
  standard output without `-o`.
* Standard output carries nothing when `-o` is given; the path written is reported on
  standard error (`runfoil: wrote report.md`).

### SOURCE_DATE_EPOCH

`SOURCE_DATE_EPOCH` sets the creation time that Runfoil records, for reproducible
outputs:

* It sets `capture.created_at` in evidence written by `import strace` and `capture`, and
  `created_at` in baselines written by `baseline create`.
* The value must be decimal seconds since the Unix epoch (digits only, at most
  `253402300799`, which is 9999-12-31T23:59:59Z). Leading zeros are allowed and do not
  count against the bound: `0001733300000` is `1733300000`. It is recorded as RFC 3339 UTC, for
  example `1733300000` becomes `2024-12-04T08:13:20Z`.
* An invalid value is a usage error: exit 2 with `error[invalid_source_date_epoch]`, and
  nothing is written.
* When it is unset or empty, the current system time is used.
* Analysis outputs (diagnosis, reports, export, graph, diff, fingerprints, inspection)
  contain no time of their own; their timestamps come from the evidence. They do not
  depend on `SOURCE_DATE_EPOCH` or on the clock.

### Determinism

The same inputs, options and `SOURCE_DATE_EPOCH` produce byte-identical outputs:
importing the same trace twice gives identical evidence and manifests, and every
analysis command gives identical output for identical evidence. Lists are emitted in a
defined order (event sequence, process ID, rule ID, sorted keys), never in hash or
directory order. Live captures differ only in what the run itself measured
(`capture.live.wall_time_ms`) and in whatever the traced program did differently.

### Error classes

The class after `error[` is stable and machine-readable.

| Class | Exit | Meaning |
| --- | --- | --- |
| `usage` | 2 | Invalid arguments: unknown command or option, missing argument, value out of range, conflicting options. |
| `unreadable_input` | 2 | An input file (trace, evidence, manifest, baseline, raw source) does not exist, is not a regular file, cannot be read, or exceeds its size limit. A manifest that does not exist is `missing_manifest` instead; one that exists but is not a regular file or cannot be read is `unreadable_input` for every command, `verify` included. `import strace` also reads pipes and character devices; the raw source of `inspect --source` must be a regular file. |
| `output_exists` | 2 | The output path already exists and `--force` was not given. |
| `invalid_output` | 2 | The output path is a directory or otherwise unusable: it does not end in a file name (a trailing `/`, `/.` or `/..`), its file name is not valid UTF-8 or is longer than 255 bytes (for `import strace` and `capture`, also the manifest's), its directory does not exist, is not a directory or does not accept new files, looking up the path failed other than with "not found", or it is one of the command's input files. Checked before any work, also with `--force`. |
| `write_failed` | 2 | Writing an output file failed, or the evidence bundle just written could not be read back to check its commit (its manifest is then removed, so the bundle is not committed). |
| `concurrent_writer` | 2 | Another writer committed the same evidence bundle, or replaced its evidence, at the same time. This writer did not commit; racing `--force` writers can all fail (`docs/INTEGRITY.md`, section 4). |
| `evidence_too_large` | 2 | The serialized evidence would be larger than the analysis commands can read (1 GiB). It is refused while it is being written to its temporary file: nothing under the final names is written or removed, and with `--force` the existing bundle stays committed. The message reads `the evidence would be more than <max> bytes (at least <n> bytes), ...`. Imports normally stop earlier at the evidence size budget (`--max-evidence-bytes`). |
| `serialize_failed` | 2 | A document could not be serialized (internal limit). |
| `stdout_failed` | 2 | Writing to standard output failed (other than a closed pipe). |
| `invalid_source_date_epoch` | 2 | `SOURCE_DATE_EPOCH` is not a valid value. |
| `invalid_event_reference`, `foreign_event_reference`, `event_not_found` | 2 | `inspect --event` names no event of this capture. |
| `duplicate_source`, `limit_exceeded`, `invalid_name`, `no_inputs` | 2 | `baseline create` was given the same evidence twice, more than 256 inputs, or an invalid name, or the baseline would be larger than 64 MiB, the most `baseline inspect` and `baseline compare` read (`error[limit_exceeded]: serialized baseline size in bytes exceeds the limit of 67108864`; nothing is written). |
| `options_mismatch` | 2 | A saved fingerprint was computed with other normalization options. |
| `too_large`, `invalid_created_at` | 2 | A saved fingerprint document given to `fingerprint --compare` is larger than 1 MiB, or a baseline creation time is invalid. A baseline file over 64 MiB is `unreadable_input` (exit 2), like any input over its size limit. |
| `capture_mismatch`, `verification_mismatch`, `verification_failed` | 2 or 3 | Internal consistency checks between the evidence and the documents derived from it; not expected in normal use. |
| `missing_manifest` | 3 | The evidence has no manifest (and `--allow-unverified` was not given, or the command is `verify`). |
| `malformed_manifest`, `unsupported_manifest_version`, `malformed_evidence`, `unsupported_evidence_version`, `hash_mismatch`, `length_mismatch`, `schema_violation`, `duplicate_event_id`, `duplicate_process_id`, `dangling_reference`, `foreign_reference`, `inconsistent_metadata` | 3 | Verification failed; see `docs/INTEGRITY.md` for each class. |
| `source_mismatch` | 3 | `inspect --source` was given a file that is not the raw input the evidence was imported from. |
| `malformed`, `unsupported_format`, `unsupported_version`, `unknown_profile`, `unknown_algorithm`, `schema_violation`, `content_mismatch`, `inconsistent_content`, `incompatible`, `limit_exceeded` | 3 | A baseline or fingerprint document is invalid, unsupported, or was modified after it was written (`content_mismatch`). `limit_exceeded` (exit 3 here, exit 2 for `baseline create`: too many inputs, or a baseline that would be larger than 64 MiB) also covers a baseline whose source, behavior-entry or array-element counts exceed their limits; these counts are found before the document is parsed. A `schema_violation` detail names the error kind and its line and column (for a missing or duplicate field, also the format's own field name), but never quotes values from the document. |
| `unverified_input`, `invalid_input` | 3 | Comparison input was refused. |
| `capture_id_collision` | 3 | `diff`, `baseline create`, `baseline compare` or `report --baseline` was given two captures (or a capture and a baseline source) that carry the same capture ID but record different events, so a qualified event reference such as `cap-…:e11` would name two different events. The same capture on both sides is not a collision. |
| `tracer_not_found`, `tracer_unusable`, `ptrace_denied`, `launch_failed` | 5 | Live capture could not start; see [capture](#capture). |
| `spool_error`, `io_error` | 2 | Live capture failed for a local reason; no evidence was written. |

## Commands

### capture

```text
Run a program under strace and write redacted evidence plus its manifest

Usage: runfoil capture [OPTIONS] --output <EVIDENCE> -- <PROGRAM>...

Arguments:
  <PROGRAM>...  Program to run and its arguments (after `--`)

Options:
  -o, --output <EVIDENCE>       Evidence file to write; the manifest is written next to it as EVIDENCE.manifest.json
      --timeout <SECS>          Stop the capture after SECS seconds of wall time (exit 4, partial evidence)
      --max-trace-bytes <N>     Stop the capture once the raw trace exceeds N bytes [default: 268435456]
      --max-evidence-bytes <N>  Stop storing events before the evidence would exceed N bytes; the evidence is then marked truncated [default: 805306368]
      --strace <PATH>           Tracer to use: a path, or a name searched in the absolute PATH entries [default: strace]
      --force                   Replace an existing evidence file and manifest
      --redact-home             Also redact home-directory user names in paths (/home/<user>/ -> /home/[USER]/)
  -h, --help                    Print help

The program and its arguments follow `--` and are passed without a shell. Exit codes: 0 capture complete; 4 stopped early (timeout, output limit, interrupt) or tracer failed, partial evidence written; 5 tracer unavailable, ptrace denied or launch failed, no evidence written; 2 operational error. The traced program's exit status is reported on standard error and in capture.live.child_exit, never as Runfoil's exit code.
```

`runfoil capture` runs PROGRAM under `strace` and writes the same redacted, versioned
evidence bundle that [`import strace`](#import-strace) writes, plus a `capture.live`
record. It is supported only on Linux with a usable `strace`; `runfoil doctor` reports
readiness. (Runfoil does not refuse to run a capture elsewhere, which its tests use with
stand-in tracers, but `doctor` reports live capture as unavailable there.) The
behavior is described in detail in `docs/CAPTURE.md`.

```sh
runfoil capture -o evidence.json -- /usr/bin/true
runfoil capture -o evidence.json --timeout 30 -- ./app --config ./app.conf
runfoil capture -o evidence.json --strace /opt/strace/bin/strace -- ./app
```

**Program and arguments.** Everything after `--` is the program and its arguments, even
values that start with `-`. They are passed as separate process arguments, never through
a shell. A program name without `/` is resolved by the tracer through `PATH`.

**Tracer.** `--strace PATH` names the tracer explicitly; without it Runfoil looks for
`strace` in the absolute entries of `PATH` (empty and relative entries are ignored). The
command line is `strace -f -ttt -T -y -s 256 -o <spool> [--kill-on-exit] -- PROGRAM ARGS…`.

**Limits.** `--timeout SECS` (1 to 2592000, 30 days) stops the capture after SECS
seconds of wall time. `--max-trace-bytes N` (1 to 64 GiB, default 256 MiB) stops it once
the raw trace grows beyond N bytes; the import then reads at most N bytes and records
`accounting.truncated = true`. Without `--timeout` there is no wall-time limit.
`--max-evidence-bytes N` (1 to 1072693248, which is 1 GiB minus 1 MiB; default 805306368,
768 MiB) is the evidence size budget: the import stops storing events before the
evidence would exceed N bytes, records `stop_reason = limit_max_evidence_bytes`, and the
capture ends with completion `output_limit` and exit 4. The budget is recorded in the
evidence (`limits.max_evidence_bytes`).

**Destination.** Before the tracer starts, also with `--force`, Runfoil checks that
`-o EVIDENCE` ends in a UTF-8 file name (not in `/`, `/.` or `/..`), that its directory
exists, is a directory and accepts new files, that neither `EVIDENCE` nor
`EVIDENCE.manifest.json` is a directory, and that both file names fit in 255 bytes
(`error[invalid_output]`, exit 2); see [output files](#output-files). These
checks cover the destination problems that would otherwise make the write fail only after
the program ran. A file system without hard links (exFAT, FAT) is not one of them: the
bundle is written there through the exclusive-create fallback described in
`docs/INTEGRITY.md`.

**Interrupts.** `SIGINT` (Ctrl-C), `SIGTERM`, `SIGHUP` and `SIGQUIT` (Ctrl-\) to Runfoil
stop the capture: Runfoil stops the capture's process group, imports what was traced,
writes the partial evidence and exits 4. Every other signal that would otherwise end
Runfoil without cleanup does the same: `SIGUSR1`, `SIGUSR2`, `SIGALRM`, `SIGVTALRM`,
`SIGPROF`, `SIGXCPU`, `SIGXFSZ`, and on Linux `SIGIO` and `SIGPWR`. A signal that is
ignored when Runfoil starts (for example `SIGHUP` under `nohup`, or `SIGINT` and `SIGQUIT`
for a background job of a non-interactive shell) stays ignored, and the tracer and the
traced program inherit it as ignored. If the signal handlers cannot be registered, a
warning says so and an interrupt ends Runfoil without partial evidence. `SIGTSTP` (Ctrl-Z)
suspends the capture: Runfoil pauses the tracer (traced processes then wait at their next
system call) and stops itself exactly as a program without a handler would; when it is
continued, it resumes the tracer. As for any program, the kernel discards that stop when
Runfoil's process group is orphaned (for example under `setsid`, or after the shell that
started it exited), so the capture goes on and `--timeout` still applies; a `SIGTSTP`
that is ignored at startup is ignored. `SIGSTOP`, `SIGTTIN` and `SIGTTOU` stop Runfoil
itself without pausing the tracer. Runfoil is ended without cleanup only by signals it
cannot or does not handle: `SIGKILL`, fault signals such as `SIGSEGV`, `SIGBUS` or
`SIGABRT`, and on Linux `SIGSTKFLT` and real-time signals. `SIGPIPE` is ignored (a closed
pipe is a write error).
On Linux the tracer is started with `PR_SET_PDEATHSIG` so that the kernel kills it with
Runfoil, and the spool left behind is removed by the next capture in the same temporary
directory. See `docs/CAPTURE.md#signal-handling`.

**Streams.** The traced program inherits standard input and standard output. Its
standard error is forwarded to Runfoil's standard error unchanged; tracer messages are
not forwarded but counted, redacted and summarized after the capture
(`runfoil: tracer: …`). A tracer message is `strace: ` up to the end of its line, at the
start of a line or right after a partial line of the program (a prompt or progress text
without a newline); text the program itself prints in that form is treated the same way.
Runfoil's own messages keep the `runfoil: ` prefix.

**Summary on standard error:**

```text
runfoil: capture finished: completion child_exited; traced program exited with code 7 (event e4)
runfoil: wrote evidence evidence.json and manifest evidence.json.manifest.json (4 events, 1 processes; capture complete, parse complete)
```

**Completion reasons** (`capture.live.completion`) and exit codes:

| Reason | Meaning | Exit |
| --- | --- | --- |
| `child_exited` | The tracer exited by itself after the root process's termination was recorded. | 0 |
| `timeout` | `--timeout` was reached; the capture group was stopped. | 4 |
| `output_limit` | The raw trace grew beyond `--max-trace-bytes`, or the import stopped at a parser limit such as the evidence size budget (`--max-evidence-bytes`). | 4 |
| `interrupted` | Runfoil received `SIGINT`, `SIGTERM`, `SIGHUP`, `SIGQUIT` or another handled terminating signal (see **Interrupts**), also when the same signal ended the tracer first. | 4 |
| `tracer_failed` | The tracer exited by itself, without an interrupt, and without a usable trace of the root process. | 4 |

With exit code 4 the partial evidence is written, committed and verifiable; its
completeness is recorded separately in `capture.completeness`, and a warning says
`capture ended early (<reason>); partial evidence was written`. When the import stopped at
a limit, a further warning names it, for example
`runfoil: warning: input processing stopped early (limit_max_evidence_bytes): storing more events would have made the evidence larger than its 805306368-byte budget (--max-evidence-bytes); input was read up to byte N (the line that reached the limit is included in that count but was not stored), and the analysis commands can still read it`.

**Error classes** (no evidence written, nothing on standard output):

| Class | Cause | Exit |
| --- | --- | --- |
| `tracer_not_found` | No tracer at `--strace PATH`, or no `strace` in the absolute entries of `PATH`. | 5 |
| `tracer_unusable` | The tracer is not an executable regular file, cannot be started, or does not answer `-V`. | 5 |
| `ptrace_denied` | The tracer reports that `ptrace` was not permitted and the program never ran. The message quotes the tracer and names what to check (Yama `ptrace_scope`, seccomp, `CAP_SYS_PTRACE`, SELinux, AppArmor); Runfoil never changes these settings. | 5 |
| `launch_failed` | The program could not be started (not found, exec failed, empty name, NUL byte in an argument). | 5 |
| `spool_error` | The private spool could not be created or read. | 2 |
| `io_error` | Starting, supervising or reaping the tracer failed. | 2 |
| `output_exists` | The evidence file or its manifest exists and `--force` was not given; checked before the tracer starts. | 2 |
| `invalid_output` | The evidence path does not end in a UTF-8 file name, the destination's directory is missing, not a directory or does not accept new files, the evidence path or its manifest path is a directory, either file name is longer than 255 bytes, or a lookup failed; checked before the tracer starts, also with `--force`. | 2 |
| `evidence_too_large` | The serialized evidence would exceed what the analysis commands can read (1 GiB); it is refused while being written to its temporary file, nothing under the final names is written or removed, and with `--force` the existing bundle stays committed. | 2 |

**The `capture.live` record** (`null` in imported evidence):

| Field | Meaning |
| --- | --- |
| `argv` | Program and arguments as launched, after redaction (secret-looking values become `[REDACTED]`). |
| `completion` | Why the capture ended (table above). |
| `child_exit` | The traced root process's termination, from the trace: `{"kind": "exited", "code": N, "event": "eK"}`, `{"kind": "killed", "signal": "SIGSEGV", "event": "eK"}`, `{"kind": "unknown"}` when the trace has no termination record (for example after a timeout), or `null` when the trace has no root process. `event` resolves with `runfoil inspect --event`. |
| `wall_time_ms` | Wall time from launch to tracer exit. |
| `timeout_ms` | The `--timeout` limit, or `null`. |
| `max_trace_bytes` | The `--max-trace-bytes` limit. |
| `tracer_version` | The tracer's version string (bounded), or `null`. |
| `tracer_options` | The exact tracer options; the spool path is recorded as `<spool>`. |
| `platform` | `{"os": …, "arch": …}` of the capture host (no host or user names). |

**Cleanup scope.** Runfoil stops the capture's own process group: `SIGTERM`, a grace
period of 2 seconds, then `SIGKILL`. Descendants that left the group (`setsid`, daemons)
are not signalled, except that the kernel kills still-traced ones when the tracer
supports `--kill-on-exit`. Processes outside the capture are never signalled. The private
spool directory (`runfoil-spool-<pid>-<n>-<hex>`, mode `0700`, in `$TMPDIR` or `/tmp`) is
removed after the import and on every error path; the raw trace is never kept. The import
reads the spool through a descriptor opened before the tracer started, so a traced
program that removes or replaces the spool path (for example with a FIFO) neither blocks
the import nor changes what is imported. Only when Runfoil is ended by a signal it does
not handle (`SIGKILL`, a fault signal; see **Interrupts**) does the spool stay behind; the
next capture in the same
directory removes such stale spools of Runfoil processes that no longer exist (same user,
exact name form, nothing but the spool file inside) and says so
(`runfoil: note: removed N stale spool directories …`). `capture.source.sha256` records
the digest of the trace bytes that were imported. See `docs/CAPTURE.md#cleanup-scope` and
`docs/CAPTURE.md#spool`.

### import strace

```text
Import strace text output (ideally `strace -f -ttt -T -y`) as evidence plus manifest

Usage: runfoil import strace [OPTIONS] --output <EVIDENCE> <INPUT>

Arguments:
  <INPUT>  strace text output to import

Options:
  -o, --output <EVIDENCE>       Evidence file to write; the manifest is written next to it as EVIDENCE.manifest.json
      --force                   Replace an existing evidence file and manifest
      --redact-home             Also redact home-directory user names in paths (/home/<user>/ -> /home/[USER]/)
      --max-input-bytes <N>     Read at most N input bytes; the evidence is then marked truncated [default: 268435456]
      --max-events <N>          Store at most N events; the evidence is then marked truncated [default: 2000000]
      --max-line-bytes <N>      Drop (and count) input lines longer than N bytes [default: 65536]
      --max-evidence-bytes <N>  Stop storing events before the evidence would exceed N bytes; the evidence is then marked truncated [default: 805306368]
  -h, --help                    Print help
```

Imports text written by `strace` (ideally `strace -f -ttt -T -y -o trace.txt`) into an
evidence file and its manifest `EVIDENCE.manifest.json`. Arguments, environment values and
payloads are redacted before anything is stored (`docs/EVIDENCE_MODEL.md`). Imports never
fail because of the trace's content: malformed lines are counted in `accounting`, and the
evidence records `capture.completeness` as `partial` when anything was dropped.

* `--max-input-bytes N` (1 to 64 GiB), `--max-events N` (1 to 100000000) and
  `--max-line-bytes N` (1 to 16 MiB) bound the work. Reaching the input or event limit
  stops the import and sets `accounting.truncated = true` with the `stop_reason`; longer
  lines are dropped and counted. The limits are recorded in the evidence (`limits`).
* `--max-evidence-bytes N` (1 to 1072693248, which is 1 GiB minus 1 MiB; default
  805306368, 768 MiB) is the evidence size budget: the import stops storing events before
  the evidence would exceed N bytes and records `stop_reason = limit_max_evidence_bytes`,
  so the evidence always stays readable by the analysis commands (whose read limit is
  1 GiB).
* The destination is checked before the input is read, also with `--force` (see
  [output files](#output-files)).
* `--redact-home` additionally replaces user names in home-directory paths.
* The source file name (without its directory) and its SHA-256 digest are recorded in
  `capture.source`; `inspect --source` uses the digest to find the exact source lines
  later.

Standard output stays empty. Standard error summarizes the import. The input is named by
its base name after redaction and terminal sanitizing, as recorded in
`capture.source.name`, never by its full path; error messages about the input use the
same name.

```text
runfoil: imported trace.txt: 32 events, 2 processes from 33 lines (3672 bytes read)
runfoil: coverage: capture complete, parse complete
runfoil: wrote evidence evidence.json and manifest evidence.json.manifest.json (capture cap-5677e84b8e513a70, sha256 ac20f47a…)
```

The full 64-digit digest is printed (shortened here). It covers the recorded creation time,
so it differs between runs unless `SOURCE_DATE_EPOCH` is set; the capture ID does not
depend on the time.

When the import stopped before the end of the input, a warning names the limit and up to
which byte the input was read, for example
`runfoil: warning: input processing stopped early (limit_max_events): the 1000-event limit (--max-events) was reached; input was read up to byte 123456 (the line that reached the limit is included in that count but was not stored)`.
After a read error the warning ends with `input was read up to byte N` alone.

Exit codes: 0 written; 2 unreadable input, refused overwrite or invalid limits.

### inspect

```text
Show the capture summary, accounting and processes, or one event

Usage: runfoil inspect [OPTIONS] <EVIDENCE>

Arguments:
  <EVIDENCE>
          Evidence file (runfoil-evidence/1)

Options:
      --manifest <PATH>
          Manifest to verify the evidence against [default: EVIDENCE.manifest.json]

      --allow-unverified
          Analyze evidence that has no manifest; it is labeled UNVERIFIED on standard error, in text, Markdown, HTML and DOT output, and in the verification fields of report, export and inspect JSON

      --format <FORMAT>
          Output format

          Possible values:
          - text: Human-readable text
          - json: Machine-readable JSON

          [default: text]

      --event <ID>
          Show one event, by ID (eN) or qualified reference (CAPTURE_ID:eN)

      --source <RAW_INPUT>
          Raw trace the evidence was imported from: after its SHA-256 matches capture.source.sha256, print the event's exact source line(s) (requires --event)

  -h, --help
          Print help (see a summary with '-h')
```

Without `--event`, prints the **summary view**: capture identity, verification, source and
input digest, producer, redaction, completeness, the full accounting, retained parser
warnings and the process list. With `--event ID` it prints the **event view**: one event
with its process, outcome, errno, return value, bounded arguments, timestamp, duration,
quality and source spans (`line:byte_start-byte_end`). Event IDs are `eN` or the
qualified form `CAPTURE_ID:eN`.

`--source RAW_INPUT` (with `--event`) prints the event's exact source lines from the raw
trace. RAW_INPUT must be a regular file: a FIFO, socket, device or directory is refused
with `error[unreadable_input]` (exit 2) without blocking. Runfoil hashes the first
`capture.source.bytes` bytes of the file and compares them with `capture.source.sha256`,
then checks whether the file has more bytes:

* a file shorter than `capture.source.bytes`, or whose first `capture.source.bytes` bytes
  have another digest, is `error[source_mismatch]` (exit 3);
* a longer file is `error[source_mismatch]` (exit 3) unless the evidence records that the
  import stopped early (`accounting.truncated` is false, or `stop_reason` is `eof`), so a
  file with appended bytes is never accepted;
* a longer file is accepted when the import stopped early (`accounting.truncated` is true
  and `stop_reason` is not `eof`, for example after `--max-input-bytes`; verified evidence
  always has both or neither, and with `--allow-unverified` both are required): only the
  recorded prefix is checked, the
  text output says `(its first N bytes match capture.source.sha256; the import read only
  N bytes)`, JSON output has `"source_match": {"scope": "prefix", "bytes": N}`, and a
  warning on standard error names the stop reason.

A line is therefore never shown from the wrong file. An unfinished/resumed system call
shows both lines. At most 16 spans of at most 1 MiB each are printed; a longer span is cut
and marked `truncated`. **The raw lines are printed as recorded, without redaction**, and
a warning on standard error says so.

```text
$ runfoil inspect evidence.json --event e23 --source trace.txt
…
source     23:2737-2790, 29:3248-3358
raw input  trace.txt (sha256 matches capture.source.sha256)
  line 23: 4242  1733300000.103200 wait4(4243,  <unfinished ...>
  line 29: 4242  1733300000.104400 <... wait4 resumed>[{WIFEXITED(s) && WEXITSTATUS(s) == 0}], 0, NULL) = 4243 <0.001200>
```

JSON output is `runfoil-inspect/1` (`docs/OUTPUTS.md`) with additions made by the CLI:
`live`, the `capture.live` record or `null` (summary view); and, in the event view with
`--source`, `source_lines`, a list of `{line, byte_start, byte_end, text, truncated}`, and
`source_match`, which says what the digest check covered: `{"scope": "whole_file",
"bytes": N}` or `{"scope": "prefix", "bytes": N}`, where `N` is `capture.source.bytes`.

Exit codes: 0 printed; 2 unreadable input or unknown event (`event_not_found`,
`invalid_event_reference`, `foreign_event_reference`); 3 refused evidence or
`source_mismatch`.

### verify

```text
Verify evidence against its detached manifest (integrity, structure, completeness)

Usage: runfoil verify [OPTIONS] <EVIDENCE>

Arguments:
  <EVIDENCE>
          Evidence file (runfoil-evidence/1)

Options:
      --manifest <PATH>
          Manifest to verify against [default: EVIDENCE.manifest.json]

      --format <FORMAT>
          Output format (json is runfoil-verify/1)

          Possible values:
          - text: Human-readable text
          - json: Machine-readable JSON

          [default: text]

  -h, --help
          Print help (see a summary with '-h')

Exit codes: 0 pass; 3 verification failed; 2 an input could not be read.
```

Checks integrity (SHA-256 digest and length against the manifest), structure (schema,
identifiers, references, accounting) and completeness, and states provenance. The checks
and error classes are described in `docs/INTEGRITY.md`. A pass proves consistency with the
supplied manifest only; it does not prove who produced the evidence.

The verification report goes to standard output for pass **and** fail, as text or as
`runfoil-verify/1` JSON. Standard error has one line per error
(`runfoil: error[hash_mismatch]: …`) and a final `verification passed: …` or
`verification failed: …` line. When the evidence or manifest cannot be read at all (for
example the manifest path is a FIFO or a directory), the exit code is 2 with
`error[unreadable_input]` and nothing on standard output; the analysis commands report
such a manifest the same way.

```sh
runfoil verify evidence.json
runfoil verify evidence.json --manifest /secure/evidence.json.manifest.json --format json
```

### diagnose

```text
Rank rule-based findings and diagnoses with their supporting events

Usage: runfoil diagnose [OPTIONS] <EVIDENCE>

Arguments:
  <EVIDENCE>
          Evidence file (runfoil-evidence/1)

Options:
      --manifest <PATH>
          Manifest to verify the evidence against [default: EVIDENCE.manifest.json]

      --allow-unverified
          Analyze evidence that has no manifest; it is labeled UNVERIFIED on standard error, in text, Markdown, HTML and DOT output, and in the verification fields of report, export and inspect JSON

      --format <FORMAT>
          Output format (json is runfoil-diagnosis/1)

          Possible values:
          - text: Human-readable text
          - json: Machine-readable JSON

          [default: text]

  -h, --help
          Print help (see a summary with '-h')
```

Runs the rule catalog over the evidence and prints the ranked findings
(`docs/DETECTION_ENGINE.md`). Each finding has a rule ID, kind (`diagnosis` or
`observation`), severity, confidence, target, outcome and errno, an optional root-cause
statement with its own confidence (`correlated` or `hypothesis`; the trace never proves
causality), the supporting event IDs, symptoms, assumptions, alternatives, missing context
and next steps. JSON output is `runfoil-diagnosis/1`.

In text output, the header line of a `diagnosis` finding states the severity, the
confidence of the observation (the finding's `confidence`) and the confidence of the root
cause (`root_cause.confidence`) separately:
`severity <severity>, observation <confidence>, root cause <confidence>`, so a verified
observation is never read as a verified root cause. Findings of kind `observation` show
`severity <severity>, confidence <confidence>`. `, coverage-limited` is appended when
incomplete evidence weakens the finding.

```text
$ runfoil diagnose changed.json
…
#1 RF-D002@e11 [diagnosis] severity high, observation verified, root cause correlated
    Missing configuration file: /etc/app/app.conf
    …
    root cause (correlated): The missing file /etc/app/app.conf is the likely cause of the abnormal termination of p1, …
```

(Output for the quickstart's failing trace, with the program's name replaced by `app`.)

Exit codes: 0 printed (whether or not anything was found); 2 operational; 3 refused
evidence.

### report

```text
Write an investigation report (Markdown, text, static HTML or JSON)

Usage: runfoil report [OPTIONS] <EVIDENCE>

Arguments:
  <EVIDENCE>
          Evidence file (runfoil-evidence/1)

Options:
      --manifest <PATH>
          Manifest to verify the evidence against [default: EVIDENCE.manifest.json]

      --allow-unverified
          Analyze evidence that has no manifest; it is labeled UNVERIFIED on standard error, in text, Markdown, HTML and DOT output, and in the verification fields of report, export and inspect JSON

      --format <FORMAT>
          Report format

          Possible values:
          - markdown: Markdown investigation report
          - text:     Terminal text
          - html:     Static HTML (no scripts, no remote assets)
          - json:     Report JSON (runfoil-report/1)

          [default: markdown]

      --baseline <BASELINE>
          Baseline (runfoil-baseline/1) to compare this capture with in the report

  -o, --output <FILE>
          Write to FILE instead of standard output

      --force
          Replace an existing output file

  -h, --help
          Print help (see a summary with '-h')
```

Writes a complete investigation report: scope, verification, coverage, processes,
findings, graph summary, fingerprint, limitations and recommended checks. Formats:
Markdown (default), terminal text, static HTML (no scripts, no remote assets, all text
escaped) and `runfoil-report/1` JSON. See `docs/OUTPUTS.md`.

`--baseline BASELINE` adds a baseline comparison section. The baseline's content digest is
checked first (`content_mismatch`, exit 3) and the comparison uses the baseline's own
normalization options; the report's fingerprint is then computed with the same options.
Evidence that carries the capture ID of a baseline source but records other events (or
another input digest, size or event count) than the baseline recorded for that source is
refused with `error[capture_id_collision]` (exit 3).

```sh
runfoil report evidence.json --format markdown
runfoil report evidence.json --format html -o report.html
runfoil report evidence.json --baseline known-good.json --format json -o report.json
```

Exit codes: 0 written; 2 operational (including `output_exists`); 3 refused evidence,
invalid baseline or `capture_id_collision`.

### export

```text
Write the native JSONL export (runfoil-export/1)

Usage: runfoil export [OPTIONS] <EVIDENCE>

Arguments:
  <EVIDENCE>
          Evidence file (runfoil-evidence/1)

Options:
      --manifest <PATH>
          Manifest to verify the evidence against [default: EVIDENCE.manifest.json]

      --allow-unverified
          Analyze evidence that has no manifest; it is labeled UNVERIFIED on standard error, in text, Markdown, HTML and DOT output, and in the verification fields of report, export and inspect JSON

      --format <FORMAT>
          Export format

          Possible values:
          - jsonl: Native JSONL (runfoil-export/1)

          [default: jsonl]

  -o, --output <FILE>
          Write to FILE instead of standard output

      --force
          Replace an existing output file

  -h, --help
          Print help (see a summary with '-h')
```

Writes the native JSONL export `runfoil-export/1`: one JSON record per line, in the order
`header`, `process`…, `event`…, `finding`…, `accounting`, `trailer`. The header carries
the verification status; the trailer counts every record kind, so a consumer can detect a
truncated stream. Each record validates against `schemas/export.v1.schema.json`. See
`docs/OUTPUTS.md#7-jsonl-export-runfoil-export1`.

```sh
runfoil export evidence.json > evidence.jsonl
runfoil export evidence.json -o evidence.jsonl
```

### graph

```text
Write the process/resource graph (JSON or Graphviz DOT)

Usage: runfoil graph [OPTIONS] <EVIDENCE>

Arguments:
  <EVIDENCE>
          Evidence file (runfoil-evidence/1)

Options:
      --manifest <PATH>
          Manifest to verify the evidence against [default: EVIDENCE.manifest.json]

      --allow-unverified
          Analyze evidence that has no manifest; it is labeled UNVERIFIED on standard error, in text, Markdown, HTML and DOT output, and in the verification fields of report, export and inspect JSON

      --format <FORMAT>
          Graph format (json is runfoil-graph/1)

          Possible values:
          - json: runfoil-graph/1 JSON
          - dot:  Graphviz DOT

          [default: json]

  -o, --output <FILE>
          Write to FILE instead of standard output

      --force
          Replace an existing output file

  -h, --help
          Print help (see a summary with '-h')
```

Writes the process/resource graph: processes, executables, files, sockets and
destinations as nodes; spawned, executed, opened, probed, connected and similar relations
as edges, each with the events that support it. JSON output is `runfoil-graph/1`. DOT
output can be rendered with Graphviz (`dot -Tsvg graph.dot -o graph.svg`); all labels
are escaped.

### diff

```text
Compare two captures behavior by behavior (exit 1 when they differ)

Usage: runfoil diff [OPTIONS] <LEFT> <RIGHT>

Arguments:
  <LEFT>
          Left (reference) evidence file

  <RIGHT>
          Right (compared) evidence file

Options:
      --left-manifest <PATH>
          Manifest of LEFT [default: LEFT.manifest.json]

      --right-manifest <PATH>
          Manifest of RIGHT [default: RIGHT.manifest.json]

      --allow-unverified
          Analyze evidence that has no manifest; it is labeled UNVERIFIED on standard error, in text, Markdown, HTML and DOT output, and in the verification fields of report, export and inspect JSON

      --format <FORMAT>
          Output format (json is runfoil-diff/1)

          Possible values:
          - text: Human-readable text
          - json: Machine-readable JSON

          [default: text]

      --keep-temp-paths
          Keep temporary paths verbatim (default: random-looking tokens become <tmp>)

      --count-multiplicity
          Treat how often a behavior occurred as significant (default: ignore multiplicity)

  -h, --help
          Print help (see a summary with '-h')

Exit codes: 0 no differences; 1 differences found; 2 or 3 on errors.
```

Compares two captures behavior by behavior after normalization with `runfoil-norm/1`
(`docs/BASELINES.md`). PIDs, timestamps, descriptor numbers and pointer values are not
behavior, so a re-run with different PIDs or descriptors has no differences. Entries are
`added` (+), `removed` (-) and `modified` (~, same behavior with another outcome or
errno), plus a comparison of process exits. Every entry cites qualified event references
of both captures. JSON output is `runfoil-diff/1`.

```text
$ runfoil diff good.json changed.json
diff runfoil-norm/1 (keep_temp_paths=false count_multiplicity=false)
left : cap-5677e84b8e513a70 (32 events, 17 behaviors, complete)
right: cap-2a4c8e813ee28385 (24 events, 14 behaviors, complete)
added 6, removed 9, modified 1, unchanged 7, coverage-limited 0
+ exec exec /usr/bin/logger by /usr/local/bin/app: completed [cap-2a4c8e813ee28385:e15]
…
~ file open_read /etc/app/app.conf by /usr/local/bin/app: completed [cap-5677e84b8e513a70:e11] -> failed ENOENT [cap-2a4c8e813ee28385:e11]
```

(Output for the two quickstart traces, with the program's name replaced by `app`.)

Two captures that carry the same capture ID but record different events are refused with
`error[capture_id_collision]` (exit 3, nothing on standard output): a qualified reference
such as `cap-…:e11` would name different events on the two sides. A capture compared with
itself, or with a byte-identical copy, is not a collision.

`--keep-temp-paths` and `--count-multiplicity` change the normalization; the options used
are recorded in the output. Exit codes: 0 no differences; 1 differences; 2 operational;
3 refused evidence or `capture_id_collision`.

### fingerprint

```text
Compute a behavioral fingerprint, optionally comparing it with another

Usage: runfoil fingerprint [OPTIONS] <EVIDENCE>

Arguments:
  <EVIDENCE>
          Evidence file (runfoil-evidence/1)

Options:
      --manifest <PATH>
          Manifest to verify the evidence against [default: EVIDENCE.manifest.json]

      --allow-unverified
          Analyze evidence that has no manifest; it is labeled UNVERIFIED on standard error, in text, Markdown, HTML and DOT output, and in the verification fields of report, export and inspect JSON

      --compare <OTHER>
          Compare with OTHER: an evidence file or a fingerprint document

      --compare-manifest <PATH>
          Manifest of OTHER when it is evidence [default: OTHER.manifest.json]

      --format <FORMAT>
          Output format (json is runfoil-fingerprint/1, or runfoil-fingerprint-comparison/1 with --compare)

          Possible values:
          - text: Human-readable text
          - json: Machine-readable JSON

          [default: text]

      --keep-temp-paths
          Keep temporary paths verbatim (default: random-looking tokens become <tmp>)

      --count-multiplicity
          Treat how often a behavior occurred as significant (default: ignore multiplicity)

  -h, --help
          Print help (see a summary with '-h')

OTHER is another evidence file or a saved fingerprint (runfoil-fingerprint/1). Exit codes: 0 fingerprint computed or equal; 1 --compare differs; 2 or 3 on errors.
```

Computes the behavioral fingerprint `runfoil-fp/1`: a SHA-256 digest over the sorted,
normalized behavior set (`docs/BASELINES.md#4-fingerprint-runfoil-fp1`). Equivalent runs
(different PIDs, timestamps, descriptors) have equal fingerprints. JSON output is
`runfoil-fingerprint/1`; save it to compare later runs without keeping the evidence.

`--compare OTHER` compares with a second input. OTHER is read as a saved fingerprint
document when `--compare-manifest` is not given and OTHER is a JSON object of at most
1 MiB whose top-level `format` is the string `runfoil-fingerprint` (only that member is
examined to decide; the rest is skipped without being built in memory). A larger file whose
first member is `"format": "runfoil-fingerprint"` is refused with `error[too_large]`
(`fingerprint input of N bytes exceeds the 1048576-byte limit`, exit 2); any other file is
evidence and is verified like EVIDENCE (`--allow-unverified` applies to both). A saved fingerprint
computed with other normalization options is refused with `error[options_mismatch]`
(exit 2): pass the same `--keep-temp-paths`/`--count-multiplicity` flags.

```sh
runfoil fingerprint good.json --format json > good.fp.json
runfoil fingerprint new.json --compare good.fp.json   # exit 0 equal, 1 different
```

With `--compare`, text output is three lines (`left`, `right`, `result EQUAL` or
`result DIFFERENT`), and JSON output is `runfoil-fingerprint-comparison/1`, defined by the
CLI:

| Field | Meaning |
| --- | --- |
| `format`, `format_version` | `"runfoil-fingerprint-comparison"`, `1` |
| `equal` | `true` when the two digests are equal. A saved fingerprint whose algorithm or profile this build does not implement is refused when it is read (`unknown_algorithm` or `unknown_profile`, exit 3), and one computed with other normalization options is refused with `options_mismatch` (exit 2); such inputs are not compared. |
| `coverage_limited` | `true` when either side is partial, so equality covers only what was captured |
| `left`, `right` | The two `runfoil-fingerprint/1` documents |

### baseline create

```text
Create a baseline from explicitly chosen, verified evidence files

Usage: runfoil baseline create [OPTIONS] --output <BASELINE> <EVIDENCE>...

Arguments:
  <EVIDENCE>...  Known-good evidence files (at most 256)

Options:
  -o, --output <BASELINE>   Baseline file to write (runfoil-baseline/1)
      --name <NAME>         Baseline name (at most 128 bytes) [default: the output file stem, else "baseline"]
      --force               Replace an existing baseline file
      --keep-temp-paths     Keep temporary paths verbatim (default: random-looking tokens become <tmp>)
      --count-multiplicity  Treat how often a behavior occurred as significant (default: ignore multiplicity)
  -h, --help                Print help

Every EVIDENCE must verify against its EVIDENCE.manifest.json: baselines accept only verified evidence. A baseline records what its sources showed; it is not proof that they were good.
```

Creates a baseline `runfoil-baseline/1` from explicitly chosen evidence files
(`docs/BASELINES.md#5-baselines-runfoil-baseline1`). Every source must verify against its
manifest; a missing manifest is refused (exit 3). The same evidence twice is
`duplicate_source` and more than 256 inputs is `limit_exceeded` (exit 2, checked before
any input is read). Two sources that carry the same capture ID but record different
events are refused with `capture_id_collision` (exit 3). The baseline records its sources' digests, the union of their
behaviors, and a content digest (`content_sha256`) that `baseline inspect` and
`baseline compare` check. `created_at` follows [SOURCE_DATE_EPOCH](#source_date_epoch).
The name defaults to the output file's stem.

A baseline records what its sources showed. It is not a statement that they were good;
choosing the sources is the operator's decision.

### baseline inspect

```text
Check a baseline's content digest and summarize it

Usage: runfoil baseline inspect [OPTIONS] <BASELINE>

Arguments:
  <BASELINE>
          Baseline file (runfoil-baseline/1)

Options:
      --format <FORMAT>
          Output format (json is runfoil-baseline-inspection/1)

          Possible values:
          - text: Human-readable text
          - json: Machine-readable JSON

          [default: text]

  -h, --help
          Print help (see a summary with '-h')
```

Verifies the baseline's content digest (`content_mismatch`, exit 3, when the behavior
list was modified) and summarizes its name, options, sources, behaviors by kind,
executions, destinations and exits. JSON output is `runfoil-baseline-inspection/1`; each
entry of its `sources` carries `capture_id`, `evidence_sha256`, `input_sha256`,
`input_bytes`, `event_count`, `manifest`, `completeness`, `partial`, `behavior_count` and
`events_sha256` (the SHA-256 of the source's event sequence that `baseline compare` uses to
detect a capture ID collision; absent in baselines written by earlier development builds).

### baseline compare

```text
Compare a capture with a baseline (exit 1 when deviations are found)

Usage: runfoil baseline compare [OPTIONS] <BASELINE> <EVIDENCE>

Arguments:
  <BASELINE>
          Baseline file (runfoil-baseline/1)

  <EVIDENCE>
          Evidence file (runfoil-evidence/1)

Options:
      --manifest <PATH>
          Manifest to verify the evidence against [default: EVIDENCE.manifest.json]

      --allow-unverified
          Analyze evidence that has no manifest; it is labeled UNVERIFIED on standard error, in text, Markdown, HTML and DOT output, and in the verification fields of report, export and inspect JSON

      --format <FORMAT>
          Output format (json is runfoil-baseline-comparison/1)

          Possible values:
          - text: Human-readable text
          - json: Machine-readable JSON

          [default: text]

  -h, --help
          Print help (see a summary with '-h')

The baseline's own normalization options are used. Exit codes: 0 no deviations; 1 deviations found; 2 or 3 on errors.
```

Compares a capture with a baseline using the baseline's own normalization options.
Deviations are categorized as `new_execution`, `new_destination`, `new_dependency`,
`new_modification`, `new_behavior`, `outcome_changed`, `count_changed` and
`missing_behavior`; each cites qualified event references. A deviation is a difference
from the chosen baseline, not by itself evidence of a fault or compromise. JSON output is
`runfoil-baseline-comparison/1`.

Evidence that carries the capture ID of a baseline source but records other events (or
another input digest, size or event count) than the baseline recorded for that source is
refused with `capture_id_collision` (exit 3).

Exit codes: 0 no deviations; 1 deviations; 2 operational; 3 refused evidence, invalid
baseline or `capture_id_collision`.

### rules

```text
List the rule catalog (runfoil-rules/1)

Usage: runfoil rules [OPTIONS]

Options:
      --format <FORMAT>
          Output format (json is runfoil-rules/1)

          Possible values:
          - text: Human-readable text
          - json: Machine-readable JSON

          [default: text]

  -h, --help
          Print help (see a summary with '-h')
```

Lists every rule of the catalog with its ID, version, kind, category, severity,
confidence, prerequisites, outcome requirements, benign explanations, limitations and
next steps
(`docs/DETECTION_ENGINE.md#rule-catalog`). JSON output is `runfoil-rules/1`.

### doctor

```text
Report platform and live-capture readiness (never changes host settings)

Usage: runfoil doctor [OPTIONS]

Options:
      --format <FORMAT>
          Output format (json is runfoil-doctor/1)

          Possible values:
          - text: Human-readable text
          - json: Machine-readable JSON

          [default: text]

      --strace <PATH>
          Tracer to probe: a path, or a name searched in the absolute PATH entries [default: strace]

  -h, --help
          Print help (see a summary with '-h')

Doctor only reads host state (tracer version, Yama ptrace_scope, seccomp status) and never changes it. It exits 0 even when live capture is unsupported; the status is in its output.
```

Reports whether this host can run live captures and why not. It always exits 0 (except
for usage errors), because "capture is unavailable" is an answer, not a failure. Doctor
reads the tracer version, `--kill-on-exit` support, Yama `ptrace_scope` and the seccomp
mode; it never changes any setting and records `host_settings_changed: false`.

JSON output is `runfoil-doctor/1`, defined by the CLI:

| Field | Meaning |
| --- | --- |
| `format`, `format_version` | `"runfoil-doctor"`, `1` |
| `tool`, `version` | `"runfoil"` and the tool version |
| `offline_analysis_supported` | Always `true`: import, verify and analysis work everywhere |
| `capture.status` | `ready`; `degraded` when capture can run but something limits it or may block it (no `--kill-on-exit`, Yama `ptrace_scope` 2, an active seccomp filter); `unavailable` when it cannot run (not Linux, no usable tracer, Yama `ptrace_scope` 3) |
| `capture.reasons` | Why the status is not `ready` |
| `probe` | `path`, `version`, `supports_kill_on_exit`, `usable`, `yama_ptrace_scope`, `seccomp_mode`, `os`, `arch`, `notes` |
| `host_settings_changed` | Always `false` |

### version

```text
Show the tool version and every format, profile and algorithm version

Usage: runfoil version [OPTIONS]

Options:
      --format <FORMAT>
          Output format (json is runfoil-version/1)

          Possible values:
          - text: Human-readable text
          - json: Machine-readable JSON

          [default: text]

  -h, --help
          Print help (see a summary with '-h')
```

Prints the tool version and the version of every format, profile and algorithm this
build reads and writes. `runfoil --version` prints only `runfoil <version>`. JSON output
is `runfoil-version/1`, defined by the CLI: `format`, `format_version`, `tool`
(`name`, `version`), `formats` (format name to version, sorted), `export_schema`,
`normalization_profile`, `redaction_profile`, `capture_id_profile` (the capture-ID
derivation profile, `runfoil-capture-id/1`), `fingerprint_algorithm`,
`manifest_digest_algorithm`, `manifest_digest_preimage` and `ruleset_version`. The text
output lists the same values, one per line.

### completions

```text
Print a shell completion script

Usage: runfoil completions <SHELL>

Arguments:
  <SHELL>
          Shell to generate the completion script for

          Possible values:
          - bash: GNU Bash
          - zsh:  Z shell
          - fish: fish

Options:
  -h, --help
          Print help (see a summary with '-h')
```

Prints a completion script for bash, zsh or fish on standard output. Install it where
the shell looks for completions, for example:

```sh
runfoil completions bash > ~/.local/share/bash-completion/completions/runfoil
runfoil completions zsh > ~/.zfunc/_runfoil        # with fpath+=(~/.zfunc) before compinit
runfoil completions fish > ~/.config/fish/completions/runfoil.fish
```

The script is generated from the same command definitions as `--help`, so it always
matches the installed binary.
