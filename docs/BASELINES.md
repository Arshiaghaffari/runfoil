# Comparing runs: normalization, diff, fingerprints and baselines

Runfoil compares runs by **normalized behavior**, not by raw events. Two runs of the same
program never have the same PIDs, file descriptors, timestamps or temporary file names, so a
raw comparison would report noise. This document defines exactly what is compared and
what is dropped. It also covers the bytes a fingerprint hashes, what a baseline contains,
and what a baseline does and does not prove.

| Identifier | What it names |
| --- | --- |
| `runfoil-norm/1` | Normalization profile: how a capture becomes a set of behaviors |
| `runfoil-diff/1` | Semantic diff of two captures (JSON format `runfoil-diff`, version 1) |
| `runfoil-fp/1` | Fingerprint algorithm: SHA-256 over canonical behavior lines |
| `runfoil-fingerprint/1` | Fingerprint document (JSON format `runfoil-fingerprint`, version 1) |
| `runfoil-baseline/1` | Baseline document (JSON format `runfoil-baseline`, version 1) |
| `runfoil-baseline-content/1` | Preimage of a baseline's `content_sha256` |
| `runfoil-baseline-comparison/1` | Machine output of `baseline compare` |
| `runfoil-baseline-inspection/1` | Machine output of `baseline inspect` |

JSON Schemas: `schemas/diff.v1.schema.json`, `schemas/fingerprint.v1.schema.json`,
`schemas/baseline.v1.schema.json`. Examples generated from synthetic traces are in
`schemas/examples/`. The rationale for the profile is in
`docs/adr/0003-normalization-profile.md`.

## 1. Behaviors

A **behavior** is one normalized operation identified by its matching key:

```text
(kind, actor, op, target)
```

Each key has one or more **variants**. A variant is an `(outcome, errno)` pair with a
`count` and supporting event references `events[]`. For example, opening a configuration
file can be `completed` in one run and `failed ENOENT` in another. That is the same key
with a different variant, which is reported as *modified*, not as one removal plus one
addition.

### 1.1 Kinds and operation classes

| kind | op classes | target |
| --- | --- | --- |
| `exec` | `exec` | normalized program path (`?` if unknown) |
| `process` | `spawn`, `exit`, `killed`, `ptrace` | child role; exit code (`0`, `78`, `?`); signal (`SIGKILL`, `SIGSEGV core_dumped`); ptrace request |
| `file` | `open_read`, `open_write_capable`, `create_new`, `create_or_truncate`, `write`, `truncate`, `delete`, `rename`, `link`, `mkdir`, `chmod`, `chown`, `chdir`, `probe` | normalized path; `chmod` appends ` mode=<octal>`; `rename`/`link` are `<from> -> <to>` |
| `library` | `load`, `probe` | normalized library path |
| `network` | `connect`, `send`, `bind`, `listen`, `accept` | `family:address[:port]` (`inet:127.0.0.1:7070`, `inet6:[::1]:53`, `unix:/run/x.sock`, `netlink:…`) |
| `signal` | `signal_received`, `signal_sent` | signal name |
| `credential` | `set_credentials` | system call name followed by its credential arguments |
| `memory` | `map_exec_writable`, `protect_exec_writable` | backing path or `<anonymous>` |

The derivation of operations from system calls is defined by `runfoil-runtime` (see that
crate's documentation for the syscall table). The path of a completed open is the one the
runtime layer records: the kernel-resolved path of the `-y` annotation on the returned
descriptor when the trace has one (symbolic links followed), otherwise the normalized path
argument. Classes that are **not** behaviors in
`runfoil-norm/1` are reads, receives, socket creation, socket option results and other
unclassified calls. A completed write of zero bytes is also not a behavior.

Of the file classes, `create_new`, `create_or_truncate`, `write`, `truncate`, `delete`,
`rename`, `link`, `mkdir`, `chmod` and `chown` are **modifications**. Baseline comparison
uses this set.

### 1.2 Actor

The actor is the **role** of the process at the time of the operation. A role is the
executable chain of the process, from the root of the observed ancestry, joined with `>`:

| Process | Role |
| --- | --- |
| The traced program `/usr/local/bin/app` | `/usr/local/bin/app` |
| A child it spawned that executed `/usr/bin/gzip` | `/usr/local/bin/app>/usr/bin/gzip` |
| The launcher that performed the very first `exec` | `` (empty string; shown as `(launcher)`) |

The actor of an `exec` is the image that **called** it, not the image it started. The root
`exec` therefore has the empty actor, and a child's `exec` of `/usr/bin/gzip` has the
parent's role as actor. Unknown images are `?`. Records the importer marked
`ambiguous_pid_reuse` (a record of a reused task ID printed while the clone that returned
that ID was in progress, so either the older process instance or the new child may have made
it) are attributed to neither: their actor is `?`, an ambiguous exec is not part of the role
of the instance the evidence lists it under (so neither its later operations, its spawn
target nor its exit role include that image), and the next instance of that PID has the
inherited image `?` (role `?` before its own first exec, `?>image` after it). Chains elided
by the runtime's chain bound contain `...` and are then used as one role for the whole
process lifetime. This includes the forms the runtime emits when its global 64 MiB chain
budget is exhausted, `["...", newest]` (role `...>newest`) and `["..."]` (role `...`).

PIDs and TIDs never appear in a key. Two processes with the same role are the same actor.

### 1.3 Outcome and errno

`outcome` is `attempted`, `completed`, `failed`, `pending` or `unknown`, copied from the
event.
`errno` is the symbolic error name (`ENOENT`) or absent.

## 2. Normalization profile `runfoil-norm/1`

| Aspect | Treatment | Configurable |
| --- | --- | --- |
| PIDs and TIDs | Replaced by roles (§1.2). `/proc/<digits>` → `/proc/<pid>`, `/proc/<x>/task/<digits>` → `<tid>`. `/proc/self` and `/proc/thread-self` are kept as written, so `/proc/self/environ` and `/proc/<own pid>/environ` are different targets, while `/proc/<own pid>/environ` and `/proc/1/environ` are the same target (`/proc/<pid>/environ`). | no |
| File descriptors | Resolved to paths or endpoints by the runtime layer; `/proc/<x>/fd/<n>`, `/proc/<x>/fdinfo/<n>`, `/dev/fd/<n>` → `<fd>` | no |
| Pseudo-terminals | `/dev/pts/<n>` → `/dev/pts/<pty>` | no |
| Timestamps, durations | Dropped | no |
| Addresses, pointers, buffer contents | Dropped (never part of a key) | no |
| Ordering and concurrency | Ignored: a behavior is a set member | no |
| Ephemeral local ports | Port 0 of `bind`/`listen`/`accept` is dropped | no |
| Netlink port IDs | `pid=<n>` (other than 0, the kernel) → `pid=<pid>` | no |
| Loader probes | A failed open of `*.so`/`*.so.N` followed by a successful load of the same file name in the same process is folded away. The load matches by the name it was opened under also when its `-y` annotation names the file a symbolic link resolved to (`libfoo.so.1` → `libfoo.so.1.4.2`) | no |
| Temporary paths | Random-looking tokens under `/tmp/`, `/var/tmp/`, `/dev/shm/`, `/run/user/<uid>/` → `<tmp>` | `keep_temp_paths` (default `false`) |
| Multiplicity | Ignored: an operation seen once or 50 times is the same behavior | `count_multiplicity` (default `false`) |
| Long fields | Actor and target are cut at 16 KiB on a character boundary and marked `<truncated>` | no |

### 2.1 Temporary paths

When `keep_temp_paths` is `false`, every component after a temporary root is split into
maximal runs of ASCII letters and digits. A run is replaced by `<tmp>` when it is
random-looking:

* it is all digits and has at least 3 of them (`12345`), or
* it has at least 6 characters and at least 3 transitions between the classes digit,
  lowercase and uppercase (`Qp7Zr2mW0b`, `a1b2c3`).

`/tmp/tmp.Qp7Zr2mW0b/out.log` becomes `/tmp/tmp.<tmp>/out.log`, and `/tmp/build-4242/x`
becomes `/tmp/build-<tmp>/x`. Ordinary words (`cache`, `python3`, `X11`) are kept. This is
a heuristic. Lowercase-only random names (`/tmp/qzxkfw`) are not detected, and a
CamelCase word with three case changes may be replaced. Use `keep_temp_paths` when exact
temporary paths matter.

### 2.2 Options are recorded

Every diff, fingerprint and baseline records `profile` and `options`. Outputs created
with different options are **not comparable**:

* the library refuses to compare fingerprints or baselines with different options
  (`options_mismatch`);
* it refuses a profile or algorithm this build does not implement when a fingerprint or
  baseline is read (`unknown_profile`, `unknown_algorithm`). The library function
  `compare_fingerprints` also refuses two fingerprints whose algorithms or profiles differ
  (`incompatible`); the CLI never reaches that case, because both sides then use this
  build's profile and algorithm.

### 2.3 Coverage

A normalized capture is **partial** when any of these notes applies. Notes are fixed
text and never contain input data.

| Code | Meaning |
| --- | --- |
| `capture_partial` | The capture stopped early |
| `capture_unknown` | The trace file's completeness cannot be established |
| `parse_partial` | Some trace lines could not be parsed |
| `runtime_truncated` | Runtime reconstruction hit a limit |
| `behavior_limit` | More `(key, outcome, errno)` combinations than `max_behaviors` |
| `no_behaviors` | Nothing was normalized (for example, an empty trace) |

What a partial capture does *not* show is not evidence of absence. Comparisons mark
such absences as `coverage_limited` instead of asserting them.

## 3. Diff `runfoil-diff/1`

`diff(left, right)` normalizes both captures with the same options and matches behaviors
by the key `["kind", "actor", "op", "target"]`. The diff records this key as
`matching_key`.

| Section | Contents |
| --- | --- |
| `added` | Keys only on the right |
| `removed` | Keys only on the left |
| `modified` | Keys on both sides whose variant sets differ. With `count_multiplicity`, a count difference also counts as a modification |
| `summary.unchanged` | Number of keys with identical variants |
| `exits` | Exit statuses per role on each side and whether they changed |

Each side's variants carry references `capture_id:eN`, for example
`cap-…:e17`. The references resolve to events in that side's evidence, and through
each event's `source.line` to the raw trace line. Event IDs are never compared across
captures. The capture ID only qualifies the reference.

A qualified reference must name one event. The capture ID is derived from the input bytes,
the parse limits and the redaction policy, so two documents with the same capture ID number
the same events identically. The checked entry point `diff_checked` (and `diff_normalized`)
still verifies this: when both inputs carry the same capture ID but their event sequences
differ (crafted or corrupted evidence), the diff is refused with `capture_id_collision`
instead of emitting references that would name different events on the two sides. The same
capture on both sides (identical events) is accepted. `diff_normalized` sees no events, so
it accepts two inputs with one capture ID only when the two normalized captures are
identical. The plain `diff` function performs no such check. `runfoil diff` uses the
checked entry point, so a capture ID collision gives `error[capture_id_collision]`, exit 3,
with nothing on standard output.

`coverage_limited` is set:

* for a **removed** key when either side is partial;
* for an **added** key when the left side is partial;
* for a **modified** key when a variant is missing from, or has a lower count on, a
  partial side.

`explanation` then says why.

## 4. Fingerprint `runfoil-fp/1`

A fingerprint is `SHA-256(preimage)`, lowercase hex. The preimage is fully specified.

1. For every behavior and every variant, build one line from six fields, in this order:

   ```text
   kind \t actor \t op \t target \t outcome \t errno \n
   ```

   With `count_multiplicity`, a seventh field, the decimal count, comes before the
   newline:

   ```text
   kind \t actor \t op \t target \t outcome \t errno \t count \n
   ```

2. Fields are UTF-8. Inside a field, `\` is written as `\\`, a tab as `\t` and a newline
   as `\n` (a backslash followed by the letter). Nothing else is escaped. An absent errno
   and the launcher actor are empty strings.
3. Remove duplicate lines, sort them by bytewise comparison of the complete line
   (including its newline), and concatenate them. No behaviors gives the empty preimage,
   whose SHA-256 is `e3b0c442…b855`.

Example: a run that executes `/usr/bin/t`, fails to open `/etc/t.conf` and exits with 1
has this exact preimage:

```text
exec		exec	/usr/bin/t	completed	
file	/usr/bin/t	open_read	/etc/t.conf	failed	ENOENT
process	/usr/bin/t	exit	1	completed	
```

The separators are tabs, and the first and third lines end with an empty errno field.
This is a single tab before the newline.

The fingerprint document also records `algorithm`, `profile`, `options`, `capture_id`,
`behavior_count`, `partial`, `completeness` and `notes`. An empty or partial capture still
gets a fingerprint, with `partial: true` and a note. Treat a partial fingerprint as a
fingerprint of what was observed, not of the run.

Properties:

* Equivalent runs that differ only in PIDs, descriptors, timestamps, ordering, loader
  search order or temporary names (when not kept) have equal fingerprints.
* A different outcome of any operation (for example, `completed` versus `failed ENOENT`)
  changes the fingerprint.
* Without `count_multiplicity`, repeating an operation does not change the fingerprint.
  With it, a repeat does.
* A fingerprint is a **digest, not a signature**. It says that two observed behavior sets
  are equal under this profile. It says nothing about who produced either run.

Reading a fingerprint document (`parse_fingerprint`, used by `fingerprint --compare` for a
saved fingerprint) accepts at most 1 MiB (1,048,576 bytes). One streaming pass checks the
JSON syntax, `format`, `format_version`, `algorithm` and `profile` without building the
document. Only then is it deserialized, with unknown and duplicate fields refused as
`schema_violation`. As for baselines (§5.2), an error names the kind of problem and its line
and column and never quotes a value or key from the file.

## 5. Baselines `runfoil-baseline/1`

A baseline is an explicit, reviewable record of the behavior of one or more runs that the
operator chose. It is never created or updated implicitly.

### 5.1 Creating

`baseline create` takes one or more evidence files. Each input must have a **verified**
manifest. Unverified, invalid or duplicate inputs are refused: the same evidence bytes, or
the same capture (same capture ID and identical events) given twice, is a
`duplicate_source`. Two inputs that carry the same capture ID but record different events
are refused as `capture_id_collision`. Every input is normalized with the chosen options,
and the behaviors are merged into `(key, outcome, errno)` entries. A baseline whose
serialized form would be larger than 64 MiB, the most `baseline inspect` and
`baseline compare` read, is refused with `limit_exceeded` before anything is written.

### 5.2 Contents

| Field | Contents |
| --- | --- |
| `format`, `format_version` | `runfoil-baseline`, `1` |
| `name` | Operator-chosen label (at most 128 bytes, no control characters) |
| `created_at` | RFC 3339 time, or `null` for reproducible output |
| `producer` | Tool name and version |
| `profile`, `options` | Normalization profile and options; comparisons must use the same |
| `sources[]` | Per input, sorted by capture ID with no capture ID repeated: `capture_id`, `evidence_sha256` (exact evidence file bytes), `input_sha256` and `input_bytes` (raw trace), `event_count`, `manifest` (`verified`), `completeness`, `partial`, `behavior_count`, `events_sha256` (digest of the source's event sequence, below; absent in baselines written before it was introduced) |
| `behaviors[]` | Sorted unique entries `kind, actor, op, target, outcome, errno`, plus `seen_in` (number of sources that showed the entry) and, with counting, `count_min`/`count_max` |
| `dependencies`, `destinations`, `executions`, `exits` | Summaries derived from `behaviors` (library loads; connect/send endpoints; programs per actor; exit statuses per role) |
| `coverage_limitations[]` | Coverage codes per partial source |
| `content_preimage`, `content_sha256` | `runfoil-baseline-content/1` and its digest |
| `trust` | Fixed statement: `integrity`, `operator_trust: "not_established"`, `statement` |

Baselines are not redacted. They contain paths, endpoints and argv of the source runs.
Share them under the same rules as the evidence they were built from.

Baseline files, like every JSON document the compare library writes (diff, fingerprint,
baseline, inspection and comparison), are pretty-printed with two-space indentation and one
trailing newline, and **hardened**: every character that could act on a terminal or hide
text (C0 and C1 controls other than the structural line feed, DEL, line and paragraph
separators, and Unicode format characters such as bidirectional overrides, zero-width
characters, the byte order mark and tag characters) is written as a `\uXXXX` escape (a
surrogate pair outside the Basic Multilingual Plane). A JSON parser decodes the file to
exactly the same values, so hardening changes neither `content_sha256` (computed from the
values, §5.3) nor any fingerprint.

Reading a baseline is bounded before anything is built. One streaming pass checks the JSON
syntax, `format`, `format_version` and `profile`, and counts the entries of `sources` and
`behaviors` and the array elements anywhere in the document. More than 256 sources, more
than `max_behaviors` (200,000) behavior entries, or more than `4 × max_behaviors + 128 ×
(sources limit + 1)` array elements in total is refused as `limit_exceeded`. Every list in a
baseline is per source or derived from the behavior entries, so a baseline written by
Runfoil stays far below that budget. Only then is the document deserialized, with unknown
and duplicate fields refused as `schema_violation`. A schema violation names the kind of
error (for example "a value of the wrong JSON type") and its line and column. It never
quotes a value or key from the file.

### 5.3 Content digest `runfoil-baseline-content/1`

`content_sha256` is the SHA-256 of one line per `behaviors[]` entry:

```text
kind \t actor \t op \t target \t outcome \t errno \t seen_in \n
kind \t actor \t op \t target \t outcome \t errno \t seen_in \t count_min \t count_max \n   (with counting)
```

The lines are escaped like fingerprint fields, sorted bytewise and concatenated. The
digest covers the behavior list, which is what comparisons use. It does not cover
`name`, `created_at`, `producer` or `sources`. The sources include `events_sha256`,
`input_sha256`, `input_bytes` and `event_count`, which the capture ID collision check
(§5.4) relies on. Someone who can edit the file can change them without failing the
digest. Such an edit can make a comparison refuse a source's genuine evidence (change a
recorded value). It can make the check skip a run that reuses a source's capture ID
(rename the source's `capture_id`). Or it can weaken the check to input digest, input size
and event count (remove `events_sha256`, which baselines written before the field existed
legitimately lack). `baseline inspect` still reports the content as verified and labels
the source list `not covered by the content digest`. The collision check guards against
crafted or mistaken observed runs, not against edits to the baseline; protect the
baseline file itself (§6).
`profile` and `options` are checked separately before any use. The digest is computed from
the decoded field values, not from the JSON text, so the JSON escaping of the file
(hardening included) does not affect it.

`baseline inspect` and every comparison **recompute** the digest and check that the
derived sections, ordering, `seen_in` and count ranges are consistent with the behavior
list. A baseline whose content was edited without recomputing the digest is rejected
(`content_mismatch`). Other inconsistent baselines are rejected as `inconsistent_content`.
A rejected baseline is never used.

### 5.4 Comparing

`baseline compare` normalizes the observed run with the baseline's options and reports
deviations in this order:

| Category | Reported when |
| --- | --- |
| `new_execution` | An `exec` key is absent from the baseline |
| `new_destination` | A network `connect`/`send` key is absent from the baseline |
| `new_dependency` | A library `load` key is absent from the baseline |
| `new_modification` | A file modification key (§1.1) is absent from the baseline |
| `new_behavior` | Any other key is absent from the baseline |
| `outcome_changed` | A known key has an `(outcome, errno)` the baseline never recorded |
| `count_changed` | With `count_multiplicity`: a count is outside `[count_min, count_max]` |
| `missing_behavior` | A baseline key was not observed |

`coverage_limited` is set, with a fixed `explanation`, when missing coverage could explain
the deviation:

* `missing_behavior`: when the observed run is partial.
* `new_*`: when the baseline has coverage limitations, because the behavior may have
  happened in a source outside its recorded coverage.
* `outcome_changed` and `count_changed` (a key the baseline knows), mirroring the rule for
  modified keys in a diff (§3):
  * when the observed run is partial and an `(outcome, errno)` the baseline recorded for
    the key is missing from the observed run, or, with `count_multiplicity`, was observed
    fewer times than the baseline's `count_min`; for example a write the baseline saw
    `completed` that the observed run only `attempted` before its input was cut off;
  * when the baseline has coverage limitations and the observed run shows an
    `(outcome, errno)` the baseline never recorded for the key, or, with
    `count_multiplicity`, more times than its `count_max`.

  When both apply, the explanation says that both sides are partial.

`exits` lists the exit statuses per role in the baseline and in the observed run, plus
statuses the baseline never recorded.

A comparison is refused with a typed error when the baseline's format version is
unsupported (`unsupported_version`), its profile is unknown (`unknown_profile`), its
options differ from the requested ones (`options_mismatch`) or its content does not verify
(`content_mismatch`, `inconsistent_content`). It is also refused as `capture_id_collision`
when the observed run carries the capture ID of a baseline source but its events, input
digest, input size or event count differ from what the baseline recorded for that source:
one capture ID would then stand for two different event sequences. Comparing a source's own
evidence with the baseline is accepted.

A baseline stores no events. Each source records `events_sha256` instead: the SHA-256 of
the preimage name `runfoil-baseline-events/1`, a line feed, and the compact JSON
serialization of the evidence document's `events` array. It is computed only when a source
carries the observed capture ID. A source in a baseline written before this field existed
is checked by input digest, input size and event count only, so a document edited to keep
those while changing events is not detected against it. `compare_normalized` sees neither
events nor an input digest, so it checks the event count only. The field is not part of
`content_sha256` (§5.3), which covers the behavior list only, so removing it from a
baseline lowers the check for that source to input digest, input size and event count
without failing `inspect`.

Command exit codes follow the table in `docs/engineering/CONTRACTS.md`: 0 means no
deviations and 1 means deviations were found. Errors use the error codes listed there.

### 5.5 Updates are explicit

There is no update, merge or "accept these deviations" operation. A comparison never
changes the baseline. To change what is expected, create a **new** baseline from a new,
explicit set of evidence files, review it with `baseline inspect`, and then replace the
old file yourself. Keep both under version control, so the replacement can be reviewed as
a diff.

## 6. Integrity is not trust

`content_sha256` is an **unkeyed** digest. It detects corruption and careless edits.
Anyone who can write the baseline file can also recompute the digest. A baseline that
passes `inspect` is therefore *consistent*. It is not necessarily *authentic* or *good*.
Runfoil records `operator_trust: "not_established"` in every baseline and never claims
otherwise.

Risks to handle in review:

* **Poisoning.** A baseline built from a compromised, misconfigured or unusual run treats
  that run's behavior as expected. A later run that does the same thing shows no
  deviation. Build baselines from runs you have reason to believe in, and review the
  `executions`, `destinations`, `dependencies` and modifications before relying on them.
* **Replacement.** An attacker who can write the baseline file can replace it with a
  permissive one and a matching digest. Store baselines where changes are reviewed (for
  example, a repository with required review). Compare the `content_sha256` you expect
  with the one `inspect` reports.
* **Partial sources.** A baseline built from partial captures has gaps.
  `coverage_limitations` lists them. New behaviors reported against such a baseline are
  `coverage_limited`.
* **Over-broad sources.** Each additional source widens the set of accepted outcomes.
  `seen_in` shows how many sources supported each entry. Entries seen in only one of many
  sources deserve attention.
* **Normalization blind spots.** Anything the profile drops cannot cause a deviation.
  This includes argument values other than exec argv, reads and data contents, and
  ordering. Temporary names are also dropped unless `keep_temp_paths` is set. A baseline is
  one signal, not an allow-list enforcement mechanism.

Origin authentication (signatures over the baseline file) is not part of version 1.
