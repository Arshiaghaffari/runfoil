# Evidence model

This document describes the persisted evidence document (`runfoil-evidence`, format
version 1) that `runfoil import strace` and `runfoil capture` write, and how the strace
importer fills it. The Rust definitions live in `crates/runfoil-core/src/model.rs`; the
importer is `crates/runfoil-strace`. The JSON Schema is `schemas/evidence.v1.schema.json`.

The evidence document holds **observations** (events) parsed from a trace, the
capture-scoped **process identities** the parser assigned, and the **accounting** that
tells a consumer how much of the input was understood. Analysis results (graphs, findings,
diffs, fingerprints) are derived from it and are never stored inside it.

## Reading conventions

* **Absent means "not provided by the source".** An optional field that is `null` means
  the trace did not record that value. It never means zero, success, "none" or "false".
  For example `duration_us: null` means the trace had no `-T` duration for that line,
  and `executable: null` means no successful exec was observed, so the program image is
  unknown.
* **Untrusted text.** Every string that originates from the trace (paths, arguments,
  annotations, signal names, unknown syscall names) is untrusted data. Consumers render it
  only through the `runfoil_core::text` helpers.
* **Redacted before storage.** Every event passes through the redactor (profile
  `runfoil-redact/1`) before it is stored, so the document, and therefore the manifest
  digest, covers redacted values only. The raw input is never persisted. Payload buffers
  are found by argument position, which a resumed fragment stored on its own does not
  have: an `orphan_resume` event (including the resumed half of a mismatched resume) of a
  payload syscall therefore has every string-like value replaced (see
  [Arguments](#arguments)).
* **Deterministic.** Identical input bytes and options produce byte-identical documents
  (`created_at` is `null` unless the caller supplies it). All lists have a defined order.
* **Capture-scoped identifiers.** `e<seq>` and `p<N>` are only meaningful inside the
  capture named by `capture_id`. Identical PIDs in two captures are unrelated.

## Document envelope

| Field | Type | Meaning |
| --- | --- | --- |
| `format` | string | Always `runfoil-evidence`. |
| `format_version` | integer | Always `1` for documents written by this build. |
| `capture` | object | Capture metadata (below). |
| `accounting` | object | Input and parser accounting (below). |
| `limits` | object | Parse limits in force while the document was produced. |
| `warnings` | array | Bounded parser warnings; `accounting.warnings_total` counts all of them. |
| `processes` | array | Capture-scoped process instances, in order of first appearance. |
| `events` | array | Observations in source order (`seq` ascending). |

## `capture`

| Field | Type | Meaning and availability |
| --- | --- | --- |
| `capture_id` | string | `cap-` followed by the first 16 lowercase hex digits of the SHA-256 of a fixed text preimage (profile `runfoil-capture-id/1`) that binds `source.sha256`, every field of `limits` and the redaction policy (`redaction.profile`, `payloads`, `env_values`, `home_paths`; not `redacted_values`). The preimage is one `key=value` line per item, each ending in `\n`: `runfoil-capture-id/1`, `source_sha256=<hex>`, every `limits` field in declaration order, `redaction_profile=<profile>`, `payloads=<bool>`, `env_values=<bool>`, `home_paths=<bool>` (`runfoil_core::ids::derive_capture_id`). The same consumed bytes imported with the same limits and redaction policy get the same ID, so equal IDs have identical `e<seq>` numbering; other limits or another policy give another ID. `runfoil verify` recomputes it. ADR 0001 (amendment `runfoil-capture-id/1`) gives the rationale. Never a cross-capture behavioral identity. |
| `source.kind` | `strace_import` \| `live_capture` | Import of an existing strace text file, or a live capture. |
| `source.name` | string or null | Base name of the imported file after redaction and sanitizing (control characters made visible, at most 255 bytes). Directory components are never stored. `null` when the caller supplied no name. |
| `source.sha256` | string | SHA-256 (lowercase hex) of the bytes the parser consumed. For a truncated read this is the digest of the consumed prefix. For a live capture it is the digest of the tracer spool file. |
| `source.bytes` | integer | Number of bytes the digest covers (equals `accounting.bytes_read`). |
| `created_at` | string or null | RFC 3339 UTC creation time, or `null` when suppressed for reproducible output (the importer's default). |
| `producer.name` / `producer.version` | string | `runfoil` and the crate version. |
| `timestamp_format` | enum | Timestamp syntax detected across the lines that produced events: `none`, `time_of_day` (`-t`), `time_of_day_fraction` (`-tt`), `epoch` (`-ttt`), `relative` (`-r`), or `mixed` (more than one syntax, or timestamps on only some lines). Tracer messages, blank, malformed and dropped lines are not considered. |
| `redaction.profile` | string | `runfoil-redact/1`. |
| `redaction.payloads` | bool | I/O payload buffers were replaced by their length. |
| `redaction.env_values` | bool | Environment variable values in `execve` envp arrays were dropped (names kept). |
| `redaction.home_paths` | bool | Home-directory user names in paths were replaced. |
| `redaction.redacted_values` | integer | Number of individual values replaced, including the source name and live-capture argv. |
| `completeness.capture` | `complete` \| `partial` \| `unknown` | Whether the trace appears to cover the observed processes' lifetimes (see [Completeness](#completeness)). |
| `completeness.parse` | `complete` \| `partial` | Whether every consumed line was understood. |
| `completeness.reasons` | array of strings | Machine-readable reason codes, sorted and unique. |
| `live` | object or null | Present only for live captures (set by `runfoil capture`); `null` for imports. Its fields are documented in `docs/CLI_REFERENCE.md#capture`; `argv` is redacted again by the importer (idempotent). |

## `accounting`

Units are part of every field name: lines, bytes or events.

| Field | Meaning |
| --- | --- |
| `input_bytes` | Size of the input in bytes when known before reading (file size). `null` when unknown (for example a pipe). |
| `bytes_read` | Bytes consumed by the parser. Equal to `capture.source.bytes`. Never more than `limits.max_input_bytes`. |
| `input_lines` | Lines consumed. A final line without a newline counts; an empty input has zero lines. |
| `blank_lines` | Empty or whitespace-only lines. |
| `lines_parsed` | Lines that contributed to an event (complete or partial). Both lines of an unfinished/resumed pair count. |
| `tracer_message_lines` | Lines recognized as tracer messages (no event). |
| `lines_malformed` | Lines that matched no record grammar (no event). |
| `lines_dropped` | Lines skipped because of limits: lines longer than `max_line_bytes`, an incomplete final line cut by `max_input_bytes` or a read error, the line that hit `max_events` or `max_evidence_bytes`, and lines whose task could not be tracked because of `max_processes`. |
| `events_total` | Events stored in `events`. |
| `events_complete` | Stored events with `parse: complete`. |
| `events_partial` | Stored events with `parse: partial`. |
| `events_unknown_syscall` | Stored events with `parse: unknown_syscall`. |
| `events_dropped` | Events not stored because a limit was reached (`max_events`, `max_evidence_bytes`, `max_processes`). Unit: events. A resumed line refused by `max_evidence_bytes` drops no event: its call was already stored as open and is finalized as `attempted`. |
| `resumed_pairs` | Unfinished/resumed line pairs merged into one event. |
| `warnings_total` | All warnings raised, including those not retained. |
| `warnings_retained` | Warnings retained in `warnings` (at most `max_warnings`). |
| `truncated` | `true` when processing stopped before the end of the input, exactly when `stop_reason` is not `eof`; the capture is then `partial` and `completeness.reasons` names the stop reason's code (`runfoil verify` checks this). |
| `stop_reason` | `eof`, `limit_max_input_bytes`, `limit_max_events`, `limit_max_evidence_bytes` or `read_error`. `runfoil verify` checks that a limit stop agrees with the limits and accounting: `limit_max_events` with `events_total` = `limits.max_events`, `events_dropped` ≥ 1 and `lines_dropped` ≥ 1; `limit_max_input_bytes` with `bytes_read` = `limits.max_input_bytes`; `limit_max_evidence_bytes` with `lines_dropped` ≥ 1. |

### Accounting identities

Every consumed line is exactly one of blank, parsed, tracer message, malformed or
dropped, so the following always hold (`runfoil verify` checks them):

```
input_lines   == blank_lines + lines_parsed + tracer_message_lines + lines_malformed + lines_dropped
events_total  == len(events) == events_complete + events_partial + events_unknown_syscall
warnings_retained == len(warnings) <= warnings_total
```

An event whose syscall is unknown **and** whose record is partial is counted once, as
partial (it carries the note `unknown_syscall`).

## Line-to-event relationship

| Input line | Events | Accounting |
| --- | --- | --- |
| Complete syscall line `name(args) = ret …` | exactly 1 event, 1 source span | parsed |
| Unfinished line `name(args <unfinished ...>` followed by `<... name resumed>args) = ret` | 1 event for the pair, 2 source spans (unfinished line first); the event ID and `seq` are reserved at the unfinished line | both lines parsed, `resumed_pairs += 1` |
| Unfinished line never resumed | 1 partial event (`attempted`), 1 span | parsed |
| Resumed line without a matching unfinished call | 1 partial event (`orphan_resume`), 1 span | parsed |
| Truncated syscall line (no closing parenthesis, no or malformed return) | 1 partial event | parsed |
| Signal line `--- SIGX {…} ---` | 1 event of kind `signal` | parsed |
| `+++ exited with N +++` / `+++ killed by SIGX +++` | 1 event of kind `exit` / `killed` | parsed |
| Tracer message (`strace: …`, `Process N attached/detached`, `[ Process PID=… ]`, `+++ superseded by execve in pid N +++`) | none (`superseded by execve` also updates open calls and process identity, see [Process identity rules](#process-identity-rules)) | tracer message |
| Blank line | none | blank |
| Unrecognized line | none | malformed |
| Line over `max_line_bytes`, incomplete final line, line at the `max_events` or `max_evidence_bytes` stop, line of an untrackable task | none | dropped |

Because a pair occupies the slot of its unfinished line, `seq` follows the order in
which records *started*. Source order resolves display ties only; it is not a causal order
across tasks, and wall-clock order requires timestamps.

## `events[]`

| Field | Type | Meaning and availability |
| --- | --- | --- |
| `id` | string | `e<seq>`. |
| `seq` | integer | 1-based position in source order (by first line). |
| `source` | array | One span for a single line, two for an unfinished/resumed pair. Each span has `line` (1-based), `byte_start` (offset of the line's first byte) and `byte_end` (one past the last byte, excluding the `\n` or `\r\n` terminator). |
| `task` | integer | Task ID from the line prefix (`1234  ` or `[pid 1234] `). `0` when the line has no prefix, meaning "the single unnamed traced task". For a pair, the task of the unfinished line: an exec that a thread started and that resumed on the leader's ID after `superseded by execve` keeps the thread's ID. |
| `process` | string | Process instance (`p<N>`) the task belonged to at this point. |
| `timestamp` | object or null | `raw` (exact text: digits, `:` and `.` only), `kind` (`time_of_day`, `time_of_day_fraction`, `epoch`, `relative`) and `micros` (since midnight, since the epoch, or since the previous line; `null` if it does not fit). For a pair, the timestamp of the unfinished (entry) line. A value of `s.ffffff` is `epoch` when `s >= 100000000`, otherwise `relative`. `null` when the line had no timestamp. |
| `kind` | enum | `syscall`, `signal`, `exit` or `killed`. |
| `family` | enum | `process`, `file`, `descriptor`, `network`, `memory`, `permission`, `signal`, `ipc`, `time`, `other`. Syscalls are classified by a fixed table of common x86_64 and aarch64 names; data-transfer calls on descriptors (`read`, `write`, …) are `file`; unknown syscalls are `other`. Signals are `signal`; exits and kills are `process`. |
| `name` | string | Syscall name (including `syscall_0x…` placeholders), signal name for `signal`, `exit` or `killed`. |
| `args` | array | Structured arguments (see [Arguments](#arguments)), redacted. For `signal`, the signal information structure when printed (otherwise empty); for `exit`, `[int code]`; for `killed`, `[sym signal]`. For a pair, the arguments of both lines concatenated. |
| `ret` | object or null | Return value (below). `null` when no return was recorded: signals, exits, unfinished calls, truncated records. |
| `outcome` | enum | Observation outcome (see [Outcome semantics](#outcome-semantics)). |
| `duration_us` | integer or null | Syscall duration from strace `-T` (`<0.000123>`) in microseconds. `null` when not recorded. For a pair, the duration printed on the resumed line. |
| `parse` | enum | `complete`, `partial` (part of the record is missing) or `unknown_syscall` (structurally a syscall line, name unknown to the parser; kept in bounded form). |
| `confidence` | enum | `verified` for complete and unknown-syscall records (every field is directly recorded); `unknown` for partial records. |
| `redacted` | bool | `true` when at least one value in this event was redacted. |
| `notes` | array of strings | Machine-readable notes, sorted and unique (below). `verify` rejects a code not listed in [Event notes](#event-notes). |

### `ret`

| Field | Meaning |
| --- | --- |
| `raw` | Return token as printed, without any `-y` annotation: `-1`, `0`, `0x7f…`, `?`. Bounded to 64 bytes. |
| `value` | Numeric value when the token is a decimal or hex integer that fits in a signed 64-bit integer; `null` for `?`, for hex values above `i64::MAX` and for unrecognized tokens. |
| `errno` | Symbolic errno name (`ENOENT`, `ERESTARTSYS`) when the call reported an error; `null` otherwise. Only read after a negative or `?` return. |
| `errno_text` | Errno description printed by the tracer, bounded to 256 bytes and redacted; `null` when absent. |
| `fd_path` | Path or socket annotation of a returned descriptor (strace `-y`: `= 3</etc/hosts>` gives `/etc/hosts`), redacted. `null` without `-y` or when the return is not a descriptor. |
| `annotation` | Any other trailing text, usually parenthesized (`(flags O_RDWR)`, `(Timeout)`, `(in [3], left {…})`), kept as printed, bounded to 1024 bytes and redacted; `null` when absent. |

### Event notes

These 18 codes are the complete list (`runfoil_evidence::EVENT_NOTE_CODES`). An event lists
each at most once, in sorted order, and `runfoil verify` rejects any other code
(`schema_violation`).

| Note | Meaning |
| --- | --- |
| `unfinished_at_eof` | Unfinished call still open at the end of the consumed input (outcome `attempted`, partial). |
| `unfinished_at_exit` | Unfinished call still open when its task exited or was killed. |
| `unfinished_superseded` | The same task started a new record while the call was still open, or another thread of its thread group exec'd (`superseded by execve`) while it was open. |
| `pending_limit` | Finalized early because `max_pending_calls` was exceeded. |
| `mismatched_resume` | The task's next resume named a different syscall; this call was finalized as `attempted`. |
| `orphan_resume` | Resumed line without a matching unfinished call; the event has only the resumed part. |
| `interrupted` | `ERESTART*` return: the call was interrupted and will be restarted. |
| `restarted` | The call restarts one interrupted on the same task (same name, or `restart_syscall`). |
| `no_return` | `exit`/`exit_group` printed `= ?`: the call does not return. |
| `truncated_record` | The line ended before the argument list was closed. |
| `missing_return` | No `= value` section was recorded. |
| `malformed_return` | The `= value` section was not in a recognized form. |
| `unknown_syscall` | A partial record of a syscall unknown to the parser. |
| `args_truncated` | Elements, nested content or long expressions were dropped by a limit. |
| `string_truncated` | A decoded string was cut at `max_string_bytes`. |
| `stopped` | `--- stopped by SIGX ---`: a stop notification, not a delivery. |
| `core_dumped` | `+++ killed by SIGX (core dumped) +++`. |
| `ambiguous_pid_reuse` | The record's task ID was printed after a clone-family call started and before that call returned the same ID, while an older instance with that ID was still tracked: the record may belong to the older instance (where it is attributed) or to the new child. The event is `partial` with confidence `unknown`; its outcome is kept. |

## Arguments

Arguments are stored as tagged objects (`{"t": "<variant>", …}`). The strace importer maps
argument text as follows.

| Variant | Fields | Produced from |
| --- | --- | --- |
| `int` | `v` (i64) | Decimal integer (`3`, `-1`). |
| `num` | `v` (text) | Integer that does not fit in i64, or a zero-prefixed octal literal (`0644`). |
| `hex` | `v` (text with `0x`) | Hexadecimal literal (addresses, masks). |
| `str` | `v`, `truncated` | Quoted string whose decoded bytes are valid UTF-8. Escapes `\n \t \r \v \f \a \b \\ \" \' \xHH \NNN` are decoded. `truncated` is `true` when the tracer printed `"…"...` or the decoded value was cut at `max_string_bytes`. |
| `bytes` | `hex`, `truncated` | Quoted string whose decoded bytes are not valid UTF-8, as lowercase hex. |
| `flags` | `v` (list) | `|`-separated identifiers and numbers (`O_RDONLY|O_CLOEXEC`), in recorded order. |
| `sym` | `v` | Bare symbolic constant (`AT_FDCWD`, `NULL`, `SIGCHLD`). |
| `fd` | `v`, `path` | Descriptor with a `-y` annotation (`3</etc/hosts>`); `path` is redacted. |
| `array` | `v`, `truncated` | `[…]`. `truncated` when the tracer elided elements (`...`) or a limit dropped some. |
| `struct` | `v` (fields), `truncated` | `{…}`. Each field has `k` (name, or `null` for a positional member) and `v`. |
| `call` | `name`, `args` | Function-like form (`htons(80)`, `inet_pton(AF_INET6, "::1", …)`, `makedev(0x1, 0x3)`). |
| `in_out` | `before`, `after` | Value changed by the call (`[16 => 28]`). |
| `omitted` | `note` | Elided content: `...` (note `null`), a comment such as `/* 23 vars */` (note `23 vars`), content beyond the nesting limit (note `nesting_limit`) or an unmodeled expression longer than `max_string_bytes` (note `expr_too_long`). |
| `expr` | `v` | Text the parser does not model (for example `8192*1024` or `~[RTMIN RT_1]`), bounded and redacted. |
| `redacted` | `reason`, `len` | Value removed by redaction: `payload`, `secret_pattern`, `secret_field`, `env_value` or `argv_secret`; `len` is the removed length in bytes when known. For an `orphan_resume` event of a payload syscall (exactly the names of `runfoil_core::redact::is_payload_syscall`: `read`, `pread`, `pread64`, `readv`, `preadv`, `preadv2`, `recv`, `recvfrom`, `recvmsg`, `recvmmsg`, `write`, `pwrite`, `pwrite64`, `writev`, `pwritev`, `pwritev2`, `send`, `sendto`, `sendmsg`, `sendmmsg`, `vmsplice`, `process_vm_readv`, `process_vm_writev`, `msgsnd`, `msgrcv`, `mq_timedsend`, `mq_timedreceive`, `add_key`, `keyctl`, `request_key`, `getrandom`, `setxattr`, `lsetxattr`, `fsetxattr`, `getxattr`, `lgetxattr`, `fgetxattr`, `setxattrat`, `getxattrat`), every `str`, `bytes` and `expr` value, at the top level and inside arrays, structures and `in_out` pairs, becomes `redacted` with reason `payload` (`len` is `null` for an `expr`). Descriptors, numbers, symbols, flags and `call` forms are kept. |

Additional rules:

* A `name=value` element at the top level of an argument list or inside an array keeps only
  the value. Inside a structure the name becomes the field name.
* A value followed by a comment keeps the value (`7 /* x */` is `int 7`). An address
  followed by a comment that counts elided items (`0x7ffd… /* 12 vars */`) becomes `omitted`
  with that note, because the pointed-to content was not printed.
* For an unfinished/resumed pair, the arguments printed on the resumed line are appended to
  those of the unfinished line (subject to `max_elements`).
* A `-y` annotation is recognized after a decimal descriptor (`3</etc/hosts>`). It nests at
  most 8 levels of `<…>` and 8 levels of `[…]`, and its square brackets must balance. A
  candidate that breaks these rules is not an annotation: its `<` is an ordinary byte. This
  keeps every argument scan linear in the line length. A descriptor in the return value is
  matched once per line, so an unmatched `]` in its path is accepted there.
* Argument parsing never fails. Text that cannot be structured becomes `expr` or
  `omitted`, and the event notes `args_truncated` / `string_truncated` record any loss
  caused by limits. Such losses do not make the event partial.

## Outcome semantics

`outcome` states what the record shows about the call's result. It is an observation, not
an inference about intent or eventual success.

| Record | `outcome` | Notes added |
| --- | --- | --- |
| Return with errno `ERESTARTSYS`, `ERESTARTNOINTR`, `ERESTARTNOHAND`, `ERESTART_RESTARTBLOCK` (any `ERESTART*`) | `attempted` | `interrupted` |
| `connect` returning `EINPROGRESS`, `EALREADY` or `EAGAIN` | `pending` | |
| Any other errno | `failed` | |
| `= ?` from `exit` or `exit_group` | `attempted` | `no_return` |
| `= ?` from any other call | `unknown` | |
| Integer return `>= 0` (including hex values above `i64::MAX`) | `completed` | |
| Negative return without errno | `unknown` | |
| Unfinished call finalized without a resume (EOF, exit, superseded, pending limit, mismatched resume) | `attempted` | the finalization note |
| Record without a return (truncated line, missing or malformed return) | `unknown` | `truncated_record`, `missing_return` or `malformed_return` |
| Signal, exit and killed records | `completed` | |

Consequences for consumers:

* `failed` always has `ret.errno` set.
* `pending` needs later evidence (for example `getsockopt(SO_ERROR)` or a successful write)
  before the final result is known.
* `attempted` means the entry was observed. It does not mean the call failed.
* A call that follows an interrupted call of the same name on the same task, or any
  `restart_syscall`, carries the note `restarted`.

## `processes[]`

A process record is a **capture-scoped process instance**: one thread group during one
lifetime of its PID inside this capture.

| Field | Meaning and availability |
| --- | --- |
| `id` | `p<N>`, numbered from 1 in order of each instance's first event: `pN` is the record at index N-1 of `processes`. `verify` rejects any other order or a gap as `schema_violation` at `/processes/<i>/id`. |
| `pid` | Process ID (thread-group leader task ID) as observed. |
| `generation` | `0` for the first instance of `pid` in this capture, incremented each time the PID is reused. |
| `tasks` | Task IDs observed for this instance: the leader first, then threads in the order they were attributed. Each task ID appears once. |
| `parent.process` | Parent instance ID, or `null` when the input does not establish one. |
| `parent.relation` | `direct` when a clone-family call in the parent returned this PID, otherwise `unknown`. The importer never sets `derived` or `correlated` on a parent link. |
| `parent.event` | The `clone`/`clone3`/`fork`/`vfork` event in the parent that returned this PID, or `null` when unknown. |
| `first_event` / `last_event` | First and last event attributed to this instance (by `seq`). |
| `exec_events` | All `execve`/`execveat` events of this instance, successful or not, in order. `verify` checks that the list is in `seq` order without repeats and that it holds exactly the `execve`/`execveat` syscall records attributed to the instance. |
| `executable` | Path argument of the last **completed** exec (`execve` argument 0, `execveat` argument 1), after redaction. `null` when no successful exec was observed: the program image is then unknown, not "none". |
| `exit` | The leader's termination record, or `null` when none was observed. Fields: `kind` (`exited` or `killed`), `code` (for `exited`, else `null`), `signal` (for `killed`, else `null`), `core_dumped`, `event` (the `+++ … +++` event). |

### Process identity rules

1. **New task.** A task ID that is not currently tracked starts a new instance, unless a
   tracked instance's clone-family call has already returned that ID (see 2 and 3). Without a
   known spawner the instance has `parent = {process: null, relation: unknown, event: null}`.
2. **Child process.** When `clone`, `clone3`, `fork` or `vfork` completes in instance P and
   returns task ID C (> 0), the next appearance of C starts a child instance of P with
   `relation: direct` and `parent.event` set to that clone event.
3. **Thread.** When the clone flags include `CLONE_THREAD`, C is added to P's `tasks` and its
   events are attributed to P.
4. **Late clone return.** With `strace -f`, a child's first line often precedes the
   parent's clone return. The importer remembers instances that appeared without a spawner.
   When a later clone return names such a task (and the task's first event follows the
   clone's entry), the instance's parent link is patched. For a `CLONE_THREAD` clone the
   instance is folded into the parent's instance instead. A late clone return is not
   applied (warning `identity_conflict`) when the instance already has a parent link or is
   an ancestor of the cloning instance, because the link or fold would form a cycle. Parent
   links therefore never form a cycle.
5. **Exit.** An `exited`/`killed` line for a leader task records the instance's `exit`.
   An exit line for a non-leader thread produces an `exit` event attributed to the
   instance but does not end the instance. In both cases the task ID is forgotten
   afterwards.
6. **PID reuse.** A forgotten task ID that appears again starts a new instance of that PID
   with `generation + 1` and the warning `pid_reuse`. A clone return that names a tracked
   task ID first seen before the clone also proves that the earlier task had ended. The ID is
   then forgotten, so the child becomes a new instance. Records of that ID printed after the
   clone's entry line and before its return are ambiguous: the older task may have made them
   before it ended, or the new child after it started. They stay attributed to the older
   instance (nothing is moved or merged), but each gets the note `ambiguous_pid_reuse` and
   becomes `partial` with confidence `unknown`; an unfinished call of that ID that is still
   open gets the note when it is resumed or finalized. The import raises the warning
   `ambiguous_pid_reuse` (on the clone's resumed line) and the completeness reason of the
   same name, which makes `completeness.capture` `partial`.
7. **Exec from a non-leader thread.** When thread `T` of a thread group calls `execve`, the
   kernel ends the group's other threads and gives `T` the leader's ID `L`. strace prints
   `T execve(… <unfinished ...>`, then `L +++ superseded by execve in pid T +++`, then
   `L <... execve resumed>) = 0`. On the `superseded` line the importer finalizes `L`'s own
   open call as `attempted` with the note `unfinished_superseded`, moves `T`'s open `execve`
   or `execveat` to `L` so that `L`'s resumed line completes it (one event, two spans, task
   `T`; any other open call of `T` is finalized with `unfinished_superseded`), and ends `T`'s
   ID: `T` stays in the instance's `tasks`, and a later record of `T` starts a new instance.
   The instance is the same one before and after the exec. When `L` and `T` were tracked as
   two instances (`T`'s records came before the clone that created it returned), `T`'s is
   folded into `L`'s. When only `T` is tracked (for example because the trace starts after
   `L`'s last record) and its instance was started for `T` itself, that instance becomes
   `L`'s: `pid` becomes `L`, `generation` is `L`'s next one and `L` is put first in `tasks`.
   A `superseded` line naming the leader itself changes nothing; when `T` is not tracked,
   only `L`'s open call is finalized. The line is applied only when it agrees with the
   recorded process tree. `T`'s instance is folded into `L`'s only when it has no parent link
   (it was not created by a recorded non-thread clone) and is not an ancestor of `L`'s
   instance. An instance started for `T` itself becomes `L`'s only when it has no parent
   link. Otherwise nothing is finalized, moved or folded, and the import raises the warning
   `identity_conflict` and the completeness reason of the same name.
8. **Unprefixed lines.** Without a task prefix every line belongs to task `0`, which is one
   instance with `pid: 0`.

PIDs, task IDs and `p<N>` identifiers are meaningful only inside the capture. Comparing
processes across captures has to rely on behavior (for example executable and exec
order), never on PID values.

## Completeness

Capture coverage and parser coverage are kept separate.

* `completeness.parse` is `partial` when any line was malformed or dropped, any event was
  partial or dropped, or a line contradicted the recorded process tree (`identity_conflict`).
  Otherwise it is `complete`.
* `completeness.capture` is `partial` when processing stopped before the end of the input
  (`accounting.truncated`), an unfinished call was still open at the end of the consumed
  input, a process instance has no exit record, or records of a reused task ID could belong
  to either instance (`ambiguous_pid_reuse`). Otherwise it is `unknown` when the input
  produced no events at all (reason `no_events`) and `complete` when it did.

`capture: complete` means every observed instance has a recorded termination and the whole
input was consumed. It does not prove that the tracer followed every descendant: a process
the tracer never attached to leaves no evidence.

### Reason codes

`completeness.reasons` is sorted and contains each code at most once.

| Code | Set when |
| --- | --- |
| `malformed_lines` | `lines_malformed > 0`. |
| `dropped_lines` | `lines_dropped > 0`. |
| `partial_events` | `events_partial > 0`. |
| `dropped_events` | `events_dropped > 0`. |
| `limit_max_input_bytes` | Processing stopped at `max_input_bytes`. |
| `limit_max_events` | Processing stopped at `max_events`. |
| `limit_max_evidence_bytes` | Processing stopped before the evidence would exceed `max_evidence_bytes`. |
| `limit_max_line_bytes` | At least one line exceeded `max_line_bytes`. |
| `limit_max_pending_calls` | More than `max_pending_calls` unfinished calls were open at once. |
| `limit_max_processes` | A task could not be tracked because `max_processes` process instances existed (instances folded into another one do not count). |
| `read_error` | Reading failed after some input was consumed. |
| `unfinished_at_eof` | At least one unfinished call was open at the end of the consumed input. |
| `process_without_exit` | At least one process instance has no exit record. |
| `orphan_resume` | At least one resumed line had no matching unfinished call. |
| `mismatched_resume` | At least one resumed line named a different syscall than its task's unfinished call. |
| `args_truncated` | Arguments or strings were cut by an argument limit. |
| `ambiguous_pid_reuse` | Records of a reused task ID could belong to the older instance or to the new child (identity rule 6). |
| `identity_conflict` | A `superseded by execve` line or a late clone return contradicted the recorded process tree and was not applied (identity rules 4 and 7). |
| `no_events` | The input produced no events, so capture coverage cannot be judged. |

## Warnings

Each warning has a stable `code`, a `line` (1-based input line when the warning concerns
one line, otherwise `null`) and a fixed `message`. Messages never contain input text. At
most `max_warnings` warnings are retained, in the order they were raised.
`accounting.warnings_total` counts all of them.

| Code | Raised when |
| --- | --- |
| `malformed_line` | A line matched no record grammar. |
| `line_too_long` | A line exceeded `max_line_bytes`. It was dropped without being parsed. |
| `incomplete_line` | Processing stopped (input limit or read error) inside a line. That line was dropped. |
| `partial_record` | A syscall line lacked its closing parenthesis or a recognizable return. |
| `unknown_syscall` | A complete syscall line named a syscall unknown to the parser. |
| `orphan_resume` | A resumed line had no matching unfinished call for its task. |
| `mismatched_resume` | A resumed line named a different syscall than its task's unfinished call. |
| `unfinished_at_eof` | An unfinished call was still open at the end of the consumed input. |
| `unfinished_at_exit` | An unfinished call was still open when its task exited or was killed. |
| `unfinished_superseded` | A task started a new syscall record while its unfinished call was still open, or another thread of its group exec'd (`superseded by execve`) while it was open. |
| `pending_limit` | `max_pending_calls` was exceeded and the oldest unfinished call was finalized. |
| `pid_reuse` | A PID that had ended appeared again and a new instance was started. |
| `ambiguous_pid_reuse` | A clone returned a task ID that had records after the clone started; their process instance is ambiguous (identity rule 6). |
| `identity_conflict` | A `superseded by execve` line named a separately forked process or an ancestor of the leader, or a late clone return would have linked or folded an instance under its own descendant. The line was not applied. Raised without a line if assembling the document had to drop a parent link that closed a cycle. |
| `process_limit` | `max_processes` was reached and a record's task could not be tracked. The line was dropped. |
| `args_truncated` | Arguments exceeded `max_elements`, the nesting limit or the expression bound. |
| `string_truncated` | A decoded string exceeded `max_string_bytes`. |
| `limit_max_events` | `max_events` was reached and processing stopped. |
| `limit_max_evidence_bytes` | Storing the record of this line would have made the evidence larger than `max_evidence_bytes`; the line was dropped and processing stopped. |
| `limit_max_input_bytes` | `max_input_bytes` was reached and processing stopped. |
| `read_error` | Reading failed part-way and processing stopped. |

## Limits

The limits in force are stored in the document's `limits` object.

| Limit | Default | Effect when reached |
| --- | --- | --- |
| `max_input_bytes` | 268,435,456 (256 MiB) | Consumption stops at this many bytes. An incomplete final line is dropped (`incomplete_line`). `stop_reason: limit_max_input_bytes`, `truncated: true`. Input exactly this long is not truncated. |
| `max_line_bytes` | 65,536 (64 KiB) | A longer line (terminator excluded) is dropped and counted, `line_too_long`. Its bytes are still hashed, but at most `max_line_bytes + 1` bytes are buffered. |
| `max_events` | 2,000,000 | The line that would create one more event is dropped (`lines_dropped += 1`, `events_dropped += 1`) and processing stops: `stop_reason: limit_max_events`, `truncated: true`. Nothing after that line is consumed or hashed. |
| `max_pending_calls` | 65,536 | Opening one more unfinished call finalizes the oldest open one as `attempted`/`partial` with note `pending_limit`. |
| `max_processes` | 65,536 | A record whose task would need a new instance while `max_processes` instances exist (not counting instances folded into another) is dropped (`lines_dropped`, `events_dropped`, `process_limit`). Processing continues for tracked tasks. |
| `max_nesting` | 16 | Containers nested deeper become `omitted` (note `nesting_limit`). The effective value is `min(max_nesting, 30)`. The hard cap of 30 keeps parser recursion bounded and the persisted JSON within the 128-level limit of common JSON readers. |
| `max_elements` | 64 | Further arguments, array elements and structure fields are skipped. The container is marked `truncated` and the event gets the note `args_truncated`. A flag set keeps its first `max_elements` tokens (note `args_truncated`). A value above 65,536 is lowered to 65,536 before parsing, and the lowered value is recorded. |
| `max_string_bytes` | 4,096 | Decoded strings are cut (`truncated: true`, note `string_truncated`). The same bound applies to unmodeled expressions, which become `omitted` (note `expr_too_long`), to structure field names and to `ret.fd_path`. The bound holds after redaction. A string that redaction lengthened (a `[REDACTED]` replacement, `--redact-home`) is cut again (`truncated: true`, note `string_truncated`). An fd annotation path is cut (note `args_truncated`). Symbol, number, hex and expression text over the bound, and a flag set with a token over the bound, become `omitted` (note `expr_too_long`). A non-UTF-8 `bytes` value keeps at most `min(max_string_bytes, 524,288)` bytes, so its hex fits the 1 MiB string ceiling, and is marked `truncated` when cut. A value above 1,048,576 is lowered to 1,048,576 before parsing, and the lowered value is recorded. |
| `max_warnings` | 100 | Further warnings are counted in `warnings_total` but not retained. |
| `max_evidence_bytes` | 805,306,368 (768 MiB) | Bounds the persisted evidence file (`runfoil_core::json::to_pretty_bytes` of the document: two-space pretty JSON, hardened, one trailing newline). See [Evidence byte budget](#evidence-byte-budget). The line whose record would exceed it is dropped (`lines_dropped += 1`, and `events_dropped += 1` when it would have created an event) and processing stops: `stop_reason: limit_max_evidence_bytes`, `truncated: true`. Nothing after that line is consumed or hashed. |

Fixed internal bounds also apply: syscall names are at most 64 bytes, `ret.raw` and
`ret.errno` at most 64 bytes, `ret.errno_text` at most 256 bytes, and `ret.annotation` at
most 1,024 bytes.

When `max_events` or `max_evidence_bytes` stops processing, calls that are still open are
finalized at the end exactly as at the end of the input (`attempted`, note
`unfinished_at_eof`).

### Evidence byte budget

The importer keeps a running upper bound of the final file size and refuses a record before
storing it when the bound would pass `max_evidence_bytes`. The bound is the sum of:

* a fixed allowance for the envelope, `capture`, `accounting`, `limits` and `warnings`,
  computed once from this import's document with every value the input can still change at
  its longest (every counter at `u64::MAX`, the longest enum names, every completeness
  reason, and `max_warnings` copies of the longest warning);
* for each stored event, its pretty serialization at the depth it has in the document (every
  line indented four more spaces than a standalone serialization), the `,` and newline
  before the next element, and the bytes JSON hardening adds; the `process` field is charged
  for the longest `p<N>` the current number of instances allows;
* for each open unfinished call, its largest finalized form, replaced by the real size when
  the call is paired or finalized;
* for each process instance, a record with every field at its longest, plus one entry per
  further task, one per exec event and the path of every completed exec.

Every term is an upper bound, so the written file is never larger than the bound, and a
stop happens somewhat before the file itself would reach `max_evidence_bytes`. The
fixed allowance is charged before the first record: a budget smaller than it stores no event
(the stop happens at the first record line), and the document written then, which has no
events or processes, may itself be larger than such a budget.

## How partial results propagate

The importer always prefers a partial, honestly labelled document over an error.

1. **Import never fails on content.** Malformed, truncated or unexpected input becomes
   accounting, warnings and partial events. `ImportError::Read` is returned only when the
   very first read fails before any byte is consumed. A read error after some input yields a
   document with `stop_reason: read_error` and `truncated: true`.
2. **Line level.** Every consumed line is classified exactly once (see the accounting
   identity). A line that produces no event is still counted, hashed and, when malformed or
   dropped, warned about with its line number.
3. **Event level.** A record with missing parts is stored with `parse: partial`,
   `confidence: unknown`, `ret` and `outcome` only as far as recorded, and notes naming what
   is missing. An unfinished call that is never resumed keeps its reserved slot and
   becomes an `attempted` partial event. Limit-caused argument losses add notes without
   making the event partial.
4. **Process level.** Instances without an exit record keep `exit: null`. Links that the
   input does not establish stay `relation: unknown`. Executables that were not
   successfully exec'd stay `null`.
5. **Document level.** Event and line losses set `completeness.parse = partial`. Missing
   lifetimes or truncated input set `completeness.capture = partial`. The reason codes say
   why.
6. **For consumers.** Partial events are weaker evidence than complete ones. In a document
   whose capture completeness is not `complete`, the absence of an event does not show that
   the behavior did not happen. Statements derived from partial evidence need to carry that
   uncertainty forward, and must not upgrade `unknown` to a definite result.

## Importer limitations

* A trace whose first lines have no task prefix and whose later lines use `[pid N]`
  prefixes keeps the unprefixed lines on task `0`. They are not merged with the later
  task IDs.
* An exec from a non-leader thread is recognized only through strace's
  `superseded by execve in pid N` line (identity rule 7). Without that line (for example
  when it was filtered out), the thread's exec stays an `attempted` partial event
  (`unfinished_at_eof`) and the leader's resumed line becomes an `orphan_resume` event.
* PID reuse around a late clone return is flagged, not resolved: ambiguous records stay on
  the older instance (identity rule 6), so that instance's `exec_events` and `executable`
  can include an exec the new child made. Treat events with the note
  `ambiguous_pid_reuse` as unattributed. `runfoil diagnose` and `runfoil graph` do exactly
  this ([DETECTION_ENGINE.md](DETECTION_ENGINE.md)); the older instance's `exec_events` and
  `executable` in the evidence are unchanged.
* A `-y` annotation inside an argument list whose path has an unmatched square bracket
  (`read(3</tmp/a]b>, …)`) is not recognized (see [Arguments](#arguments)). The argument
  list then usually seems to end early or not at all, and the record is stored as `partial`
  (`truncated_record`).
* `AT_FDCWD</path>`-style annotated symbolic descriptors are kept as `expr`.
* Syscall family classification uses a fixed name table. Architecture-specific or new
  syscalls outside it are `unknown_syscall` with family `other`.
* `max_evidence_bytes` is enforced with an upper-bound estimate, so the import stops
  somewhat before the file reaches it. A budget smaller than the fixed allowance stores no
  event (see [Evidence byte budget](#evidence-byte-budget)).
