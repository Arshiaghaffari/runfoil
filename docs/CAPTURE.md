# Live capture

`runfoil capture` runs a program under the system `strace` and turns the trace into the
same redacted, versioned evidence that `runfoil import strace` produces. The capture,
import and verification paths are shared, so live and offline evidence follow the same
contract (`docs/EVIDENCE_MODEL.md`). This page documents the behavior implemented by the
`runfoil-capture` crate. Command-line flags are listed in `docs/CLI_REFERENCE.md#capture`.
The design decision is recorded in `docs/adr/0004-strace-subprocess-capture.md`.

```sh
runfoil capture -o evidence.json -- /usr/bin/true
runfoil capture -o evidence.json --timeout 30 -- ./app --config ./app.conf
runfoil verify evidence.json
```

## Requirements

* Linux. Live capture needs `strace` and the `ptrace` system call. Offline import,
  verification and analysis work on every supported platform.
* `strace` installed. Runfoil looks for it in the absolute entries of `PATH` (empty and
  relative entries such as `.` are ignored), or uses an explicit tracer path. It never runs
  a shell to find or start it.
* The host must permit an unprivileged user to trace a program that the tracer starts
  itself. `runfoil doctor` reports the tracer path and version, whether `--kill-on-exit` is
  supported, the Yama `ptrace_scope` value, and whether a seccomp filter is active.

## Tracer command line

```
strace -f -ttt -T -y -s 256 -o <spool> [--kill-on-exit] -- PROGRAM ARGS...
```

| Option | Why |
| --- | --- |
| `-f` | Follow `fork`, `vfork` and `clone`, so child processes and threads are traced and process lineage can be reconstructed. |
| `-ttt` | Epoch timestamps with microsecond precision on every line (`timestamp_format: epoch`). Epoch time is unambiguous across midnight and between processes. It records wall-clock time only and does not prove causal order. |
| `-T` | Time spent in each system call (`duration_us`). |
| `-y` | Descriptor path and socket annotations (`3</etc/hosts>`). These are direct path evidence for descriptor-based calls. |
| `-s 256` | Up to 256 bytes of each string argument. Paths and short messages stay readable while payload size stays bounded. Payload buffers are redacted to their length before persistence anyway. |
| `-o <spool>` | Trace text goes to a private spool file, never to the terminal. |
| `--kill-on-exit` | Used only when the tracer accepts it (probed with `strace --kill-on-exit -V`). The kernel kills every tracee when the tracer exits (`PTRACE_O_EXITKILL`), so traced descendants cannot outlive a stopped capture. |
| `--` | Explicit boundary. Everything after it is the program and its arguments, even values that start with `-`. |

**System call selection:** there is no `-e` filter, so every system call is traced.
Runfoil is evidence-first: a filter chosen before the run would hide the observation that
explains an unexpected failure. The parser keeps unknown system calls in bounded form.

The exact options are recorded in `capture.live.tracer_options`. The spool path is
host-specific and is deleted after import, so it is recorded as the literal placeholder
`<spool>`.

The program and each argument are passed as separate process arguments. No shell is
involved at any point. The tracer resolves a program name without `/` through `PATH`.

## Standard streams

* **stdin** is inherited.
* **stdout** is inherited. The traced program's output goes where Runfoil's stdout goes.
  Runfoil writes evidence only to the `-o` file.
* **stderr** of the tracer and the traced program share one pipe. Runfoil splits it by
  line:
  * Lines that start with `strace: `, and the rest of a line from `strace: ` onwards when
    it follows a partial line of the program (a prompt or progress text without a
    newline), are tracer messages. Runfoil does not forward them. A program line that
    itself contains `strace: ` in the middle is therefore forwarded only up to that point.
    It counts them, classifies them and keeps at most 32 of them, each up to 512 bytes,
    after redaction and terminal sanitizing. Routine `Process N attached/detached` lines
    are counted but not kept.
  * Runfoil forwards every other byte unchanged to its own stderr as soon as it knows the
    line is not a tracer line. A prompt without a trailing newline therefore still
    appears.

  If the traced program prints a line that looks like a tracer message, only failure
  classification can be affected, and only when the program never started (see below).
  The evidence is never affected.

## Before the tracer starts

`runfoil capture` checks the destination before it starts the tracer, so a capture is
never run only to lose its evidence afterwards. The checks apply with and without
`--force`:

* the directory of `-o EVIDENCE` must exist, be a directory, and accept new files (Runfoil
  creates and immediately removes a hidden probe file `.runfoil-probe-<pid>-<n>-<hex>`);
* neither `EVIDENCE` nor `EVIDENCE.manifest.json` may be a directory;
* looking up either path must succeed or fail with "not found". Any other error (permission
  denied, a name that is too long, a path component that is not a directory) is reported.

These failures are `error[invalid_output]` (exit 2). Without `--force`, an existing
evidence file or manifest is `error[output_exists]` (exit 2). Nothing has run at that
point.

Runfoil then resolves and probes the tracer, creates the spool (see [Spool](#spool)), and
removes stale spool directories of earlier Runfoil processes that no longer exist.

## Supervision and stopping

The tracer starts as the leader of a new process group. The traced program and its
descendants share that group unless they create their own. On Linux the tracer is also
tied to Runfoil's lifetime: it is started with `prctl(PR_SET_PDEATHSIG, SIGKILL)`, so the
kernel kills it if Runfoil dies without running its stop sequence (see
[Signal handling](#signal-handling)). Every 50 ms Runfoil checks, in this order:

1. whether the tracer exited by itself;
2. the interrupt flag (`SIGINT`, `SIGTERM`, `SIGHUP`, `SIGQUIT`, or another catchable
   terminating signal to Runfoil; see [Signal handling](#signal-handling));
3. whether the spool is larger than `max_trace_bytes` (default 256 MiB);
4. whether the wall-time limit (`--timeout`) has been reached;
5. the suspend flag (`SIGTSTP` to Runfoil, see [Signal handling](#signal-handling)).

To stop a capture, Runfoil sends `SIGTERM` to the whole process group. It then waits up to a
grace period (default 2 s, at most 60 s) for the tracer to exit, sends `SIGKILL` to the whole group, and
reaps the tracer. When the tracer exits by itself, Runfoil also sends `SIGKILL` to the
group. With `-f` every traced process has already ended at that point, so the signal
reaches only untraced leftovers.

The capture group is not the terminal's foreground process group. A terminal `Ctrl-C`
or `Ctrl-\` therefore reaches only Runfoil, which then stops the group in the order above
and keeps the partial trace.

## Completion reasons

`capture.live.completion` records why the capture ended.

| Reason | Meaning | Runfoil exit code |
| --- | --- | --- |
| `child_exited` | The tracer exited by itself after the root process's termination was recorded. | 0 |
| `timeout` | The wall-time limit was reached and Runfoil stopped the group. | 4 |
| `output_limit` | The spool grew beyond `max_trace_bytes`, either while running or by the time the tracer exited. The import stops at `max_trace_bytes` and records `accounting.truncated = true`. Also used when the tracer exited by itself but the import stopped at a parser limit before the end of the spool: the event limit or the evidence size budget (`max_evidence_bytes`, `--max-evidence-bytes`); `accounting.stop_reason` says which limit. | 4 |
| `interrupted` | Runfoil received `SIGINT`, `SIGTERM`, `SIGHUP`, `SIGQUIT` or another handled terminating signal (`SIGUSR1`, `SIGUSR2`, `SIGALRM`, `SIGVTALRM`, `SIGPROF`, `SIGXCPU`, `SIGXFSZ`, and on Linux `SIGIO` and `SIGPWR`) (or the caller set the interrupt flag) and stopped the group; or the flag was set when the tracer had already exited by itself and the trace is not complete (for example one `SIGTERM` reached both Runfoil and the tracer). | 4 |
| `tracer_failed` | The tracer exited by itself, without an interrupt, and without a usable trace of the root process: the trace has no root process, no completed exec of the program by the root process, or no exit record for the root. | 4 |

The program counts as launched when the root process has a completed exec event, even if
that event does not name the image (strace prints the result of an exec from a non-leader
thread under the leader's process ID; the importer pairs it with the thread's call through
strace's `superseded by execve` line, and records it as a resumed call without a path only
when that line is missing, see [EVIDENCE_MODEL.md](EVIDENCE_MODEL.md#process-identity-rules),
identity rule 7).

If more than one condition holds when Runfoil stops the capture, the precedence is:
interrupt, then output limit, then timeout. An interrupt that arrives while the tracer is
exiting by itself turns `output_limit` and `tracer_failed` into `interrupted`; a complete
trace stays `child_exited`. With exit code 4, partial evidence is still written. Its
completeness (`capture.completeness`) is reported separately from the completion reason.
When the import stopped at a limit, Runfoil also prints a warning that names the limit, for
example `warning: input processing stopped early (limit_max_evidence_bytes): …`.

## Error classes (no evidence written)

| Class | Cause | Runfoil exit code |
| --- | --- | --- |
| `tracer_not_found` | No tracer at the given path, or no `strace` in the absolute entries of `PATH`. | 5 |
| `tracer_unusable` | The tracer is not a regular executable file, cannot be started, or does not answer `-V` within 5 s. | 5 |
| `ptrace_denied` | The tracer reports that `ptrace` (`PTRACE_TRACEME`, `PTRACE_SEIZE`, `PTRACE_ATTACH`, `attach:`) failed with `Operation not permitted` or `Permission denied`, and the program never ran. | 5 |
| `launch_failed` | The tracer reports `Can't stat '…'` or `exec: …`, or the trace shows that every exec attempt of the root process failed. Also an empty program name, or a NUL byte in an argument. | 5 |
| `spool_error` | The private spool could not be created or read. | 2 |
| `io_error` | Starting, supervising or reaping the tracer failed. | 2 |
| `invalid_output`, `output_exists` | The destination failed a check in [Before the tracer starts](#before-the-tracer-starts). Nothing ran. | 2 |

Classification uses tracer messages only when the root process never executed the
program. If the trace shows a successful exec, the program ran, and any tracer-like lines
printed by the program are ignored for classification.

**ptrace denied.** The diagnostic quotes the tracer's message (redacted and sanitized) and
names what to check:

1. `/proc/sys/kernel/yama/ptrace_scope` (the current value is shown when readable).
   `0` or `1` permits tracing a program the tracer starts itself. `2` requires
   `CAP_SYS_PTRACE`. `3` disables ptrace until reboot.
2. Container restrictions: a seccomp profile that blocks `ptrace`, or a missing
   `CAP_SYS_PTRACE` capability.
3. SELinux or AppArmor policy that denies ptrace, for example the SELinux `deny_ptrace`
   boolean or an AppArmor profile without a ptrace rule.

Runfoil never changes any of these settings. Change them only on a host you administer.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The capture ran to completion (`child_exited`). The evidence was written. |
| 4 | The capture stopped early (`timeout`, `output_limit`, `interrupted`) or the tracer failed (`tracer_failed`). Partial evidence was written. |
| 5 | Tracer unavailable, ptrace denied, or launch failed. No evidence was written. |
| 2 | Usage or operational error, such as a refused overwrite, an unusable destination, or a spool or I/O failure. |

The traced program's own exit status never becomes Runfoil's exit code. A program that
exits with 7 still yields Runfoil exit code 0 with `child_exit.code = 7`.

## Child exit semantics

`capture.live.child_exit` comes from the **root process's exit record in the trace** (the
first process instance, the one that executed the program). It does not come from the
tracer's exit status.

* `{"kind": "exited", "code": N, "event": "eK"}` for `+++ exited with N +++`.
* `{"kind": "killed", "signal": "SIGSEGV", "event": "eK"}` for `+++ killed by SIGSEGV +++`.
* `{"kind": "unknown"}` when the trace has a root process without a termination record,
  for example after a timeout.
* `null` when the trace has no root process.

`event` points at the evidence event that records the termination. The termination can
therefore be resolved to its source line like any other observation.

## Cleanup scope

Runfoil stops **the capture's process group**: the tracer, the traced program, and every
descendant that did not leave the group.

* A descendant that creates a new session or process group (`setsid`, `setpgid`, many
  daemons) leaves the group, and the group's `SIGTERM` and `SIGKILL` do not reach it.
* If the tracer supports `--kill-on-exit` and was still tracing that descendant, the
  kernel kills it when the tracer exits. Without `--kill-on-exit` it can outlive the
  capture. `runfoil doctor` warns when the option is unavailable.
* Processes the user started outside the capture are never signalled. Runfoil refuses to
  signal process group 0, process group 1, or its own process ID, so it can never signal
  its own group or every process of the user.
* There is a theoretical race in the final `SIGKILL` after the tracer has been reaped.
  While any member of the group is alive, the group ID cannot be reused. Once every member
  is gone, the call fails with "no such process". The race would need the kernel to reuse
  that process ID as a new group leader within microseconds.
* If Runfoil itself dies without running its stop sequence (`SIGKILL`, or a crash), on
  Linux the kernel kills the tracer (`PR_SET_PDEATHSIG`), and with `--kill-on-exit` the
  kernel then kills every tracee. See [Limitations](#limitations) for what remains.

## Spool

* **Location:** a new directory named `runfoil-spool-<pid>-<n>-<hex>` (Runfoil's process
  ID, a counter, and sub-second nanoseconds in hexadecimal) in the system temporary
  directory (`$TMPDIR` or `/tmp`) or in a caller-chosen parent. The parent is canonicalized
  so the path given to the tracer is absolute. An output name starting with `|` or `!`
  would make strace pipe to a command; an absolute path never can.
* **Permissions:** the directory is created with mode `0700`, and the spool file
  (`trace.strace`) is created empty with mode `0600` before the tracer starts. Neither mode
  depends on the umask: when the umask removed bits (even the owner's), Runfoil sets them
  again, so Runfoil can remove the spool after import, and a spool left behind by a killed
  Runfoil can still be removed by the stale-spool sweep. The tracer opens that
  existing file, so it keeps mode `0600`.
* **Import by descriptor:** before the tracer starts, Runfoil opens its own read
  descriptor to the spool file (`O_NOFOLLOW | O_NONBLOCK | O_NOCTTY`, refused unless it is
  a regular file). The size checks for `--max-trace-bytes` and the import use that
  descriptor, never the path. A traced program that replaces, removes or swaps
  `trace.strace` for a FIFO or a symbolic link therefore cannot block the import or
  redirect what is imported; Runfoil imports the file the tracer was given.
* **Lifetime:** the spool exists only while the capture runs and is imported. Runfoil
  deletes the spool directory after import and on every error path, including tracer, ptrace
  and launch failures. The raw trace bytes are never persisted by Runfoil.
  `capture.source.sha256` and `capture.source.bytes` record the digest and length of the
  spool bytes that were consumed. If the directory cannot be removed, the capture reports
  its path so the user can remove it. The one exception is a Runfoil process that dies
  without running its cleanup (`SIGKILL`, or another signal it does not handle; see
  [Signal handling](#signal-handling)): its spool directory, with the raw trace (mode
  `0600` in a `0700` directory), stays behind until the next capture removes it.
* **Stale spool removal:** when a capture starts, Runfoil removes spool directories in the
  same parent that a Runfoil process which no longer exists left behind. To be conservative
  it removes an entry only when all of these hold: the name has exactly the form
  `runfoil-spool-<pid>-<n>-<hex>` (or `runfoil-spool-tmp-<pid>-<n>-<hex>`, the form earlier
  builds used); it is a real directory, not a symbolic link; it is owned by the current user
  and has no group or other permissions; it contains nothing but a regular file or a FIFO
  named `trace.strace` (or nothing); the embedded process ID is not Runfoil's own; and that
  process does not exist (`kill(pid, 0)` fails with `ESRCH`; a process of another user or a
  zombie counts as existing). At most 64 directories are removed per capture, and failures
  never stop the capture. The summary reports the number removed
  (`runfoil: note: removed N stale spool directories left by Runfoil processes that no longer exist`).

## Privacy

* The argument vector recorded in `capture.live.argv` passes through the same redactor as
  the events (`runfoil-redact/1`) before anything is written. Values of sensitive options
  (`--password X`, `--token=X`), credential-bearing URLs and known token shapes are
  replaced. At most 1024 elements of up to 4096 bytes each are recorded. Further elements
  are summarized in a single marker element. The traced program itself always receives
  its real arguments.
* Tracer diagnostics are redacted, sanitized (control and invisible characters made
  visible, non-ASCII escaped) and bounded before they are kept.
* Every event is redacted by the importer before it is stored, exactly as for an offline
  import. See `docs/PRIVACY.md` for the patterns and the residual risk.
* Evidence records the platform only as `std::env::consts` OS and architecture. It never
  includes host names, user names or environment values.

## Least privilege

* Runfoil runs as the invoking user and never needs root.
* It does not request capabilities and does not change `ptrace_scope`, seccomp, SELinux,
  AppArmor or container policy. `runfoil doctor` only reads `/proc/sys/kernel/yama/ptrace_scope`
  and the `Seccomp:` field of `/proc/self/status`.
* Only the documented tracer options and the program arguments are passed to the tracer.
  The tracer inherits Runfoil's environment unchanged, because the program needs it.

## Signal handling

**Interrupts.** The CLI registers `SIGINT` (`Ctrl-C`), `SIGTERM`, `SIGHUP`, `SIGQUIT`
(`Ctrl-\`), `SIGUSR1`, `SIGUSR2`, `SIGALRM`, `SIGVTALRM`, `SIGPROF`, `SIGXCPU`, `SIGXFSZ`,
and on Linux `SIGIO` and `SIGPWR`, with signal-hook's flag API: every signal whose default
action would end Runfoil without cleanup and that can be caught. A signal that is ignored
(`SIG_IGN`) when Runfoil starts, for example `SIGHUP` under `nohup` or `SIGINT`/`SIGQUIT`
for a background job of a non-interactive shell, is not registered and stays ignored; the
tracer and the traced program inherit it as ignored. Runfoil is ended without cleanup only
by `SIGKILL`, fault signals (`SIGSEGV`, `SIGBUS`, `SIGABRT`, `SIGILL`, `SIGFPE`, `SIGTRAP`,
`SIGSYS`), and on Linux `SIGSTKFLT` and real-time signals; `SIGPIPE` is ignored by the Rust
runtime (a closed pipe is a write error). A signal only sets a flag; it never terminates
Runfoil in the middle of a write. The supervisor sees the flag within one poll interval.
It stops the group, reaps the tracer, imports the partial spool, removes the spool and
writes evidence with completion `interrupted` and exit code 4. The handlers stay
registered until the evidence is written; a signal that arrives during the import or the
write only sets the flag.

**Suspend (`Ctrl-Z`).** The CLI also registers `SIGTSTP`. When the supervisor sees it, it
sends `SIGSTOP` to the tracer only, then stops Runfoil itself as a program without a
handler would: it restores the default action of `SIGTSTP` for a moment, raises it, and
reinstalls its handler. The kernel therefore applies the usual job-control rules: when
Runfoil's process group is orphaned (for example under `setsid`, or after the shell that
started it exited), the stop is discarded, Runfoil continues the tracer at once, the
capture goes on, `--timeout` still applies, and the suspension is not counted. A
`SIGTSTP` that is ignored when Runfoil starts is not registered and stays ignored. A paused
tracer cannot resume its tracees, so every traced process waits at its next system-call
stop; no signal is sent to the traced program, so it never sees `SIGTSTP` or `SIGCONT`
itself. When Runfoil is continued (`fg`, `bg`, or `SIGCONT`), it sends `SIGCONT` to the
tracer and supervision continues; the summary notes how often the capture was suspended.
Runfoil pauses only the tracer, and not the whole group, because stopping and continuing
tracees with job-control signals under ptrace can leave them stopped. A `SIGTSTP` that
arrives while the tracer is resolved and probed takes effect as soon as supervision starts;
one that arrives during the import or while the evidence is written is ignored.

**Parent death.** On Linux the tracer is started with `prctl(PR_SET_PDEATHSIG, SIGKILL)` in
a `pre_exec` hook. If Runfoil dies without stopping the capture, the kernel sends `SIGKILL`
to the tracer; with `--kill-on-exit` the kernel then kills every tracee. If Runfoil died
between `fork` and the `prctl` call, the hook sees a different parent and the tracer never
starts. This hook, the validated `kill(2)` call, the `sigaction(2)` query that detects
signals ignored at startup, and the `sigaction(2)`/`raise(3)` pair that stops Runfoil with
the default `SIGTSTP` action are the only `unsafe` code in `runfoil-capture` (all in its
private `group` module); all are documented, with their safety conditions, in
`crates/runfoil-capture/src/group.rs`.

## Limitations

* **Interactive programs:** the capture group is not the terminal's foreground group. A
  program that reads from the terminal receives `SIGTTIN` and stops until the capture
  times out. Redirect stdin (`< input.txt` or `< /dev/null`) for programs that read input.
  Terminal output works unless the terminal has `tostop` set.
* **Escapes:** descendants that leave the process group (`setsid`, `setpgid`) are outside
  the cleanup scope unless `--kill-on-exit` is available (see Cleanup scope).
* **Tracer overhead:** ptrace stops the tracee at every system call. System-call-heavy
  workloads can run many times slower under capture, and timing-sensitive behavior can
  change. Durations (`-T`) include tracing overhead.
* **Size:** a capture that exceeds `max_trace_bytes` is stopped and imported up to the
  limit (`output_limit`, truncated accounting).
* **Shared stderr:** a traced program can print lines that look like tracer messages.
  This affects classification only when the program never started.
* **Partial final lines:** a tracer stopped by `SIGKILL` may lose buffered trace lines.
  This shows up as partial capture completeness, never as fabricated events.
* **Runfoil killed by a signal it cannot or does not handle** (`SIGKILL`, a fault signal
  such as `SIGSEGV` or `SIGABRT`, and on Linux `SIGSTKFLT` or a real-time signal): no
  evidence is written
  and the spool directory, with the raw trace, stays behind until the next capture in the
  same spool parent removes it (see [Spool](#spool)); nothing removes it if no further
  capture runs there. On Linux the tracer dies with Runfoil (`PR_SET_PDEATHSIG`), and the
  tracees die with the tracer only when `--kill-on-exit` is available; without it they are
  detached and keep running untraced. On other systems nothing ties the tracer to Runfoil:
  the tracer and the program keep running and the spool keeps growing without limit. A
  traced program running as the same user can trigger this itself by killing Runfoil.
* **Parent-death signal scope:** the kernel clears `PR_SET_PDEATHSIG` when the tracer binary
  is set-user-ID, set-group-ID or has file capabilities, so a privileged tracer is not
  covered.
* **Stale spool detection by process ID:** a Runfoil process in another PID namespace (for
  example in a container) that shares the same temporary directory and user ID is invisible
  to the liveness check, and its live spool could be taken for stale. Give each namespace
  its own `TMPDIR`.
* **Suspend limits:** `SIGSTOP` sent to Runfoil directly cannot be intercepted, so the
  capture keeps running unsupervised until Runfoil is continued; the same holds when the
  terminal stops Runfoil with `SIGTTIN` or `SIGTTOU` (a background Runfoil reading from or,
  with `tostop`, writing to the terminal). While suspended with `Ctrl-Z`, a tracee that
  computes without making system calls keeps running until its next system call. Wall time
  keeps counting while the capture is suspended, so the time counts toward `--timeout`.
* **Platform:** strace-based capture is supported only on Linux (`runfoil doctor` reports
  live capture as unavailable elsewhere; Runfoil does not refuse to start it, which its
  tests use with stand-in tracers). A native ptrace or eBPF backend is future work (see
  the ADR).

## Verification

* Unit and integration tests in `crates/runfoil-capture` use fake tracers (small POSIX `sh`
  scripts) to exercise every completion reason and error class, the `--` boundary, spool
  permissions and removal, stale spool removal and its conservative rules, argv and
  diagnostic redaction, diagnostic bounds, interrupts from another thread (also together
  with a tracer that is terminated at the same time), timeouts with a descendant, and a
  group that ignores `SIGTERM`.
* The CLI tests in `crates/runfoil-cli/tests/capture.rs` run the binary with fake tracers
  and send real signals: `SIGINT`, `SIGQUIT`, `SIGTERM` to Runfoil and the tracer at once,
  `SIGTSTP` and `SIGCONT` (the fake tracer is paused while Runfoil is stopped and the spool
  does not grow), and `SIGKILL` followed by a second capture that removes the stale spool.
  They also check that an unusable destination is refused before the tracer runs. The
  Linux-only test `tracer_dies_with_runfoil_on_linux` checks the parent-death signal; it
  runs only on Linux, and passed with the rest of the test suite (1145 tests) on
  GitHub-hosted `ubuntu-24.04` runners on 2026-12-05.
* `scripts/live-gate.sh /path/to/runfoil` is the separate Linux live gate. It runs
  `runfoil doctor` and captures five cases with a private, empty `TMPDIR`: `/bin/true`
  (exit 0, `child_exited`, child exit 0), `sh -c 'exit 7'` (exit 0, child exit 7),
  `sh -c 'sleep T & sleep T'` with `--timeout 2` (exit 4, `timeout`, no leftover `sleep`
  process), `sleep T` stopped with `SIGQUIT` (exit 4, `interrupted`, no leftover `sleep`),
  and `sleep T` with Runfoil killed by `SIGKILL` (no tracer process is left within 5 s,
  because the tracer dies with Runfoil; no leftover `sleep` when the tracer supports
  `--kill-on-exit`; the next capture removes the stale spool). After every case it
  checks that no spool directory is left behind. `T` is a 60-second sleep whose argument,
  `60.0<pid><epoch>`, is unique to the run; the gate only inspects or signals processes
  owned by the current user: those whose command line is exactly that sleep, and a
  leftover tracer whose command line names a file in the gate's private spool parent. It
  verifies each evidence file and prints `PASS` or `FAIL` per check and a summary. It
  refuses to run on other systems (exit 2). If ptrace is denied, it prints Runfoil's exact
  diagnostic and exits 5 with `BLOCKED: ptrace denied`.
* On 2026-12-05 the live gate passed 27 of 27 checks against strace 6.8 in the CI workflow
  on GitHub-hosted `ubuntu-24.04` x86_64 runners (Ubuntu 24.04.5 LTS, kernel
  7.0.0-1018-aws, Yama `ptrace_scope` 1), three times in run 47531918371: with a binary
  built in the job and with the `bin/runfoil` extracted from each licensed Linux archive
  (`x86_64-unknown-linux-gnu` and the static `x86_64-unknown-linux-musl`). Every evidence
  file verified and no spool directory was left behind
  ([record](engineering/VERIFICATION.md#linux-and-reproducibility-pass-code-tree-df34bc29-2026-12-05)).
  Other distributions, kernels, containers and seccomp, AppArmor or SELinux policies have
  not been tested.
