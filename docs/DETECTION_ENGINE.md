# Detection engine

This document describes how `runfoil-analysis` turns an evidence document into a process
and resource graph (`runfoil-graph/1`) and a ranked diagnosis (`runfoil-diagnosis/1`), and
which rules (`runfoil-rules/1`) it applies. The code lives in `crates/runfoil-analysis`;
the schemas are `schemas/graph.v1.schema.json`, `schemas/diagnosis.v1.schema.json` and
`schemas/rules.v1.schema.json`, with examples in `schemas/examples/`.

The engine works only on what the trace recorded. A system call trace shows what a
process asked the kernel and what the kernel answered. It does not show program intent,
file contents, error message text (payloads are redacted before storage) or anything a
process did without a system call. Every statement the engine makes is written so that
it stays true under those limits.

## Pipeline

```
EvidenceDocument ──► runfoil_runtime::reconstruct ──► Runtime (ops, fd tables, cwd, lineage)
        │                                                  │
        └──────────────► graph::build ◄────────────────────┤
        └──────────────► diagnose ◄────────────────────────┘
                           1. failure detectors (RF-D001..D005, RF-D008)
                           2. root-cause assignment, severity
                           3. lifecycle detectors (RF-D007, RF-D006, RF-D009)
                           4. behavioral detectors (RF-B001..B006)
                           5. ranking, bounding, rendering
```

Detectors produce compact candidates (rule, process, event indices, target, outcome).
Text is rendered only for the findings that survive ranking and the
`max_rendered_findings` bound. Every detector loops over the derived operations once or
over the process records once; candidates are grouped by a key (for example process and
path), so repeated failures of the same thing produce one finding with many events.

## Findings

A finding states one observation: what happened, to what (`target`), with what `outcome`
and `errno`, the events that show it (`supporting_events`), why it matters, its
`severity` and the `confidence` of the statement. It also lists assumptions, plausible
alternative explanations (always including benign ones), missing context and specific next
steps.

* `kind: observation`: a verified or derived observation, with no causal claim.
* `kind: diagnosis`: an observation plus a `root_cause` statement. Only the diagnostic
  failure rules can produce one, under the policy below.

`id` is `<rule_id>@<first supporting event>` (for example `RF-D002@e11`). The first
supporting event is the anchor: the event that establishes the finding (the first failed
call, the spawning clone, the termination). Findings without a primary event (RF-D009)
are anchored at their earliest cited event, and a capture-level finding that cites no
event is `RF-D009@capture`. The ID does not change when `max_refs_per_finding` hides
events. After the anchor, supporting events are listed in event order.

`symptoms` groups cascading effects under a root cause: the standard-error writes between
the failure and the termination, and the termination itself with the conventional meaning
of its status (sysexits codes, 126/127, 128+N, killed by signal). Symptoms are not
reported again as separate findings.

`coverage_limited` is set when incomplete evidence weakens the finding (see RF-D009).

Statements name a process as `p<N> (pid <pid>[ generation <g>], <image>)`, where the image
is the one the process was running at the finding's anchor event: the image of its last
completed exec before that event (for an exec event, the image that called it), else the
image inherited from its parent (marked `inherited image`), else `image unknown`. A later
exec is added as `later exec'd <image>` and never replaces the image at the event. Other
processes a statement names are described at the event cited with them (the parent at its
spawn call, a signal sender at its signal call). RF-D007, whose statement covers the
child's whole life and lists its execs, names the child with its final image. Images
come from the runtime's resolved exec paths, so `execveat(fd, "", ..., AT_EMPTY_PATH)`
is labelled with the file behind the descriptor, never with the empty path argument; the
graph's process labels use the same resolved image.

A path the runtime derived from its argument is shown as `<path> (recorded as <argument>)`,
for example `/etc/app.conf (recorded as /etc/app/../app.conf)`. An open whose `-y`
annotation names another file than its argument is shown as
`<path> (path argument <argument>)`. An exec whose image is not established reads
`execve of an unknown image ...`, and a later one `later exec'd an unknown image`. A
failed exec without a program path is RF-D001 `Program could not be executed: unknown
image`. A record with the importer note `ambiguous_pid_reuse` is never attributed: it is
named `pid N (pA or pB, image unknown: the record is ambiguous after PID reuse)`, and an
exec among such records is part of neither instance's image.

A finding's next steps are its specific steps followed by the rule's generic catalog
steps, except that the catalog's first step is dropped when the finding supplies its own
(the finding's step is the specific form of it), so no two steps say the same thing.

## Confidence classes

Confidence is attached to a statement, never to a rule in general.

| Class | Meaning in this engine | Examples |
| --- | --- | --- |
| `verified` | Literally recorded in the trace: the call, its arguments and its return value. | `openat("/etc/x") = -1 ENOENT`; `+++ exited with 78 +++`; a parent link recorded by the tracer. |
| `derived` | Follows deterministically from recorded events through bookkeeping the trace does not print on that line. | A path resolved through the descriptor table or the working directory (including the source of `sendfile`/`copy_file_range`/`splice`/`tee` and of a reflink clone); a non-blocking connect resolved by `getsockopt(SO_ERROR)` (0 only after recorded writable readiness), or shown established by a later connect returning `EISCONN`; a signal target resolved to the process instance alive at that moment (RF-D006 naming the sender); the "no work after exec" classification of RF-D007. |
| `correlated` | Two verified observations co-occur in the expected order with a single plausible link, but the trace cannot show causation. | One unresolved failure, then a standard-error write, then a non-zero exit of the same process. |
| `hypothesis` | A plausible explanation among others. | Several unresolved failures before the termination; a failure followed by a termination without any error output; a later failed call no rule explains; a kernel fault; a probe, optional lookup or failure with a possible fallback as the only candidate. |
| `unknown` | The trace does not settle the question. | A pending connect never resolved; an unfinished call at the end of the trace. |

A root cause is never `verified` or `derived`: system calls do not record causality. The
schema enforces `root_cause.confidence ∈ {correlated, hypothesis}`. An unknown outcome is
never reported as success or failure.

## Severity versus confidence

Severity says how much the finding matters if the statement is true; confidence says how
strongly the trace supports the statement. They are independent and both always shown.

| Finding | Severity | Confidence |
| --- | --- | --- |
| Optional per-user configuration probe failed, program exited 0 | info | verified |
| Missing configuration, then stderr write and exit 78 (root cause) | high | verified observation, correlated root cause |
| Pending connect never resolved, process exited 1 | low | unknown |
| Credentials read from `~/.aws/credentials` through a descriptor | high | derived when the read's path came from the descriptor table |
| Program rewrote its own configuration file (confirmed write) | low | verified |
| `/etc/sudoers.d/` entry changed (confirmed chmod) | high | verified |

The `severity` in the rule catalog is the highest severity a finding of that rule can
have; the conditions for lower severities are listed in each rule's
`outcome_requirements`.

## Rule catalog

IDs are stable. `version` is incremented when a rule's matching logic or the meaning of
its output changes; `ruleset_version` (currently `2`) changes whenever any rule version
changes and is recorded in every diagnosis. ATT&CK mappings are deliberately omitted:
they cannot be verified against an authoritative version offline, and an unverifiable
mapping would overstate what a system call trace shows. The machine-readable catalog is
`runfoil_analysis::rules::catalog()` (example: `schemas/examples/rules.v1.example.json`),
and `runfoil rules` lists each rule's version. RF-D009 is at version 2 (it cites records
that are ambiguous after PID reuse); RF-B003 is at version 2 (it counts `O_TRUNC`
truncations and reflink clones into the file as modifications); `ruleset_version` stays
`2`, since no release has been made since it became `2`.

### Diagnostic rules

| ID | Title | Matches | Negative controls (no finding) | Max severity | Rank group |
| --- | --- | --- | --- | --- | --- |
| RF-D001 | Program could not be executed | Failed `execve`/`execveat`; consecutive attempts of one file name in one process (a PATH search) form one finding; `EACCES` is reported if any attempt had it. | A later successful exec of the same file name in the same process. | high (root cause), else medium | 0 |
| RF-D002 | Missing file or configuration | Open, stat, access or readlink failed with `ENOENT`/`ENOTDIR` on a non-library path; one finding per process and path. A later failed open of the same or a related file name (see [Related names](#related-names-and-fallbacks)) at another location joins the first location's finding, so a search path of alternatives is one finding about the first location. A later successful access of a related name is only a possible fallback: the finding is kept as an info observation that cites it. A well-known optional runtime lookup (see [Optional probes](#optional-probes)) is an info observation. | A later successful open, exec or probe of the same file name in the same process (another location of a search path), never a directory or the process's own program image; the dynamic loader's own probes (`/etc/ld.so.preload`, `glibc-hwcaps` directories). | high (root cause; low for an optional lookup); medium for a failed open in an abnormally terminated process; low for other opens; info for probes, optional lookups and failures with a possible fallback | 0 |
| RF-D003 | Permission denied | Any derived operation failed with `EACCES`/`EPERM`, except execs (RF-D001) and loader probes (RF-D004); one finding per process, action and target. | For opens and probes, a later successful access of the same file name (for example a read-only retry). | high (root cause); medium; low for probes | 1 |
| RF-D004 | Shared library not found | Every search location for a library file name failed in one process. | A later successful load of that file name (the name in the path argument or the kernel-resolved `-y` name, so a load through a symbolic link such as `libfoo.so.1` -> `libfoo.so.1.4.2` counts). | high (root cause), else low | 0 |
| RF-D005 | Connection failed or outcome unknown | `connect` failed, or a pending connect resolved to an error by `getsockopt(SO_ERROR)` (derived); pending/attempted/unknown connects are reported with outcome and confidence `unknown`. A failure followed by an established connection to another address of the same host on the same port (an address fallback: IPv6 then IPv4 loopback, or one IPv4 address in IPv4 and IPv4-mapped IPv6 form) is an info observation (confidence `derived`) that cites the successful connect and is no root-cause candidate. A failure followed by an established connection to another host on the same port is only a possible fallback: an info observation that cites it, says it may be a fallback or an unrelated connection, and is a weak root-cause candidate. A failed connect to the name-service cache socket is an optional probe. | A later successful connect to the same endpoint; a pending connect resolved to success; a connect that returns `EISCONN` (it shows only that its socket is already connected, not to which address, so it never counts as a connection to the address it names); the pending non-blocking connect on the same descriptor that it shows established, as the runtime resolves it (see [LIMITATIONS.md, Pending connects](LIMITATIONS.md#6-runtime-reconstruction)). | high (root cause; low for an optional service); medium when the process terminated abnormally or its end was not seen; low otherwise and for unresolved attempts; info for address fallbacks (also possible ones) and optional services | 3 |
| RF-D006 | Abnormal termination | Exit with non-zero status or death by signal, when not grouped under a root cause or RF-D007. When another process is recorded sending the terminating signal (see [Signal senders and faults](#signal-senders-and-faults)), the finding names the sender and cites its call (confidence derived); a kernel fault is stated as such, and another signal the kernel sent (for example `SI_KERNEL` for a terminal's interrupt or quit key, a hangup, a timer or a resource limit) is stated as sent by the kernel, never as a fault. | Exit status 0; processes without an exit record (RF-D009 covers them). | high for root processes, crash signals and core dumps; else medium | 4 |
| RF-D007 | Child process failed to initialize | A child with a recorded spawn link terminated abnormally and every exec attempt failed, or it did no work within 256 operations, before or after its last successful exec (the latter is a derived classification). Work is anything beyond library loads and probes, stderr writes and reads of the program's own loading and runtime data (shared libraries, loader files, `/etc/ld.so.cache`, the optional runtime data below, `/sys`, the process's own and system-wide `/proc` files, `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`, `/dev/urandom`); reads of other processes' `/proc/<pid>/` entries, of descriptors (`/dev/stdin`, `/dev/fd/*`, `/proc/*/fd/*`), of terminals and of `/dev/shm` files are work. A read of positive length from any other file or descriptor (for example `grep` reading its input), including an in-kernel transfer or a reflink clone from such a file (see [Transfers](#transfers)), is work. | Exit status 0; a child that did work before failing (reported by RF-D006); a child killed by a signal another process is recorded sending, such as its parent stopping it (RF-D006 names the sender); a child whose own records may be among the records the evidence attributes to the previous instance of its PID (`ambiguous_pid_reuse`; RF-D006 reports its termination). | medium | 2 |
| RF-D008 | Resource exhaustion | Any call failed with `EMFILE`, `ENFILE`, `ENOMEM`, `ENOSPC`, `EDQUOT`, or a fork-family call with `EAGAIN`; one finding per process, call and errno. | `EAGAIN` on other calls (ordinary non-blocking behavior); unfinished calls. | high | 1 |
| RF-D009 | Incomplete evidence | Capture or parse completeness is not complete, a completeness reason is present, input or events were dropped or malformed, the runtime reconstruction hit a bound, or records are ambiguous after PID reuse. | A complete capture. | medium when truncated, dropped, runtime-bounded, capture partial or records ambiguous after PID reuse; else low | 5 |

### Behavioral rules

Behavioral rules report security-relevant behavior independently of whether the workload
succeeded. They never produce root causes and always rank after diagnostic findings.

| ID | Title | Matches | Negative controls | Max severity |
| --- | --- | --- | --- | --- |
| RF-B001 | Execution from a temporary directory | Completed exec of a program under `/tmp`, `/var/tmp` or `/dev/shm`. | Failed or unfinished execs; look-alike prefixes such as `/tmpfoo`. | medium |
| RF-B002 | Sensitive file access | Credential and policy files (password hashes, sudo policy, SSH private keys, cloud/cluster/registry credentials, GnuPG private keys, `.netrc`/`.pgpass`/`.git-credentials`). Levels are kept distinct: probe (info), attempted open (low), succeeded open (medium), confirmed read of positive bytes on a descriptor resolved to the path (high). An in-kernel transfer is a read of its source (see [Transfers](#transfers)); a completed reflink clone (`ioctl` `FICLONE`, `FICLONERANGE`, `BTRFS_IOC_CLONE` or `BTRFS_IOC_CLONE_RANGE`) of the file is a read of unknown size ("confirmed read by N reflink clone(s) of unknown size"), and a failed clone is not a read. When an absolute path argument is sensitive but the kernel resolved it elsewhere (for example `/etc/shadow` opened under `chroot`, annotated `/srv/jail/etc/shadow`), the access is classified by the argument at confidence at most `derived` and shown as `(<category>; path argument <arg>)`. | `/etc/passwd`, public keys, `known_hosts`, look-alike names; transfers of zero bytes. | high |
| RF-B003 | Configuration modification | Configuration-like paths (`/etc/`, `*.conf`, `*.cfg`, `*.ini`, `*.toml`, `*.yaml`, `*.yml`, `*.json` under a configuration directory). Confirmed changes: completed write with positive bytes, rename onto, truncate, unlink, chmod, chown; and, at confidence at most `derived`, a completed open with `O_TRUNC` and without `O_CREAT`, `O_PATH` or `O_TMPFILE` in any access mode ("O_TRUNC truncation": such an open succeeds only on an existing file, and Linux truncates a regular file), a completed creating open with `O_TRUNC` (`creat`, or `O_CREAT` without `O_EXCL`) of a path the trace shows existing just before it, and a completed reflink clone into the file ("reflink clone of unknown size", see [Transfers](#transfers)) (low, since programs routinely rewrite their own configuration; high for authentication, privilege, scheduling, name-resolution and loader configuration). The confidence is that of the weakest recorded change; with only truncating opens and clones it is at most `derived`. A write-capable open alone is "write-capable open (no write observed)", info; a creating open with `O_TRUNC` of a path the trace does not show existing before it is "created or truncated (unknown which)", info. | Read-only access (an open without write access or `O_TRUNC`, or one with `O_PATH`); writes to non-configuration files; failed or unfinished calls (a zero-byte or unfinished write and a failed clone are not confirmed changes); `O_TMPFILE` opens and creating opens without `O_TRUNC` (a write-capable open, info). | high |
| RF-B004 | New file created | Established creation only: `O_CREAT\|O_EXCL`, `mknod`, `mkdir`, link and rename destinations (always for `RENAME_NOREPLACE`, which fails when the destination exists). A plain rename onto a path the trace never accessed before is reported, and the statement says that no earlier access was observed. | `O_CREAT` without `O_EXCL` (or `creat`): the file may have existed and been truncated, so it is not reported (the graph shows a `created_or_truncated` edge); a plain rename onto a path the trace shows existing just before (an earlier completed open, probe, exec, load, read, write, mode/owner/size change, creation, or rename or link onto it, not undone by an unlink, rmdir, rename away or failed `ENOENT`/`ENOTDIR` lookup), which replaces a file; `RENAME_EXCHANGE`; failed or unfinished creations (`EEXIST`); opens without `O_CREAT`. | info |
| RF-B005 | Credential change | Completed `set*uid`/`set*gid`/`setgroups`/`capset`; medium when an ID is set to 0 or capabilities change, low otherwise. | Failed attempts (RF-D003 reports `EPERM`) and unfinished calls. | medium |
| RF-B006 | Writable and executable memory | Completed `mmap`/`mprotect` with `PROT_WRITE\|PROT_EXEC`; medium for file-backed mappings, low for anonymous memory (JIT compilers). | `PROT_EXEC` without `PROT_WRITE` and vice versa; failed or unfinished calls. | medium |

## Root-cause policy

Root-cause language appears only when the evidence supports it, and then only at
`correlated` or `hypothesis` confidence.

1. **Candidates.** Every unresolved failure from RF-D001..RF-D005 and RF-D008 is a
   candidate for the process it happened in. Unresolved means the rule's negative control
   did not fire (no later successful fallback). Candidates come in tiers:
   * strong: failed execs, failed opens (not probes), permission failures, exhausted
     library searches, failed connects, resource exhaustion;
   * weak: a missing-file finding made only of probes (stat/access), a denied probe, a
     missing file with a possible fallback (a related name accessed successfully later), and
     a connection failure with a possible fallback (a later established connection to
     another host on the same port);
   * optional (the lowest tier): a well-known optional runtime lookup (see
     [Optional probes](#optional-probes));
   * none: unresolved connection attempts (outcome unknown never explains anything) and
     connection failures with an address fallback on the same host.
2. **Eligibility.** The process must have an exit record showing an abnormal termination
   (non-zero status or a signal), and the candidate's last event must precede it. A
   process without an exit record, or that exited 0, gets no root cause. When another
   process is recorded sending the signal that ended the process (see
   [Signal senders and faults](#signal-senders-and-faults)), no failure is a root cause:
   RF-D006 reports the termination and names the sender, and each failure of that process
   says in its missing context who sent the signal.
3. **Selection.** The pool is the candidates of the highest tier present (strong, else
   weak, else optional). The primary candidate is the one with the lowest rank group
   (missing executable/configuration/dependency first), then the latest failure before the
   termination, then the earliest anchor.
4. **Confidence.** `correlated` only when all of these hold: the pool is the strong tier
   and has exactly one candidate; the process wrote to standard error (fd 2, positive byte
   count) after the failure and before terminating; no **uncovered failure**, no
   successful exec (which replaced the failing program) and no abnormal termination of a
   child of the process came between the failure and the termination; the failing path
   carries no `..` that was resolved lexically; the termination is not a kernel fault or
   kernel-sent signal; and, for a death by signal, the trace does not leave the sender
   unknown. Standard-error writes count only before such an exec. Otherwise `hypothesis`,
   and the statement lists every reason (several candidates in the pool, a probe or
   possible fallback, an optional lookup, no error output, the exec, the failed children,
   the recorded `..` path, the uncovered failures, the fault, the kernel-sent signal, the
   unattributed signal). The exec, each failed child (with the `wait4`/`waitpid` or
   `SIGCHLD` that reported it, when recorded) and the recorded `..` path are listed under
   `alternatives`. Candidates of a lower tier are not a reason; they are
   listed under `alternatives`. The phrase "no later successful alternative" is used only
   when none was seen.
5. **Uncovered failures.** A failed call of the same process strictly between the
   candidate's last event and the termination that no failure rule covers. Covered are
   failed execs, connects, loader probes, `EACCES`/`EPERM` on any derived operation,
   `ENOENT`/`ENOTDIR` on opens without `O_CREAT` and on probes (stat, access, readlink;
   whether or not the rule reported them) and the resource errnos. A failed `O_CREAT` open
   is not covered. Routine failures never count: `EAGAIN`, `EWOULDBLOCK`, `EINTR`,
   `ERESTART*`, `EINPROGRESS`, `EALREADY` and `ENOSYS` on any call; every `ioctl` failure;
   waits and sleeps (`futex`, `wait4`, `waitid`, `waitpid`, `poll`, `ppoll`, `select`,
   `_newselect`, `pselect6`, `epoll_wait`, `epoll_pwait`, `epoll_pwait2`, `nanosleep`,
   `clock_nanosleep`); `lseek`/`_llseek` with `ESPIPE`; `readlink`/`readlinkat` with
   `EINVAL`; `mkdir`/`mkdirat` with `EEXIST`; `unlink`/`unlinkat`/`rmdir` with `ENOENT`;
   `close` with `EBADF`; extended-attribute calls with `ENODATA`/`EOPNOTSUPP`/`ENOTSUP`;
   and `prctl`, `arch_prctl`, `set_robust_list`, `rseq`, `prlimit64` and `madvise` with
   `EINVAL`. Each uncovered failure (for example a
   `bind` that failed with `EADDRINUSE`) is listed under `alternatives` (at most 8, the
   rest counted) and cited in `supporting_events`.
6. **Grouping.** The primary finding becomes `kind: diagnosis`, severity high (low when the
   pool is the optional tier), with the standard-error writes and the termination as
   symptoms and supporting events. The other candidates stay observations; each says that
   it preceded the same termination and names the primary candidate, and the primary
   lists them under `alternatives`. The termination is not reported again by RF-D006. The
   assumptions state that no other process changed the outcome (no signal sent to the
   process by another process, and no abnormal termination of one of its children, was
   recorded in between), or, when a child failed, that the failed children listed under
   alternatives did not cause the termination.

RF-D007 groups a failed child's termination under the spawn (also without root-cause
language). Behavioral findings, unknown outcomes and events after the termination are
never root causes.

### Signal senders and faults

A process killed by a signal has a recorded **sender** when either:

* a traced process completed `kill`, `tkill`, `tgkill`, `rt_sigqueueinfo`,
  `rt_tgsigqueueinfo` or `pidfd_send_signal` before the termination, with the terminating
  signal, aimed at this instance: the PID (or, for `tkill`, task ID) resolves to the
  instance alive at that event (alive from the clone/fork that returned its PID, or its
  first record when that comes earlier, until its termination record), or a `kill` aimed at
  a process group (`kill(-N, ...)`, or `kill(0, ...)` for the sender's own group) reached it
  through the group it belonged to then (as recorded `setsid`, `setpgid` and `setpgrp`
  calls establish it and each recorded spawn inherits it), or a `kill(-1, ...)` reached
  every process except the caller. For `pidfd_send_signal` the runtime names the PID behind
  the descriptor (`Op::pidfd_target`): the descriptor's `pid:N` annotation (`-y`), else the
  descriptor table, which registers a pidfd at `pidfd_open(N)` and at a `clone`/`clone3`
  with `CLONE_PIDFD`, copies it at `dup`, and forgets it at `close`, at reuse of the number
  and at a successful exec (a pidfd is always close-on-exec); the graph draws the
  `signaled` edge to that PID, never to the descriptor number. When the trace records
  deliveries of the terminating signal to the instance, a call counts only after the
  delivery before the last one (an earlier, handled delivery consumed the calls before
  it), and when the last delivery has a user `si_code`, only a call by the PID in its
  `si_pid` counts. A process signalling itself (`abort()`, `raise()`, or a group kill that
  included itself) is not a sender; or
* without such a call, the last delivery record of the terminating signal has a user
  `si_code` (`SI_USER`, `SI_QUEUE`, `SI_TKILL`, any `SI_*` except `SI_KERNEL`) and an
  `si_pid` other than the process's own PID (the sender may be outside the capture).

A **kernel fault** is a death by `SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGFPE`, `SIGSYS` or
`SIGTRAP` with no recorded sender (with a kernel `si_code` or no delivery record), or a
delivery record with a fault `si_code` (`SEGV_*`, `BUS_*`, `ILL_*`, `FPE_*`, `TRAP_*`,
`SYS_*`). It is described by its signal (an invalid memory access only for
`SIGSEGV`/`SIGBUS`). Any other terminating signal whose delivery record has a kernel
`si_code` (`SI_KERNEL`, `POLL_*`) or `SI_TIMER` is **kernel-sent**: the kernel generated it
for a terminal (interrupt or quit key, hangup), a timer, a resource limit or another kernel
event; it is never called a fault. A fault or a kernel-sent signal caps the root cause at
`hypothesis` and is listed as an alternative. A signal the process sent itself (a
completed signal call aimed at itself, or a delivery record whose `si_pid` is its own PID)
is treated like an exit. Any other death by signal without a recorded sender is
**unattributed** (for example `SIGKILL`, which has no delivery record, from a timeout or
the out-of-memory killer outside the capture): it also caps the root cause at `hypothesis`
and is listed as an alternative.

### Related names and fallbacks

A later successful access counts as a fallback for a missing file only by file name (the
name in its path argument or in the kernel-resolved `-y` path, which differ when it went
through a symbolic link), and never when it is a directory (an `O_DIRECTORY` open, or a stat result showing `S_IFDIR`)
or, for anything but an exec, the process's own program image (its inherited image or any
image it executed):

* the **same file name** at another location (`/usr/share/app/app.conf` after
  `/etc/app/app.conf` failed) is a fallback: no finding;
* a **related name** is only a possible fallback: the finding is kept as an info
  observation (a weak candidate) whose statement and alternatives cite the event. Related
  names are the prefixes of the name that end before a `.` and still keep an extension
  (`app.conf` for `app.conf.local`, `.app.local` for `.app.local.conf`) and, when the
  name has an extension, the names that extend it (`app.conf.default` for `app.conf`; at
  most 64 are examined);
* the **extension-less stem** is never related (`app` or a directory `/etc/app` for
  `app.conf`, nor `app.conf` for a missing `app`), and neither is a different extension
  (`app.txt` for `app.log`).

### Optional probes

These lookups fail on most hosts and programs survive them, so a failure is an info
observation and at most an optional-tier root-cause candidate (considered only when no
other candidate exists, always `hypothesis`, severity low). The list is deliberately
small:

| Lookup | Matched paths | Why it is optional |
| --- | --- | --- |
| gettext message catalogs | `*/LC_MESSAGES/*.mo` | Without a catalog the program prints untranslated messages. |
| Locale data | under `/usr/lib/locale/`, `/usr/lib64/locale/`, `/usr/share/locale/`, `/usr/share/locale-langpack/`, `/usr/local/share/locale/` | The C library falls back to the C locale. |
| iconv module list | `*/gconv/gconv-modules*` | The C library reads the plain list when the cache is absent. |
| CPython virtual-environment marker | `pyvenv.cfg` | Looked up next to the interpreter at every start; absent outside virtual environments. |
| CPython build-directory marker | `pybuilddir.txt` | Present only when running from a source build. |
| CPython standard-library archive | `python<digits>.zip` | On the default module path, absent from most installations. |
| Name-service cache daemon socket | `unix:/var/run/nscd/socket`, `unix:/run/nscd/socket` (RF-D005) | The C library tries it first and uses its other name sources when the daemon is not running. |

### Transfers

`sendfile`, `sendfile64`, `copy_file_range`, `splice` and `tee` copy data between two
descriptors inside the kernel. The runtime records the destination as the op's path or
endpoint and the source as its second path. A completed transfer with a positive count is
a confirmed read of that many bytes from the source: RF-B002 treats it like a read through
a descriptor (the same confidence, `derived` when the path came from the descriptor
table); RF-D007 counts it as work unless the source is the program's own loading or runtime
data, whatever the destination (even one the capture never resolved); and the graph adds a
`read` edge to the source file.

A reflink clone (`ioctl(dst, FICLONE, src)`, `FICLONERANGE`, and the btrfs names of the
same requests, `BTRFS_IOC_CLONE` and `BTRFS_IOC_CLONE_RANGE`) shares the source's data with
the destination without a read call. The runtime records it like a transfer, with no byte
count (the call returns 0). A completed clone whose source descriptor resolves is a read of
the source of unknown size: RF-B002 reports "confirmed read by N reflink clone(s) of
unknown size", RF-D007 counts it as work under the same rule as a transfer, and the graph
adds a `read` edge to the source file. A completed clone into a configuration file is also
a confirmed RF-B003 modification of unknown size (`derived`), whether or not its source
resolved; the graph's edge for it is `wrote`. `FIDEDUPERANGE` is not a transfer.

## Ranking policy

Findings are ordered by:

1. category group: 0 missing executable, configuration or dependency; 1 permission and
   resource failures; 2 failed child initialization; 3 connection failures; 4 abnormal
   termination; 5 evidence coverage; 6 behavioral observations;
2. severity, high first;
3. confidence of the statement, verified first (verified, derived, correlated,
   hypothesis, unknown);
4. sequence number of the anchor event, earliest first;
5. rule ID, target text and process instance (to make the order total).

The same text is recorded in every diagnosis as `ranking_policy`. Ranks are 1-based and
dense. At most `max_rendered_findings` findings are rendered; the rest are counted in
`suppressed.count` with reason `max_rendered_findings` (or
`max_rendered_findings,candidate_limit` when the internal bound of 1,000,000 candidates
was also reached). The kept findings are the top of the full ranking, with one exception:
the incomplete-evidence finding (RF-D009) is always rendered when it applies, even when the
candidate bound was reached. If it ranks outside the cap, it takes the last rendered slot
(when the cap is at least 1) and the finding it displaces is counted in `suppressed`.
Severity and confidence are independent (see above); that sentence is not part of
`ranking_policy`, which states only the order.

## Evidence coverage

RF-D009 reports incomplete evidence and its reasons (completeness reasons from the
document, plus `runtime:<note>` for runtime bounds). It cites the partial events, the
last event of every process without an exit record and the records with the importer note
`ambiguous_pid_reuse`, which its statement names. Other findings are marked
`coverage_limited` when:

* the input was truncated, the parser stopped before end of input, events were dropped,
  lines were malformed or dropped, or the runtime was bounded (all findings); or
* the finding concerns a process without an exit record, or cites a partial event; or
* the finding concerns a process whose records may be among the previous instance's
  ambiguous records (the new instance of the PID).

A `coverage_limited` finding adds a missing-context note pointing at RF-D009. Absence of
an event in an incomplete capture is never treated as evidence that it did not happen; in
particular no root cause is assigned to a process whose termination was not observed.

## Bounds

| Bound | Source | Effect |
| --- | --- | --- |
| `max_rendered_findings` (200) | `AnalysisLimits` | Findings beyond it are counted in `suppressed`; RF-D009 is always rendered when it applies. |
| `max_refs_per_finding` (50) | `AnalysisLimits` | Supporting events, symptom events and edge events listed; `supporting_events_total` and `event_count` count all. The anchor and the termination are kept first. |
| `max_graph_nodes` / `max_graph_edges` | `AnalysisLimits` | Elements beyond them are omitted; `truncated` and a note are set. |
| 1,000,000 candidates | `diagnosis::MAX_CANDIDATES` | Memory bound before ranking; overflow counted as suppressed. The RF-D009 candidate (at most one) is kept beyond the bound. |
| 256 operations | RF-D007 initialization window | Longer-lived children are not classified as failed initialization. |

`supporting_events_total` is exact unless one event is cited in two roles that both exceed
the cap; it is then an upper bound.

## Graph

Nodes are process instances (`proc:p<N>`), program images (`exe:<path>`), files
(`file:<path>`), shared libraries (`lib:<path>`) and endpoints (`ep:<family>:<address>`).
A process whose parent is not in the capture gets an explicit
`proc:unknown-parent-of:p<N>` node ("capture starts at its exec" or "first seen
mid-life"), and a signal or ptrace target with no live instance in the capture gets
`proc:pid:<pid>`. A process label shows its runtime-resolved image (see
[Findings](#findings)). Edges are aggregated by `(from, to, kind, relation, outcome)` and each
is anchored to at least one event. `relation` is `direct` for literally recorded links,
`derived` for descriptor-table, cwd and PID-to-instance resolution, `unknown` for
unknown parents and missing spawn events. A `connected` edge has relation `derived` when
the runtime resolved a pending non-blocking connect's outcome from a later event:
`getsockopt(SO_ERROR)` reporting an error, or reporting 0 after the socket was reported
writable or carried data, or a later connect on the same descriptor failing with `EISCONN`.
Its outcome is the resolved outcome, it is anchored to the connect event, and the resolver
is in the operation's `supporting` events, not in the edge's events. The resolving
`EISCONN` connect has its own `direct` `failed` edge, and an unresolved pending connect
stays `direct` `pending`. An edge anchored on a record with the note `ambiguous_pid_reuse`
has relation `unknown`. A process label does not use an ambiguous exec:
`<image> (a later exec record is ambiguous)` (`<image> (inherited; …)` without an own
earlier exec, `? (image unknown; …)` without any earlier image). The next instance of that
PID shows `? (image unknown)` until its own exec. A process whose newest `exe_chain` entry
is `?` is labelled `? (image unknown)` even when its record's executable names an earlier
program. A completed or failed in-kernel transfer or reflink clone also draws a `read`
edge to its source file (see [Transfers](#transfers)). A `signaled` edge goes to the
instance the target PID names (for `pidfd_send_signal`, the PID the runtime resolves
behind the descriptor); a group kill or `kill(-1, ...)` (a target of 0 or less) draws no
edge. Thread clones never create process nodes; a reused PID
resolves to the instance alive at the event. DOT output escapes every ID and
label with `runfoil_core::text::escape_dot`; failed edges are dashed, unresolved ones
dotted.

## Privacy

Rendered text (titles, statements, symptoms, graph labels) is built only from paths,
endpoints, program names, system call names, errno names, signal names, process and event
IDs, PIDs, exit statuses and byte counts. Argument vectors, environment values and
read/write/send payloads are never rendered, even when the evidence was not redacted.
Paths and endpoints are untrusted text: consumers render them through `runfoil_core::text`.

## Limitations

* Causality is never observed; root causes are correlations or hypotheses.
* Whether a file is required, what a payload contained and what an error message said are
  not in the trace.
* Fallback detection matches file names only: an unrelated file with the same name at
  another location counts as a fallback, and a related name counts only as a possible
  fallback.
* A plain rename onto a path the trace never accessed may have replaced a file that
  existed before the capture; RF-B004 still reports it, saying no earlier access was seen.
* A signal sender is recognized only from a traced signal call or the delivery record's
  `si_pid`; a signal sent by an untraced process without a delivery record is not
  attributed, and a group kill reaches an instance only when the recorded
  `setsid`/`setpgid`/`setpgrp` calls and spawns establish its group (a group set before
  the capture is unknown).
* A non-blocking connect is resolved only by `getsockopt(SO_ERROR)` (an error value, or 0
  after `poll`/`select`/`epoll` reported the socket writable or data was transferred on it),
  or shown established by a later `connect` on the same descriptor that returns `EISCONN`;
  readiness alone, and `SO_ERROR` 0 alone, are not proof of success, and an `EISCONN`
  connect never counts as a connection to the address it names.
* Which host name an address was resolved from is not recorded: a later connection to
  another host on the same port is only a possible address fallback; only two addresses
  of the same host (loopback in both families, or one IPv4 address in IPv4 and
  IPv4-mapped form) establish one.
* Memory-mapped I/O, operations by untraced processes and actions without system calls
  are invisible.
* Classification lists (sensitive files, configuration paths, temporary directories) are
  conservative path rules, not content inspection.
* A relative path whose working directory is unknown is stated literally (`./...`) and the
  missing base is reported as missing context.

## Negative controls

Each rule has positive, negative and incomplete-evidence tests in
`crates/runfoil-analysis/tests/diagnostic_rules.rs` and
`crates/runfoil-analysis/tests/behavioral_rules.rs`. The acceptance tests
(`tests/acceptance.rs`) check the synthetic fixtures against their hand-written labels:
the known-good run is a negative control (its optional per-user configuration probe is an
info observation, never a root cause, and no finding is high severity), and a variant
with the product name replaced must produce the same findings with renamed targets.
Product code contains no fixture names, scenario IDs or marker values.

## Adding a rule

1. Pick the next free ID in the right family (`RF-D###` diagnostic, `RF-B###`
   behavioral). Never reuse or renumber an ID.
2. Add its constant and its `Spec` entry in `src/rules.rs`: title, kind, category (which
   fixes its rank group), prerequisites, outcome requirements including the negative
   control and the severity conditions, maximum severity, default confidence, benign
   explanations, limitations and next steps. Bump `RULESET_VERSION`.
3. Add the detector in `src/diagnosis/` (`failures.rs` for failure candidates,
   `lifecycle.rs` for process lifecycle, `behavior.rs` for behavior): loop over
   `ctx.rt.ops` or the process records once, group candidates by a key in a `BTreeMap`,
   push events with `Match::push_event` (the first becomes the anchor), set outcome,
   errno, severity and confidence from the evidence, and add a `Detail` variant for
   anything the text needs.
4. Add the draft (title, statement, why it matters, assumptions, alternatives, missing
   context, next steps). Statements must state the observation and its outcome
   literally, use `unknown` for unresolved outcomes, and render only paths, endpoints and
   symbols.
5. If the rule can explain an abnormal termination, give it a `Strength` tier and document
   it in the root-cause policy above; make sure its failures count as covered (see
   uncovered failures).
6. Add positive, negative (benign look-alike) and incomplete-evidence tests, update the
   catalog table in this document, and regenerate the schema examples with
   `RUNFOIL_BLESS_EXAMPLES=1 cargo test -p runfoil-analysis --test schemas`.
7. When changing an existing rule's matching or output meaning, bump its `version` and
   `RULESET_VERSION`.
