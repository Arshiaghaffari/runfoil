# ADR 0004: Live capture through an strace subprocess

- Status: accepted (2026-12-04)

## Context

Live capture must work as an unprivileged user on common Linux hosts, respect host ptrace
policy (Yama, containers, seccomp, LSMs), and produce the same evidence as offline import.

## Decision

Launch the system `strace` binary (`-f -ttt -T -y -s 256 -o <private spool>`, plus
`--kill-on-exit` when supported) in a new process group, then import the spool with the same
parser used by `runfoil import strace`. Runfoil never changes host policy.

## Alternatives considered

- Native ptrace backend in Rust: no external dependency and finer control, but a large
  amount of architecture-specific unsafe code and a second decoder to keep in sync.
  Deferred (P3, `docs/ROADMAP.md`).
- eBPF: lower overhead and system-wide visibility, but needs privileges (CAP_BPF/root),
  kernel-version-specific programs, and is a different observation model. Deferred (P3).

## Consequences

- One parser and one evidence path for live and offline data.
- Capture requires strace on the host; `runfoil doctor` reports its presence, version and
  ptrace policy hints.
- strace's own stderr is merged with the traced program's stderr; Runfoil separates
  lines starting with `strace: ` for diagnostics (a traced program could print such lines;
  this only affects failure classification).

## Migration cost

A native backend would emit the same evidence format, so consumers are unaffected.
