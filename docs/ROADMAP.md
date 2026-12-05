# Roadmap: proposals

This page lists proposals for work after 0.1.0. They are ideas with their motivation and
constraints, not commitments: there are no dates, no promised versions and no guarantee that
any of them will be done. Each would need a design decision (an ADR in [adr/](adr/)), tests,
and, where a persisted format changes, a new format version and a migration note
([CONTRIBUTING.md](../CONTRIBUTING.md)).

All items below are priority P3 (after correctness, robustness and documentation work).

## Keyed or signed manifests

**Problem.** The `runfoil-manifest/1` digest is an unkeyed SHA-256. It detects accidental
and careless modification, but anyone who can replace the evidence can also write a matching
manifest, so `provenance` is always `not_established`
([INTEGRITY.md](INTEGRITY.md)). The same holds for baseline content digests.

**Proposal.** A detached signature (or a keyed MAC for single-party workflows) over the
manifest bytes, written as an additional file next to the manifest. ADR 0002 already notes
that this can be added without changing the evidence format, and that v1 manifests stay
valid ([adr/0002-detached-manifest.md](adr/0002-detached-manifest.md)). `verify` would then
report provenance as established only for a valid signature by a key the operator trusts.

**Open questions.** Key management and distribution, which signature scheme or existing tool
to rely on, how to express trust in a key without a network, and how baselines and exports
would carry the same assurance.

## Capture backends: eBPF or seccomp user notification

**Problem.** Live capture runs the system `strace` as a subprocess
([adr/0004-strace-subprocess-capture.md](adr/0004-strace-subprocess-capture.md)). That keeps
one parser for live and offline data, but ptrace stops the program at every system call
(high overhead), requires `strace` on the host, and is Linux-only.

**Proposal.** Evaluate an additional backend that emits the same `runfoil-evidence/1`
documents:

* eBPF tracing: lower overhead and wider visibility, but needs privileges (`CAP_BPF` or root),
  kernel-version-specific programs and a different observation model (asynchronous events
  instead of stopped system calls);
* seccomp user notification: per-call interception without ptrace, but with its own
  semantics for which calls are observed and how arguments can be read safely;
* a native ptrace backend in Rust (listed in ADR 0004): no external dependency, at the cost
  of architecture-specific `unsafe` code and a second decoder.

**Constraints.** Runfoil must keep running as the invoking user by default and must never
change host policy. Any new backend needs its own live gate and must state its coverage
honestly in `capture.completeness`.

## More system calls

**Problem.** The importer classifies system calls with a fixed table of common x86_64 and
aarch64 names, and the runtime derives operations only from the calls listed in
`crates/runfoil-runtime/src/lib.rs`. Other calls are kept in bounded form but not
interpreted ([LIMITATIONS.md](LIMITATIONS.md)).

**Proposal.** Extend the family table and the runtime operation table where a call carries
diagnostic value (for example more `*at` variants, `io_uring` setup, `fanotify` and
`inotify`, mount and namespace calls), each with parser tests on synthetic lines and, where
possible, on traces recorded from real programs. New operation kinds change normalization,
so they would come with a new normalization profile version.

## SARIF output, only if findings gain artifact locations

**Problem.** SARIF is designed around results located in artifacts (files with regions).
Runfoil findings point at trace events and raw input lines, not at source code.

**Proposal.** Consider a SARIF export only if findings gain meaningful artifact locations,
for example the raw trace file with line and byte regions from the event source spans, and
only if a consumer needs it. Until then the native `runfoil-export/1` JSONL is the
machine-readable output ([OUTPUTS.md](OUTPUTS.md)).

## Linux distribution packages

**Problem.** Runfoil is distributed only as a source tree and a locally built candidate
archive.

**Proposal.** Packages for common Linux distributions (for example `.deb` and `.rpm`), with
the binary, completion scripts and documentation, and a dependency on `strace` only as a
recommendation (offline analysis does not need it).

**Prerequisites.** A passing live gate on the target distributions and a published
release process with checksums (and, ideally, signatures). Neither exists yet. (The license,
MIT OR Apache-2.0, is in place.)

## Not proposed

These are outside the project's scope as a defensive, offline, evidence-first tool, and are
not on this list: blocking or enforcement, remote collection or a fleet service, telemetry,
and attack-technique labels that cannot be verified from a trace.
