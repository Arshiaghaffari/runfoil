# Runfoil engineering baseline

This document keeps the **original baseline snapshot** taken before any source, test,
fixture or CI file was created. Later results live in
[`VERIFICATION.md`](VERIFICATION.md); this snapshot is not updated.

## Snapshot 2026-12-04 (pre-implementation)

### Source authority and location

| Item | Observed |
| --- | --- |
| Checkout named by the mission | `/srv/zafta-code/runfoil` — **not present** on the development host (`/srv` does not exist). |
| Maintainer instruction | Work locally in the session folder for now (maintainer reply, 2026-12-04). |
| Working tree used | The session folder (referred to as `<repo>` in all records). |
| Starting contents of `<repo>` | Empty directory: no files, no `.git`, no manifests. |
| Git state at start | Not a Git repository. `git init -b main` was run after this snapshot; no commits exist (no Git identity is configured, so source identity is recorded as Git tree hashes). |
| Remotes | None. |
| Repository instructions (`CLAUDE.md`, `CONTRIBUTING.md`, etc.) | None present. |
| License / authorship material | None present. No license may be assumed; see "Maintainer decisions" below. |

### Inventory results

Every item the mission asked to inventory was absent from the starting tree:
workspace members, `Cargo.toml`/`Cargo.lock`, toolchain file, MSRV declaration, source
modules, public interfaces, feature flags, CLI help, tests, fixtures, CI, containers,
scripts, licenses, security policy and TODOs.

Historical leads that could **not** be verified, because no prior code exists here:

- the reported count of "about 89 tests" — 0 tests exist in the starting tree;
- historical CLI names (`capture`, `import strace`, `inspect`, `diff`, `diagnose`,
  `graph`, `fingerprint`, `baseline`, `verify`, `report`, `doctor`, `version`, export) —
  treated as the intended interface, not as an established one;
- any prior evidence format — there is no starting binary, so no compatibility evidence
  file could be retained. The first candidate's v1 evidence fixture is frozen instead
  (see `VERIFICATION.md`).

Because there was no code, no trace from ingestion to finding could be followed, and no
duplicate parsing, panics, unsafe blocks, resource growth, secret exposure or missing
advertised features could be identified. **Demonstrated defects at baseline: none (no
code). Suspected risks: none attributable to code.**

### Baseline gate results (starting tree, working directory `<repo>`)

| Command | Exit | Result |
| --- | --- | --- |
| `cargo fmt --all -- --check` | 1 | `could not find Cargo.toml` |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | 101 | `could not find Cargo.toml` |
| `cargo test --workspace --all-targets --all-features --locked` | 101 | `could not find Cargo.toml` — 0 tests |
| `cargo build --release --locked` | 101 | `could not find Cargo.toml` |
| `cargo doc --workspace --no-deps --all-features --locked` | 101 | `could not find Cargo.toml` |

No project-specific checks existed.

### Environment

| Item | Value |
| --- | --- |
| OS | macOS 27.2.1 (Darwin 27.2.0) |
| Architecture | arm64 (Apple M4, 10 cores, 16 GiB) |
| Rust | rustc 1.99.1 (2026-10-13), cargo 1.99.1, stable-aarch64-apple-darwin; only target installed: `aarch64-apple-darwin` |
| Cargo tools | clippy, rustfmt, miri present; cargo-audit, cargo-llvm-cov, cargo-fuzz, SBOM tools **not installed** |
| strace / ptrace | **Unavailable.** `strace` is not installed and macOS has no ptrace-based strace. Linux live capture cannot be exercised on this host. |
| Containers / VMs | None installed (no docker, podman, colima, lima, orbstack). |
| Other tools | git 2.54.0, python3 3.13.5, jq, shasum/sha256sum, BSD tar |
| Network | crates.io index and GitHub reachable (used for crates.io dependencies and the RustSec advisory database only). |

### Consequences for the plan

1. The whole product must be built from scratch. "Preserve existing CLI names" cannot be
   checked against a prior implementation; the names in the mission become the specification.
2. Offline import, analysis and packaging can be built and tested on macOS arm64.
3. Live capture can be implemented and tested against a stand-in tracer, but the
   **real Linux live gate is blocked on this host**. Linux x86_64 (the primary target) can
   at most be cross-compiled here, which supports a compile claim only.
4. Strace fixtures cannot be recorded here; packaged fixtures are hand-written in strace
   output syntax and are labelled **synthetic**.

### Priority plan built from this baseline

| Priority | Work | Notes from baseline |
| --- | --- | --- |
| P0 | Broken build (no workspace exists). Every later P0 class (misattribution, fabricated success, crashes, leaks, unsafe writes) is designed against from the start, with regression tests. | No pre-existing defects to reproduce. |
| P1 | Workspace and crates: core model, strace import, evidence bundle and `verify`, runtime reconstruction, graph, rules and diagnosis, normalization/diff/fingerprint/baseline, reports, JSONL export, live capture, CLI, offline acceptance runner. | All built from scratch. |
| P2 | Lab (`research/`), benchmarks, fuzz targets, documentation, CI workflow files, security review, packaging and archive smoke test. | Tools (audit, coverage, fuzz) must be installed or recorded as unavailable. |
| P3 | Native ptrace/eBPF backends, detached signatures, more platforms. | Recorded in the roadmap. |

### Maintainer decisions recorded at baseline

- **License:** none present. The maintainer must choose one before any redistribution. Until then, the candidate archive cannot be cleared for redistribution (release blocker for publication, not for local verification).
- **Security contact:** none present; `SECURITY.md` must leave the reporting channel for the maintainer to fill in.
- **Authoritative checkout:** `/srv/zafta-code/runfoil` was unreachable; whether this local tree should replace or be merged into it is a maintainer decision.
