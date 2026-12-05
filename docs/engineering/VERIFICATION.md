# Verification record

## Checkpoint (top)

- **State:** release 0.1.0 prepared on branch `release/0.1.0` and merged into `main`. Code
  tree `df34bc29b7edcdaf17435e2810ec2108c8ae4611` (commit `3b91f4b`): every
  local gate passes on macOS arm64, and the CI workflow passes every job on GitHub-hosted
  Linux x86_64 runners (run 47531918371), including the live capture gate with the binaries
  from both licensed Linux archives
  ([Linux and reproducibility pass](#linux-and-reproducibility-pass-code-tree-df34bc29-2026-12-05)).
- **Verdict:** **LOCAL CANDIDATE VERIFIED** for code tree `df34bc29`. The earlier blockers
  are closed: Linux x86_64 executed (rows 69 to 80), macOS binaries reproducible across build
  directories (row 67), hosted CI run (rows 68 to 80). Reproducibility holds per build-host
  type (row 81).
- **Maintainer decisions:** made on 2026-12-05: license MIT OR Apache-2.0, with the MIT
  copyright line naming "The Runfoil Authors"; the repository is made public and 0.1.0 is
  published as a public GitHub release from `main`; vulnerability reports go through
  GitHub's private vulnerability reporting (`SECURITY.md`); feedback through GitHub issues
  and Discussions. Still open: a contact for conduct reports in `CODE_OF_CONDUCT.md`.
- **Publication pass:** history audit, CI fuzzing on Linux and a full CI repeat (rows 82 to
  85): all pass. The repository was then recreated for publication with unchanged trees, and
  run 47557962530 of the public repository repeated every gate (row 86,
  [Public repository](#public-repository-2026-12-05)).
- **Next exact step:** the release procedure in `docs/engineering/RELEASING.md` (in the
  source repository; not packed into the archives).

Tested-source identity is recorded as the Git tree hash of the working tree
(`git add -A && git write-tree`); for commits it equals `git rev-parse COMMIT^{tree}`. The
first commit (`35c3d70`, tree `44c0e159`) was made on 2026-12-05; rows 1 to 62 predate it. `<repo>` is the session working directory; `$HOME`-relative build directories
keep build output out of the synced folder. Receipts are sanitized: `<repo>` replaces the
checkout path, `~` the home directory.

## Source identity

| Item | Value |
| --- | --- |
| Code tree of the Linux pass (2026-12-05, rows 63 to 81) | `df34bc29b7edcdaf17435e2810ec2108c8ae4611`, commit `3b91f4b` on `release/0.1.0`. Differs from the packaged tree `9debddc2` in code paths by the inode-reuse fixes in the tests of `crates/runfoil-core/src/io.rs` and `crates/runfoil-evidence/src/bundle.rs` (documentation comments and test code only), `scripts/live-gate.sh` (default signal actions for the background captures), `scripts/build-release.sh` (`-oso_prefix` for Apple targets) and `.github/workflows/ci.yml`. |
| Licensed code tree (2026-12-05, rows 41 to 54) | `afbb92bcaa53398361a114bab13968e8eafa9a68`. Differs from `40ad6552` in code paths only by the license declaration (one line in each of the 11 Rust manifests), `deny.toml` (workspace crates license-checked), the CI packaging step, the supplied texts in `packaging/third-party-licenses/`, the notice-file header in `packaging/runfoil_archive.py` (names supplied components; one new script test), and a comment and an output label in `scripts/sbom.sh` and `packaging/sbom_check.py`. |
| Code tree of the release candidate (2026-12-04, rows 7 to 29) | `40ad6552a68b6aefc44de41b0d2fffccd8f9360f` |
| What changed after `40ad6552` (2026-12-04 packaging) | records only: this file, `docs/security/SECURITY_REVIEW.md`, `docs/engineering/{MEASUREMENTS,SUPPLY_CHAIN}.md`, `research/` results, reports and READMEs, `research/lab/run_lab.py` (a `--quiet-host` flag that changes only the timing note text). `git diff --stat 40ad6552 <packaged tree> -- crates schemas fixtures Cargo.toml Cargo.lock rust-toolchain.toml fuzz scripts packaging` is empty. |
| Packaged tree | recorded outside the archive, in the package receipt (`receipt.json`, `source.identity`) and in the post-packaging addendum below |
| `Cargo.lock` SHA-256 | `57752efc55f91f2439f1dfadc8f536e5787d8d10de6bb1a724bdcd120dd169a2` |
| Toolchain | `rustc 1.99.1 (58cf8f9c3 2026-10-13)` pinned in `rust-toolchain.toml`; MSRV 1.88.0; fuzzing `nightly-2026-12-03` |
| Hosts | local: macOS 27.2.1, arm64 (Apple M4, 10 cores, 16 GiB); no Linux, no strace, no container runtime, no root. CI (rows 68 to 80): GitHub-hosted `ubuntu-24.04` x86_64 runners, Ubuntu 24.04.5 LTS, kernel 7.0.0-1018-aws, 2 cores, strace 6.8, Yama `ptrace_scope` 1 |
| Candidate binaries | macOS, tree `df34bc29`, `scripts/build-release.sh --target-dir ~/.cache/runfoil/target-final`: `runfoil` SHA-256 `a6f7ee292ea66f548c12e596bf09e0821138efad3078c935ed8cc55ee8d8a17f`, `runfoil-acceptance` `d135f6fbe2a3708b2a7402b9837a20791189b60d8c48e94a9fed60419e7e9a83` (row 67). Linux, built by CI: `x86_64-unknown-linux-gnu` `runfoil` `a1f246ab6d496e9e1edce0aa18adff6e60e2fb9bbb16f2d042466d33327501e1`, `runfoil-acceptance` `12ad2445b9738eb4e79480b6e059684bf53e5423520c22b64d4f624c2145c50d`; `x86_64-unknown-linux-musl` `runfoil` `85e4e1626a3d85ef9997ff426b6639dc6602a1bc3a81a9bab6f1f9f8c5cda6b8`, `runfoil-acceptance` `9796b3c31a7e5774cc2881d59426c44c4d356d7bd22c7d9a0c2746bc004205a2` (rows 73, 75, 80). Earlier: rebuilt from `afbb92bc` with byte-identical results (row 52) |

## Gate records

Status values: `PASS`, `FAIL`, `BLOCKED` (could not run here; the reason and the way to
close it are given) and `DEFERRED` (explicitly optional). Receipts for rows 7 to 20 are in
`docs/engineering/receipts/2026-12-04-rc/` (one log per gate with tree, `Cargo.lock`
digest, command, exit code and duration, plus the last 60 lines of output).

### History (before the release candidate)

| # | Date | Source (tree) | Command (cwd `<repo>`) | Expected | Actual | Exit | Evidence |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | 2026-12-04 | empty tree | baseline cargo gates | n/a | no `Cargo.toml` | 1/101 | [BASELINE.md](BASELINE.md) |
| 1 | 2026-12-04 | core-only skeleton | `cargo test -p runfoil-core` | pass | 22 passed, 0 failed | 0 | console |
| 2 | 2026-12-04 | `fc576a01` | `cargo fmt --all -- --check` | clean | clean | 0 | console |
| 3 | 2026-12-04 | `fc576a01` | `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | no warnings | no warnings | 0 | console |
| 4 | 2026-12-04 | `fc576a01` | `cargo test --workspace --all-targets --all-features --locked` | pass | 712 passed, 0 failed, 0 ignored | 0 | console |
| 5 | 2026-12-04 | `fc576a01` | `cargo build --release --locked` | builds | built `runfoil` (aarch64-apple-darwin) | 0 | console |
| 6 | 2026-12-04 | `fc576a01` | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked` | no warnings | no warnings | 0 | console |

Between rows 6 and 7, four review and fix waves changed the source; their findings and
fixes are in [SECURITY_REVIEW.md](../security/SECURITY_REVIEW.md).

### Release candidate (code tree `40ad6552`, 2026-12-04)

All commands run from `<repo>` with `CARGO_TARGET_DIR=~/.cache/runfoil/target` unless the
row says otherwise.

| # | Gate | Command | Expected | Actual | Exit | Status | Receipt |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 7 | format | `cargo fmt --all -- --check` | clean | clean | 0 | PASS | `01-fmt.log` |
| 8 | lint (host) | `cargo clippy --workspace --all-targets --all-features --locked --offline -- -D warnings` | no warnings | no warnings | 0 | PASS | `02-clippy.log` |
| 9 | lint (Linux, compile only) | same with `--target x86_64-unknown-linux-musl` | no warnings | no warnings | 0 | PASS | `03-clippy-linux-musl.log` |
| 10 | tests (1.99.1) | `cargo test --workspace --all-targets --all-features --locked --offline --no-fail-fast` | all pass | 70 test targets, 1143 passed, 0 failed, 0 ignored | 0 | PASS | `04-test.log`, `test-totals.txt` |
| 11 | release build | `cargo build --release --locked --offline` | builds | built | 0 | PASS | `05-release.log` |
| 12 | rustdoc | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked --offline` | no warnings | no warnings | 0 | PASS | `06-doc.log` |
| 13 | MSRV tests | `CARGO_TARGET_DIR=~/.cache/runfoil/target-msrv cargo +1.88.0 test --workspace --all-targets --all-features --locked --offline` | all pass | 70 test targets, 1143 passed, 0 failed, 0 ignored | 0 | PASS | `07-msrv-test.log`, `test-totals.txt` |
| 14 | secret scan (tracked) | `git ls-files -z \| python3 -I -B scripts/secret-scan.py --allowlist packaging/secret-scan-allowlist.txt --files-from - --report-unused` | 0 findings | 0 findings, no unused allowlist entry | 0 | PASS | `08-secret-scan.log` |
| 15 | fuzz library tests | `cd fuzz && cargo +nightly-2026-12-03 test --locked --offline --lib` | pass | pass | 0 | PASS | `09-fuzz-lib.log` |
| 16 | offline acceptance | `~/.cache/runfoil/target/release/runfoil-acceptance --cli ~/.cache/runfoil/target/release/runfoil --fixtures fixtures/acceptance --schemas schemas` | all pass | 61 passed, 0 failed | 0 | PASS | `10-acceptance.log` |
| 17 | script tests | `python3 -I -B -m unittest discover -s scripts/tests -t scripts/tests -v` | pass | pass | 0 | PASS | `11-script-tests.log` |
| 18 | links | `packaging/check_links.py --self-test`, then over every tracked `*.md` and `*.rs` with `--code-paths` | 0 broken | 0 broken | 0 | PASS | `12-links.log` |
| 19 | advisories | `cargo audit --deny warnings` (advisory database commit `8dd68b7c`, fetched 2026-12-04, 1597 advisories) | no warning | 142 crates, no vulnerability, unmaintained, unsound or yanked warning | 0 | PASS | `13-audit.log` |
| 20 | licenses, bans, sources | `cargo deny --locked check` | ok | `advisories ok, bans ok, licenses ok, sources ok`; 5 duplicate-version warnings | 0 | PASS | `13-deny.log` |
| 21 | candidate build | `scripts/build-release.sh --target-dir ~/.cache/runfoil/target-final` | builds, no host path in binaries | built; host-path check clean; digests in [Source identity](#source-identity) | 0 | PASS | console |
| 22 | lab (15 scenarios) | `research/run-lab.sh --cli ~/.cache/runfoil/target-final/release/runfoil --quiet-host` | every scenario passes | 15 pass, 0 fail, 0 blocked; 518 of 518 mandatory checks; 5 of 25 advisory checks not passed (documented) | 0 | PASS | `research/lab/results/results.md` |
| 23 | benchmarks | `research/bench/run-bench.sh --cli ~/.cache/runfoil/target-final/release/runfoil --out research/bench/results --work <scratch>/benchwork --note "…"` | all measurements complete, identical output every run | 3 sizes × 8 commands, 1 warm-up + 5 runs each, every output identical; scaling exponents 0.93 to 1.00 | 0 | PASS | `research/bench/results/summary.md` |
| 24 | live tracing overhead | measured by the benchmark harness when `runfoil doctor` reports capture ready | measured | unavailable: no Linux, no strace (`doctor` capture status `unavailable`; probe exit 5 `tracer_not_found`) | n/a | BLOCKED | `research/bench/results/summary.md` |
| 25 | fuzzing | CI fuzz job steps from `fuzz/` with `nightly-2026-12-03` and cargo-fuzz 0.13.2: `fetch --locked`, `test --locked --lib`, `fuzz build`, replay of every seed and regression input (`-runs=0 -max_len=4194304`), then 120 s per target (`-seed=1 -rss_limit_mb=2048 -timeout=10`, corpora and artifacts in `<scratch>`) | no crash, every replay exits 0 | 10 library tests passed; 74 committed inputs replayed, all exit 0; 6 targets, 8,495,389 executions, 0 crashes, 0 timeouts, 0 artifacts; seeds unchanged | 0 | PASS | `docs/engineering/MEASUREMENTS.md` A.8 |
| 26 | coverage | `PROPTEST_DISABLE_FAILURE_PERSISTENCE=1 cargo llvm-cov --workspace --all-features --locked --offline --no-fail-fast`, reports with `cargo llvm-cov report` | core crates ≥ 85 % lines | tests 1143 passed, 0 failed; core six crates 24247 / 25113 = 96.55 % lines (production 95.84 %), workspace 95.56 %. `llvm-profdata` crashed on 7 of 761 raw profiles, which were set aside (their coverage is omitted) | 1, then 0 | PASS | `docs/engineering/MEASUREMENTS.md` B.4 |
| 27 | SBOM | `scripts/sbom.sh --out <scratch>/sbom-host --target aarch64-apple-darwin` and `--target x86_64-unknown-linux-musl`; host run repeated | valid CycloneDX 1.5, reproducible | both targets valid (purls, licenses, dependency closure, no host path); repeat byte-identical; digests in the security review | 0 | PASS | [SECURITY_REVIEW.md §5](../security/SECURITY_REVIEW.md#5-dependency-and-supply-chain-review) |
| 28 | SBOM for `x86_64-unknown-linux-gnu` | `scripts/sbom.sh --target x86_64-unknown-linux-gnu` | valid | not generated: that target's standard library is not installed here, and installing it needs the network. The musl SBOM has the same number of crates.io components (38 and 75) as the gnu SBOM of the fix round in [SUPPLY_CHAIN.md](SUPPLY_CHAIN.md#sbom). Close it with the CI `sbom` job or on a host that has the target | 2 | BLOCKED | console |
| 29 | Linux x86_64 cross-build (compile claim only) | `scripts/build-release.sh --target-dir ~/.cache/runfoil/target-final --target x86_64-unknown-linux-musl` | builds, static, no host path | built in 45 s; both binaries static-pie x86-64 ELF; host-path check clean; `runfoil` 5,501,216 B, SHA-256 `1254ab978922e6444e242cda1ee5f68bf5e04205fae37682b296e35a655fc42f`; `runfoil-acceptance` 6,788,184 B, SHA-256 `e891eca2bf527a6d601f1bc0d82a9299fc8d38dfb5f3acf50ed99751ae90f85e`. Not executed | 0 | PASS (compile only) | console |

### License pass (code tree `afbb92bc`, 2026-12-05)

The maintainer chose MIT OR Apache-2.0. The gates of rows 7 to 20 were rerun on the code
tree `afbb92bcaa53398361a114bab13968e8eafa9a68` (`Cargo.lock` unchanged), from `<repo>` with
`CARGO_TARGET_DIR=~/.cache/runfoil/target` unless the row says otherwise. Receipts (same
format as rows 7 to 20) are in `docs/engineering/receipts/2026-12-05-licensed/`.

| # | Gate | Command | Expected | Actual | Exit | Status | Receipt |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 41 | format, lint (host and `x86_64-unknown-linux-musl`) | commands of rows 7 to 9 | clean, no warnings | clean, no warnings | 0 | PASS | `01-fmt.log`, `02-clippy.log`, `03-clippy-linux-musl.log` |
| 42 | tests (1.99.1) | command of row 10 | all pass | 70 test targets, 1143 passed, 0 failed, 0 ignored | 0 | PASS | `04-test.log`, `test-totals.txt` |
| 43 | release build, rustdoc | commands of rows 11 and 12 | builds, no warnings | built, no warnings | 0 | PASS | `05-release.log`, `06-doc.log` |
| 44 | MSRV tests | command of row 13 | all pass | 70 test targets, 1143 passed, 0 failed, 0 ignored | 0 | PASS | `07-msrv-test.log`, `test-totals.txt` |
| 45 | secret scan (tracked) | command of row 14 | 0 findings | 473 files, 0 findings, 292 allowlisted, no unused allowlist entry | 0 | PASS | `08-secret-scan.log` |
| 46 | fuzz library tests | command of row 15 | pass | pass | 0 | PASS | `09-fuzz-lib.log` |
| 47 | offline acceptance | command of row 16 | all pass | 61 passed, 0 failed | 0 | PASS | `10-acceptance.log` |
| 48 | script tests | command of row 17 | pass | 36 tests OK (one new: the notice header names the supplied texts) | 0 | PASS | `11-script-tests.log` |
| 49 | links | command of row 18 | 0 broken | 250 files, 700 links, 1 broken: `docs/engineering/SUPPLY_CHAIN.md` linked its section for this pass before that section was written. Fixed in the packaged tree and rerun after the freeze | 1 | FAIL (fixed) | `12-links.log` |
| 50 | advisories | `cargo audit --deny warnings` (advisory database fetched 2026-12-05, commit `7720381b`, 1617 advisories) | no warning | 142 crates, no vulnerability, unmaintained, unsound or yanked warning | 0 | PASS | `13-audit.log` |
| 51 | licenses, bans, sources | `cargo deny --locked check`, now with the workspace crates license-checked (`[licenses.private] ignore = false`) | ok | `advisories ok, bans ok, licenses ok, sources ok`; the same 5 duplicate-version warnings as row 20 | 0 | PASS | `13-deny.log` |
| 52 | candidate binaries | `cargo clean --release -p` for the 10 workspace crates in `~/.cache/runfoil/target-final` (host and musl), then `scripts/build-release.sh --target-dir ~/.cache/runfoil/target-final` with and without `--target x86_64-unknown-linux-musl` | builds, no host path | all 10 crates recompiled for each target; host-path check clean; all four binaries **byte-identical** to rows 21 and 29 | 0 | PASS | `14-candidate-build.log` |
| 53 | SBOM | command of row 27 for both targets, host repeated | valid, reproducible | both valid; every workspace component and the described package carry `MIT OR Apache-2.0` ("workspace components without a license: none"); repeat byte-identical; digests in [SECURITY_REVIEW.md §5](../security/SECURITY_REVIEW.md#5-dependency-and-supply-chain-review) | 0 | PASS | `15-sbom.log` |
| 54 | lab, benchmarks, fuzzing, coverage | not rerun | n/a | carried over from rows 22, 23, 25 and 26: the binaries they measured are byte-identical (row 52), and the only change to Rust inputs is the license line in each manifest (`fuzz/Cargo.toml` included) | n/a | PASS (carried over) | rows 22 to 26 |

The texts for the components that ship none were collected with read-only downloads of
public files: two standard-library crates from crates.io (checksums verified against the
Rust 1.99.1 `library/Cargo.lock`), one repository `LICENSE` from GitHub at a fixed commit,
and musl's `COPYRIGHT` at tag `v1.2.5`; `cargo audit` fetched the advisory database. Nothing
was uploaded. Sources and digests: `packaging/third-party-licenses/README.md`.

### Linux and reproducibility pass (code tree `df34bc29`, 2026-12-05)

The repository was pushed to GitHub on 2026-12-05 with the maintainer's authorization
(private at first), and the CI workflow (`.github/workflows/ci.yml`) ran on
GitHub-hosted `ubuntu-24.04` x86_64 runners (Ubuntu 24.04.5 LTS, kernel 7.0.0-1018-aws, 2
cores, strace 6.8 from the distribution, Yama `ptrace_scope` 1). The first runs found three
Linux-only failures, fixed on branch `release/0.1.0`:

* A test assumed that a file created after another was deleted gets another inode. Linux
  file systems reuse the freed inode at once, so device and inode identify only files that
  exist at the same time. The tests now keep the original open, and the limitation is
  documented (`FileIdentity` in `runfoil-core`, the bundle writer, [INTEGRITY.md](../INTEGRITY.md)
  step 4).
* `scripts/live-gate.sh`: a non-interactive shell starts background jobs with `SIGINT` and
  `SIGQUIT` ignored, and Runfoil keeps a signal ignored at startup ignored, so the `quit`
  case could not interrupt its capture. The gate now starts captures with both signals at
  their default action (`env --default-signal`, or `python3`).
* Coverage: tests run `runfoil` under umasks that remove the owner's bits, and the profiling
  runtime wrote 7 of 761 raw profiles unreadable to their owner; `llvm-profdata merge`
  crashed on them (SIGILL). The job now restores owner read/write before merging.

Two packaging changes followed from the results: CI also builds, packages and tests the
static `x86_64-unknown-linux-musl` archive and runs the Linux gates of this record with the
binaries extracted from both archives; and `scripts/build-release.sh` passes `-oso_prefix`
to the Apple linker, which makes the macOS binaries independent of the build directory.

The code tree of this pass is `df34bc29b7edcdaf17435e2810ec2108c8ae4611` (commit `3b91f4b`,
`Cargo.lock` unchanged, SHA-256 `57752efc…`). Local receipts (same format as rows 7 to 20)
are in `docs/engineering/receipts/2026-12-05-linux-pass/local/`; the CI receipts there
(`ci-<run id>/`) hold the result lines of each job log, without timestamps.

| # | Gate | Where | Expected | Actual | Status | Receipt |
| --- | --- | --- | --- | --- | --- | --- |
| 63 | format, lint (host and musl), release build, rustdoc | this host, commands of rows 7 to 12 | clean | clean, no warnings | PASS | `local/01`–`03`, `05`, `06` |
| 64 | tests (1.99.1) and MSRV tests (1.88.0) | this host, rows 10 and 13 | all pass | 70 test targets, 1143 passed, 0 failed, 0 ignored, for each toolchain | PASS | `local/04-test.log`, `local/07-msrv-test.log`, `local/test-totals.txt` |
| 65 | secret scan, fuzz library tests, acceptance, script tests, links | this host, rows 14 to 18 | 0 findings, pass | 496 files, 0 findings, 297 allowlisted; fuzz lib pass; 61 passed, 0 failed; 36 tests OK; 250 files, 716 links, 0 broken | PASS | `local/08`–`12` |
| 66 | advisories, licenses, bans, sources | this host, rows 50 and 51 (advisory database fetched 2026-12-05, 1617 advisories) | no warning, ok | 142 crates, no warning; `advisories ok, bans ok, licenses ok, sources ok` | PASS | `local/13-audit.log`, `local/13-deny.log` |
| 67 | macOS binaries independent of the build directory | this host: the same source built in two fresh target directories, and from `<repo>` into a third | byte-identical | `runfoil` `a6f7ee29…` and `runfoil-acceptance` `d135f6fb…` identical in all three; `LC_UUID` present, signature verifies, binary runs. Closes the reproducibility failure of rows 35, 58 and 59 | PASS | `local/14-macos-reproducibility.log` |
| 68 | CI: `fmt`, `clippy`, `docs`, `source-scan` (secret scan, 36 script tests, links) | run 47531918371 | clean | clean; 496 files, 0 findings; 36 tests OK; 716 links, 0 broken | PASS | `ci-47531918371/{fmt,clippy,docs,source-scan}.log` |
| 69 | CI: tests on Linux (1.99.1, `--no-fail-fast`, plus doc tests) | run 47531918371 | all pass | 70 test targets, 1145 passed, 0 failed, 0 ignored (2 more than on macOS: Linux-only tests); doc tests 0 | PASS | `ci-47531918371/test.log` |
| 70 | CI: MSRV tests on Linux (1.88.0) | run 47531918371 | all pass | 70 test targets, 1145 passed, 0 failed | PASS | `ci-47531918371/msrv.log` |
| 71 | CI: coverage on Linux (`cargo llvm-cov` 0.9.2) | run 47531918371 (the merge failed in runs 47529840596 and 47531065694, see above) | report | 1145 passed under instrumentation; lines 95.51 %, regions 95.12 %, functions 93.77 % | PASS | `ci-47531918371/coverage.log`, `ci-47531065694/coverage.log` |
| 72 | CI: `cargo audit`, `cargo deny`, SBOM (`x86_64-unknown-linux-gnu`) | run 47531918371 | no warning, ok, valid | 1617 advisories, 142 crates, no warning; `advisories ok, bans ok, licenses ok, sources ok`; CycloneDX valid, `runfoil` 66 components, `runfoil-acceptance` 95, no workspace component without a license | PASS | `ci-47531918371/{audit,deny,sbom}.log` |
| 73 | CI: release build and acceptance, `x86_64-unknown-linux-gnu` | run 47531918371 | 61 pass | `runfoil` `a1f246ab…` (5,375,616 B), `runfoil-acceptance` `12ad2445…`; 61 passed, 0 failed | PASS | `ci-47531918371/release-candidate.log` |
| 74 | CI: licensed archive and smoke test, `x86_64-unknown-linux-gnu` | run 47531918371 | 10 steps pass | archive `f9cd5229…` (source `git-tree:df34bc29…`); **10 of 10 steps passed**, including acceptance (61 passed, 0 failed) and the README quickstart with the extracted binary | PASS | same |
| 75 | CI: static build, licensed archive and smoke test, `x86_64-unknown-linux-musl` | run 47531918371 | 10 steps pass | `runfoil` `85e4e162…` (5,500,520 B), `runfoil-acceptance` `9796b3c3…`; archive `a0276aa7…`; **10 of 10 steps passed** (closes row 61) | PASS | same |
| 76 | CI: live gate, binary built in the `live-gate` job | run 47531918371 (also runs 47529840596 and 47531065694) | 27 pass | `doctor` READY; **27 passed, 0 failed** in each run | PASS | `ci-47531918371/live-gate.log` |
| 77 | CI: live gate with `bin/runfoil` extracted from each archive | run 47531918371 | 27 pass each | gnu: **27 passed, 0 failed**; musl: **27 passed, 0 failed**; the `quit` case started through `env --default-signal` (closes row 62) | PASS | `ci-47531918371/release-candidate.log` |
| 78 | CI: Linux lab with the static binary | run 47531918371 | 15 pass | 15 pass, 0 fail, 0 blocked; 15 mission assertions hold (inputs are the synthetic scenarios) | PASS | `research/lab/results-linux-ci/` |
| 79 | CI: Linux benchmark (`--quick`) with live tracing overhead, static binary | run 47531918371 | completes | every measurement completed; import of 10,000 lines 0.383 s (25.6k events/s), verify 0.071 s. Live overhead: `shell-io-loop` 0.085 s direct, 7.593 s captured (×89.5; tracer 2.152 s for 160,111 events, the rest is import and writing); `shell-exec-loop` 0.090 s and 0.799 s (×8.85). Shared 2-core runner: indicative only | PASS | `research/bench/results-linux-ci/` |
| 80 | Linux binaries across runner jobs | runs 47529840596, 47531065694, 47531918371 (trees `d821340f`, `acd9cd7e`, `df34bc29`: no compiled source changed between them) | byte-identical | gnu `a1f246ab…`/`12ad2445…` and musl `85e4e162…`/`9796b3c3…` in all three runs; the `live-gate` job's own gnu build also `a1f246ab…` | PASS | `ci-*/release-candidate.log`, `ci-47531918371/live-gate.log` |
| 81 | musl binaries across host types | this host and run 47529840596, tree `d821340f` | identical, if the toolchain allows | not identical (macOS-built `runfoil` `687bf21a…`). Cause outside the project: Cargo hashes the host triple into the metadata of build scripts, proc macros and every crate that depends on them, and each host's `rust-lld` writes its own version string, which names the source location it was built from, into `.comment`. Reproducibility holds per build-host type | documented | `local/14-macos-reproducibility.log` |

**Release verdict for code tree `df34bc29`: LOCAL CANDIDATE VERIFIED.** Every required gate
passes on the identified source: on Linux x86_64, the primary target, the test suite (also
with the MSRV), offline acceptance, the archive smoke test of both licensed archives and
the live capture gate with the shipped binaries; on macOS arm64 the full local gate set;
advisory and license checks without a warning; and the security review with no critical,
high or medium finding open (20 low or info findings are open as accepted risks,
[SECURITY_REVIEW.md](../security/SECURITY_REVIEW.md) section 3.6). Lab results and live tracing
overhead are measured on Linux. Residual risks and limits are in
[LIMITATIONS.md](../LIMITATIONS.md) and [SECURITY_REVIEW.md](../security/SECURITY_REVIEW.md).
Publishing is a maintainer decision: the maintainer chose to publish version 0.1.0 as a
public GitHub release, from the tree recorded with the release.

### Publication pass (2026-12-05)

Before the repository was made public, the maintainer asked for a final publication pass:
an audit of the whole history, the CI fuzz job on Linux (which runs only on the weekly
schedule or on manual dispatch, and had not run on GitHub before), and the documentation for
the public release. Run 47552079047 was dispatched manually on commit `81be770` of
`release/0.1.0` (tree `9b8b3e44`) with `fuzz_seconds=300`, so it also repeated every other
job. Against the Linux pass tree `df34bc29`, that commit changes in code paths only comments
in `.github/workflows/ci.yml` and the text of `packaging/RELEASE_NOTES.md.in` (the archive's
release notes); `crates/`, `fuzz/`, `scripts/`, `schemas/`, `fixtures/` and `Cargo.lock` are
unchanged. The publication commit after it adds documentation and receipts only. CI receipts
are in `docs/engineering/receipts/2026-12-05-publication/ci-47552079047/`.

| # | Gate | Where | Expected | Actual | Status | Receipt |
| --- | --- | --- | --- | --- | --- | --- |
| 82 | CI fuzzing on Linux | run 47552079047, job `fuzz`: `nightly-2026-12-03` (rustc 1.102.0-nightly `064405c5f`), cargo-fuzz 0.13.2, AddressSanitizer build, 300 s per target (`-rss_limit_mb=2048`) | no crash, every replay exits 0 | fuzz library tests 10 passed; every committed seed and regression input replayed (83 runs over 7 corpora), all exit 0; executions per target: `baseline_parse` 4,894,389, `evidence_parse` 181,571, `fingerprint_parse` 9,737,160, `manifest_parse` 75,067, `pipeline` 8,653, `strace_import` 7,966; **14,904,806 in total, 0 crashes, 0 timeouts, 0 out-of-memory** | PASS | `ci-47552079047/fuzz.log` |
| 83 | CI: every other job on commit `81be770` | run 47552079047 | all pass | tests 1145 passed, 0 failed with 1.99.1 and with the MSRV 1.88.0; coverage lines 95.52 %, regions 95.12 %, functions 93.80 %; `gnu` binaries `a1f246ab…`/`12ad2445…` and `musl` binaries `85e4e162…`/`9796b3c3…`, byte-identical to row 80; both archives 10 of 10 smoke steps with acceptance 61 passed, 0 failed; live gate 27 of 27 with the job-built binary and with each archive's binary; lab 15 pass, 0 fail, 0 blocked; audit (1617 advisories, 142 crates) and deny ok; secret scan 0 findings; 36 script tests OK; 762 links, 0 broken | PASS | `ci-47552079047/*.log` |
| 84 | History audit before publication | this host, every commit of every branch (8 commits; `main`, `release/0.1.0`; no tags) | 0 findings | each commit tree: `scripts/secret-scan.py` with the allowlist and the maintainer's private e-mail address and the host names as forbidden literals, 0 findings; a pattern pass over all 542 distinct files found only synthetic or public values; commit messages, identities and pull request texts clean; nothing to revoke | PASS | [SECURITY_REVIEW.md](../security/SECURITY_REVIEW.md#6-secret-and-history-scan) |
| 85 | Install commands of README and INSTALLATION | this host, the `aarch64-apple-darwin` archive of tree `9b8b3e44` | as documented | checksum file verifies; the archive unpacks to `runfoil-0.1.0-<target>/`; `bin/runfoil version` prints 0.1.0; `bin/runfoil-acceptance` 61 passed, 0 failed | PASS | none (the commands are in [INSTALLATION.md](../INSTALLATION.md#download-a-release-archive)) |

The `audit` job log also shows a warning that `pin-project-lite` 0.2.17 is yanked: it comes
from `cargo install --locked cargo-audit`, that is from the lock file of the audit tool
itself, not from Runfoil's `Cargo.lock` (which does not contain the crate); the same line is
in the earlier run's receipt.

The verdict of the Linux pass stands for the publication commit: **LOCAL CANDIDATE
VERIFIED**. The CI runs of the release commit itself, and the digests of the published
archives, are recorded with the release, outside this file.

### Public repository (2026-12-05)

Before publication the repository was recreated. Its history was rewritten in commit
metadata only, the earlier copy was kept private, and the rewritten history was pushed to a
new public repository at the same address. Every tree, and with it every source identity
in this file, is unchanged; the commit IDs changed:

| Earlier commit | Public commit | Tree |
| --- | --- | --- |
| `15eefbb` | `35c3d70` | `44c0e159` |
| `b0cc0db` | `8f83a20` | `21e762b4` |
| `8024f4b` | `a46f9c0` | `d821340f` |
| `10295d3` | `4edb5f0` | `acd9cd7e` |
| `852e272` | `3b91f4b` | `df34bc29` |
| `619eb67` | `4234074` | `6036fab5` |
| `f8f6a50` | `b5bd6d4` | `6036fab5` |
| `671217d` | `81be770` | `9b8b3e44` |
| `2c675e4` | `4c71df5` | `91144429` |

The documents use the public commit IDs; the CI receipts keep the IDs that their runs
reported. The CI runs named in rows 68 to 83 (47528652751 to 47552079047) ran in the
earlier copy: their logs are not public, and the receipts under `docs/engineering/receipts/`
hold their result lines. Run 47557962530 of the public repository repeated every gate,
fuzzing included, on commit `4c71df5` (tree `91144429`; the code paths are those of row 82).
Receipts: `docs/engineering/receipts/2026-12-05-publication/ci-47557962530/`.

| # | Gate | Where | Expected | Actual | Status | Receipt |
| --- | --- | --- | --- | --- | --- | --- |
| 86 | Public repository: every CI job, fuzzing included | run 47557962530 (manual dispatch, `fuzz_seconds=300`) | all pass | tests 1145 passed, 0 failed with 1.99.1 and with the MSRV 1.88.0; coverage lines 95.54 %, regions 95.16 %, functions 93.82 %; `gnu` binaries `a1f246ab…`/`12ad2445…` and `musl` binaries `85e4e162…`/`9796b3c3…`, byte-identical to rows 80 and 83; both archives 10 of 10 smoke steps with acceptance 61 passed, 0 failed; live gate 27 of 27 with the job-built binary and with each archive's binary; lab 15 pass, 0 fail, 0 blocked; audit (1617 advisories, 142 crates) and deny ok; SBOM `runfoil` 66 components; secret scan 549 files, 0 findings; 36 script tests OK; 824 links, 0 broken; fuzzing 6 targets × 300 s: `baseline_parse` 8,906,801, `evidence_parse` 399,080, `fingerprint_parse` 18,335,677, `manifest_parse` 148,796, `pipeline` 16,467, `strace_import` 15,761 executions, **27,822,582 in total, 0 crashes, 0 timeouts, 0 out-of-memory**, every committed seed and regression input replayed (83 runs) with exit 0 | PASS | `ci-47557962530/*.log` |

## Release gates

This record is frozen with the source: it is part of the packaged tree, so it cannot
contain the digest of the archive that contains it. The results of the gates below that ran
after the freeze are recorded outside the archive, in the package receipt (`receipt.json`,
which also records the packaged tree as `source.identity`), the checksum file and the smoke
log, and in the post-packaging addendum that the repository copy of this record gains
afterwards.

| Gate | Status at freeze | Reason, and how it is closed |
| --- | --- | --- |
| Freeze the source | done | The packaged tree is `git write-tree` of the working tree with every change staged, taken after this record was written; `scripts/package.sh --source-id` refuses unless the working tree is exactly that tree. |
| Permission to redistribute | done (2026-12-05) | MIT OR Apache-2.0, chosen by the maintainer: `LICENSE-MIT`, `LICENSE-APACHE`, declared in `Cargo.toml` `[workspace.package]` and inherited by every crate. |
| Third-party license texts | done (2026-12-05) | Texts for the eleven linked components that ship none are supplied in `packaging/third-party-licenses/` with their provenance ([SUPPLY_CHAIN.md](SUPPLY_CHAIN.md#release-blockers)). |
| Licensed candidate archives (`scripts/package.sh --strict`, no `--local-unlicensed`): `aarch64-apple-darwin` and `x86_64-unknown-linux-musl` | run after the freeze | Results outside the archive and in the addendum. |
| Clean rebuild in a second directory, binary and archive hash comparison | run after the freeze | Results outside the archive and in the addendum. |
| Archive smoke test on this host (`scripts/smoke-archive.sh`) | run after the freeze | Results outside the archive and in the addendum. |
| Linux x86_64: archive smoke, offline acceptance, live gate, live overhead | done (2026-12-05, CI) | Rows 74 to 79, with the archives of the tree under test. |
| Hosted CI run | done (2026-12-05) | Run 47531918371, every job passed (rows 68 to 80). |
| macOS reproducibility across build directories | done (2026-12-05) | Row 67. |
| Release archives of the tagged tree | at release | Built by CI for the tagged commit (`x86_64-unknown-linux-gnu`, `x86_64-unknown-linux-musl`) and locally for `aarch64-apple-darwin`, each smoke-tested (`docs/engineering/RELEASING.md`). Their digests are published with the release, beside the archives. |

## Platform scope

| Platform | Built | Executed | Claim |
| --- | --- | --- | --- |
| Linux x86_64 (primary target), offline analysis | yes: `x86_64-unknown-linux-gnu` and static `x86_64-unknown-linux-musl`, on GitHub-hosted `ubuntu-24.04` runners | yes: tests (1.99.1 and MSRV 1.88.0), coverage, acceptance and quickstart from both archives, lab, benchmarks (rows 69 to 79) | verified on that runner type |
| Linux x86_64, live capture | same builds | yes: live gate 27/27 with each archive's binary and with a job-built binary, strace 6.8, Yama `ptrace_scope` 1 (rows 76, 77); tracing overhead measured (row 79) | verified on that runner type; other distributions, kernels and confinement (containers, seccomp, LSM policies) not tested |
| macOS arm64 (`aarch64-apple-darwin`), offline analysis | yes | yes: tests, acceptance, lab, benchmarks, archive smoke | verified on this host |
| macOS arm64, live capture | yes | `doctor` and capture refuse with exit 5 (`tracer_not_found`), as documented | live capture is Linux-only by design |
| Linux arm64, Windows | no | no | none |

## Linux x86_64 gates to run on an authorized host

These gates ran on GitHub-hosted runners on 2026-12-05 (rows 74 to 79, in CI's
`release-candidate` job). The commands below repeat them on another Linux x86_64 host.

Run on an authorized Linux x86_64 host with strace installed and ptrace permitted for the
invoking user (check with `runfoil doctor`), as a regular user. Copy over the
`x86_64-unknown-linux-musl` candidate directory written by `scripts/package.sh` (archive,
`.sha256` file and `receipt.json`) and a checkout of the packaged tree (the smoke test takes
its checking code from the source tree, never from the archive under test).

```sh
# 1. Verify the distributed bytes and run the archive smoke test (from the source checkout).
(cd DIST && sha256sum -c runfoil-0.1.0-x86_64-unknown-linux-musl.tar.gz.sha256)
scripts/smoke-archive.sh DIST          # exit 0 expected: checksum, members, extraction,
                                       # scan, links, acceptance, quickstart, post-run check

# 2. Live gate with the extracted binary (unpack into a fresh directory first).
X=$(mktemp -d) && tar -xzf DIST/runfoil-0.1.0-x86_64-unknown-linux-musl.tar.gz -C "$X"
R="$X/runfoil-0.1.0-x86_64-unknown-linux-musl"
"$R/bin/runfoil" doctor                 # capture should be ready or degraded
"$R/scripts/live-gate.sh" "$R/bin/runfoil"   # exit 0 expected; 5 = blocked (ptrace denied or no tracer)

# 3. Live tracing overhead and a Linux lab run (from the source checkout).
research/bench/run-bench.sh --cli "$R/bin/runfoil" --out bench-linux
research/run-lab.sh --cli "$R/bin/runfoil" --out lab-linux

# 4. Native gates (from the source checkout, with the pinned toolchain).
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-targets --all-features --locked
```

Record each exit code and the sanitized output next to the rows above. A live gate exit 5
is a `BLOCKED` result with the printed diagnostic, not a pass.

## Post-packaging addendum

Written after packaging, so it is not part of the packaged tree. The repository copy of
this record therefore differs from the packaged tree in this section and the checkpoint at
the top; the status lines in `docs/security/SECURITY_REVIEW.md` (extracted-archive scan) and
`docs/engineering/SUPPLY_CHAIN.md` (candidate archives) also changed, and the receipts under
`docs/engineering/receipts/2026-12-05-package/` were added.

**Packaged tree:** `9debddc21b3d5e659b1d2a75ada98d9824bf4274` (`Cargo.lock` SHA-256
`57752efc…`, toolchain 1.99.1, license MIT OR Apache-2.0). It differs from the licensed code
tree `afbb92bc` only in records: this file, `docs/engineering/SUPPLY_CHAIN.md`,
`docs/security/SECURITY_REVIEW.md`, `research/REPORT.md` and the receipts in
`docs/engineering/receipts/2026-12-05-licensed/`.

**Candidate directory (local, outside the repository):** `~/.cache/runfoil/release-candidate-9debddc2/`

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `aarch64-apple-darwin/runfoil-0.1.0-aarch64-apple-darwin.tar.gz` | 4,369,991 | `1a90e9f509ac8020ee27f43b3c92e91ea03f49fc8cd27fd84e7cbda0a47a55fd` |
| `x86_64-unknown-linux-musl/runfoil-0.1.0-x86_64-unknown-linux-musl.tar.gz` | 4,993,940 | `3a4fc087f10b45e3e7ba82e35077cdd30760ee78f91c81ed1a9815804fe5e375` |
| `runfoil-src-9debddc2.tar.gz` (`git archive` of the packaged tree, for the Linux gates) | 1,669,030 | `f58cc7dae3b2968e4abbecc94e83a157f3721392961203415b22352a3fbc73da` |

Each archive directory also holds its `.sha256` checksum file and `receipt.json` (members,
modes, digests, source identity, toolchain, redistribution status, third-party list). Copies
of both are in `docs/engineering/receipts/2026-12-05-package/`; the full sanitized
packaging, rebuild and smoke log is `release.log` there. The unlicensed archives of
2026-12-04 remain in `~/.cache/runfoil/release-candidate-35e960f0/` and are superseded.

| # | Gate | Command (cwd `<repo>` unless stated) | Expected | Actual | Exit | Status |
| --- | --- | --- | --- | --- | --- | --- |
| 55 | links and secret scan on tree `9debddc2` | rows 18 and 14 | 0 broken, 0 findings | 250 files, 706 links, 0 broken (closes row 49); 491 files, 0 findings, 292 allowlisted | 0 | PASS |
| 56 | licensed candidate archive, `aarch64-apple-darwin` | `scripts/package.sh --target-dir ~/.cache/runfoil/target-final --out <scratch> --source-id 9debddc2… --strict` | written, licensed, identity checked | 76 entries (65 files, 11 directories) including `LICENSE-APACHE`, `LICENSE-MIT` and `THIRD_PARTY_LICENSES.txt`; `redistribution.status` `licensed`; `source.identity` `git-tree:9debddc2…` verified; no missing optional document under `--strict`; release-notes cross-check passed; 89 third-party crates (38 in `bin/runfoil`, 74 in `bin/runfoil-acceptance`) and 20 standard-library components, **0 without a license text** | 0 | PASS |
| 57 | licensed candidate archive, `x86_64-unknown-linux-musl` | same with `--target x86_64-unknown-linux-musl` | written, licensed, static binaries | 76 entries; `licensed`; identity verified; binaries `elf x86_64 static`; release-notes cross-check skipped (the binary does not run on this host); 90 crates (38 and 75) and 22 standard-library and C-runtime components, **0 without a license text** | 0 | PASS |
| 58 | clean rebuild, binary comparison | `git archive 9debddc2 \| tar -x` into `~/.cache/runfoil/clean-9debddc2/src`, `git add -A && git write-tree` there (equals `9debddc2`), then `scripts/build-release.sh --target-dir ~/.cache/runfoil/clean-9debddc2/target` for the host and for `x86_64-unknown-linux-musl` | identical binaries | `x86_64-unknown-linux-musl`: both binaries **byte-identical** to row 52. `aarch64-apple-darwin`: **not byte-identical**, as in row 35: `runfoil` differs in 47 bytes and `runfoil-acceptance` in 48, all inside `LC_UUID` (bytes 1944 to 1959) and the code-signature blob (`LC_CODE_SIGNATURE` data) | 0 | PASS (musl), FAIL (macOS byte-for-byte) |
| 59 | clean rebuild, behavior and archive comparison | acceptance runner with the clean host binaries; `scripts/package.sh` from the clean directory for both targets | same behavior; identical archives | clean host binaries: 61 passed, 0 failed. `x86_64-unknown-linux-musl` archive, checksum file and receipt **byte-identical**; the `aarch64-apple-darwin` archive differs only through the two binaries of row 58 | 0 | PASS (musl), FAIL (macOS byte-for-byte) |
| 60 | archive smoke test, `aarch64-apple-darwin` | `scripts/smoke-archive.sh <dist-host>` | 10 steps pass | **10 of 10 passed**: regular user, checksum, members (allowlist, modes, owners, receipt match), extraction into a fresh directory, quickstart text, content scan of the extracted tree (65 files, 0 findings, 27 allowlisted), links (32 files, 363 links, 0 broken), acceptance runner (61 passed, 0 failed), README quickstart verbatim, post-run check | 0 | PASS |
| 61 | archive smoke test, `x86_64-unknown-linux-musl` on this host | `scripts/smoke-archive.sh <dist-musl>` | steps 1 to 7 and 10 pass | steps 1 to 7 and 10 passed (content scan 65 files, 0 findings; links 0 broken); step 8 (acceptance) and step 9 (quickstart run) cannot execute an x86-64 Linux binary on macOS (`Exec format error`, exit 127 and 126) | 1 | BLOCKED (steps 8, 9: Linux host needed) |
| 62 | Linux x86_64 smoke, acceptance, live gate, live overhead | [Linux x86_64 gates](#linux-x86_64-gates-to-run-on-an-authorized-host) with the archive of row 57 | pass | not run: no Linux x86_64 host | n/a | BLOCKED |

*Superseded on 2026-12-05 by the [Linux and reproducibility pass](#linux-and-reproducibility-pass-code-tree-df34bc29-2026-12-05),
which closed rows 58, 59, 61 and 62 and changed the verdict.*

**Release verdict for this candidate: INCOMPLETE.** The candidate is now licensed (MIT OR
Apache-2.0) and redistributable as packaged: both archives carry the license files and a
complete third-party notice file, and every offline, packaging and security gate that can
run on this host passes, except macOS byte-for-byte reproducibility across build
directories (rows 58 and 59). It stays incomplete because the primary target, Linux x86_64,
has not been executed: offline acceptance and the quickstart from the extracted archive
(row 61) and the live gate (row 62) are blocked for lack of a Linux host. That is more than
the isolated live-capture exception that would allow OFFLINE VERIFIED / LIVE CAPTURE
UNVERIFIED. Publishing remains a separate maintainer decision.

## Earlier packaging (tree `35e960f0`, unlicensed, 2026-12-04)

Superseded by the licensed candidate in the [post-packaging addendum](#post-packaging-addendum);
kept as the record of that run.

Written after packaging, so it is not part of the packaged tree. The repository copy of
this record therefore differs from the packaged tree in this section, the checkpoint at the
top, the receipt field name in [Source identity](#source-identity), the status lines in
`docs/security/SECURITY_REVIEW.md` and `docs/engineering/SUPPLY_CHAIN.md`, one sentence of
`research/REPORT.md`, and the receipts under `docs/engineering/receipts/2026-12-04-final/`
and `docs/engineering/receipts/2026-12-04-package/`.

**Packaged tree:** `35e960f0253018f78bd91a233923c1c902e15f95` (`Cargo.lock` SHA-256
`57752efc…`, toolchain 1.99.1). It differs from the code tree `40ad6552` only in records
([Source identity](#source-identity)) and from the tree `cb0a3795…` on which row 30 ran only
in two lines of this file (row 37).

**Candidate directory (local, outside the repository):** `~/.cache/runfoil/release-candidate-35e960f0/`

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `aarch64-apple-darwin/runfoil-0.1.0-aarch64-apple-darwin-local-unlicensed.tar.gz` | 4,355,967 | `3228123538ca45f62e7cb693b77fcb41f2e2383319ff719847e050af13fd2a79` |
| `x86_64-unknown-linux-musl/runfoil-0.1.0-x86_64-unknown-linux-musl-local-unlicensed.tar.gz` | 4,974,262 | `75b0c3de7c685c0fb5985bad285bb2480f747ef5af79dd1039437e71e4529494` |
| `runfoil-src-35e960f0.tar.gz` (`git archive` of the packaged tree, for the Linux gates) | | `667e60053ba5aa3639e8b8d0cde02fd476545ce6ef00159a334f87654b3249dd` |

Each archive directory also holds its `.sha256` checksum file and `receipt.json` (members,
modes, digests, source identity, toolchain, third-party list). Copies of both are in
`docs/engineering/receipts/2026-12-04-package/`; the full sanitized packaging, rebuild and
smoke log is `release.log` there.

| # | Gate | Command (cwd `<repo>` unless stated) | Expected | Actual | Exit | Status |
| --- | --- | --- | --- | --- | --- | --- |
| 30 | all gates of rows 7 to 18 on tree `cb0a3795` | `gates.sh` (the commands of rows 7 to 18) | all pass | 12 of 12 exit 0; tests 70 targets, 1143 passed, 0 failed, 0 ignored (1.99.1), MSRV 1.88.0 exit 0; secret scan 430 files, 0 findings; acceptance 61 passed, 0 failed; links 246 files, 686 links, 0 broken. Receipts in `docs/engineering/receipts/2026-12-04-final/` | 0 | PASS |
| 31 | links and secret scan on tree `35e960f0` | rows 14 and 18 | 0 findings, 0 broken | 430 files, 0 findings; 686 links, 0 broken | 0 | PASS |
| 32 | licensed archive | `scripts/package.sh --target-dir ~/.cache/runfoil/target-final --out <scratch> --source-id 35e960f0… --strict` | refuses without a license | `BLOCKED: no license: the source tree has no accepted LICENSE file, so there is no permission to redistribute Runfoil.` | 3 | BLOCKED |
| 33 | local candidate archive, `aarch64-apple-darwin` | same with `--local-unlicensed` | written, identity checked | 75 entries (64 files, 11 directories); `source.identity` `git-tree:35e960f0…` verified; no missing optional document under `--strict`; release notes cross-check passed; third-party list: 38 crates in `bin/runfoil`, 74 in `bin/runfoil-acceptance`, plus the Rust standard library components | 0 | PASS (local only) |
| 34 | local candidate archive, `x86_64-unknown-linux-musl` | same with `--target x86_64-unknown-linux-musl --local-unlicensed` | written, static binaries | 75 entries; binaries recorded as `elf x86_64 static`; release notes cross-check skipped (the binary does not run on this host); 38 and 75 third-party crates | 0 | PASS (local only) |
| 35 | clean rebuild, binary comparison | `git archive 35e960f0 \| tar -x` into a new directory, `git add -A && git write-tree` there (equals `35e960f0`), then `scripts/build-release.sh --target-dir <new empty dir>` for the host and `--target x86_64-unknown-linux-musl` | identical binaries | `x86_64-unknown-linux-musl`: `runfoil` and `runfoil-acceptance` **byte-identical** to the first build. `aarch64-apple-darwin`: **not byte-identical**: `runfoil` differs in 46 bytes and `runfoil-acceptance` in 48, all inside the Mach-O `LC_UUID` load command (16 bytes at offset 1944) and the ad-hoc code signature's hash of the first page, which contains that UUID (32 bytes); every other byte is identical. The cause lies in how the Apple linker derives `LC_UUID` and was not isolated further. Same host, same toolchain and the same prepopulated `~/.cargo/registry`; separate source directories and fresh target directories. A first attempt on tree `cb0a3795` showed the same pattern | 0 | PASS (musl), FAIL (macOS byte-for-byte) |
| 36 | clean rebuild, behavior and archive comparison | acceptance runner with the clean host binaries; `scripts/package.sh` from the clean directory for both targets | same behavior; identical archives | clean host binaries: 61 passed, 0 failed. `x86_64-unknown-linux-musl` archive, checksum file and receipt **byte-identical**; the `aarch64-apple-darwin` archive differs only through the two binaries above | 0 | PASS (musl), FAIL (macOS byte-for-byte) |
| 37 | archive smoke test, first attempt (tree `cb0a3795`) | `scripts/smoke-archive.sh <dist>` | 10 steps pass | step 7 failed for both archives: two links in this file pointed to `MEASUREMENTS.md`, which is not packed. Fixed by turning them into code spans (tree `35e960f0`). Log: `release-first-attempt-cb0a3795.log` | 1 | FAIL (fixed) |
| 38 | archive smoke test, `aarch64-apple-darwin` | `scripts/smoke-archive.sh <dist-host>` | 10 steps pass | **10 of 10 passed**: regular user, `shasum -a 256 -c` OK, members (allowlist, modes, owners, no links or special files, receipt match), extraction into a fresh directory, quickstart text, content scan of the extracted tree (64 files, 0 findings, 27 allowlisted), links (32 files, 348 links, 0 broken), acceptance runner (61 passed, 0 failed), README quickstart verbatim with `bash -eu`, post-run check | 0 | PASS |
| 39 | archive smoke test, `x86_64-unknown-linux-musl` on this host | `scripts/smoke-archive.sh <dist-musl>` | steps 1 to 7 and 10 pass | steps 1 to 7 and 10 passed (content scan 64 files, 0 findings; links 0 broken); step 8 (acceptance) and step 9 (quickstart run) cannot execute an x86-64 Linux binary on macOS (`Exec format error`, exit 127 and 126) | 1 | BLOCKED (steps 8, 9: Linux host needed) |
| 40 | Linux x86_64 smoke, acceptance, live gate, live overhead | [Linux x86_64 gates](#linux-x86_64-gates-to-run-on-an-authorized-host) | pass | not run: no Linux x86_64 host | n/a | BLOCKED |

**Release verdict for this candidate: INCOMPLETE.** Offline, packaging and security gates
pass on this host, with the macOS byte-for-byte reproducibility mismatch recorded (rows 35
and 36). The candidate stays incomplete because there is no permission to redistribute
(row 32), the third-party license texts are missing, and the primary target has not been
executed (rows 39 and 40), which is more than the isolated live-capture exception.
