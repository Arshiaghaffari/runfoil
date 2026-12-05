# Measurements: fuzzing, coverage, MSRV

This is the record of three measurements of the 0.1.0 candidate, taken on 2026-12-04 (UTC):
a bounded local fuzz session (A), line coverage of the core crates (B), and a build and test
on the declared MSRV plus doctests (C). Sections A.7 and D record later changes and
measurements of the same day: the fuzz limits, seeds and regression inputs as they are now,
a second, shorter fuzz session, the peak memory of an import, and (A.8, B.4) the fuzz session and coverage run on the release-candidate code. Every number below was read from the output of the
command shown next to it; nothing is estimated. Paths are sanitized: `<repo>` is the
repository root, `$HOME` the home directory, `<scratch>` a temporary directory outside the
repository that held working corpora, logs and reports (none of it is committed).

| Measurement | Result |
| --- | --- |
| A. Fuzzing | Six targets, 300 s each (`-seed=1`, `-rss_limit_mb=2048`, one process, cargo-fuzz 0.13.2 with AddressSanitizer): **21826467 executions in total, 0 crashes, 0 timeouts, 0 out-of-memory stops**. One earlier harness failure (a harness bug, not a crate bug) is kept as a minimized regression input. Release-candidate session ([A.8](#a8-release-candidate-session-code-tree-40ad6552)): every committed seed and regression input replayed with exit 0; 120 s per target, **8495389 executions, 0 crashes**. |
| B. Coverage | Core six crates (`core`, `strace`, `evidence`, `runtime`, `analysis`, `compare`): **13160 / 13874 lines = 94.85 %** (llvm-cov line count); production code only (in-file `#[cfg(test)]` modules removed): 10633 / 11271 = 94.34 %. Every core crate is above 85 %; two core files are below 85 % on production lines (`core/src/io.rs` 80.00 %, `evidence/src/bundle.rs` 80.85 %). Whole workspace: 20979 / 25310 = 82.89 %. Release-candidate run ([B.4](#b4-release-candidate-run-code-tree-40ad6552)): core six crates **24247 / 25113 = 96.55 %** (production 17204 / 17951 = 95.84 %), whole workspace 37409 / 39149 = 95.56 %; 7 of 761 raw profiles could not be merged and are omitted. |
| C. MSRV and doctests | `cargo +1.88.0 test --workspace --all-targets --all-features --locked` compiles the whole workspace from an empty target directory; two of three 1.88.0 runs passed every test (746 passed, 0 failed, 0 ignored, exit 0) and one stopped on the flaky property test below (exit 101). `cargo test --workspace --doc --locked`: exit 0, but **0 doctests exist** (the pass is vacuous). |
| Found along the way | The property test `ordering_of_independent_operations_is_ignored` (`crates/runfoil-compare/tests/props.rs`) is flaky: it failed in 3 of the 6 full test-suite runs of this record and fails for 39 of 200 fixed proptest seeds. Root cause and fix are in [B.1](#b1-flaky-property-test). |

## Environment

| Item | Value |
| --- | --- |
| Host | Apple M4 (10 cores, 16 GiB), macOS 27.2.1, arm64. No Linux, no strace, no containers. |
| Pinned toolchain | rustc 1.99.1 (58cf8f9c3 2026-10-13), cargo 1.99.1, LLVM 23.1.1 (`rust-toolchain.toml`) |
| MSRV toolchain | rustc 1.88.0 (6b00bc388 2025-06-23), cargo 1.88.0, LLVM 20.1.5 (`rust-version = "1.88"`) |
| Fuzzing toolchain | rustc 1.102.0-nightly (064405c5f 2026-12-02), cargo 1.102.0-nightly, LLVM 23.1.6; cargo-fuzz 0.13.2; libfuzzer-sys 0.4.13 (`fuzz/Cargo.lock`) |
| Coverage tool | cargo-llvm-cov 0.9.2 with the `llvm-tools` component of 1.99.1 |
| Build directories | `$HOME/.cache/runfoil/target-measure` (release CLI, doctests, proptest seed sweep), `…-measure-cov` (coverage), `…-measure-msrv` and `…-measure-msrv-clean` (MSRV), `…-measure-fuzz` (fuzz targets), `…-measure-fuzz-old` (pre-fix harness copy, A.5) |

**Source identity.** The tree has no commits, so the measured source is identified by
digests. The six core crates (`crates/runfoil-{core,strace,evidence,runtime,analysis,compare}`,
100 files) hash to `9d79c4138ef8cd90f713191e62176ae8bd41598749aed6ae4d6dd5e85e8e47a1`
(SHA-256 of the `LC_ALL=C`-sorted `shasum -a 256` listing of every file, paths relative to
`<repo>`); the same digest was taken before the first and after the last measurement, so the
core crates did not change while they were measured. `Cargo.lock`:
`fcd31c33a842acf02182eff6c73cd31ee9220e1457878ca23f390ab0ff0918be`; `fuzz/Cargo.lock`:
`94d9ce9ba92661304bad58d07440f9386083fec11c834477f9e7ace8460e3f88`.

**Concurrent activity.** Other agents edited and compiled `crates/runfoil-acceptance` in the
same working tree during these measurements. That crate gained 6 unit tests and the
`tests/end_to_end.rs` file between the coverage run (B) and the MSRV run (C), which is why
their test totals differ (738 and 746; the per-binary difference is exactly those 8 tests).
No other crate changed. **Fuzzing ran while other agents were compiling**: 1-minute load
averages sampled every 30 s during the session ranged from 1.67 to 13.34 (mean 3.92 over 61
samples) on 10 cores. This record's own jobs also overlapped it: the coverage runs, the
proptest seed sweep, the first MSRV run and the doctests (02:43–02:49 UTC) ran during
`strace_import` and the first seconds of `evidence_parse`; the build of the pre-fix harness
copy (2 jobs, 02:52) during `evidence_parse`; the minimization, the seed replays and the
clean-directory MSRV runs (2 jobs, 02:53–02:59) during `manifest_parse` and the start of
`baseline_parse`. Executions per second below are therefore lower bounds for this machine
and are not comparable between targets or with other runs.

## A. Fuzzing

The fuzz project is `fuzz/` (a standalone cargo-fuzz workspace, excluded from the root
workspace with `exclude = ["fuzz"]`); [`fuzz/README.md`](../../fuzz/README.md) lists the
targets, the contracts each one asserts, the small parser and analysis limits they use, and
the layout. In short:

| Target | Exercises |
| --- | --- |
| `strace_import` | `runfoil_strace::import_bytes` and `import_reader` (1–13-byte chunks) with small limits; validates, serializes, re-parses and verifies the result |
| `evidence_parse` | `runfoil_evidence::parse_evidence`, `validate_structure`, `verify_bytes` without a manifest, with the reference manifest and with a manifest built for the input |
| `manifest_parse` | `parse_manifest`, and `verify_bytes` of fixed evidence bytes with the input as manifest |
| `baseline_parse` | `runfoil_compare::parse_baseline`, `verify_content`, `inspect`, `compare_normalized` |
| `fingerprint_parse` | `parse_fingerprint`, `compare_fingerprints`, `render_fingerprint_text` |
| `pipeline` | `import_bytes` → `runfoil_runtime::reconstruct` → `runfoil_analysis` `diagnose` and `graph::build` (JSON, DOT) → `runfoil_compare` `normalize`, `fingerprint_normalized`, `diff_normalized`, baseline `create` / `verify_content` / `compare_normalized` |

### A.1 Build

```sh
cd <repo>/fuzz
cargo +nightly fuzz build --target-dir "$HOME/.cache/runfoil/target-measure-fuzz"
```

Exit 0, no warnings. cargo-fuzz defaults apply: optimized (`--release`) with debug
assertions and overflow checks, AddressSanitizer, libFuzzer instrumentation, one codegen
unit; `fuzz/Cargo.toml` adds `debug = 1` to its release profile for symbolized stacks.

After the session, `rustfmt --edition 2024` (rustfmt 1.10.0 of the pinned toolchain) was
applied to `fuzz/src/lib.rs` and `fuzz/fuzz_targets/*.rs`, which were not rustfmt-clean (the
fuzz crate is outside the workspace, so `cargo fmt --all` does not reach it). It changed
layout only. The rebuilt targets (exit 0, no warnings) replayed every seed directory and the
regression input with `-runs=0`, all with exit 0.

### A.2 Seeds

At the time of the session, seeds were committed under `fuzz/seeds/TARGET/` (46 files,
436360 bytes; `pipeline` reuses `seeds/strace_import/`; the current seeds are listed in
[A.7](#a7-later-changes-and-a-second-session)): the synthetic `fixtures/acceptance/*.strace`, the lab scenario
inputs of `research/lab/scenarios/` no larger than 8 KiB (plus the malformed-input scenario
with its oversized line cut to 5000 bytes), the `schemas/examples/` documents, and evidence,
manifest, baseline and fingerprint documents written by the release CLI with
`SOURCE_DATE_EPOCH=1764806400`. JSON targets also get a libFuzzer dictionary
(`fuzz/dicts/TARGET.dict`) of the keys and token values found in their seeds.

| Target | Seed files | Seed bytes |
| --- | ---: | ---: |
| `strace_import`, `pipeline` | 21 | 90101 |
| `evidence_parse` | 8 | 312520 |
| `manifest_parse` | 8 | 4710 |
| `baseline_parse` | 4 | 26227 |
| `fingerprint_parse` | 5 | 2802 |

Regeneration check, with a release CLI built by
`CARGO_TARGET_DIR=$HOME/.cache/runfoil/target-measure cargo build --release --locked -p runfoil`
(exit 0):

```sh
fuzz/make-seeds.sh --cli "$HOME/.cache/runfoil/target-measure/release/runfoil"   # exit 0
diff -r <copy of fuzz/seeds taken before> fuzz/seeds                              # exit 0
diff -r <copy of fuzz/dicts taken before> fuzz/dicts                              # exit 0
```

The committed seeds and dictionaries are byte-identical to the regenerated ones. A scan of
`fuzz/` for home-directory and temporary-directory prefixes, user and host names, and common
credential formats found only the synthetic fixture paths (for example
`/home/alice/.notewell.local.conf`) and the documented dummy markers
`RUNFOIL_DUMMY_SECRET_7f3a9c` and `RUNFOIL_DUMMY_SECRET_LAB13` in strace seeds (7
occurrences each); no JSON seed contains them (the evidence written by the CLI has them
redacted).

Every seed passes its target: `cargo +nightly fuzz run --target-dir "$HOME/.cache/runfoil/target-measure-fuzz" TARGET SEEDS -- -runs=0`
exited 0 for all six targets (21, 8, 8, 4, 5 and 21 files loaded), and the seed and
regression files were unchanged afterwards (same digest of their `shasum -a 256` listing).

### A.3 Session

Each target ran once, one after the other, single process (no `-jobs`, no `-fork`), from
`<repo>/fuzz`, with an empty writable working corpus in `<scratch>` and the committed seed
directory as a read-only second corpus:

```sh
cargo +nightly fuzz run --target-dir "$HOME/.cache/runfoil/target-measure-fuzz" \
    TARGET <scratch>/corpus/TARGET SEEDS -- \
    -max_total_time=300 -seed=1 -rss_limit_mb=2048 -max_len=MAXLEN -timeout=10 \
    -print_final_stats=1 -artifact_prefix=<scratch>/artifacts/TARGET/ [DICT]
```

| Target | `SEEDS` | `MAXLEN` | `DICT` |
| --- | --- | ---: | --- |
| `strace_import` | `seeds/strace_import` | 16384 | none |
| `evidence_parse` | `seeds/evidence_parse` | 131072 | `-dict=dicts/evidence_parse.dict` |
| `manifest_parse` | `seeds/manifest_parse` | 4096 | `-dict=dicts/manifest_parse.dict` |
| `baseline_parse` | `seeds/baseline_parse` | 16384 | `-dict=dicts/baseline_parse.dict` |
| `fingerprint_parse` | `seeds/fingerprint_parse` | 4096 | `-dict=dicts/fingerprint_parse.dict` |
| `pipeline` | `seeds/strace_import` | 16384 | none |

cargo-fuzz runs the target binary with its own `-artifact_prefix=<repo>/fuzz/artifacts/TARGET/`
first; libFuzzer uses the last occurrence of an option, so artifacts would have been written
to `<scratch>` (the earlier interrupted run of A.5, with the same option order, wrote its
crash file there). The session ran from 2026-12-04 02:43:25 to 03:13:35 UTC.

### A.4 Results

Figures are libFuzzer's own: `runs` and `exec/s` are `stat::number_of_executed_units` and
`stat::average_exec_per_sec`; `cov` and `ft` are the coverage-point and feature counts on the
`INITED` (seeds loaded) and `DONE` lines; the corpus is libFuzzer's in-memory corpus on the
`DONE` line and the files left in the working corpus directory; peak RSS is
`stat::peak_rss_mb`. `lim` is libFuzzer's input-length limit at the end of the run.

| Target | Exit | Wall | Runs | exec/s | `cov` / `ft` at `INITED` | `cov` / `ft` at `DONE` | Corpus units (size) at `DONE` | Working corpus files / bytes | New units | `NEW` in last 10 % of runs | Peak RSS MB | Slowest unit s | Crashes, timeouts, OOMs | `lim` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `strace_import` | 0 | 303 s | 73292 | 243 | 6405 / 12415 | 8314 / 31366 | 2074 (7332Kb) | 2052 / 7413504 | 3639 | 21 | 522 | 0 | 0 | 6760 |
| `evidence_parse` | 0 | 302 s | 1267350 | 4210 | 4234 / 8201 | 6599 / 19488 | 2019 (26Mb) | 1995 / 26628004 | 8917 | 29 | 666 | 0 | 0 | 66023 |
| `manifest_parse` | 0 | 302 s | 344887 | 1145 | 3035 / 3227 | 4333 / 6941 | 1111 (172Kb) | 1101 / 172285 | 4376 | 19 | 458 | 0 | 0 | 685 |
| `baseline_parse` | 0 | 301 s | 7389912 | 24551 | 6725 / 8376 | 8488 / 17680 | 1824 (3096Kb) | 1809 / 3144633 | 15920 | 29 | 607 | 0 | 0 | 16384 |
| `fingerprint_parse` | 0 | 301 s | 12632302 | 41967 | 4365 / 4506 | 5808 / 11154 | 1905 (629Kb) | 1892 / 642736 | 16347 | 11 | 870 | 0 | 0 | 4096 |
| `pipeline` | 0 | 301 s | 118724 | 394 | 11611 / 22461 | 15909 / 60367 | 3909 (15484Kb) | 3888 / 15765535 | 6565 | 84 | 598 | 0 | 0 | 6760 |

`NEW` in last 10 % of runs counts the `NEW` events whose run number lies in the final tenth
of the target's executions; a non-zero value means coverage was still growing when time ran
out. `Slowest unit` is libFuzzer's whole-second figure (0 = under one second; the timeout was
10 s). Six targets ran 21826467 inputs in total.

No target crashed, timed out, exceeded the memory limit or failed an assertion in this
session: each run ended with libFuzzer's `Done N runs in … second(s)` line and exit status 0,
no log contains a libFuzzer, AddressSanitizer or panic error, and every artifact directory
stayed empty. Leak checking was not part of this measurement.

### A.5 Regression inputs

Two regression inputs are committed now. The second one,
`fuzz/regressions/evidence_parse/oversized-manifest-reasons.json` (65582 bytes), was added
after this session and is described in [A.7](#a7-later-changes-and-a-second-session). The
first one, the subject of this section:
`fuzz/regressions/evidence_parse/malformed-capture-id.json` (1618 bytes, SHA-256
`dad7b023107e368ee90efa848d58967662d46c93fe7b381983d0914d8abde8c7`). It comes from an
earlier run of this measurement that was interrupted before it was recorded; its log and
crash file were still in the scratch directory and were read, and everything stated here
was re-done in this session:

* **Failure.** The earlier `evidence_parse` harness asserted that `verify_bytes` must pass
  integrity against a manifest built (`build_manifest`) for the exact input bytes of any
  document that `parse_evidence` accepts. After 52 s that run stopped on a 26787-byte input
  whose `capture_id` was `cap-ab54b366ab` followed by repeated `t`: the panic listed
  `malformed_manifest` ("manifest capture_id does not have capture ID syntax").
* **Root cause.** A harness bug, not a crate bug. `parse_evidence` checks JSON syntax, the
  format gate and the typed shape; capture-ID syntax is a structural rule checked by
  `validate_structure` (CONTRACTS.md, "runfoil-evidence"). For such a document
  `build_manifest` copies the malformed ID into a manifest, which `parse_manifest` then
  rightly rejects, so integrity cannot pass. The harness in `fuzz/fuzz_targets/evidence_parse.rs`
  now asserts a pass only when the built manifest parses, and a non-pass otherwise.
* **Reproduction and minimization (this session).** The pre-fix assertion was restored in a
  scratch copy of the fuzz project (path dependencies on the same crates), built with
  `cargo +nightly fuzz build --fuzz-dir <scratch>/fuzz --target-dir "$HOME/.cache/runfoil/target-measure-fuzz-old" evidence_parse`
  (exit 0), and the earlier crash input replayed with `cargo +nightly fuzz run … evidence_parse <crash file>`:
  exit 1, same panic. `cargo +nightly fuzz tmin … -r 20000 evidence_parse <crash file>`
  (exit 0) reduced it to 1618 bytes and could not reduce further; the minimized file still
  fails the pre-fix harness (exit 1, same panic). It is synthetic JSON with no file-system
  paths, secrets or dummy markers; its `capture_id` is `cttttttttt`.
* **Replay with the committed harness.**
  `cargo +nightly fuzz run --target-dir "$HOME/.cache/runfoil/target-measure-fuzz" evidence_parse regressions/evidence_parse -- -runs=0`
  (cwd `<repo>/fuzz`): exit 0, 1 file, `Done 2 runs`.

No new regression input came out of this session (nothing failed).

### A.6 Limits of this measurement

(These limits apply to the 300 s session above. The fuzz limits of `parse_limits()` changed
afterwards; see A.7.)

* Five minutes per target on one core is a smoke-level campaign, not an assurance level.
  Coverage was still growing at the end of every run (every target added `NEW` units in the
  last tenth of its runs), so the corpora are not saturated.
* Input sizes were bounded twice. `-max_len` capped the strace targets at 16384 bytes, so the
  64 KiB `max_input_bytes` limit of `parse_limits()` in `fuzz/src/lib.rs`, and with it the
  importer's input-limit truncation path, cannot have been reached by `strace_import` or
  `pipeline`. libFuzzer also raises its working length limit (`lim`) only gradually: it ended
  at the largest seed for `strace_import` and `pipeline` (6760 bytes) and `manifest_parse`
  (685), slightly above it for `evidence_parse` (66023 against 65959), and at `-max_len` for
  `baseline_parse` (16384; largest seed 7580) and `fingerprint_parse` (4096; largest seed
  867). No mutated input longer than these `lim` values was produced.
* `-seed=1` fixes libFuzzer's random seed, but with a wall-clock budget the number of runs
  depends on machine load, so a rerun does not reproduce these exact counts.
* The host is macOS. The targets contain no platform-specific code, but the Linux build
  (the primary target) was not fuzzed.
* The working corpora are not committed (`.gitignore` ignores `/fuzz/corpus/`,
  `/fuzz/artifacts/`, `/fuzz/coverage/` and `/fuzz/target/`); only seeds, dictionaries and
  regression inputs are. `git check-ignore -v --no-index` confirmed that
  `fuzz/seeds/…`, `fuzz/dicts/…`, `fuzz/regressions/…` and `fuzz/Cargo.lock` are not ignored.

### A.7 Later changes and a second session

**Fuzz limits.** `parse_limits()` in `fuzz/src/lib.rs` now uses `max_events` 1024 (it was
2048 during the 300 s session) and sets `max_evidence_bytes` to 1 MiB
(`FUZZ_MAX_EVIDENCE_BYTES`), so the importer's evidence-budget path can be reached under
fuzzing. Before that field was set, `cargo fuzz build` failed to compile after the field was
added to `ParseLimits`; it builds again. `fuzz/Cargo.lock` now lists `libc` under
`runfoil-core`, so `cargo fetch --locked` in `fuzz/` passes.

**Seeds, regenerated.** The seeds and dictionaries were regenerated with
`fuzz/make-seeds.sh --cli <release runfoil>` from a release CLI built from the current tree
(the fuzz owner reports two regenerations as byte-identical). Counted in the tree on
2026-12-04 with `find fuzz/seeds/TARGET -type f`:

| Target | Seed files | Seed bytes |
| --- | ---: | ---: |
| `strace_import`, `pipeline` | 22 | 105293 |
| `evidence_parse` | 11 | 2692119 |
| `manifest_parse` | 8 | 4710 |
| `baseline_parse` | 4 | 25456 |
| `fingerprint_parse` | 5 | 2802 |
| **total** | **50** | **2830380** |

The CI fuzz job now runs the fuzz library's unit tests (`cargo +nightly test --locked --lib`
in `fuzz/`) before it builds the targets; they fail when the seeds, dictionaries or fuzz
limits are stale. Its replay step passes `-max_len=4194304` and fails if a seed or
regression input is larger than 4 MiB.

**Second regression input.** `fuzz/regressions/evidence_parse/oversized-manifest-reasons.json`
(65582 bytes) was written by hand to probe the `try_build_manifest` size check, not found by
random fuzzing: the evidence schema example with 879 sorted, unique 64-byte completeness
reasons, whose manifest is 65603 bytes, just over the 64 KiB `MAX_MANIFEST_BYTES`. It
exposed a `runfoil-evidence` bug: `try_build_manifest` returned a manifest that
`parse_manifest` rejects (`malformed_manifest`). `try_build_manifest` now checks
`MAX_MANIFEST_BYTES` first, and the replay of `regressions/evidence_parse` passes.

**Second session (120 s per target).** Reported by the fuzz owner and copied from that
report, not rerun for this record: macOS arm64, `-seed=1`, one process, the CI options of
the fuzz job, 120 s per target. Every run exited 0 with no artifacts, and the slowest unit
took 0 s in every run.

| Target | Runs | exec/s | `cov` at `INITED` → `DONE` | Peak RSS MB |
| --- | ---: | ---: | --- | ---: |
| `strace_import` | 6491 | 53 | 8125 → 9911 | 644 |
| `evidence_parse` (`-max_len=131072`) | 294054 | 2430 | 4584 → 6334 | 569 |
| `manifest_parse` | 118449 | 978 | 3191 → 4262 | 444 |
| `baseline_parse` | 3729055 | 30818 | 8321 → 10177 | 671 |
| `fingerprint_parse` | 4844239 | 40035 | 5948 → 7396 | 835 |
| `pipeline` | 18932 | 156 | 14566 → 19287 | 611 |

### A.8 Release-candidate session (code tree `40ad6552`)

Run on the release-candidate code (tree `40ad6552a68b6aefc44de41b0d2fffccd8f9360f`; the
`fuzz/` directory, its `Cargo.lock` and every crate it builds are unchanged in the packaged
tree) on 2026-12-04, on a machine with no other builds, tests or benchmarks running.
Toolchain `nightly-2026-12-03` (`rustc 1.102.0-nightly (064405c5f 2026-12-02)`, LLVM
23.1.6), cargo-fuzz 0.13.2, macOS arm64. The script follows the CI fuzz job step for step,
except that every working corpus and artifact directory is under `<scratch>`:

```sh
cd <repo>/fuzz
cargo +nightly-2026-12-03 fetch --locked                                      # exit 0
cargo +nightly-2026-12-03 test --locked --lib --target-dir "$HOME/.cache/runfoil/target-fuzz"   # 10 passed, exit 0
cargo +nightly-2026-12-03 fuzz build --target-dir "$HOME/.cache/runfoil/target-fuzz"            # exit 0
# replay, for each TARGET and each of its input directories DIR:
cargo +nightly-2026-12-03 fuzz run --target-dir "$HOME/.cache/runfoil/target-fuzz" TARGET DIR -- -runs=0 -max_len=4194304
# fuzzing, for each TARGET (MAXLEN and DICT as in A.3):
cargo +nightly-2026-12-03 fuzz run --target-dir "$HOME/.cache/runfoil/target-fuzz" \
    TARGET <scratch>/corpus/TARGET SEEDS -- \
    -max_total_time=120 -seed=1 -rss_limit_mb=2048 -max_len=MAXLEN -timeout=10 \
    -print_final_stats=1 -artifact_prefix=<scratch>/artifacts/TARGET/ [DICT]
```

**Replay.** Every committed input ran once with exit 0: `baseline_parse` 4 seeds,
`evidence_parse` 11 seeds and 2 regression inputs, `fingerprint_parse` 5, `manifest_parse`
8, `pipeline` 22 (`seeds/strace_import`), `strace_import` 22.

**Fuzzing, 120 s per target.** Every run exited 0 and wrote no artifact (no crash, timeout,
leak or out-of-memory stop); the slowest unit took 0 s in every run. Read from
`-print_final_stats=1` and the `INITED`/`DONE` lines:

| Target | Executions | exec/s | `cov` at `INITED` → `DONE` | `ft` at `DONE` | New units | Peak RSS MB |
| --- | ---: | ---: | --- | ---: | ---: | ---: |
| `baseline_parse` | 3546693 | 29311 | 8626 → 10423 | 18527 | 12850 | 661 |
| `evidence_parse` (`-max_len=131072`) | 292356 | 2416 | 4857 → 6826 | 19267 | 5024 | 584 |
| `fingerprint_parse` | 4498139 | 37174 | 6289 → 7762 | 12281 | 12083 | 829 |
| `manifest_parse` | 132313 | 1093 | 3432 → 4524 | 6246 | 2078 | 446 |
| `pipeline` | 17212 | 142 | 15619 → 20723 | 78292 | 2904 | 573 |
| `strace_import` | 8676 | 71 | 8601 → 10827 | 39774 | 1477 | 612 |
| **total** | **8495389** | | | | | |

The seeds, regression inputs and dictionaries were byte-identical before and after the
session (same digest of their `shasum -a 256` listing). The working corpora (80 MiB) stayed
in `<scratch>` and are not committed. cargo-fuzz created empty per-target directories under
`fuzz/artifacts/`, which is ignored by `.gitignore`.

Limits of this session are those of [A.6](#a6-limits-of-this-measurement): short runs, one
seed, one process, one host; `strace_import` and `pipeline` run slowly under
AddressSanitizer, so they explored far fewer inputs than the JSON parsers.

## B. Coverage

Tool scope: LLVM source-based coverage through cargo-llvm-cov, over the unit and
integration tests of every workspace crate (`cargo test --tests`; doctests are not included,
and there are none). The report lists only the `src/` files of the workspace crates
(cargo-llvm-cov leaves out `tests/` files and dependencies). "Lines" is llvm-cov's line
count (lines with at least one executable region); in-file `#[cfg(test)] mod` blocks are part
of `src/` and therefore counted, so the table also gives **production lines**: the lcov `DA`
lines outside `#[cfg(test)] mod … { … }` blocks (located by a brace-and-indentation scan of
each file). The measurement ran on macOS; the code base has no `cfg(target_os = …)` blocks,
only `cfg(unix)`, so no code was compiled out, but Linux-only runtime behavior (a real
`strace` under `ptrace`) is not exercised.

### B.1 Runs

All from `<repo>` with `CARGO_TARGET_DIR=$HOME/.cache/runfoil/target-measure-cov`:

| # | Command | Exit | Tests | Note |
| --- | --- | ---: | --- | --- |
| 1 | `cargo llvm-cov --workspace --all-features --locked --summary-only` | 101 | stopped at `runfoil-compare` `tests/props.rs`: 5 passed, 1 failed | proptest failure persistence was on; it created `crates/runfoil-compare/tests/props.proptest-regressions`, which was moved out of the tree (see below) |
| 2 | same, with `PROPTEST_DISABLE_FAILURE_PERSISTENCE=1` | 101 | same test failed again with another input | |
| 3 | `PROPTEST_DISABLE_FAILURE_PERSISTENCE=1 cargo llvm-cov --workspace --all-features --locked --no-fail-fast --summary-only` | 0 | 60 test binaries, **738 passed, 0 failed, 0 ignored** | the recorded numbers come from this run |

Reports of run 3 were then written from the same profile data with
`cargo llvm-cov report --json --output-path <scratch>/cov.json`,
`cargo llvm-cov report --text --output-path <scratch>/cov.txt` and
`cargo llvm-cov report --lcov --output-path <scratch>/cov.lcov` (each exit 0).

<a id="b1-flaky-property-test"></a>**Flaky property test.**
`ordering_of_independent_operations_is_ignored` draws
`ops in btree_set(("[a-z]{1,8}", any::<bool>()), 1..12)`, so the set can hold the same file
name with both outcomes, for example `{("w", false), ("w", true)}`. The test then asserts
`behavior_count == distinct names + 2`, but a failed and a successful `openat` of the same
path are two canonical fingerprint lines (the outcome is part of the line,
`kind\tactor\top\ttarget\toutcome\terrno`), so the count is 4 where the test expects 3. The
product behavior is as documented; the test's expectation is wrong. Measured with the pinned
toolchain (`cargo test -p runfoil-compare --test props --no-run`, then the test binary with
`--exact ordering_of_independent_operations_is_ignored` and `PROPTEST_RNG_SEED=1…200`): 39 of
200 seeds fail (for example seed 4), so a full test run fails roughly one time in five. The
fix (generate unique names, for example with `btree_map("[a-z]{1,8}", any::<bool>(), 1..12)`)
belongs to the owner of `crates/runfoil-compare`; until then `cargo test --workspace` is not
reliably green. The regression file that run 1 created was moved out of the tree, because
with it present proptest replays the failing case first and the test fails on every run.

### B.2 Results

Per crate (all ten workspace crates; the core six first):

| Crate | Lines covered / total | Line % | Regions covered / total | Region % | Functions covered / total | Production lines covered / total | Production line % |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `runfoil-core` | 1107 / 1224 | 90.44 | 1854 / 2045 | 90.66 | 130 / 143 | 750 / 855 | 87.72 |
| `runfoil-strace` | 2742 / 2908 | 94.29 | 4683 / 4962 | 94.38 | 234 / 242 | 2320 / 2465 | 94.12 |
| `runfoil-evidence` | 1792 / 1872 | 95.73 | 2570 / 2694 | 95.40 | 157 / 160 | 1379 / 1455 | 94.78 |
| `runfoil-runtime` | 2214 / 2303 | 96.14 | 4317 / 4520 | 95.51 | 266 / 279 | 1613 / 1688 | 95.56 |
| `runfoil-analysis` | 2978 / 3127 | 95.24 | 5040 / 5361 | 94.01 | 307 / 314 | 2687 / 2829 | 94.98 |
| `runfoil-compare` | 2327 / 2440 | 95.37 | 3647 / 3831 | 95.20 | 250 / 263 | 1884 / 1979 | 95.20 |
| `runfoil-acceptance` | 1323 / 4485 | 29.50 | 2457 / 8913 | 27.57 | 118 / 434 | 958 / 3912 | 24.49 |
| `runfoil-capture` | 1363 / 1456 | 93.61 | 2227 / 2362 | 94.28 | 144 / 152 | 825 / 910 | 90.66 |
| `runfoil-cli` (package `runfoil`) | 1761 / 1925 | 91.48 | 2906 / 3172 | 91.61 | 173 / 194 | 1409 / 1544 | 91.26 |
| `runfoil-report` | 3372 / 3570 | 94.45 | 5075 / 5367 | 94.56 | 262 / 286 | 3057 / 3229 | 94.67 |
| **core six** | **13160 / 13874** | **94.85** | 22111 / 23413 | 94.44 | 1344 / 1401 | **10633 / 11271** | **94.34** |
| whole workspace (`TOTAL`) | 20979 / 25310 | 82.89 | 34776 / 43227 | 80.45 | 2041 / 2467 | 16882 / 20866 | 80.91 |

Per file, core crates (`src/` paths relative to each crate):

| Crate | File | Lines covered / total | Line % | Production lines covered / total | Production % | Production lines missed |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| core | `digest.rs` | 42 / 45 | 93.33 | 29 / 32 | 90.62 | 3 |
| core | `ids.rs` | 74 / 75 | 98.67 | 47 / 48 | 97.92 | 1 |
| core | `io.rs` | 215 / 251 | 85.66 | 124 / 155 | 80.00 | 31 |
| core | `limits.rs` | 23 / 23 | 100.00 | 23 / 23 | 100.00 | 0 |
| core | `model.rs` | 51 / 58 | 87.93 | 47 / 52 | 90.38 | 5 |
| core | `redact.rs` | 575 / 644 | 89.29 | 392 / 457 | 85.78 | 65 |
| core | `text.rs` | 127 / 128 | 99.22 | 88 / 88 | 100.00 | 0 |
| strace | `args.rs` | 621 / 650 | 95.54 | 425 / 446 | 95.29 | 21 |
| strace | `builder.rs` | 908 / 982 | 92.46 | 883 / 952 | 92.75 | 69 |
| strace | `codes.rs` | 42 / 42 | 100.00 | 42 / 42 | 100.00 | 0 |
| strace | `families.rs` | 34 / 34 | 100.00 | 10 / 10 | 100.00 | 0 |
| strace | `lib.rs` | 159 / 174 | 91.38 | 157 / 165 | 95.15 | 8 |
| strace | `line.rs` | 483 / 502 | 96.22 | 374 / 392 | 95.41 | 18 |
| strace | `reader.rs` | 102 / 103 | 99.03 | 101 / 102 | 99.02 | 1 |
| strace | `safe_redact.rs` | 253 / 280 | 90.36 | 217 / 244 | 88.93 | 27 |
| strace | `scan.rs` | 140 / 141 | 99.29 | 111 / 112 | 99.11 | 1 |
| evidence | `bundle.rs` | 227 / 246 | 92.28 | 76 / 94 | 80.85 | 18 |
| evidence | `codec.rs` | 181 / 189 | 95.77 | 121 / 128 | 94.53 | 7 |
| evidence | `error.rs` | 106 / 107 | 99.07 | 74 / 75 | 98.67 | 1 |
| evidence | `load.rs` | 63 / 69 | 91.30 | 62 / 68 | 91.18 | 6 |
| evidence | `manifest.rs` | 167 / 178 | 93.82 | 125 / 136 | 91.91 | 11 |
| evidence | `structure.rs` | 771 / 804 | 95.90 | 683 / 714 | 95.66 | 31 |
| evidence | `verify.rs` | 277 / 279 | 99.28 | 238 / 240 | 99.17 | 2 |
| runtime | `args.rs` | 162 / 174 | 93.10 | 93 / 102 | 91.18 | 9 |
| runtime | `engine.rs` | 1384 / 1438 | 96.24 | 1132 / 1179 | 96.01 | 47 |
| runtime | `lib.rs` | 15 / 15 | 100.00 | 3 / 3 | 100.00 | 0 |
| runtime | `path.rs` | 151 / 152 | 99.34 | 86 / 87 | 98.85 | 1 |
| runtime | `sockaddr.rs` | 205 / 220 | 93.18 | 80 / 92 | 86.96 | 12 |
| runtime | `state.rs` | 182 / 183 | 99.45 | 111 / 112 | 99.11 | 1 |
| runtime | `types.rs` | 115 / 121 | 95.04 | 108 / 113 | 95.58 | 5 |
| analysis | `classify.rs` | 186 / 188 | 98.94 | 119 / 121 | 98.35 | 2 |
| analysis | `diagnosis/behavior.rs` | 480 / 504 | 95.24 | 461 / 484 | 95.25 | 23 |
| analysis | `diagnosis/ctx.rs` | 187 / 191 | 97.91 | 171 / 175 | 97.71 | 4 |
| analysis | `diagnosis/failures.rs` | 718 / 752 | 95.48 | 674 / 704 | 95.74 | 30 |
| analysis | `diagnosis/lifecycle.rs` | 307 / 322 | 95.34 | 294 / 309 | 95.15 | 15 |
| analysis | `diagnosis/mod.rs` | 277 / 290 | 95.52 | 260 / 273 | 95.24 | 13 |
| analysis | `diagnosis/text.rs` | 116 / 126 | 92.06 | 109 / 118 | 92.37 | 9 |
| analysis | `graph.rs` | 505 / 546 | 92.49 | 480 / 520 | 92.31 | 40 |
| analysis | `rules.rs` | 92 / 92 | 100.00 | 49 / 49 | 100.00 | 0 |
| analysis | `util.rs` | 110 / 116 | 94.83 | 70 / 76 | 92.11 | 6 |
| compare | `baseline.rs` | 688 / 709 | 97.04 | 608 / 629 | 96.66 | 21 |
| compare | `behavior.rs` | 144 / 144 | 100.00 | 98 / 98 | 100.00 | 0 |
| compare | `canonical.rs` | 48 / 48 | 100.00 | 42 / 42 | 100.00 | 0 |
| compare | `codec.rs` | 114 / 117 | 97.44 | 71 / 74 | 95.95 | 3 |
| compare | `diff.rs` | 197 / 200 | 98.50 | 180 / 183 | 98.36 | 3 |
| compare | `error.rs` | 82 / 94 | 87.23 | 60 / 68 | 88.24 | 8 |
| compare | `fingerprint.rs` | 79 / 83 | 95.18 | 79 / 83 | 95.18 | 4 |
| compare | `lib.rs` | 31 / 31 | 100.00 | 22 / 22 | 100.00 | 0 |
| compare | `normalize.rs` | 507 / 565 | 89.73 | 405 / 450 | 90.00 | 45 |
| compare | `options.rs` | 25 / 25 | 100.00 | 3 / 3 | 100.00 | 0 |
| compare | `paths.rs` | 192 / 193 | 99.48 | 108 / 109 | 99.08 | 1 |
| compare | `render.rs` | 220 / 231 | 95.24 | 208 / 218 | 95.41 | 10 |

The aim of 85 % is met by each core crate and by the six together, on both counts. On
production lines `runfoil-core` is the lowest crate (87.72 %), and two files are below 85 %:
`core/src/io.rs` (80.00 %) and `evidence/src/bundle.rs` (80.85 %); both gaps are error paths
of file writing (item 8 below). The whole workspace is lower (82.89 %) because of
`runfoil-acceptance` (29.50 %): at the time of the run its `checks.rs`, `harness.rs` and
`cli.rs` were executed by no test; it is not a core crate.

### B.3 Highest-risk uncovered regions

Each region was opened and read; line numbers refer to the measured source. Ordered by the
damage an unnoticed regression could do.

1. **Secret redaction branches never run** — `runfoil-core/src/redact.rs`. Untested:
   `secret_field` redaction of struct fields with a secret-like key (419–434); a non-UTF-8
   (`Bytes`) value after a secret-taking argv option (`argv_secret`, 327–334); `Bytes`
   environment entries and `envp` strings without `=` (360–371); `Bytes` arguments matching a
   secret pattern (`secret_pattern`, 387–397); redaction of `Fd` paths, `Expr`, `Omitted`
   notes, flags and symbols (403–453); of the return value's `fd_path` and `annotation`
   (236–245); and payload redaction nested in arrays, structs and in/out values (275–280,
   305–308). A regression in any of these writes a secret into evidence without a failing
   test.
2. **Redaction of syscall names and return text** — `runfoil-strace/src/builder.rs`
   `store()` (972–994): a secret in an unknown syscall's name, in `ret.raw` or in
   `errno_text` is never redacted in a test. `safe_redact.rs` (193–225, 318): the non-ASCII
   path where redaction changes the number of arguments (`decode_args`) is never taken.
3. **Read error after partial input** — `runfoil-strace/src/lib.rs` `import_reader` (132:
   `End::ReadError`; 191–196: the probe after the input limit failing or being
   interrupted). CONTRACTS.md promises "a read error after some input → partial doc"; no
   test feeds a reader that fails mid-stream (live capture reads a spool file this way).
4. **Process-tree linking when a clone return names a task already mapped** —
   `runfoil-strace/src/builder.rs` (437–446): the branch that decides whether an existing
   task with the returned ID belongs to an older, ended process (and is re-linked) or is kept.
   Wrong decisions here mis-attribute events to processes.
5. **Baseline content checks** — `runfoil-compare/src/baseline.rs` `verify_content`: a
   source with a malformed `capture_id` or a non-hex `evidence_sha256`/`input_sha256`
   (661–665) is never presented; `create` with evidence whose capture ID is malformed
   (400–403); comparison against an observation with an unknown profile (1023–1025); killed
   roles in the baseline's exit summary (550–555). The `baseline_parse` fuzz target feeds
   `verify_content` mutated baselines but only checks that it agrees with `inspect`; no test
   pins these rejections.
6. **One behavior with two outcomes, and behavior classes never normalized** —
   `runfoil-compare/src/normalize.rs`. The accumulator branch that adds a second outcome or
   errno (a new variant) to an existing behavior key, including its behavior-limit check
   (621–631), ran 0 times: of 13387 operations accumulated by the whole suite, 56 repeated
   an existing key and variant and none added a new variant. No deterministic test
   normalizes a capture in which the same behavior is seen both failing and succeeding (or
   with two errnos); only the flaky property test of B.1 reaches it, when it draws such a
   pair. Also never normalized: `write` on a socket as a network send (359–362),
   `MapExecWritable` and `ProtectExecWritable` memory behaviors (386–393), `Ptrace`,
   `Truncate`, `Chown`, `Chdir` (311–324) and `Accept` (430). Diffs, fingerprints and
   baselines of these cases are unverified.
7. **Graph edges never built** — `runfoil-analysis/src/graph.rs` (690–725, 259–275):
   `linked`, `changed_mode`, `changed_owner`, `truncated`, `changed_directory`, `bound`,
   `listened`, `accepted` and `traced` (ptrace) edges, and the `correlated` relation label.
8. **File-writing failure paths** — `runfoil-core/src/io.rs` `write_file`: temporary-name
   collisions and the give-up after 16 attempts (132–146), cleanup of the temporary file
   after a failed write or `fsync` (155–156); `read_bounded` refusing a file that grew past
   the limit while being read (255–258). `runfoil-evidence/src/bundle.rs`: the
   `ConcurrentWriter` (manifest created by another writer between steps) and `Uncommit`
   errors (84–105). These need fault injection to test.
9. **Runtime derivations** — `runfoil-runtime/src/engine.rs`: `getsockopt(SO_ERROR)` with a
   numeric error value (1333), which decides whether a pending `connect` failed (a later
   `connect` on the same descriptor failing with `EISCONN` now resolves a pending connect
   too; that resolver was added after this measurement, and its coverage was not measured);
   `close_range(CLOSE_RANGE_CLOEXEC)` after the descriptor budget is exhausted (1428–1429);
   the killed-process signal fallback and `core_dumped` flag (845–851); descriptors whose
   `-y` annotation is a pipe, socket or anonymous object (161–166, 517–531).
   `sockaddr.rs`: abstract Unix socket addresses given as bytes (122–126).
10. **Structural checks never triggered** — `runfoil-evidence/src/structure.rs`: more
    retained warnings than `max_warnings`, a non-snake_case warning code and a warning on
    line 0 (402–424); empty producer or redaction profile (277–288); manifest evidence
    format/version differing from the document (861–865).

### B.4 Release-candidate run (code tree `40ad6552`)

Same tool scope and production-line method as B.1 and B.2, on the release-candidate code
(tree `40ad6552a68b6aefc44de41b0d2fffccd8f9360f`, unchanged in the packaged tree), with
cargo-llvm-cov 0.9.2 and the pinned toolchain's LLVM (rustc 1.99.1), from `<repo>`:

```sh
export CARGO_TARGET_DIR="$HOME/.cache/runfoil/target-cov" PROPTEST_DISABLE_FAILURE_PERSISTENCE=1
cargo llvm-cov --workspace --all-features --locked --offline --no-fail-fast --summary-only   # exit 1, see below
cargo llvm-cov report --json --output-path <scratch>/cov.json                                 # exit 0
cargo llvm-cov report --lcov --output-path <scratch>/cov.lcov                                 # exit 0
cargo llvm-cov report --summary-only                                                          # exit 0
```

**Tests.** 70 test binaries, **1143 passed, 0 failed, 0 ignored**. The property test of
[B.1](#b1-flaky-property-test) now expects one canonical line per distinct (name, outcome)
pair, which is the documented behavior, and passed here and in both gate runs.

**Profile merge.** The first command exited 1 after every test had passed:
`llvm-profdata merge` stopped with `SIGTRAP` while merging the 761 raw profiles. Merging
each raw profile alone showed that 7 of them crash `llvm-profdata` by themselves (3 from one
instrumented binary, 2 each from two others; 59,600 to 88,032 bytes). The most likely source is
instrumented processes that the capture and signal tests kill while the profile runtime is
writing. They were moved out of the profile directory to `<scratch>`, and the reports were
written from the remaining 754. So the figures below **omit the coverage of those 7
processes**, which can only lower them.

| Scope | Lines covered / total | Line % | Production lines covered / total | Production % |
| --- | --- | ---: | --- | ---: |
| `runfoil-core` | 4537 / 4640 | 97.78 | 2035 / 2105 | 96.67 |
| `runfoil-strace` | 4656 / 4798 | 97.04 | 3501 / 3617 | 96.79 |
| `runfoil-evidence` | 3638 / 3802 | 95.69 | 2331 / 2487 | 93.73 |
| `runfoil-runtime` | 3001 / 3091 | 97.09 | 2215 / 2292 | 96.64 |
| `runfoil-analysis` | 5071 / 5280 | 96.04 | 4544 / 4742 | 95.82 |
| `runfoil-compare` | 3344 / 3502 | 95.49 | 2578 / 2708 | 95.20 |
| **core six crates** | **24247 / 25113** | **96.55** | **17204 / 17951** | **95.84** |
| `runfoil-report` | 3691 / 3884 | 95.03 | 3286 / 3449 | 95.27 |
| `runfoil-capture` | 2043 / 2169 | 94.19 | 1108 / 1223 | 90.60 |
| `runfoil` (cli) | 2716 / 2884 | 94.17 | 1776 / 1908 | 93.08 |
| `runfoil-acceptance` | 4712 / 5099 | 92.41 | 3999 / 4309 | 92.81 |
| **whole workspace** (`TOTAL`) | **37409 / 39149** | **95.56** | **27373 / 28840** | **94.91** |

Regions: 64341 / 67620 = 95.15 %; functions: 3582 / 3817 = 93.84 %. The line totals are
larger than in B.2 because the code grew through the review and fix waves (B.2 measured
738 tests, this run 1143).

Every crate is above 85 % on both counts. Core files below 85 % on production lines:
`evidence/src/load.rs` 79.41 % (14 missed: the `Display` and `Error` implementations of
`LoadError`, lines 77–98, which the CLI formats through its own error type),
`evidence/src/gate.rs` 83.39 % (95 missed, the largest gap in the core crates; mostly the
serde visitor arms of the pre-parse limits gate for JSON values of the wrong type, for
example a boolean, float, string, array or object where a count is expected, lines
646–686, plus several error returns), `compare/src/behavior.rs` 83.73 % (27 missed) and
`compare/src/codec.rs` 84.33 % (42 missed: baseline decoding error paths). Outside the
core crates, the largest gaps are `acceptance/src/checks.rs` (231 lines), `report/src/model.rs`
(63), `cli/src/commands/inspect.rs` (51; 82.89 %) and the capture spool and tracer modules
(41 and 37; the Linux-only paths of `runfoil-capture` cannot run on this host). The
`evidence_parse` fuzz target exercises the gate's wrong-type branches, but fuzzing is not
counted in these figures.

## C. MSRV and doctests

All from `<repo>` with `PROPTEST_DISABLE_FAILURE_PERSISTENCE=1` (so no test writes into the
tree). `cargo +1.88.0` overrides the toolchain pinned by `rust-toolchain.toml`.

| # | Command | Target directory | Exit | Result |
| --- | --- | --- | ---: | --- |
| 1 | `cargo +1.88.0 test --workspace --all-targets --all-features --locked` | `…-measure-msrv` (reused; only `runfoil-acceptance` was recompiled) | 0 | 61 test binaries, **746 passed, 0 failed, 0 ignored** |
| 2 | same command | `…-measure-msrv-clean` (new and empty; `CARGO_BUILD_JOBS=2`) | 101 | 124 `Compiling` lines (every package of the build) with 1.88.0; testing stopped at `runfoil-compare` `tests/props.rs` after 372 passed in 29 binaries: the flaky property test of [B.1](#b1-flaky-property-test) failed |
| 3 | same, with `--no-fail-fast` | `…-measure-msrv-clean` (already built) | 0 | 61 test binaries, **746 passed, 0 failed, 0 ignored** |
| 4 | `cargo test --workspace --doc --locked` (pinned 1.99.1) | `…-measure` | 0 | 8 library crates, 0 doctests each |
| 5 | `cargo +1.88.0 test --workspace --doc --locked` | `…-measure-msrv` | 0 | 8 library crates, 0 doctests each |

No run printed a compiler warning; the only `error:` line (run 2) is cargo's report of the
failed test.

The declared MSRV, 1.88, compiles the whole workspace from scratch and passes the whole test
suite, so no source change is needed for it. Run 2 failed only because of the flaky property
test, which is independent of the toolchain (it also failed twice on the pinned toolchain,
B.1); across the six full-suite runs of this record it failed three times. The doctest
commands succeed only because there is nothing to run: the doc comments contain a single
fenced block, tagged `text` (`runfoil-compare/src/canonical.rs`). Doc examples, if added,
would be checked by the same commands.

## D. Import peak memory

Reported by the evidence owner after the bundle writer started streaming the evidence to its
temporary file (`write_bundle` no longer holds the evidence text in memory); not rerun for
this record. macOS arm64, release build, default limits, an 800,000-line scenario-14 trace
generated with seed 1414 (102,627,168 bytes of input, 804,405,099 bytes of evidence), maximum
resident set size of `runfoil import strace`:

| Build | Max RSS (bytes) |
| --- | ---: |
| before the change (two in-memory copies of the evidence text) | 2,620,964,864 |
| after the change | 1,016,823,808 |

The evidence written by the two builds was byte-identical. The analysis commands still read
and parse the whole evidence file, so their peak memory is a multiple of the evidence size;
it was not re-measured.
