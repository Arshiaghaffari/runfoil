# Runfoil benchmark harness

This directory measures how long whole `runfoil` processes take and how much memory they
use on deterministic synthetic traces. The commands measured are `import strace`, `verify`,
`graph`, `diagnose`, `diff`, `fingerprint`, `report` and `export`. On Linux, when a usable
tracer is available, the harness also measures the overhead of live tracing.

| File | Purpose |
| --- | --- |
| `run-bench.sh` | Entry point: a bash wrapper that runs `run_bench.py` with `python3 -I`. |
| `run_bench.py` | The harness. It needs Python 3.8 or newer and uses only the standard library. |
| `results/` | The release-candidate run (tree `40ad6552…`, binary sha256 `22466cbb…`) on the development host with no other builds, tests or fuzzing running. These are the numbers to quote for this host. |
| `results-linux-ci/` | A `--quick` run with live tracing overhead on a GitHub-hosted `ubuntu-24.04` x86_64 runner, made by CI run 47531918371 (a run of the repository's pre-publication copy, whose logs are not public; see `docs/engineering/VERIFICATION.md`, Public repository; code tree `df34bc29…`, static `x86_64-unknown-linux-musl` binary, sha256 `85e4e162…`). Shared 2-core runner: indicative numbers only. |
| `results-provisional/` | One full run on the development host. It is labelled **PROVISIONAL** because the host was shared with other work, so these are not reference numbers. |

## Running it

```sh
export CARGO_TARGET_DIR="$HOME/.cache/runfoil/target-bench"
cargo build --release --locked -p runfoil
research/bench/run-bench.sh --cli "$CARGO_TARGET_DIR/release/runfoil" --out bench-results
research/bench/run-bench.sh --cli "$CARGO_TARGET_DIR/release/runfoil" --out bench-quick --quick
```

| Option | Meaning |
| --- | --- |
| `--cli PATH` | Required. The `runfoil` binary to measure. Use a release build. |
| `--out DIR` | Results directory. If it already exists, it must be empty. Default: `./runfoil-bench-<UTC timestamp>`. |
| `--quick` | Runs only the smallest size (10 000 lines with the default sizes), with 3 measured runs. |
| `--sizes N,N,...` | Dataset sizes in lines. Default: `10000,100000,800000`. |
| `--runs N` | Measured runs per command. Default: 5 (3 with `--quick`). |
| `--warmup N` | Warm-up runs per command. Default: 1. |
| `--work DIR` | Parent directory for the temporary work directory, created if missing. Default: the system temporary directory. The harness creates its own `runfoil-bench-*` subdirectory and removes it at the end. |
| `--keep-work` | Keeps the work directory, which holds the datasets and evidence. |
| `--timeout S` | Per-sample timeout. Default: 900 s. When it fires, the time tool and runfoil are killed as one process group. |
| `--skip-live` | Skips the live tracing overhead measurement. |
| `--provisional`, `--note TEXT` | Labels the results. `--note` is stored verbatim, so do not put private data in it. |

The harness exits with one of these codes:

* 0: every measurement completed with the expected runfoil exit codes, and every command produced identical output on every run.
* 1: at least one measurement failed or was skipped. The reason is in `summary.md` and `results.json`.
* 2: a usage or environment error. Examples: the CLI is missing or not executable, the generator is missing, or the output directory is not empty.

If live tracing overhead cannot be measured, the harness records that in the results. This does not count as a failure.

Disk and memory needed at the default 800 000-line size: the work directory holds at most about 2.7 GiB (two 98 MiB traces, two 839 MiB evidence files and one output at a time, the largest being the 839 MiB evidence written by `import`). In the release-candidate run (`results/`), `diff` at 800 000 lines had the highest peak RSS (median 2900 MiB), followed by `fingerprint` (1991 MiB), `graph` (1827 MiB), `diagnose`, `report` and `export` (1749 MiB each), `verify` (1411 MiB) and `import` (970 MiB). Plan for about 3 GiB of free memory at this size.

## What is measured

### Datasets

The datasets come from `research/lab/scenarios/14-large-trace/generate.py`, which the
harness calls as `--lines N --out PATH --seed S --stats`. The output is a pure function of
the line count and the seed. The generator writes complete, well-formed, multi-process
strace 6.x text in `-f -ttt -T -y` style. For each size the harness generates:

* `left.strace` with seed 1414. This is the input to every command. For sizes pinned in the
  scenario's `expected.json` (100 000 and 1 000 000 lines), the harness compares the sha256
  with the pinned value and aborts on a mismatch.
* `right.strace` with seed 1415. It has the same size and shape but different random
  choices, and it is used only as the right side of `diff`. The two traces differ, so `diff`
  is expected to exit 1.

Both traces are imported once as untimed setup (`left.json`, `right.json` and their
manifests). The harness then reads the event and process counts with
`runfoil inspect --format json`. `SOURCE_DATE_EPOCH=1796380000` and `LC_ALL=C` are set for
every runfoil process, so evidence written by `import` is byte-identical from run to run.

**Why the largest default size is 800 000 lines and not 1 000 000.** The evidence file
takes about 8.6 bytes per input byte. A 1 000 000-line trace (128 MB) imports with exit
code 0, and no warning, into 1 100 262 150 bytes of evidence. That is more than the 1 GiB
(1 073 741 824-byte) evidence read limit. This was observed on the development host:

* With `--sizes 1000000` (`results-provisional/limit-1m/`), the setup `inspect` refused
  the evidence with exit code 2 and `error[unreadable_input]`.
* Run by hand on the same evidence, `verify`, `inspect`, `graph`, `diagnose`, `diff`,
  `fingerprint`, `report`, `export` and `baseline create` each exited 2 with
  `error[unreadable_input]`.

At 800 000 lines the evidence is about 0.82 GiB, which is under the limit. If the harness
is given a size whose evidence cannot be read back, it still times `import` and records
every analysis command as `skipped`, with the refusal as the reason.

### Commands

All paths are relative to the size's work directory. Standard output is redirected to a
file in the work directory, so writing the result is part of the measurement.

| Name | Command line | Output | Expected exit |
| --- | --- | --- | --- |
| `startup` | `runfoil --version` | stdout | 0 |
| `import` | `runfoil import strace left.strace -o out/import.json` | evidence + manifest | 0 |
| `verify` | `runfoil verify left.json` | stdout → `out/verify.txt` | 0 |
| `graph` | `runfoil graph left.json --format json -o out/graph.json` | file | 0 |
| `diagnose` | `runfoil diagnose left.json --format json` | stdout → `out/diagnose.json` | 0 |
| `diff` | `runfoil diff left.json right.json --format json` | stdout → `out/diff.json` | 1 |
| `fingerprint` | `runfoil fingerprint left.json --format json` | stdout → `out/fingerprint.json` | 0 |
| `report` | `runfoil report left.json --format markdown -o out/report.md` | file | 0 |
| `export` | `runfoil export left.json -o out/export.jsonl` | file | 0 |

Every analysis command first verifies the evidence against its manifest (hash and
structure), as `runfoil verify` does, so that cost is part of every row.

### Timing boundary

Each sample is one whole process, timed with a monotonic clock in the harness
(`time.perf_counter_ns()`). The clock starts just before the harness spawns the
measurement tool, and it stops once the harness has reaped that tool with `os.wait4`.

The measured time includes:

* starting `/usr/bin/time` and then `runfoil` (fork, exec, dynamic loading). The
  `startup` row (`runfoil --version`) shows this fixed per-process cost.
* reading every input file (trace, evidence, manifest).
* all computation.
* writing every output, either the `-o` file or standard output redirected to a file.
  Evidence and `-o` files are written atomically and flushed to disk by runfoil
  (`docs/CLI_REFERENCE.md`, "Output files"), so storage latency is inside the boundary
  for `import`, `graph`, `report` and `export`. Standard output redirected to a file is
  not flushed by runfoil.
* process exit.

The measured time excludes deleting the previous run's outputs, hashing outputs, parsing
the time report and all dataset generation or setup.

Inputs are in the operating system's file cache, because they were written or read moments
before. The time tool's own `real` figure (10 ms resolution) and its user and system CPU
times are recorded as cross-checks.

### Runs and statistics

* Each size gets one warm-up round followed by N measured rounds. A round runs every
  command once, in the order listed above (round-robin), so slow drift in background load
  spreads over all commands instead of hitting one of them.
* Every sample is kept, including warm-ups, in `results.json` and `samples.csv`.
  Statistics cover measured runs only: median, min and max of elapsed time, user and
  system CPU time, and peak RSS.
* The first warm-up run of each command is also reported separately as `first_run`.
* Derived values come from the median elapsed time:
  * events/s: events in the input evidence, counting both sides for `diff`.
  * lines/s and input MiB/s: for `import`.
  * µs per event.
  * peak RSS per input byte and per event.
* Scaling: for consecutive sizes, and from the smallest to the largest size, the harness
  reports the event, time and RSS ratios. It also reports the exponent k in
  `time ∝ events^k`, both raw and "net" (net subtracts the `startup` median). It flags
  `superlinear-time` or `superlinear-memory` when k > 1.2 between the two largest sizes.
  On a noisy host, treat these flags as leads to investigate, not as results.
* Determinism: the sha256 of every output is recorded, and a command whose output differs
  between runs fails.

### Peak RSS and the measurement tool

The harness detects the tool at start-up:

| Host | Tool | Unit as reported | Field used |
| --- | --- | --- | --- |
| macOS | `/usr/bin/time -l` | bytes | `maximum resident set size` (and `peak memory footprint`, recorded as well) |
| Linux | `/usr/bin/time -v` (GNU time) | KiB | `Maximum resident set size (kbytes)` |
| Other, or the tool is missing | Python `os.wait4()` rusage of the process | bytes (macOS), KiB (Linux) | `ru_maxrss` |

All values are converted to bytes. Peak RSS belongs to the `runfoil` process; for
`capture` on Linux it is whatever GNU time reports for the process it ran.

### Cold starts

**No genuine cold start is measured.** A cold start would require dropping the operating
system's file cache, which needs root. On Linux that is
`sync; echo 3 | sudo tee /proc/sys/vm/drop_caches`; on macOS it is `sudo purge`. The
harness never does this. The `first_run` value of each command is therefore not a cold
start: its inputs and the binary had just been written or read. To measure one by hand on
Linux, drop the caches as root before a single run of one command (for example
`/usr/bin/time -v runfoil verify left.json`), and repeat the drop before every sample.

### Live tracing overhead

On Linux, the harness first runs `runfoil doctor --format json`. If it reports capture as
`ready` or `degraded`, the harness times two benign workloads in its own work directory:

* `shell-io-loop`: 20 000 truncating redirections in one shell process
  (`: > bench-io.tmp`), so open, dup and close calls with no fork.
* `shell-exec-loop`: 300 starts of the `true` program (fork, exec and wait).

Each workload is timed directly (`/bin/sh -c SCRIPT`) and under
`runfoil capture -o cap.json -- /bin/sh -c SCRIPT`. Both use the same measurement tool,
working directory and environment, with one warm-up and N measured runs, and the direct
and captured runs alternate. The overhead is reported as the ratio and the difference of
the two medians.

Capture time includes tracing, importing the trace and writing the evidence bundle. The
evidence's `capture.live.wall_time_ms`, which runs from launch to tracer exit, is read
back to separate the tracing cost from the rest.

If capture exits with any code other than 0, the measurement is recorded as unavailable
with the observed exit code and error class. Exit code 5 means the tracer is unavailable
or ptrace was denied.

**On this development host (macOS arm64) the measurement is unavailable.** `runfoil doctor`
reports capture `unavailable` ("live capture with strace requires Linux; no tracer was
found"), and a probe `runfoil capture -o probe.json -- /bin/sh -c 'exit 0'` exits with code
5 and `error[tracer_not_found]`. The Linux branch of the harness ran against a real tracer
(strace 6.8) on a GitHub-hosted `ubuntu-24.04` runner on 2026-12-05; the results are in
`results-linux-ci/` ([Linux CI results](#linux-ci-results-github-hosted-runner-quick)).

To measure it on Linux, with strace installed and ptrace permitted (check with
`runfoil doctor`), either run the harness there or run these commands by hand:

```sh
W=$(mktemp -d) && cd "$W"
LOOP='i=0; while [ "$i" -lt 20000 ]; do : > bench-io.tmp; i=$((i+1)); done; rm -f bench-io.tmp'
# direct: 1 warm-up + 5 measured runs
for r in 0 1 2 3 4 5; do /usr/bin/time -v /bin/sh -c "$LOOP" 2>&1 | grep -E 'Elapsed|Maximum resident'; done
# under capture: 1 warm-up + 5 measured runs (same workload, same directory)
for r in 0 1 2 3 4 5; do rm -f cap.json cap.json.manifest.json; /usr/bin/time -v runfoil capture -o cap.json -- /bin/sh -c "$LOOP" 2>&1 | grep -E 'Elapsed|Maximum resident|capture finished|wrote evidence'; done
runfoil inspect cap.json --format json | python3 -c 'import json,sys; print(json.load(sys.stdin)["live"]["wall_time_ms"])'
```

### Environment record

`results.json` records:

* OS name, version and build, and the kernel release.
* CPU architecture, model and core counts (performance and efficiency cores on Apple
  silicon), hardware model and memory.
* Load averages at the start and the end of the run.
* The Python version.
* The measurement tool and its units.
* The `rustc -vV` line that the toolchain resolves to inside the repository (where
  `rust-toolchain.toml` applies) and the channel from `rust-toolchain.toml`.
* The rustc commit hashes embedded in the binary (`/rustc/<hash>/` panic locations),
  compared with that rustc.
* The explicit `[profile.release]` settings from `Cargo.toml`.
* The binary's size, sha256 and `runfoil --version`.
* The generator's sha256.

The harness cannot prove which profile a binary was built with. It records only whether
the path contains `/release/`.

Paths are recorded with placeholders: `<repo>`, `<work>`, `<out>` and `$HOME`. The binary
under test is recorded as `<cli-dir>/<basename>` with its size and sha256, never by its
absolute path. Host names, user names and environment variables are not recorded. After
writing the results, the harness searches them for the home directory, the user name, the
host name (names shorter than 3 characters are not searched) and the absolute path of the
binary, and scans them with `scripts/secret-scan.py`; the run fails if it finds anything.

## Output files

* `results.json`: format `runfoil-bench`, `format_version` 1. It holds the invocation,
  environment, cli, measurement method, generator, datasets (sizes, sha256, generator
  counts, setup import and inspect accounting), `startup`, `results` (one entry per size
  and command, with statistics, derived rates, `first_run` and every sample), `scaling`,
  `live_overhead`, `flags` and `failures`.
* `samples.csv`: one row per sample, warm-ups included.
* `summary.md`: the human-readable version of the above.

## Release-candidate results (development host, quiet)

`results/` holds the run on the release-candidate binary (sha256
`22466cbb7d25187a539b4cbb1f27b2e95c4723f5606ec09b090f76c3d7ade7b4`, built from tree
`40ad6552a68b6aefc44de41b0d2fffccd8f9360f` by `scripts/build-release.sh`): the default
sizes (10 000, 100 000 and 800 000 lines), 1 warm-up and 5 measured runs, on macOS arm64
(Apple M4, 10 cores, 16 GiB). No other builds, tests or fuzzing ran during it; a lab run
had ended ten seconds before it started (that lab run was later replaced by the committed
`--quiet-host` run). The 1-minute load average was 4.55 at the start, consistent with that
recent activity, and 2.21 at the end. Command:

```sh
research/bench/run-bench.sh --cli "$HOME/.cache/runfoil/target-final/release/runfoil" \
  --out research/bench/results --work "$SCRATCH/benchwork" \
  --note "release candidate tree 40ad6552; macOS arm64 host otherwise idle"
```

* The harness exited 0. Every command completed with its expected exit code and produced
  byte-identical output on every run. The 100 000-line dataset matched the sha256 pinned
  in scenario 14.
* Medians at 800 000 lines (717 309 events; ranges in `summary.md`): `import` 7.41 s
  (96.8k events/s, 13.2 MiB/s of trace), `verify` 2.33 s, `graph` 3.24 s, `diagnose`
  2.96 s, `diff` 7.66 s (both sides), `fingerprint` 2.98 s, `report` 3.73 s, `export`
  6.12 s. The widest range was `fingerprint` (2.968 to 3.420 s, one slow sample).
* Scaling exponents between 100 000 and 800 000 lines ranged from 0.93 (`graph`) to 1.00
  (`diagnose`, `diff`, `export`), so no superlinear flag was raised.
* Peak RSS of `import` at 800 000 lines was 969.8 MiB (9.9 bytes per trace byte), down
  from 1890 MiB in the provisional run. This confirms in the harness the streaming bundle
  writer measured below. The analysis commands used 1.8 to 2.6 bytes per evidence byte.
* Process start floor (`runfoil --version`): 4 ms, 2.6 MiB.
* Live tracing overhead: unavailable on this host (no Linux, no strace); see the
  [Linux CI results](#linux-ci-results-github-hosted-runner-quick).

## Linux CI results (GitHub-hosted runner, quick)

`results-linux-ci/` holds a `--quick` run (10 000-line datasets, 1 warm-up and 3 measured
runs) made on 2026-12-05 by CI run 47531918371 (commit `3b91f4b`, code tree `df34bc29…`) on a
GitHub-hosted `ubuntu-24.04` x86_64 runner (Ubuntu 24.04.5 LTS, kernel 7.0.0-1018-aws, 2
cores, strace 6.8), with the static `x86_64-unknown-linux-musl` `runfoil` built in that run
(sha256 `85e4e162…`). The runner is a shared virtual machine, so the timings are indicative
only; do not compare them with the macOS results above. The run is recorded in
[VERIFICATION.md](../../docs/engineering/VERIFICATION.md#linux-and-reproducibility-pass-code-tree-df34bc29-2026-12-05).

* Every command completed with its expected exit code and produced the same output on
  every run.
* Medians: `import` 0.383 s (25.6k events/s), `verify` 0.071 s; the others are in
  `summary.md`.
* Live tracing overhead (medians): `shell-io-loop` (20 000 iterations) took 0.085 s
  directly and 7.593 s under `runfoil capture` (×89.5). The tracer's wall time
  (`capture.live.wall_time_ms`) was 2.152 s for 160 111 events; the rest is importing the
  trace and writing the evidence bundle. `shell-exec-loop` (300 iterations) took 0.090 s
  directly and 0.799 s under capture (×8.85).

## Provisional results (development host)

`results-provisional/` holds one full default run (10 000, 100 000 and 800 000 lines; 1
warm-up and 5 measured runs; release binary built with the pinned 1.99.1 toolchain) on
macOS arm64 (Apple M4, 16 GiB). The 1-minute load average was 2.68 at the start and 5.65
at the end, and other agents shared the host during the run. `results-provisional/limit-1m/` holds the
1 000 000-line limit probe described above, with one import run.

These figures are **provisional**. Use them to check that the harness works and to see the
rough shape of the results, not as reference numbers:

* Every command completed with its expected exit code, and every command produced
  byte-identical output on every run (including the evidence written by `import`). The
  100 000-line dataset matched the sha256 pinned in scenario 14.
* Every command scaled roughly linearly in time with the event count. The exponents
  between 100 000 and 800 000 lines ranged from 0.83 (`import`) to 1.04 (`diff`), so no
  superlinear flag was raised.
* Peak RSS grew roughly linearly with the input. At 800 000 lines it was about 2 bytes per
  evidence byte for the analysis commands and about 19 bytes per trace byte for `import`
  (the `import` figure predates the streaming bundle writer; see below).

### Import peak memory after streaming

The bundle writer now streams the evidence into its temporary file instead of building the
whole text in memory. The evidence owner measured `import` alone on macOS arm64 with a
release build, on an 800 000-line scenario-14 trace with seed 1414 (102,627,168 B input)
and default limits (804,405,099 B evidence): maximum RSS 2,620,964,864 B before the change
and 1,016,823,808 B after it, with byte-identical evidence. That measurement was made
outside this harness and was not rerun for this README; the provisional results above
were not regenerated. [`docs/engineering/MEASUREMENTS.md`](../../docs/engineering/MEASUREMENTS.md#d-import-peak-memory)
records the same numbers.
* Live tracing overhead is unavailable on this host (see above).

## Interpreting results and known limits

* Whole-process timing includes start-up, which is a few milliseconds (`startup` row). At
  the smallest size this is a visible share of each command; at the largest it is not.
  Use the "net" exponent when comparing scaling across small sizes.
* Peak RSS of the analysis commands was about 1.8 to 2.6 times the evidence size in the
  release-candidate run. That is consistent with each command holding the whole evidence
  document in memory; the harness measures it but does not inspect the code. Memory is
  therefore bounded only through the input limits: `--max-input-bytes` (default 256 MiB),
  `--max-events` (default 2 000 000) and the 1 GiB evidence read limit. See
  `rss_per_input_byte` in the results.
* Results from a busy machine are noisy. The ranges (min, max) and the load averages in
  the summary show how noisy a run was. For reference numbers, use a quiet machine on AC
  power with no other builds running, run the full harness without `--quick`, and keep the
  whole results directory.
* macOS and Linux numbers are not directly comparable: the tools differ, RSS accounting
  differs, and macOS `peak memory footprint` has no Linux equivalent.
