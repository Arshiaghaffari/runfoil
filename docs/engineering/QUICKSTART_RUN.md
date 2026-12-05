# README quickstart: recorded run

This is the record of running the README quickstart region **verbatim** for the 0.1.0
candidate, as required by the quickstart contract (README region between the quickstart
markers; `sh` blocks only; in order; concatenated; `bash -eu`; from the root of an
archive-like layout). Every expected-output line printed in the README quickstart was checked
against this run. Paths are sanitized: `<repo>` is the source checkout, `$HOME` the home
directory, `<run>` a fresh temporary directory created for the run.

## Environment

| Item | Value |
| --- | --- |
| Date (UTC) | 2026-12-04 (rerun after the fourth fix round of this candidate: RF-B003 truncating opens and reflink clones, transfer wording in finding text, file modes whatever the umask, the bundle writer's commit check, and `verify`'s limit-stop checks; it replaces the earlier records of the same day) |
| Host | macOS 27.2.1 (Darwin), arm64 |
| Shell | `/bin/bash` 3.2.57 (the macOS system bash) |
| Toolchain | rustc 1.99.1, cargo 1.99.1 (pinned by `rust-toolchain.toml`) |
| Build | `CARGO_TARGET_DIR=$HOME/.cache/runfoil/target-docs4 cargo build --release --locked --offline -p runfoil` (cwd `<repo>`) |
| Binary | `$HOME/.cache/runfoil/target-docs4/release/runfoil`, Mach-O 64-bit arm64 executable, sha256 `61984a4d7ab6b909df1b08f6211c0ea07da173ecda41accf05d45f5d8a0f0181` |
| `runfoil --version` | `runfoil 0.1.0` |
| Not covered | Linux (not available on this host). The archive produced by `scripts/package.sh` was not used; the layout below imitates it. |

## Layout and command

A fresh directory `<run>/r1/archive/` was laid out like an extracted archive:

```
<run>/r1/archive/bin/runfoil      (copy of the binary above)
<run>/r1/archive/fixtures/        (copy of <repo>/fixtures)
<run>/r1/archive/schemas/         (copy of <repo>/schemas)
<run>/r1/archive/docs/            (copy of <repo>/docs)
<run>/r1/archive/scripts/         (copy of <repo>/scripts)
<run>/r1/archive/README.md        (copy of <repo>/README.md)
```

The `sh` blocks of the quickstart region were extracted from `<repo>/README.md` with the
`awk` command from
[QUICKSTART.md#run-the-readme-quickstart-verbatim](../QUICKSTART.md#run-the-readme-quickstart-verbatim)
into `<run>/quickstart.sh`. The archive tool's extractor
(`python3 -I -B packaging/runfoil_archive.py quickstart --readme README.md --out <run>/quickstart2.sh`)
produced a byte-identical script (`cmp`). The script was run in a minimal environment, so
that no other `runfoil` could be found on `PATH`:

```sh
cd <run>/r1/archive
env -i HOME=<run>/r1/home PATH=/usr/bin:/bin LANG=C /bin/bash -eu ../../quickstart.sh > ../output.txt 2>&1
echo $?
```

(`<run>/r1/archive` is the layout above; `r2` and `r3` are two more fresh copies of it.)

The extracted script (22 lines):

```sh
export PATH="$PWD/bin:$PATH"
runfoil --version
mkdir investigation && cd investigation
runfoil import strace ../fixtures/acceptance/notewell-good.strace -o good.json
runfoil import strace ../fixtures/acceptance/notewell-changed.strace -o changed.json
runfoil verify changed.json
runfoil diagnose changed.json
runfoil inspect changed.json --event e11 --source ../fixtures/acceptance/notewell-changed.strace
runfoil diff good.json changed.json || test $? -eq 1
runfoil import strace ../fixtures/acceptance/notewell-good-renumbered.strace -o renumbered.json
runfoil fingerprint good.json --compare renumbered.json
runfoil fingerprint good.json --compare changed.json || test $? -eq 1
runfoil baseline create -o known-good.json good.json renumbered.json
runfoil baseline compare known-good.json changed.json || test $? -eq 1
runfoil report changed.json --baseline known-good.json -o report.md
mkdir tampered
cp changed.json changed.json.manifest.json tampered/
printf ' ' >> tampered/changed.json
runfoil verify tampered/changed.json || test $? -eq 3
runfoil diagnose tampered/changed.json || test $? -eq 3
grep -c DUMMY_SECRET ../fixtures/acceptance/notewell-good.strace ../fixtures/acceptance/notewell-changed.strace
if grep -l -e DUMMY_SECRET -e 'DUMMY\\_SECRET' good.json changed.json renumbered.json known-good.json report.md; then exit 1; fi
```

## Result

| Run | Purpose | Exit status |
| --- | --- | --- |
| Verbatim | The script above with the real binary | **0** |
| Instrumented | The same script in a second fresh layout, with `bin/runfoil` replaced by a wrapper that runs the same binary and logs each invocation's exit status | 0 |
| Timing | The same script in a third fresh layout | 0; `real 0.11` s (`/usr/bin/time -p`) |

Exit status of every `runfoil` invocation (instrumented run):

| # | Command | Exit | Meaning |
| --- | --- | --- | --- |
| 1 | `runfoil --version` | 0 | |
| 2 | `runfoil import strace …/notewell-good.strace -o good.json` | 0 | evidence written |
| 3 | `runfoil import strace …/notewell-changed.strace -o changed.json` | 0 | evidence written |
| 4 | `runfoil verify changed.json` | 0 | verification passed |
| 5 | `runfoil diagnose changed.json` | 0 | printed |
| 6 | `runfoil inspect changed.json --event e11 --source …` | 0 | printed |
| 7 | `runfoil diff good.json changed.json` | **1** | differences found |
| 8 | `runfoil import strace …/notewell-good-renumbered.strace -o renumbered.json` | 0 | evidence written |
| 9 | `runfoil fingerprint good.json --compare renumbered.json` | 0 | `EQUAL` |
| 10 | `runfoil fingerprint good.json --compare changed.json` | **1** | `DIFFERENT` |
| 11 | `runfoil baseline create -o known-good.json good.json renumbered.json` | 0 | baseline written |
| 12 | `runfoil baseline compare known-good.json changed.json` | **1** | deviations found |
| 13 | `runfoil report changed.json --baseline known-good.json -o report.md` | 0 | report written |
| 14 | `runfoil verify tampered/changed.json` | **3** | verification failed |
| 15 | `runfoil diagnose tampered/changed.json` | **3** | evidence refused |

The two `grep` commands are not `runfoil` invocations: the first printed the counts below
(exit 0); the second listed no file and exited 1, so the `if` did not exit.

Expected-output check: all 38 lines of the `text` blocks in the README quickstart region
(excluding the `...` elision lines) occur as complete lines in the verbatim run's output;
0 missing (the same holds for the instrumented and timing runs). The verbatim and
instrumented outputs are identical once the 64-digit evidence digests are masked; the
digests differ because they cover the creation time.

## Key output lines (verbatim run)

Evidence digests depend on the creation time and are replaced by `…` here; capture IDs,
fingerprints and the baseline content digest do not depend on it.

```text
runfoil 0.1.0
runfoil: imported notewell-good.strace: 32 events, 2 processes from 33 lines (3672 bytes read)
runfoil: coverage: capture complete, parse complete
runfoil: wrote evidence good.json and manifest good.json.manifest.json (capture cap-5677e84b8e513a70, sha256 …)
runfoil: imported notewell-changed.strace: 24 events, 2 processes from 25 lines (2797 bytes read)
runfoil: wrote evidence changed.json and manifest changed.json.manifest.json (capture cap-2a4c8e813ee28385, sha256 …)
verify       PASS (runfoil-verify/1)
structure    pass (24 events, 2 processes)
completeness complete (capture complete, parse complete)
provenance   not_established (unkeyed_sha256_manifest)
ruleset    2; 2 findings
#1 RF-D002@e11 [diagnosis] severity high, observation verified, root cause correlated
    Missing configuration file: /etc/notewell/notewell.conf
    outcome: failed (ENOENT)
    root cause (correlated): The missing file /etc/notewell/notewell.conf is the likely cause of the abnormal termination of p1, which exited with status 78 (e24). …
#2 RF-D002@e12 [observation] severity info, confidence verified
    File probe failed: /home/alice/.notewell.local.conf
runfoil: warning: --source prints raw input lines as recorded; they are not redacted
  line 11: 4310  1733390000.202000 openat(AT_FDCWD, "/etc/notewell/notewell.conf", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory) <0.000018>
left : cap-5677e84b8e513a70 (32 events, 17 behaviors, complete)
right: cap-2a4c8e813ee28385 (24 events, 14 behaviors, complete)
added 6, removed 9, modified 1, unchanged 7, coverage-limited 0
~ file open_read /etc/notewell/notewell.conf by /usr/local/bin/notewell: completed [cap-5677e84b8e513a70:e11] -> failed ENOENT [cap-2a4c8e813ee28385:e11]
exit /usr/local/bin/notewell: exited 0 -> exited 78
runfoil: wrote evidence renumbered.json and manifest renumbered.json.manifest.json (capture cap-4eb1a870571f3867, sha256 …)
result EQUAL
result DIFFERENT
runfoil: wrote baseline known-good.json (known-good): 2 sources, 17 behavior entries, content sha256 ddf8a3d6fc0d730fe2756b1802c30018a4152363a100baff006609266180bca6
deviations 16 (coverage-limited 0)
new_execution exec exec /usr/bin/logger by /usr/local/bin/notewell: observed completed [cap-2a4c8e813ee28385:e15]
outcome_changed file open_read /etc/notewell/notewell.conf by /usr/local/bin/notewell: baseline completed -> observed failed ENOENT [cap-2a4c8e813ee28385:e11]
runfoil: wrote report.md
verify       FAIL (runfoil-verify/1)
runfoil: error[length_mismatch]: evidence is 29669 bytes but the manifest records 29668 bytes (at manifest:/evidence/bytes)
runfoil: error[hash_mismatch]: SHA-256 of the evidence bytes differs from the manifest digest (at manifest:/evidence/sha256)
runfoil: verification failed: tampered/changed.json
runfoil: error[length_mismatch]: evidence tampered/changed.json failed verification; refusing to analyze it: length_mismatch: evidence is 29669 bytes but the manifest records 29668 bytes (at manifest:/evidence/bytes)
runfoil:   error[hash_mismatch]: SHA-256 of the evidence bytes differs from the manifest digest (at manifest:/evidence/sha256)
../fixtures/acceptance/notewell-good.strace:3
../fixtures/acceptance/notewell-changed.strace:1
```

Fingerprints: good and renumbered `9125d5e8a46ce021793423d8ec2494040fd7b3e188909f1377f65188d152b114`
(17 behaviors); changed `152773fead505dfe42a2dcdb451020c882cf76c8da78d172aca5a2db4f6315da`
(14 behaviors). Baseline deviations by category: `new_execution` 1, `new_destination` 2,
`new_behavior` 3, `outcome_changed` 1, `missing_behavior` 9. Capture IDs, fingerprints, the
baseline content digest, the evidence and manifest sizes, the size of `report.md` and every
diff and baseline count are the same as in the previous record, and so is every key output
line above: the quickstart traces have no `O_TRUNC` open, reflink clone or in-kernel
transfer and no RF-B003 finding, and the run used the default umask, so nothing this fix
round changed shows in the quickstart output.

Files in `investigation/` after the run (mode, bytes, name):

```text
-rw------- 29668 changed.json
-rw------- 553 changed.json.manifest.json
-rw------- 37989 good.json
-rw------- 550 good.json.manifest.json
-rw------- 7344 known-good.json
-rw------- 38000 renumbered.json
-rw------- 556 renumbered.json.manifest.json
-rw------- 14681 report.md
drwxr-xr-x 128 tampered
```

## Additional commands (docs/QUICKSTART.md "Going further")

Run afterwards in the verbatim run's `investigation/` directory with
`PATH=<run>/r1/archive/bin:/usr/bin:/bin`:

| Command | Exit | Observed |
| --- | --- | --- |
| `runfoil inspect changed.json` | 0 | summary view; processes `p1 … exited 78`, `p2 … exited 0` |
| `runfoil inspect good.json --event e12` | 0 | `args 3</etc/notewell/notewell.conf>, [REDACTED:payload len=58], 4096` |
| `runfoil diagnose changed.json --format json > diagnosis.json` | 0 | |
| `jq -r '.findings[] \| [.rank, .id, .kind, .severity, .confidence, .outcome, .errno] \| @tsv' diagnosis.json` | 0 | `1 RF-D002@e11 diagnosis high verified failed ENOENT`, `2 RF-D002@e12 observation info verified failed ENOENT` (tab-separated) |
| `runfoil report changed.json --format html -o report.html` | 0 | `runfoil: wrote report.html` |
| `runfoil report changed.json --format text > report.txt` | 0 | |
| `runfoil report changed.json --format json -o report.json` | 0 | `runfoil: wrote report.json` |
| `runfoil graph changed.json --format dot -o graph.dot` | 0 | `runfoil: wrote graph.dot` |
| `runfoil export changed.json -o changed.jsonl` | 0 | `runfoil: wrote changed.jsonl` |
| `python3 -I ../scripts/check-export.py --forbid DUMMY_SECRET changed.jsonl` | 0 | `ok: 31 records (2 process, 24 event, 2 finding) for cap-2a4c8e813ee28385, verification verified` |
| `runfoil baseline inspect known-good.json` | 0 | `content ddf8a3d6… (verified)`, `behaviors 17`, `sources 2 (not covered by the content digest)` |
| `runfoil rules` | 0 | `Runfoil rules (runfoil-rules/1), ruleset 2: 15 rules` |
| `runfoil doctor` | 0 | `live capture      UNAVAILABLE` (`live capture with strace requires Linux`, `no tracer was found`) |
| `runfoil fingerprint good.json --format json > good.fp.json` | 0 | |
| `runfoil fingerprint renumbered.json --compare good.fp.json` | 0 | `result EQUAL` |
| `runfoil diff good.json renumbered.json` | 0 | `added 0, removed 0, modified 0, unchanged 17, coverage-limited 0` |
| `runfoil capture -o cap.json -- /usr/bin/true` | 5 | `runfoil: error[tracer_not_found]: …` (expected on macOS) |

After these commands, `grep -rlc DUMMY_SECRET .` and `grep -rl 'DUMMY\\_SECRET' .` in
`investigation/` found no match in any file (exit 1 each), including `report.html`,
`report.json`, `report.txt`, `changed.jsonl`, `graph.dot`, `diagnosis.json` and
`good.fp.json`. The three files created by shell redirection (`diagnosis.json`,
`good.fp.json`, `report.txt`) have mode `0644` from the umask; every file written by Runfoil
has mode `0600`.

## Reproducibility check

Separately, `notewell-good.strace` and `notewell-good-renumbered.strace` (from
`<repo>/fixtures/acceptance/`) were imported, a baseline was created from them, and a
Markdown report of `good.json` with that baseline was written, twice, in two fresh
directories, with `SOURCE_DATE_EPOCH=1733300000`:

```sh
export SOURCE_DATE_EPOCH=1733300000
runfoil import strace <repo>/fixtures/acceptance/notewell-good.strace -o good.json
runfoil import strace <repo>/fixtures/acceptance/notewell-good-renumbered.strace -o renumbered.json
runfoil baseline create -o known-good.json good.json renumbered.json
runfoil report good.json --baseline known-good.json -o report.md
```

Every command exited 0 in both directories. `cmp` found the two copies of `good.json`,
`good.json.manifest.json`, `renumbered.json`, `renumbered.json.manifest.json`,
`known-good.json` and `report.md` byte-identical. The evidence digest of `good.json` was
`9809b9e1e311918d82d6efc5a7ca46a3963ef9cfa0e7ce1f234f5fed6ffa6a62`, with
`"created_at": "2024-12-04T08:13:20Z"`.

## How to repeat

From an extracted archive (or the layout above), run the commands in
[QUICKSTART.md#run-the-readme-quickstart-verbatim](../QUICKSTART.md#run-the-readme-quickstart-verbatim).
`scripts/smoke-archive.sh` does the same as part of the archive smoke test. When the README
quickstart changes, repeat the run and update this record.
