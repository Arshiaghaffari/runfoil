# Runfoil fuzz targets

A standalone [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) project (libFuzzer).
It is excluded from the root workspace (`exclude = ["fuzz"]` in `<repo>/Cargo.toml`) and is
its own workspace with its own `Cargo.lock`, so the pinned stable toolchain never builds it.
It needs a nightly toolchain and cargo-fuzz (recorded runs used cargo-fuzz 0.13.2; see
[`docs/engineering/MEASUREMENTS.md`](../docs/engineering/MEASUREMENTS.md)).

## Targets

| Target | Entry points | Contracts asserted besides "never panics" |
| --- | --- | --- |
| `strace_import` | `runfoil_strace::import_bytes`, `import_reader` (1–13-byte chunks), `try_build_manifest` | chunked and in-memory import agree; output passes `validate_structure`; the serialized evidence is no larger than `max_evidence_bytes`; serialize → `parse_evidence` round trip is identical; `try_build_manifest` succeeds and equals `build_manifest`; `verify_bytes` with that manifest passes |
| `evidence_parse` | `runfoil_evidence::parse_evidence`, `validate_structure`, `build_manifest`, `try_build_manifest`, `verify_bytes` (no manifest, the reference manifest, a manifest built for the input) | a parsed document has no argument array longer than `MAX_ARG_ELEMENTS` and no argument string longer than `MAX_ARG_STRING_BYTES`; integrity never passes without a manifest or against another file's manifest; against a manifest built for the same bytes it passes when that manifest is itself valid (`parse_manifest` accepts it) and never passes otherwise; `try_build_manifest` (with a fixed file name and with the document's `capture.source.name`) returns exactly `build_manifest`'s manifest when `parse_manifest` accepts it and a `malformed_manifest` error otherwise; parsed documents round-trip unchanged |
| `manifest_parse` | `parse_manifest`, `verify_bytes` of the fixed reference evidence with the input as its manifest | integrity passes only when the manifest parses and records the exact digest and length; parsed manifests round-trip unchanged |
| `baseline_parse` | `runfoil_compare::parse_baseline`, `verify_content`, `inspect`, `compare_normalized` against the reference capture | `verify_content` and `inspect` agree; a baseline whose content does not verify is never compared; parsed baselines round-trip unchanged |
| `fingerprint_parse` | `parse_fingerprint`, `compare_fingerprints`, `render_fingerprint_text` | a fingerprint equals itself; parsed fingerprints round-trip unchanged |
| `pipeline` | `import_bytes` → `runfoil_runtime::reconstruct` → `runfoil_analysis` `diagnose` and `graph::build` (JSON, DOT) → `runfoil_compare` `normalize`, `fingerprint_normalized`, `diff_normalized`, baseline `create`/`compare_normalized` | the imported evidence is no larger than `max_evidence_bytes`; written fingerprints and baselines parse back unchanged; a fresh baseline verifies; a capture has no differences from itself; a baseline has no deviations from its only source |

All targets that import strace text use the small limits in `src/lib.rs`
(`parse_limits()`, `analysis_limits()`: 64 KiB input, 4096-byte lines, 1024 events, 32
pending calls, 64 processes, nesting 8, 32 elements, 256-byte strings, 16 warnings, a 1 MiB
evidence budget (`max_evidence_bytes`); 64 descriptors per process, 256 graph nodes, 1024
edges, 512 behaviors) so every input stays fast and limit paths are reached often. Both
event limits can be reached within the 16 KiB fuzzing length: 1025 short lines stop on
`max_events` (a stored event takes at least about 660 bytes of evidence, so 1024 of them
stay under the budget), and `seeds/strace_import/evidence-budget.strace` (15 KB of wide,
nested arguments) stops on the evidence budget (`limit_max_evidence_bytes`). The event
limit was 2048 before the budget was added; 2048 small events need about 1.4 MB of
evidence, so the budget would always stop them first. The reference capture is the synthetic
`fixtures/acceptance/notewell-good.strace` and the evidence and manifest the release CLI
wrote for it (`seeds/evidence_parse/notewell-good.json`,
`seeds/manifest_parse/notewell-good.json.manifest.json`); `src/lib.rs` embeds those files,
so regenerating the seeds changes the reference.

## Layout

| Path | Tracked | Content |
| --- | --- | --- |
| `fuzz_targets/` | yes | One file per target. |
| `src/lib.rs` | yes | Shared limits, reference capture, the chunked reader and the argument extent check. |
| `src/tests.rs` | yes | Unit tests that check the seeds, dictionaries and limits against the current crates. |
| `seeds/TARGET/` | yes | Seed inputs. `pipeline` uses `seeds/strace_import/`. |
| `dicts/TARGET.dict` | yes | libFuzzer dictionaries (JSON keys and token values of the seeds). |
| `regressions/TARGET/` | yes | Minimized inputs of confirmed failures, if any (see below). |
| `make-seeds.sh` | yes | Regenerates `seeds/` and `dicts/` with a release `runfoil` binary. |
| `corpus/`, `artifacts/`, `coverage/`, `target/` | no (`.gitignore`) | Working corpus, crash artifacts, build output. |

Seeds come from the synthetic fixtures in `fixtures/acceptance/`, the lab scenario inputs in
`research/lab/scenarios/` no larger than 8 KiB (plus the malformed-input scenario with its
70 KB line cut to 5000 bytes), the JSON Schema examples in `schemas/examples/`, and evidence,
manifest, baseline and fingerprint documents written by the release CLI with
`SOURCE_DATE_EPOCH=1764806400`. `make-seeds.sh` also generates boundary inputs: the
evidence-budget trace above, and three `evidence_parse` seeds derived from the evidence
schema example with one argument just past a hard ceiling of `parse_evidence`
(`arg-elements-65537.json`: a 65,537-name `flags` argument; `arg-string-1mib-plus-1.json`
and `arg-string-utf8-1mib-plus-1.json`: a 1,048,577-byte string, ASCII and two-byte UTF-8;
about 1 MB each). Some strace seeds contain the documented dummy markers
`RUNFOIL_DUMMY_SECRET_7f3a9c` and `RUNFOIL_DUMMY_SECRET_LAB13`; they are not secrets, and the
evidence seeds contain them only in redacted form. No seed contains a real path of the
machine that produced it.

## Running

From `<repo>/fuzz` (a separate target directory keeps build output out of the source tree):

```sh
cargo +nightly test --lib --locked --target-dir "$HOME/.cache/runfoil/target-fuzz"
cargo +nightly fuzz build --target-dir "$HOME/.cache/runfoil/target-fuzz"
mkdir -p corpus/strace_import
cargo +nightly fuzz run --target-dir "$HOME/.cache/runfoil/target-fuzz" \
    strace_import corpus/strace_import seeds/strace_import -- \
    -max_total_time=300 -seed=1 -rss_limit_mb=2048 -max_len=16384 -timeout=10 \
    -print_final_stats=1
```

The unit tests (`src/tests.rs`) fail when the committed seeds or dictionaries no longer
match the current crates: the reference evidence is not what the importer writes now, a
CLI-written bundle or the schema example bundle does not verify, a `schema-example.json`
seed differs from `schemas/examples/`, a dictionary does not hold exactly the words of its
seeds, the boundary seeds are not exactly one element or byte past the ceilings, or the
evidence-budget seed no longer stops on the budget. Regenerate with
`fuzz/make-seeds.sh --cli <release runfoil>` and rerun them.

The first corpus directory is the writable working corpus; the seed directory is read only.
JSON targets add `-dict=dicts/TARGET.dict`. The `-max_len` values are 16384
(`strace_import`, `pipeline`, `baseline_parse`), 131072 (`evidence_parse`) and 4096
(`manifest_parse`, `fingerprint_parse`). With 131072, libFuzzer cuts the three
argument-ceiling seeds of `evidence_parse` (268 KB to 1.06 MB) to 128 KiB while fuzzing, so
only the replay below (and `src/tests.rs`) runs them whole. A run that kept them whole
(`-max_len=1179648`) executed about 40 % fewer inputs per second and reached less coverage
in the same time, so the fuzzing length stays at 131072.

To replay committed inputs without fuzzing, pass their directory with `-runs=0` (each file
is executed once; exit 0 means none failed). Pass a `-max_len` at least as large as the
largest input: without it, libFuzzer cuts inputs read from a directory to 1 MiB. For the
regression inputs and the seeds of `evidence_parse`:

```sh
cargo +nightly fuzz run --target-dir "$HOME/.cache/runfoil/target-fuzz" \
    evidence_parse regressions/evidence_parse -- -runs=0 -max_len=4194304
cargo +nightly fuzz run --target-dir "$HOME/.cache/runfoil/target-fuzz" \
    evidence_parse seeds/evidence_parse -- -runs=0 -max_len=4194304
```

Only targets with a `regressions/TARGET/` directory have regression inputs.

## Failures

A crash or timeout is minimized with `cargo +nightly fuzz tmin TARGET ARTIFACT`, checked to
be benign (no secrets, no private paths) and saved as `regressions/TARGET/<short-name>`. The
fix belongs in the crate, together with a unit or integration test built from the same
input; the regression file stays so the fuzz target replays it.

Committed regression inputs:

| File | Origin | What it guards |
| --- | --- | --- |
| `regressions/evidence_parse/malformed-capture-id.json` | Minimized (`cargo fuzz tmin`, 1618 bytes) from a crash of an earlier version of the `evidence_parse` harness, which asserted that a manifest built for any parseable document must verify. | `parse_evidence` accepts a document whose `capture_id` lacks capture-ID syntax (that check belongs to `validate_structure`), so `build_manifest` yields a manifest that `parse_manifest` rejects and integrity cannot pass. This was a harness bug, not a crate bug; the harness now asserts a pass only when the built manifest is itself valid, and asserts a non-pass otherwise. |
| `regressions/evidence_parse/oversized-manifest-reasons.json` | Written by hand (not found by random fuzzing) to probe the `try_build_manifest` check added to the harness: the evidence schema example as compact JSON with 879 sorted, unique 64-byte completeness reason codes (65,582 bytes). 878 codes do not fail. | `try_build_manifest` is documented to refuse any manifest `parse_manifest` would reject, but it checks only the field rules, not the `MAX_MANIFEST_BYTES` (64 KiB) size limit. For this document the built manifest is 65,603 bytes: `try_build_manifest` returns it and `parse_manifest` rejects it as `malformed_manifest`. A crate bug in `runfoil-evidence` (the CLI cannot write such a document: import reason codes come from a fixed set and file names are at most 255 bytes), now fixed: `try_build_manifest` also checks the serialized manifest against `MAX_MANIFEST_BYTES`, before the field rules as `parse_manifest` does, and returns the same `malformed_manifest` error (test `try_build_manifest_refuses_what_parse_manifest_rejects` in `crates/runfoil-evidence/tests/verify.rs`, built from this input's 879 and 878 reason codes). The harness passes on this input. |

The recorded fuzz session (commands, options, executions, corpus sizes, peak memory,
crashes) and how this regression was reproduced and minimized are in
[`docs/engineering/MEASUREMENTS.md`](../docs/engineering/MEASUREMENTS.md), section A.
