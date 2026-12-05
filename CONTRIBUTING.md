# Contributing

Thank you for helping improve Runfoil.

## Before you start

- Read [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and the internal contracts in
  [`docs/engineering/CONTRACTS.md`](docs/engineering/CONTRACTS.md).
- Read [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md),
  [`docs/security/THREAT_MODEL.md`](docs/security/THREAT_MODEL.md) and
  [`docs/PRIVACY.md`](docs/PRIVACY.md) before changing parsing, redaction, verification,
  rendering, file output or capture.
- Use only benign, synthetic inputs in tests, fixtures, issues and pull requests. Never commit
  or attach real host traces, credentials or personal data. Use dummy markers such as
  `RUNFOIL_DUMMY_SECRET_*` for privacy tests.
- Report suspected vulnerabilities as described in [`SECURITY.md`](SECURITY.md), not in public
  issues.

## Development checks

All of these must pass before a change is merged (CI runs the same commands):

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-targets --all-features --locked
cargo build --release --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked
```

The toolchain is pinned in `rust-toolchain.toml` (1.99.1). The minimum supported Rust
version is 1.88; CI checks it with:

```sh
rustup toolchain install 1.88.0 --profile minimal
cargo +1.88.0 test --workspace --all-targets --locked
```

If you set `CARGO_TARGET_DIR`, the binaries below are in `$CARGO_TARGET_DIR/release/`
instead of `./target/release/`.

## Checks against a built binary

Offline acceptance runner (exit 0: every check passed; 1: a check failed; 2: usage or
environment error):

```sh
cargo build --release --locked --workspace
./target/release/runfoil-acceptance --cli ./target/release/runfoil \
    --fixtures fixtures/acceptance --schemas schemas
```

Add `--format json` for the machine-readable result (`runfoil-acceptance`, format version 1).
See [`docs/ACCEPTANCE.md`](docs/ACCEPTANCE.md).

Lab scenarios and benchmarks (bash and the Python 3 standard library only):

```sh
research/run-lab.sh --cli ./target/release/runfoil --out /tmp/runfoil-lab
research/bench/run-bench.sh --cli ./target/release/runfoil --out /tmp/runfoil-bench --quick
```

Candidate archive and its smoke test. `package.sh` accepts only
binaries built by `scripts/build-release.sh`, which remaps build-host paths. The smoke test
runs ten steps on the archive, among them a content scan, a check of every relative link in
the packed Markdown files, the acceptance runner and the README quickstart:

```sh
scripts/build-release.sh --target-dir target
scripts/package.sh --target-dir target --out dist
scripts/smoke-archive.sh dist
```

Content scan of the tracked files (the same scanner `package.sh` and `smoke-archive.sh` use;
`--report-unused` warns about allowlist entries that match nothing) and the link check of
Markdown and Rust sources (relative links, `#fragment`s and backticked `docs/` paths), as
the CI `source-scan` job runs them:

```sh
git ls-files -z | python3 -I -B scripts/secret-scan.py --root . \
    --allowlist packaging/secret-scan-allowlist.txt --files-from - --report-unused
python3 -I -B packaging/check_links.py --self-test
git ls-files -z -- '*.md' '*.rs' | \
    python3 -I -B packaging/check_links.py --root . --code-paths --files-from -
```

Every entry in `packaging/secret-scan-allowlist.txt` must name synthetic data. Remove real
data instead of allowlisting it. A document that the release archive packs may link only to
files the archive also packs (`packaging/archive-allowlist.txt`).

Fuzz targets are in `fuzz/` (see `fuzz/README.md`); they need a nightly toolchain and
`cargo-fuzz`. The CI `fuzz` job runs the fuzz library's unit tests
(`cargo +nightly test --lib` in `fuzz/`), builds the targets, replays the seeds and
regression inputs, and fuzzes each target briefly, on a weekly schedule and when started
by hand. After re-blessing `schemas/examples/{evidence,manifest,baseline,fingerprint}.v1.example.json`,
or after changing what `runfoil import strace` writes for the fixtures, rerun
`fuzz/make-seeds.sh --cli <release runfoil>`; otherwise those unit tests fail.

Live capture can only be checked on Linux with `strace`, on a host you are authorized to use:

```sh
scripts/live-gate.sh ./target/release/runfoil
```

## Rules for changes

- No `unsafe` outside the private `group` module of `runfoil-capture` (the validated
  `kill(2)` wrapper, the `sigaction(2)`/`raise(3)` signal-disposition helpers and the Linux
  `PR_SET_PDEATHSIG` hook, all documented there), except in
  test-only counting allocators (`crates/*/tests/alloc.rs`).
- No `unwrap`/`expect`/`panic!` on input-dependent paths in library or binary code.
- Every limit you add needs tests just below and just above it.
- Every new rule needs positive, negative and incomplete-evidence tests and an entry in
  [`docs/DETECTION_ENGINE.md`](docs/DETECTION_ENGINE.md).
- Changing a persisted or machine-readable format requires a version bump, a schema update
  under `schemas/`, a migration note in [`CHANGELOG.md`](CHANGELOG.md), and tests for the
  old and the new version.
- Do not weaken tests or lints to make a change pass, and do not mark tests ignored. Explain
  any changed expectation.
- Untrusted text must be rendered through `runfoil_core::text`. Input files must be read
  through `runfoil_core::io` (`read_bounded` or `open_regular`, which refuse anything but a
  regular file without blocking); the trace input of `import strace`, which may be a pipe,
  is the documented exception. Files must be written through
  `runfoil_core::io::write_file`, and JSON must be encoded with `runfoil_core::json`.
- Product code must not mention fixture names, scenario IDs or marker values (the
  `hygiene` tests check this).

## Documentation rules

- **CLI reference.** The `--help` listings in [`docs/CLI_REFERENCE.md`](docs/CLI_REFERENCE.md)
  are copied verbatim from the binary; `crates/runfoil-cli/tests/docs.rs` fails when they
  drift. Update the reference in the same change as the help text.
- **README quickstart.** `README.md` contains exactly one region between the quickstart
  begin and end HTML comments. Only the fenced code blocks tagged `sh` inside it are
  executed, in order, concatenated, with `bash -eu`, from the root of an extracted archive.
  The first command is `export PATH="$PWD/bin:$PATH"`; the quickstart creates its own
  working directory, reads inputs only from `../fixtures/acceptance/`, and handles expected
  non-zero exit codes explicitly (`|| test $? -eq 1`). Expected output belongs in `text`
  blocks, never in `sh` blocks. Do not put the marker comments anywhere else in the README.
- **Expected output must be observed.** When you change the quickstart, run it verbatim
  ([`docs/QUICKSTART.md#run-the-readme-quickstart-verbatim`](docs/QUICKSTART.md#run-the-readme-quickstart-verbatim)),
  copy expected lines only from that run, and update
  [`docs/engineering/QUICKSTART_RUN.md`](docs/engineering/QUICKSTART_RUN.md).
- **State only what was run.** Do not describe a platform, tracer, integration or command as
  tested unless you ran it, and say where it was run. Label anything else as not yet executed.
- **No invented facts.** No license, badges, contact addresses, contributors, adoption
  claims, CVEs or historical results that do not exist.
- **No private data in the repository.** Do not commit absolute local paths, user names,
  host names or environment dumps. Write `<repo>` for the checkout and `$HOME` for the home
  directory in recorded command output.
- Link to the authoritative document for a contract instead of copying it.

## Reporting bugs

Report bugs and feature requests as GitHub issues, and use GitHub Discussions for questions
and feedback. Report security problems privately, as described in
[SECURITY.md](SECURITY.md), never in an issue or discussion.

Include the Runfoil version (`runfoil version`), the platform, the exact command, the exit
code, the standard error output, and a minimal **synthetic** input that reproduces the
problem. If the problem needs a real trace, describe its shape instead of attaching it.

## Licensing

Runfoil is licensed under either of the Apache License, Version 2.0
([LICENSE-APACHE](LICENSE-APACHE)) or the MIT license ([LICENSE-MIT](LICENSE-MIT)), at your
option.

Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in Runfoil by you, as defined in the Apache-2.0 license, shall be dual licensed as
above, without any additional terms or conditions.

A new dependency must have a license that `deny.toml` allows and ship its license text in
its published package. If it ships none, add the text under
`packaging/third-party-licenses/` as described in the README there; `scripts/package.sh`
refuses to build a licensed archive while any linked component lacks one.
