# Installation

Runfoil is one command-line binary, `runfoil`. It has no daemon, no configuration files and no
state: it reads the files you name and writes the files you name. This page covers the
supported platforms, prerequisites, building from source, the candidate archive, shell
completions and the extra requirements of live capture.

> **License:** MIT OR Apache-2.0, at your option ([LICENSE-MIT](../LICENSE-MIT),
> [LICENSE-APACHE](../LICENSE-APACHE)). Runfoil 0.1.0 is published as the GitHub
> release `v0.1.0`, with archives for Linux x86_64 (`gnu` and static `musl`) and macOS
> arm64; or build it from source.

## Supported platforms

| Platform | Status in 0.1.0 |
| --- | --- |
| Linux x86_64 | Primary target. Built (`x86_64-unknown-linux-gnu` and static `x86_64-unknown-linux-musl`) and tested by the CI workflow (`.github/workflows/ci.yml`) on GitHub-hosted `ubuntu-24.04` x86_64 runners: 1145 tests passed, and both licensed archives passed the archive smoke test (run 47557962530, 2026-12-05; [record](engineering/VERIFICATION.md#linux-and-reproducibility-pass-code-tree-df34bc29-2026-12-05)). Other distributions and kernels are not tested. |
| Linux live capture | Implemented. `scripts/live-gate.sh` passed 27 of 27 checks against strace 6.8 on those runners (Yama `ptrace_scope` 1), with the binary of each Linux archive. Containers and seccomp, AppArmor or SELinux restrictions are not tested. |
| macOS arm64 | Built and executed for offline import, verification and analysis. Live capture is unavailable (`runfoil doctor` says so; `runfoil capture` exits 5). |
| Other platforms | Not built and not tested. |

What works where:

| Capability | Requires |
| --- | --- |
| `import strace`, `verify`, `inspect`, `diagnose`, `report`, `export`, `graph`, `diff`, `fingerprint`, `baseline`, `rules`, `version`, `completions` | Only the binary. Works offline on any platform where it builds. |
| `capture` | Linux, `strace`, and a host policy that permits `ptrace` (see [Live capture](#live-capture-requirements)). |
| `doctor` | Only the binary. It reports why capture is or is not available and always exits 0. |

## Download a release archive

The GitHub release [`v0.1.0`](https://github.com/Arshiaghaffari/runfoil/releases/tag/v0.1.0)
has one archive per target, each with a `.sha256` file and a package receipt
`receipt-<target>.json`, plus `SHA256SUMS` over all archives and CycloneDX SBOMs:

| Archive | Platform |
| --- | --- |
| `runfoil-0.1.0-x86_64-unknown-linux-musl.tar.gz` | Linux x86_64, statically linked (no glibc version requirement) |
| `runfoil-0.1.0-x86_64-unknown-linux-gnu.tar.gz` | Linux x86_64, glibc |
| `runfoil-0.1.0-aarch64-apple-darwin.tar.gz` | macOS arm64 (offline commands; no live capture) |

```sh
T=x86_64-unknown-linux-musl
U=https://github.com/Arshiaghaffari/runfoil/releases/download/v0.1.0
curl -fL -O "$U/runfoil-0.1.0-$T.tar.gz" -O "$U/runfoil-0.1.0-$T.tar.gz.sha256"
shasum -a 256 -c "runfoil-0.1.0-$T.tar.gz.sha256"   # or: sha256sum -c
mkdir runfoil && tar -xzf "runfoil-0.1.0-$T.tar.gz" -C runfoil
cd "runfoil/runfoil-0.1.0-$T"
bin/runfoil-acceptance --cli bin/runfoil --fixtures fixtures/acceptance --schemas schemas
```

The archive is not signed: the checksum shows that the download matches the published
file, not who built it. To check the binaries themselves, rebuild them from the tag on the
same kind of host and compare (see the candidate archive section below). Install the
binary as described in [Install the binary](#install-the-binary).

## Prerequisites for building

| Tool | Why | Notes |
| --- | --- | --- |
| `rustup` | Installs the pinned toolchain | `rust-toolchain.toml` pins Rust **1.99.1** with `rustfmt` and `clippy`. `cargo` in the repository directory selects it automatically (rustup downloads it on first use). |
| A system linker (`cc`) | Linking the binary | No crate in the dependency tree compiles C code. On macOS the Xcode command line tools provide the linker; on Linux a C toolchain such as `gcc` does. |
| Network access, once | Fetching crates from crates.io | `--locked` builds use exactly the versions in `Cargo.lock`. After `cargo fetch --locked`, builds work offline (`--offline`). |

The minimum supported Rust version is **1.88** (`rust-version` in `Cargo.toml`, edition
2024). The candidate itself was built with 1.99.1. Rust 1.88.0 built the whole workspace
from an empty target directory and passed its tests in a local run on macOS arm64, on an
earlier state of this tree (section C of `docs/engineering/MEASUREMENTS.md` in the source
repository; that record is not packed in the release archive). The CI `msrv` job repeats
that check on Linux: on 2026-12-05 it passed the test suite with Rust 1.88.0 on a
GitHub-hosted `ubuntu-24.04` runner (1145 tests passed, 0 failed).

Optional tools used by scripts and recipes (none is needed by `runfoil` itself):

| Tool | Used by |
| --- | --- |
| `python3` (standard library only) | `scripts/build-release.sh` (required: its build-host path check runs `scripts/secret-scan.py --only forbidden-literal`), `scripts/package.sh` (Python 3.11 or later), `scripts/check-export.py`, `research/run-lab.sh`, `research/bench/run-bench.sh`, and the field extraction in `scripts/live-gate.sh` (which falls back to `grep`) |
| `jq` | The JSON recipes in [INTEGRATIONS.md](INTEGRATIONS.md) and [QUICKSTART.md](QUICKSTART.md) |
| Graphviz `dot` | Rendering `runfoil graph --format dot` output |
| `strace` | Live capture on Linux only |

## Build from source

From the repository root:

```sh
cargo build --release --locked -p runfoil
./target/release/runfoil version
```

`-p runfoil` builds the CLI only (it is also the workspace default member). To build the
offline acceptance runner as well:

```sh
cargo build --release --locked --workspace
./target/release/runfoil-acceptance --cli ./target/release/runfoil --fixtures fixtures/acceptance --schemas schemas
```

If `CARGO_TARGET_DIR` is set, the binaries are in `$CARGO_TARGET_DIR/release/` instead of
`target/release/`.

## Install the binary

Copy the binary to a directory on your `PATH`, for example:

```sh
install -m 0755 target/release/runfoil "$HOME/.local/bin/runfoil"
runfoil --version
```

Runfoil needs no other files at run time. The schemas, fixtures and documentation are
reference material, not runtime dependencies.

To uninstall, delete the binary (and any completion script you installed). Runfoil keeps no
caches, configuration or state. The only files it creates are the outputs you name and, during
`runfoil capture`, a private spool directory in `$TMPDIR` (or `/tmp`) that it removes again.

## The candidate archive

A candidate archive is built from release binaries with an explicit allowlist
(`packaging/archive-allowlist.txt`):

```sh
scripts/build-release.sh --target-dir target
scripts/package.sh --target-dir target --out dist
scripts/smoke-archive.sh dist
```

* `scripts/build-release.sh [--target-dir DIR] [--target TRIPLE]` builds `runfoil` and
  `runfoil-acceptance` with build-host paths remapped, so the binaries do not embed the
  builder's home directory or checkout location. `package.sh` refuses binaries that still
  embed such paths, so a plain `cargo build` is not enough here. It requires `python3`,
  which it uses for the build-host path check
  (`scripts/secret-scan.py --only forbidden-literal`). A relative `--target-dir` is
  resolved against the current directory before building. A cross build (`--target`)
  supports a compile claim only; the Linux archives are built and tested natively on Linux
  by CI. Release binaries are byte-identical per build-host type: the Linux binaries were
  identical across three independent CI runner jobs, and the macOS binaries are identical
  across build directories (the script passes `-oso_prefix` to the linker). Builds of the
  same target on different host types (for example the musl binary built on macOS and on
  Linux) are not byte-identical: Cargo mixes the host triple into the metadata of build
  scripts, proc macros and their dependents, and each host's `rust-lld` records its own
  version string.
* `scripts/package.sh --target-dir DIR --out DIR [--local-unlicensed]` packs
  `DIR/release/runfoil` and `DIR/release/runfoil-acceptance` (with `--target TRIPLE` other
  than the host, only `DIR/TRIPLE/release/…`), together with the allowlisted
  repository files, into `runfoil-VERSION-TARGETTRIPLE[-local-unlicensed].tar.gz`, scans the
  staged content with `scripts/secret-scan.py`, and writes a checksum file and a
  `receipt.json` beside (outside) the archive. With the same inputs and `SOURCE_DATE_EPOCH`
  it produces byte-identical archives.
* `package.sh` packs `LICENSE-MIT` and `LICENSE-APACHE` and writes
  `THIRD_PARTY_LICENSES.txt` with the license texts of every third-party crate, every Rust
  standard-library component and (for `*-linux-musl`) musl libc and libunwind linked into
  the binaries. It refuses to build when any of them has no text, neither shipped with the
  component nor supplied under `packaging/third-party-licenses/`. Without an accepted
  license file it refuses as well (exit 3, `BLOCKED: no license`) unless
  `--local-unlicensed` is given; such an archive carries `-local-unlicensed` in its name and
  a `NOTICE.txt`, is for local verification only and must not be redistributed. With a
  license present, `--local-unlicensed` is a usage error.
* `scripts/smoke-archive.sh DIST_DIR` (as a regular user, not root) verifies the checksum,
  lists every member with its mode and owner and checks it against the allowlist and the
  receipt, extracts the archive into a fresh empty directory, scans the extracted content
  for secrets and private paths, checks that every relative link in the packed Markdown
  files resolves inside the archive, runs
  `bin/runfoil-acceptance --cli bin/runfoil --fixtures fixtures/acceptance --schemas schemas`
  and the README quickstart verbatim (both with a clean environment), and finally checks
  that those runs left the packaged files unchanged.

The recorded runs of these scripts (commands, digests, results, and what was not run) are
in [engineering/SUPPLY_CHAIN.md](engineering/SUPPLY_CHAIN.md); the gate results of the
candidate as a whole are in [engineering/VERIFICATION.md](engineering/VERIFICATION.md). The
README quickstart was also run on its own
([engineering/QUICKSTART_RUN.md](engineering/QUICKSTART_RUN.md)).

The archive root holds `bin/` (`runfoil`, `runfoil-acceptance`), `docs/` (the user
documentation, the decision records in `docs/adr/` and the engineering records the
documents link to), `fixtures/acceptance/`, `schemas/`, `scripts/` (`live-gate.sh`,
`check-export.py`), `README.md`, `CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md`,
`CODE_OF_CONDUCT.md`, the generated `RELEASE_NOTES.md` and `THIRD_PARTY_LICENSES.txt`, and
`LICENSE-MIT` and `LICENSE-APACHE` (or, in a `-local-unlicensed` archive built from an
unlicensed tree, `NOTICE.txt`). The
exact list is `packaging/archive-allowlist.txt`. To use an archive by hand:

1. Check its digest against the checksum file beside it (`sha256sum` on Linux,
   `shasum -a 256` on macOS).
2. Extract it into a new, empty directory.
3. From the archive root, run the offline acceptance check:

   ```sh
   bin/runfoil-acceptance --cli bin/runfoil --fixtures fixtures/acceptance --schemas schemas
   ```

   It prints one `PASS` or `FAIL` line per check and a `summary:` line, and exits 0 when
   every check passed, 1 when a check failed, and 2 for a usage or environment error. See
   [ACCEPTANCE.md](ACCEPTANCE.md).
4. Follow the [five-minute offline investigation](../README.md#five-minute-offline-investigation).

A digest is not a signature: a matching checksum shows that the archive is the one the
checksum file describes, not who built it. No signed releases exist.

## Shell completions

```sh
runfoil completions bash > ~/.local/share/bash-completion/completions/runfoil
runfoil completions zsh > ~/.zfunc/_runfoil        # with fpath+=(~/.zfunc) before compinit
runfoil completions fish > ~/.config/fish/completions/runfoil.fish
```

The scripts are generated from the same definitions as `--help`
([CLI_REFERENCE.md#completions](CLI_REFERENCE.md#completions)).

## Live capture requirements

`runfoil capture` runs a program under the system `strace` (`strace -f -ttt -T -y -s 256`).
It is Linux-only. On 2026-12-05 the live gate passed 27 of 27 checks against strace 6.8 on
GitHub-hosted `ubuntu-24.04` x86_64 runners (Yama `ptrace_scope` 1), with a binary built in
CI and with the `bin/runfoil` of each Linux archive
([record](engineering/VERIFICATION.md#linux-and-reproducibility-pass-code-tree-df34bc29-2026-12-05)).
No other distribution, kernel or confinement setup has been tested. Before relying on it on
your own host, run the live gate there:

```sh
scripts/live-gate.sh "$(command -v runfoil)"
```

Requirements:

1. **Linux** with the `ptrace` system call available.
2. **`strace`**, for example from the distribution's `strace` package. Runfoil looks for it
   in the absolute entries of `PATH` (empty and relative entries are ignored) or uses
   `--strace PATH`. It never uses a shell to find or start it. `--kill-on-exit` is used when
   the installed `strace` supports it; without it, traced descendants that leave the capture's
   process group can outlive a stopped capture.
3. **ptrace permission** for an unprivileged user tracing a program the tracer starts itself:
   * Yama `/proc/sys/kernel/yama/ptrace_scope` 0 or 1 permits it; 2 requires
     `CAP_SYS_PTRACE`; 3 disables ptrace until reboot.
   * In containers, a seccomp profile can block `ptrace`, or `CAP_SYS_PTRACE` can be
     missing.
   * SELinux (for example the `deny_ptrace` boolean) or AppArmor can deny it.

Check readiness with:

```sh
runfoil doctor
runfoil doctor --format json
```

`doctor` reads the tracer version, `--kill-on-exit` support, Yama `ptrace_scope` and the
seccomp mode. It never changes any of them and always exits 0; the status (`ready`,
`degraded`, `unavailable`) and the reasons are in its output. Runfoil never needs root and
never changes host policy. Change these settings only on hosts you administer, and trace
only programs you are authorized to trace. The full behavior, including error classes and
cleanup scope, is in [CAPTURE.md](CAPTURE.md).

On macOS, where live capture is not supported, `runfoil doctor` reports:

```text
live capture      UNAVAILABLE
                  - live capture with strace requires Linux
                  - no tracer was found
```

and `runfoil capture -o cap.json -- /usr/bin/true` exits 5 with
`runfoil: error[tracer_not_found]: tracer not found: no executable named strace in the absolute entries of PATH; install strace or pass the tracer path explicitly`.

## Verifying an installation

| Check | Expected |
| --- | --- |
| `runfoil --version` | `runfoil 0.1.0` |
| `runfoil version` | The tool version and every format, profile and algorithm version |
| `runfoil doctor` | `offline analysis  supported (…)` and the live-capture status of the host |
| The README quickstart | Completes with exit status 0 under `bash -eu` |
| `runfoil-acceptance` against the binary | `summary: N passed, 0 failed`, exit 0 |
