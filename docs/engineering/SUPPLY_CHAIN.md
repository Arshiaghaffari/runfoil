# Supply chain record

This page records the dependency, license, advisory, SBOM, packaging and CI checks of the
Runfoil 0.1.0 candidate: which tools ran, the exact commands, when, and what they reported.
It records only what was run. Where something was not run, it says so.

There were two passes on the same day: the **packaging pass**, which set up the checks, and
the **fix round**, which reran them after the review fixes changed the source and
`Cargo.lock`. Results that the fix round did not rerun are marked "packaging pass"; they
describe the earlier tree. The fix round's own results are in
[Fix round](#fix-round-2026-12-04).

| | |
| --- | --- |
| Date of the runs | 2026-12-04 (UTC), both passes |
| Host | macOS, Apple M4 (`aarch64-apple-darwin`); no Linux host, no `strace`, no container runtime |
| Working directory | `<repo>` (the repository root) |
| Source identity | not recorded: the repository has no commits, and this pass did not write a tree object (`git write-tree`). With `--source-id`, `scripts/package.sh` verifies that every packed file is byte-identical to the recorded git tree (git blob IDs), that no tracked file differs from it and that no untracked, non-ignored file exists. Any difference is listed and packaging stops with exit 1. Package from a clean checkout. The result is recorded as `source.identity_check` in `receipt.json`. |
| `Cargo.lock` SHA-256 | packaging pass `fcd31c33a842acf02182eff6c73cd31ee9220e1457878ca23f390ab0ff0918be`; fix round `f8ddd06ba4e033e3c3f0c358d054a72e92957cbfb0ec8e18ab4fe2879a987933` |
| Build directories | `$HOME/.cache/runfoil/target-packaging` (packaging pass) and `$HOME/.cache/runfoil/target-fix-docs-ci` (fix round); never `<repo>/target` |

## Release-candidate pass (code tree `40ad6552`)

A third pass ran on the release-candidate code (tree
`40ad6552a68b6aefc44de41b0d2fffccd8f9360f`, `Cargo.lock` SHA-256
`57752efc55f91f2439f1dfadc8f536e5787d8d10de6bb1a724bdcd120dd169a2`) on 2026-12-04. The
tables further down describe the two earlier passes. The gate rows are in
[VERIFICATION.md](VERIFICATION.md#release-candidate-code-tree-40ad6552-2026-12-04).

| Check | Result |
| --- | --- |
| `cargo audit --deny warnings` | pass: advisory database fetched on 2026-12-04 (commit `8dd68b7c`, 1597 advisories), 142 crates in `Cargo.lock`, no vulnerability, unmaintained, unsound or yanked warning (row 19) |
| `cargo deny --locked check` | pass: `advisories ok, bans ok, licenses ok, sources ok`; 5 duplicate-version warnings (`getrandom`, `r-efi`, `syn`, `windows-link`, `windows-sys`) (row 20) |
| CycloneDX SBOM | valid for `aarch64-apple-darwin` and `x86_64-unknown-linux-musl`, both packages; a second host run was byte-identical; now including the Rust standard library components; digests in [SECURITY_REVIEW.md](../security/SECURITY_REVIEW.md#5-dependency-and-supply-chain-review) (row 27). `x86_64-unknown-linux-gnu` was not generated: its standard library is not installed on this host (row 28) |
| Release binaries | `scripts/build-release.sh` for the host (row 21) and cross-built for `x86_64-unknown-linux-musl` (row 29); host-path check clean for both |
| Candidate archives | packaged tree `35e960f0…`: licensed build refused (exit 3, no license); local candidates for `aarch64-apple-darwin` (SHA-256 `32281235…`) and `x86_64-unknown-linux-musl` (SHA-256 `75b0c3de…`) written with `--local-unlicensed --strict` (rows 32 to 34 of the [post-packaging addendum](VERIFICATION.md#earlier-packaging-tree-35e960f0-unlicensed-2026-12-04)) |
| Reproducibility (second clean directory, fresh target directory, same host, toolchain and registry cache) | `x86_64-unknown-linux-musl`: binaries, archive, checksum file and receipt byte-identical. `aarch64-apple-darwin`: binaries differ only in the Mach-O `LC_UUID` and the code-signature hash of the page holding it (46 and 48 bytes), so the archive differs; behavior identical (acceptance 61/61) (rows 35, 36) |
| Archive smoke | `aarch64-apple-darwin`: 10 of 10 steps passed. `x86_64-unknown-linux-musl`: 8 of 10 passed on this host; acceptance and quickstart need a Linux x86_64 host (rows 38, 39) |
| Release blockers | at the time: no license, and four MIT crates without a license file; both closed on 2026-12-05 ([Release blockers](#release-blockers)) |

## License pass (code tree `afbb92bc`, 2026-12-05)

The maintainer chose MIT OR Apache-2.0 on 2026-12-05. A fourth pass ran on the code tree
`afbb92bcaa53398361a114bab13968e8eafa9a68` (`Cargo.lock` unchanged, `57752efc…`). Its gate
rows are 41 to 54 in
[VERIFICATION.md](VERIFICATION.md#license-pass-code-tree-afbb92bc-2026-12-05); receipts are
in `docs/engineering/receipts/2026-12-05-licensed/`.

| Check | Result |
| --- | --- |
| License | `LICENSE-MIT`, `LICENSE-APACHE`; `license = "MIT OR Apache-2.0"` in `[workspace.package]`, inherited by every crate (`license.workspace = true`); `fuzz/Cargo.toml` declares the same |
| `cargo audit --deny warnings` | pass: advisory database fetched on 2026-12-05 (commit `7720381b`, 1617 advisories), 142 crates, no warning (row 50) |
| `cargo deny --locked check` | pass: `advisories ok, bans ok, licenses ok, sources ok`; the workspace crates are now license-checked too; the same 5 duplicate-version warnings (row 51) |
| CycloneDX SBOM | valid for both targets; every workspace component and the described package carry `MIT OR Apache-2.0`, none is without a license; a second host run was byte-identical (row 53) |
| Release binaries | every workspace crate recompiled from the licensed tree; all four binaries byte-identical to the 2026-12-04 candidate (row 52) |
| Third-party license texts | eleven components ship none; their texts are supplied in `packaging/third-party-licenses/` ([Release blockers](#release-blockers)). A licensed packaging run without `--source-id` reported 0 components without a text for both targets and `redistribution.status` `licensed` |
| Candidate archives | licensed, packaged tree `9debddc2…`, built with `--source-id --strict`: `aarch64-apple-darwin` (SHA-256 `1a90e9f5…`) and `x86_64-unknown-linux-musl` (SHA-256 `3a4fc087…`), `redistribution.status` `licensed`, 0 components without a license text. Clean rebuild: musl binaries, archive, checksum and receipt byte-identical; macOS binaries differ only in `LC_UUID` and the code signature. Smoke: host 10 of 10; musl 8 of 10 (acceptance and quickstart need Linux x86_64) (rows 55 to 62 of the [post-packaging addendum](VERIFICATION.md#post-packaging-addendum)) |
| Network | read-only downloads of public files: `addr2line-0.27.1.crate` and `object-0.39.1.crate` from crates.io (SHA-256 matches the Rust 1.99.1 `library/Cargo.lock`), the `LICENSE` of the uuid-simd/vsimd repository at commit `d74c030d…` from GitHub, musl `COPYRIGHT` at `v1.2.5` from the musl Git repository, and the RustSec advisory database. Nothing was uploaded |

## Linux and reproducibility pass (code tree `df34bc29`, 2026-12-05)

The CI workflow ran on GitHub-hosted `ubuntu-24.04` x86_64 runners for the first time on
2026-12-05, from the GitHub repository (private at the time). Code tree
`df34bc29b7edcdaf17435e2810ec2108c8ae4611` (commit `3b91f4b`, `Cargo.lock` unchanged,
`57752efc…`); gate rows 63 to 81 in
[VERIFICATION.md](VERIFICATION.md#linux-and-reproducibility-pass-code-tree-df34bc29-2026-12-05);
receipts in `docs/engineering/receipts/2026-12-05-linux-pass/`.

| Check | Result |
| --- | --- |
| CI workflow | run 47531918371: all twelve push jobs passed (`fuzz` runs only on schedule and dispatch). Runs 47529840596 and 47531065694 passed every job except the coverage merge, fixed in the workflow ([CI workflow](#ci-workflow)) |
| Action pins | `actions/checkout@3d3c42e5…` is tag `v7.0.1` and `actions/upload-artifact@cf430e03…` is tag `v7.0.2` of their upstream repositories (resolved with the GitHub API on 2026-12-05, read-only) |
| `cargo audit --deny warnings` | pass, locally and in CI: 1617 advisories, 142 crates, no warning (rows 66, 72) |
| `cargo deny --locked check` | pass, locally and in CI: `advisories ok, bans ok, licenses ok, sources ok`; the same 5 duplicate-version warnings (rows 66, 72) |
| CycloneDX SBOM, `x86_64-unknown-linux-gnu` | valid; `runfoil` 66 components (38 crates.io, 8 workspace, 20 Rust toolchain), `runfoil-acceptance` 95; no workspace component without a license (row 72) |
| Linux archives | licensed `x86_64-unknown-linux-gnu` and `x86_64-unknown-linux-musl` archives built, packaged with `--source-id` and smoke-tested by CI, 10 of 10 steps each (rows 74, 75) |
| Reproducibility | Linux binaries byte-identical across three runner jobs (row 80). macOS binaries byte-identical across build directories since `scripts/build-release.sh` passes `-oso_prefix` to the linker (row 67). Builds of one target on two host types differ, for reasons in Cargo and in the toolchain's `rust-lld` (row 81) |

## Summary

| Check | Result |
| --- | --- |
| `cargo audit --deny warnings` | pass in both passes: no vulnerability, unmaintained, unsound or yanked warning for the 142 crates in `Cargo.lock` (fix round: same advisory database, not fetched again) |
| `cargo deny --locked check` | pass in both passes: `advisories ok, bans ok, licenses ok, sources ok`; 5 duplicate-version warnings |
| CycloneDX SBOM (`scripts/sbom.sh`) | valid for `runfoil` and `runfoil-acceptance` in both passes; rerun byte-identical |
| Third-party licenses per binary | `bin/runfoil` links 38 third-party crates, every one of which ships a license file; the 4 crates without one are linked only into `bin/runfoil-acceptance` (fix round, both targets) |
| Source content scan (`scripts/secret-scan.py`) | fix round, tracked plus untracked files: 0 findings, 1 I/O error (a deleted bytecode cache that is still in the Git index) |
| Candidate archive (`scripts/package.sh`) | refused without a license (exit 3, `BLOCKED: no license`); built with `--local-unlicensed` |
| Archive smoke test (`scripts/smoke-archive.sh`) | fix round: 9 of 10 steps passed (acceptance runner: 61 passed, 0 failed); the new `links` step fails only on links to `docs/security/SECURITY_REVIEW.md`, which does not exist yet |
| Archive reproducibility | packaging pass: three runs, fix round: two runs; each gave byte-identical archives, receipts and checksum files |
| MSRV 1.88.0 (`cargo +1.88.0 test --workspace --all-targets --locked`) | packaging pass: 738 passed, 0 failed, 0 ignored (not rerun in the fix round) |
| Coverage (`cargo llvm-cov ... --summary-only`) | packaging pass: no figure, both runs stopped at a failing property test (see [Findings](#findings-for-other-owners)); not rerun. Linux CI, 2026-12-05: lines 95.51 %, regions 95.12 %, functions 93.77 % |
| CI workflow (`.github/workflows/ci.yml`) | until 2026-12-04 checked locally only; since 2026-12-05 run on GitHub-hosted runners, every job passing ([Linux and reproducibility pass](#linux-and-reproducibility-pass-code-tree-df34bc29-2026-12-05)) |

## Release blockers

Both license blockers of the earlier passes are closed (2026-12-05, see
[License pass](#license-pass-code-tree-afbb92bc-2026-12-05)):

1. **License (closed).** The maintainer chose MIT OR Apache-2.0. The repository root has
   `LICENSE-MIT` and `LICENSE-APACHE`, `Cargo.toml` `[workspace.package]` declares
   `license = "MIT OR Apache-2.0"` and every crate manifest inherits it. The MIT copyright
   line names the generic holder "The Runfoil Authors"; no person or organization was
   invented, and the maintainer may replace it. `scripts/package.sh` accepts the two files
   as project licenses and builds archives without `--local-unlicensed`; with a license
   present that flag is a usage error. The packer's rules are unchanged: an archive is
   redistributable only when the repository root has a non-empty `LICENSE`, `LICENCE` or
   `COPYING` (optionally `.md` or `.txt`), or `LICENSE-<ID>` where `<ID>` appears in the
   declared license expression; other LICENSE-like files are ignored with a warning.
2. **Third-party license texts (closed).** Eleven linked components ship no license text:
   the four MIT crates of `bin/runfoil-acceptance` named by the earlier passes, five
   standard-library dependencies whose texts the toolchain's notice does not include, and,
   for `x86_64-unknown-linux-musl`, musl libc and LLVM libunwind. Their texts are supplied
   in `packaging/third-party-licenses/`; the README there records the source and digest of
   each:

   | Component | License | Text supplied from |
   | --- | --- | --- |
   | `jsonschema-regex 0.64.1`, `jsonschema-value 0.64.1` | MIT | `LICENSE` of `jsonschema 0.64.1` (same repository and release) |
   | `uuid-simd 0.8.0`, `vsimd 0.8.0` | MIT | repository `LICENSE` at the commit named in their `.cargo_vcs_info.json` |
   | `addr2line 0.27.1`, `object 0.39.1` (std) | Apache-2.0 OR MIT | their `.crate` files from crates.io; SHA-256 matches the Rust 1.99.1 `library/Cargo.lock` |
   | `adler2 2.0.1`, `memchr 2.8.3`, `miniz_oxide 0.9.1` (std) | permissive (see README) | their crates in the local cargo registry |
   | musl libc 1.2.5 (`libc.a`, musl targets) | MIT | `COPYRIGHT` of musl tag `v1.2.5` |
   | LLVM libunwind (`libunwind.a`, musl targets) | Apache-2.0 WITH LLVM-exception | `LICENSE.TXT` of the Rust 1.99.1 `rust-src` component |

   A licensed `scripts/package.sh` build refuses while any linked component lacks a text.
   Both targets now package with 0 components without a text.

The two blockers that remained outside this record at the time, the unexecuted Linux
x86_64 target and the macOS binaries that differed across build directories, were closed on
2026-12-05 ([Linux and reproducibility pass](#linux-and-reproducibility-pass-code-tree-df34bc29-2026-12-05)).

## Tools

| Tool | Version | Used for |
| --- | --- | --- |
| rustc / cargo | `rustc 1.99.1 (58cf8f9c3 2026-10-13)`, LLVM 23.1.1, host `aarch64-apple-darwin` (pinned in `rust-toolchain.toml`) | builds, `cargo metadata` |
| rustc (MSRV) | 1.88.0 (already installed through rustup) | MSRV test run |
| cargo-audit | 0.23.0 | RustSec advisories |
| cargo-deny | 0.22.3 | advisories, bans, licenses, sources (`deny.toml`) |
| cargo-cyclonedx | 0.5.10 | CycloneDX 1.5 JSON SBOM |
| cargo-llvm-cov | 0.9.2 | coverage (CI job command) |
| Python | 3.13.5, standard library only (`package.sh` needs 3.11 or later for `tomllib`) | packaging, scanning, SBOM validation |
| Ruby | 2.6.10 with Psych 3.1.0 | YAML parse of the workflow only |

All of these tools were installed on the host before this pass. Their own provenance (how
they were installed, and whether their bytes match upstream releases) was not verified.
`shellcheck` and a Python linter are not installed here, so the shell scripts were checked
with `bash -n` only and the Python files were parsed with `ast` only.

## Advisories

### cargo audit

```sh
cargo audit --deny warnings
```

Run at 2026-12-04T02:44Z. Exit 0. Output (paths shortened):

```text
    Fetching advisory database from `https://github.com/RustSec/advisory-db.git`
      Loaded 1597 security advisories (from $HOME/.cargo/advisory-db)
    Updating crates.io index
    Scanning Cargo.lock for vulnerabilities (142 crate dependencies)
```

No vulnerability and no warning was reported.

Advisory database snapshot:
`git -C $HOME/.cargo/advisory-db log -1` gave commit
`7a3b44c6877a878e00632e8177af5636e07403ee`, committed 2026-12-03T18:26:27+01:00.
Advisories published after that commit are not covered by this record.

### cargo deny

```sh
cargo deny --locked check
```

Exit 0. Final line: `advisories ok, bans ok, licenses ok, sources ok`. cargo-deny used the
same advisory database commit (`7a3b44c6…`, in `$HOME/.cargo/advisory-dbs`).

Warnings (allowed by policy, `multiple-versions = "warn"`): two versions each of
`getrandom`, `r-efi`, `syn`, `windows-link` and `windows-sys`.

Policy (`deny.toml`):

* **advisories:** vulnerabilities are errors; unmaintained and unsound notices are reported
  for every crate; yanked versions are errors; nothing is ignored.
* **licenses:** allowed are MIT, MIT-0, Apache-2.0, Apache-2.0 WITH LLVM-exception,
  BSD-2-Clause, BSD-3-Clause, ISC, Zlib and Unicode-3.0. An `A OR B` expression passes when
  one branch is allowed. The workspace crates declare `MIT OR Apache-2.0` and are checked
  like every dependency (`[licenses.private] ignore = false`, since 2026-12-05; the earlier
  passes ignored them while they had no license).
* **bans:** duplicate versions warn; wildcard version requirements are denied.
* **sources:** crates.io only; unknown registries and every git source are denied.

## Dependency licenses

Every third-party crate in `Cargo.lock` comes from crates.io
(`registry+https://github.com/rust-lang/crates.io-index`). Counts by declared license
expression, from `cargo metadata --format-version 1 --locked --offline` (the `license`
field of each crate's manifest; older crates write `MIT/Apache-2.0` instead of `OR`):

| Declared license | All of `Cargo.lock` (132 crates) | Shipped, x86_64 Linux (90) | Shipped, aarch64 macOS (89) | `runfoil` only (38) |
| --- | ---: | ---: | ---: | ---: |
| `MIT OR Apache-2.0` (and `Apache-2.0 OR MIT`, `MIT/Apache-2.0`, `Apache-2.0/MIT`, `Apache-2.0 / MIT`) | 98 | 66 | 66 | 34 |
| `MIT` | 19 | 15 | 15 | 2 |
| `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | 4 | 2 | 1 | 0 |
| `Apache-2.0` | 2 | 1 | 1 | 0 |
| `BSD-2-Clause OR Apache-2.0 OR MIT` | 2 | 1 | 1 | 0 |
| `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | 2 | 0 | 0 | 0 |
| `Unlicense OR MIT` | 2 | 2 | 2 | 1 |
| `(MIT OR Apache-2.0) AND Unicode-3.0` | 1 | 1 | 1 | 1 |
| `MIT-0` | 1 | 1 | 1 | 0 |
| `Zlib` | 1 | 1 | 1 | 0 |

"Shipped" means the normal and build dependencies of `runfoil` and `runfoil-acceptance` for
that target (`--filter-platform`); development dependencies are not compiled into the
binaries. The less common expressions belong to these crates:

* `(MIT OR Apache-2.0) AND Unicode-3.0`: `unicode-ident 1.0.27`
* `Apache-2.0`: `borsh-derive 1.8.1`, `unicode-general-category 1.1.0`
* `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT`: `linux-raw-sys 0.12.1`,
  `rustix 1.1.6`, `wasip2 1.0.4+wasi-0.2.12`, `wit-bindgen 0.57.1`
* `BSD-2-Clause OR Apache-2.0 OR MIT`: `zerocopy 0.8.66`, `zerocopy-derive 0.8.66`
* `MIT OR Apache-2.0 OR LGPL-2.1-or-later`: `r-efi 5.3.0`, `r-efi 6.0.0` (UEFI targets
  only; not shipped)
* `Unlicense OR MIT`: `aho-corasick 1.1.5`, `memchr 2.8.3`
* `MIT-0`: `borrow-or-share 0.2.4`
* `Zlib`: `foldhash 0.2.0`

No dependency requires a copyleft license: every expression with a copyleft branch also
offers a permissive one. This summary is based on declared metadata and cargo-deny's
license-file matching. It is not a legal review.

`scripts/package.sh` packs the license files that each shipped crate publishes into
`THIRD_PARTY_LICENSES.txt` (89 crates for `aarch64-apple-darwin`). Four of them publish no
license file; see [Release blockers](#release-blockers).

### Third-party licenses per binary

The fix round computed, for each shipped binary and each of `aarch64-apple-darwin` and
`x86_64-unknown-linux-gnu`, the closure of normal and build dependency edges from the
binary's package in `cargo metadata --format-version 1 --locked --offline --filter-platform
TARGET` (the method `packaging/runfoil_archive.py` uses), and compared it with
`cargo tree --locked --offline -e normal,build --target TARGET -p PACKAGE`. A crate counts
as shipping a license file when its unpacked registry source has a top-level file whose
name starts with `LICENSE`, `LICENCE`, `COPYING`, `NOTICE`, `UNLICENSE` or `COPYRIGHT`.

| Binary | aarch64 macOS | x86_64 Linux | Without a license file |
| --- | ---: | ---: | --- |
| `bin/runfoil` | 38 (equal to `cargo tree`) | 38 (equal to `cargo tree`) | none |
| `bin/runfoil-acceptance` | 74 (`cargo tree`: 73) | 75 (`cargo tree`: 73) | `jsonschema-regex 0.64.1`, `jsonschema-value 0.64.1`, `uuid-simd 0.8.0`, `vsimd 0.8.0` (all MIT) |
| Both (union) | 89, 23 shared | 90, 23 shared | |

**Answer: `bin/runfoil` links no crate that ships without a license file.** Its 38 crates
declare `MIT OR Apache-2.0` (32), `MIT` (2), `Apache-2.0 OR MIT` (2),
`(MIT OR Apache-2.0) AND Unicode-3.0` (1) and `Unlicense OR MIT` (1). `libc 0.2.191` is among
them on both targets.

The metadata closure is a superset of `cargo tree`: for `runfoil-acceptance` it also holds
`rand_core 0.10.1` (and `errno 0.3.15` on Linux). `cargo metadata` lists a dependency edge
whenever any workspace member enables it, because features are unified across the
workspace, while `cargo tree -p` resolves features for that one package. The archive
therefore errs toward listing more crates than a binary needs.

`THIRD_PARTY_LICENSES.txt` has two parts. Part 1 lists the crates.io dependencies linked
into the binaries. Part 2 lists the Rust standard library and toolchain components linked
into them (`std`, `core`, `alloc`, their crates.io dependencies, and for `-musl` targets
musl libc and libunwind), with notices from the toolchain's
`share/doc/rust/COPYRIGHT-library.html` and `licenses/`. A component whose license text is
not available is listed as missing. A licensed build refuses until its text is supplied in
`packaging/third-party-licenses/<name>[-<version>]/`. The SBOM lists the same components as
`rust-toolchain:NAME@VERSION` (not for `--target all`).

`THIRD_PARTY_LICENSES.txt` states, in its header, the crate count per binary and that
build-time-only crates are included; each crate's section has a `used by:` line naming the
binaries; and each crate without a license file is listed with the binary it is in. The
package receipt records the same as `third_party.crates_per_binary` and
`third_party.without_license_file_per_binary`, and the release notes repeat the per-binary
counts. In the fix-round archive, 15 sections say `used by: bin/runfoil`, 51 say
`used by: bin/runfoil-acceptance` and 23 name both.

## SBOM

```sh
scripts/sbom.sh --out DIR                                   # host target
scripts/sbom.sh --out DIR --target x86_64-unknown-linux-gnu
```

`scripts/sbom.sh` runs `cargo cyclonedx --format json --spec-version 1.5` offline on a
temporary copy of the manifests and crate sources, so nothing is written into the source
tree. It checks that the copied `Cargo.lock` is unchanged, rewrites the temporary path to
`/runfoil-src`, and takes the metadata timestamp from `SOURCE_DATE_EPOCH` (default
2026-12-04T00:00:00Z). `packaging/sbom_check.py` then checks the result: the JSON parses;
`bomFormat` is CycloneDX and the spec is 1.5; every component has a `pkg:cargo` purl; every
crates.io component has a license; the components equal the normal and build dependency
closure in `cargo metadata`; every dependency reference resolves; and no host path remains.

| SBOM | Components | Dependency entries | SHA-256 |
| --- | --- | ---: | --- |
| `runfoil.cdx.json` (aarch64-apple-darwin) | 46: 38 crates.io, 8 workspace | 47 | `171e5049f5713f8508ef5de5f8966fc5bc604a418c5300100f76628a964cea7d` |
| `runfoil-acceptance.cdx.json` (aarch64-apple-darwin) | 74 crates.io | 75 | `dee0d7f238e90df289c1d360202bd8ef5c70d06ba27b6b21ca2b248edda10eb0` |
| `runfoil.cdx.json` (x86_64-unknown-linux-gnu) | 46: 38 crates.io, 8 workspace | 47 | `f4efc68e431ab9974959f66f28c07fde9d09469945a5b307c230038d51f2756b` |
| `runfoil-acceptance.cdx.json` (x86_64-unknown-linux-gnu) | 75 crates.io | 76 | `fcca076036cec993db965a6551827413d2d38125fbc0fd4face6cfe1c1d42567` |

Both validations passed. A second run for the host target produced byte-identical files.

Fix round (`Cargo.lock` `f8ddd06b…`; both validations passed again, and a second host run was
byte-identical): `runfoil.cdx.json` has 46 components and 47 dependency entries on both
targets, SHA-256 `800bf36e90ee47c57b95dceccf2ee3a72838b594829819f6ae0be45613cde021`
(aarch64-apple-darwin) and
`f6d7a4f1adf80755f3a30b396f3f402247c2bb4bcc1d06cb22d399f8a85e7473`
(x86_64-unknown-linux-gnu); it changed because the workspace components' dependency
edges changed (for example `runfoil-core` now depends on `libc`). Both
`runfoil-acceptance.cdx.json` files are byte-identical to the packaging pass.
The 8 workspace components (`runfoil-core`, `-strace`, `-evidence`, `-runtime`,
`-analysis`, `-compare`, `-report`, `-capture`) have no license; that is reported, not
failed, because the license is a maintainer decision. The SBOMs were written to a scratch
directory, not committed. In CI, the `sbom` job uploads the x86_64 Linux pair as a workflow
artifact.

## Content scan of the source

```sh
git ls-files -z | python3 -I -B scripts/secret-scan.py \
    --root . --allowlist packaging/secret-scan-allowlist.txt --files-from -
{ git ls-files -z; git ls-files -z --others --exclude-standard; } | \
    python3 -I -B scripts/secret-scan.py --root . \
    --allowlist packaging/secret-scan-allowlist.txt --files-from - --report-unused
```

The scanner prints only the file, the line and the rule, never the matched value.
`--only RULE` (repeatable) reports only the named rules, for example
`--only forbidden-literal` to check a binary for build-host paths alone
(`scripts/build-release.sh` does this). An absolute `--forbid` or `--forbid-env` value
matches only as a whole path prefix (not inside a longer path such as
`/cargo/registry/src` for the value `/src`, and not followed by more of a file name);
`/` and values shorter than 2 characters are skipped with a note.

* **Tracked files** (the index; there are no commits yet): 269 files, 0 findings, 97
  allowlisted matches. Exit 0.
* **Whole working tree** (tracked plus untracked files that `.gitignore` does not exclude):
  * First run: 375 files, 3 findings, all in files other passes were writing at the time:
    1. `crates/runfoil-acceptance/src/scan.rs:6`: a false positive. In
       `["--password=", "token=", …]` the "value" was the `, ` between two string literals.
       The scanner now ignores values without letters or digits, and values that start
       with a separator or operator.
    2. `crates/runfoil-acceptance/src/scan.rs:117`: synthetic input in a `#[cfg(test)]`
       module. Allowlisted.
    3. `fuzz/README.md:47`: documents the dummy markers in the fuzz seeds. Allowlisted.
  * Later, `docs/ACCEPTANCE.md` appeared and names the fixture's dummy marker. It is
    allowlisted, because the same value ships in `fixtures/acceptance/`. Before the entry
    existed, `scripts/package.sh` refused the archive with
    `content scan of the staged archive failed`.
  * Final run: 380 files, 1 finding: `research/lab/__pycache__/run_lab.cpython-313.pyc`
    (`build-cache`). It is untracked, written by a Python run of the lab runner, and not
    excluded by `.gitignore`. The allowlist-based archive never packs it.
* While testing the scanner on synthetic shapes, a gap turned up: `db_password="…"` was not
  detected, because `_` blocked the match. `_` and `-` may now precede the keyword.
  Rescanning the tree after the change added no finding.
* Fix round: see [Fix round](#fix-round-2026-12-04). The `docs/ACCEPTANCE.md` entry was
  removed again, because that document no longer names the marker (`--report-unused`
  reported the entry as unused).

Every entry in `packaging/secret-scan-allowlist.txt` names synthetic data and gives a reason.

## Candidate archive

```sh
scripts/build-release.sh --target-dir "$HOME/.cache/runfoil/target-packaging"
scripts/package.sh --target-dir "$HOME/.cache/runfoil/target-packaging" --out DIST
scripts/package.sh --target-dir "$HOME/.cache/runfoil/target-packaging" --out DIST --local-unlicensed
CARGO_TARGET_DIR="$HOME/.cache/runfoil/target-packaging" scripts/smoke-archive.sh DIST
```

* `build-release.sh` (host paths remapped): `runfoil` SHA-256
  `8e15f88138e692fa69e1bfb18fe27d86fdc9ed642c92885799f9dbae04a9021e`, `runfoil-acceptance`
  SHA-256 `b4d2b154b2174b475648f24e7efc521e36efc6815dd71ae7ead6c72b82fdca07`
  (aarch64-apple-darwin).
* Without `--local-unlicensed`: `BLOCKED: no license: …`, exit 3, nothing written.
* With `--local-unlicensed`: `runfoil-0.1.0-aarch64-apple-darwin-local-unlicensed.tar.gz`,
  53 files and 9 directories, 3911329 bytes, SHA-256
  `f78c5eb7c6bf4be51fef5bb6c54f926974e0c438a0ce1ba06c24a53baa27f05f`,
  `SOURCE_DATE_EPOCH` 1796342400 (the default), source identity `unrecorded`. Warnings:
  the optional `docs/security/SECURITY_REVIEW.md` is missing, and the four crates above
  ship no license file. These digests identify a snapshot taken while other documents were
  still being written. They are not the final candidate, which the integrator packages
  again.
* The checksum file (`NAME.tar.gz.sha256`, one `HASH  NAME` line) and `receipt.json` are
  written beside the archive, never into it. The receipt lists the archive name, SHA-256
  and size; every member with type, mode, size and SHA-256; the binaries' SHA-256; the
  source identity; the SHA-256 of `Cargo.lock`, `Cargo.toml` and `rust-toolchain.toml`;
  `rustc -vV`; the target; `SOURCE_DATE_EPOCH`; and the SHA-256 of every packaging input.
* **Reproducibility:** three package runs from the same binaries and source produced the
  same archive SHA-256 and byte-identical `receipt.json` and checksum files. With
  `SOURCE_DATE_EPOCH=1764806400`, the SHA-256 changed, as expected. The archive is ustar
  (no pax headers) with members sorted by path, every mtime set to `SOURCE_DATE_EPOCH`,
  uid/gid 0 and empty owner names. Modes are 0755 for directories, `bin/*`, `scripts/*.sh`
  and `scripts/*.py`, and 0644 for everything else. Gzip uses level 9, mtime 0 and no file
  name. Not tested: whether two independent builds of the binaries are identical.
* **Smoke test:** `regular-user`, `checksum` (`shasum -a 256 -c`), `members` (allowlist,
  safety and receipt, before extraction), `extract` (fresh `mktemp -d`, umask 022, tree
  matches the receipt), `quickstart-text` (10 `sh` blocks, 22 lines), `content-scan` (53
  files, 0 findings), `acceptance` (`summary: 57 passed, 0 failed`, exit 0),
  `quickstart-run` (`bash -eu`, exit 0) and `post-run` (packaged files unchanged). Result:
  `RESULT: PASS (9 steps)`, exit 0.
* **Rejection tests:** archives derived from the good one in a scratch directory were all
  rejected (exit 1). The cases were a symlink member, a setuid binary, a world-writable
  file, an absolute path, a `..` path, an unlisted `.git/` member, a corrupted byte (fails
  at `checksum`), and a README without the quickstart markers. That last archive fails
  exactly `quickstart-text` (`README.md has no quickstart region …`) and `quickstart-run`,
  while acceptance and the content scan still pass.

## CI workflow

`.github/workflows/ci.yml` has these thirteen jobs: `fmt`, `clippy`, `test`, `docs`, `msrv`
(1.88.0), `audit`, `deny`, `coverage`, `source-scan`, `sbom`, `release-candidate`,
`live-gate` and `fuzz`.
`release-candidate` runs in one job: the `x86_64-unknown-linux-gnu` release build, the
acceptance runner, packaging and the archive smoke test; the same for the static
`x86_64-unknown-linux-musl` build; then, with `strace` installed, the live gate with the
`bin/runfoil` extracted from each archive, and the lab and a quick benchmark (live tracing
overhead included) with the static binary, whose results it uploads. That way every step
uses the same bytes without `actions/download-artifact`, which is not among the pinned
actions.
`live-gate` is a separate job that installs `strace` with apt and runs
`scripts/live-gate.sh` as the runner user. It does not depend on `release-candidate`: it
builds its own binary with `scripts/build-release.sh` and runs the gate on it.

* `permissions: contents: read` at the top level, and no job widens it. No secrets are
  used. The triggers are `push`, `pull_request`, a weekly `schedule` (Mondays 03:17 UTC) and
  `workflow_dispatch` with one optional input, `fuzz_seconds`; there is no
  `pull_request_target`. Every checkout uses `persist-credentials: false`.
* `source-scan` runs the content scan of tracked files with `--report-unused`, the tests of
  the packaging, scan and export-check scripts
  (`python3 -I -B -m unittest discover -s scripts/tests -t scripts/tests`), and the link
  check: `packaging/check_links.py --self-test`, then the check of every tracked `*.md` and
  `*.rs` file with `--code-paths`. It fails on a relative Markdown link, image or reference
  definition whose file or `#fragment` does not exist, a link that leaves the repository,
  and a backticked `docs/….md` path in Markdown or Rust sources that does not resolve.
* `fuzz` runs only on `schedule` and `workflow_dispatch`, in `fuzz/`. It installs the
  dated nightly in `FUZZ_TOOLCHAIN` (`nightly-2026-12-03`, the build used for the fuzzing
  record) and `cargo-fuzz@0.13.2` with `cargo install --locked`, runs
  `cargo fetch --locked` (cargo-fuzz has no `--locked` option, so this fetch checks that
  `fuzz/Cargo.lock` is current), then `cargo +nightly test --locked --lib`, the fuzz
  library's unit tests, which fail if the committed seeds, dictionaries or fuzz limits are
  stale, then `cargo fuzz build`, and then fails if `fuzz/Cargo.lock` changed. It replays
  every file of `seeds/TARGET` (`seeds/strace_import` for `pipeline`) and of
  `regressions/TARGET`, if that exists, with `-runs=0 -max_len=4194304`, and fails first if
  any seed or regression input is larger than 4 MiB; then it fuzzes each target for
  `fuzz_seconds` (default 60; a whole number from 1 to 3600, otherwise the step fails) with
  `-max_total_time`, `-rss_limit_mb=2048`, `-timeout=10`, the target's `max_len` and its
  dictionary, if any. Crash inputs under `fuzz/artifacts/` are uploaded only when the job
  fails.
* Only two actions are used, both pinned by full commit SHA:
  `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1` and
  `actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2`. These pins
  were supplied to this pass and kept as given; on 2026-12-05 both were resolved against
  the upstream tags with the GitHub API and match.
* Toolchains come from rustup on the runner. cargo tools are installed with
  `cargo install --locked` at the versions listed in [Tools](#tools). Every cargo command
  that resolves dependencies passes `--locked`. `cargo fmt` and `cargo audit` have no such
  flag; cargo-audit reads `Cargo.lock` directly.
* `release-candidate` packages without `--local-unlicensed`; exit 3 (`BLOCKED: no
  license`) fails the job. It reads whether the archive is licensed from
  `redistribution.permitted` in `receipt.json` and uploads the archive only then; the
  receipt and checksum file are always uploaded. The source tree is licensed, so both
  archives are uploaded.
* `coverage` runs the tests with instrumentation (`--no-report`), restores owner read and
  write on raw profiles that tests wrote under a restrictive umask (`llvm-profdata` crashed
  on unreadable ones), then prints the summary. If the summary fails anyway, a diagnostic
  step merges every raw profile on its own and uploads the unreadable ones.
* With `--target`, `scripts/package.sh` packs `TARGET-DIR/<target>/release/runfoil` (and
  `runfoil-acceptance`) only. It falls back to `TARGET-DIR/release` only when no target is
  given or the target is the host. A `-musl` ELF must be static (no program interpreter).

**Status: runs on GitHub-hosted runners since 2026-12-05** (run 47557962530 of the public
repository passed every job, fuzzing included; before it, run 47531918371 of the
pre-publication copy passed every
job; [Linux and reproducibility pass](#linux-and-reproducibility-pass-code-tree-df34bc29-2026-12-05)).
Before that it was checked locally only. Ruby's Psych 3.1.0 parsed the
YAML. A standard-library script then checked: top-level permissions, the triggers, no
`secrets.` references, a 40-hex SHA on every `uses:`, `persist-credentials: false` on every
checkout, `--locked` on the dependency-resolving cargo commands, and that all jobs are
present. In the fix round, the same checks passed for the thirteen jobs (17 `uses:` lines,
all pinned), and a copy with `--locked` and `persist-credentials` removed was rejected. The commands of the `msrv`, `audit`, `deny`, `coverage`, `source-scan`, `sbom`,
packaging and smoke steps were run on macOS as described above. The Ubuntu-specific parts
(apt, the x86_64 Linux build and the live gate) were not.

## Findings for other owners

* **Flaky property test.** `crates/runfoil-compare/tests/props.rs`,
  `ordering_of_independent_operations_is_ignored`, failed in 7 of 20 runs of
  `cargo test --locked -p runfoil-compare --test props` and in both coverage runs. The
  minimal failing inputs were `ops = {("y", false), ("y", true)}` and
  `{("i", false), ("i", true)}`. The generator,
  `btree_set(("[a-z]{1,8}", any::<bool>()), 1..12)`, makes `(name, ok)` pairs unique but
  not names. The fingerprint counts an open that succeeded and an open that failed for the
  same name as two behaviors, while the test expects one behavior per distinct name. This
  makes the `test` and `coverage` CI jobs fail intermittently until it is fixed. One of the
  coverage runs left a `props.proptest-regressions` file in the crate; it was removed, and
  the second run set `PROPTEST_DISABLE_FAILURE_PERSISTENCE=1`.
  The integrator changed the test in the fix round. The fix round's single full run,
  `cargo test --workspace --all-targets --all-features --locked --no-fail-fast`, passed
  (65 test binaries, 964 passed, 0 failed, 0 ignored, exit 0); one run says nothing about
  the earlier failure rate.
* **Bytecode cache not ignored.** Fixed in the fix round: `.gitignore` now excludes
  `__pycache__/` and `*.py[co]`, and the stale `research/lab/__pycache__/` file was deleted
  from the working tree. It is still in the Git index, so `git ls-files` lists a file that
  no longer exists and the source scan reports an I/O error for it until it is removed from
  the index (`git rm --cached`).

## Blind spots

* **No Git history (2026-12-04).** The repository had no commits then, so no source
  identity was recorded for that pass. Since 2026-12-05 the repository has commits, and
  later passes record their tree and commit. With `--source-id`,
  `scripts/package.sh` verifies that every packed file is byte-identical to the recorded
  git tree (git blob IDs), that no tracked file differs and that no untracked, non-ignored
  file exists; any difference is listed and packaging stops with exit 1. Package from a
  clean checkout; the result is recorded as `source.identity_check` in `receipt.json`.
* **Advisory snapshot.** Advisories are as of the database fetched on 2026-12-05 (1617
  advisories, locally and in CI). The weekly scheduled CI run repeats `cargo audit` and
  `cargo deny`; re-run them before any later release.
* **What the tools cannot see.** cargo-audit and cargo-deny match `Cargo.lock` against
  published advisories and declared metadata. They do not find unknown vulnerabilities or
  malicious code. No dependency source was reviewed. Crate integrity rests on the
  checksums in `Cargo.lock` and on crates.io.
* **License data.** The license data is declared metadata plus cargo-deny's license-file
  matching; it is not a legal review.
* **SBOM scope.** The SBOM is derived from `cargo metadata`, not from analysis of the built
  binaries. It covers normal and build dependencies only. Development dependencies are in
  `Cargo.lock` and are covered by audit and deny.
* **Linux (closed 2026-12-05).** The Linux x86_64 builds, archives, smoke tests and the live
  gate ran on GitHub-hosted `ubuntu-24.04` runners only; other distributions, kernels and
  confinement settings were not tested.
* **Tool provenance.** The provenance of the pre-installed toolchains and cargo tools was
  not verified.
* **Scanner limits.** The content scanner is heuristic. It finds only the credential and
  path shapes it knows, and it reads binaries as raw bytes for the same patterns.
* **CI (closed 2026-12-05).** The workflow runs on GitHub-hosted runners and the action
  pins match their upstream tags. The runner images and the apt `strace` package are
  whatever GitHub and Ubuntu served on that day; they are not pinned.

## Fix round (2026-12-04)

Commands from `<repo>` on the same macOS arm64 host, with
`CARGO_TARGET_DIR=$HOME/.cache/runfoil/target-fix-docs-ci`.

### Advisories and policy

```sh
cargo audit --no-fetch --stale --deny warnings
cargo deny --frozen check
```

Run at 2026-12-04T08:10Z against `Cargo.lock` `f8ddd06b…`. `cargo audit`: exit 0, 1597
advisories loaded, 142 crate dependencies scanned, no warning. `cargo deny`: exit 0,
`advisories ok, bans ok, licenses ok, sources ok`, the same five duplicate-version warnings.
Both used the advisory database at commit `7a3b44c6…` (2026-12-03) without fetching it, so
advisories published after that commit are not covered.

### Content scan

```sh
{ git ls-files -z; git ls-files -z --others --exclude-standard; } | \
    python3 -I -B scripts/secret-scan.py --root . \
    --allowlist packaging/secret-scan-allowlist.txt --files-from - --report-unused
```

* Before the allowlist update: 24 findings, every one synthetic data that other fix passes
  had added (inline `#[cfg(test)]` modules, integration tests, and two documents), plus the
  bytecode cache. Each flagged line was read: the dummy markers in
  `crates/runfoil-acceptance/src/scan.rs`, `crates/runfoil-acceptance/src/util.rs`,
  `crates/runfoil-capture/src/spool.rs` and `crates/runfoil-cli/src/commands/import.rs` are
  inside `#[cfg(test)]` modules; `docs/OUTPUTS.md` shows how each output format encodes a
  marker value; `docs/engineering/MEASUREMENTS.md` names the markers in the fuzz seeds; the
  test files hold a hand-written trace, the synthetic users `bob`, `vjoinuser`,
  `vjoinuser2` and `vjoinuser3`, a dummy password assignment and synthetic `AKIA` shapes.
  Each got an allowlist entry with a reason; the `docs/ACCEPTANCE.md` entry was removed as
  unused.
* After: 394 files, 0 findings, 203 allowlisted matches, 1 I/O error
  (`research/lab/__pycache__/run_lab.cpython-313.pyc`, deleted but still in the Git index).

### Build, package and smoke test

```sh
scripts/build-release.sh --target-dir "$HOME/.cache/runfoil/target-fix-docs-ci"
scripts/package.sh --target-dir "$HOME/.cache/runfoil/target-fix-docs-ci" --out DIST
scripts/package.sh --target-dir "$HOME/.cache/runfoil/target-fix-docs-ci" --out DIST --local-unlicensed
CARGO_TARGET_DIR="$HOME/.cache/runfoil/target-fix-docs-ci" scripts/smoke-archive.sh DIST
```

* `build-release.sh`: exit 0. `runfoil` SHA-256
  `33a448d4dfa43b47f8440760cdc3706a242db728f13850d8548cb36836dcb358`, `runfoil-acceptance`
  SHA-256 `fdea12750b65ecf6c3076d105dc65c460963c08990b8c4717804a0772a4d1573`
  (aarch64-apple-darwin).
* Without `--local-unlicensed`: `BLOCKED: no license: …`, exit 3, nothing written.
* The first `--local-unlicensed` run was refused (exit 1) by the release-notes cross-check:
  `ruleset_version 2 is not in the release notes`. The rule set version had changed to 2;
  `packaging/RELEASE_NOTES.md.in` now says `version 2`.
* With `--local-unlicensed`: `runfoil-0.1.0-aarch64-apple-darwin-local-unlicensed.tar.gz`,
  63 files and 11 directories. The bytes depend on the packed documents, which were still
  being edited, so no archive digest is recorded here as the candidate's. Warnings: the
  optional `docs/security/SECURITY_REVIEW.md` is missing, and the four crates of
  [Release blockers](#release-blockers) ship no license file (each named with
  `bin/runfoil-acceptance`).
* Reproducibility: two package runs from the same binaries and source gave byte-identical
  archives, `receipt.json` and checksum files.
* The archive now also packs `docs/ROADMAP.md`, `docs/adr/*.md` and the engineering records
  that packed documents link to (`docs/engineering/BASELINE.md`, `CONTRACTS.md`,
  `QUICKSTART_RUN.md`, `SUPPLY_CHAIN.md`, `VERIFICATION.md`); see
  `packaging/archive-allowlist.txt`.
* Smoke test (now ten steps): `regular-user`, `checksum`, `members`, `extract`,
  `quickstart-text`, `content-scan`, `acceptance` (`summary: 61 passed, 0 failed`),
  `quickstart-run` and `post-run` passed. The new `links` step
  (`packaging/check_links.py` over the extracted tree) checked 272 relative links in 31
  Markdown files (the last run, with this record's final text) and failed on 3, all pointing to `docs/security/SECURITY_REVIEW.md`, which
  has not been written yet: `SECURITY.md:38` and `docs/security/THREAT_MODEL.md:11` and
  `:244`. `RESULT: FAIL (1 of 10 steps failed)`, exit 1. The same check on a copy of the
  extracted tree with a placeholder at that path found 0 broken links. An earlier run of the
  step also caught a link from `docs/INSTALLATION.md` to the unpacked
  `docs/engineering/MEASUREMENTS.md`; the link was replaced by a plain path.

### Link check (finding FS-8)

`packaging/check_links.py --self-test` passed. On a scratch tree holding only `SECURITY.md`,
`docs/CAPTURE.md` and `crates/runfoil-core/src/redact.rs` as they are now, without the
documents FS-8 found missing, the check exited 1; among its 11 reports were the six
dangling references to `docs/security/THREAT_MODEL.md`, `docs/security/SECURITY_REVIEW.md`
and `docs/PRIVACY.md` that FS-8 describes (the others were links to documents not copied
into the scratch tree). On the repository (236 tracked and untracked `*.md` and `*.rs`
files, 384 links) it exited 1 with 9 broken links, every one to
`docs/security/SECURITY_REVIEW.md` (from `SECURITY.md`, `docs/security/THREAT_MODEL.md` and
this file); that document is to be written by the integrator.

### Fuzz job, run locally

The `fuzz` job's `run:` steps were extracted from the YAML and run in a scratch copy of the
repository on macOS arm64. rustup installed `nightly-2026-12-03`
(`rustc 1.102.0-nightly (064405c5f 2026-12-02)`, the same build as the nightly used for
the fuzzing record) from the network the first time `cargo +nightly-2026-12-03` was invoked.

* `cargo fetch --locked` failed (exit 101): `fuzz/Cargo.lock` does not list `libc`, which
  `runfoil-core` now depends on. In CI this step fails until `fuzz/Cargo.lock` is updated.
* `cargo fuzz build` failed (`error[E0063]: missing field max_evidence_bytes in initializer
  of ParseLimits` in `fuzz/src/lib.rs`), because `ParseLimits` gained a field.
* With both fixed in the scratch copy only (an unlocked `cargo fetch`, and
  `max_evidence_bytes` added to `parse_limits()`), the build passed; the replay ran every
  seed and the `regressions/evidence_parse` inputs (6, 9, 2, 7, 9, 22 and 22 runs, exit 0);
  the bounded run with `fuzz_seconds=10` finished all six targets with exit 0 and no crash
  (from 1,383 runs for `pipeline` to 409,666 for `fingerprint_parse`); `abc` and `0` as
  `fuzz_seconds` were refused (exit 1). The replay left the seed and regression files
  unchanged.
* Both problems are fixed in `fuzz/` since this run: `fuzz/Cargo.lock` lists `libc` under
  `runfoil-core`, so `cargo fetch --locked` passes, and `fuzz/src/lib.rs` sets
  `max_evidence_bytes`, so `cargo fuzz build` succeeds. A later regression input,
  `regressions/evidence_parse/oversized-manifest-reasons.json`, made the replay stop until
  `runfoil_evidence::try_build_manifest` checked the manifest size limit before building;
  that is fixed in the current tree, and the fuzz and integration engineers report that the
  replay passes. The fuzz job was not rerun for this record (no nightly toolchain or
  network access was used); see `docs/engineering/MEASUREMENTS.md`, section A.7.

### Workspace checks

`cargo fmt --all -- --check` exited 0, and
`cargo test --workspace --all-targets --all-features --locked --no-fail-fast` exited 0
(65 test binaries, 964 passed, 0 failed, 0 ignored), both on the tree as it stood at the
end of the fix round, while other fix passes were still editing it.
