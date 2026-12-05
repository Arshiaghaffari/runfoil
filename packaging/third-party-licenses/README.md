# Supplied third-party license texts

`packaging/runfoil_archive.py` reproduces the license files that each third-party crate ships
in its published package. Some components that the release binaries link ship none, so the
texts below are supplied here, one directory per component. A licensed build refuses when a
component has neither a shipped nor a supplied text. Every regular file in a component's
directory goes into `THIRD_PARTY_LICENSES.txt` unchanged; this README does not.

The directory name is the packaging script's supply key: `<name>-<version>` for a crate, the
bare crate name for a standard-library dependency whose rlib records no version (`adler2`,
`object`), and `musl` or `libunwind` for the C runtime of `*-linux-musl` targets.

Collected on 2026-12-05 for Rust 1.99.1 (58cf8f9c3 2026-10-13). Digests are SHA-256 of the
file as stored here.

| Directory | Component and license | Source of the text |
|---|---|---|
| `jsonschema-regex-0.64.1/` | jsonschema-regex 0.64.1, MIT | `LICENSE` of the jsonschema 0.64.1 crate (same repository and release; the crate itself ships none). `117829c3…` |
| `jsonschema-value-0.64.1/` | jsonschema-value 0.64.1, MIT | As above. `117829c3…` |
| `uuid-simd-0.8.0/` | uuid-simd 0.8.0, MIT | Repository `LICENSE` at the commit recorded in the crate's `.cargo_vcs_info.json` (`d74c030d9dc4f3cae02146d1f497ff62726ef09a`); the crate README links `../../LICENSE`. `71674605…` |
| `vsimd-0.8.0/` | vsimd 0.8.0, MIT | As above (same commit). `71674605…` |
| `addr2line-0.27.1/` | addr2line 0.27.1 (std dependency), Apache-2.0 OR MIT | `LICENSE-APACHE`, `LICENSE-MIT` from `addr2line-0.27.1.crate`, whose SHA-256 `e567177890eb1617…` matches the Rust 1.99.1 `library/Cargo.lock`. |
| `adler2/` | adler2 2.0.1 (std dependency), 0BSD OR MIT OR Apache-2.0 | License files of the adler2 2.0.1 crate. Version from the Rust 1.99.1 `library/Cargo.lock`. |
| `memchr-2.8.3/` | memchr 2.8.3 (std dependency), Unlicense OR MIT | `COPYING`, `LICENSE-MIT`, `UNLICENSE` of the memchr 2.8.3 crate. |
| `miniz-oxide-0.9.1/` | miniz_oxide 0.9.1 (std dependency), MIT OR Zlib OR Apache-2.0 | License files of the miniz_oxide 0.9.1 crate. |
| `object/` | object 0.39.1 (std dependency), Apache-2.0 OR MIT | `LICENSE-APACHE`, `LICENSE-MIT` from `object-0.39.1.crate`, whose SHA-256 `2e5a6c098c7a3b65…` matches the Rust 1.99.1 `library/Cargo.lock`. |
| `musl/` | musl libc 1.2.5 (self-contained `libc.a` of `x86_64-unknown-linux-musl`), MIT | `COPYRIGHT` of musl tag `v1.2.5` from the musl project's Git repository. The version is the string embedded in the toolchain's `libc.a`. `f9bc4423…` |
| `libunwind/` | LLVM libunwind (self-contained `libunwind.a`), Apache-2.0 WITH LLVM-exception (and legacy NCSA/MIT) | `src/llvm-project/libunwind/LICENSE.TXT` of the `rust-src` component of Rust 1.99.1. `b5efebca…` |

The `adler2` and `object` keys carry no version, so a toolchain update does not make them
stale-proof: when the toolchain changes, compare the versions in its `library/Cargo.lock`
(from `rust-src`) with the table above and replace the texts if they differ. The same holds
for `musl` and `libunwind`.
