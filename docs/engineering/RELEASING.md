# Releasing Runfoil

How a version is tagged and published. This file stays in the source repository; the
release archives do not pack it. Publishing is a maintainer action: nothing below runs
automatically, and CI never creates tags or releases.

## Decisions for 0.1.0

Made by the maintainer on 2026-12-05:

* License: MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`). The MIT copyright line
  names "The Runfoil Authors".
* Form: a public GitHub release. The repository, private until then, is made public
  before the tag is pushed. (A first decision the same day, a release inside the private
  repository, was replaced by this one before anything was tagged.)
* Branching: `release/0.1.0` is merged into `main` with a pull request, and the tag is set
  on the resulting `main` commit.
* Security reports: GitHub private vulnerability reporting, enabled in the repository
  settings once the repository is public (`SECURITY.md`).
* Feedback: GitHub issues and Discussions (Discussions enabled with the switch to public).

Open: a contact for conduct reports in `CODE_OF_CONDUCT.md`.

## Procedure

Every step names the source tree it works on. `git rev-parse v0.1.0^{tree}` is the tree
that the archives must record as `source.identity` (`git-tree:<tree>`).

1. **Release branch green.** The CI run of the head commit of `release/0.1.0` passes every
   job. The verdict and its evidence are in [VERIFICATION.md](VERIFICATION.md).
2. **Merge.** Open a pull request from `release/0.1.0` into `main`; merge it with a merge
   commit once CI passes on it. The merge commit has the same tree as the branch head.
3. **Linux archives.** The push to `main` runs CI on the merge commit. From that run,
   download the archives and receipts:

   ```sh
   gh run download RUN_ID -n runfoil-candidate-x86_64-linux -D dist/x86_64-unknown-linux-gnu
   gh run download RUN_ID -n runfoil-candidate-x86_64-linux-musl -D dist/x86_64-unknown-linux-musl
   gh run download RUN_ID -n runfoil-sbom-x86_64-linux -D dist/sbom
   ```

   Check each checksum file (`shasum -a 256 -c`) and that each `receipt.json` records
   `source.identity` `git-tree:<tree of the merge commit>` and `redistribution.status`
   `licensed`. The same run's `release-candidate` job has already smoke-tested both archives
   and run the live gate with their binaries.
4. **Tag.** `git tag -a v0.1.0 -m "Runfoil 0.1.0" <merge commit>` and
   `git push origin v0.1.0`.
5. **macOS archive.** From a clean export of the tag on an `aarch64-apple-darwin` host:

   ```sh
   mkdir -p "$W/src" && git archive v0.1.0 | tar -x -C "$W/src"
   cd "$W/src" && git init -q && git add -A && git write-tree   # must print the tag's tree
   scripts/build-release.sh --target-dir "$W/target"
   scripts/package.sh --target-dir "$W/target" --out "$W/dist" --source-id "$(git write-tree)" --strict
   scripts/smoke-archive.sh "$W/dist"
   ```

   A second build in another target directory must give byte-identical binaries
   (`scripts/build-release.sh` passes `-oso_prefix`).
6. **Release.** Attach, besides the three archives and their `.sha256` files:
   * each `receipt.json`, renamed `receipt-<target>.json` (all three have the same name);
   * CycloneDX SBOMs, `sbom-<package>-<target>.cdx.json` for `runfoil` and
     `runfoil-acceptance`: for `x86_64-unknown-linux-gnu` the files of the CI `sbom` job, for
     the other two targets `scripts/sbom.sh --target <target>` run in the clean export of
     step 5 (it needs the target's standard library: `rustup target add`);
   * `LICENSE-MIT`, `LICENSE-APACHE`, and each archive's `THIRD_PARTY_LICENSES.txt` as
     `THIRD_PARTY_LICENSES-<target>.txt` (the musl one also covers the C runtime);
   * `SHA256SUMS` over every other attached file.

   Then create the release with the notes:

   ```sh
   gh release create v0.1.0 --verify-tag --title "Runfoil 0.1.0" --notes-file NOTES.md \
     <three archives> <three .sha256 files> <three receipts> <SBOMs> <license files> SHA256SUMS
   ```

7. **Check.** Without credentials, download every release asset into an empty directory,
   check `SHA256SUMS` and each `.sha256` file, and run the archive smoke test on the
   downloaded archive of the host's platform.

## Release notes

The release body states: what Runfoil is, the license, the verified platforms with the CI
run and the verdict, the assets with their SHA-256, how to verify an archive (as in the
packed `RELEASE_NOTES.md`), the known limitations with a link to `docs/LIMITATIONS.md`, and
the open maintainer items. Per-archive details (toolchain, formats, exit codes, migration)
are in the `RELEASE_NOTES.md` packed in each archive.

## Reproducing an archive

With the pinned toolchain (`rust-toolchain.toml`), the same tag and the default
`SOURCE_DATE_EPOCH`, `scripts/build-release.sh` and `scripts/package.sh` reproduce the
binaries byte for byte on the same kind of build host: the Linux archives on an x86_64
Linux host, the macOS archive on an arm64 Mac. A build on another kind of host gives other
bytes (VERIFICATION.md, row 81). The archives themselves record the build host's triple in
their release notes, so compare binaries, not archives, across hosts.
