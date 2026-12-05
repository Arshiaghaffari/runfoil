# ADR 0002: Detached SHA-256 manifest as the bundle commit point

- Status: accepted (2026-12-04); consequences extended 2026-12-04 (hardened bytes, size
  refusal, post-commit check, no-hard-link fallback)

## Context

Evidence must be checkable for accidental or deliberate modification, and a writer that is
interrupted must never leave something that looks committed. The mission prefers a simple
detached manifest over a new cryptographic design.

## Decision

- Evidence is persisted as one JSON file. A detached manifest `<evidence file name>.manifest.json`
  records the SHA-256 and byte length of the **exact persisted bytes** (no canonicalization),
  the evidence format and version, capture ID, event and process counts and completeness.
- Both files are written with mode 0600 through a temporary file plus `fsync`, then
  published with `link` (exclusive) or `rename` (`--force`). The manifest is written last
  and is the commit point. With `--force`, the old manifest is removed before the new
  evidence is published, so a crash in between leaves "evidence without manifest" (reported
  as `missing_manifest`), never a mixed pair that passes.
- `verify` reports integrity, structure, completeness and provenance separately. Provenance
  is always "not established": an unkeyed digest proves consistency with the supplied
  manifest only. An actor who can replace both files can produce another consistent pair.

## Alternatives considered

- Embedding the digest inside the evidence file: requires canonicalization and
  self-exclusion rules; harder for third parties to check with `sha256sum`.
- Signatures (minisign, Sigstore, GPG): would establish origin, but need key management and
  are out of scope for this release (roadmap item, see `docs/ROADMAP.md`).
- A single archive (tar/zip) bundle: atomic publication of one file, but harder to inspect
  and diff, and still needs an internal manifest.

## Consequences

- Any tool can check integrity: `sha256sum` of the evidence file must equal
  `evidence.sha256` in the manifest.
- Consumers (diagnose, report, diff, baseline, export) read the evidence bytes once,
  verify those bytes and parse those bytes, so the displayed verification status always
  refers to the analyzed bytes.
- Detached signatures can later be added over the manifest bytes without changing the
  evidence format.
- The persisted bytes, and so the digest, are hardened JSON: control characters, line and
  paragraph separators and Unicode format characters inside strings are written as
  `\uXXXX` escapes. `sha256sum` and the manifest agree on exactly those bytes, and a
  terminal showing the file never receives the raw characters.
- The writer refuses, before writing anything, evidence larger than the 1 GiB that verify
  and the analysis commands read (`evidence_too_large`), so it never commits a bundle its
  own readers refuse.
- After creating the manifest the writer re-reads the evidence at the final name (bounded,
  regular files only) and compares digest and length. If a concurrent writer replaced it,
  the writer withdraws its manifest (only if it is still the file it created) and reports
  `concurrent_writer`. Racing `--force` writers may all fail; a mixed pair never passes
  verification (INTEGRITY.md section 4).
- On file systems without hard links, exclusive creation falls back to `O_CREAT | O_EXCL`
  writes: still exclusive, not atomic. Because the manifest is written last, an
  interrupted writer leaves at worst an unparsable manifest or none, and verification
  fails closed.

## Migration cost

Adding signatures adds a new file next to the manifest; v1 manifests stay valid.
