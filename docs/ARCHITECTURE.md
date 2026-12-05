# Architecture

Runfoil is a standalone CLI (`runfoil`) built on reusable library crates. There is no
daemon, database, network service or dashboard. Every command works offline.

## Evidence path

```mermaid
flowchart LR
    subgraph Acquire
        A1["runfoil capture<br/>(strace subprocess,<br/>private spool)"]
        A2["runfoil import strace<br/>(existing text file)"]
    end
    A1 --> P
    A2 --> P
    P["runfoil-strace<br/>parse + account + redact"] --> E["evidence.json<br/>(runfoil-evidence/1)"]
    E --> M["evidence.json.manifest.json<br/>(SHA-256, length, counts)<br/>= commit point"]
    E --> L["load_for_analysis<br/>read once → verify those bytes → parse"]
    M --> L
    L --> R["runfoil-runtime<br/>fd/cwd/process state → Ops"]
    R --> G["graph<br/>(JSON, DOT)"]
    R --> D["rules + diagnosis"]
    R --> N["normalization profile<br/>runfoil-norm/1"]
    N --> F["fingerprint"]
    N --> DF["diff"]
    N --> B["baseline create / compare"]
    D --> O["reports: text, Markdown, HTML, JSON<br/>native JSONL export"]
    G --> O
    B --> O
```

Text version of the same path:

```
capture ─┐
         ├─► strace parser ─► redaction ─► evidence.json ─► manifest (commit point)
import ──┘                                     │
                                               ▼
                       load_for_analysis (read once, verify the same bytes, parse)
                                               │
                                               ▼
                                    runtime reconstruction (Ops)
                     ┌──────────────┬──────────┴───────┬───────────────────┐
                     ▼              ▼                  ▼                   ▼
                   graph     rules/diagnosis   normalization ─► diff / fingerprint / baseline
                     └──────────────┴──────────┬───────┴───────────────────┘
                                               ▼
                         reports (text, Markdown, HTML, JSON) and JSONL export
```

## Crates

| Crate | Responsibility | Depends on |
| --- | --- | --- |
| `runfoil-core` | Evidence model, IDs and capture-ID derivation, limits, digests, redaction, safe text, hardened JSON encoding, safe file input and output, format versions | serde, serde_json, sha2; libc on Unix |
| `runfoil-strace` | strace text → evidence document (parsing, accounting, limits, process identity, redaction) | core |
| `runfoil-evidence` | Serialization, manifest, bundle commit protocol, `verify`, structural validation, verified loading | core |
| `runfoil-runtime` | Derived runtime state: fd tables, cwd, path resolution, endpoints, semantic Ops, process roles | core |
| `runfoil-analysis` | Process/resource graph, rule catalog, findings, diagnosis ranking | core, runtime |
| `runfoil-compare` | Normalization profile, semantic diff, fingerprint, baselines | core, runtime |
| `runfoil-report` | Terminal, Markdown, HTML and JSON reports; native JSONL export | all of the above |
| `runfoil-capture` | Live capture through an strace subprocess in its own process group | core, strace (and libc, signal-hook) |
| `runfoil` (crates/runfoil-cli) | Thin command-line orchestration and exit codes | all |
| `runfoil-acceptance` | Offline acceptance runner that drives a given `runfoil` binary | serde_json, sha2, jsonschema (no default features), tempfile; no runfoil crates |

The internal API contracts are in [`engineering/CONTRACTS.md`](engineering/CONTRACTS.md).

## Design rules

- **Evidence first.** Observations are stored once, with source spans back to the raw
  input. Everything else (graphs, findings, diffs) is derived on demand and cites event IDs.
- **Identity is derived, never chosen.** A capture ID is
  `runfoil_core::ids::derive_capture_id(source_sha256, limits, redaction)`: the first 16 hex
  digits of a SHA-256 over a documented preimage (profile `runfoil-capture-id/1`) that binds
  the digest of the consumed input, every parse limit and the redaction policy. Event
  numbering depends on exactly these inputs, so two documents with the same capture ID
  number the same events identically, and the same bytes imported with other options get
  another ID. `verify` recomputes the ID from the document's own fields and reports a
  mismatch as `inconsistent_metadata`. Event and process IDs are local to their capture;
  references that leave a document are qualified (`cap-…:e12`)
  ([ADR 0001](adr/0001-evidence-identity.md)).
  <!-- verify-after-fix: RI-7 (structure.rs recomputes the capture ID; diff/baseline guard on equal IDs) -->
- **Outcome is not inference.** The parser records what was returned; the runtime layer
  derives only documented deterministic facts; rules attach an explicit confidence class.
- **Verify what you analyze.** Analysis commands read the evidence bytes once, check them
  against the manifest and parse the same buffer.
- **Bounded everything.** Input bytes, line length, events, pending calls, processes,
  nesting, the size of the persisted evidence (`max_evidence_bytes`), fds, graph size and
  rendered findings all have limits that are reported when hit.
- **Redact before persistence.** The raw trace is never written by Runfoil; the persisted
  evidence is already redacted.
- **One JSON encoder.** Every JSON document Runfoil persists or prints (evidence, manifest,
  baseline, fingerprint, reports, diagnoses, graphs, diffs, verification reports, JSONL
  export records) is encoded by `runfoil_core::json` (`to_pretty_bytes` for two-space pretty
  documents with one trailing newline, `to_compact_string` for one JSONL record). Both are
  deterministic and hardened: DEL, C1 controls, line and paragraph separators and every
  Unicode format character (bidirectional overrides, zero-width characters, tag
  characters, U+FEFF) are written as `\uXXXX` escapes, so a file viewed in a terminal,
  pager or editor never contains them raw, and the decoded values are unchanged.
  `to_pretty_writer` writes exactly the bytes of `to_pretty_bytes` to a stream. The
  evidence file is written that way, so the bundle writer never holds the evidence text in
  memory.
  <!-- verify-after-fix: RP-6 (evidence and baseline files use runfoil_core::json) -->
- **Read only regular files, write through a temporary file.** Inputs are opened without
  blocking and refused unless they are regular files (a FIFO or device at an input path
  cannot hang a command); outputs are written to a temporary file, synced and then
  published, mode `0600`, never through a symbolic link. The one exception is exclusive
  creation on file systems without hard links, which writes in place
  ([INTEGRITY.md](INTEGRITY.md)).
  <!-- verify-after-fix: FS-1 (runfoil_core::io::read_bounded and open_regular) -->
- **No unsafe code** outside the private `group` module of `runfoil-capture`: one
  documented `kill(2)` wrapper (capture-group signals, tracer stop and continue, liveness
  probe of stale spools), two `sigaction(2)` uses (detecting signals ignored at startup;
  restoring the default `SIGTSTP` action around one `raise(3)` so that a suspend follows
  the kernel's job-control rules) and, on Linux, the `pre_exec` hook that sets
  `prctl(PR_SET_PDEATHSIG, SIGKILL)` in the tracer. Every other library and binary crate
  root has `#![forbid(unsafe_code)]`; the only other `unsafe` is in test-only counting
  allocators (`crates/*/tests/alloc.rs`), which are not part of any shipped binary.
  <!-- verify-after-fix: FS-2 (group.rs unsafe inventory) -->

## Decisions

- [ADR 0001: Capture-scoped evidence identity](adr/0001-evidence-identity.md)
- [ADR 0002: Detached SHA-256 manifest as the bundle commit point](adr/0002-detached-manifest.md)
- [ADR 0003: Normalization profile](adr/0003-normalization-profile.md)
- [ADR 0004: Live capture through an strace subprocess](adr/0004-strace-subprocess-capture.md)

## Related documents

- Using Runfoil: [README](../README.md), [INSTALLATION.md](INSTALLATION.md),
  [QUICKSTART.md](QUICKSTART.md), [CLI_REFERENCE.md](CLI_REFERENCE.md)
- Contracts per stage: [CAPTURE.md](CAPTURE.md), [EVIDENCE_MODEL.md](EVIDENCE_MODEL.md),
  [INTEGRITY.md](INTEGRITY.md), [DETECTION_ENGINE.md](DETECTION_ENGINE.md),
  [BASELINES.md](BASELINES.md), [OUTPUTS.md](OUTPUTS.md), [INTEGRATIONS.md](INTEGRATIONS.md)
- Security and limits: [PRIVACY.md](PRIVACY.md),
  [security/THREAT_MODEL.md](security/THREAT_MODEL.md), [LIMITATIONS.md](LIMITATIONS.md)
- Verification: [ACCEPTANCE.md](ACCEPTANCE.md),
  [engineering/VERIFICATION.md](engineering/VERIFICATION.md)
- Proposals for later work: [ROADMAP.md](ROADMAP.md)
