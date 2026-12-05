# Security review

This page records the security review of the Runfoil 0.1.0 release candidate. It covers
what was reviewed, every finding and its final status, the residual risks, the dependency
and secret scans, one incident during the work, and what the review could not see. The
threat model it was measured against is [THREAT_MODEL.md](THREAT_MODEL.md); the reporting
policy is [SECURITY.md](../../SECURITY.md).

Status as of 2026-12-04, for the release-candidate tree recorded in
[VERIFICATION.md](../engineering/VERIFICATION.md).

## 1. Scope and method

### Mission areas

| Area | Where the findings are |
| --- | --- |
| Malformed, deep and oversized inputs | RI-5, RI-M1, FS-7, V3-02, V3-04, V3-54, V3-56, V3-64, V4-19, V4-20 |
| CPU and memory bounds | RI-1, RI-2, RI-3, RI-4, RI-8, V3-49, V3-53 |
| Temporary files | FS-5, FS-M2, V3-06, V4-23, V4-27 |
| Symbolic links | FS-4 (fallback refuses links at the destination), RC-6; the re-check found no symlink defect |
| Path traversal | RC-6, V3-11, V3-24 |
| Output races | FS-3, FS-4 |
| Command arguments | FS-M1, V3-07, V3-09, V3-29, V3-33 |
| Process cleanup | FS-2, FS-6, FS-M4, V3-08, V3-50, V3-55, V4-22 |
| Escaping | RP-6, V3-36, V3-51; renderers not exercised (section 8) |
| Privacy | RP-1 to RP-10, RP-M1 to RP-M5, V3-10 to V3-15, V3-58 to V3-65, V4-01 to V4-11 |
| Integer handling | V3-33, V4-25; the initial review found the casts and checked arithmetic sound |
| Privilege | V4-23, V4-24; no root or set-ID testing (section 8) |
| Unsupported evidence claims | RC-1 to RC-11, RC-M1 to RC-M6, V3-16 to V3-27, V3-66 to V3-73, V4-12 to V4-17 |
| Dependencies and licensing | Section 5; V3-41, V3-42 |
| Secrets | RP-5, RP-M4, V3-43, V4-18; section 6 |

### Rounds

| Round | What happened | Build under test |
| --- | --- | --- |
| Initial review | Four lenses: RI (resource use and input handling), FS (file system and process lifecycle), RP (redaction and privacy), RC (runtime reconstruction and conclusions). An independent verifier per lens reproduced each finding, confirmed, re-rated or refuted it, and added missed items (the M IDs, numbered in review order). | Candidate tree before fixes |
| Fix wave 1 | Component owners (core, strace, evidence, runtime, analysis, compare, capture and CLI, report and acceptance, docs and CI) fixed the confirmed findings, each with regression tests. | Working tree |
| Fix wave 2 | Cross-crate change requests, fuzz seeds and the manifest-builder gap, documentation, integration. | Working tree |
| Adversarial re-verification | Retest of every original finding, plus six regression hunters: parse, file system, privacy, claims, CLI, supply chain. Two verifiers were assigned to each hunter finding (see section 8 for the votes actually recorded). | Release binary, SHA-256 prefix `4cd7de46` |
| Fix wave 3 | Fixes for the re-verification findings, then integration. Gates on the final tree: fmt; clippy for the host and `x86_64-unknown-linux-musl`; 1126 tests passed in 70 targets; the same with the 1.88 MSRV toolchain; rustdoc; acceptance 61 of 61; lab 15 of 15 scenarios; fuzz library tests 10 passed; Python unit tests 35 passed. | Working tree |
| Final re-check | Privacy, claims and robustness re-checks of the wave 3 fixes, and a scope critic over integer boundaries, privilege and umask, symbolic links and traversal, and escaping for output consumers. New findings with real impact were reproduced by a second agent. | Binary prefix `d98227ed`, Git tree prefix `20f7e69b` |
| Fix wave 4 | The five items in section 3.6.1, fixed with regression tests; covered by the final gates. | Release-candidate tree |

### Tools

* `cargo test` with proptest property tests, including stress runs with raised case counts.
* `cargo fuzz` on `nightly-2026-12-03` with 6 targets: `baseline_parse`, `evidence_parse`,
  `fingerprint_parse`, `manifest_parse`, `pipeline` and `strace_import`. Each ran 120 s.
  Random fuzzing found no crash; directed probing found that `try_build_manifest` could
  return a manifest that `parse_manifest` rejects, which was fixed in wave 2.
* `cargo-audit` 0.23.0 and `cargo-deny` 0.22.3 (section 5).
* `scripts/secret-scan.py` (section 6).
* Hand-written strace text traces for every reproduction, imported and run through
  `verify`, `diagnose`, `graph`, `report`, `inspect` and `export`.
* Fake tracer scripts standing in for strace during live capture.

### Environment

macOS 27.2 on arm64. During the review (up to 2026-12-04) there was no Linux host, no real
strace and no root access. Linux-only code was compiled and clippy-checked for
`x86_64-unknown-linux-musl` but not executed, and the CI workflow had not run on a hosted
runner.

This was superseded on 2026-12-05, after the review: the CI workflow ran on GitHub-hosted
`ubuntu-24.04` x86_64 runners (Ubuntu 24.04.5 LTS, kernel 7.0.0-1018-aws, strace 6.8, Yama
`ptrace_scope` 1; run 47557962530 of the public repository passed every job). The test suite, including the
Linux-only tests, passed there (1145 tests), and `scripts/live-gate.sh` passed 27 of 27
checks with a binary built in CI and with the binary of each Linux archive
([VERIFICATION.md](../engineering/VERIFICATION.md#linux-and-reproducibility-pass-code-tree-df34bc29-2026-12-05)).
The findings below were assessed in the review environment; entries whose Linux status
changed with these runs say so.

### Attribution

AI agents performed the review, the verification and the fixes under the maintainer's
instruction.

## 2. Summary

| Severity | Fixed | Partially fixed | Documented residual | Refuted | Open | Total |
| --- | --- | --- | --- | --- | --- | --- |
| high | 8 | 0 | 0 | 0 | 0 | 8 |
| medium | 23 | 6 | 1 | 0 | 0 | 30 |
| low | 55 | 9 | 1 | 0 | 14 | 79 |
| info | 23 | 3 | 2 | 3 | 6 | 37 |
| not rated | 1 | 0 | 0 | 0 | 0 | 1 |
| **Total** | **110** | **18** | **4** | **3** | **20** | **155** |

"Open" means not fixed in this candidate and listed in section 3.6 as an accepted low or
info risk; no critical, high or medium item is open.

| Round | Distinct | Fixed | Partially fixed | Documented residual | Refuted | Open |
| --- | --- | --- | --- | --- | --- | --- |
| Initial review (RI, FS, RP, RC) | 55 | 42 | 8 | 3 | 2 | 0 |
| Re-verification (V3) | 73 (84 raw reports) | 61 | 10 | 1 | 1 | 0 |
| Final re-check (V4) | 27 (29 raw reports) | 7 | 0 | 0 | 0 | 20 |

Counting rule:

* Each ID is one distinct defect, counted once, under its status after the last round that
  tested it. Raw reports of the same defect are merged under one ID, and the merged
  reports are named in the tables.
* When a later round split part of a finding off as a new ID, the original is counted from
  that new ID: fixed if the new ID ended fixed, partially fixed if it ended partially
  fixed, documented or open. A follow-up defect found in a fixed V3 item gets its own V4
  ID and does not reopen the V3 item.
* V3 items take the re-check verdict where the re-check tested them. Otherwise they take
  the wave 3 status and are marked "not re-checked by ID".
* Severity: for originals, the verifier's confirmed severity, with the reviewer's original
  in parentheses when it changed. For V3 and V4 items, the reporter's severity unless both
  verifiers agreed on another; split votes are shown. For merged reports, the severity the
  verifiers agreed on, otherwise the highest. FS-M1, rated "low-medium", is counted as
  medium.
* The five wave 4 items are counted as fixed: each was reproduced, fixed and covered by a
  regression test that fails on the earlier code; they were not re-tested by a separate
  adversarial pass.

## 3. Findings

Status values: **Fixed**; **Partially fixed** (the reported case is fixed, a named part
remains); **Documented residual** (not fixed, stated in the user documentation);
**Refuted**; **Open**. Test names are Rust tests unless a Python test class is named.
Residuals that became their own ID point to it.

### 3.1 Initial review: resource use and input handling (RI)

| ID | Severity | Affected paths | Status | Fix and regression evidence | Residual |
| --- | --- | --- | --- | --- | --- |
| RI-1 Import quadratic in unterminated descriptor annotations | high: hours of CPU at the default 256 MiB input limit | `crates/runfoil-strace/src/scan.rs`, `lib.rs` | Fixed | Single linear annotation scan. `unterminated_annotation_starts_scan_linearly`, `unmatched_square_bracket_ends_an_annotation`, proptest `scanners_stay_linear_on_bracket_soup`, `unterminated_fd_annotations_import_in_linear_time` | Linear with a large constant: about 2.8 MB/s on the worst crafted shape found, about 90 s extrapolated (not run) at 256 MiB; interruptible |
| RI-2 Import quadratic in nested thread-clone merges | low (was medium): 61 s for a 4.7 MB trace, bounded by input limits | `crates/runfoil-strace/src/builder.rs` | Fixed | Union-find folding. `nested_thread_clone_chain_folds_in_linear_time`, `nested_thread_chain_resolves_in_linear_steps` | None |
| RI-3 Reconstruction quadratic in children per parent | low (was medium): seconds at hundreds of thousands of processes | `crates/runfoil-runtime/src/engine.rs` | Fixed | Linear child lists; record order fixed in wave 2. `wide_fan_out_children_are_linear_and_unique` (150,000 children within 20 s) | None |
| RI-4 Executable-chain prefixes materialized per process | high (was medium): a 9.3 MB trace reached 3.3 GB resident memory | `crates/runfoil-runtime/src/state.rs`, `crates/runfoil-compare/src/normalize.rs` | Fixed | Global materialized-chain budget; roles interned in a trie; per-operation copies removed in V3-53. `materialized_chains_share_a_global_budget`, `roles_are_interned_per_distinct_chain_not_per_process`, `children_sharing_a_long_chain_share_one_role` | Per-operation role copies: V3-53 |
| RI-5 JSON loading amplifies memory; verify passed evidence violating its own per-argument limits | medium: about 17x amplification | `crates/runfoil-evidence/src/gate.rs`, `structure.rs`; `crates/runfoil-compare/src/codec.rs` | Partially fixed | Streaming version gate; argument ceilings checked before the typed parse; persisted limits enforced. `argument_values_must_respect_the_persisted_limits`, `argument_hard_caps_are_schema_violations_whatever_the_limits_say`, `hostile_documents_are_rejected_without_materializing_them` (evidence and compare, counting allocator), `deep_nesting_is_rejected_without_crashing` | The typed parse still costs about 10x for crafted documents within the hard caps (about 10 GB extrapolated, not run, at the 1 GiB read limit); non-argument arrays: V3-54 |
| RI-6 Readers block forever on a FIFO | low (was medium): needs a FIFO at a path the user names | `crates/runfoil-core/src/io.rs` | Fixed | `open_regular`: non-blocking open, type check on the opened handle. `special_files_are_refused_without_blocking`, `nonblocking_open_of_a_fifo_returns` | None |
| RI-7 Verify accepted a capture ID not derived from the source digest | medium: qualified event references became ambiguous | `crates/runfoil-evidence/src/structure.rs`, `crates/runfoil-compare/src/baseline.rs` | Partially fixed | Verify re-derives the capture ID; comparisons refuse collisions. `capture_id_is_bound_to_the_input_digest_limits_and_redaction_policy`, `diff_refuses_two_inputs_with_one_capture_id_and_different_events`, `baseline_compare_refuses_edited_events_under_a_consistent_source_identity` | Capture IDs are unkeyed by design; the `events_sha256` downgrade: V3-39 |
| RI-8 Token-shape redaction rescans each run | low: about 35x import slowdown | `crates/runfoil-core/src/redact.rs` | Fixed | `token_shape_scan_is_linear` | None |
| RI-9 Compare schema errors echo input values | info: values are sanitized and come from the user's own file | `crates/runfoil-compare/src/codec.rs` | Partially fixed | Schema violations no longer quote values. `schema_violations_do_not_echo_input_values`, `schema_errors_never_echo_input_values` | Gate errors for an unknown format, profile or algorithm still echo the sanitized, cut value; not documented |
| RI-M1 Import had no evidence budget | high: default limits produced evidence over the 1 GiB analysis limit, which every command then refused | `crates/runfoil-strace/src/budget.rs`, `builder.rs`; `crates/runfoil-evidence/src/bundle.rs`; `crates/runfoil-cli` | Fixed | `--max-evidence-bytes` budget, streaming bundle writer, oversize refused before anything is written. `max_evidence_bytes_stops_before_the_evidence_exceeds_it`, `max_evidence_bytes_refuses_a_resume_that_does_not_fit`, `oversized_evidence_is_refused_before_anything_is_written`, `max_evidence_bytes_stops_the_import_with_a_clear_warning` | Baseline sibling: V3-02; analysis peak memory not re-measured |
| RI-M2 Re-imports under other limits share a capture ID but number events differently | medium: silent mismatch of event references | `crates/runfoil-core/src/ids.rs`, `crates/runfoil-evidence/src/structure.rs`, `crates/runfoil-cli` | Fixed | Limits and redaction policy enter the capture-ID preimage (`runfoil-capture-id/1`); comparisons refuse collisions. `capture_id_is_bound_to_the_input_digest_limits_and_redaction_policy`, `capture_id_collisions_are_refused` | The producer version is not in the preimage; untested |

### 3.2 Initial review: file system and process lifecycle (FS)

| ID | Severity | Affected paths | Status | Fix and regression evidence | Residual |
| --- | --- | --- | --- | --- | --- |
| FS-1 A FIFO at an input path hangs verify and every analysis command | medium (was high): indefinite hang, but only at a path the user names | `crates/runfoil-core/src/io.rs` | Fixed | Every reader uses `open_regular` and `read_bounded`. `special_files_are_refused_without_blocking`, `nonblocking_open_of_a_fifo_returns` | `import strace` reads pipes on purpose and blocks on a FIFO without a writer (documented) |
| FS-2 Runfoil dying from an unhandled signal orphans the tracer and leaves a growing raw spool | medium: unsupervised tracing and raw trace on disk | `crates/runfoil-capture/src/group.rs`, `spool.rs` | Documented residual | `SIGQUIT` handled; Linux parent-death signal for the tracer; stale spools of dead Runfoil processes removed. `quit_signal_writes_partial_evidence_and_cleans_up`, `killed_runfoil_leaves_a_spool_that_the_next_capture_removes`, `stale_spools_of_dead_runfoil_processes_are_removed`, `tracer_dies_with_runfoil_on_linux` (Linux only; passed in CI on Linux on 2026-12-05) | `SIGKILL` on non-Linux systems still orphans the tracer; on Linux the live gate's `SIGKILL` case passed on GitHub-hosted runners (2026-12-05: the tracer died with Runfoil, no process was left, the next capture removed the stale spool); other fatal signals: V3-55 |
| FS-3 Racing `--force` writers: the committing writer exits 0 with a stale manifest | low: verification fails closed | `crates/runfoil-evidence/src/bundle.rs` | Documented residual | Commit re-checks its own manifest and the evidence digest. `commit_detects_evidence_replaced_by_a_racing_writer`, `commit_succeeds_when_a_racing_writer_wrote_identical_bytes`, `concurrent_replace_writers_never_yield_a_mixed_passing_bundle` | No lock (the 1.88 MSRV has no `File::lock`, and unsafe `flock` is not allowed); a narrow window remains |
| FS-4 Exclusive publication depends on hard links | low: every default write failed on exFAT and FAT | `crates/runfoil-core/src/io.rs` | Fixed | Exclusive-create copy fallback. `refuse_falls_back_when_hard_links_are_unsupported`, `fallback_concurrent_writers_single_winner`, `fallback_refuses_symlinks_at_the_destination`, `fallback_write_failure_removes_the_partial_destination` | The fallback is not atomic: an interruption can leave a prefix under the final name (documented) |
| FS-5 Destination lookup errors treated as absent; long temporary names | low: evidence lost after the program ran | `crates/runfoil-core/src/io.rs`, `crates/runfoil-cli/src/output.rs` | Fixed | Lookup errors reported before work; temporary names fit 255 bytes. `long_destination_names_are_written`, `overlong_destination_name_reports_name_too_long`, `output_lookup_errors_are_reported_early` | None |
| FS-6 Simultaneous `SIGTERM` recorded as tracer failure | low: wrong completion reason only | `crates/runfoil-capture/src/run.rs` | Fixed | Late interrupt recorded. `late_interrupt_is_recorded_as_interrupted`, `interrupt_together_with_tracer_termination_is_interrupted`, `sigterm_to_runfoil_and_tracer_is_interrupted` | None |
| FS-7 `check-export.py` crashes on type-confused or deep records | low: traceback instead of a verdict | `scripts/check-export.py` | Fixed | `malformed_records_are_invalid_never_a_traceback` | `finding_id` validation: V3-56 |
| FS-8 Security documents linked but missing | info: documentation only (merges retest:inputs new finding 4) | `SECURITY.md`, `docs/security/` | Fixed | THREAT_MODEL.md and this page written; `check_links.py --self-test`, the CI link check and the smoke-archive `links` step | None |
| FS-M1 Capture did not check the output directory before running the program | medium (verifier: low-medium): the program ran, then the evidence was lost | `crates/runfoil-cli/src/commands/capture.rs`, `output.rs` | Fixed | Destination checked before the tracer starts; remaining forms closed in V3-07. `unusable_destination_is_refused_before_the_tracer_runs`, `import_destination_is_checked_before_reading` | Trailing `/` and `/.` forms: V3-07 |
| FS-M2 `--force` bundles also failed without hard links | low | `crates/runfoil-evidence/src/bundle.rs`, `crates/runfoil-core/src/io.rs` | Fixed | Same fallback, with a no-hard-link test seam. `refuse_falls_back_when_hard_links_are_unsupported` and the evidence bundle tests; checked manually on an exFAT image | Non-atomic fallback, as FS-4 |
| FS-M3 `inspect --source` hangs on a FIFO | low | `crates/runfoil-cli/src/commands/inspect.rs` | Fixed | `inspect_source_refuses_a_fifo_without_blocking` | None |
| FS-M4 `Ctrl-Z` stopped only Runfoil; tracer and limits ran on unsupervised | low: recoverable after `SIGCONT` | `crates/runfoil-capture/src/group.rs`, `run.rs` | Fixed | Suspend pauses the tracer with Runfoil. `suspend_pauses_the_tracer_until_runfoil_is_continued`, `suspend_signal_sets_its_flag`; follow-ups in V3-08 | `SIGSTOP`, `SIGTTIN` and `SIGTTOU` cannot be intercepted (documented) |

### 3.3 Initial review: redaction and privacy (RP)

| ID | Severity | Affected paths | Status | Fix and regression evidence | Residual |
| --- | --- | --- | --- | --- | --- |
| RP-1 Orphan or mismatched resumed payload lines keep the payload | high: payload bytes stored verbatim | `crates/runfoil-strace/src/builder.rs`, `safe_redact.rs` | Fixed | Payload rule applied to every partial record of a payload call. `orphan_resume_of_a_read_keeps_no_payload`, `orphan_resumes_of_every_payload_family_keep_no_payload`, `mismatched_resume_of_a_payload_syscall_keeps_no_payload`, `orphan_resume_after_a_dropped_long_line_keeps_no_payload` | Orphan execve: V3-14; socket options: V3-65 |
| RP-2 Secret values with delimiters partly or wholly kept in option and assignment forms | high: common shapes leaked | `crates/runfoil-core/src/redact.rs` | Fixed | Whole-element assignment rule; free-text value ends. `whole_element_argv_secrets`, `free_text_values_with_delimiters`, `bytes_argv_elements`, proptest `redaction_is_idempotent` | Shell quoting: V3-59 |
| RP-3 Only the first header of a multi-line argument redacted | medium (was high): needs a multi-line header argument | `crates/runfoil-core/src/redact.rs` | Fixed | Per-line header rule. `every_header_line` | Continuation lines: V3-60 |
| RP-4 `--redact-home` skipped non-UTF-8 paths | low (was medium): opt-in feature, byte strings only | `crates/runfoil-core/src/redact.rs` | Fixed | Byte-level home rule. `home_paths_in_byte_strings`, `home_paths_optional` | Dot and empty components: V3-11 |
| RP-5 Leak checks could not see escaped Markdown output | low (was medium): the check, not Runfoil, missed values | `crates/runfoil-acceptance/src/scan.rs`, `scripts/check-export.py` | Fixed | `scan_finds_markdown_and_html_escaped_values`, `forbid_matches_escaped_and_hex_encoded_forms`, `no_output_contains_the_dummy_secret` | None |
| RP-6 Evidence and baselines written without JSON hardening | low (was medium): display spoofing only | `crates/runfoil-evidence`, `crates/runfoil-compare/src/codec.rs`, `crates/runfoil-core/src/json.rs` | Fixed | One hardened writer for every JSON document. `evidence_and_manifest_bytes_are_hardened`, `written_baselines_are_hardened_and_keep_their_digest` | None |
| RP-7 `inspect --source` accepted a raw file with appended bytes | low (was medium): misleading match statement | `crates/runfoil-cli/src/commands/inspect.rs` | Fixed | `inspect_source_refuses_appended_bytes_unless_the_import_was_truncated`, `probe_detects_remaining_bytes` | Forged truncation fields: V3-64, V4-19 |
| RP-8 Common credential options not redacted | low | `crates/runfoil-core/src/redact.rs` | Partially fixed | Program-specific options (mysql, sshpass, redis-cli, curl, wget and others), JSON-quoted keys, extended attribute values. `program_specific_credential_options`, `json_quoted_keys`, `xattr_values_are_payloads` | Generic short options and combined flags (documented); command strings: V3-12 |
| RP-9 Redaction ignored the truncated flag | low | `crates/runfoil-core/src/redact.rs`, `crates/runfoil-capture/src/run.rs` | Fixed | Tail rules for cut text; cut live arguments marked. `truncated_tails`, `truncated_argv_elements` | `@` in a cut URL password: V3-62 |
| RP-10 Import echoed the raw input path on stderr | info: the user's own path, stderr only | `crates/runfoil-cli/src/commands/import.rs` | Fixed | `import_messages_show_the_redacted_base_name`, `input_label_is_the_redacted_base_name` | None |
| RP-M1 `--redact-home` bypassed when the runtime joins relative components | medium: user names in every derived output | `crates/runfoil-runtime/src/engine.rs`, `crates/runfoil-report` (export) | Partially fixed | Every joined or resolved path redacted. `redact_home_applies_to_joined_paths`, `join_repro_export_reveals_no_home_user_name`, `check_export_forbid_finds_no_user_name` | The evidence and `inspect --event` keep relative components (documented); literal notes: V3-10; sockets: V3-61 |
| RP-M2 Unnamed iovec fields not treated as payloads | low: older strace output format | `crates/runfoil-core/src/redact.rs` | Fixed | `unnamed_iovec_payloads` | None |
| RP-M3 URL passwords with unencoded delimiters kept | low | `crates/runfoil-core/src/redact.rs` | Partially fixed | `url_passwords_with_unencoded_delimiters` | Quotes and digits: V3-63; digit-leading passwords documented |
| RP-M4 `check-export.py --forbid` missed hex-stored values | low | `scripts/check-export.py` | Fixed | `forbid_matches_escaped_and_hex_encoded_forms` (non-UTF-8 case) | None |
| RP-M5 Host names in trace content kept | info: privacy documentation gap | `docs/PRIVACY.md` | Documented residual | Documentation only | Host names in trace content stay |

### 3.4 Initial review: runtime reconstruction and conclusions (RC)

| ID | Severity | Affected paths | Status | Fix and regression evidence | Residual |
| --- | --- | --- | --- | --- | --- |
| RC-1 Root cause stated despite recorded competing evidence | medium: wrong correlated root cause | `crates/runfoil-analysis/src/diagnosis/cause.rs`, `failures.rs` | Fixed | Signal senders resolved; later failures downgrade the cause. `root_cause_not_stated_when_killed_by_a_traced_sender`, `delivery_record_sender_blocks_the_root_cause`, `later_unrelated_failure_downgrades_root_cause_and_is_an_alternative`, `kernel_fault_caps_root_cause_at_hypothesis` | Kill timing and group kills: V3-17, V3-19 |
| RC-2 Pre-exec actions attributed to the later image | medium | `crates/runfoil-analysis/src/diagnosis/ctx.rs`, `crates/runfoil-report` | Fixed | Image at event time. `actor_image_is_the_image_at_event_time`, `process_table_image_is_the_last_one_and_role_keeps_the_order` | None |
| RC-3 Exec from a non-leader thread lost | medium: wrong image, missed RF-B001 | `crates/runfoil-strace/src/builder.rs`, `line.rs`; `crates/runfoil-capture/src/run.rs` | Fixed | `thread_exec_superseded_pairs_with_leader_resume`, `thread_exec_when_the_leader_was_never_seen`, `superseded_line_edge_cases`, `thread_exec_trace_is_a_completed_capture` | Regressions V3-01, V3-03 and V3-67, all fixed |
| RC-4 A same-named path erases the missing-configuration finding | medium | `crates/runfoil-analysis/src/classify.rs`, `diagnosis/ctx.rs` | Partially fixed | Stems, directories and the program's own image are no longer fallbacks. `directories_stem_names_and_own_image_are_not_fallbacks`, `directory_named_after_the_config_stem_is_not_a_fallback`, `d002_related_name_is_a_possible_fallback_and_loader_probes_are_negative_controls` | An exact-name match anywhere still discards the finding; partly documented |
| RC-5 `EISCONN` reported as a connection failure | low (was medium) | `crates/runfoil-runtime/src/engine.rs`, `crates/runfoil-analysis/src/diagnosis/failures.rs` | Fixed | `eisconn_is_not_a_connection_failure`, `eisconn_resolves_pending_connect_as_completed` | Regression V3-16, fixed |
| RC-6 Paths with `..` collapsed lexically but labelled direct | medium: a sensitive read could be named as another file | `crates/runfoil-runtime/src/path.rs`, `crates/runfoil-analysis/src/diagnosis/text.rs` | Fixed | Such paths are marked derived and shown with the recorded argument. `dotdot_absolute_path_is_not_direct`, `dotdot_relative_join_keeps_literal`, `derived_paths_are_shown_with_the_recorded_argument` | Without `-y` the opened file is unknown (documented) |
| RC-7 `/proc/<pid>` normalization merges own and foreign entries | info (was low): documented normalization | `crates/runfoil-compare/src/paths.rs` | Refuted | None | Self-reference asymmetry: V3-68 |
| RC-8 Rename onto an existing file reported as a new file | info (was low) | `crates/runfoil-analysis/src/diagnosis/behavior.rs` | Fixed | `rename_onto_an_existing_file_is_not_a_new_file` | None |
| RC-9 Duplicate next steps and an ambiguous confidence header | info: wording | `crates/runfoil-analysis`, `crates/runfoil-report`, `crates/runfoil-cli` | Fixed | `next_steps_are_not_repeated`, `fixture_findings_have_no_repeated_next_steps`, `diagnosis_headers_separate_observation_and_root_cause_confidence` | None |
| RC-10 No unverified marker in JSON outputs of `--allow-unverified` | info (was low): marker is on stderr by design | `crates/runfoil-cli` | Refuted | None | Stderr-only marker (documented) |
| RC-11 PID reuse without an exit record merges two instances | low | `crates/runfoil-strace/src/builder.rs`, `crates/runfoil-analysis` | Fixed | `pid_reuse_events_before_late_clone_return_are_ambiguous`, `open_call_of_a_reused_task_is_marked_when_finalized`, `ambiguous_records_after_pid_reuse_are_cited_and_not_attributed` | Compare and next-step attribution: V3-23, V3-73 |
| RC-M1 Message-catalog lookups become the root cause | high: every failing GNU-style command under a non-C locale misdiagnosed | `crates/runfoil-analysis/src/classify.rs` | Fixed | `gettext_catalogs_are_optional_and_never_strong_candidates`, `optional_runtime_lookups` | None |
| RC-M2 Ubiquitous optional probes become correlated root causes | medium | `crates/runfoil-analysis/src/classify.rs` | Partially fixed | Seven-entry optional-probe list. `well_known_optional_probes_are_weak_candidates` | Probes outside the list still become correlated causes; not in LIMITATIONS.md |
| RC-M3 Address fallback blamed as the root cause | medium | `crates/runfoil-analysis/src/diagnosis/failures.rs` | Fixed | `address_fallback_is_a_successful_alternative` | Port-only matching: V3-69 |
| RC-M4 Credential read through an in-kernel copy reported as no read | medium: false negative on a sensitive read | `crates/runfoil-runtime/src/engine.rs`, `crates/runfoil-analysis/src/diagnosis/behavior.rs` | Fixed | `transfers_record_source_path_and_bytes`, `in_kernel_transfers_are_confirmed_reads_of_their_source`, `in_kernel_transfer_reads_its_source_even_to_an_unknown_descriptor` | Reflink clones: V3-70 |
| RC-M5 Ordinary non-zero exit labelled failed initialization | low | `crates/runfoil-analysis/src/diagnosis/lifecycle.rs` | Fixed | `d007_child_that_reads_its_input_did_work` | Device and proc inputs: V3-71 |
| RC-M6 `fexecve` gives an empty image | low | `crates/runfoil-runtime/src/engine.rs`, `crates/runfoil-analysis`, `crates/runfoil-report` | Fixed | `fexecve_resolves_image_from_descriptor`, `execveat_empty_path_is_labelled_with_the_resolved_image`, `empty_exec_path_is_labelled_with_the_resolved_image` | Exec through a descriptor path: V3-72 |

### 3.5 Adversarial re-verification (V3)

IDs follow the hunters in order, then the retest's new findings by group: V3-01 to V3-05
parse, V3-06 to V3-09 file system, V3-10 to V3-15 privacy, V3-16 to V3-27 claims, V3-28 to
V3-39 CLI, V3-40 to V3-52 supply chain, V3-53 to V3-73 retest (inputs, file system,
privacy, claims). Eleven raw reports were merged into other IDs, as named below; the retest
report that this page was missing is merged into FS-8.

| ID | Severity | Affected paths | Status | Fix and regression evidence | Residual |
| --- | --- | --- | --- | --- | --- |
| V3-01 A superseded line folds an ancestor into its descendant | medium: regression from RC-3; import exits 0 but every command refuses the evidence | `crates/runfoil-strace/src/builder.rs` | Fixed | Ancestry check before folding; cycles broken at finish. `superseded_line_never_folds_an_ancestor_into_its_descendant`, `late_clone_return_never_links_an_instance_under_its_descendant`, `link_cycles_are_broken_and_acyclic_links_kept` | None |
| V3-02 `baseline create` writes baselines over the 64 MiB read limit (also retest:inputs 1) | low (the retest report said medium): refused on read, no wrong result | `crates/runfoil-compare/src/baseline.rs` | Fixed | Serialized size counted before writing. `create_refuses_a_baseline_larger_than_the_read_limit` | None |
| V3-03 Folded instances count toward `max_processes` | low | `crates/runfoil-strace/src/builder.rs` | Fixed | `folded_instances_do_not_count_toward_max_processes` | None |
| V3-04 Oversize fingerprint document treated as evidence; documented `too_large` never emitted (also hunt-cli 4) | low (votes low and info): wrong error class | `crates/runfoil-cli/src/commands/fingerprint.rs`, `docs/CLI_REFERENCE.md` | Fixed | `too_large` with exit 2; unit tests in `fingerprint.rs`, `crates/runfoil-cli/tests/compare.rs` | A document whose `format` member is not first is still misreported; an oversize baseline is `unreadable_input` (documented) |
| V3-05 Limit-stop warning overstated the covered bytes | info (votes info and not a defect): wording | `crates/runfoil-cli/src/commands/import.rs` | Fixed (not re-checked by ID) | Wording corrected; unit test updated | Committed lab results still show the old wording |
| V3-06 Spool swapped for a FIFO hangs capture | medium (votes medium and low): signals and `--timeout` ignored | `crates/runfoil-capture/src/spool.rs`, `run.rs` | Fixed | Non-blocking regular-file open; import reads the original spool. `spool_swapped_for_a_fifo_does_not_hang`, `import_reads_the_original_spool_whatever_replaces_its_path` | Signals after supervision ends are deferred (documented) |
| V3-07 Destination precheck accepted trailing `/`, `/.` and non-UTF-8 names (also retest:fs 0, hunt-cli 0) | low | `crates/runfoil-cli/src/output.rs`, `crates/runfoil-evidence/src/bundle.rs` | Fixed | `destinations_must_end_in_a_utf8_file_name`, `import_refuses_paths_that_do_not_end_in_a_file_name`, `capture_refuses_paths_without_a_file_name_before_the_tracer_starts`; the bundle writer refuses them too | None |
| V3-08 Signal handling overrode inherited `SIG_IGN` and the orphaned-group rule (also retest:fs 1) | low | `crates/runfoil-capture/src/group.rs`, `run.rs` | Fixed | `signals_ignored_at_startup_stay_ignored`, `suspend_is_discarded_in_an_orphaned_process_group` | None; the tests also passed on Linux in CI (2026-12-05) |
| V3-09 `--force` output could replace an input of the same command | info (votes low and info): needs `--force` on the user's own file | `crates/runfoil-cli/src/output.rs` | Fixed | Device and inode compared with every input. `an_output_may_not_replace_an_input`, `force_never_replaces_an_input` | Message wording: V4-21 |
| V3-10 Literal path note reveals a home user name | medium: regression; user name despite `--redact-home` | `crates/runfoil-runtime/src/engine.rs`, `crates/runfoil-analysis/src/diagnosis/text.rs` | Partially fixed | A literal is kept only when it reveals no user name. `redact_home_drops_literal_of_relative_argument_with_unknown_base` | Alias paths: V4-01 |
| V3-11 `--redact-home` treated `.`, `..` and empty components as the user name (also retest:privacy-a 3, privacy-b 0) | medium: name kept and path falsified | `crates/runfoil-core/src/redact.rs` | Fixed | `home_paths_follow_lexical_components` | An upper-case variant of the home prefix is not matched (documented) |
| V3-12 Credential forms inside `sh -c` strings; JSON line break after the colon (also retest:privacy-b 4) | low | `crates/runfoil-core/src/redact.rs` | Partially fixed | `credential_options_inside_command_strings` | Nested scripts: V4-02; line break before the colon: V4-11 |
| V3-13 A `;` before a key switched to query mode | low | `crates/runfoil-core/src/redact.rs` | Partially fixed | `semicolon_before_key_is_not_a_query` | V4-04 |
| V3-14 Positional rules trusted an orphan execve resume | low | `crates/runfoil-core/src/redact.rs`, `crates/runfoil-strace/src/safe_redact.rs` | Partially fixed | `orphan_exec_fragments_get_the_argv_and_environment_rules` | Crafted fragments: V4-09 |
| V3-15 Single-dash credential options (keytool, openssl) | info (both verifiers: not a defect; implemented anyway) | `crates/runfoil-core/src/redact.rs` | Partially fixed | `keytool_and_openssl_credentials` | Attached form: V4-08 |
| V3-16 `EISCONN` counted as a connection to the address it names | medium (votes medium and low): regression from RC-5; erased a real failure | `crates/runfoil-analysis/src/diagnosis/ctx.rs` | Fixed | `an_eisconn_connect_is_no_connection_to_the_address_it_names` | Wording: V4-16 |
| V3-17 Kill before the child's first record, or to its group, not attributed | medium | `crates/runfoil-analysis/src/diagnosis/cause.rs`, `lifecycle.rs` | Fixed | `a_kill_right_after_the_clone_return_names_the_parent`, `a_group_kill_names_the_sender_for_every_member_of_the_group` | Unknown group membership: V4-14 |
| V3-18 `SI_KERNEL` deliveries called a fault (also retest:claims-a 1) | medium: false statement at confidence verified | `crates/runfoil-analysis/src/diagnosis/cause.rs`, `failures.rs` | Fixed | `si_kernel_is_worded_by_signal_and_never_called_a_fault_without_a_fault_signal` | None |
| V3-19 An earlier handled kill named as the sender | medium (votes medium and low) | `crates/runfoil-analysis/src/diagnosis/cause.rs` | Fixed | `an_earlier_handled_kill_is_not_the_sender_of_a_later_fatal_signal` | Fatal signal without a delivery record: V4-13 |
| V3-20 Parent probe made the cause although a child exited 1 first | medium (one vote, medium) | `crates/runfoil-analysis/src/diagnosis/failures.rs` | Fixed | `a_child_that_failed_before_the_parent_competes_with_the_parents_failure` | None |
| V3-21 `SO_ERROR` 0 after a poll timeout completed a connect | medium (one vote, medium): a timeout shown as a success | `crates/runfoil-runtime/src/engine.rs`, `state.rs` | Fixed | Readiness required. `so_error_zero_without_writable_readiness_leaves_connect_pending` | Untraced epoll registration leaves connects pending (conservative) |
| V3-22 Credential path opened under chroot not classified | low: regression from RC-6 | `crates/runfoil-analysis/src/diagnosis/behavior.rs`, `crates/runfoil-runtime/src/engine.rs` | Fixed | `a_sensitive_path_argument_opened_under_chroot_is_classified_by_the_argument`, `chrooted_open_keeps_argument_as_literal` | chroot not modeled: V4-15 |
| V3-23 Compare attributes ambiguous PID-reuse records to the older instance | low | `crates/runfoil-compare/src/normalize.rs` | Fixed (not re-checked by ID) | `ambiguous_pid_reuse_records_are_attributed_to_no_instance` | None |
| V3-24 Lexically resolved `..` path stated as fact in the title | low | `crates/runfoil-analysis/src/diagnosis/failures.rs` | Fixed (not re-checked by ID) | `a_path_whose_dotdot_was_resolved_lexically_is_named_as_recorded_and_capped` | None |
| V3-25 Analysis `EISCONN` tracker ignored descriptor reuse | low | `crates/runfoil-analysis/src/diagnosis/failures.rs`, `crates/runfoil-runtime` | Fixed | The analysis copy was removed. `eisconn_on_descriptor_reused_after_exec_and_accept_does_not_resolve` | None |
| V3-26 Stale pidfd mapping names the wrong victim | low | `crates/runfoil-analysis/src/diagnosis/cause.rs`, `crates/runfoil-runtime/src/engine.rs` | Fixed | Runtime tracks the PID behind each pidfd. `pidfd_send_signal_target_follows_descriptor_lifetime`, `a_pidfd_signal_names_the_process_behind_the_descriptor_at_that_event` | None |
| V3-27 `run-lab.sh` traceback on a missing `--work` | info: research tool | `research/lab/run_lab.py` | Fixed | `ResearchTest` (Python) | None |
| V3-28 Tracer message after a partial program line forwarded unredacted | low | `crates/runfoil-capture/src/stderr.rs` | Fixed (not re-checked by ID) | `tracer_message_after_a_partial_program_line_is_not_forwarded` | The program's own `strace: ` text after a partial line is withheld (documented) |
| V3-29 Missing output directory found only after the work | low | `crates/runfoil-cli/src/output.rs` | Fixed (not re-checked by ID) | `every_output_checks_its_directory_before_the_work` | None |
| V3-30 Fingerprint documents with an invalid capture ID accepted | low | `crates/runfoil-compare`, `crates/runfoil-cli/src/commands/fingerprint.rs` | Fixed (not re-checked by ID) | `schema_violation` without quoting the value; compare parser tests | None |
| V3-31 Comparison mismatch documented as `incompatible` | info: documentation | `docs/CLI_REFERENCE.md` | Fixed (not re-checked by ID) | Documentation corrected | None |
| V3-32 Inspection JSON verification field misdocumented | info: documentation | `docs/CLI_REFERENCE.md` | Fixed (not re-checked by ID) | Documentation corrected | None |
| V3-33 `SOURCE_DATE_EPOCH` with leading zeros rejected | info | `crates/runfoil-cli/src/clock.rs` | Fixed (not re-checked by ID) | `source_date_epoch_accepts_leading_zeros` | None |
| V3-34 Input-limits heading listed limits without options | info: documentation | `docs/LIMITATIONS.md` | Fixed (not re-checked by ID) | The heading names the four options | None |
| V3-35 Exit code 4 description omitted tracer failure | info | `crates/runfoil-cli/src/cli.rs`, `docs/engineering/CONTRACTS.md` | Fixed (not re-checked by ID) | Help and documentation corrected; help and docs tests | None |
| V3-36 "No escape sequences" claim false for forwarded program stderr | info: documentation | `docs/CLI_REFERENCE.md` | Fixed (not re-checked by ID) | Documentation corrected | None |
| V3-37 Load errors did not name the failing input or manifest | info | `crates/runfoil-cli/src/error.rs`, `load.rs` | Fixed (not re-checked by ID) | `load_errors_name_the_failing_input_and_manifest` | None |
| V3-38 Capture runs off Linux although documented as Linux only | info: documentation | `docs/CLI_REFERENCE.md` | Fixed (not re-checked by ID) | Documentation says supported only on Linux; `doctor` reports it unavailable | None |
| V3-39 Baseline `sources[]` and `events_sha256` outside the content digest (also retest:inputs 2) | low: needs write access to the baseline | `crates/runfoil-compare/src/baseline.rs`, `docs/BASELINES.md` | Partially fixed (not re-checked by ID) | `baseline inspect` prints that sources are not covered by the content digest; documented | Stripping `events_sha256` weakens the collision check; a format change is needed to cover it |
| V3-40 Package receipt named a Git tree but packed the working tree | medium | `packaging/runfoil_archive.py`, `scripts/package.sh` | Fixed | `verify_source_tree` compares every packed member with the recorded tree | Without `--source-id` no Git identity is recorded (documented in the script) |
| V3-41 Any `LICENSE*` file made the archive redistributable | low | `packaging/archive-allowlist.txt`, `packaging/runfoil_archive.py`, CI workflow | Fixed | Only recognised license files with a declared license count | None |
| V3-42 Rust standard library missing from notices and SBOMs | low | `packaging/runfoil_archive.py`, `packaging/sbom_check.py` | Fixed (not re-checked by ID) | Section 5 | Notice gaps block a licensed build |
| V3-43 CI source scan failed (32 findings in new test data) | low: regression | `packaging/secret-scan-allowlist.txt`, CI workflow | Fixed (not re-checked by ID) | Reasoned allowlist entries; `SourceScanTest` (Python) | Regression: V4-18 |
| V3-44 Live gate never ran while the release-candidate job was red | low | CI workflow | Fixed (not re-checked by ID) | `WorkflowTest` (Python) | None |
| V3-45 Lab and bench results recorded the absolute binary path | low: private path disclosure | `research/lab/run_lab.py`, `research/bench/run_bench.py` | Fixed (not re-checked by ID) | Results scanned before writing; `ResearchTest` (Python) | None |
| V3-46 `package.sh --target` packed the host build | low | `packaging/runfoil_archive.py` | Fixed (not re-checked by ID) | `TargetTest` (Python) | None |
| V3-47 Relative `--target-dir` checked another directory | low | `scripts/build-release.sh` | Fixed (not re-checked by ID) | `BuildReleaseTest` (Python) | None |
| V3-48 Host-path checks refused clean binaries for short paths | low | `scripts/build-release.sh`, `packaging/runfoil_archive.py` | Fixed (not re-checked by ID) | `ForbidPathTest` (Python) | None |
| V3-49 `check-export.py` kept every record in memory | low | `scripts/check-export.py` | Fixed | Streaming bulk writer; resident memory from about 819 MB to about 34 MB on a 110 MB export; `CheckExportTest` (Python) | None |
| V3-50 `live-gate.sh` killed any same-user `sleep 60` | info | `scripts/live-gate.sh` | Fixed | Run-unique sleep argument and ownership check; `LiveGateSleepersTest` (Python) | Spool-path tracers: V4-22 |
| V3-51 Archive tools printed tracebacks on malformed input | info | `packaging/runfoil_archive.py` | Fixed (not re-checked by ID) | `MalformedInputTest` (Python) | None |
| V3-52 Binary under test not built with `build-release.sh` | info | Review environment | Refuted (not re-checked by ID) | None | None |
| V3-53 Compare cloned a chain-length role per operation | high: multiplied fingerprint and baseline memory (RI-4 residual) | `crates/runfoil-compare/src/normalize.rs`, `behavior.rs` | Fixed | Shared role type. `long_roles_are_shared_not_copied_per_operation` | Each reported change still carries its own actor string |
| V3-54 Non-argument arrays unbounded and unchecked | low | `crates/runfoil-evidence/src/structure.rs`, `gate.rs` | Fixed | `non_argument_lists_have_hard_ceilings`, `event_notes_are_known_codes_sorted_and_unique` | Typed-parse cost: RI-5 |
| V3-55 Other default-fatal signals orphaned the tracer like `SIGKILL` | info | `crates/runfoil-capture/src/group.rs` | Fixed | `other_terminating_signals_interrupt_gracefully`, `terminating_signals_are_interrupt_signals` | Signals that cannot be handled: FS-2 |
| V3-56 `check-export.py` accepted malformed or duplicate `finding_id` | low | `scripts/check-export.py` | Fixed | `CheckExportTest` (Python) | Not cross-checked against the exported events |
| V3-57 Acceptance runner hangs on a FIFO fixture | info | `crates/runfoil-acceptance/src/main.rs`, `harness.rs` | Fixed | `a_fifo_in_the_fixtures_directory_is_refused_not_read` | None |
| V3-58 Tracee output interleaved into a payload line stored unredacted | low | `crates/runfoil-strace/src/safe_redact.rs` | Fixed | `tracee_output_interleaved_into_a_payload_record_is_redacted` | None |
| V3-59 Free-text values ignored shell quoting | low | `crates/runfoil-core/src/redact.rs` | Partially fixed | `free_text_values_follow_shell_quoting` | V4-07 |
| V3-60 Header continuation lines kept their token | low | `crates/runfoil-core/src/redact.rs` | Fixed | `header_value_continuation_lines` | None |
| V3-61 Relative Unix socket paths kept user names | low | `crates/runfoil-runtime/src/engine.rs`, `crates/runfoil-report/src/export.rs` | Partially fixed | `relative_unix_socket_paths_join_the_cwd_and_are_redacted`, `relative_unix_socket_paths_are_exported_without_the_user_name` | Other socket calls and annotations: V4-05 |
| V3-62 Cut URL password containing `@` kept its tail | low | `crates/runfoil-core/src/redact.rs` | Fixed | `truncated_url_password_with_at` | None |
| V3-63 URL passwords with quotes or leading digits kept | low | `crates/runfoil-core/src/redact.rs` | Partially fixed | `url_passwords_with_quotes_digits_and_at` | Digit-leading passwords documented; quote-leading: V4-03 |
| V3-64 Verify accepted contradictory truncation fields | info | `crates/runfoil-evidence/src/structure.rs`, `crates/runfoil-cli/src/commands/inspect.rs` | Fixed | `truncation_stop_reason_and_completeness_must_agree` | Stop reason against limits: V4-19 |
| V3-65 Socket option strings not treated as payload | info | `crates/runfoil-strace/src/safe_redact.rs` | Partially fixed | `socket_option_values_printed_as_text_are_payload` | Orphan resumes: V4-06 |
| V3-66 Root cause attributed across an exec boundary | medium | `crates/runfoil-analysis/src/diagnosis/failures.rs`, `ctx.rs` | Fixed | `a_failure_before_an_exec_is_no_correlated_cause_of_the_new_programs_exit` | None |
| V3-67 A superseded line folds a forked child into the leader | low | `crates/runfoil-strace/src/builder.rs` | Fixed | `superseded_line_does_not_fold_a_forked_child_into_the_leader` | Identity rule 7 limit documented |
| V3-68 `/proc/self` and `/proc/<own pid>` normalized differently | info | `crates/runfoil-compare/src/paths.rs` | Documented residual (not re-checked by ID) | BASELINES.md section 2 | As documented |
| V3-69 Address fallback matched by port only | medium: a genuine failure suppressed | `crates/runfoil-analysis/src/diagnosis/failures.rs`, `ctx.rs` | Fixed | `another_host_on_the_same_port_is_only_a_possible_fallback` | Wording: V4-16 |
| V3-70 Reflink clone of a credential reported as no read | low | `crates/runfoil-runtime/src/engine.rs`, `crates/runfoil-analysis/src/classify.rs`, `behavior.rs` | Fixed | `reflink_clone_ioctls_are_transfers_from_the_source`, `a_reflink_clone_of_a_sensitive_file_is_a_read_of_unknown_size` | Write side: V4-12 |
| V3-71 Reads under `/dev` and `/proc` not counted as work | low | `crates/runfoil-analysis/src/diagnosis/lifecycle.rs`, `classify.rs` | Fixed | `reading_input_under_dev_or_another_processes_proc_entries_is_work` | A zero-byte read is not work |
| V3-72 Exec through a descriptor path not resolved | low: RF-B001 missed | `crates/runfoil-runtime/src/engine.rs` | Fixed | `exec_through_proc_self_fd_names_the_descriptor_file` | Unknown descriptors keep the recorded text |
| V3-73 RF-B002 next step names one instance for an ambiguous record | info | `crates/runfoil-analysis/src/diagnosis/behavior.rs` | Fixed | `next_steps_for_an_ambiguous_record_name_both_instances` | RF-B005 and RF-B006 titles |

### 3.6 Final re-check (V4)

IDs follow the re-check groups: privacy (V4-01 to V4-11), claims (V4-12 to V4-17), robustness
(V4-18 to V4-22) and the scope critic (V4-23 to V4-27). Two critic reports were merged:
the stray-spaces report into V4-21 and the spool-directory report into V4-23. V4-17 was a
side note in the verifier's reproduction of V4-12. The wave 4 items are listed in 3.6.1.

| ID | Severity | Affected paths | Status | Fix and regression evidence | Residual |
| --- | --- | --- | --- | --- | --- |
| V4-01 Literal path note reveals a user name for alias paths (`/proc/self/cwd`, `/proc/PID/cwd`) and for relative arguments under a known non-home working directory | low: needs `--redact-home` and an alias path | `crates/runfoil-runtime/src/engine.rs` (`literal_ok`), `crates/runfoil-analysis/src/diagnosis/text.rs` (`literal_note`) | Open | None | The whole item |
| V4-02 Credential options in shell scripts nested inside a quoted word, command substitution or `shell=True` strings | low | `crates/runfoil-core/src/redact.rs` (`redact_command_words`) | Open | None | The whole item |
| V4-03 URL password that begins with a quote, or is shell-quoted inside `sh -c`, kept whole | low | `crates/runfoil-core/src/redact.rs` (`redact_url_userinfo`) | Open | None | The whole item |
| V4-04 Query mode after an earlier `?` or after a shell `&` or `&&` cuts free-text values short | low | `crates/runfoil-core/src/redact.rs` | Open | None | The whole item |
| V4-05 Export keeps relative Unix socket names for accept peers, `getsockname` and `getpeername`, `-yy` annotations and non-UTF-8 paths | low | `crates/runfoil-runtime/src/engine.rs`, `crates/runfoil-report` (export) | Open | None | The whole item |
| V4-06 Orphan `getsockopt` and `setsockopt` resumes keep the option string | low | `crates/runfoil-strace/src/safe_redact.rs` | Open | None | The whole item |
| V4-07 Nested secret assignment after `;` or `&` in an argument, and backslash-newline in an unquoted value | low | `crates/runfoil-core/src/redact.rs` | Open | None | The whole item |
| V4-08 openssl attached `-passin=` form not redacted | info | `crates/runfoil-core/src/redact.rs` | Open | None | The whole item |
| V4-09 Crafted exec fragments whose arguments are not top-level arrays keep secrets | info: crafted input only | `crates/runfoil-strace/src/safe_redact.rs`, `builder.rs` | Open | None | The whole item |
| V4-10 `--redact-home` erases shell operators and chained words that follow a user name | low: over-redaction falsifies the command text | `crates/runfoil-core/src/redact.rs` (`redact_home_bytes`) | Open | None | The whole item |
| V4-11 A line break between a JSON key and its colon defeats the JSON rule | info | `crates/runfoil-core/src/redact.rs` | Open | None | The whole item |
| V4-13 A handled earlier delivery cited as the fatal one when the fatal signal has no delivery record | low | `crates/runfoil-analysis/src/diagnosis/cause.rs` | Open | None | The whole item |
| V4-14 A group kill to a group with unknown membership still yields RF-D007 | low | `crates/runfoil-analysis/src/diagnosis/lifecycle.rs`, `cause.rs` | Open | None | The whole item |
| V4-15 chroot not modeled: without `-y` a jailed open is reported as the host path, and relative arguments get no RF-B002 | low | `crates/runfoil-runtime` (path resolution), `crates/runfoil-analysis/src/diagnosis/behavior.rs` | Open | Absolute sensitive arguments are classified since V3-22 | The rest of the item |
| V4-16 Fallback wording contradicts itself ("succeeded" and "failed with EISCONN"; "this host" for a remote host) | info: wording | `crates/runfoil-analysis/src/diagnosis/failures.rs` | Open | None | The whole item |
| V4-18 Two documentation lines tripped the secret scanner, failing the CI source scan and every `package.sh` run | high (verified): blocked CI and packaging | `docs/OUTPUTS.md`, `docs/PRIVACY.md`, `packaging/secret-scan-allowlist.txt` | Fixed | Reasoned allowlist entries; the tracked-file scan now reports 409 files, 0 findings, 282 allowlisted; `SourceScanTest` (Python) | None |
| V4-20 Process task-list invariants not enforced by verify | info | `crates/runfoil-evidence/src/structure.rs`, `gate.rs` | Open | None | The whole item |
| V4-22 `live-gate.sh` killed spool-path tracers without an ownership check | info | `scripts/live-gate.sh` | Fixed | `spool_tracers` requires `[ -O /proc/PID ]`; the header documents the second kill path | None; `live-gate.sh` ran on Linux in CI (2026-12-05, 27 of 27 checks) |
| V4-24 Set-ID or file-capability programs: capture neither detects nor documents that tracing suppresses elevation, and the diagnosis presents the resulting `EACCES` as the root cause | low | `crates/runfoil-capture/src/run.rs`, `tracer.rs`; RF-D003 text; `docs/CAPTURE.md` | Open | None | The whole item |
| V4-25 JSONL export emits integers beyond the documented `long` range and beyond 2^53 (`duration_us` up to the u64 maximum) | low: silent corruption in consumers | `crates/runfoil-strace/src/line.rs`, `crates/runfoil-report/src/export.rs`, `docs/INTEGRATIONS.md` | Open | None | The whole item |
| V4-26 One export record can exceed `check-export.py`'s 16 MiB line limit and the documented 1 MiB Splunk truncation when `--max-line-bytes` is raised (about 13x amplification) | low | `crates/runfoil-report/src/export.rs`, `crates/runfoil-cli/src/cli.rs`, `scripts/check-export.py` | Open | None | The whole item |
| V4-27 Spool parent not checked for world-writable without the sticky bit | info | `crates/runfoil-capture/src/spool.rs` | Open | None | The whole item |

#### 3.6.1 Fix wave 4

All five items were reproduced on the re-check binary first, fixed with regression tests
that fail on the earlier code, and pass in the final workspace run (gate records in
[VERIFICATION.md](../engineering/VERIFICATION.md)).

* **V4-12** (medium, verified by an independent skeptic) A reflink clone into a
  configuration file was reported as "not a modification" (RF-B003 info) while the graph
  recorded a write. **Fixed:** a completed `FICLONE`, `FICLONERANGE`, `BTRFS_IOC_CLONE` or
  `BTRFS_IOC_CLONE_RANGE` into a configuration path is a confirmed modification "of unknown
  size" at confidence at most `derived` (RF-B003 rule version 2). Affected:
  `crates/runfoil-analysis/src/classify.rs`, `diagnosis/behavior.rs`, `rules.rs`. Test:
  `a_reflink_clone_into_configuration_is_a_modification_of_unknown_size`
  (`crates/runfoil-analysis/tests/claims.rs`). Residual: the graph draws no separate
  truncation edge for a non-creating `O_TRUNC` open.
* **V4-17** (not rated) An open with `O_TRUNC` alone was not counted as a truncation.
  **Fixed:** a completed non-creating `O_TRUNC` open is an "O_TRUNC truncation" (`derived`);
  a creating `O_TRUNC` open counts only when the trace shows the file existing before,
  otherwise it is an info "created or truncated (unknown which)" finding. Tests:
  `an_o_trunc_open_alone_truncates_the_configuration_file`,
  `a_creating_o_trunc_open_of_a_file_not_shown_existing_is_created_or_truncated`,
  `a_recorded_write_keeps_its_confidence_next_to_a_truncating_open`. Residual: the trace does
  not record the file type, and `O_TRUNC` has no effect on a FIFO or device
  ([LIMITATIONS.md](../LIMITATIONS.md), runtime reconstruction).
* **V4-19** (low) `verify` accepted a `limit_*` stop reason contradicted by the document's
  own limits and accounting. **Fixed:** `limit_max_events` requires `events_total` equal to
  `limits.max_events` with a dropped line and event, `limit_max_input_bytes` requires
  `bytes_read` equal to `limits.max_input_bytes`, `limit_max_evidence_bytes` requires a
  dropped line; otherwise `inconsistent_metadata`. Affected:
  `crates/runfoil-evidence/src/structure.rs`. Test:
  `truncation_stop_reason_and_completeness_must_agree` (`crates/runfoil-evidence/tests/verify.rs`);
  147 fixture and lab imports with default and small limits and 105 budget-limited imports
  still verify. Residual: these are consistency checks, not authentication (the manifest is
  unkeyed); `input_bytes` is not compared because a growing input legitimately ends below
  `bytes_read`.
* **V4-21** (info) The refusal message for replacing an input contained 22 stray spaces.
  **Fixed** in `crates/runfoil-cli/src/output.rs`; the unit test
  `an_output_may_not_replace_an_input` checks the exact text.
* **V4-23** (low) Output and spool modes depended on the umask; under a umask removing
  owner bits, import reported a phantom `concurrent_writer` while leaving a valid bundle,
  and a spool directory was left behind unswept. **Fixed:** files are set to `0600` and the
  spool directory to `0700` whatever the umask; a writer that cannot read back its own
  bundle removes its manifest and fails with `write_failed`. Affected:
  `crates/runfoil-core/src/io.rs`, `crates/runfoil-evidence/src/bundle.rs`,
  `crates/runfoil-capture/src/spool.rs`. Tests: `io::tests::modes_do_not_depend_on_the_umask`,
  `bundle::tests::bundles_commit_whatever_the_umask`,
  `unreadable_own_evidence_is_reported_as_such_and_not_committed`,
  `spool::tests::spool_modes_do_not_depend_on_the_umask`. Residual: on file systems without
  Unix permissions the mode comes from the mount options.

## 4. Residual risks

Partially fixed items and documented residuals, grouped. Open items are in section 3.6 and
are not repeated here.

### Resource use

* Crafted annotation shapes import at about 2.8 MB/s (RI-1); the typed parse of a document
  within every hard cap can cost about 10x its size (RI-5); analysis memory grows with the
  evidence and was not re-measured after the evidence budget (RI-M1); each reported
  comparison change carries its own actor string (V3-53). See
  [THREAT_MODEL.md](THREAT_MODEL.md), section 6, "Resource use within limits", and
  [LIMITATIONS.md](../LIMITATIONS.md), section 6, "Size limits on input documents".
* That THREAT_MODEL.md bullet defers RI-3 and RI-8 to this page: both are fixed and
  linear (section 3.1).

### Integrity and identity

* Capture IDs and manifests are unkeyed, and the producer version is not in the
  capture-ID preimage (RI-7, RI-M2): [THREAT_MODEL.md](THREAT_MODEL.md), section 6,
  "Capture IDs are unkeyed"; [LIMITATIONS.md](../LIMITATIONS.md), section 3.
* Baseline source records, including `events_sha256`, are outside the content digest
  (V3-39): [THREAT_MODEL.md](THREAT_MODEL.md), section 6, "Baseline source records are not
  integrity-protected"; [BASELINES.md](../BASELINES.md), sections 5.3 and 5.4.
* Racing replace writers have a narrow window and no lock (FS-3), and exclusive creation
  without hard links is not atomic (FS-4, FS-M2): [INTEGRITY.md](../INTEGRITY.md),
  section 4.
* Compare gate errors echo sanitized values (RI-9). Not documented.

### Redaction and privacy

* Command strings use a simplified shell grammar; generic short options, combined flags
  and options of unlisted programs stay (RP-8, V3-12, V3-13, V3-59). URL passwords that
  start with digits followed by a path character stay (RP-M3, V3-63):
  [PRIVACY.md](../PRIVACY.md), section 6, "Command strings and URL shapes" and
  "Unrecognized shapes and positions".
* Orphan exec and socket-option fragments and single-dash credential options of unlisted
  forms (V3-14, V3-65, V3-15): [PRIVACY.md](../PRIVACY.md), section 6, "Unrecognized shapes
  and positions".
* `--redact-home` leaves user names recorded only as relative components in the evidence
  and in `inspect --event`, and keeps paths relative to an unknown working directory as
  recorded (RP-M1, V3-10, V3-61): [PRIVACY.md](../PRIVACY.md), section 6, "Paths and names
  are personal data"; [LIMITATIONS.md](../LIMITATIONS.md), section 4, "`--redact-home` and
  relative components"; [THREAT_MODEL.md](THREAT_MODEL.md), section 6, "Redaction misses".
* Host names and other identifiers in trace content stay (RP-M5):
  [PRIVACY.md](../PRIVACY.md), section 6, "Host names and other identifiers in trace
  content"; [LIMITATIONS.md](../LIMITATIONS.md), section 4, "Host names in trace content".
* A program's own `strace: ` text after a partial line is withheld from its stderr (V3-28):
  [LIMITATIONS.md](../LIMITATIONS.md), section 9, "Shared standard error".

### Conclusions

* Fallback detection matches by name, so an exact-name match anywhere discards a
  missing-file finding (RC-4): [LIMITATIONS.md](../LIMITATIONS.md), section 7 (partly
  documented).
* Probes outside the seven-entry optional list can still become correlated root causes
  (RC-M2). The list is described in [DETECTION_ENGINE.md](../DETECTION_ENGINE.md); the
  residual is not in LIMITATIONS.md.
* Paths are resolved lexically and symbolic links are never followed (RC-6):
  [THREAT_MODEL.md](THREAT_MODEL.md), section 6, "Lexical paths";
  [LIMITATIONS.md](../LIMITATIONS.md), section 6, "Lexical path resolution".
* Thread exec, PID reuse around a late clone return, pending connects and in-kernel
  transfers have documented limits (V3-21, V3-67, V3-70, V3-72):
  [LIMITATIONS.md](../LIMITATIONS.md), sections 5 and 6, under those titles. Group-kill
  attribution: section 7.
* `/proc/self` normalization (V3-68): [BASELINES.md](../BASELINES.md), section 2.
* The unverified marker of `--allow-unverified` is on stderr only (RC-10):
  [CLI_REFERENCE.md](../CLI_REFERENCE.md).

### Live capture and process lifecycle

* Runfoil killed by a signal it cannot or does not handle orphans the tracer on non-Linux
  systems and leaves the raw spool until the next capture (FS-2):
  [THREAT_MODEL.md](THREAT_MODEL.md), section 6, under that title;
  [LIMITATIONS.md](../LIMITATIONS.md), section 9, under that title;
  [CAPTURE.md](../CAPTURE.md), "Limitations".
* `SIGSTOP`, `SIGTTIN` and `SIGTTOU` cannot be intercepted (FS-M4):
  [THREAT_MODEL.md](THREAT_MODEL.md), section 6, "Stopping Runfoil without `Ctrl-Z`";
  [LIMITATIONS.md](../LIMITATIONS.md), section 9, "Suspend".
* `import strace` blocks on a FIFO without a writer (FS-1): [THREAT_MODEL.md](THREAT_MODEL.md),
  section 6, "Blocking import input".
* Signals after supervision ends are deferred (V3-06): [CAPTURE.md](../CAPTURE.md),
  "Signal handling".
* Escapes from cleanup and the process-group race: [THREAT_MODEL.md](THREAT_MODEL.md),
  section 6, "Escapes from capture cleanup"; [LIMITATIONS.md](../LIMITATIONS.md),
  section 9, "Escapes from cleanup" and "Process-group race".
* Live capture has run only on GitHub-hosted `ubuntu-24.04` x86_64 runners with strace 6.8
  (the live gate, 2026-12-05): [THREAT_MODEL.md](THREAT_MODEL.md), section 6,
  "Unvalidated environments"; [LIMITATIONS.md](../LIMITATIONS.md), section 1 and section 9,
  "Supported only on Linux".

### Packaging

* Standard library notice gaps block a licensed build (V3-42), and a package built without
  `--source-id` records no Git identity (V3-40):
  [SUPPLY_CHAIN.md](../engineering/SUPPLY_CHAIN.md).

## 5. Dependency and supply-chain review

Details: [SUPPLY_CHAIN.md](../engineering/SUPPLY_CHAIN.md).

* **Advisories.** `cargo audit --deny warnings` (cargo-audit 0.23.0): exit 0, 1597
  advisories loaded, 142 crate dependencies scanned, no vulnerabilities and no warnings.
  Advisory database commit `8dd68b7c17215d78c6e099d5b13e1443128276df`
  (2026-12-04T14:35:07+01:00), fetched 2026-12-04. `Cargo.lock` SHA-256 prefix
  `57752efc55f91f24`.
* **Policy.** `cargo deny --locked check` (cargo-deny 0.22.3): exit 0, "advisories ok,
  bans ok, licenses ok, sources ok", with 5 duplicate-version warnings (getrandom, r-efi,
  syn, windows-link, windows-sys).
* **Licensing.** The maintainer chose MIT OR Apache-2.0 on 2026-12-05: `LICENSE-MIT`,
  `LICENSE-APACHE`, `license = "MIT OR Apache-2.0"` in `[workspace.package]` and every
  crate manifest. The MIT copyright line names the generic holder "The Runfoil Authors";
  no person or organization was invented. Eleven linked components ship no license text,
  so the texts are supplied in `packaging/third-party-licenses/` with their provenance
  (README there): jsonschema-regex 0.64.1 and jsonschema-value 0.64.1 (the `LICENSE` of
  jsonschema 0.64.1, same repository and release), uuid-simd 0.8.0 and vsimd 0.8.0 (the
  repository `LICENSE` at the commit their `.cargo_vcs_info.json` names), the standard
  library dependencies addr2line 0.27.1, adler2 2.0.1, memchr 2.8.3, miniz_oxide 0.9.1 and
  object 0.39.1 (their crate license files; the two downloaded `.crate` files match the
  checksums in the toolchain's `library/Cargo.lock`), and for `*-linux-musl` musl 1.2.5
  `COPYRIGHT` and LLVM libunwind `LICENSE.TXT`. A licensed `scripts/package.sh` build
  refuses while any linked component lacks a text.
* **Rust standard library notices (V3-42).** The third-party notice file has a second part
  listing 20 standard library and toolchain components found from the target's sysroot
  rlibs, with notices taken from the toolchain's library copyright page and license texts.
  A new `runfoil_archive.py std-components` subcommand feeds `sbom_check.py --rust-std`,
  and each per-target SBOM carries the components as `rust-toolchain` entries. Gaps: the
  copyright page of rustc 1.99.1 has no notices for addr2line, adler2, memchr 2.8.3,
  miniz_oxide or object, and the toolchain ships no musl libc or libunwind text. These texts
  are now supplied under `packaging/third-party-licenses/` (see Licensing above), and the
  notice file names every supplied component in its header. `sbom.sh --target all` omits
  the standard library and prints a note.
* **Unsafe code** ([ARCHITECTURE.md](../ARCHITECTURE.md)). None outside the private `group`
  module of `runfoil-capture`: one `kill(2)` wrapper, two `sigaction(2)` uses (detecting
  signals ignored at startup; restoring the default `SIGTSTP` action around one
  `raise(3)`), and on Linux the `pre_exec` hook that sets `prctl(PR_SET_PDEATHSIG,
  SIGKILL)`. Every other library and binary crate root has `#![forbid(unsafe_code)]`. The
  only other `unsafe` is in test-only counting allocators (`crates/*/tests/alloc.rs`),
  which no shipped binary contains.
* **SBOM.** `scripts/sbom.sh` (cargo-cyclonedx 0.5.10, CycloneDX 1.5) ran on the licensed
  code tree `afbb92bc` (2026-12-05; `Cargo.lock` SHA-256 `57752efc…`, unchanged) for the
  host target and for `x86_64-unknown-linux-musl`. Both validations passed: purls present, crates.io licenses
  present, components equal to the `cargo metadata` dependency closure, no host path. A
  second host run was byte-identical. The SBOMs are written outside the repository; their
  digests are below. `x86_64-unknown-linux-gnu` could not be generated on this host because
  its standard library is not installed (`rustup target add` needs the network); the CI
  `sbom` job generates it.

  | SBOM | Target | Components | Dependency entries | SHA-256 |
  | --- | --- | --- | ---: | --- |
  | `runfoil.cdx.json` | aarch64-apple-darwin | 66: 38 crates.io, 8 workspace, 20 Rust toolchain | 47 | `3f46db88d3271416d97b26cb002e29d1ea9205d1f6368bb1f032157756a96f26` |
  | `runfoil-acceptance.cdx.json` | aarch64-apple-darwin | 94: 74 crates.io, 20 Rust toolchain | 75 | `5ff692a576369383c170057753aa66a107e9b0e5bd2a47d2ce73d818e9f1be3f` |
  | `runfoil.cdx.json` | x86_64-unknown-linux-musl | 68: 38 crates.io, 8 workspace, 22 Rust toolchain | 47 | `a41a0a978be57d156cf19f9610b99c82f5eb560ed11e4454c8a28c0d6f64080c` |
  | `runfoil-acceptance.cdx.json` | x86_64-unknown-linux-musl | 97: 75 crates.io, 22 Rust toolchain | 76 | `2928d662aec5e0d56d125856d830ef8207315cf858b71dd1eae7cc796cfb66e0` |

  The digests differ from the 2026-12-04 run (tree `40ad6552`) because the workspace
  components and the described package now carry the license expression
  `MIT OR Apache-2.0`; the component and dependency counts are unchanged, and no workspace
  component is without a license. The crates.io license expressions are all permissive (MIT, Apache-2.0,
  Unlicense, Unicode-3.0, BSD-2-Clause, MIT-0, Zlib, Apache-2.0 WITH LLVM-exception);
  `cargo deny` accepts every one.

## 6. Secret and history scan

* **Tracked files.** `git ls-files -z` piped to `python3 -I -B scripts/secret-scan.py
  --allowlist packaging/secret-scan-allowlist.txt --files-from -`: 409 files, 0 findings,
  282 allowlisted, after the V4-18 fix and before this page was added. With this page
  added: 410 files, 0 findings, 282 allowlisted. The rules cover private keys, cloud and
  forge tokens, JWTs, password assignments, URL user information, the dummy-marker rule,
  home paths, private host paths, raw strace lines and build caches. Every allowlist entry
  carries a reason.
* **History.** At the time of this scan the repository had no commits; source identity
  was recorded as Git tree hashes, and there was no history in which an earlier disclosure
  could sit. The first commit (2026-12-05) was made from the scanned tree after the scan,
  and CI repeats the scan of tracked files on every push (`source-scan`).

  Before the repository was made public (2026-12-05), the whole history was scanned: 8
  commits on 2 branches (`main`, `release/0.1.0`), no tags. Every commit's tree, exported
  with `git archive`, passed `scripts/secret-scan.py` with the allowlist, with the
  maintainer's private e-mail address and the build host's names given as forbidden
  literals: 496 to 535 files per commit, 0 findings, 297 allowlisted. A second pass over the
  542 distinct files of all commits looked for e-mail addresses, IPv4 addresses, cloud and
  forge tokens, private-key headers, internal host names and the maintainer's names. Every
  hit is synthetic or public: `.invalid` test addresses and one upstream author's address
  in a supplied third-party license text; `10.0.0.x` test addresses and the RFC 5737
  documentation ranges; the fake AWS keys, `ghp_` tokens and key header in the redaction
  tests; the public repository URL. The commit messages, author and committer identities
  (the maintainer's GitHub no-reply address, GitHub for merge commits, and `Co-Authored-By`
  trailers naming the AI agent) and the texts of the two pull requests contain no private
  data. No credential was ever committed, so none needs to be revoked. The public repository was then created
  from this history, rewritten in commit metadata only: every tree is unchanged
  ([VERIFICATION.md](../engineering/VERIFICATION.md#public-repository-2026-12-05)).
* **Extracted archive.** The scan of the extracted release archive is recorded by the
  archive smoke test (`scripts/smoke-archive.sh`).

  Result on the licensed packaged tree `9debddc21b3d5e659b1d2a75ada98d9824bf4274`
  (2026-12-05): the extracted `aarch64-apple-darwin` and `x86_64-unknown-linux-musl`
  candidate archives each scanned 65 files (the 64 of the earlier unlicensed archives
  without `NOTICE.txt`, plus `LICENSE-APACHE` and `LICENSE-MIT`) with 0 findings (27
  allowlisted: the synthetic fixture user and the documented dummy markers); members had no
  links, special files, setuid, setgid or sticky bits, no group- or world-writable modes,
  owner 0/0 and normalized times; every packed Markdown link resolved inside the archive.
  Rows 60 and 61 of
  [VERIFICATION.md](../engineering/VERIFICATION.md#post-packaging-addendum). The tracked
  files of the packaged tree: 491 files, 0 findings, 292 allowlisted. The earlier unlicensed
  archives of tree `35e960f0` gave the same result with 64 files ([rows 38 and 39](../engineering/VERIFICATION.md#earlier-packaging-tree-35e960f0-unlicensed-2026-12-04)).

## 7. Incident disclosure

During fix wave 1, a capture and CLI engineer agent tested helper functions of
`scripts/live-gate.sh` against a fake `/proc` tree and, in doing so, ran `kill -KILL 123`
against the real PID 123 as the unprivileged user. No process with PID 123 existed when
this was checked right afterwards, and none exists now, so nothing is known to have been
signalled. Later agents were instructed never to signal a PID they did not spawn, and
`live-gate.sh` now checks process ownership before it signals (V3-50, V4-22).

## 8. Blind spots

* No Linux execution of Linux-only paths during the review: `PR_SET_PDEATHSIG`, the
  `/proc` checks and the live gate (`scripts/live-gate.sh` was assessed by code reading and
  a fake `/proc` tree). Since 2026-12-05 the Linux-only tests and the live gate pass on
  GitHub-hosted `ubuntu-24.04` runners
  ([VERIFICATION.md](../engineering/VERIFICATION.md#linux-and-reproducibility-pass-code-tree-df34bc29-2026-12-05));
  other distributions, kernels and confinement setups remain untested.
* No real strace output, in particular for thread-exec "superseded" lines, `-yy`
  annotations and `SIGSTOP` behaviour. During the review, live capture ran only with fake
  tracer scripts; since 2026-12-05 the live gate captures small programs (`true`, `sh`,
  `sleep`) with strace 6.8, which does not cover these forms.
* No root or set-ID testing. No hosted CI run during the review; CI first ran on
  GitHub-hosted runners on 2026-12-05.
* The Graphviz, HTML and Markdown renderers were not exercised; conclusions rest on the
  generated bytes. Whether a DOT value ending in a backslash terminates correctly was not
  confirmed by rendering.
* Fuzzing ran 120 s per target on a shared macOS machine during the review. Since
  2026-12-05 the CI fuzz job has also run on Linux, 300 s per target: 14,904,806
  executions, 0 crashes ([VERIFICATION.md](../engineering/VERIFICATION.md) row 82). Both are
  short campaigns.
* File systems tested: APFS, HFS+ and exFAT images only.
* Verifier votes were recorded for 21 of the 54 hunter findings of the re-verification
  (two votes for 19, one for 2). The other 33 carry the hunter's severity and were
  reproduced by the wave 3 fixers; V3 items marked "not re-checked by ID" were not
  re-tested after their fix.

## 9. Maintainer actions

1. Done on 2026-12-05: MIT OR Apache-2.0, declared in `Cargo.toml`, with the missing
   third-party notice texts supplied (section 5). The two jsonschema crates' text comes
   from their parent crate's release; no confirmation from their authors was sought.
2. Done on 2026-12-05: [SECURITY.md](../../SECURITY.md) names GitHub private vulnerability
   reporting as the private channel, enabled when the repository was made public.
3. Done on 2026-12-05: `scripts/live-gate.sh` and the archive smoke test ran on
   GitHub-hosted `ubuntu-24.04` x86_64 runners, with both licensed Linux archives
   ([VERIFICATION.md](../engineering/VERIFICATION.md#linux-and-reproducibility-pass-code-tree-df34bc29-2026-12-05)).
4. Done on 2026-12-05: CI ran on GitHub-hosted runners for the first time (run 47531918371,
   in the repository's pre-publication copy, passed every job; run 47557962530 of the public
   repository repeated every job, fuzzing included); both action pins match their upstream tags
   ([SUPPLY_CHAIN.md](../engineering/SUPPLY_CHAIN.md)).
5. Published as they stand in 0.1.0 (2026-12-05): `runfoil-redact/1` and
   `runfoil-capture-id/1` ship in the `v0.1.0` release as the first published definitions,
   although their rules changed during this review; any later change needs a new version.
   Likewise, the rule versions of RF-D005, RF-D006, RF-D007 and RF-B002 were not incremented
   although their matching logic changed during the review; they ship as they are.
6. Optionally commission an independent re-check of the wave 4 fixes (section 3.6.1); they
   were verified by their regression tests and the final gates only.
