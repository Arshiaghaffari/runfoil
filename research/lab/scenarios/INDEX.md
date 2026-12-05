# Runfoil lab scenarios

Fifteen synthetic scenarios for evaluating Runfoil on `strace -f -ttt -T -y -s 256` text. Every trace is hand-specified (no real host trace); expected outcomes were written before any analyzer existed. Line numbers in `expected.json` are 1-based lines of the raw input files.

| ID | Directory | Inputs | Mode | Assertion |
| --- | --- | --- | --- | --- |
| 01 | `01-normal-startup/` | `input.strace` | single | Expected execution and clean exit produce no unsupported finding. |
| 02 | `02-missing-config/` | `input.strace` | single | A failed configuration access is reported with its exact errno, and requiredness is tied to the available context. |
| 03 | `03-permission-denied/` | `input.strace` | single | A failed action is reported with its target and the observed permission error. |
| 04 | `04-missing-dependency/` | `exhausted.strace`, `fallback.strace` | single | An exhausted library search with startup failure is distinguished from a successful fallback. |
| 05 | `05-failed-loopback-connection/` | `input.strace` | single | A failed loopback connection is reported with its destination and final observed failure. |
| 06 | `06-successful-loopback-connection/` | `input.strace` | single | A successful connection outcome is kept distinct from a pending attempt. |
| 07 | `07-expected-child/` | `input.strace` | single | An expected child process is reported with correct observed identity and lineage. |
| 08 | `08-additional-benign-child/` | `baseline.strace`, `observed.strace` | compare | An additional benign child is reported as an explicit baseline deviation without an unsupported compromise claim. |
| 09 | `09-dummy-config-modification/` | `input.strace` | single | A successful write operation establishes modification, while a write-capable open without a write does not. |
| 10 | `10-two-app-versions/` | `baseline.strace`, `observed.strace` | compare | Meaningful changes between two application versions survive identifier normalization. |
| 11 | `11-incomplete-input/` | `baseline.strace`, `observed.strace` | compare | Partial coverage propagates into findings, comparisons and reports. |
| 12 | `12-altered-evidence/` | `input.strace` | integrity | Integrity and structural validators reject altered evidence. |
| 13 | `13-dummy-credential/` | `input.strace` | privacy | Default persisted and rendered outputs exclude the dummy credential marker. |
| 14 | `14-large-trace/` | `generate.py` | performance | Throughput is measured and a resource limit yields a predictable, bounded outcome. |
| 15 | `15-malformed-input/` | `input.strace` | malformed | Malformed input yields controlled errors or partial evidence with stable accounting and bounded diagnostics. |

## Conventions for the runner

- **Modes.** `single`: import + diagnose each input (scenario 04 has two independent inputs under `expected.per_input`). `compare`: `baseline.strace` is the reference, `observed.strace` the run under test (diff / baseline compare / fingerprint). `integrity`: import, write the bundle, then apply `tamper_cases` to copies. `privacy`: produce every listed output with default options and search for `marker`. `performance`: run `generate.py` into a temporary directory (never into this tree), check `sha256`, then time. `malformed`: import must succeed with controlled partial evidence.
- **Event fields.** `outcome` is the final outcome after runtime reconstruction. `evidence_outcome`/`evidence_errno` appear only when the raw event differs (nonblocking `connect`: `pending`/`EINPROGRESS` in evidence, resolved via `resolved_by_line`). `lines` (a list) marks an unfinished/resumed pair that must be one event with two spans. `target` is the -y resolved path when the descriptor annotation differs from the argument (`requested` gives the argument), `fd N (tty)` for terminal descriptors, `host:port` / `[v6]:port` / `unix:/path` for endpoints (`endpoint` gives the structured form).
- **Diagnoses.** `category` uses the ranking categories in CONTRACTS.md (`missing_configuration`, `permission_denied`, `missing_dependency`, `connection_failure`, `abnormal_termination`, `failed_child_initialization`). `root_cause_allowed: true` means root-cause wording is permitted only at `hypothesis`/`correlated` confidence; `diagnoses_may_also_include` lists acceptable extra findings (usually exit status as a symptom ranked below the cause). `lines` are the supporting input lines a finding should cite.
- **Baseline deviation kinds** (lab vocabulary; match on op class + normalized target + actor role, not on the literal kind string): `added_exec`, `removed_exec`, `added_spawn`, `added_pipe`, `added_file_read`, `removed_file_read`, `removed_file_write`, `removed_rename`, `new_destination`, `removed_destination`, `added_library`, `removed_library`, `added_exit`, `removed_exit`, `outcome_changed`. `kind_one_of` accepts any listed form; `equivalent_forms` (scenario 10) lists accepted alternative shapes; `coverage_limited: true` is mandatory where stated (scenario 11).
- **must_not.** Each object is a predicate that no output may satisfy: `category`, `target`, `claim` (free-text assertion such as `compromise`, `write`, `modified`, `new_file`, `connected`), `severity_above`, `line` + `final_outcome`, `deviation_target`, `deviation_due_to`. All scenarios forbid compromise/malicious/intrusion/attack/backdoor/exploit claims.
- **Socket annotations** follow the acceptance fixtures (`TCP:[inode]`, `TCP:[a:p->b:p]`, `TCPv6:[...]`, `UNIX:[a->b]`, `pipe:[inode]`), which is the `-yy` rendering; plain `-y` would print `socket:[inode]`.
- **PID prefix** is strace's `%-5d ` (4-digit PIDs give two spaces). PIDs are distinct across all files. Scenario 13 prints execve envp arrays (`strace -v` style) for both execs so the run is internally consistent.
- **Exit codes** asserted for Runfoil follow CONTRACTS.md: `verify` failure 3, `diff`/`baseline compare` with differences 1; the traced program's own exit status is never Runfoil's exit code.
