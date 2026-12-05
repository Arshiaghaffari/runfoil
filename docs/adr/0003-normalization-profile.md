# ADR 0003: Normalization profile `runfoil-norm/1` for diff, fingerprint and baselines

- Status: accepted (2026-12-04); amended 2026-12-04 (coverage rule for changed outcomes in
  baseline comparison, capture ID collision guard)

## Context

Diff, fingerprint and baseline comparison all have to decide when two runs "did the same
thing". Raw events cannot be compared across runs. PIDs, TIDs, descriptor numbers,
timestamps, memory addresses, scheduling order, dynamic-loader search order and
temporary file names change on every run of an unchanged program. On the other hand, the
differences an operator cares about must survive normalization. These include a new
program executed, a new network destination, a new library, a new file modification, and
an operation whose outcome changed (a configuration file that used to open and now fails
with `ENOENT`). Each of these must be reported with references back to the raw trace
lines.

Fingerprints must also be reproducible by third parties. The exact bytes that are hashed
therefore have to be specified, not left to a serializer.

## Decision

- Compare **behaviors**. A behavior is keyed by `(kind, actor, op, target)` and carries
  variants `(outcome, errno)` with `count` and `events[]`. The outcome is an attribute,
  not part of the key, so an outcome change is a *modification* of one behavior instead
  of an unrelated add/remove pair.
- The **actor** is the process role at the time of the operation: the executable chain
  from the observed root joined with `>`. The actor of an `exec` is its caller, and the
  root `exec` belongs to the launcher (empty actor). PIDs and TIDs never enter a key.
- Drop timestamps, durations, addresses, ordering and concurrency. Descriptors are
  resolved to paths and endpoints. `/proc/<pid>`, `/proc/<x>/task/<tid>`, `/proc/<x>/fd/<n>`,
  `/dev/fd/<n>` and `/dev/pts/<n>` are replaced by placeholders. Ephemeral local ports and
  netlink port IDs are dropped or replaced. Loader probes that the loader satisfied later
  are folded away.
- Two options, recorded in every output and required to match before any comparison:
  - `keep_temp_paths` (default `false`): random-looking tokens under `/tmp/`, `/var/tmp/`,
    `/dev/shm/` and `/run/user/<uid>/` become `<tmp>`;
  - `count_multiplicity` (default `false`): counts become part of the comparison and of
    the fingerprint (a seventh canonical field).
- Fingerprint `runfoil-fp/1` is SHA-256 over sorted, unique, tab-separated, escaped
  canonical lines `kind\tactor\top\ttarget\toutcome\terrno\n` (see `docs/BASELINES.md` §4).
- Coverage is explicit. A partial capture yields a partial fingerprint with notes, and
  absences inferred from partial data are marked `coverage_limited`. This includes a
  changed outcome or count of a known behavior when the missing side is partial: diff and
  baseline comparison apply the same rule (`docs/BASELINES.md` §3 and §5.4).
- Event IDs are capture-scoped and appear only as references qualified by the capture ID.
  A reference must name one event, so the checked comparison entry points refuse two
  inputs that carry the same capture ID but record different events
  (`capture_id_collision`) instead of emitting ambiguous references. A baseline keeps no
  events, so each source records a digest of its event sequence (`events_sha256`) for
  this check.
- Profile, algorithm and formats carry version identifiers (`runfoil-norm/1`,
  `runfoil-fp/1`, `runfoil-diff/1`, `runfoil-fingerprint/1`, `runfoil-baseline/1`).
  Mismatches are typed errors, never silent coercions.

## Alternatives considered

- **Raw event comparison (sequence diff).** This is sensitive to scheduling and to every
  PID and descriptor number. Unchanged programs produce long diffs, and real changes get
  lost in the noise.
- **PIDs mapped by spawn order.** This is stable for single-threaded programs only.
  Concurrent children are numbered differently between runs, so their behaviors would be
  swapped.
- **The final role of a process as actor.** This is simpler, but a process that executes
  another program would attribute the pre-exec operations (including the exec itself) to
  the new image. The role at op time matches what the code that issued the call was.
- **Outcome in the key.** This is simpler matching, but a changed outcome would appear as
  an unrelated removal plus an addition, and the most useful diagnosis, "this open now
  fails", would be lost.
- **Fingerprint over a JSON serialization.** This depends on serializer details (key
  order, number and string escaping). The tab-separated canonical text is trivially
  reproducible with standard tools.
- **Ordered fingerprints (hash of the operation sequence).** This would make the
  fingerprint vary with scheduling, the opposite of the goal.
- **Whole temp components replaced.** This would also hide meaningful names (for example
  `/tmp/app.lock` versus `/tmp/other.lock`). The token-level heuristic keeps readable
  parts and is documented with its known misses.
- **Counting by default.** Retry loops, polling and buffering make counts noisy.
  Multiplicity is opt-in for workloads where repetition is the signal.

## Consequences

- Equivalent runs that differ in PIDs, descriptors, timing, ordering, loader search order
  or temporary names produce zero changes and equal fingerprints.
- Anything dropped by the profile cannot cause a difference. This includes data contents,
  reads, non-exec arguments, ordering and (by default) counts and temporary names.
  `docs/BASELINES.md` lists these blind spots for operators.
- The temporary-name heuristic can miss lowercase-only random names and can replace some
  CamelCase words. `keep_temp_paths` exists for exact comparisons.
- Two processes with the same executable chain are one actor. Comparisons do not
  distinguish between such siblings. Because roles depend only on chain contents, the
  implementation interns chains and builds each role string once per distinct chain prefix
  in use, so normalization memory does not grow with the number of processes that share a
  chain.
- A rename or link target joins two paths with ` -> `. Paths that contain that sequence
  make the target ambiguous, but it is still deterministic.
- Fingerprints and baselines created with different options or profiles cannot be
  compared. Operators must keep options consistent within a baseline workflow.

## Migration cost

Any change that alters a key, an attribute or the canonical text needs a new profile
identifier (`runfoil-norm/2`) and, if the preimage changes, a new algorithm identifier
(`runfoil-fp/2`). Existing fingerprints and baselines stay readable but are refused for
comparison against the new profile with typed errors. Operators then re-create baselines
from their retained evidence files. Evidence is unchanged, so no new capture is needed.
Adding new options requires a new profile as well, because options are part of the
recorded, compared parameters.
