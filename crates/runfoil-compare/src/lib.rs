//! Runfoil compare: the `runfoil-norm/1` normalization profile and everything built on it —
//! semantic diff (`runfoil-diff/1`), behavioral fingerprints (`runfoil-fingerprint/1`,
//! algorithm `runfoil-fp/1`) and explicit baselines (`runfoil-baseline/1`).
//!
//! # One profile for every comparison
//!
//! [`normalize`] turns an evidence document plus its [`runfoil_runtime::Runtime`] into
//! [`Behavior`]s keyed by `(kind, actor, op, target)` with per-outcome attributes
//! (`outcome`, `errno`, `count`, `events`). Diff, fingerprint and baseline all use exactly
//! this function, so they never disagree about what "the same behavior" means. The full
//! profile (what is dropped, kept and configurable) is specified in `docs/BASELINES.md` and
//! motivated in `docs/adr/0003-normalization-profile.md`. In short:
//!
//! * PIDs/TIDs become **roles**: the acting process's executable chain at the time of the
//!   operation (an exec's actor is the image that called it). Process and event IDs are
//!   never part of a key; event IDs appear only as references (`<capture_id>:e<N>`).
//! * Timestamps, durations, descriptors, addresses and pointer values are dropped;
//!   descriptors are resolved to paths/endpoints by the runtime layer first.
//! * Kernel-assigned numbers in paths (`/proc/<pid>`, `/dev/fd/<fd>`, `/dev/pts/<pty>`) are
//!   always replaced; random-looking temporary-path tokens become `<tmp>` unless
//!   [`NormalizationOptions::keep_temp_paths`].
//! * Multiplicity is counted but ignored unless [`NormalizationOptions::count_multiplicity`];
//!   ordering and concurrency are always ignored.
//! * Failed library probes satisfied by a later successful load of the same file name in
//!   the same process are folded away; unsatisfied probes stay visible.
//! * Paths, errno, outcomes, destinations and execution relationships stay observable.
//!
//! # Baselines are explicit
//!
//! [`create`] accepts only explicitly supplied, verified evidence and records each
//! source's identity and digests. There is no function that updates or merges into an
//! existing baseline. [`inspect`] and [`compare`] recompute the content digest and refuse
//! a tampered baseline. Integrity is not trust: the baseline's trust section states that no
//! claim is made about the sources being good.
//!
//! # Capture IDs name one event sequence
//!
//! Event references are qualified by capture ID, so two inputs that carry the same capture
//! ID must record the same events. [`diff_checked`], [`diff_normalized`], [`create`],
//! [`compare`] and [`compare_normalized`] refuse inputs that share a capture ID but are not
//! the same evidence, with the error class `capture_id_collision` (see
//! [`CompareError::is_capture_id_collision`]), instead of emitting ambiguous references.
//! [`diff`] performs no such check; callers holding untrusted inputs use [`diff_checked`].
//!
//! # Persisted documents
//!
//! Baselines and fingerprints are written as hardened JSON (terminal-dangerous characters
//! as `\u` escapes; the values are unchanged). Parsers check size, then the format, version,
//! profile and algorithm names and the collection sizes in one streaming pass that builds
//! no document tree, and only then deserialize the typed document. Malformed-JSON and
//! schema-violation errors name the error kind, its position and at most a schema field
//! name; they never quote input text. The only input text an error carries is a
//! sanitized, bounded format, profile or algorithm name, capture ID or recorded digest.
#![forbid(unsafe_code)]

mod baseline;
mod behavior;
mod canonical;
mod codec;
mod diff;
mod error;
mod fingerprint;
mod normalize;
mod options;
mod paths;
mod render;

pub use baseline::{
    BASELINE_COMPARISON_FORMAT, BASELINE_COMPARISON_FORMAT_VERSION, BASELINE_CONTENT_PREIMAGE,
    BASELINE_ELEMENTS_PER_BEHAVIOR, BASELINE_ELEMENTS_PER_SOURCE, BASELINE_EVENTS_PREIMAGE,
    BASELINE_INSPECTION_FORMAT, BASELINE_INSPECTION_FORMAT_VERSION, Baseline, BaselineBehavior,
    BaselineComparison, BaselineExecution, BaselineInput, BaselineInspection, BaselineLimits,
    BaselineRef, BaselineSource, BaselineVariant, ComparisonSummary, CoverageLimitation, Deviation,
    DeviationCategory, ExitDeviation, MAX_BASELINE_BYTES, MAX_BASELINE_NAME_BYTES,
    MAX_BASELINE_SOURCES, MAX_CREATED_AT_BYTES, ManifestStatus, OPERATOR_TRUST_NOT_ESTABLISHED,
    TRUST_INTEGRITY, TRUST_STATEMENT, TrustStatement, compare, compare_normalized, content_bytes,
    content_sha256, create, events_sha256, inspect, parse_baseline, parse_baseline_with,
    verify_content, write_baseline,
};
pub use behavior::{
    Behavior, BehaviorKey, BehaviorKind, CoverageNote, NormalizationStats, Normalized, OpClass,
    Role, RoleExits, Variant, outcome_str,
};
pub use canonical::{canonical_bytes, canonical_lines, escape_field};
pub use diff::{
    Change, Diff, DiffSide, DiffSummary, ExitComparison, MATCHING_KEY, Side, VariantRef, diff,
    diff_checked, diff_normalized,
};
pub use error::{CompareError, DocumentKind};
pub use fingerprint::{
    Fingerprint, FingerprintComparison, MAX_FINGERPRINT_BYTES, compare_fingerprints, fingerprint,
    fingerprint_normalized, parse_fingerprint,
};
pub use normalize::{
    ANONYMOUS_TARGET, MAX_ARGV_ITEM_BYTES, MAX_ARGV_ITEMS, MAX_TARGET_BYTES, PAIR_SEPARATOR,
    TRUNCATED_MARK, UNKNOWN, normalize,
};
pub use options::NormalizationOptions;
pub use paths::{
    FD_PLACEHOLDER, PID_PLACEHOLDER, PTY_PLACEHOLDER, TID_PLACEHOLDER, TMP_PLACEHOLDER,
    is_random_token, normalize_path,
};
pub use render::{
    LAUNCHER_LABEL, render_comparison_text, render_diff_text, render_fingerprint_text,
    render_inspection_text,
};

/// Coverage note codes used in [`Normalized::notes`], diffs, fingerprints and baseline
/// coverage limitations. Messages are fixed text; they never contain input text.
pub mod notes {
    use crate::behavior::CoverageNote;

    /// The capture is partial (truncated input, a process without exit record, an
    /// unfinished call at end of input, ...).
    pub const CAPTURE_PARTIAL: &str = "capture_partial";
    /// Capture coverage cannot be judged from the input.
    pub const CAPTURE_UNKNOWN: &str = "capture_unknown";
    /// Some lines were malformed or dropped, or some events are partial.
    pub const PARSE_PARTIAL: &str = "parse_partial";
    /// An analysis limit truncated the runtime state.
    pub const RUNTIME_TRUNCATED: &str = "runtime_truncated";
    /// `max_behaviors` was reached; further behaviors were dropped.
    pub const BEHAVIOR_LIMIT: &str = "behavior_limit";
    /// No behavior was observed at all.
    pub const NO_BEHAVIORS: &str = "no_behaviors";

    /// Every code, sorted.
    pub const ALL: [&str; 6] = [
        BEHAVIOR_LIMIT,
        CAPTURE_PARTIAL,
        CAPTURE_UNKNOWN,
        NO_BEHAVIORS,
        PARSE_PARTIAL,
        RUNTIME_TRUNCATED,
    ];

    /// Fixed message for a code (empty for an unknown code).
    pub fn message(code: &str) -> &'static str {
        match code {
            CAPTURE_PARTIAL => {
                "capture coverage is partial; behavior absent from this capture may have \
                 occurred outside it"
            }
            CAPTURE_UNKNOWN => {
                "capture coverage cannot be judged; behavior absent from this capture may have \
                 occurred outside it"
            }
            PARSE_PARTIAL => {
                "some input was not fully parsed; behavior in unparsed lines is not represented"
            }
            RUNTIME_TRUNCATED => {
                "an analysis limit truncated runtime state; some targets or roles are unknown"
            }
            BEHAVIOR_LIMIT => "the behavior limit was reached; further behaviors were dropped",
            NO_BEHAVIORS => "no behavior was observed; the input may be empty or unrelated",
            _ => "",
        }
    }

    /// Builds a note for a code.
    pub fn note(code: &str) -> CoverageNote {
        CoverageNote {
            code: code.to_string(),
            message: message(code).to_string(),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn codes_sorted_unique_with_messages() {
            let mut sorted = ALL.to_vec();
            sorted.sort_unstable();
            sorted.dedup();
            assert_eq!(sorted, ALL.to_vec());
            for c in ALL {
                assert!(!message(c).is_empty(), "{c}");
            }
            assert_eq!(message("nope"), "");
        }
    }
}
