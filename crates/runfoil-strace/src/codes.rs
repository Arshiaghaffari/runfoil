//! Stable machine-readable codes: warnings, event notes and completeness reasons.
//!
//! Every warning message is a fixed template; no input text is ever embedded.

/// Parser warning kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Warn {
    MalformedLine,
    LineTooLong,
    IncompleteLine,
    PartialRecord,
    UnknownSyscall,
    OrphanResume,
    MismatchedResume,
    UnfinishedAtEof,
    UnfinishedAtExit,
    UnfinishedSuperseded,
    PendingLimit,
    PidReuse,
    AmbiguousPidReuse,
    IdentityConflict,
    ProcessLimit,
    ArgsTruncated,
    StringTruncated,
    LimitMaxEvents,
    LimitMaxEvidenceBytes,
    LimitMaxInputBytes,
    ReadError,
}

impl Warn {
    /// Every warning kind, for documentation and tests.
    pub(crate) const ALL: [Warn; 21] = [
        Warn::MalformedLine,
        Warn::LineTooLong,
        Warn::IncompleteLine,
        Warn::PartialRecord,
        Warn::UnknownSyscall,
        Warn::OrphanResume,
        Warn::MismatchedResume,
        Warn::UnfinishedAtEof,
        Warn::UnfinishedAtExit,
        Warn::UnfinishedSuperseded,
        Warn::PendingLimit,
        Warn::PidReuse,
        Warn::AmbiguousPidReuse,
        Warn::IdentityConflict,
        Warn::ProcessLimit,
        Warn::ArgsTruncated,
        Warn::StringTruncated,
        Warn::LimitMaxEvents,
        Warn::LimitMaxEvidenceBytes,
        Warn::LimitMaxInputBytes,
        Warn::ReadError,
    ];

    /// Stable snake_case code.
    pub(crate) fn code(self) -> &'static str {
        match self {
            Warn::MalformedLine => "malformed_line",
            Warn::LineTooLong => "line_too_long",
            Warn::IncompleteLine => "incomplete_line",
            Warn::PartialRecord => "partial_record",
            Warn::UnknownSyscall => "unknown_syscall",
            Warn::OrphanResume => "orphan_resume",
            Warn::MismatchedResume => "mismatched_resume",
            Warn::UnfinishedAtEof => "unfinished_at_eof",
            Warn::UnfinishedAtExit => "unfinished_at_exit",
            Warn::UnfinishedSuperseded => "unfinished_superseded",
            Warn::PendingLimit => "pending_limit",
            Warn::PidReuse => "pid_reuse",
            Warn::AmbiguousPidReuse => "ambiguous_pid_reuse",
            Warn::IdentityConflict => "identity_conflict",
            Warn::ProcessLimit => "process_limit",
            Warn::ArgsTruncated => "args_truncated",
            Warn::StringTruncated => "string_truncated",
            Warn::LimitMaxEvents => "limit_max_events",
            Warn::LimitMaxEvidenceBytes => "limit_max_evidence_bytes",
            Warn::LimitMaxInputBytes => "limit_max_input_bytes",
            Warn::ReadError => "read_error",
        }
    }

    /// Fixed description (never contains input text).
    pub(crate) fn message(self) -> &'static str {
        match self {
            Warn::MalformedLine => {
                "line was not recognized as any strace record; no event produced"
            }
            Warn::LineTooLong => {
                "line exceeded max_line_bytes and was dropped without being parsed"
            }
            Warn::IncompleteLine => {
                "final line was cut short when processing stopped and was dropped"
            }
            Warn::PartialRecord => {
                "syscall record is incomplete (missing closing parenthesis or return value)"
            }
            Warn::UnknownSyscall => "syscall name is unknown to this parser; kept in bounded form",
            Warn::OrphanResume => "resumed line has no matching unfinished call for its task",
            Warn::MismatchedResume => {
                "resumed line names a different syscall than the task's unfinished call"
            }
            Warn::UnfinishedAtEof => "unfinished call was still open at the end of the input",
            Warn::UnfinishedAtExit => "unfinished call was still open when its task exited",
            Warn::UnfinishedSuperseded => {
                "task started a new record while an unfinished call was still open"
            }
            Warn::PendingLimit => {
                "max_pending_calls exceeded; the oldest unfinished call was finalized as partial"
            }
            Warn::PidReuse => "a PID that had ended reappeared; a new process instance was started",
            Warn::AmbiguousPidReuse => {
                "a clone returned a task ID that had records after the clone started; their process instance is ambiguous"
            }
            Warn::IdentityConflict => {
                "a line contradicts the recorded process tree; the process instances were kept apart"
            }
            Warn::ProcessLimit => "max_processes reached; the record's task could not be tracked",
            Warn::ArgsTruncated => {
                "arguments exceeded max_elements, max_nesting or the expression bound"
            }
            Warn::StringTruncated => "a decoded string exceeded max_string_bytes and was cut",
            Warn::LimitMaxEvents => "max_events reached; processing stopped",
            Warn::LimitMaxEvidenceBytes => {
                "max_evidence_bytes reached; processing stopped before the evidence would exceed it"
            }
            Warn::LimitMaxInputBytes => "max_input_bytes reached; processing stopped",
            Warn::ReadError => "reading the input failed part-way; processing stopped",
        }
    }
}

/// Event note codes.
pub(crate) mod note {
    /// Arguments were cut by `max_elements`, `max_nesting` or the expression bound.
    pub const ARGS_TRUNCATED: &str = "args_truncated";
    /// A decoded string was cut at `max_string_bytes`.
    pub const STRING_TRUNCATED: &str = "string_truncated";
    /// Unfinished call still open at the end of the consumed input.
    pub const UNFINISHED_AT_EOF: &str = "unfinished_at_eof";
    /// Unfinished call still open when its task exited or was killed.
    pub const UNFINISHED_AT_EXIT: &str = "unfinished_at_exit";
    /// Unfinished call superseded by a new record of the same task.
    pub const UNFINISHED_SUPERSEDED: &str = "unfinished_superseded";
    /// Unfinished call finalized because `max_pending_calls` was exceeded.
    pub const PENDING_LIMIT: &str = "pending_limit";
    /// Unfinished call whose resume named a different syscall.
    pub const MISMATCHED_RESUME: &str = "mismatched_resume";
    /// Resumed line without a matching unfinished call.
    pub const ORPHAN_RESUME: &str = "orphan_resume";
    /// `ERESTART*` interruption: the call will be restarted.
    pub const INTERRUPTED: &str = "interrupted";
    /// The call restarts one that was interrupted on the same task.
    pub const RESTARTED: &str = "restarted";
    /// `exit`/`exit_group` printed `= ?`: the call does not return.
    pub const NO_RETURN: &str = "no_return";
    /// The line ended before the argument list was closed.
    pub const TRUNCATED_RECORD: &str = "truncated_record";
    /// No `= value` section was recorded.
    pub const MISSING_RETURN: &str = "missing_return";
    /// The `= value` section was not in a recognized form.
    pub const MALFORMED_RETURN: &str = "malformed_return";
    /// Partial record of a syscall unknown to this parser.
    pub const UNKNOWN_SYSCALL: &str = "unknown_syscall";
    /// `--- stopped by SIGX ---`: a stop, not a delivery.
    pub const STOPPED: &str = "stopped";
    /// `+++ killed by SIGX (core dumped) +++`.
    pub const CORE_DUMPED: &str = "core_dumped";
    /// The task ID was reused around this record, so its process instance is ambiguous.
    pub const AMBIGUOUS_PID_REUSE: &str = "ambiguous_pid_reuse";
}

/// Completeness reason codes.
pub(crate) mod reason {
    /// Lines that matched no record grammar.
    pub const MALFORMED_LINES: &str = "malformed_lines";
    /// Lines dropped because of limits or truncation.
    pub const DROPPED_LINES: &str = "dropped_lines";
    /// Events with partial evidence.
    pub const PARTIAL_EVENTS: &str = "partial_events";
    /// Events not stored because of a limit.
    pub const DROPPED_EVENTS: &str = "dropped_events";
    /// Processing stopped at `max_input_bytes`.
    pub const LIMIT_MAX_INPUT_BYTES: &str = "limit_max_input_bytes";
    /// Processing stopped at `max_events`.
    pub const LIMIT_MAX_EVENTS: &str = "limit_max_events";
    /// Processing stopped before the evidence would exceed `max_evidence_bytes`.
    pub const LIMIT_MAX_EVIDENCE_BYTES: &str = "limit_max_evidence_bytes";
    /// At least one line exceeded `max_line_bytes`.
    pub const LIMIT_MAX_LINE_BYTES: &str = "limit_max_line_bytes";
    /// `max_pending_calls` was exceeded.
    pub const LIMIT_MAX_PENDING_CALLS: &str = "limit_max_pending_calls";
    /// `max_processes` was reached.
    pub const LIMIT_MAX_PROCESSES: &str = "limit_max_processes";
    /// Reading failed part-way.
    pub const READ_ERROR: &str = "read_error";
    /// Unfinished calls open at the end of the consumed input.
    pub const UNFINISHED_AT_EOF: &str = "unfinished_at_eof";
    /// A process instance has no exit or kill record.
    pub const PROCESS_WITHOUT_EXIT: &str = "process_without_exit";
    /// Resumed lines without a matching unfinished call.
    pub const ORPHAN_RESUME: &str = "orphan_resume";
    /// Resumed lines naming a different syscall.
    pub const MISMATCHED_RESUME: &str = "mismatched_resume";
    /// Arguments or strings were cut by argument limits.
    pub const ARGS_TRUNCATED: &str = "args_truncated";
    /// The input contained no events, so capture coverage cannot be judged.
    pub const NO_EVENTS: &str = "no_events";
    /// A reused task ID had records whose process instance is ambiguous.
    pub const AMBIGUOUS_PID_REUSE: &str = "ambiguous_pid_reuse";
    /// A `superseded by execve` line or a late clone return contradicted the recorded
    /// process tree and was not applied.
    pub const IDENTITY_CONFLICT: &str = "identity_conflict";

    /// Every reason code (the evidence budget reserves room for all of them).
    pub const ALL: [&str; 19] = [
        MALFORMED_LINES,
        DROPPED_LINES,
        PARTIAL_EVENTS,
        DROPPED_EVENTS,
        LIMIT_MAX_INPUT_BYTES,
        LIMIT_MAX_EVENTS,
        LIMIT_MAX_EVIDENCE_BYTES,
        LIMIT_MAX_LINE_BYTES,
        LIMIT_MAX_PENDING_CALLS,
        LIMIT_MAX_PROCESSES,
        READ_ERROR,
        UNFINISHED_AT_EOF,
        PROCESS_WITHOUT_EXIT,
        ORPHAN_RESUME,
        MISMATCHED_RESUME,
        ARGS_TRUNCATED,
        NO_EVENTS,
        AMBIGUOUS_PID_REUSE,
        IDENTITY_CONFLICT,
    ];
}

#[cfg(test)]
mod tests {
    use super::{note, reason};
    use runfoil_core::StopReason;

    /// The string values of the `pub const` items declared in `mod <name>` of this file.
    fn declared(module: &str) -> Vec<String> {
        let src = include_str!("codes.rs");
        let head = format!("pub(crate) mod {module} {{\n");
        let start = src.find(&head).map(|i| i + head.len()).unwrap_or_default();
        let body = src
            .get(start..)
            .and_then(|rest| rest.find("\n}\n").and_then(|end| rest.get(..end)))
            .unwrap_or_default();
        body.lines()
            .filter_map(|l| l.trim().strip_prefix("pub const "))
            .filter_map(|l| l.split_once(": &str = \"").map(|(_, v)| v))
            .filter_map(|v| v.strip_suffix("\";"))
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn every_note_code_is_one_the_verifier_accepts_and_vice_versa() {
        let mut ours = declared("note");
        assert_eq!(ours.len(), 18, "{ours:?}");
        ours.sort();
        assert_eq!(ours, runfoil_evidence::EVENT_NOTE_CODES.to_vec());
        assert!(ours.iter().any(|c| c == note::AMBIGUOUS_PID_REUSE));
    }

    #[test]
    fn stop_reason_codes_agree_with_the_verifier() {
        for (stop, code) in [
            (
                StopReason::LimitMaxInputBytes,
                reason::LIMIT_MAX_INPUT_BYTES,
            ),
            (StopReason::LimitMaxEvents, reason::LIMIT_MAX_EVENTS),
            (
                StopReason::LimitMaxEvidenceBytes,
                reason::LIMIT_MAX_EVIDENCE_BYTES,
            ),
            (StopReason::ReadError, reason::READ_ERROR),
        ] {
            assert_eq!(runfoil_evidence::stop_reason_code(stop), Some(code));
            assert!(reason::ALL.contains(&code), "{code}");
        }
        assert_eq!(runfoil_evidence::stop_reason_code(StopReason::Eof), None);
        let mut all = declared("reason");
        all.sort();
        let mut listed: Vec<String> = reason::ALL.iter().map(|c| (*c).to_string()).collect();
        listed.sort();
        assert_eq!(all, listed, "reason::ALL lists every reason code");
    }
}
