//! Capture options and the bounds the capture enforces.

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use runfoil_core::limits::ParseLimits;
use runfoil_core::redact::RedactionPolicy;

/// Default limit on raw trace (spool) bytes: 256 MiB, equal to the default parser input
/// limit.
pub const DEFAULT_MAX_TRACE_BYTES: u64 = 256 * 1024 * 1024;

/// Default grace period between `SIGTERM` and `SIGKILL` when the capture group is stopped.
pub const DEFAULT_KILL_GRACE: Duration = Duration::from_secs(2);

/// Upper bound applied to [`CaptureOptions::kill_grace`].
pub const MAX_KILL_GRACE: Duration = Duration::from_secs(60);

/// Interval at which the supervisor checks the interrupt flag, the wall-time limit, the spool
/// size and the tracer's state.
pub const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Maximum number of argument-vector elements recorded in `capture.live.argv` (program
/// included). Further elements are counted in one trailing marker element.
pub const MAX_ARGV_ELEMENTS: usize = 1024;

/// Maximum bytes recorded per argument-vector element (cut on a character boundary).
pub const MAX_ARGV_ELEMENT_BYTES: usize = 4096;

/// What to capture and how.
///
/// `program` and `args` are passed to the tracer as separate process arguments after an
/// explicit `--` boundary; no shell is involved at any point, so shell metacharacters and
/// arguments that start with `-` reach the program unchanged.
#[derive(Debug, Clone, PartialEq)]
pub struct CaptureOptions {
    /// Program to launch. A name without `/` is resolved by the tracer through `PATH`.
    pub program: OsString,
    /// Program arguments (not including the program itself).
    pub args: Vec<OsString>,
    /// Tracer override. A value containing `/` is used as a path; a bare name is searched in
    /// the absolute entries of `PATH`. `None` searches `PATH` for `strace`.
    pub strace: Option<PathBuf>,
    /// Wall-time limit measured from launch. `None` waits for the tracer to exit.
    pub timeout: Option<Duration>,
    /// Limit on raw trace bytes written by the tracer. The capture is stopped once the spool
    /// grows beyond it, and at most this many bytes are imported.
    pub max_trace_bytes: u64,
    /// Directory in which the private spool directory is created. `None` uses
    /// [`std::env::temp_dir`].
    pub spool_parent: Option<PathBuf>,
    /// Redaction applied to events, argv and tracer diagnostics before anything leaves the
    /// capture.
    pub redaction: RedactionPolicy,
    /// Parser limits for the import of the spool. `max_input_bytes` is lowered to
    /// `max_trace_bytes` when that is smaller.
    pub limits: ParseLimits,
    /// RFC 3339 creation time to record, or `None` for reproducible output.
    pub created_at: Option<String>,
    /// Time between `SIGTERM` and `SIGKILL` when the capture group is stopped. Values above
    /// [`MAX_KILL_GRACE`] are reduced to it.
    pub kill_grace: Duration,
    /// Forward the traced program's (non-tracer) standard error lines to Runfoil's standard
    /// error. When `false` they are discarded. Tracer lines (`strace: …`) are never forwarded;
    /// they are kept, bounded, as tracer diagnostics.
    pub forward_stderr: bool,
}

impl CaptureOptions {
    /// Options with default limits, default redaction, no timeout, the system temporary
    /// directory as spool parent and stderr forwarding enabled.
    pub fn new<P, I, A>(program: P, args: I) -> Self
    where
        P: Into<OsString>,
        I: IntoIterator<Item = A>,
        A: Into<OsString>,
    {
        Self {
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
            strace: None,
            timeout: None,
            max_trace_bytes: DEFAULT_MAX_TRACE_BYTES,
            spool_parent: None,
            redaction: RedactionPolicy::default(),
            limits: ParseLimits::default(),
            created_at: None,
            kill_grace: DEFAULT_KILL_GRACE,
            forward_stderr: true,
        }
    }

    /// The parser limits actually used for the import and recorded in the evidence:
    /// `max_input_bytes` bounded by `max_trace_bytes`, and `max_elements` and
    /// `max_string_bytes` lowered to the format's argument ceilings
    /// ([`ParseLimits::clamped`]).
    pub fn effective_limits(&self) -> ParseLimits {
        let mut limits = self.limits.clamped();
        limits.max_input_bytes = limits.max_input_bytes.min(self.max_trace_bytes);
        limits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_uses_defaults() {
        let o = CaptureOptions::new("/bin/true", ["a", "b"]);
        assert_eq!(o.program, OsString::from("/bin/true"));
        assert_eq!(o.args, vec![OsString::from("a"), OsString::from("b")]);
        assert_eq!(o.max_trace_bytes, DEFAULT_MAX_TRACE_BYTES);
        assert_eq!(o.kill_grace, DEFAULT_KILL_GRACE);
        assert!(o.forward_stderr);
        assert!(o.timeout.is_none());
        assert_eq!(o.limits, ParseLimits::default());
    }

    #[test]
    fn effective_limits_take_the_smaller_byte_bound() {
        let mut o = CaptureOptions::new("p", Vec::<OsString>::new());
        o.max_trace_bytes = 10;
        assert_eq!(o.effective_limits().max_input_bytes, 10);
        o.max_trace_bytes = u64::MAX;
        assert_eq!(
            o.effective_limits().max_input_bytes,
            ParseLimits::default().max_input_bytes
        );
    }

    #[test]
    fn effective_limits_clamp_the_argument_bounds() {
        let mut o = CaptureOptions::new("p", Vec::<OsString>::new());
        o.limits.max_elements = u32::MAX;
        o.limits.max_string_bytes = u32::MAX;
        let l = o.effective_limits();
        assert_eq!(l.max_elements, runfoil_core::limits::MAX_ARG_ELEMENTS);
        assert_eq!(
            l.max_string_bytes,
            runfoil_core::limits::MAX_ARG_STRING_BYTES
        );
    }
}
