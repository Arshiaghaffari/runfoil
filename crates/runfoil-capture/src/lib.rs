//! Runfoil live capture: runs a program under the system `strace` and turns the trace into
//! the same redacted, versioned evidence that `runfoil import strace` produces.
//!
//! # How a capture runs
//!
//! 1. The tracer is resolved without a shell (an explicit path, or the absolute entries of
//!    `PATH`) and probed with `-V` and `--kill-on-exit -V`.
//! 2. A private spool directory (`0700`) with an empty spool file (`0600`) is created in an
//!    absolute, canonical parent directory. Stale spool directories that Runfoil processes
//!    which no longer exist left in the same parent are removed (same user only).
//! 3. `strace -f -ttt -T -y -s 256 -o SPOOL [--kill-on-exit] -- PROGRAM ARGS…` is started as
//!    the leader of a new process group. Program and arguments are separate process
//!    arguments after an explicit `--`. Standard input and output are inherited; standard
//!    error is split into the program's lines (forwarded) and tracer messages (kept,
//!    bounded, redacted, sanitized). On Linux the tracer is tied to Runfoil's lifetime with
//!    `prctl(PR_SET_PDEATHSIG, SIGKILL)`.
//! 4. Every [`POLL_INTERVAL`] the supervisor checks, in this order: tracer exit, the
//!    interrupt flag, the spool size against `max_trace_bytes`, the wall-time limit, and the
//!    suspend flag. On a stop it sends `SIGTERM` to the process group, waits `kill_grace`,
//!    sends `SIGKILL` to the group and reaps the tracer. On a suspend request it pauses the
//!    tracer, stops Runfoil, and resumes the tracer when Runfoil is continued.
//! 5. At most `max_trace_bytes` of the spool are imported with `runfoil_strace`, the spool
//!    directory is removed (also on every error path), and `capture.live` is filled in. The
//!    traced program's exit semantics come from the root process's exit record in the trace,
//!    never from the tracer's exit status.
//!
//! # Cleanup scope
//!
//! Stopping a capture signals the capture's process group. A descendant that creates a new
//! session or process group (`setsid`, `setpgid`) leaves that group and is not reached by the
//! group signals; when the tracer supports `--kill-on-exit`, such descendants are still
//! killed by the kernel when the tracer exits, as long as they were being traced.
//!
//! # Privilege
//!
//! The capture runs as the invoking user, needs no root, and never changes host ptrace
//! policy (Yama, seccomp, SELinux, AppArmor, container settings). [`probe_tracer`] only reads
//! it. User-facing documentation: `docs/CAPTURE.md`.
//!
//! `unsafe` is denied crate-wide. The exceptions, all in the private `group` module, are the
//! documented, validated `kill(2)` call (capture group signals, tracer stop and continue,
//! and the signal-`0` liveness probe for stale spools), the `sigaction(2)` calls that read
//! whether a signal is ignored and that give `SIGTSTP` its default action for the one
//! `raise(3)` that suspends Runfoil, and, on Linux, the `pre_exec` hook that sets
//! `prctl(PR_SET_PDEATHSIG, SIGKILL)` in the tracer.
//!
//! # Signals
//!
//! [`InterruptHandler`] turns `SIGINT`, `SIGTERM`, `SIGHUP`, `SIGQUIT` and the other
//! terminating signals in [`INTERRUPT_SIGNALS`] into a graceful stop; [`SuspendHandler`]
//! turns `SIGTSTP` into a suspension of the whole capture that follows job-control rules
//! (discarded in an orphaned process group). Signals ignored at startup stay ignored.
//!
//! # Spool
//!
//! The spool file is opened for reading before the tracer starts, and the size limit and
//! the import use that descriptor, so a traced program that removes or replaces the spool
//! path (with a FIFO, for example) can neither block the import nor change what it reads.
#![deny(unsafe_code)]

mod error;
mod group;
mod options;
mod run;
mod spool;
mod stderr;
mod tracer;

pub use error::{
    CaptureError, EXIT_OPERATIONAL, EXIT_TRACER_UNAVAILABLE, ptrace_denied_diagnostic,
};
pub use group::{INTERRUPT_SIGNALS, InterruptHandler, SUSPEND_SIGNAL, SuspendHandler};
pub use options::{
    CaptureOptions, DEFAULT_KILL_GRACE, DEFAULT_MAX_TRACE_BYTES, MAX_ARGV_ELEMENT_BYTES,
    MAX_ARGV_ELEMENTS, MAX_KILL_GRACE, POLL_INTERVAL,
};
pub use run::{
    CaptureOutcome, KILL_ON_EXIT_OPTION, SPOOL_PLACEHOLDER, TRACER_BASE_OPTIONS, capture,
    capture_with_suspend, exit_code_for, tracer_options,
};
pub use spool::{SPOOL_DIR_PREFIX, SPOOL_FILE_NAME};
pub use stderr::{MAX_DIAGNOSTIC_LINE_BYTES, MAX_DIAGNOSTIC_LINES};
pub use tracer::{DEFAULT_TRACER, TracerProbe, YAMA_PTRACE_SCOPE_PATH, probe_tracer};

/// Re-exported model types that appear in this crate's API.
pub use runfoil_core::model::{ChildExit, CompletionReason, ExitKind};
