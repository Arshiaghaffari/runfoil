//! Launch, supervision, cleanup and import of one live capture.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use runfoil_core::model::{
    ChildExit, CompletionReason, EvidenceDocument, ExitKind, LiveCaptureInfo, Outcome, Platform,
    ProcessRecord, SourceKind, StopReason,
};
use runfoil_core::text::{sanitize_terminal, truncate_bytes};
use runfoil_strace::{ImportError, ImportOptions, import_live_reader};

use crate::error::CaptureError;
use crate::group::{
    GroupSignal, TracerSignal, die_with_parent, signal_group, signal_tracer, stop_as_job_control,
};
use crate::options::{
    CaptureOptions, MAX_ARGV_ELEMENT_BYTES, MAX_ARGV_ELEMENTS, MAX_KILL_GRACE, POLL_INTERVAL,
};
use crate::spool::SpoolDir;
use crate::stderr::{self, Diagnostics, Splitter};
use crate::tracer::{TracerInfo, inspect_tracer, read_yama_ptrace_scope, resolve_tracer};

/// Tracer options used for every capture, in order, before the spool and the optional
/// `--kill-on-exit`.
///
/// * `-f` follows forks, vforks and clones, so descendants are traced;
/// * `-ttt` prints epoch timestamps with microseconds;
/// * `-T` prints the time spent in each system call;
/// * `-y` annotates descriptors with their paths or socket descriptions;
/// * `-s 256` prints up to 256 bytes of each string argument.
///
/// No `-e` filter is used: every system call is traced.
pub const TRACER_BASE_OPTIONS: [&str; 6] = ["-f", "-ttt", "-T", "-y", "-s", "256"];
/// Option that sets `PTRACE_O_EXITKILL` on every tracee, when the tracer supports it.
pub const KILL_ON_EXIT_OPTION: &str = "--kill-on-exit";
/// Placeholder recorded in `tracer_options` instead of the host-specific spool path.
pub const SPOOL_PLACEHOLDER: &str = "<spool>";
/// Poll interval while waiting for the tracer during the kill grace period.
const GRACE_POLL: Duration = Duration::from_millis(10);
/// How long to wait for the stderr reader after the tracer was reaped.
const STDERR_DRAIN_WAIT: Duration = Duration::from_secs(2);
/// Maximum bytes of an errno token quoted in a launch-failure reason.
const MAX_ERRNO_BYTES: usize = 32;
/// How long to wait, after a suspend returned, for the `SIGCONT` that shows Runfoil was
/// really stopped and continued (and not spared because its process group is orphaned).
const CONTINUE_SIGNAL_WAIT: Duration = Duration::from_millis(200);

/// Result of a capture that produced evidence.
#[derive(Debug, Clone, PartialEq)]
pub struct CaptureOutcome {
    /// Imported, redacted evidence with `capture.live` filled in. Not yet written anywhere.
    pub document: EvidenceDocument,
    /// Why the capture ended (also in `document.capture.live.completion`).
    pub completion: CompletionReason,
    /// Exit semantics of the traced root process from its exit record in the trace (also in
    /// `document.capture.live.child_exit`). `None` when the trace has no root process.
    pub child_exit: Option<ChildExit>,
    /// Tracer messages (`strace: …`), redacted, sanitized, at most
    /// [`crate::MAX_DIAGNOSTIC_LINES`] lines of at most [`crate::MAX_DIAGNOSTIC_LINE_BYTES`]
    /// bytes. Routine `Process N attached/detached` lines are counted but not kept.
    pub tracer_diagnostics: Vec<String>,
    /// Number of tracer message lines seen, including those not kept.
    pub tracer_diagnostics_total: u64,
    /// Tracer's own exit code (`None` when it was killed by a signal). Informational only:
    /// it is not the traced program's exit status.
    pub tracer_exit_code: Option<i32>,
    /// Tracer that was used.
    pub tracer_path: PathBuf,
    /// Operational notes (fixed templates), e.g. a spool directory that could not be removed.
    pub notes: Vec<String>,
}

impl CaptureOutcome {
    /// Runfoil exit code for this outcome: `0` when the capture ran to completion
    /// (`child_exited`), `4` when it was stopped early or the tracer failed (partial evidence
    /// is still written). The traced program's own exit status never affects it.
    pub fn exit_code(&self) -> i32 {
        exit_code_for(self.completion)
    }
}

/// Runfoil exit code for a completion reason: `0` for `child_exited`, `4` otherwise.
pub fn exit_code_for(completion: CompletionReason) -> i32 {
    match completion {
        CompletionReason::ChildExited => 0,
        CompletionReason::Timeout
        | CompletionReason::OutputLimit
        | CompletionReason::Interrupted
        | CompletionReason::TracerFailed => 4,
    }
}

/// Exact tracer options recorded in evidence (the spool path is replaced by
/// [`SPOOL_PLACEHOLDER`]).
pub fn tracer_options(kill_on_exit: bool) -> Vec<String> {
    let mut v: Vec<String> = TRACER_BASE_OPTIONS.iter().map(|s| s.to_string()).collect();
    v.push("-o".to_string());
    v.push(SPOOL_PLACEHOLDER.to_string());
    if kill_on_exit {
        v.push(KILL_ON_EXIT_OPTION.to_string());
    }
    v
}

/// Program and arguments as recorded (before redaction, which the importer applies with the
/// same redactor as the events): lossy UTF-8, bounded in count and size.
///
/// Returns the elements and, for each element, whether it was cut at
/// [`MAX_ARGV_ELEMENT_BYTES`]. The importer redacts cut elements with the tail rules for
/// cut text ([`import_live_reader`]), so a URL password or a known token prefix that runs
/// into the cut is removed too. The trailing count marker is never cut.
pub(crate) fn recorded_argv(program: &OsStr, args: &[OsString]) -> (Vec<String>, Vec<bool>) {
    let total = args.len().saturating_add(1);
    let cap = total.min(MAX_ARGV_ELEMENTS.saturating_add(1));
    let mut out = Vec::with_capacity(cap);
    let mut cut = Vec::with_capacity(cap);
    let all = std::iter::once(program).chain(args.iter().map(OsString::as_os_str));
    for a in all.take(MAX_ARGV_ELEMENTS) {
        let s = a.to_string_lossy();
        let kept = truncate_bytes(&s, MAX_ARGV_ELEMENT_BYTES);
        cut.push(kept.len() < s.len());
        out.push(kept.to_string());
    }
    if total > MAX_ARGV_ELEMENTS {
        out.push(format!(
            "[runfoil: {} more arguments not recorded]",
            total - MAX_ARGV_ELEMENTS
        ));
        cut.push(false);
    }
    (out, cut)
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// Exit semantics of a root process record.
pub(crate) fn child_exit_of(root: &ProcessRecord) -> ChildExit {
    match &root.exit {
        Some(e) => ChildExit {
            kind: e.kind,
            code: e.code,
            signal: e.signal.clone(),
            event: Some(e.event.clone()),
        },
        None => ChildExit {
            kind: ExitKind::Unknown,
            code: None,
            signal: None,
            event: None,
        },
    }
}

/// True when the root process has at least one completed exec event: the program was
/// executed, even when the event does not name the image (for example an exec whose entry
/// line was printed under another thread ID and whose result is an orphan resume line).
pub(crate) fn root_launched(doc: &EvidenceDocument, root: &ProcessRecord) -> bool {
    root.exec_events
        .iter()
        .filter_map(|id| doc.event(id))
        .any(|ev| ev.outcome == Outcome::Completed)
}

/// True when the import stopped at a parser limit before the end of the spool: the input
/// byte limit, the event limit or the evidence size budget.
pub(crate) fn import_hit_limit(doc: &EvidenceDocument) -> bool {
    doc.accounting.truncated
        && matches!(
            doc.accounting.stop_reason,
            StopReason::LimitMaxInputBytes
                | StopReason::LimitMaxEvents
                | StopReason::LimitMaxEvidenceBytes
        )
}

/// When the trace shows that the root process never executed the program (every exec
/// attempt failed and the process exited), a launch-failure reason.
pub(crate) fn exec_failure_in_trace(doc: &EvidenceDocument) -> Option<String> {
    let root = doc.processes.first()?;
    if root.executable.is_some() || root.exit.is_none() || root.exec_events.is_empty() {
        return None;
    }
    let mut last_errno = None;
    for id in &root.exec_events {
        let ev = doc.event(id)?;
        if ev.outcome != Outcome::Failed {
            return None;
        }
        last_errno = ev.errno();
    }
    let errno = last_errno.map_or_else(
        || "an unknown error".to_string(),
        |e| truncate_bytes(&sanitize_terminal(e), MAX_ERRNO_BYTES).to_string(),
    );
    Some(format!(
        "the program could not be executed: exec failed with {errno}"
    ))
}

/// Stops the capture group and reaps the tracer.
struct TracerGuard {
    child: Child,
    pgid: u32,
    reaped: bool,
}

impl TracerGuard {
    /// `SIGTERM` to the group, up to `grace` for the tracer to exit, then `SIGKILL` to
    /// whatever is left in the group, then reap.
    fn stop(&mut self, grace: Duration) -> io::Result<ExitStatus> {
        let term = signal_group(self.pgid, GroupSignal::Term);
        if term.is_err() {
            // The group could not be signalled (for example it is already gone); make sure
            // the tracer itself is asked to stop.
            let _ = self.child.kill();
        }
        let deadline = Instant::now().checked_add(grace);
        let mut status = None;
        loop {
            if let Some(s) = self.child.try_wait()? {
                status = Some(s);
                break;
            }
            if deadline.is_none_or(|d| Instant::now() >= d) {
                break;
            }
            thread::sleep(GRACE_POLL);
        }
        // Members that ignored SIGTERM (or outlived the tracer) are killed now.
        let _ = signal_group(self.pgid, GroupSignal::Kill);
        let status = match status {
            Some(s) => s,
            None => {
                let _ = self.child.kill();
                self.child.wait()?
            }
        };
        self.reaped = true;
        Ok(status)
    }
}

impl Drop for TracerGuard {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = signal_group(self.pgid, GroupSignal::Kill);
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// How supervision ended.
struct Supervised {
    stop: Option<CompletionReason>,
    status: ExitStatus,
    wall: Duration,
    /// The tracer exited by itself while (or after) the interrupt flag was set, for example
    /// because the same `SIGTERM` reached Runfoil and the tracer.
    late_interrupt: bool,
    /// Number of times the capture was suspended (`SIGTSTP`).
    suspensions: u64,
}

/// Suspends the capture until Runfoil is continued: pauses the tracer with `SIGSTOP` (its
/// tracees then wait at their next system-call stop, without receiving any signal), stops
/// Runfoil itself exactly as the default action of `SIGTSTP` would
/// ([`stop_as_job_control`]), and resumes the tracer once that returns.
///
/// When Runfoil's process group is orphaned the kernel discards that `SIGTSTP`, as it would
/// for a program without a handler, so nothing stays stopped: the tracer is resumed at once
/// and supervision (`--timeout`, the trace-size limit) goes on. Returns whether Runfoil was
/// actually stopped, judged by the `SIGCONT` that continued it.
fn suspend_capture(tracer_pid: u32) -> bool {
    let continued = Arc::new(AtomicBool::new(false));
    let cont_id = signal_hook::flag::register(libc::SIGCONT, Arc::clone(&continued)).ok();
    let _ = signal_tracer(tracer_pid, TracerSignal::Stop);
    // Returns once this process is continued, or at once when the stop was discarded.
    let stopped = match stop_as_job_control() {
        Err(_) => false,
        // Without the SIGCONT flag there is no way to tell; count the request.
        Ok(()) if cont_id.is_none() => true,
        Ok(()) => {
            let start = Instant::now();
            while !continued.load(Ordering::SeqCst) && start.elapsed() < CONTINUE_SIGNAL_WAIT {
                thread::sleep(GRACE_POLL);
            }
            continued.load(Ordering::SeqCst)
        }
    };
    let _ = signal_tracer(tracer_pid, TracerSignal::Cont);
    if let Some(id) = cont_id {
        signal_hook::low_level::unregister(id);
    }
    stopped
}

fn supervise(
    guard: &mut TracerGuard,
    opts: &CaptureOptions,
    flags: &Flags<'_>,
    spool: &SpoolDir,
    start: Instant,
) -> Result<Supervised, CaptureError> {
    let deadline = opts.timeout.and_then(|t| start.checked_add(t));
    let mut suspensions = 0u64;
    loop {
        if let Some(status) = guard.child.try_wait().map_err(CaptureError::Io)? {
            guard.reaped = true;
            let wall = start.elapsed();
            // The tracer exited on its own. With `-f` every traced process has ended; any
            // member left in the group was not traced and is outside the capture.
            let _ = signal_group(guard.pgid, GroupSignal::Kill);
            return Ok(Supervised {
                stop: None,
                status,
                wall,
                late_interrupt: flags.interrupt.load(Ordering::SeqCst),
                suspensions,
            });
        }
        let now = Instant::now();
        let stop = if flags.interrupt.load(Ordering::SeqCst) {
            Some(CompletionReason::Interrupted)
        } else if spool.len() > opts.max_trace_bytes {
            Some(CompletionReason::OutputLimit)
        } else if deadline.is_some_and(|d| now >= d) {
            Some(CompletionReason::Timeout)
        } else {
            None
        };
        if let Some(reason) = stop {
            let status = guard
                .stop(opts.kill_grace.min(MAX_KILL_GRACE))
                .map_err(CaptureError::Io)?;
            return Ok(Supervised {
                stop: Some(reason),
                status,
                wall: start.elapsed(),
                late_interrupt: false,
                suspensions,
            });
        }
        if flags.suspend.swap(false, Ordering::SeqCst) {
            if suspend_capture(guard.child.id()) {
                suspensions = suspensions.saturating_add(1);
            }
            // Check the tracer, the flags and the limits again right away.
            continue;
        }
        let nap = deadline.map_or(POLL_INTERVAL, |d| {
            d.saturating_duration_since(now)
                .min(POLL_INTERVAL)
                .max(Duration::from_millis(1))
        });
        thread::sleep(nap);
    }
}

fn map_launch_spawn_error(tracer: &std::path::Path, e: io::Error) -> CaptureError {
    match e.kind() {
        io::ErrorKind::NotFound => CaptureError::TracerNotFound {
            requested: Some(tracer.to_path_buf()),
        },
        io::ErrorKind::PermissionDenied => CaptureError::TracerUnusable {
            path: tracer.to_path_buf(),
            reason: "cannot be started: permission denied".to_string(),
        },
        io::ErrorKind::InvalidInput => CaptureError::LaunchFailed {
            reason: "the program or an argument contains a NUL byte".to_string(),
            tracer_diagnostics: Vec::new(),
        },
        _ => CaptureError::Io(e),
    }
}

/// Runs one live capture.
///
/// Resolves and probes the tracer, creates the private spool, launches
/// `TRACER -f -ttt -T -y -s 256 -o SPOOL [--kill-on-exit] -- PROGRAM ARGS…` as the leader of
/// a new process group (standard input and output inherited, standard error split into
/// program output and tracer diagnostics), supervises it every [`POLL_INTERVAL`] against
/// `interrupt`, the spool size limit and the wall-time limit, stops and reaps the group when
/// needed, imports at most `max_trace_bytes` of the spool, and removes the spool directory on
/// every path.
///
/// `interrupt` is typically registered with [`crate::InterruptHandler::install`]; setting it
/// from any thread stops the capture with completion `interrupted`.
///
/// Before the tracer starts, stale spool directories that Runfoil processes which no longer
/// exist left in the same spool parent are removed (same user only; see `docs/CAPTURE.md`),
/// and on Linux the tracer is tied to this process's lifetime with
/// `prctl(PR_SET_PDEATHSIG, SIGKILL)`. The tracer is spawned from the calling thread, and
/// this function returns only after the tracer was reaped.
///
/// # Errors
///
/// [`CaptureError`] when no evidence could be produced: the tracer is missing or unusable,
/// ptrace was denied, the program could not be launched, or the spool failed. Early stops
/// (timeout, output limit, interrupt) and tracer failures are *not* errors: they return an
/// outcome with partial evidence and the corresponding completion reason.
pub fn capture(
    opts: &CaptureOptions,
    interrupt: Arc<AtomicBool>,
) -> Result<CaptureOutcome, CaptureError> {
    capture_with_suspend(opts, interrupt, Arc::new(AtomicBool::new(false)))
}

/// [`capture`] with job control: `suspend` is typically registered with
/// [`crate::SuspendHandler::install`] (`SIGTSTP`).
///
/// When the flag is set during supervision, the supervisor clears it, sends `SIGSTOP` to
/// the tracer (every tracee then waits at its next system-call stop; no signal is sent to
/// the traced program), stops this process as the default action of `SIGTSTP` would, and
/// after this process is continued sends `SIGCONT` to the tracer. When this process's
/// process group is orphaned, the kernel discards that stop (as for any program), and the
/// tracer is resumed at once. Wall time keeps running while suspended, so the time counts
/// toward the timeout. A flag that is already set when supervision starts (set
/// while the tracer was resolved and probed) is acted on at the first check; a flag set
/// after supervision ended is left as it is.
///
/// # Errors
///
/// As [`capture`].
pub fn capture_with_suspend(
    opts: &CaptureOptions,
    interrupt: Arc<AtomicBool>,
    suspend: Arc<AtomicBool>,
) -> Result<CaptureOutcome, CaptureError> {
    if opts.program.is_empty() {
        return Err(CaptureError::LaunchFailed {
            reason: "the program name is empty".to_string(),
            tracer_diagnostics: Vec::new(),
        });
    }
    let tracer = resolve_tracer(opts.strace.as_deref())?;
    let info = inspect_tracer(&tracer)?;
    let mut spool = SpoolDir::create(opts.spool_parent.as_deref()).map_err(CaptureError::Spool)?;
    let sweep = spool.remove_stale_siblings();
    let flags = Flags {
        interrupt: &interrupt,
        suspend: &suspend,
    };
    let result = run_with_spool(opts, &flags, &info, &spool);
    let removal = spool.remove();
    let mut outcome = result?;
    if sweep.removed > 0 {
        outcome.notes.push(format!(
            "removed {} stale spool director{} left by Runfoil processes that no longer exist",
            sweep.removed,
            if sweep.removed == 1 { "y" } else { "ies" }
        ));
    }
    if sweep.failed > 0 {
        outcome.notes.push(format!(
            "{} stale spool director{} of Runfoil processes that no longer exist could not be \
             removed",
            sweep.failed,
            if sweep.failed == 1 { "y" } else { "ies" }
        ));
    }
    if let Err(e) = removal {
        outcome.notes.push(format!(
            "the spool directory {} could not be removed ({}); remove it manually",
            sanitize_terminal(&spool.dir().display().to_string()),
            e.kind()
        ));
    }
    Ok(outcome)
}

/// The flags a capture is supervised against.
struct Flags<'a> {
    interrupt: &'a AtomicBool,
    suspend: &'a AtomicBool,
}

fn run_with_spool(
    opts: &CaptureOptions,
    flags: &Flags<'_>,
    info: &TracerInfo,
    spool: &SpoolDir,
) -> Result<CaptureOutcome, CaptureError> {
    let mut cmd = Command::new(&info.path);
    cmd.args(TRACER_BASE_OPTIONS).arg("-o").arg(spool.file());
    if info.kill_on_exit {
        cmd.arg(KILL_ON_EXIT_OPTION);
    }
    cmd.arg("--")
        .arg(&opts.program)
        .args(&opts.args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::piped())
        .process_group(0);
    // Linux: the kernel kills the tracer if Runfoil dies without stopping the capture.
    die_with_parent(&mut cmd);

    let start = Instant::now();
    let mut child = cmd
        .spawn()
        .map_err(|e| map_launch_spawn_error(&info.path, e))?;
    let pgid = child.id();
    let splitter = Arc::new(Mutex::new(Splitter::new(opts.redaction)));
    let stderr_pipe = child.stderr.take();
    let mut guard = TracerGuard {
        child,
        pgid,
        reaped: false,
    };
    let reader = match stderr_pipe {
        Some(pipe) => Some(
            stderr::spawn_reader(pipe, Arc::clone(&splitter), opts.forward_stderr)
                .map_err(CaptureError::Io)?,
        ),
        None => None,
    };

    let sup = supervise(&mut guard, opts, flags, spool, start)?;
    drop(guard);

    let mut notes = Vec::new();
    if sup.suspensions > 0 {
        notes.push(format!(
            "the capture was suspended {} time{} (SIGTSTP); the wall time includes the time \
             spent suspended",
            sup.suspensions,
            if sup.suspensions == 1 { "" } else { "s" }
        ));
    }
    if let Some(rx) = reader
        && rx.recv_timeout(STDERR_DRAIN_WAIT).is_err()
    {
        notes.push(
            "the standard error stream stayed open after the tracer exited (a process \
             outside the capture group may hold it); diagnostics may be incomplete"
                .to_string(),
        );
    }
    let diag = stderr::snapshot(&splitter);

    let spool_len = spool.len();
    let (argv, argv_cut) = recorded_argv(&opts.program, &opts.args);
    let live = LiveCaptureInfo {
        argv,
        completion: CompletionReason::TracerFailed,
        child_exit: None,
        wall_time_ms: millis(sup.wall),
        timeout_ms: opts.timeout.map(millis),
        max_trace_bytes: opts.max_trace_bytes,
        tracer_version: info.version.clone(),
        tracer_options: tracer_options(info.kill_on_exit),
        platform: Platform {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
        },
    };
    let import_opts = ImportOptions {
        limits: opts.effective_limits(),
        redaction: opts.redaction,
        source_kind: SourceKind::LiveCapture,
        source_name: None,
        created_at: opts.created_at.clone(),
        live: Some(live),
    };
    let file = spool.open_for_import().map_err(CaptureError::Spool)?;
    let mut document = match import_live_reader(file, Some(spool_len), &import_opts, &argv_cut) {
        Ok(doc) => doc,
        Err(ImportError::Read(e)) => return Err(CaptureError::Spool(e)),
    };

    let completion = decide(
        &document,
        &diag,
        sup.stop,
        spool_len > opts.max_trace_bytes,
        sup.late_interrupt,
    )?;
    let child_exit = document.processes.first().map(child_exit_of);
    if let Some(live) = document.capture.live.as_mut() {
        live.completion = completion;
        live.child_exit = child_exit.clone();
    }
    Ok(CaptureOutcome {
        document,
        completion,
        child_exit,
        tracer_diagnostics: diag.lines,
        tracer_diagnostics_total: diag.total,
        tracer_exit_code: sup.status.code(),
        tracer_path: info.path.clone(),
        notes,
    })
}

/// Decides between an error (no evidence) and a completion reason.
///
/// * The program was launched when the root process has a completed exec event
///   ([`root_launched`]).
/// * If it was not: a ptrace-denial message → [`CaptureError::PtraceDenied`]; a
///   launch-failure message, or a trace in which every exec attempt of the root failed →
///   [`CaptureError::LaunchFailed`].
/// * Otherwise the stop reason Runfoil caused wins (`interrupted`, `output_limit`,
///   `timeout`). After a natural tracer exit: a spool larger than the limit, or an import
///   that stopped at a parser limit (input bytes, events, evidence size budget), is
///   `output_limit`; a trace without a root process, without a successful exec, or without
///   the root's exit record is `tracer_failed`; else `child_exited`.
/// * `late_interrupt` (the interrupt flag was set when the tracer had already exited by
///   itself, for example because the same `SIGTERM` reached both) turns `output_limit` and
///   `tracer_failed` into `interrupted`; a complete trace stays `child_exited`.
pub(crate) fn decide(
    doc: &EvidenceDocument,
    diag: &Diagnostics,
    stop: Option<CompletionReason>,
    over_limit: bool,
    late_interrupt: bool,
) -> Result<CompletionReason, CaptureError> {
    let root = doc.processes.first();
    let launched = root.is_some_and(|p| root_launched(doc, p));
    if !launched {
        if let Some(msg) = &diag.ptrace_denied {
            return Err(CaptureError::PtraceDenied {
                tracer_message: msg.clone(),
                yama_ptrace_scope: read_yama_ptrace_scope(),
                tracer_diagnostics: diag.lines.clone(),
            });
        }
        let reason = diag.launch_failed.clone().or_else(|| {
            if stop.is_none() {
                exec_failure_in_trace(doc)
            } else {
                None
            }
        });
        if let Some(reason) = reason {
            return Err(CaptureError::LaunchFailed {
                reason,
                tracer_diagnostics: diag.lines.clone(),
            });
        }
    }
    let natural = if over_limit || import_hit_limit(doc) {
        CompletionReason::OutputLimit
    } else if !launched || root.is_some_and(|p| p.exit.is_none()) {
        CompletionReason::TracerFailed
    } else {
        CompletionReason::ChildExited
    };
    Ok(match stop {
        Some(reason) => reason,
        None if late_interrupt && natural != CompletionReason::ChildExited => {
            CompletionReason::Interrupted
        }
        None => natural,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use runfoil_strace::import_bytes;

    fn doc(text: &str) -> EvidenceDocument {
        import_bytes(text.as_bytes(), &ImportOptions::default())
    }

    const OK: &str = "10  1.000001 execve(\"/bin/x\", [\"x\"], 0x1 /* 1 vars */) = 0 <0.000100>\n\
                      10  1.000002 exit_group(3) = ?\n\
                      10  1.000003 +++ exited with 3 +++\n";
    const NO_EXIT: &str =
        "10  1.000001 execve(\"/bin/x\", [\"x\"], 0x1 /* 1 vars */) = 0 <0.000100>\n";
    const EXEC_FAIL: &str = "10  1.000001 execve(\"/bin/x\", [\"x\"], 0x1 /* 1 vars */) = -1 EACCES (Permission denied) <0.000100>\n\
                             10  1.000003 +++ exited with 1 +++\n";

    fn diag_with(ptrace: bool, launch: bool) -> Diagnostics {
        Diagnostics {
            lines: vec!["strace: x".into()],
            total: 1,
            ptrace_denied: ptrace
                .then(|| "strace: ptrace(PTRACE_TRACEME): Operation not permitted".into()),
            launch_failed: launch.then(|| "strace: Can't stat 'x': No such file".into()),
        }
    }

    #[test]
    fn decision_table() {
        let d0 = Diagnostics::default();
        assert_eq!(
            decide(&doc(OK), &d0, None, false, false).unwrap(),
            CompletionReason::ChildExited
        );
        assert_eq!(
            decide(&doc(OK), &d0, None, true, false).unwrap(),
            CompletionReason::OutputLimit
        );
        for r in [
            CompletionReason::Interrupted,
            CompletionReason::Timeout,
            CompletionReason::OutputLimit,
        ] {
            assert_eq!(decide(&doc(OK), &d0, Some(r), false, false).unwrap(), r);
        }
        assert_eq!(
            decide(&doc(NO_EXIT), &d0, None, false, false).unwrap(),
            CompletionReason::TracerFailed
        );
        assert_eq!(
            decide(&doc(""), &d0, None, false, false).unwrap(),
            CompletionReason::TracerFailed
        );
        assert_eq!(
            decide(&doc(""), &d0, Some(CompletionReason::Timeout), false, false).unwrap(),
            CompletionReason::Timeout
        );
        // Launched programs ignore tracer-looking lines.
        assert_eq!(
            decide(&doc(OK), &diag_with(true, true), None, false, false).unwrap(),
            CompletionReason::ChildExited
        );
        assert!(matches!(
            decide(&doc(""), &diag_with(true, true), None, false, false),
            Err(CaptureError::PtraceDenied { .. })
        ));
        assert!(matches!(
            decide(
                &doc(""),
                &diag_with(false, true),
                Some(CompletionReason::Timeout),
                false,
                false
            ),
            Err(CaptureError::LaunchFailed { .. })
        ));
        match decide(&doc(EXEC_FAIL), &d0, None, false, false) {
            Err(CaptureError::LaunchFailed { reason, .. }) => assert!(reason.contains("EACCES")),
            other => panic!("{other:?}"),
        }
        // A trace-only exec failure is not claimed while Runfoil itself stopped the capture.
        assert_eq!(
            decide(
                &doc(EXEC_FAIL),
                &d0,
                Some(CompletionReason::Interrupted),
                false,
                false
            )
            .unwrap(),
            CompletionReason::Interrupted
        );
    }

    /// FS-6: the tracer exited by itself while the interrupt flag was set (the same signal
    /// reached Runfoil and the tracer). An incomplete trace is `interrupted`, not
    /// `tracer_failed`; a complete trace stays `child_exited`.
    #[test]
    fn late_interrupt_is_recorded_as_interrupted() {
        let d0 = Diagnostics::default();
        for text in [NO_EXIT, ""] {
            assert_eq!(
                decide(&doc(text), &d0, None, false, true).unwrap(),
                CompletionReason::Interrupted,
                "{text:?}"
            );
            assert_eq!(
                decide(&doc(text), &d0, None, false, false).unwrap(),
                CompletionReason::TracerFailed
            );
        }
        assert_eq!(
            decide(&doc(OK), &d0, None, false, true).unwrap(),
            CompletionReason::ChildExited
        );
        // Interrupt takes precedence over the output limit.
        assert_eq!(
            decide(&doc(OK), &d0, None, true, true).unwrap(),
            CompletionReason::Interrupted
        );
        // A stop Runfoil caused itself is kept.
        assert_eq!(
            decide(
                &doc(NO_EXIT),
                &d0,
                Some(CompletionReason::Timeout),
                false,
                true
            )
            .unwrap(),
            CompletionReason::Timeout
        );
    }

    /// RC-3: an exec whose result line has no matching entry line (an orphan resume, as
    /// printed for an exec from a non-leader thread) is a completed exec without a path. The
    /// program was launched, so a complete trace is `child_exited`, not `tracer_failed`.
    #[test]
    fn completed_exec_without_a_path_counts_as_launched() {
        let d0 = Diagnostics::default();
        let orphan = "10  1.000001 <... execve resumed>) = 0 <0.000100>\n\
                      10  1.000002 exit_group(0) = ?\n\
                      10  1.000003 +++ exited with 0 +++\n";
        let d = doc(orphan);
        let root = &d.processes[0];
        assert!(root.executable.is_none());
        assert!(root_launched(&d, root));
        assert_eq!(
            decide(&d, &d0, None, false, false).unwrap(),
            CompletionReason::ChildExited
        );
        // The thread-exec trace from the review: a worker thread executes the new image
        // and strace prints the result under the leader's PID.
        let thread_exec = "300 execve(\"/usr/bin/mt\", [\"mt\"], 0x7ffd /* 1 vars */) = 0\n\
            300 clone(child_stack=0x7f00, flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM|CLONE_SETTLS|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID, parent_tid=[301], tls=0x7f, child_tidptr=0x7f) = 301\n\
            300 futex(0x7f10, FUTEX_WAIT_BITSET_PRIVATE, 0, NULL, FUTEX_BITSET_MATCH_ANY <unfinished ...>\n\
            301 execve(\"/tmp/.x/payload\", [\"payload\"], 0x7ffd /* 1 vars */ <unfinished ...>\n\
            300 +++ superseded by execve in pid 301 +++\n\
            300 <... execve resumed>) = 0\n\
            300 openat(AT_FDCWD, \"/etc/hostname\", O_RDONLY) = 3\n\
            300 exit_group(0) = ?\n\
            300 +++ exited with 0 +++\n";
        assert_eq!(
            decide(&doc(thread_exec), &d0, None, false, false).unwrap(),
            CompletionReason::ChildExited
        );
        // Only failed or unfinished execs: not launched.
        let unfinished =
            "10  1.000001 execve(\"/bin/x\", [\"x\"], 0x1 /* 1 vars */ <unfinished ...>\n";
        let d = doc(unfinished);
        assert!(!root_launched(&d, &d.processes[0]));
        assert_eq!(
            decide(&d, &d0, None, false, false).unwrap(),
            CompletionReason::TracerFailed
        );
    }

    /// An import that stopped at a parser limit (here the event limit, the same path as the
    /// evidence size budget) is `output_limit`: the trace is complete but the evidence is
    /// not, so the root's exit record may be missing from it.
    #[test]
    fn import_limit_truncation_is_output_limit() {
        let d0 = Diagnostics::default();
        let opts = ImportOptions {
            limits: runfoil_core::limits::ParseLimits {
                max_events: 1,
                ..Default::default()
            },
            ..ImportOptions::default()
        };
        let d = import_bytes(OK.as_bytes(), &opts);
        assert!(d.accounting.truncated);
        assert_eq!(d.accounting.stop_reason, StopReason::LimitMaxEvents);
        assert!(import_hit_limit(&d));
        assert_eq!(
            decide(&d, &d0, None, false, false).unwrap(),
            CompletionReason::OutputLimit
        );
        assert!(!import_hit_limit(&doc(OK)));
    }

    #[test]
    fn child_exit_from_root_record() {
        let d = doc(OK);
        let ce = child_exit_of(&d.processes[0]);
        assert_eq!((ce.kind, ce.code), (ExitKind::Exited, Some(3)));
        assert!(ce.event.is_some());
        let d = doc(NO_EXIT);
        let ce = child_exit_of(&d.processes[0]);
        assert_eq!(
            (ce.kind, ce.code, ce.event),
            (ExitKind::Unknown, None, None)
        );
        let d = doc(
            "10  1.000001 execve(\"/bin/x\", [\"x\"], 0x1 /* 1 vars */) = 0\n10  1.2 +++ killed by SIGKILL +++\n",
        );
        let ce = child_exit_of(&d.processes[0]);
        assert_eq!(ce.kind, ExitKind::Killed);
        assert_eq!(ce.signal.as_deref(), Some("SIGKILL"));
    }

    #[test]
    fn recorded_live_lists_fit_the_verifier_ceilings() {
        // The verifier refuses more entries before parsing a document
        // (runfoil_evidence::MAX_LIVE_*), so the capture must never record more.
        let args: Vec<OsString> = (0..MAX_ARGV_ELEMENTS * 2)
            .map(|i| OsString::from(i.to_string()))
            .collect();
        let (v, _) = recorded_argv(OsStr::new("p"), &args);
        assert_eq!(v.len(), MAX_ARGV_ELEMENTS + 1);
        assert!(v.len() <= runfoil_evidence::MAX_LIVE_ARGV_ELEMENTS);
        for kill_on_exit in [false, true] {
            assert!(
                tracer_options(kill_on_exit).len() <= runfoil_evidence::MAX_LIVE_TRACER_OPTIONS
            );
        }
    }

    #[test]
    fn argv_bounds() {
        let args: Vec<OsString> = (0..MAX_ARGV_ELEMENTS - 1)
            .map(|i| OsString::from(i.to_string()))
            .collect();
        let (v, cut) = recorded_argv(OsStr::new("p"), &args);
        assert_eq!(v.len(), MAX_ARGV_ELEMENTS);
        assert_eq!(cut, vec![false; MAX_ARGV_ELEMENTS]);
        assert!(!v.last().unwrap().starts_with("[runfoil"));
        let args: Vec<OsString> = (0..MAX_ARGV_ELEMENTS + 4)
            .map(|i| OsString::from(i.to_string()))
            .collect();
        let (v, cut) = recorded_argv(OsStr::new("p"), &args);
        assert_eq!(v.len(), MAX_ARGV_ELEMENTS + 1);
        assert_eq!(cut, vec![false; MAX_ARGV_ELEMENTS + 1]);
        assert_eq!(
            v.last().unwrap(),
            "[runfoil: 5 more arguments not recorded]"
        );
        let long = OsString::from("é".repeat(MAX_ARGV_ELEMENT_BYTES));
        let (v, cut) = recorded_argv(&long, &[]);
        assert!(v[0].len() <= MAX_ARGV_ELEMENT_BYTES);
        assert!(v[0].len() >= MAX_ARGV_ELEMENT_BYTES - 1);
        assert_eq!(cut, vec![true]);
        use std::os::unix::ffi::OsStringExt;
        let (v, cut) = recorded_argv(OsStr::new("p"), &[OsString::from_vec(vec![b'a', 0xff])]);
        assert_eq!(v[1], "a\u{fffd}");
        assert_eq!(cut, vec![false, false]);
        // Exactly at the bound: kept whole, not cut; one byte more: cut.
        let at = OsString::from("x".repeat(MAX_ARGV_ELEMENT_BYTES));
        let over = OsString::from("x".repeat(MAX_ARGV_ELEMENT_BYTES + 1));
        let (v, cut) = recorded_argv(OsStr::new("p"), &[at, over]);
        assert_eq!(v[1].len(), MAX_ARGV_ELEMENT_BYTES);
        assert_eq!(v[2].len(), MAX_ARGV_ELEMENT_BYTES);
        assert_eq!(cut, vec![false, false, true]);
    }

    #[test]
    fn options_and_exit_codes() {
        assert_eq!(
            tracer_options(true),
            [
                "-f",
                "-ttt",
                "-T",
                "-y",
                "-s",
                "256",
                "-o",
                "<spool>",
                "--kill-on-exit"
            ]
        );
        assert_eq!(tracer_options(false).len(), 8);
        assert_eq!(exit_code_for(CompletionReason::ChildExited), 0);
        for r in [
            CompletionReason::Timeout,
            CompletionReason::OutputLimit,
            CompletionReason::Interrupted,
            CompletionReason::TracerFailed,
        ] {
            assert_eq!(exit_code_for(r), 4);
        }
        assert_eq!(millis(Duration::from_secs(u64::MAX)), u64::MAX);
    }

    mod props {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn recorded_argv_is_bounded(
                args in proptest::collection::vec(".{0,40}", 0..40),
                program in ".{0,40}",
            ) {
                let os: Vec<OsString> = args.iter().map(OsString::from).collect();
                let (v, cut) = recorded_argv(OsStr::new(&program), &os);
                prop_assert_eq!(v.len(), args.len() + 1);
                prop_assert_eq!(cut.len(), v.len());
                prop_assert_eq!(&v[0], &program);
                for a in &v {
                    prop_assert!(a.len() <= MAX_ARGV_ELEMENT_BYTES);
                }
            }

            #[test]
            fn decide_never_panics_and_is_consistent(
                text in proptest::collection::vec(any::<u8>(), 0..400),
                stop in proptest::option::of(prop_oneof![
                    Just(CompletionReason::Interrupted),
                    Just(CompletionReason::Timeout),
                    Just(CompletionReason::OutputLimit),
                ]),
                over in any::<bool>(),
                late in any::<bool>(),
            ) {
                let d = import_bytes(&text, &ImportOptions::default());
                if let Ok(c) = decide(&d, &Diagnostics::default(), stop, over, late) {
                    if let Some(s) = stop {
                        prop_assert_eq!(c, s);
                    } else if over && late {
                        prop_assert_eq!(c, CompletionReason::Interrupted);
                    } else if over {
                        prop_assert_eq!(c, CompletionReason::OutputLimit);
                    } else if late {
                        prop_assert_ne!(c, CompletionReason::TracerFailed);
                        prop_assert_ne!(c, CompletionReason::OutputLimit);
                    }
                }
            }
        }
    }
}
