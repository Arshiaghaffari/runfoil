//! Process-group signalling, interrupt and suspend handling, and the tracer's lifetime tie.
//!
//! The tracer is started as the leader of a new process group (`process_group(0)`), so the
//! traced program and every descendant that does not create its own group or session share
//! the tracer's process group ID.
//!
//! This module holds the crate's only `unsafe` code:
//!
//! * one `kill(2)` call (`kill_checked`), used to signal the capture group (negative
//!   process group ID), to stop and continue the unreaped tracer, and to probe with signal
//!   `0` whether the process that owned a stale spool directory still exists;
//! * on Linux, one `pre_exec` hook (`die_with_parent`) that sets
//!   `prctl(PR_SET_PDEATHSIG, SIGKILL)` in the forked tracer before it executes, so the
//!   kernel kills the tracer if Runfoil dies without running its stop sequence;
//! * `sigaction(2)` calls that read a signal's current disposition (`is_ignored`) and,
//!   while a suspend request is carried out, set `SIGTSTP` to its default action for one
//!   `raise(3)` and then restore the previous action (`stop_as_job_control`).
//!
//! [`InterruptHandler`] registers [`INTERRUPT_SIGNALS`] (`SIGINT`, `SIGTERM`, `SIGHUP`,
//! `SIGQUIT`, `SIGUSR1`, `SIGUSR2`, `SIGALRM`, `SIGVTALRM`, `SIGPROF`, `SIGXCPU`,
//! `SIGXFSZ`, and on Linux `SIGIO` and `SIGPWR`) with `signal-hook`'s safe
//! flag API, and [`SuspendHandler`] registers `SIGTSTP`. A signal that is ignored
//! (`SIG_IGN`) when the handler is installed, for example `SIGHUP` under `nohup` or
//! `SIGINT` and `SIGQUIT` for a background job of a non-interactive shell, is left ignored,
//! as Unix programs conventionally do; the tracer and the traced program then inherit it as
//! ignored. Because the capture group is not the terminal's foreground group, a terminal
//! `Ctrl-C`, `Ctrl-\` or `Ctrl-Z` reaches only Runfoil; Runfoil then stops, or suspends,
//! the capture itself.

use std::io;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use signal_hook::SigId;

/// Signal sent to the capture group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GroupSignal {
    /// `SIGTERM`: ask every member to exit.
    Term,
    /// `SIGKILL`: force every remaining member to exit.
    Kill,
}

impl GroupSignal {
    fn raw(self) -> libc::c_int {
        match self {
            GroupSignal::Term => libc::SIGTERM,
            GroupSignal::Kill => libc::SIGKILL,
        }
    }
}

/// Job-control signal sent to the (unreaped) tracer process only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TracerSignal {
    /// `SIGSTOP`: pause the tracer. Its tracees then pause at their next system-call stop,
    /// because each stop waits for the tracer.
    Stop,
    /// `SIGCONT`: resume the tracer, which resumes its tracees.
    Cont,
}

impl TracerSignal {
    fn raw(self) -> libc::c_int {
        match self {
            TracerSignal::Stop => libc::SIGSTOP,
            TracerSignal::Cont => libc::SIGCONT,
        }
    }
}

/// Validated `kill(2)`: `target` is a process ID (> 1) or a negated process group ID
/// (< -1); `0`, `-1`, `1`, this process's own ID and its negation are refused, so the call
/// can never address the caller's own group (`kill(0, …)`), init, the caller itself, or
/// every process the user may signal (`kill(-1, …)`).
#[allow(unsafe_code)]
fn kill_checked(target: libc::pid_t, sig: libc::c_int) -> io::Result<()> {
    let own = libc::pid_t::try_from(std::process::id()).ok();
    let magnitude = target.checked_abs();
    if magnitude.is_none_or(|m| m <= 1) || own.is_some_and(|p| magnitude == Some(p)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to signal this process or process group",
        ));
    }
    // SAFETY: `kill(2)` takes two plain integers and has no memory-safety preconditions.
    // The target was checked above: it names exactly one process (> 1) or one process
    // group (< -1) other than this process and its own group number.
    let rc = unsafe { libc::kill(target, sig) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn pid_of(pid: u32) -> io::Result<libc::pid_t> {
    libc::pid_t::try_from(pid)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "process ID too large"))
}

/// Sends `sig` to every process in process group `pgid`.
///
/// `pgid` must be the process ID of a child started with `process_group(0)` (it is then the
/// group's ID). Values `0` and `1` and this process's own ID are refused, so the call can
/// never target the caller's own group (`kill(0, …)`) or every process the user may signal
/// (`kill(-1, …)`). `ESRCH` (no such group: every member already exited) is returned as the
/// OS error; callers treat it as success.
pub(crate) fn signal_group(pgid: u32, sig: GroupSignal) -> io::Result<()> {
    if pgid <= 1 || pgid == std::process::id() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to signal this process group",
        ));
    }
    let target = pid_of(pgid)?
        .checked_neg()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid process group ID"))?;
    kill_checked(target, sig.raw())
}

/// Sends `SIGSTOP` or `SIGCONT` to the tracer process only.
///
/// `pid` must be the tracer, a child of this process that has not been reaped yet, so the
/// ID cannot have been reused by another process.
pub(crate) fn signal_tracer(pid: u32, sig: TracerSignal) -> io::Result<()> {
    kill_checked(pid_of(pid)?, sig.raw())
}

/// Whether a process with ID `pid` exists, probed with signal `0` (nothing is sent).
///
/// `Some(false)` only for `ESRCH`. A process of another user (`EPERM`) and a zombie count as
/// existing; `None` when the answer is unknown (refused target, other errors).
pub(crate) fn process_exists(pid: u32) -> Option<bool> {
    let pid = pid_of(pid).ok()?;
    match kill_checked(pid, 0) {
        Ok(()) => Some(true),
        Err(e) if e.raw_os_error() == Some(libc::EPERM) => Some(true),
        Err(e) if e.raw_os_error() == Some(libc::ESRCH) => Some(false),
        Err(_) => None,
    }
}

/// Ties the tracer started by `cmd` to the lifetime of this process (Linux only).
///
/// A `pre_exec` hook runs `prctl(PR_SET_PDEATHSIG, SIGKILL)` in the forked child before it
/// executes the tracer, so the kernel sends `SIGKILL` to the tracer when the thread that
/// spawned it dies. [`crate::capture`] spawns the tracer from the calling thread and does
/// not return before the tracer is reaped, so this fires only when Runfoil itself dies
/// without running its stop sequence (for example `SIGKILL`). With `--kill-on-exit`
/// (`PTRACE_O_EXITKILL`) the kernel then also kills every tracee.
///
/// If Runfoil died between `fork` and `prctl`, the hook sees a different parent and fails,
/// so the tracer never starts. The death signal is cleared by the kernel when the child
/// executes a set-user-ID or set-group-ID program or one with file capabilities; a
/// privileged tracer binary is therefore not covered.
///
/// On other systems this does nothing.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub(crate) fn die_with_parent(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;
    let parent = libc::pid_t::try_from(std::process::id()).ok();
    let hook = move || -> io::Result<()> {
        // SAFETY: `prctl(2)` with PR_SET_PDEATHSIG takes integer arguments only (the signal
        // number is passed as `unsigned long`, as the kernel expects), and `getppid(2)`
        // takes none; neither touches memory owned by Rust. Both are plain system calls and
        // async-signal-safe, so they may run in the forked child of a multithreaded process.
        // Nothing here allocates or takes a lock: the errors are built from raw OS error
        // numbers (`last_os_error` only reads errno).
        unsafe {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
                return Err(io::Error::last_os_error());
            }
            if parent.is_some_and(|p| libc::getppid() != p) {
                // Runfoil already died: do not start an unsupervised tracer.
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
        }
        Ok(())
    };
    // SAFETY: `pre_exec` requires the closure to be safe to run between `fork` and `exec`
    // in the child: `hook` only performs the async-signal-safe system calls above, does not
    // allocate, does not lock, and touches no state shared with other threads (it captures
    // one integer by value).
    unsafe {
        cmd.pre_exec(hook);
    }
}

/// Ties the tracer started by `cmd` to the lifetime of this process (Linux only; this is
/// the no-op used on other systems).
#[cfg(not(target_os = "linux"))]
pub(crate) fn die_with_parent(_cmd: &mut Command) {}

/// Signals that request a capture stop: `SIGINT` (`Ctrl-C`), `SIGTERM`, `SIGHUP`,
/// `SIGQUIT` (`Ctrl-\`), and every other signal whose default action would end Runfoil
/// without cleanup and that is not raised by a fault in Runfoil itself: `SIGUSR1`,
/// `SIGUSR2`, `SIGALRM`, `SIGVTALRM`, `SIGPROF`, `SIGXCPU`, `SIGXFSZ`, and on Linux `SIGIO`
/// (`SIGPOLL`) and `SIGPWR`.
///
/// Not handled: `SIGKILL` (cannot be caught); the fault signals `SIGSEGV`, `SIGBUS`,
/// `SIGILL`, `SIGFPE`, `SIGTRAP`, `SIGSYS` and `SIGABRT`, which report a failure of the
/// process itself; the Linux `SIGSTKFLT` and real-time signals, which nothing sends to a
/// process like Runfoil; and `SIGPIPE`, which the Rust runtime ignores in Runfoil (a closed
/// pipe is reported as a write error instead).
#[cfg(target_os = "linux")]
pub const INTERRUPT_SIGNALS: &[libc::c_int] = &[
    libc::SIGINT,
    libc::SIGTERM,
    libc::SIGHUP,
    libc::SIGQUIT,
    libc::SIGUSR1,
    libc::SIGUSR2,
    libc::SIGALRM,
    libc::SIGVTALRM,
    libc::SIGPROF,
    libc::SIGXCPU,
    libc::SIGXFSZ,
    libc::SIGIO,
    libc::SIGPWR,
];

/// Signals that request a capture stop: `SIGINT` (`Ctrl-C`), `SIGTERM`, `SIGHUP`,
/// `SIGQUIT` (`Ctrl-\`), and every other signal whose default action would end Runfoil
/// without cleanup and that is not raised by a fault in Runfoil itself: `SIGUSR1`,
/// `SIGUSR2`, `SIGALRM`, `SIGVTALRM`, `SIGPROF`, `SIGXCPU` and `SIGXFSZ`.
///
/// Not handled: `SIGKILL` (cannot be caught); the fault signals `SIGSEGV`, `SIGBUS`,
/// `SIGILL`, `SIGFPE`, `SIGTRAP`, `SIGSYS`, `SIGEMT` and `SIGABRT`, which report a failure
/// of the process itself; and `SIGPIPE`, which the Rust runtime ignores in Runfoil (a
/// closed pipe is reported as a write error instead).
#[cfg(not(target_os = "linux"))]
pub const INTERRUPT_SIGNALS: &[libc::c_int] = &[
    libc::SIGINT,
    libc::SIGTERM,
    libc::SIGHUP,
    libc::SIGQUIT,
    libc::SIGUSR1,
    libc::SIGUSR2,
    libc::SIGALRM,
    libc::SIGVTALRM,
    libc::SIGPROF,
    libc::SIGXCPU,
    libc::SIGXFSZ,
];

/// Signal that requests suspending the capture: `SIGTSTP` (`Ctrl-Z`).
pub const SUSPEND_SIGNAL: libc::c_int = libc::SIGTSTP;

/// Whether `sig` is currently ignored (`SIG_IGN`) by this process. `false` when the
/// disposition cannot be read.
#[allow(unsafe_code)]
pub(crate) fn is_ignored(sig: libc::c_int) -> bool {
    // SAFETY: an all-zero `sigaction` is a valid value of this plain C struct (a null
    // handler, an empty mask, no flags). `sigaction(2)` with a null new action only writes
    // the current action into `current`, which is a live, exclusively borrowed local of the
    // right type; it has no other memory effects.
    let current = unsafe {
        let mut current: libc::sigaction = std::mem::zeroed();
        if libc::sigaction(sig, std::ptr::null(), &mut current) != 0 {
            return false;
        }
        current
    };
    current.sa_sigaction == libc::SIG_IGN
}

/// Stops this process the way the default action of `SIGTSTP` would: `SIGTSTP` is set to
/// its default action, raised on the calling thread, and the previous action (the
/// `signal-hook` handler) is restored once `raise` returns.
///
/// Unlike `SIGSTOP`, the kernel discards this `SIGTSTP` when Runfoil's process group is
/// orphaned (no process could ever continue it), so the call then returns at once without
/// stopping anything. Otherwise it returns after the process was continued (`SIGCONT`).
///
/// # Errors
///
/// The `sigaction(2)` or `raise(3)` error; the previous action is restored in any case
/// once it was replaced.
#[allow(unsafe_code)]
pub(crate) fn stop_as_job_control() -> io::Result<()> {
    let sig = SUSPEND_SIGNAL;
    // SAFETY: all-zero `sigaction` values are valid (null handler, empty mask, no flags);
    // `default` is then set to `SIG_DFL` with an empty mask. `sigaction(2)` reads `default`
    // and writes the previous action into `previous`, both live locals of the right type.
    // `raise(3)` takes a plain integer. The final `sigaction(2)` reinstalls exactly the
    // action that was read (the `signal-hook` handler and its flags and mask), so the
    // handler registry's view of the disposition stays correct. None of these calls touch
    // memory owned elsewhere.
    unsafe {
        let mut default: libc::sigaction = std::mem::zeroed();
        default.sa_sigaction = libc::SIG_DFL;
        libc::sigemptyset(&mut default.sa_mask);
        let mut previous: libc::sigaction = std::mem::zeroed();
        if libc::sigaction(sig, &default, &mut previous) != 0 {
            return Err(io::Error::last_os_error());
        }
        let raised = if libc::raise(sig) == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        };
        let restored = if libc::sigaction(sig, &previous, std::ptr::null_mut()) == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        };
        raised.and(restored)
    }
}

/// Registration of [`INTERRUPT_SIGNALS`] that sets a flag instead of terminating the
/// process. Signals that are ignored when it is installed stay ignored and are not
/// registered ([`InterruptHandler::registered`]). Dropping it unregisters the actions;
/// `signal-hook` leaves its own handler in place, so the registered signals are then
/// ignored by the process.
///
/// Pass the same flag to [`crate::capture`]: when one of these signals arrives during a
/// capture, the capture group is stopped, the partial trace is imported and the completion
/// reason is `interrupted`.
#[derive(Debug)]
pub struct InterruptHandler {
    ids: Vec<SigId>,
    registered: Vec<libc::c_int>,
}

impl InterruptHandler {
    /// Registers the flag for every signal of [`INTERRUPT_SIGNALS`] that is not ignored
    /// (`SIG_IGN`) at this point; ignored signals are left ignored.
    ///
    /// # Errors
    ///
    /// Returns the registration error; signals registered before the failure are
    /// unregistered again.
    pub fn install(flag: &Arc<AtomicBool>) -> io::Result<Self> {
        let mut handler = Self {
            ids: Vec::with_capacity(INTERRUPT_SIGNALS.len()),
            registered: Vec::with_capacity(INTERRUPT_SIGNALS.len()),
        };
        for &sig in INTERRUPT_SIGNALS {
            if is_ignored(sig) {
                continue;
            }
            // On error `handler` is dropped, which unregisters what was registered so far.
            let id = signal_hook::flag::register(sig, Arc::clone(flag))?;
            handler.ids.push(id);
            handler.registered.push(sig);
        }
        Ok(handler)
    }

    /// The signals that set the flag: [`INTERRUPT_SIGNALS`] without those that were
    /// ignored when the handler was installed.
    pub fn registered(&self) -> &[libc::c_int] {
        &self.registered
    }
}

impl Drop for InterruptHandler {
    fn drop(&mut self) {
        for id in self.ids.drain(..) {
            signal_hook::low_level::unregister(id);
        }
    }
}

/// Registration of [`SUSPEND_SIGNAL`] (`SIGTSTP`) that sets a flag instead of stopping the
/// process. When `SIGTSTP` is ignored (`SIG_IGN`) at installation, nothing is registered and
/// it stays ignored ([`SuspendHandler::is_registered`]). Dropping it unregisters the action;
/// `signal-hook` leaves its own handler in place, so `SIGTSTP` is then ignored by the
/// process.
///
/// Pass the same flag to [`crate::capture_with_suspend`]: while the capture is supervised,
/// a `SIGTSTP` pauses the tracer (and with it every tracee at its next system call), stops
/// Runfoil itself as the default action of `SIGTSTP` would, and resumes the tracer when
/// Runfoil is continued. As with the default action, nothing stays stopped when Runfoil's
/// process group is orphaned: the kernel discards the stop, and the tracer is resumed at
/// once. A request made while the tracer is resolved and probed takes effect as soon as
/// supervision starts; one made during the import or while the evidence is written is
/// ignored.
#[derive(Debug)]
pub struct SuspendHandler {
    id: Option<SigId>,
}

impl SuspendHandler {
    /// Registers the flag for [`SUSPEND_SIGNAL`], unless it is ignored at this point.
    ///
    /// # Errors
    ///
    /// Returns the registration error.
    pub fn install(flag: &Arc<AtomicBool>) -> io::Result<Self> {
        if is_ignored(SUSPEND_SIGNAL) {
            return Ok(Self { id: None });
        }
        let id = signal_hook::flag::register(SUSPEND_SIGNAL, Arc::clone(flag))?;
        Ok(Self { id: Some(id) })
    }

    /// Whether `SIGTSTP` sets the flag (`false` when it was ignored at installation).
    pub fn is_registered(&self) -> bool {
        self.id.is_some()
    }
}

impl Drop for SuspendHandler {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            signal_hook::low_level::unregister(id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_dangerous_targets() {
        for pgid in [0, 1, std::process::id()] {
            let e = signal_group(pgid, GroupSignal::Term).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        }
        let e = signal_group(u32::MAX, GroupSignal::Term).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        for pid in [0, 1, std::process::id(), u32::MAX] {
            let e = signal_tracer(pid, TracerSignal::Stop).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{pid}");
        }
        for target in [0, 1, -1, libc::pid_t::MIN] {
            assert!(kill_checked(target, 0).is_err(), "{target}");
        }
        let own = libc::pid_t::try_from(std::process::id()).unwrap();
        assert!(kill_checked(own, 0).is_err());
        assert!(kill_checked(-own, 0).is_err());
        // Unknown, never "dead", for refused targets.
        assert_eq!(process_exists(1), None);
        assert_eq!(process_exists(0), None);
        assert_eq!(process_exists(std::process::id()), None);
    }

    #[test]
    fn kills_a_child_group() {
        use std::os::unix::process::CommandExt;
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "sleep 30 & sleep 30"])
            .process_group(0)
            .spawn()
            .unwrap();
        let pgid = child.id();
        signal_group(pgid, GroupSignal::Kill).unwrap();
        let status = child.wait().unwrap();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(status.signal(), Some(libc::SIGKILL));
    }

    #[test]
    fn liveness_probe_and_tracer_stop_continue() {
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "sleep 30"])
            .spawn()
            .unwrap();
        let pid = child.id();
        assert_eq!(process_exists(pid), Some(true));
        signal_tracer(pid, TracerSignal::Stop).unwrap();
        signal_tracer(pid, TracerSignal::Cont).unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        // A reaped child no longer names a process (PIDs are allocated sequentially, so it
        // is not reused within this test).
        let mut reaped = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let reaped_pid = reaped.id();
        reaped.wait().unwrap();
        assert_eq!(process_exists(reaped_pid), Some(false));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tracer_hook_lets_the_child_start() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "exit 3"]);
        die_with_parent(&mut cmd);
        let status = cmd.status().unwrap();
        assert_eq!(status.code(), Some(3));
    }
}
