//! Recorded causes of a death by signal that compete with failure-based root causes.
//!
//! * A **sender**: another process sent the terminating signal. Established by a completed
//!   `kill`, `tkill`, `tgkill`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo` or
//!   `pidfd_send_signal` of a traced process with the terminating signal, before the
//!   termination, aimed at the terminated instance:
//!   * its target PID or task ID resolves to the instance alive at that event (alive from
//!     the clone/fork that returned its PID, or its first record when that comes earlier,
//!     to its termination record); for `pidfd_send_signal`, the runtime names the PID behind
//!     the descriptor (`Op::pidfd_target`: a `-y` `pid:N` annotation, else the descriptor
//!     table, which follows `pidfd_open(N)`, `CLONE_PIDFD`, `dup`, close, reuse and
//!     close-on-exec); or
//!   * a `kill` aimed at a process group (`kill(-N, ...)`, `kill(0, ...)` for the sender's
//!     own group) whose group the instance belonged to at that event, as the recorded
//!     `setsid`, `setpgid` and `setpgrp` calls and the inheritance of the group at each
//!     recorded spawn establish it; or `kill(-1, ...)` (every process the sender may
//!     signal).
//!
//!   When the trace records deliveries of the terminating signal to the instance, a call
//!   counts only after the delivery before the last one (an earlier delivery consumed the
//!   calls before it, for example a handled `SIGTERM`), and when the last delivery has a user
//!   `si_code` it must name the calling process's PID in `si_pid`. Otherwise (no qualifying
//!   call) the last delivery record of the terminating signal
//!   (`--- SIGTERM {si_code=SI_USER, si_pid=N, ...} ---`) names the sender when its `si_code`
//!   is a user code (`SI_USER`, `SI_QUEUE`, `SI_TKILL`, ...) and `si_pid` is not the process
//!   itself. A signal a process sends to itself (`abort()`, `raise()`) is treated like an
//!   exit.
//! * A kernel **fault**: the process died of `SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGFPE`, `SIGSYS`
//!   or `SIGTRAP` with no recorded sender (with a kernel `si_code` or no delivery record), or
//!   the delivery record has a fault `si_code` (`SEGV_*`, `BUS_*`, `ILL_*`, `FPE_*`, `TRAP_*`,
//!   `SYS_*`).
//! * A **kernel-sent** signal: any other terminating signal whose delivery record has a
//!   kernel `si_code` (`SI_KERNEL`, `POLL_*`, ...) or `SI_TIMER`: the kernel generated it for
//!   a terminal (interrupt or quit key, hangup), a timer, a resource limit or another kernel
//!   event; no process is recorded sending it and it is not a fault.
//! * Otherwise the signal is **self-sent** when the process sent it to itself (a completed
//!   signal call aimed at itself, or a delivery record whose `si_pid` is its own PID), and
//!   **unattributed** when the trace does not show who sent it (for example `SIGKILL`, which
//!   has no delivery record, sent from outside the capture).

use std::collections::{BTreeMap, BTreeSet};

use runfoil_core::{Arg, Event, EventKind, EvidenceDocument, ExitKind, Outcome};
use runfoil_runtime::Runtime;

use super::ctx::Term;
use crate::util::EventIndex;

/// Another process sent the signal that ended a process.
#[derive(Debug, Clone)]
pub(crate) struct Sender {
    /// The sending call, or the delivery record that names the sender.
    pub(crate) event: usize,
    /// The sending process instance, when it is in the capture.
    pub(crate) process: Option<usize>,
    /// The sender's PID from the delivery record (`si_pid`), when the sender is known only
    /// from it.
    pub(crate) pid: Option<i64>,
    /// True when `event` is the sending call; false for a delivery record.
    pub(crate) call: bool,
    /// How a `kill` aimed at a group reached the instance; `None` for a call aimed at its PID
    /// or task ID (and for a delivery record).
    pub(crate) group: Option<GroupKill>,
}

/// The process-group target of a `kill` that reached an instance through its group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GroupKill {
    /// `kill(0, ...)`: the sender's own process group.
    Own,
    /// `kill(-N, ...)`: process group `N`.
    Group(u32),
    /// `kill(-1, ...)`: every process the sender may signal.
    All,
}

/// The kernel generated the signal that ended a process (a fault).
#[derive(Debug, Clone)]
pub(crate) struct Fault {
    /// The delivery record, when traced.
    pub(crate) event: Option<usize>,
    /// Its `si_code`, when recorded.
    pub(crate) code: Option<String>,
}

/// The kernel sent a signal that is not a fault (terminal, timer, resource limit).
#[derive(Debug, Clone)]
pub(crate) struct KernelSent {
    /// The delivery record.
    pub(crate) event: usize,
    /// Its `si_code`.
    pub(crate) code: String,
}

/// Signals the kernel raises for faults.
const FAULT_SIGNALS: [&str; 6] = ["SIGSEGV", "SIGBUS", "SIGILL", "SIGFPE", "SIGSYS", "SIGTRAP"];
/// `si_code` prefixes that only faults use.
const FAULT_CODES: [&str; 6] = ["SEGV_", "BUS_", "ILL_", "FPE_", "TRAP_", "SYS_"];

/// Group kills examined per instance and group segment (the latest ones).
const MAX_GROUP_CALLS: usize = 64;

/// Signal-sending calls: (name, argument with the target, target is a task ID, argument with
/// the signal). `pidfd_send_signal` names its target by a descriptor.
const SENDERS: [(&str, usize, bool, usize); 6] = [
    ("kill", 0, false, 1),
    ("tkill", 0, true, 1),
    ("tgkill", 0, false, 2),
    ("rt_sigqueueinfo", 0, false, 1),
    ("rt_tgsigqueueinfo", 0, false, 2),
    ("pidfd_send_signal", 0, false, 1),
];

/// Recorded causes of deaths by signal, indexed like `doc.processes`.
#[derive(Debug, Default)]
pub(crate) struct Causes {
    pub(crate) senders: Vec<Option<Sender>>,
    pub(crate) faults: Vec<Option<Fault>>,
    pub(crate) kernel: Vec<Option<KernelSent>>,
    /// Killed by a signal with no recorded sender that is neither a fault, kernel-sent nor
    /// self-sent.
    pub(crate) unattributed: Vec<bool>,
}

/// A process group as far as the trace establishes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Group {
    /// Group ID set by a recorded `setsid`/`setpgid`/`setpgrp` (or inherited from such a
    /// process at a recorded spawn).
    Pgid(u32),
    /// The unknown group of instance `n` (not set in the trace), shared by the descendants
    /// that inherited it.
    Initial(usize),
}

/// Group kills by (group target, signal): (event index, sender, target), in event order.
type GroupKills<'d> = BTreeMap<(GroupKey, &'d str), Vec<(usize, usize, GroupKill)>>;

/// A signal call that may have sent a terminating signal: (event index, sending instance,
/// group target).
type Call = (usize, usize, Option<GroupKill>);

/// Per-process senders, faults, kernel-sent and unattributed signals.
pub(crate) fn termination_causes(
    doc: &EvidenceDocument,
    rt: &Runtime,
    index: &EventIndex<'_>,
    proc_index: &BTreeMap<&str, usize>,
    terms: &[Option<Term>],
) -> Causes {
    let n = doc.processes.len();
    let mut causes = Causes {
        senders: vec![None; n],
        faults: vec![None; n],
        kernel: vec![None; n],
        unattributed: vec![false; n],
    };
    let killed = |t: usize| -> Option<(&Term, &str)> {
        let term = terms.get(t)?.as_ref()?;
        (term.kind == ExitKind::Killed).then_some(())?;
        Some((term, term.signal.as_deref()?))
    };
    let killed_list: Vec<usize> = (0..n).filter(|&t| killed(t).is_some()).collect();
    if killed_list.is_empty() {
        return causes;
    }
    let fatal_signals: BTreeSet<&str> = killed_list
        .iter()
        .filter_map(|&t| killed(t).map(|(_, s)| s))
        .collect();
    let resolver = Resolver::new(doc, index);
    // Deliveries of the terminating signal before the termination, per instance.
    let mut deliveries: Vec<Vec<usize>> = vec![Vec::new(); n];
    // Calls aimed at an instance's PID or task ID with its terminating signal, before its
    // termination: by another process (`calls`) or by itself (`self_calls`).
    let mut calls: Vec<Vec<Call>> = vec![Vec::new(); n];
    let mut self_calls: Vec<Vec<usize>> = vec![Vec::new(); n];
    // Process groups: per instance, the group from an event index on, in event order.
    let mut groups = Groups::new(doc, index);
    // Group kills: (group target, signal) → (event index, sender, target), in event order.
    let mut group_kills: GroupKills<'_> = BTreeMap::new();
    for (i, ev) in doc.events.iter().enumerate() {
        groups.spawns_at(i);
        let Some(&p) = proc_index.get(ev.process.as_str()) else {
            continue;
        };
        if ev.kind == EventKind::Signal {
            if let Some((term, sig)) = killed(p)
                && ev.name == sig
                && i < term.event
                && let Some(list) = deliveries.get_mut(p)
            {
                list.push(i);
            }
            continue;
        }
        if ev.kind != EventKind::Syscall || ev.outcome != Outcome::Completed {
            continue;
        }
        match ev.name.as_str() {
            "setsid" => {
                if let Some(pid) = doc.processes.get(p).map(|r| r.pid) {
                    groups.set(p, i, Group::Pgid(pid));
                }
                continue;
            }
            "setpgid" | "setpgrp" => {
                let int = |k: usize| ev.arg(k).and_then(Arg::as_int);
                let (who, pgid) = if ev.name == "setpgrp" {
                    (Some(0), Some(0))
                } else {
                    (int(0), int(1))
                };
                let target = match who {
                    Some(0) => Some(p),
                    Some(pid) => resolver.alive(pid, false, ev.seq),
                    None => None,
                };
                if let (Some(t), Some(pgid)) = (target, pgid) {
                    let pgid = if pgid == 0 {
                        doc.processes.get(t).map(|r| r.pid)
                    } else {
                        u32::try_from(pgid).ok()
                    };
                    if let Some(g) = pgid {
                        groups.set(t, i, Group::Pgid(g));
                    }
                }
                continue;
            }
            _ => {}
        }
        let Some(&(name, target_i, by_task, sig_i)) = SENDERS.iter().find(|s| s.0 == ev.name)
        else {
            continue;
        };
        let Some(sig) = ev.arg(sig_i).and_then(signal_name) else {
            continue;
        };
        let target = if name == "pidfd_send_signal" {
            rt.op_at_event_index(i).and_then(|op| op.pidfd_target)
        } else {
            ev.arg(target_i).and_then(Arg::as_int)
        };
        if name == "kill"
            && let Some(id) = target
            && id <= 0
        {
            // A group kill: resolved against the groups after the pass.
            let key = match id {
                0 => GroupKey::Group(groups.current(p, i)),
                -1 => GroupKey::All,
                _ => match u32::try_from(id.unsigned_abs()) {
                    Ok(g) => GroupKey::Group(Group::Pgid(g)),
                    Err(_) => continue,
                },
            };
            let kind = match key {
                GroupKey::All => GroupKill::All,
                _ if id == 0 => GroupKill::Own,
                GroupKey::Group(Group::Pgid(g)) => GroupKill::Group(g),
                GroupKey::Group(_) => GroupKill::Own,
            };
            if fatal_signals.contains(sig) {
                group_kills
                    .entry((key, sig))
                    .or_default()
                    .push((i, p, kind));
            }
            continue;
        }
        let Some(t) = target.and_then(|pid| resolver.alive(pid, by_task, ev.seq)) else {
            continue;
        };
        let Some((term, s)) = killed(t) else { continue };
        if s != sig || i >= term.event {
            continue;
        }
        if t == p {
            // A signal to itself is the process ending itself (abort, raise).
            if let Some(list) = self_calls.get_mut(t) {
                list.push(i);
            }
        } else if let Some(list) = calls.get_mut(t) {
            list.push((i, p, None));
        }
    }
    // Calls before the delivery preceding the last one were consumed by it (an earlier,
    // handled signal): the first event index a call may have, per instance.
    let floor = |t: usize| -> usize {
        let dels = deliveries.get(t).map_or(&[][..], Vec::as_slice);
        dels.len()
            .checked_sub(2)
            .and_then(|k| dels.get(k))
            .map_or(0, |&f| f.saturating_add(1))
    };
    // Group kills that reached a killed instance through a group it belonged to then: the
    // latest [`MAX_GROUP_CALLS`] per group segment, so the work stays bounded.
    if !group_kills.is_empty() {
        for &t in &killed_list {
            let Some((term, sig)) = killed(t) else {
                continue;
            };
            let span = resolver.span(t);
            for (from, to, group) in groups.history(t) {
                let lo = from.max(span.0).max(floor(t));
                let hi = to.min(term.event);
                for key in [GroupKey::Group(group), GroupKey::All] {
                    let Some(list) = group_kills.get(&(key, sig)) else {
                        continue;
                    };
                    let start = list.partition_point(|&(e, ..)| e < lo);
                    let end = list.partition_point(|&(e, ..)| e < hi).max(start);
                    let Some(window) = list.get(start..end) else {
                        continue;
                    };
                    let mut taken = 0usize;
                    for &(e, sender, kind) in window.iter().rev() {
                        if key == GroupKey::All && sender == t {
                            continue; // kill(-1) spares the caller
                        }
                        if sender == t {
                            if let Some(list) = self_calls.get_mut(t) {
                                list.push(e);
                            }
                        } else if let Some(list) = calls.get_mut(t) {
                            list.push((e, sender, Some(kind)));
                        }
                        taken = taken.saturating_add(1);
                        if taken >= MAX_GROUP_CALLS {
                            break;
                        }
                    }
                }
            }
        }
    }
    for &t in &killed_list {
        let Some((_, sig)) = killed(t) else { continue };
        let delivery = deliveries.get(t).and_then(|v| v.last()).copied();
        let first = floor(t);
        let eligible = |i: usize| i >= first;
        let mut cands: Vec<Call> = calls
            .get(t)
            .map(|v| v.iter().copied().filter(|c| eligible(c.0)).collect())
            .unwrap_or_default();
        cands.sort_by_key(|c| c.0);
        let self_call = self_calls
            .get(t)
            .is_some_and(|v| v.iter().any(|&i| eligible(i)));
        let info = delivery.and_then(|d| doc.events.get(d)).map(siginfo);
        let own_pid = doc.processes.get(t).map(|r| i64::from(r.pid));
        let user_pid = match &info {
            Some((Some(code), Some(pid))) if is_user_code(code) && *pid > 0 => Some(*pid),
            _ => None,
        };
        let pid_of = |p: usize| doc.processes.get(p).map(|r| i64::from(r.pid));
        let call = match user_pid {
            // The delivery names the sender: only a call by that PID qualifies.
            Some(pid) => cands
                .iter()
                .rev()
                .find(|c| pid_of(c.1) == Some(pid))
                .copied(),
            None => cands.last().copied(),
        };
        if let Some((e, p, group)) = call {
            if let Some(slot) = causes.senders.get_mut(t) {
                *slot = Some(Sender {
                    event: e,
                    process: Some(p),
                    pid: None,
                    call: true,
                    group,
                });
            }
            continue;
        }
        if let (Some(d), Some(pid)) = (delivery, user_pid)
            && Some(pid) != own_pid
        {
            let seq = doc.events.get(d).map_or(0, |e| e.seq);
            if let Some(slot) = causes.senders.get_mut(t) {
                *slot = Some(Sender {
                    event: d,
                    process: resolver.alive(pid, false, seq),
                    pid: Some(pid),
                    call: false,
                    group: None,
                });
            }
            continue;
        }
        let own_delivery = user_pid.is_some() && user_pid == own_pid;
        let fault_signal = FAULT_SIGNALS.contains(&sig);
        let code = info.as_ref().and_then(|(c, _)| c.clone());
        let mut fault = None;
        let mut kernel = None;
        match (delivery, code) {
            (Some(d), Some(c)) if is_fault_code(&c) || (fault_signal && !is_user_code(&c)) => {
                fault = Some(Fault {
                    event: Some(d),
                    code: Some(c),
                });
            }
            (Some(d), Some(c)) if !is_user_code(&c) || c == "SI_TIMER" => {
                kernel = Some(KernelSent { event: d, code: c });
            }
            (d, None) if fault_signal => {
                fault = Some(Fault {
                    event: d,
                    code: None,
                })
            }
            _ => {}
        }
        let self_ended = own_delivery || self_call;
        if fault.is_none()
            && kernel.is_none()
            && !self_ended
            && let Some(flag) = causes.unattributed.get_mut(t)
        {
            *flag = true;
        }
        if let Some(slot) = causes.faults.get_mut(t) {
            *slot = fault;
        }
        if let Some(slot) = causes.kernel.get_mut(t) {
            *slot = kernel;
        }
    }
    causes
}

/// What a group kill was aimed at: a group, or every process (`kill(-1)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum GroupKey {
    Group(Group),
    All,
}

/// Process-group history of every instance, built in event order.
struct Groups {
    /// Per instance: (from event index, group), in event order. Empty until first known.
    history: Vec<Vec<(usize, Group)>>,
    /// Spawn event index → instances it returned.
    spawned: BTreeMap<usize, Vec<usize>>,
    /// Parent of each instance, when recorded.
    parents: Vec<Option<usize>>,
    /// Instances whose spawn was handled (or that have no recorded spawn).
    started: BTreeSet<usize>,
}

impl Groups {
    fn new(doc: &EvidenceDocument, index: &EventIndex<'_>) -> Self {
        let n = doc.processes.len();
        let mut spawned: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        let mut parents = vec![None; n];
        let ids: BTreeMap<&str, usize> = doc
            .processes
            .iter()
            .enumerate()
            .map(|(i, r)| (r.id.as_str(), i))
            .collect();
        for (c, rec) in doc.processes.iter().enumerate() {
            let parent = rec.parent.process.as_deref().and_then(|id| ids.get(id));
            if let Some(&par) = parent
                && par != c
            {
                if let Some(slot) = parents.get_mut(c) {
                    *slot = Some(par);
                }
                if let Some(e) = rec.parent.event.as_deref().and_then(|id| index.get(id)) {
                    spawned.entry(e).or_default().push(c);
                }
            }
        }
        Self {
            history: vec![Vec::new(); n],
            spawned,
            parents,
            started: BTreeSet::new(),
        }
    }

    /// Children spawned at event index `i` inherit their parent's group then.
    fn spawns_at(&mut self, i: usize) {
        let Some(children) = self.spawned.remove(&i) else {
            return;
        };
        for c in children {
            self.started.insert(c);
            if self.history.get(c).is_some_and(|h| !h.is_empty()) {
                continue; // its own records (a late clone return) already set its group
            }
            let Some(parent) = self.parents.get(c).copied().flatten() else {
                continue;
            };
            let g = self.current(parent, i);
            self.set(c, i, g);
        }
    }

    /// The group of instance `p` at event index `i` (its unknown initial group when the trace
    /// did not establish one).
    fn current(&mut self, p: usize, i: usize) -> Group {
        if let Some(&(_, g)) = self.history.get(p).and_then(|h| h.last()) {
            return g;
        }
        // Not known: an instance without a recorded spawn (or not yet spawned) has its own
        // unknown group from the start.
        let g = Group::Initial(p);
        let from = if self.started.contains(&p) { i } else { 0 };
        if let Some(h) = self.history.get_mut(p) {
            h.push((from, g));
        }
        g
    }

    fn set(&mut self, p: usize, i: usize, g: Group) {
        if let Some(h) = self.history.get_mut(p) {
            h.push((i, g));
        }
    }

    /// (from, to, group) segments of instance `p`'s history; `to` is exclusive.
    fn history(&self, p: usize) -> Vec<(usize, usize, Group)> {
        let h = self.history.get(p).map_or(&[][..], Vec::as_slice);
        if h.is_empty() {
            return vec![(0, usize::MAX, Group::Initial(p))];
        }
        h.iter()
            .enumerate()
            .map(|(k, &(from, g))| {
                let to = h.get(k.saturating_add(1)).map_or(usize::MAX, |x| x.0);
                (from, to, g)
            })
            .collect()
    }
}

/// True for a `si_code` that marks a signal sent by a process (`SI_USER`, `SI_QUEUE`,
/// `SI_TKILL`, `SI_MESGQ`, `SI_TIMER`, `SI_ASYNCIO`, `SI_SIGIO`), as opposed to one the kernel
/// generated (`SI_KERNEL`, `SEGV_*`, `BUS_*`, ...).
fn is_user_code(code: &str) -> bool {
    code.starts_with("SI_") && code != "SI_KERNEL"
}

/// True for a `si_code` that only faults use (`SEGV_MAPERR`, `BUS_ADRALN`, ...).
fn is_fault_code(code: &str) -> bool {
    FAULT_CODES.iter().any(|p| code.starts_with(p))
}

/// What kind of fault a fault signal reports, for display.
pub(crate) fn fault_kind(signal: &str) -> &'static str {
    match signal {
        "SIGSEGV" | "SIGBUS" => "an invalid memory access",
        "SIGILL" => "an illegal instruction",
        "SIGFPE" => "an arithmetic error such as a division by zero",
        "SIGSYS" => "a bad or forbidden system call (for example one a seccomp filter rejects)",
        "SIGTRAP" => "a breakpoint or trace trap",
        _ => "a fault in the program",
    }
}

/// Why the kernel sends a signal that is not a fault, for display (`as it does for the
/// interrupt key of a terminal (Ctrl-C)`).
pub(crate) fn kernel_reason(signal: &str, code: &str) -> &'static str {
    if code == "SI_TIMER" {
        return "as it does when a POSIX timer the process created expires";
    }
    match signal {
        "SIGINT" => "as it does for the interrupt key of a terminal (Ctrl-C)",
        "SIGQUIT" => "as it does for the quit key of a terminal (Ctrl-\\)",
        "SIGHUP" => "as it does when the controlling terminal hangs up or its session leader exits",
        "SIGALRM" | "SIGVTALRM" | "SIGPROF" => {
            "as it does when a timer the process set expires (alarm, setitimer)"
        }
        "SIGXCPU" => "as it does when the process exceeds its CPU-time limit (RLIMIT_CPU)",
        "SIGXFSZ" => "as it does when the process exceeds its file-size limit (RLIMIT_FSIZE)",
        "SIGPIPE" => "as it does for a write to a pipe or socket that has no reader",
        "SIGIO" | "SIGPOLL" => "as it does for signal-driven I/O on a descriptor",
        _ => "for a kernel event (for example a terminal, a timer or a resource limit)",
    }
}

/// The signal name of a signal argument (`SIGKILL`).
fn signal_name(arg: &Arg) -> Option<&str> {
    arg.flag_names().into_iter().find(|n| n.starts_with("SIG"))
}

/// `si_code` and `si_pid` of a signal delivery record.
fn siginfo(ev: &Event) -> (Option<String>, Option<i64>) {
    let mut code = None;
    let mut pid = None;
    for a in &ev.args {
        let Arg::Struct { v, .. } = a else { continue };
        for f in v {
            match f.k.as_deref() {
                Some("si_code") => {
                    code = f.v.flag_names().first().map(|s| (*s).to_string());
                }
                Some("si_pid") => pid = f.v.as_int(),
                _ => {}
            }
        }
    }
    (code, pid)
}

/// PID or task ID → the process instance alive at a sequence number.
struct Resolver<'d> {
    doc: &'d EvidenceDocument,
    by_pid: BTreeMap<u32, Vec<usize>>,
    by_task: BTreeMap<u32, Vec<usize>>,
    /// (start seq, exit event seq) per process: alive from the spawn that returned its PID
    /// (or its first record, when earlier) to its termination record.
    spans: Vec<(u64, u64)>,
    /// (start, end) event indices per process, like `spans`.
    index_spans: Vec<(usize, usize)>,
}

impl<'d> Resolver<'d> {
    fn new(doc: &'d EvidenceDocument, index: &EventIndex<'_>) -> Self {
        let mut by_pid: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
        let mut by_task: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
        let idx = |id: &str| index.get(id).filter(|&i| doc.events.get(i).is_some());
        let seq_at = |i: usize| doc.events.get(i).map(|e| e.seq);
        let mut spans = Vec::with_capacity(doc.processes.len());
        let mut index_spans = Vec::with_capacity(doc.processes.len());
        for (i, p) in doc.processes.iter().enumerate() {
            by_pid.entry(p.pid).or_default().push(i);
            for &t in &p.tasks {
                let list = by_task.entry(t).or_default();
                if list.last() != Some(&i) {
                    list.push(i);
                }
            }
            let first = idx(&p.first_event);
            let spawn = p.parent.event.as_deref().and_then(idx);
            let start = match (first, spawn) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            let end = p.exit.as_ref().and_then(|x| idx(&x.event));
            spans.push((
                start.and_then(seq_at).unwrap_or(0),
                end.and_then(seq_at).unwrap_or(u64::MAX),
            ));
            index_spans.push((start.unwrap_or(0), end.unwrap_or(usize::MAX)));
        }
        Self {
            doc,
            by_pid,
            by_task,
            spans,
            index_spans,
        }
    }

    /// (start, end) event indices of instance `p`'s lifetime.
    fn span(&self, p: usize) -> (usize, usize) {
        self.index_spans.get(p).copied().unwrap_or((0, usize::MAX))
    }

    /// The instance with `id` (a PID, or a task ID when `by_task`) alive at `seq`.
    fn alive(&self, id: i64, by_task: bool, seq: u64) -> Option<usize> {
        let id = u32::try_from(id).ok().filter(|v| *v > 0)?;
        let list = if by_task {
            self.by_task.get(&id)
        } else {
            self.by_pid.get(&id)
        }?;
        list.iter().rev().copied().find(|&i| {
            self.doc.processes.get(i).is_some()
                && self
                    .spans
                    .get(i)
                    .is_some_and(|&(start, end)| start <= seq && seq <= end)
        })
    }
}
