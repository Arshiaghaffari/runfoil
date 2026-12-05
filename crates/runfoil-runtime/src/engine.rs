//! The reconstruction pass: one forward walk over the events, O(events) with bounded state.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use runfoil_core::limits::AnalysisLimits;
use runfoil_core::{Arg, Event, EventKind, EvidenceDocument, Outcome, Relation};

use crate::args::{
    deep_names, elements, fd_annotation, field, first_element, flags_of, has_flag, int_of,
    symbols_of, text_of, unwrap_inout,
};
use crate::notes;
use crate::path::{
    MAX_PATH_BYTES, annotation_path, is_library_path, is_path_annotation, is_socket_annotation,
    normalize_checked, parent_dir, unknown_relative,
};
use crate::sockaddr::endpoint_from_sockaddr;
use crate::state::{
    CHAIN_ELIDED, EpollMap, FdEntry, FdTable, Located, MAX_ELIDED_ENTRY_BYTES,
    MAX_MATERIALIZED_CHAIN_BYTES, Pending, ProcState, SocketInfo, Target, UNKNOWN_IMAGE,
};
use crate::types::{Endpoint, ExecInfo, Op, OpKind, ProcInfo, ResolvedPath, Runtime};

/// Minimum budget (descriptor entries) for copying tables on spawn and bulk flag updates.
pub(crate) const WORK_BUDGET_FLOOR: u64 = 1 << 20;
/// Additional budget per event.
pub(crate) const WORK_BUDGET_PER_EVENT: u64 = 4;
/// Maximum pending connects remembered per descriptor.
const MAX_PENDING_PER_FD: usize = 64;
/// Numeric value of `AT_FDCWD`.
const AT_FDCWD: i64 = -100;
/// Note code the importer puts on resumed lines without a matching unfinished call; their
/// positional arguments are not reliable.
const ORPHAN_RESUME: &str = "orphan_resume";

/// Syscalls that return a new non-path descriptor.
const ANON_FD_SYSCALLS: &[&str] = &[
    "eventfd",
    "eventfd2",
    "epoll_create",
    "epoll_create1",
    "timerfd_create",
    "signalfd",
    "signalfd4",
    "inotify_init",
    "inotify_init1",
    "fanotify_init",
    "memfd_create",
    "memfd_secret",
    "userfaultfd",
    "pidfd_open",
    "pidfd_getfd",
    "perf_event_open",
    "io_uring_setup",
];

/// Credential-changing syscalls.
const CREDENTIAL_SYSCALLS: &[&str] = &[
    "setuid",
    "setgid",
    "setreuid",
    "setregid",
    "setresuid",
    "setresgid",
    "setfsuid",
    "setfsgid",
    "setgroups",
    "setuid32",
    "setgid32",
    "setreuid32",
    "setregid32",
    "setresuid32",
    "setresgid32",
    "setfsuid32",
    "setfsgid32",
    "setgroups32",
    "capset",
];

/// Runs the reconstruction with the default budgets.
pub(crate) fn run(doc: &EvidenceDocument, limits: &AnalysisLimits) -> Runtime {
    let events = u64::try_from(doc.events.len()).unwrap_or(u64::MAX);
    let budget = WORK_BUDGET_FLOOR.saturating_add(events.saturating_mul(WORK_BUDGET_PER_EVENT));
    run_with_budget(doc, limits, budget)
}

/// Runs the reconstruction with an explicit work budget (descriptor entries that may be
/// copied on spawn or touched by bulk close-on-exec updates).
pub(crate) fn run_with_budget(
    doc: &EvidenceDocument,
    limits: &AnalysisLimits,
    budget: u64,
) -> Runtime {
    run_with_budgets(doc, limits, budget, MAX_MATERIALIZED_CHAIN_BYTES)
}

/// Runs the reconstruction with an explicit work budget and an explicit byte budget for
/// the executable chains and roles materialized into [`ProcInfo`]s.
pub(crate) fn run_with_budgets(
    doc: &EvidenceDocument,
    limits: &AnalysisLimits,
    budget: u64,
    chain_budget: usize,
) -> Runtime {
    let mut engine = Engine::new(doc, limits, budget);
    for (idx, ev) in doc.events.iter().enumerate() {
        engine.step(idx, ev);
    }
    engine.finish(chain_budget)
}

/// Base directory for resolving a relative path.
struct Base {
    path: String,
    relation: Relation,
    via: Vec<String>,
}

impl Base {
    fn unknown() -> Self {
        Self {
            path: ".".into(),
            relation: Relation::Unknown,
            via: Vec::new(),
        }
    }

    fn into_resolved(self) -> ResolvedPath {
        ResolvedPath {
            path: self.path,
            relation: self.relation,
            via: self.via,
            literal: None,
        }
    }
}

/// What is known about the descriptor passed as an argument.
#[derive(Default)]
struct FdView {
    fd: Option<i64>,
    path: Option<ResolvedPath>,
    local: Option<(Endpoint, String)>,
    peer: Option<(Endpoint, String)>,
    socket: bool,
    /// The descriptor is annotated or has a table entry (path, socket, pipe or other
    /// object): it is not an unknown descriptor.
    known: bool,
}

impl FdView {
    /// Peer endpoint (else local) with its establishing event.
    fn endpoint(&self) -> Option<(Endpoint, String)> {
        self.peer.clone().or_else(|| self.local.clone())
    }
}

/// Weaker of two relations (`direct` < `derived` < `correlated` < `unknown`).
fn weaker(a: Relation, b: Relation) -> Relation {
    a.max(b)
}

fn direct(path: String) -> ResolvedPath {
    ResolvedPath {
        path,
        relation: Relation::Direct,
        via: Vec::new(),
        literal: None,
    }
}

fn is_exec_name(name: &str) -> bool {
    name == "execve" || name == "execveat"
}

/// Any `*_CLOEXEC` flag in the event's arguments.
fn has_cloexec_flag(ev: &Event) -> bool {
    !deep_names(&ev.args, &|n| n.ends_with("_CLOEXEC")).is_empty()
}

fn new_op(ev: &Event, idx: usize, kind: OpKind) -> Op {
    Op {
        event: ev.id.clone(),
        event_index: idx,
        process: ev.process.clone(),
        kind,
        outcome: ev.outcome,
        errno: ev.errno().map(str::to_string),
        path: None,
        path2: None,
        endpoint: None,
        fd: None,
        bytes: None,
        flags: Vec::new(),
        child: None,
        exec: None,
        pidfd_target: None,
        supporting: Vec::new(),
    }
}

/// Sort key for event IDs: sequence number first.
fn event_order(id: &str) -> (u64, String) {
    (
        runfoil_core::ids::parse_event_id(id).unwrap_or(u64::MAX),
        id.to_string(),
    )
}

/// Fills `supporting` from path derivations plus `extra`, excluding the op's own event.
fn finalize(mut op: Op, extra: Vec<String>) -> Op {
    let mut ids: Vec<String> = Vec::new();
    for p in [&op.path, &op.path2].into_iter().flatten() {
        ids.extend(p.via.iter().cloned());
    }
    ids.extend(extra);
    ids.extend(std::mem::take(&mut op.supporting));
    ids.retain(|id| *id != op.event);
    ids.sort_by_cached_key(|id| event_order(id));
    ids.dedup();
    op.supporting = ids;
    op
}

/// Bytes transferred by a completed I/O call.
fn bytes_of(ev: &Event) -> Option<i64> {
    if ev.outcome == Outcome::Completed {
        ev.ret_value()
    } else {
        None
    }
}

/// How an open-family call carries its flags.
#[derive(Clone, Copy)]
enum OpenFlags {
    /// Positional flags argument.
    Arg(usize),
    /// `struct open_how` argument with a `flags` field (`openat2`).
    How(usize),
    /// `creat`: implicit `O_CREAT|O_WRONLY|O_TRUNC`.
    Creat,
}

struct Engine<'d> {
    doc: &'d EvidenceDocument,
    max_fds: usize,
    proc_index: BTreeMap<&'d str, usize>,
    /// (clone event ID, parent process ID) → the first record (document order) created by
    /// that event of that parent. One lookup per spawn event, whatever the fan-out.
    spawned: BTreeMap<(&'d str, &'d str), usize>,
    /// Clone event IDs named by any record's parent link.
    spawn_events: BTreeSet<&'d str>,
    states: Vec<Option<ProcState>>,
    ops: Vec<Op>,
    notes: BTreeSet<&'static str>,
    truncated: bool,
    work_budget: u64,
    /// `capture.redaction.home_paths`: produced paths get the `--redact-home` rule too.
    redact_home: bool,
}

impl<'d> Engine<'d> {
    fn new(doc: &'d EvidenceDocument, limits: &AnalysisLimits, budget: u64) -> Self {
        let mut notes = BTreeSet::new();
        let mut proc_index = BTreeMap::new();
        let mut spawned: BTreeMap<(&'d str, &'d str), usize> = BTreeMap::new();
        let mut spawn_events = BTreeSet::new();
        for (i, rec) in doc.processes.iter().enumerate() {
            if proc_index.contains_key(rec.id.as_str()) {
                notes.insert(notes::DUPLICATE_PROCESS_ID);
                continue;
            }
            proc_index.insert(rec.id.as_str(), i);
            if let Some(ev) = rec.parent.event.as_deref() {
                spawn_events.insert(ev);
                if let Some(parent) = rec.parent.process.as_deref().filter(|p| *p != rec.id) {
                    spawned.entry((ev, parent)).or_insert(i);
                }
            }
        }
        Self {
            doc,
            max_fds: usize::try_from(limits.max_fds_per_process).unwrap_or(usize::MAX),
            proc_index,
            spawned,
            spawn_events,
            states: vec![None; doc.processes.len()],
            ops: Vec::new(),
            notes,
            truncated: false,
            work_budget: budget,
            redact_home: doc.capture.redaction.home_paths,
        }
    }

    // ----- produced paths ----------------------------------------------------------------

    /// Applies the `--redact-home` rule to a path this engine produced (normalized, joined
    /// or taken from an annotation) when the evidence was imported with it: a user name that
    /// was only a relative component, or that normalization brought next to `/home/`, is
    /// not revealed by the result.
    fn redact(&self, path: String) -> String {
        self.redact_checked(path).0
    }

    /// [`Self::redact`], also reporting whether a user name was replaced. When it was, the
    /// recorded text the path came from can reveal that name (a relative component, or a
    /// component that `..` moved under `/home/`), so no `literal` is kept for it.
    fn redact_checked(&self, path: String) -> (String, bool) {
        if !self.redact_home {
            return (path, false);
        }
        match runfoil_core::redact::redact_home_paths(&path) {
            Some(redacted) => (redacted, true),
            None => (path, false),
        }
    }

    /// Whether the recorded text behind a produced path may be kept as its `literal`: never
    /// when redaction replaced a user name in the produced path ([`Self::redact_checked`]'s
    /// flag), and under `--redact-home` never when the produced path is not absolute. A
    /// relative path argument with an unknown base can name a user (`alice/.aws/x` run
    /// from `/home`, `../alice/x` from a sibling home directory) that no rule can
    /// recognize, so its text is not repeated next to a path that is known (an annotation)
    /// or that the redaction rule covers.
    fn literal_ok(&self, produced: &str, revealing: bool) -> bool {
        !revealing && (!self.redact_home || produced.starts_with('/'))
    }

    /// Resolution of an absolute path argument: `direct` unless normalization cancelled a
    /// `..` (a symbolic link can make the kernel resolve the text elsewhere), then `derived`
    /// with the recorded text as `literal`. The flag is [`Self::redact_checked`]'s.
    fn absolute(&self, text: &str) -> (ResolvedPath, bool) {
        let (normalized, cancelled) = normalize_checked(text);
        let (path, revealing) = self.redact_checked(normalized);
        let resolved = ResolvedPath {
            path,
            relation: if cancelled {
                Relation::Derived
            } else {
                Relation::Direct
            },
            via: Vec::new(),
            literal: (cancelled && !revealing).then(|| self.redact(text.to_string())),
        };
        (resolved, revealing)
    }

    /// Path named by a path-like `-y` annotation (direct evidence).
    fn annotated(&self, annotation: &str) -> ResolvedPath {
        direct(self.redact(annotation_path(annotation)))
    }

    /// Target described by a `-y` annotation.
    fn target_from_annotation(&self, annotation: &str) -> Target {
        if is_path_annotation(annotation) {
            Target::Path {
                path: Rc::from(self.redact(annotation_path(annotation))),
                relation: Relation::Direct,
            }
        } else if annotation.starts_with("pipe:") {
            Target::Pipe
        } else if let Some(pid) = pidfd_annotation(annotation) {
            Target::Pidfd(pid)
        } else if is_socket_annotation(annotation) {
            Target::Socket(SocketInfo::default())
        } else {
            Target::Anon
        }
    }

    fn limit(&mut self, note: &'static str) {
        self.notes.insert(note);
        self.truncated = true;
    }

    fn st(&self, pi: usize) -> Option<&ProcState> {
        self.states.get(pi).and_then(Option::as_ref)
    }

    fn st_mut(&mut self, pi: usize) -> Option<&mut ProcState> {
        self.states.get_mut(pi).and_then(Option::as_mut)
    }

    fn charge(&mut self, cost: usize) -> bool {
        let cost = u64::try_from(cost).unwrap_or(u64::MAX);
        if cost <= self.work_budget {
            self.work_budget -= cost;
            true
        } else {
            false
        }
    }

    // ----- process state lifecycle -------------------------------------------------------

    fn step(&mut self, idx: usize, ev: &'d Event) {
        let Some(&pi) = self.proc_index.get(ev.process.as_str()) else {
            self.notes.insert(notes::UNKNOWN_PROCESS_REFERENCE);
            return;
        };
        self.ensure_state(pi, ev);
        let op = if ev.notes.iter().any(|n| n == ORPHAN_RESUME) {
            self.notes.insert(notes::ORPHAN_RESUME_ARGS_IGNORED);
            if ev.kind == EventKind::Syscall
                && is_exec_name(&ev.name)
                && ev.outcome == Outcome::Completed
            {
                // The image changed, but the positional arguments are unreliable: an exec
                // of an unknown image.
                let op = new_op(ev, idx, OpKind::Exec);
                self.exec_completed(pi, UNKNOWN_IMAGE);
                Some(op)
            } else {
                self.register_generic_ret(pi, ev);
                None
            }
        } else {
            match ev.kind {
                EventKind::Exit => self.exit_op(pi, idx, ev, OpKind::Exit),
                EventKind::Killed => self.exit_op(pi, idx, ev, OpKind::Killed),
                EventKind::Signal => {
                    let mut op = new_op(ev, idx, OpKind::Signal);
                    op.flags.push(ev.name.clone());
                    Some(op)
                }
                EventKind::Syscall => self.syscall(pi, idx, ev),
            }
        };
        if let Some(op) = op {
            self.ops.push(op);
        }
        let is_final_exit = self
            .doc
            .processes
            .get(pi)
            .and_then(|r| r.exit.as_ref())
            .is_some_and(|x| x.event == ev.id);
        if is_final_exit && let Some(st) = self.st_mut(pi) {
            // Free descriptor state; the instance is gone (PID reuse gets a new instance).
            st.fds = FdTable::default();
            st.pending.clear();
            st.epoll = EpollMap::default();
        }
    }

    /// Initializes the state of a process the first time it is seen.
    fn ensure_state(&mut self, pi: usize, ev: &Event) {
        if self.st(pi).is_some() {
            return;
        }
        let parent_id = self
            .doc
            .processes
            .get(pi)
            .and_then(|r| r.parent.process.as_deref());
        let parent = parent_id
            .and_then(|p| self.proc_index.get(p).copied())
            .filter(|&q| q != pi);
        let state = match parent.and_then(|q| self.inherit_from(q)) {
            Some(st) => st,
            None => {
                // Root of the observed ancestry: an exec as the first event defines the image;
                // otherwise the image (and ancestry) is unknown.
                let starts_with_exec =
                    parent_id.is_none() && ev.kind == EventKind::Syscall && is_exec_name(&ev.name);
                let chain = if starts_with_exec {
                    Vec::new()
                } else {
                    vec![Rc::from(UNKNOWN_IMAGE)]
                };
                ProcState::fresh(chain)
            }
        };
        if let Some(slot) = self.states.get_mut(pi) {
            *slot = Some(state);
        }
    }

    /// Child state copied from the current state of `parent` (`None` when the parent has
    /// no state yet).
    fn inherit_from(&mut self, parent: usize) -> Option<ProcState> {
        let cost = self.st(parent)?.fds.len();
        let affordable = self.charge(cost);
        if !affordable {
            self.limit(notes::FD_COPY_LIMIT);
        }
        let st = self.st(parent)?;
        let fds = if affordable {
            st.fds.clone()
        } else {
            FdTable::default()
        };
        Some(ProcState::child_of(st, fds))
    }

    // ----- descriptor table helpers -------------------------------------------------------

    /// Sets (or with `None`, forgets) descriptor `fd` of process `pi`. Pending connects and
    /// `epoll` registrations of the old descriptor are dropped (the number now refers to
    /// something else).
    fn set_fd(&mut self, pi: usize, fd: i64, entry: Option<FdEntry>) {
        if fd < 0 {
            return;
        }
        if let Some(st) = self.st_mut(pi) {
            st.forget_fd(fd);
        }
        self.put_fd(pi, fd, entry);
    }

    /// Writes the table entry of `fd` without forgetting what is known about the number
    /// (for a descriptor that existed before, first described by this event).
    fn put_fd(&mut self, pi: usize, fd: i64, entry: Option<FdEntry>) {
        if fd < 0 {
            return;
        }
        let max = self.max_fds;
        let Some(st) = self.st_mut(pi) else { return };
        let refused = match entry {
            None => {
                st.fds.remove(fd);
                false
            }
            Some(e) => !st.fds.insert(fd, e, max),
        };
        if refused {
            self.limit(notes::FD_LIMIT);
        }
    }

    fn close_fd(&mut self, pi: usize, fd: i64) {
        if let Some(st) = self.st_mut(pi) {
            st.fds.remove(fd);
            st.forget_fd(fd);
        }
    }

    /// What is known about a descriptor argument: `-y` path annotation (direct), table
    /// entry (derived), socket endpoints.
    fn view_fd(&self, pi: usize, arg: Option<&Arg>) -> FdView {
        let mut view = FdView {
            fd: int_of(arg),
            ..FdView::default()
        };
        let annotation = fd_annotation(arg);
        if let Some(a) = annotation {
            view.known = true;
            if is_path_annotation(a) {
                view.path = Some(self.annotated(a));
            } else {
                view.socket = is_socket_annotation(a);
            }
        }
        let entry = view.fd.and_then(|fd| self.st(pi)?.fds.get(fd));
        if let Some(entry) = entry {
            view.known = true;
            match &entry.target {
                // A table path is used only when this event carries no annotation; an
                // annotation is direct evidence and wins over a possibly stale entry.
                Target::Path { path, relation } if annotation.is_none() => {
                    view.path = Some(ResolvedPath {
                        path: path.to_string(),
                        relation: weaker(Relation::Derived, *relation),
                        via: entry.via(),
                        literal: None,
                    });
                }
                Target::Socket(info) if !annotation.is_some_and(is_path_annotation) => {
                    view.socket = true;
                    view.local = info
                        .local
                        .as_ref()
                        .map(|(e, id)| (e.clone(), id.to_string()));
                    view.peer = info
                        .peer
                        .as_ref()
                        .map(|(e, id)| (e.clone(), id.to_string()));
                }
                _ => {}
            }
        }
        view
    }

    /// Updates the socket entry for `fd` (creating one when the descriptor is unknown or
    /// was recorded as something else).
    fn update_socket(
        &mut self,
        pi: usize,
        fd: i64,
        origin: &str,
        update: impl FnOnce(&mut SocketInfo),
    ) {
        if fd < 0 {
            return;
        }
        let existing = self
            .st_mut(pi)
            .and_then(|st| st.fds.get_mut(fd))
            .and_then(|e| match &mut e.target {
                Target::Socket(info) => Some(info),
                _ => None,
            });
        match existing {
            Some(info) => update(info),
            None => {
                let mut info = SocketInfo::default();
                update(&mut info);
                // The descriptor's close-on-exec flag is not established by this event. The
                // descriptor existed before: what is known about it (pending connects,
                // `epoll` registrations) still applies.
                self.put_fd(
                    pi,
                    fd,
                    Some(FdEntry::new(Target::Socket(info), None, origin)),
                );
            }
        }
    }

    /// Copies descriptor `old` to `new` (dup family). `ev` is the dup event.
    fn dup_fd(&mut self, pi: usize, ev: &Event, old_arg: Option<&Arg>, new: i64, cloexec: bool) {
        let old = int_of(old_arg);
        if old == Some(new) || new < 0 {
            return;
        }
        let annotation = ev
            .ret
            .as_ref()
            .and_then(|r| r.fd_path.as_deref())
            .or_else(|| fd_annotation(old_arg));
        let copied = old.and_then(|o| self.st(pi)?.fds.get(o).cloned());
        let entry = match (annotation, copied) {
            (Some(a), _) if is_path_annotation(a) => Some(FdEntry::new(
                self.target_from_annotation(a),
                Some(cloexec),
                &ev.id,
            )),
            (_, Some(mut e)) => {
                e.cloexec = Some(cloexec);
                e.dup = Some(Rc::from(ev.id.as_str()));
                Some(e)
            }
            (Some(a), None) => Some(FdEntry::new(
                self.target_from_annotation(a),
                Some(cloexec),
                &ev.id,
            )),
            (None, None) => None,
        };
        self.set_fd(pi, new, entry);
    }

    /// Registers a descriptor returned by a call this engine does not model, using only the
    /// `-y` return annotation (direct evidence). Close-on-exec is unknown.
    fn register_generic_ret(&mut self, pi: usize, ev: &Event) {
        if ev.outcome != Outcome::Completed {
            return;
        }
        let Some(ret) = ev.ret.as_ref() else { return };
        if let (Some(fd), Some(a)) = (ret.value, ret.fd_path.as_deref())
            && fd >= 0
        {
            let entry = FdEntry::new(self.target_from_annotation(a), None, &ev.id);
            self.set_fd(pi, fd, Some(entry));
        }
    }

    // ----- path resolution -----------------------------------------------------------------

    fn base_for(&self, pi: usize, dirfd: Option<&Arg>) -> Base {
        let is_cwd = match dirfd {
            None => true,
            Some(a) => a.has_flag("AT_FDCWD") || a.as_int() == Some(AT_FDCWD),
        };
        if is_cwd {
            return match self.st(pi) {
                Some(st) => Base {
                    path: st.cwd.path.to_string(),
                    relation: st.cwd.relation,
                    via: st.cwd.via.iter().map(|v| v.to_string()).collect(),
                },
                None => Base::unknown(),
            };
        }
        match self.view_fd(pi, dirfd).path {
            Some(p) => Base {
                path: p.path,
                relation: p.relation,
                via: p.via,
            },
            None => Base::unknown(),
        }
    }

    /// Joins a relative path onto a base directory. The flag is [`Self::redact_checked`]'s.
    fn join(&mut self, base: Base, rel: &str) -> (ResolvedPath, bool) {
        let len = base.path.len().saturating_add(rel.len()).saturating_add(1);
        if len > MAX_PATH_BYTES {
            self.limit(notes::PATH_LIMIT);
            let (path, revealing) = self.redact_checked(unknown_relative(rel));
            let resolved = ResolvedPath {
                path,
                relation: Relation::Unknown,
                via: Vec::new(),
                literal: None,
            };
            return (resolved, revealing);
        }
        let joined = format!("{}/{}", base.path, rel);
        let (normalized, cancelled) = normalize_checked(&joined);
        let path = if base.path.starts_with('/') {
            normalized
        } else {
            unknown_relative(&joined)
        };
        let (path, revealing) = self.redact_checked(path);
        let keep = cancelled && self.literal_ok(&path, revealing);
        let resolved = ResolvedPath {
            path,
            relation: weaker(Relation::Derived, base.relation),
            via: base.via,
            literal: keep.then(|| self.redact(rel.to_string())),
        };
        (resolved, revealing)
    }

    /// Resolves a path argument against `dirfd` (`None` = the cwd). An empty path resolves
    /// to the dirfd itself only when `empty_ok` (`AT_EMPTY_PATH`).
    fn resolve_path(
        &mut self,
        pi: usize,
        dirfd: Option<&Arg>,
        path: Option<&Arg>,
        empty_ok: bool,
    ) -> Option<ResolvedPath> {
        self.resolve_path_checked(pi, dirfd, path, empty_ok)
            .map(|(p, _)| p)
    }

    /// [`Self::resolve_path`] with [`Self::redact_checked`]'s flag.
    fn resolve_path_checked(
        &mut self,
        pi: usize,
        dirfd: Option<&Arg>,
        path: Option<&Arg>,
        empty_ok: bool,
    ) -> Option<(ResolvedPath, bool)> {
        let text = text_of(path)?;
        if text.starts_with('/') {
            return Some(self.absolute(&text));
        }
        let base = self.base_for(pi, dirfd);
        if text.is_empty() {
            // Base paths are stored already redacted.
            return empty_ok.then(|| (base.into_resolved(), false));
        }
        Some(self.join(base, &text))
    }

    // ----- classification ------------------------------------------------------------------

    fn syscall(&mut self, pi: usize, idx: usize, ev: &'d Event) -> Option<Op> {
        use OpKind as K;
        let arg = |i: usize| ev.arg(i);
        match ev.name.as_str() {
            // Process lifecycle.
            "execve" => Some(self.exec(pi, idx, ev, None, 0, 1, None)),
            "execveat" => Some(self.exec(pi, idx, ev, Some(0), 1, 2, Some(4))),
            "clone" | "clone2" | "clone3" | "fork" | "vfork" => self.spawn(pi, idx, ev),
            // Opens.
            "open" => Some(self.open(pi, idx, ev, None, 0, OpenFlags::Arg(1))),
            "openat" => Some(self.open(pi, idx, ev, Some(0), 1, OpenFlags::Arg(2))),
            "openat2" => Some(self.open(pi, idx, ev, Some(0), 1, OpenFlags::How(2))),
            "creat" => Some(self.open(pi, idx, ev, None, 0, OpenFlags::Creat)),
            // Data transfer.
            "read" | "readv" | "pread" | "pread64" | "preadv" | "preadv2" => {
                Some(self.io(pi, idx, ev, K::Read))
            }
            "write" | "writev" | "pwrite" | "pwrite64" | "pwritev" | "pwritev2" => {
                Some(self.io(pi, idx, ev, K::Write))
            }
            // Transfers: (destination, source) descriptor argument positions.
            "sendfile" | "sendfile64" => Some(self.transfer(pi, idx, ev, 0, 1)),
            "copy_file_range" | "splice" => Some(self.transfer(pi, idx, ev, 2, 0)),
            "tee" => Some(self.transfer(pi, idx, ev, 1, 0)),
            // Probes.
            "stat" | "lstat" | "stat64" | "lstat64" | "readlink" => {
                Some(self.path_op(pi, idx, ev, K::Probe, 0, &[]))
            }
            "access" => Some(self.path_op(pi, idx, ev, K::Probe, 0, &[1])),
            "fstat" | "fstat64" => Some(self.fd_op(pi, idx, ev, K::Probe, &[])),
            "newfstatat" | "fstatat64" => Some(self.at_op(pi, idx, ev, K::Probe, 0, 1, &[3])),
            "statx" => Some(self.at_op(pi, idx, ev, K::Probe, 0, 1, &[2])),
            "faccessat" => Some(self.at_op(pi, idx, ev, K::Probe, 0, 1, &[2])),
            "faccessat2" => Some(self.at_op(pi, idx, ev, K::Probe, 0, 1, &[2, 3])),
            "readlinkat" => Some(self.at_op(pi, idx, ev, K::Probe, 0, 1, &[])),
            // Namespace changes.
            "unlink" => Some(self.path_op(pi, idx, ev, K::Unlink, 0, &[])),
            "unlinkat" => {
                let kind = if has_flag(arg(2), "AT_REMOVEDIR") {
                    K::Rmdir
                } else {
                    K::Unlink
                };
                Some(self.at_op(pi, idx, ev, kind, 0, 1, &[2]))
            }
            "rmdir" => Some(self.path_op(pi, idx, ev, K::Rmdir, 0, &[])),
            "mkdir" => Some(self.path_op(pi, idx, ev, K::Mkdir, 0, &[1])),
            "mkdirat" => Some(self.at_op(pi, idx, ev, K::Mkdir, 0, 1, &[2])),
            "mknod" => Some(self.path_op(pi, idx, ev, K::CreateNew, 0, &[1])),
            "mknodat" => Some(self.at_op(pi, idx, ev, K::CreateNew, 0, 1, &[2])),
            "rename" => Some(self.two_paths(pi, idx, ev, K::Rename, (None, 0), (None, 1), None)),
            "renameat" => {
                Some(self.two_paths(pi, idx, ev, K::Rename, (Some(0), 1), (Some(2), 3), None))
            }
            "renameat2" => {
                Some(self.two_paths(pi, idx, ev, K::Rename, (Some(0), 1), (Some(2), 3), Some(4)))
            }
            "link" => Some(self.two_paths(pi, idx, ev, K::Link, (None, 0), (None, 1), None)),
            "linkat" => {
                Some(self.two_paths(pi, idx, ev, K::Link, (Some(0), 1), (Some(2), 3), Some(4)))
            }
            "symlink" => Some(self.symlink(pi, idx, ev, (None, 1))),
            "symlinkat" => Some(self.symlink(pi, idx, ev, (Some(1), 2))),
            // Metadata.
            "chmod" => Some(self.path_op(pi, idx, ev, K::Chmod, 0, &[1])),
            "fchmod" => Some(self.fd_op(pi, idx, ev, K::Chmod, &[1])),
            "fchmodat" | "fchmodat2" => Some(self.at_op(pi, idx, ev, K::Chmod, 0, 1, &[2, 3])),
            "chown" | "lchown" | "chown32" | "lchown32" => {
                Some(self.path_op(pi, idx, ev, K::Chown, 0, &[]))
            }
            "fchown" | "fchown32" => Some(self.fd_op(pi, idx, ev, K::Chown, &[])),
            "fchownat" => Some(self.at_op(pi, idx, ev, K::Chown, 0, 1, &[4])),
            "truncate" | "truncate64" => Some(self.path_op(pi, idx, ev, K::Truncate, 0, &[])),
            "ftruncate" | "ftruncate64" => Some(self.fd_op(pi, idx, ev, K::Truncate, &[])),
            "chdir" => Some(self.chdir(pi, idx, ev, false)),
            "fchdir" => Some(self.chdir(pi, idx, ev, true)),
            // Sockets.
            "socket" => Some(self.socket(pi, idx, ev)),
            "socketpair" => Some(self.socketpair(pi, idx, ev)),
            "connect" => Some(self.connect(pi, idx, ev)),
            "bind" => Some(self.bind(pi, idx, ev)),
            "listen" => Some(self.listen(pi, idx, ev)),
            "accept" | "accept4" => Some(self.accept(pi, idx, ev)),
            "send" | "sendto" | "sendmsg" | "sendmmsg" => {
                Some(self.send_recv(pi, idx, ev, K::Send))
            }
            "recv" | "recvfrom" | "recvmsg" | "recvmmsg" => {
                Some(self.send_recv(pi, idx, ev, K::Recv))
            }
            "getsockopt" => self.sockopt(pi, idx, ev),
            // Readiness of pending connects; no op.
            "poll" | "ppoll" | "ppoll_time64" | "select" | "_newselect" | "pselect6"
            | "pselect6_time64" | "epoll_wait" | "epoll_pwait" | "epoll_pwait2" => {
                self.readiness(pi, ev);
                None
            }
            "epoll_ctl" => {
                self.epoll_ctl(pi, ev);
                None
            }
            // Memory.
            "mmap" | "mmap2" => self.mmap(pi, idx, ev),
            "mprotect" | "pkey_mprotect" => {
                let prot = flags_of(arg(2));
                let wx =
                    prot.iter().any(|f| f == "PROT_WRITE") && prot.iter().any(|f| f == "PROT_EXEC");
                wx.then(|| {
                    let mut op = new_op(ev, idx, K::ProtectExecWritable);
                    op.flags = prot;
                    op
                })
            }
            // Signals, credentials, tracing.
            "kill" | "tkill" | "rt_sigqueueinfo" => {
                Some(self.simple(ev, idx, K::Signal, flags_of(arg(1))))
            }
            "pidfd_send_signal" => {
                let mut op = self.simple(ev, idx, K::Signal, flags_of(arg(1)));
                op.fd = int_of(arg(0));
                let annotated = fd_annotation(arg(0)).and_then(pidfd_annotation);
                op.pidfd_target = annotated.or_else(|| {
                    let entry = self.st(pi)?.fds.get(op.fd?)?;
                    match entry.target {
                        Target::Pidfd(pid) => {
                            op.supporting.extend(entry.via());
                            Some(pid)
                        }
                        _ => None,
                    }
                });
                Some(finalize(op, Vec::new()))
            }
            "tgkill" | "rt_tgsigqueueinfo" => {
                Some(self.simple(ev, idx, K::Signal, flags_of(arg(2))))
            }
            "ptrace" => Some(self.simple(ev, idx, K::Ptrace, flags_of(arg(0)))),
            name if CREDENTIAL_SYSCALLS.contains(&name) => {
                let ids = ev
                    .args
                    .iter()
                    .filter_map(|a| a.as_int().map(|v| v.to_string()))
                    .collect();
                Some(self.simple(ev, idx, K::SetCredentials, ids))
            }
            // Descriptor plumbing: table updates only, no op.
            "close" => {
                if let Some(fd) = int_of(arg(0)) {
                    self.close_fd(pi, fd);
                }
                None
            }
            "close_range" => {
                self.close_range(pi, ev);
                None
            }
            "dup" => {
                if ev.outcome == Outcome::Completed
                    && let Some(new) = ev.ret_value()
                {
                    self.dup_fd(pi, ev, arg(0), new, false);
                }
                None
            }
            "dup2" | "dup3" => {
                if ev.outcome == Outcome::Completed
                    && let Some(new) = ev.ret_value().or_else(|| int_of(arg(1)))
                {
                    let cloexec = ev.name == "dup3" && has_flag(arg(2), "O_CLOEXEC");
                    self.dup_fd(pi, ev, arg(0), new, cloexec);
                }
                None
            }
            "fcntl" | "fcntl64" => {
                self.fcntl(pi, ev);
                None
            }
            "ioctl" if !clone_request(ev).is_empty() => Some(self.clone_ioctl(pi, idx, ev)),
            "ioctl" => {
                if ev.outcome == Outcome::Completed
                    && let Some(fd) = int_of(arg(0))
                {
                    let cloexec = if has_flag(arg(1), "FIOCLEX") {
                        Some(true)
                    } else if has_flag(arg(1), "FIONCLEX") {
                        Some(false)
                    } else {
                        None
                    };
                    if let (Some(c), Some(st)) = (cloexec, self.st_mut(pi)) {
                        st.fds.set_cloexec(fd, Some(c));
                    }
                }
                None
            }
            "pipe" | "pipe2" => {
                if ev.outcome == Outcome::Completed {
                    let cloexec = has_flag(arg(1), "O_CLOEXEC");
                    let fds: Vec<i64> = elements(arg(0))
                        .iter()
                        .filter_map(Arg::as_int)
                        .take(2)
                        .collect();
                    for fd in fds {
                        self.set_fd(
                            pi,
                            fd,
                            Some(FdEntry::new(Target::Pipe, Some(cloexec), &ev.id)),
                        );
                    }
                }
                None
            }
            name if ANON_FD_SYSCALLS.contains(&name) => {
                if ev.outcome == Outcome::Completed
                    && let Some(fd) = ev.ret_value()
                {
                    let annotated = ev
                        .ret
                        .as_ref()
                        .and_then(|r| r.fd_path.as_deref())
                        .map(|a| self.target_from_annotation(a));
                    let target = match annotated {
                        Some(t @ Target::Pidfd(_)) => t,
                        // `pidfd_open(pid, …)`: a descriptor for that process.
                        _ if name == "pidfd_open" => int_of(arg(0))
                            .filter(|pid| *pid > 0)
                            .map_or(Target::Anon, Target::Pidfd),
                        Some(t) => t,
                        None => Target::Anon,
                    };
                    // `pidfd_open` and `pidfd_getfd` always set close-on-exec.
                    let cloexec = has_cloexec_flag(ev) || name.starts_with("pidfd_");
                    let entry = FdEntry::new(target, Some(cloexec), &ev.id);
                    self.set_fd(pi, fd, Some(entry));
                }
                None
            }
            _ => {
                self.register_generic_ret(pi, ev);
                None
            }
        }
    }

    fn simple(&self, ev: &Event, idx: usize, kind: OpKind, flags: Vec<String>) -> Op {
        let mut op = new_op(ev, idx, kind);
        op.flags = flags;
        op
    }

    fn exit_op(&self, pi: usize, idx: usize, ev: &Event, kind: OpKind) -> Option<Op> {
        let rec = self.doc.processes.get(pi)?;
        let record_exit = rec.exit.as_ref().filter(|x| x.event == ev.id);
        // A thread's own exit record is not the process's termination.
        if record_exit.is_none() && ev.task != rec.pid {
            return None;
        }
        let mut op = new_op(ev, idx, kind);
        if kind == OpKind::Killed {
            let signal = record_exit.and_then(|x| x.signal.clone()).or_else(|| {
                deep_names(&ev.args, &|n| n.starts_with("SIG"))
                    .into_iter()
                    .next()
            });
            op.flags.extend(signal);
            if record_exit.is_some_and(|x| x.core_dumped) {
                op.flags.push("core_dumped".into());
            }
        }
        Some(op)
    }

    #[allow(clippy::too_many_arguments)]
    fn exec(
        &mut self,
        pi: usize,
        idx: usize,
        ev: &Event,
        dirfd: Option<usize>,
        path_i: usize,
        argv_i: usize,
        flags_i: Option<usize>,
    ) -> Op {
        let mut op = new_op(ev, idx, OpKind::Exec);
        let flags_arg = flags_i.and_then(|i| ev.arg(i));
        if flags_i.is_some() {
            op.flags = flags_of(flags_arg);
        }
        let empty_ok = has_flag(flags_arg, "AT_EMPTY_PATH");
        let mut path =
            self.resolve_path(pi, dirfd.and_then(|i| ev.arg(i)), ev.arg(path_i), empty_ok);
        // `execveat(fd, "", ..., AT_EMPTY_PATH)` (fexecve) runs the file behind the
        // descriptor: its path when the descriptor is known. An unknown descriptor resolves
        // to the unknown directory `.`, which names no image.
        if text_of(ev.arg(path_i)).is_some_and(|t| t.is_empty())
            && path
                .as_ref()
                .is_some_and(|p| p.relation == Relation::Unknown && p.path == ".")
        {
            path = None;
        }
        // `execve("/proc/self/fd/N")` (glibc's `fexecve` fallback, also `/dev/fd/N`,
        // `/proc/thread-self/fd/N` and `/proc/<own PID or task>/fd/N`) runs the file behind
        // descriptor N: its path when the table knows it, `derived`, with the recorded text
        // as `literal`.
        if let Some(text) = text_of(ev.arg(path_i))
            && let Some(fd) = self.own_fd_link(pi, ev, &text)
            && let Some(resolved) = self.fd_path(pi, fd)
        {
            path = Some(ResolvedPath {
                literal: Some(text),
                ..resolved
            });
        }
        let argv = argv_strings(ev.arg(argv_i));
        op.exec = path.as_ref().map(|p| ExecInfo {
            path: p.path.clone(),
            argv,
        });
        op.path = path;
        let exe = op.path_str().unwrap_or(UNKNOWN_IMAGE).to_string();
        if ev.outcome == Outcome::Completed {
            self.exec_completed(pi, &exe);
        } else if let Some(st) = self.st_mut(pi)
            && st.chain.is_empty()
        {
            // The first exec of a root failed: the image that keeps running is unknown.
            st.chain.push(Rc::from(UNKNOWN_IMAGE));
        }
        finalize(op, Vec::new())
    }

    /// Descriptor N named by a path that refers to one of the calling process's own
    /// descriptors: `/proc/self/fd/N`, `/proc/thread-self/fd/N`, `/dev/fd/N`, or
    /// `/proc/<P>/fd/N` with P the process's PID or the calling task's ID.
    fn own_fd_link(&self, pi: usize, ev: &Event, text: &str) -> Option<i64> {
        let rest = match text.strip_prefix("/dev/fd/") {
            Some(n) => n,
            None => {
                let (who, n) = text.strip_prefix("/proc/")?.split_once("/fd/")?;
                let pid = self.doc.processes.get(pi).map(|r| r.pid);
                let own = who == "self"
                    || who == "thread-self"
                    || who
                        .parse::<u32>()
                        .ok()
                        .is_some_and(|p| Some(p) == pid || p == ev.task);
                if !own {
                    return None;
                }
                n
            }
        };
        if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        rest.parse::<i64>().ok()
    }

    /// Path of descriptor `fd` from the table (`derived`, with its establishing events).
    fn fd_path(&self, pi: usize, fd: i64) -> Option<ResolvedPath> {
        let entry = self.st(pi)?.fds.get(fd)?;
        match &entry.target {
            Target::Path { path, relation } => Some(ResolvedPath {
                path: path.to_string(),
                relation: weaker(Relation::Derived, *relation),
                via: entry.via(),
                literal: None,
            }),
            _ => None,
        }
    }

    /// Effects of a successful exec of `exe` (`?` when unknown): the image is appended to
    /// the chain and close-on-exec (or unknown-flag) descriptors are dropped.
    fn exec_completed(&mut self, pi: usize, exe: &str) {
        let mut elided = false;
        if let Some(st) = self.st_mut(pi) {
            elided = st.push_chain(exe);
            for fd in st.fds.apply_exec() {
                st.forget_fd(fd);
            }
        }
        if elided {
            self.limit(notes::EXE_CHAIN_LIMIT);
        }
    }

    fn spawn(&mut self, pi: usize, idx: usize, ev: &'d Event) -> Option<Op> {
        if ev.outcome == Outcome::Completed && ev.ret_value() == Some(0) {
            // The child's view of its own clone return; the parent's event carries the op.
            return None;
        }
        let flags = deep_names(&ev.args, &|n| {
            n.starts_with("CLONE_") || n.starts_with("SIG")
        });
        let child = self
            .spawned
            .get(&(ev.id.as_str(), ev.process.as_str()))
            .copied()
            .filter(|&c| c != pi);
        if child.is_none() && self.spawn_events.contains(ev.id.as_str()) {
            self.notes.insert(notes::INCONSISTENT_PARENT_LINK);
        }
        if ev.outcome == Outcome::Completed
            && flags.iter().any(|f| f == "CLONE_PIDFD")
            && let (Some(pid), Some(fd)) = (ev.ret_value().filter(|v| *v > 0), clone_pidfd(ev))
        {
            // The parent receives a close-on-exec descriptor for the child.
            let entry = FdEntry::new(Target::Pidfd(pid), Some(true), &ev.id);
            self.set_fd(pi, fd, Some(entry));
        }
        let Some(c) = child else {
            let kind = if flags.iter().any(|f| f == "CLONE_THREAD") {
                OpKind::Other
            } else {
                OpKind::Spawn
            };
            let mut op = new_op(ev, idx, kind);
            op.flags = flags;
            return Some(op);
        };
        if self.st(c).is_none()
            && let Some(state) = self.inherit_from(pi)
            && let Some(slot) = self.states.get_mut(c)
        {
            *slot = Some(state);
        }
        let mut op = new_op(ev, idx, OpKind::Spawn);
        op.flags = flags;
        op.child = self.doc.processes.get(c).map(|r| r.id.clone());
        Some(op)
    }

    fn open(
        &mut self,
        pi: usize,
        idx: usize,
        ev: &Event,
        dirfd: Option<usize>,
        path_i: usize,
        how: OpenFlags,
    ) -> Op {
        let flags = match how {
            OpenFlags::Arg(i) => flags_of(ev.arg(i)),
            OpenFlags::How(i) => ev
                .arg(i)
                .and_then(|a| field(a, "flags"))
                .map(|f| flags_of(Some(f)))
                .unwrap_or_default(),
            OpenFlags::Creat => Vec::new(),
        };
        let has = |name: &str| flags.iter().any(|f| f == name);
        let creat_call = matches!(how, OpenFlags::Creat);
        let write = creat_call || has("O_WRONLY") || has("O_RDWR");
        let create = creat_call || has("O_CREAT");
        let excl = !creat_call && has("O_EXCL");
        let cloexec = has("O_CLOEXEC");
        // `O_TMPFILE` names a directory; the descriptor is an unnamed file in it.
        let tmpfile = flags.iter().any(|f| f == "O_TMPFILE");
        let annotation = ev
            .ret
            .as_ref()
            .and_then(|r| r.fd_path.as_deref())
            .filter(|_| ev.outcome == Outcome::Completed);
        let (resolved, revealing) = self
            .resolve_path_checked(pi, dirfd.and_then(|i| ev.arg(i)), ev.arg(path_i), false)
            .map_or((None, false), |(p, r)| (Some(p), r));
        // A path-like `-y` annotation on the returned descriptor is the path the kernel
        // resolved (symbolic links and `..` included): it is the opened file, `direct`. The
        // argument is kept as `literal` when it resolves to something else (and its text
        // cannot reveal a redacted user name, see [`Self::literal_ok`]).
        let path = match annotation {
            Some(a) if is_path_annotation(a) && !tmpfile => {
                let mut p = self.annotated(a);
                if let Some(r) = &resolved
                    && r.path != p.path
                    && self.literal_ok(&r.path, revealing)
                {
                    p.literal = text_of(ev.arg(path_i)).map(|t| self.redact(t));
                }
                Some(p)
            }
            _ => resolved,
        };
        let library = path.as_ref().is_some_and(|p| is_library_path(&p.path));
        let kind = match ev.outcome {
            Outcome::Completed if create && excl => OpKind::CreateNew,
            Outcome::Completed if create => OpKind::CreateOrTruncate,
            Outcome::Completed if library && !write => OpKind::MapLibrary,
            Outcome::Failed if library && !write && !create => OpKind::Probe,
            _ if write => OpKind::OpenWriteCapable,
            _ => OpKind::OpenRead,
        };
        let mut op = new_op(ev, idx, kind);
        if ev.outcome == Outcome::Completed
            && let Some(fd) = ev.ret_value().filter(|v| *v >= 0)
        {
            op.fd = Some(fd);
            let target = match (annotation, &path) {
                (Some(a), _) if is_path_annotation(a) => Some(self.target_from_annotation(a)),
                _ if tmpfile => Some(Target::Anon),
                (_, Some(p)) => Some(Target::Path {
                    path: Rc::from(p.path.as_str()),
                    relation: p.relation,
                }),
                (Some(a), None) => Some(self.target_from_annotation(a)),
                (None, None) => None,
            };
            let entry = target.map(|t| FdEntry::new(t, Some(cloexec), &ev.id));
            self.set_fd(pi, fd, entry);
        }
        op.flags = flags;
        op.path = path;
        finalize(op, Vec::new())
    }

    fn io(&mut self, pi: usize, idx: usize, ev: &Event, kind: OpKind) -> Op {
        let view = self.view_fd(pi, ev.arg(0));
        let mut op = new_op(ev, idx, kind);
        let mut extra = Vec::new();
        op.fd = view.fd;
        if let Some((ep, id)) = view.endpoint() {
            op.endpoint = Some(ep);
            extra.push(id);
        }
        op.path = view.path;
        op.bytes = bytes_of(ev);
        self.ready_by_data(pi, &op);
        finalize(op, extra)
    }

    /// A completed read, write, send or receive of data on a socket shows it connected:
    /// marks the connects pending on its descriptor ready.
    fn ready_by_data(&mut self, pi: usize, op: &Op) {
        if op.bytes.is_some_and(|b| b > 0)
            && let Some(fd) = op.fd
        {
            self.mark_ready(pi, fd, &op.event);
        }
    }

    /// Transfer (`sendfile`, `sendfile64`, `copy_file_range`, `splice`, `tee`) from the
    /// descriptor at `in_i` to the one at `out_i`: one op on the destination (`Send` to a
    /// socket, `Write` to another known descriptor, `Other` when the destination is
    /// unknown), with `path2` = the source file when the source descriptor resolves to a
    /// path (its establishing events in `supporting`) and `bytes` = the count transferred.
    fn transfer(&mut self, pi: usize, idx: usize, ev: &Event, out_i: usize, in_i: usize) -> Op {
        self.transfer_between(pi, idx, ev, ev.arg(out_i), ev.arg(in_i))
    }

    /// [`Self::transfer`] with the destination and source descriptor arguments given.
    fn transfer_between(
        &mut self,
        pi: usize,
        idx: usize,
        ev: &Event,
        out_arg: Option<&Arg>,
        in_arg: Option<&Arg>,
    ) -> Op {
        let out = self.view_fd(pi, out_arg);
        let input = self.view_fd(pi, in_arg);
        let kind = if out.socket {
            OpKind::Send
        } else if out.known {
            OpKind::Write
        } else {
            OpKind::Other
        };
        let mut op = new_op(ev, idx, kind);
        let mut extra = Vec::new();
        op.fd = out.fd;
        if let Some((ep, id)) = out.endpoint() {
            op.endpoint = Some(ep);
            extra.push(id);
        }
        op.path = out.path;
        op.path2 = input.path;
        op.bytes = bytes_of(ev);
        finalize(op, extra)
    }

    /// Reflink clone `ioctl(dst, FICLONE, src)`, `ioctl(dst, FICLONERANGE, {src_fd=…})`
    /// (and the btrfs names of the same requests): a transfer from the source descriptor
    /// to `dst` like [`Self::transfer`], whose data is shared rather than copied. The
    /// request names are the op's flags; `bytes` is not established (the call returns 0).
    fn clone_ioctl(&mut self, pi: usize, idx: usize, ev: &Event) -> Op {
        let names = clone_request(ev);
        let source = ev.arg(2).map(|a| match field(a, "src_fd") {
            Some(src) => unwrap_inout(src),
            None => a,
        });
        let mut op = self.transfer_between(pi, idx, ev, ev.arg(0), source);
        op.bytes = None;
        op.flags = names;
        op
    }

    /// Path-argument operation resolved against the cwd.
    fn path_op(
        &mut self,
        pi: usize,
        idx: usize,
        ev: &Event,
        kind: OpKind,
        path_i: usize,
        flag_idx: &[usize],
    ) -> Op {
        let mut op = new_op(ev, idx, kind);
        op.flags = flag_idx.iter().flat_map(|&i| flags_of(ev.arg(i))).collect();
        op.path = self.resolve_path(pi, None, ev.arg(path_i), false);
        finalize(op, Vec::new())
    }

    /// Descriptor-argument operation (descriptor in argument 0).
    fn fd_op(&mut self, pi: usize, idx: usize, ev: &Event, kind: OpKind, flag_idx: &[usize]) -> Op {
        let view = self.view_fd(pi, ev.arg(0));
        let mut op = new_op(ev, idx, kind);
        let mut extra = Vec::new();
        op.flags = flag_idx.iter().flat_map(|&i| flags_of(ev.arg(i))).collect();
        op.fd = view.fd;
        if let Some((ep, id)) = view.endpoint() {
            op.endpoint = Some(ep);
            extra.push(id);
        }
        op.path = view.path;
        finalize(op, extra)
    }

    /// `*at` operation: dirfd + path, `AT_EMPTY_PATH` operating on the dirfd itself.
    #[allow(clippy::too_many_arguments)]
    fn at_op(
        &mut self,
        pi: usize,
        idx: usize,
        ev: &Event,
        kind: OpKind,
        dirfd_i: usize,
        path_i: usize,
        flag_idx: &[usize],
    ) -> Op {
        let mut op = new_op(ev, idx, kind);
        op.flags = flag_idx.iter().flat_map(|&i| flags_of(ev.arg(i))).collect();
        let empty_ok = op.flags.iter().any(|f| f == "AT_EMPTY_PATH");
        let dirfd = ev.arg(dirfd_i);
        op.path = self.resolve_path(pi, dirfd, ev.arg(path_i), empty_ok);
        if empty_ok && text_of(ev.arg(path_i)).is_some_and(|t| t.is_empty()) {
            op.fd = int_of(dirfd).filter(|fd| *fd >= 0);
        }
        finalize(op, Vec::new())
    }

    /// Rename/link family: `path` → `path2`.
    #[allow(clippy::too_many_arguments)]
    fn two_paths(
        &mut self,
        pi: usize,
        idx: usize,
        ev: &Event,
        kind: OpKind,
        from: (Option<usize>, usize),
        to: (Option<usize>, usize),
        flags_i: Option<usize>,
    ) -> Op {
        let mut op = new_op(ev, idx, kind);
        op.flags = flags_i.map(|i| flags_of(ev.arg(i))).unwrap_or_default();
        let empty_ok = op.flags.iter().any(|f| f == "AT_EMPTY_PATH");
        op.path = self.resolve_path(pi, from.0.and_then(|i| ev.arg(i)), ev.arg(from.1), empty_ok);
        op.path2 = self.resolve_path(pi, to.0.and_then(|i| ev.arg(i)), ev.arg(to.1), false);
        finalize(op, Vec::new())
    }

    /// `symlink(target, link)`: a relative target is interpreted relative to the link's
    /// directory, not the cwd.
    fn symlink(&mut self, pi: usize, idx: usize, ev: &Event, link: (Option<usize>, usize)) -> Op {
        let mut op = new_op(ev, idx, OpKind::Link);
        let link_path =
            self.resolve_path(pi, link.0.and_then(|i| ev.arg(i)), ev.arg(link.1), false);
        op.path = match (text_of(ev.arg(0)), &link_path) {
            (Some(t), _) if t.starts_with('/') => Some(self.absolute(&t).0),
            (Some(t), Some(l)) if !t.is_empty() => {
                let base = Base {
                    path: parent_dir(&l.path),
                    relation: l.relation,
                    via: l.via.clone(),
                };
                Some(self.join(base, &t).0)
            }
            (Some(t), None) if !t.is_empty() => Some(ResolvedPath {
                path: self.redact(unknown_relative(&t)),
                relation: Relation::Unknown,
                via: Vec::new(),
                literal: None,
            }),
            _ => None,
        };
        op.path2 = link_path;
        finalize(op, Vec::new())
    }

    fn chdir(&mut self, pi: usize, idx: usize, ev: &Event, by_fd: bool) -> Op {
        let op = if by_fd {
            self.fd_op(pi, idx, ev, OpKind::Chdir, &[])
        } else {
            self.path_op(pi, idx, ev, OpKind::Chdir, 0, &[])
        };
        if ev.outcome == Outcome::Completed {
            let cwd = match &op.path {
                Some(p) => Located {
                    path: Rc::from(p.path.as_str()),
                    relation: p.relation,
                    via: Some(Rc::from(ev.id.as_str())),
                },
                None => Located {
                    via: Some(Rc::from(ev.id.as_str())),
                    ..Located::unknown()
                },
            };
            if let Some(st) = self.st_mut(pi) {
                st.cwd = cwd;
            }
        }
        op
    }

    fn socket(&mut self, pi: usize, idx: usize, ev: &Event) -> Op {
        let mut op = new_op(ev, idx, OpKind::Socket);
        op.flags = symbols_of(ev.arg(0));
        op.flags.extend(symbols_of(ev.arg(1)));
        op.flags.extend(symbols_of(ev.arg(2)));
        if ev.outcome == Outcome::Completed
            && let Some(fd) = ev.ret_value().filter(|v| *v >= 0)
        {
            op.fd = Some(fd);
            let cloexec = has_flag(ev.arg(1), "SOCK_CLOEXEC");
            let entry = FdEntry::new(Target::Socket(SocketInfo::default()), Some(cloexec), &ev.id);
            self.set_fd(pi, fd, Some(entry));
        }
        op
    }

    fn socketpair(&mut self, pi: usize, idx: usize, ev: &Event) -> Op {
        let mut op = new_op(ev, idx, OpKind::Socket);
        op.flags = symbols_of(ev.arg(0));
        op.flags.extend(symbols_of(ev.arg(1)));
        op.flags.extend(symbols_of(ev.arg(2)));
        if ev.outcome == Outcome::Completed {
            let cloexec = has_flag(ev.arg(1), "SOCK_CLOEXEC");
            let fds: Vec<i64> = elements(ev.arg(3))
                .iter()
                .filter_map(Arg::as_int)
                .take(2)
                .collect();
            op.fd = fds.first().copied();
            for fd in fds {
                let entry =
                    FdEntry::new(Target::Socket(SocketInfo::default()), Some(cloexec), &ev.id);
                self.set_fd(pi, fd, Some(entry));
            }
        }
        op
    }

    fn connect(&mut self, pi: usize, idx: usize, ev: &Event) -> Op {
        let mut op = new_op(ev, idx, OpKind::Connect);
        let fd = int_of(ev.arg(0));
        let endpoint = self.endpoint_of(pi, ev.arg(1));
        op.fd = fd;
        op.endpoint = endpoint.clone();
        if let (Some(fd), Some(ep)) = (fd, endpoint)
            && matches!(ev.outcome, Outcome::Completed | Outcome::Pending)
        {
            let origin: Rc<str> = Rc::from(ev.id.as_str());
            self.update_socket(pi, fd, &ev.id, |info| info.peer = Some((ep, origin)));
        }
        if ev.outcome == Outcome::Pending
            && let Some(fd) = fd
        {
            let op_index = self.ops.len();
            let max = self.max_fds;
            if let Some(st) = self.st_mut(pi)
                && (st.pending.contains_key(&fd) || st.pending.len() < max)
            {
                let entry = st.pending.entry(fd).or_insert_with(Pending::default);
                if entry.ops.len() < MAX_PENDING_PER_FD {
                    entry.ops.push(op_index);
                }
            }
        }
        // `EISCONN`: the socket is connected, so the non-blocking connects still pending on
        // this descriptor completed. The literal failure of this call is kept.
        let mut extra = Vec::new();
        if ev.outcome == Outcome::Failed
            && ev.errno() == Some("EISCONN")
            && let Some(fd) = fd
        {
            extra = self.resolve_pending(pi, fd, &Ok(()), &ev.id);
        }
        finalize(op, extra)
    }

    /// Records that descriptor `fd` of process `pi` was shown writable or connected by
    /// event `id`, for the connects pending on it (see [`Pending::ready`]).
    fn mark_ready(&mut self, pi: usize, fd: i64, id: &str) {
        if let Some(p) = self.st_mut(pi).and_then(|st| st.pending.get_mut(&fd))
            && p.ready.is_none()
        {
            p.ready = Some(Rc::from(id));
        }
    }

    /// Readiness reported by a completed `poll`/`ppoll` (returned `revents` in the return
    /// annotation), `select`/`pselect6` (the returned `out` set) or `epoll_wait`/
    /// `epoll_pwait`/`epoll_pwait2` (returned events, mapped to descriptors through the
    /// `epoll_ctl` registrations): descriptors reported writable are marked ready.
    fn readiness(&mut self, pi: usize, ev: &Event) {
        if ev.outcome != Outcome::Completed || ev.ret_value().is_none_or(|n| n <= 0) {
            return;
        }
        let writable: Vec<i64> = match ev.name.as_str() {
            "poll" | "ppoll" | "ppoll_time64" => ev
                .ret
                .as_ref()
                .and_then(|r| r.annotation.as_deref())
                .map(poll_writable)
                .unwrap_or_default(),
            "select" | "_newselect" | "pselect6" | "pselect6_time64" => ev
                .ret
                .as_ref()
                .and_then(|r| r.annotation.as_deref())
                .map(select_writable)
                .unwrap_or_default(),
            _ => {
                let Some(epfd) = int_of(ev.arg(0)) else {
                    return;
                };
                let Some(st) = self.st(pi) else { return };
                elements(ev.arg(1))
                    .iter()
                    .filter(|e| {
                        epoll_member(e, "events", 0)
                            .is_some_and(|f| f.has_flag("EPOLLOUT") || f.has_flag("EPOLLWRNORM"))
                    })
                    .filter_map(epoll_data)
                    .filter_map(|data| st.epoll.lookup(epfd, data))
                    .collect()
            }
        };
        for fd in writable {
            self.mark_ready(pi, fd, &ev.id);
        }
    }

    /// `epoll_ctl(epfd, EPOLL_CTL_ADD|MOD|DEL, fd, {events, data})`: keeps the mapping from
    /// user data to descriptor that [`Self::readiness`] needs.
    fn epoll_ctl(&mut self, pi: usize, ev: &Event) {
        if ev.outcome != Outcome::Completed {
            return;
        }
        let (Some(epfd), Some(fd)) = (int_of(ev.arg(0)), int_of(ev.arg(2))) else {
            return;
        };
        let op = ev.arg(1);
        let max = self.max_fds;
        let Some(st) = self.st_mut(pi) else { return };
        if has_flag(op, "EPOLL_CTL_DEL") {
            st.epoll.remove(epfd, fd);
        } else if has_flag(op, "EPOLL_CTL_ADD") || has_flag(op, "EPOLL_CTL_MOD") {
            match ev.arg(3).and_then(epoll_data) {
                // A refused registration only leaves readiness unknown.
                Some(data) => {
                    st.epoll.insert(epfd, fd, data, max);
                }
                None => st.epoll.remove(epfd, fd),
            }
        }
    }

    /// Endpoint of a decoded socket address. An `AF_UNIX` path is a filesystem path the
    /// kernel resolves like any other: a relative one is joined onto the known cwd (kept
    /// as recorded while the cwd is unknown), and under `--redact-home` the produced path
    /// gets the same rule as every other produced path (see [`Self::redact`]).
    fn endpoint_of(&mut self, pi: usize, arg: Option<&Arg>) -> Option<Endpoint> {
        let mut ep = endpoint_from_sockaddr(arg?)?;
        let is_path = ep.family == "unix"
            && !ep.address.is_empty()
            && !ep.address.starts_with('@')
            && ep.address != "<unnamed>";
        if !is_path {
            return Some(ep);
        }
        if ep.address.starts_with('/') {
            // The importer already applied the rule to the recorded text; normalization can
            // still bring a component next to `/home/`.
            let (normalized, _) = normalize_checked(&ep.address);
            if let (redacted, true) = self.redact_checked(normalized) {
                ep.address = redacted;
            }
        } else {
            let base = self.base_for(pi, None);
            if base.path.starts_with('/') {
                let rel = std::mem::take(&mut ep.address);
                let (joined, _) = self.join(base, &rel);
                ep.address = joined.path;
            }
        }
        Some(ep)
    }

    /// Resolves the connects pending on descriptor `fd` of process `pi` to `result`
    /// (`Ok` = completed, `Err(errno)` = failed), adding the resolving event `resolver` to
    /// their `supporting`. Returns the resolved connect event IDs (for the resolver's own
    /// `supporting`). Each pending connect is resolved at most once.
    fn resolve_pending(
        &mut self,
        pi: usize,
        fd: i64,
        result: &Result<(), String>,
        resolver: &str,
    ) -> Vec<String> {
        let resolved = self
            .st_mut(pi)
            .and_then(|st| st.pending.remove(&fd))
            .unwrap_or_default();
        let ready = resolved.ready.as_deref().map(str::to_string);
        let mut events = Vec::with_capacity(resolved.ops.len());
        for i in resolved.ops {
            if let Some(connect) = self.ops.get_mut(i) {
                match result {
                    Ok(()) => {
                        connect.outcome = Outcome::Completed;
                        connect.errno = None;
                    }
                    Err(e) => {
                        connect.outcome = Outcome::Failed;
                        connect.errno = Some(e.clone());
                    }
                }
                connect.supporting.push(resolver.to_string());
                if result.is_ok() {
                    connect.supporting.extend(ready.clone());
                }
                connect.supporting.sort_by_cached_key(|id| event_order(id));
                connect.supporting.dedup();
                events.push(connect.event.clone());
            }
        }
        events
    }

    fn bind(&mut self, pi: usize, idx: usize, ev: &Event) -> Op {
        let mut op = new_op(ev, idx, OpKind::Bind);
        let fd = int_of(ev.arg(0));
        let endpoint = self.endpoint_of(pi, ev.arg(1));
        op.fd = fd;
        op.endpoint = endpoint.clone();
        if let (Some(fd), Some(ep)) = (fd, endpoint)
            && ev.outcome == Outcome::Completed
        {
            let origin: Rc<str> = Rc::from(ev.id.as_str());
            self.update_socket(pi, fd, &ev.id, |info| info.local = Some((ep, origin)));
        }
        op
    }

    fn listen(&mut self, pi: usize, idx: usize, ev: &Event) -> Op {
        let view = self.view_fd(pi, ev.arg(0));
        let mut op = new_op(ev, idx, OpKind::Listen);
        let mut extra = Vec::new();
        op.fd = view.fd;
        if let Some((ep, id)) = view.local {
            op.endpoint = Some(ep);
            extra.push(id);
        }
        finalize(op, extra)
    }

    fn accept(&mut self, pi: usize, idx: usize, ev: &Event) -> Op {
        let view = self.view_fd(pi, ev.arg(0));
        let mut op = new_op(ev, idx, OpKind::Accept);
        let mut extra = Vec::new();
        if let Some((ep, id)) = view.local.clone() {
            op.endpoint = Some(ep);
            extra.push(id);
        }
        op.flags = symbols_of(ev.arg(3));
        if ev.outcome == Outcome::Completed
            && let Some(fd) = ev.ret_value().filter(|v| *v >= 0)
        {
            op.fd = Some(fd);
            let origin: Rc<str> = Rc::from(ev.id.as_str());
            let peer = self
                .endpoint_of(pi, ev.arg(1))
                .map(|e| (e, Rc::clone(&origin)));
            let local = view.local.map(|(e, id)| (e, Rc::from(id.as_str())));
            let cloexec = has_flag(ev.arg(3), "SOCK_CLOEXEC");
            let entry = FdEntry::new(
                Target::Socket(SocketInfo { local, peer }),
                Some(cloexec),
                &ev.id,
            );
            self.set_fd(pi, fd, Some(entry));
        }
        finalize(op, extra)
    }

    fn send_recv(&mut self, pi: usize, idx: usize, ev: &Event, kind: OpKind) -> Op {
        let view = self.view_fd(pi, ev.arg(0));
        let mut op = new_op(ev, idx, kind);
        let mut extra = Vec::new();
        let recorded = match ev.name.as_str() {
            "sendto" | "recvfrom" => self.endpoint_of(pi, ev.arg(4)),
            "sendmsg" | "recvmsg" => {
                let name = ev.arg(1).and_then(|m| field(m, "msg_name"));
                self.endpoint_of(pi, name)
            }
            _ => None,
        };
        op.fd = view.fd;
        op.endpoint = match recorded {
            Some(ep) => Some(ep),
            None => view.peer.map(|(ep, id)| {
                extra.push(id);
                ep
            }),
        };
        op.bytes = bytes_of(ev);
        self.ready_by_data(pi, &op);
        finalize(op, extra)
    }

    /// `getsockopt(fd, SOL_SOCKET, SO_ERROR, [v], ...)`: resolves pending connects on the
    /// same descriptor of the same process.
    fn sockopt(&mut self, pi: usize, idx: usize, ev: &Event) -> Option<Op> {
        if !has_flag(ev.arg(1), "SOL_SOCKET") || !has_flag(ev.arg(2), "SO_ERROR") {
            return None;
        }
        let view = self.view_fd(pi, ev.arg(0));
        let mut op = new_op(ev, idx, OpKind::SockOptResult);
        let mut extra = Vec::new();
        op.fd = view.fd;
        if let Some((ep, id)) = view.peer {
            op.endpoint = Some(ep);
            extra.push(id);
        }
        // Ok(()) = SO_ERROR 0; Err(name) = a socket error; None = not established.
        let value = ev.arg(3).map(first_element);
        let so_error: Option<Result<(), String>> = match value {
            Some(Arg::Int { v: 0 }) => Some(Ok(())),
            Some(Arg::Int { v }) => Some(Err(v.to_string())),
            Some(Arg::Sym { v }) if v == "0" => Some(Ok(())),
            Some(Arg::Sym { v }) if v.starts_with('E') => Some(Err(v.clone())),
            _ => None,
        };
        op.flags.push("SO_ERROR".into());
        match &so_error {
            Some(Ok(())) => op.flags.push("0".into()),
            Some(Err(e)) => op.flags.push(e.clone()),
            None => {}
        }
        if ev.outcome == Outcome::Completed
            && let (Some(result), Some(fd)) = (so_error, view.fd)
        {
            // `SO_ERROR` is also 0 while the connection is still being set up (a poll that
            // timed out, or no wait at all): 0 establishes completion only after the
            // descriptor was shown writable or connected. An error value is final.
            let ready = self
                .st(pi)
                .and_then(|st| st.pending.get(&fd))
                .and_then(|p| p.ready.as_deref())
                .map(str::to_string);
            if result.is_err() || ready.is_some() {
                extra.extend(ready);
                extra.extend(self.resolve_pending(pi, fd, &result, &ev.id));
            }
        }
        Some(finalize(op, extra))
    }

    fn mmap(&mut self, pi: usize, idx: usize, ev: &Event) -> Option<Op> {
        let prot = flags_of(ev.arg(2));
        let map_flags = flags_of(ev.arg(3));
        let has = |list: &[String], name: &str| list.iter().any(|f| f == name);
        let write_exec = has(&prot, "PROT_WRITE") && has(&prot, "PROT_EXEC");
        let exec_like = has(&prot, "PROT_EXEC") || has(&map_flags, "MAP_DENYWRITE");
        if !write_exec && !exec_like {
            return None;
        }
        let anonymous = has(&map_flags, "MAP_ANONYMOUS") || has(&map_flags, "MAP_ANON");
        let fd_arg = ev.arg(4);
        let file_backed = !anonymous && int_of(fd_arg).is_some_and(|fd| fd >= 0);
        let view = if file_backed {
            self.view_fd(pi, fd_arg)
        } else {
            FdView::default()
        };
        let kind = if write_exec {
            OpKind::MapExecWritable
        } else if view.path.is_some() {
            OpKind::MapLibrary
        } else if file_backed {
            OpKind::Other
        } else {
            return None;
        };
        let mut op = new_op(ev, idx, kind);
        op.fd = view.fd;
        op.path = view.path;
        op.flags = prot;
        op.flags.extend(map_flags);
        Some(finalize(op, Vec::new()))
    }

    fn close_range(&mut self, pi: usize, ev: &Event) {
        if ev.outcome != Outcome::Completed {
            return;
        }
        let Some(lo) = int_of(ev.arg(0)) else { return };
        // An unparseable upper bound (e.g. `~0U`) is treated as "to the end": forgetting more
        // descriptors only makes them unknown.
        let hi = int_of(ev.arg(1)).unwrap_or(i64::MAX);
        let keys = self
            .st(pi)
            .map(|st| st.fds.keys_in(lo, hi))
            .unwrap_or_default();
        if has_flag(ev.arg(2), "CLOSE_RANGE_CLOEXEC") && self.charge(keys.len()) {
            if let Some(st) = self.st_mut(pi) {
                for fd in keys {
                    st.fds.set_cloexec(fd, Some(true));
                }
            }
            return;
        }
        if has_flag(ev.arg(2), "CLOSE_RANGE_CLOEXEC") {
            // Budget exhausted: forget the range instead (conservative).
            self.limit(notes::FD_COPY_LIMIT);
        }
        for fd in keys {
            self.close_fd(pi, fd);
        }
        // Pending connects and `epoll` registrations of descriptors without a table entry
        // (an unparseable address, or a full table) are closed too; the range queries cost
        // only what they remove.
        if lo <= hi
            && let Some(st) = self.st_mut(pi)
        {
            let stale: Vec<i64> = st.pending.range(lo..=hi).map(|(fd, _)| *fd).collect();
            for fd in stale {
                st.pending.remove(&fd);
            }
            st.epoll.forget_range(lo, hi);
        }
    }

    fn fcntl(&mut self, pi: usize, ev: &Event) {
        if ev.outcome != Outcome::Completed {
            return;
        }
        let cmd = ev.arg(1);
        if has_flag(cmd, "F_DUPFD") || has_flag(cmd, "F_DUPFD_CLOEXEC") {
            if let Some(new) = ev.ret_value() {
                let cloexec = has_flag(cmd, "F_DUPFD_CLOEXEC");
                self.dup_fd(pi, ev, ev.arg(0), new, cloexec);
            }
        } else if has_flag(cmd, "F_SETFD")
            && let Some(fd) = int_of(ev.arg(0))
        {
            let cloexec = has_flag(ev.arg(2), "FD_CLOEXEC")
                || ev.arg(2).and_then(Arg::as_int).is_some_and(|v| v & 1 == 1);
            if let Some(st) = self.st_mut(pi) {
                st.fds.set_cloexec(fd, Some(cloexec));
            }
        }
    }

    // ----- output ---------------------------------------------------------------------------

    /// Builds the output. `chain_budget` bounds the bytes of executable chains and roles
    /// materialized across all processes (see [`materialize_chain`]).
    fn finish(mut self, chain_budget: usize) -> Runtime {
        let doc = self.doc;
        let mut children: Vec<Vec<String>> = vec![Vec::new(); doc.processes.len()];
        let mut processes = Vec::with_capacity(doc.processes.len());
        for (i, rec) in doc.processes.iter().enumerate() {
            if let Some(p) = rec.parent.process.as_deref() {
                match self.proc_index.get(p).copied() {
                    Some(q) if p != rec.id => {
                        // Only the first record of an ID is listed (`proc_index`), so every
                        // ID appears at most once without searching the list: O(processes).
                        if self.proc_index.get(rec.id.as_str()) == Some(&i)
                            && let Some(list) = children.get_mut(q)
                        {
                            list.push(rec.id.clone());
                        }
                    }
                    _ => {
                        self.notes.insert(notes::INCONSISTENT_PARENT_LINK);
                    }
                }
            }
        }
        let mut remaining = chain_budget;
        let mut elided = false;
        for (i, rec) in doc.processes.iter().enumerate() {
            let parent = rec
                .parent
                .process
                .clone()
                .filter(|p| *p != rec.id && self.proc_index.contains_key(p.as_str()));
            let chain = self.st(i).map(|st| st.chain.as_slice()).unwrap_or_default();
            let (exe_chain, role, cut) = materialize_chain(chain, &mut remaining);
            elided |= cut;
            processes.push(ProcInfo {
                id: rec.id.clone(),
                parent,
                exe_chain,
                role,
                exit: rec.exit.clone(),
                children: children.get_mut(i).map(std::mem::take).unwrap_or_default(),
            });
        }
        if elided {
            self.limit(notes::EXE_CHAIN_LIMIT);
        }
        Runtime {
            capture_id: doc.capture.capture_id.clone(),
            ops: self.ops,
            processes,
            notes: self.notes.into_iter().map(str::to_string).collect(),
            truncated: self.truncated,
        }
    }
}

/// Owned copy of an executable chain (`?` when empty) and its role, charged to `remaining`
/// (entry bytes plus role bytes). A chain that does not fit in what remains is not copied:
/// it becomes `...` followed by its newest entry when that entry is at most
/// [`MAX_ELIDED_ENTRY_BYTES`] (else `...` alone), costing a bounded amount; the third value
/// is then true. Total output is therefore at most the budget plus a constant per process.
fn materialize_chain(chain: &[Rc<str>], remaining: &mut usize) -> (Vec<String>, String, bool) {
    let unknown: [Rc<str>; 1];
    let chain = if chain.is_empty() {
        unknown = [Rc::from(UNKNOWN_IMAGE)];
        &unknown[..]
    } else {
        chain
    };
    let bytes = chain
        .iter()
        .map(|e| e.len())
        .fold(0usize, usize::saturating_add);
    let separators = chain.len().saturating_sub(1);
    let cost = bytes.saturating_mul(2).saturating_add(separators);
    if let Some(left) = remaining.checked_sub(cost) {
        *remaining = left;
        let exe_chain: Vec<String> = chain.iter().map(|e| e.to_string()).collect();
        let role = exe_chain.join(">");
        return (exe_chain, role, false);
    }
    let mut exe_chain = vec![CHAIN_ELIDED.to_string()];
    if let Some(newest) = chain
        .last()
        .filter(|e| e.len() <= MAX_ELIDED_ENTRY_BYTES && &***e != CHAIN_ELIDED)
    {
        exe_chain.push(newest.to_string());
    }
    let role = exe_chain.join(">");
    (exe_chain, role, true)
}

/// Reflink clone request names of an `ioctl` (`FICLONE`, `FICLONERANGE`,
/// `BTRFS_IOC_CLONE`, `BTRFS_IOC_CLONE_RANGE`; strace may print `BTRFS_IOC_CLONE or
/// FICLONE`). Empty for any other request.
fn clone_request(ev: &Event) -> Vec<String> {
    const CLONES: &[&str] = &[
        "FICLONE",
        "FICLONERANGE",
        "BTRFS_IOC_CLONE",
        "BTRFS_IOC_CLONE_RANGE",
    ];
    match ev.arg(1) {
        Some(a) => deep_names(std::slice::from_ref(a), &|n| CLONES.contains(&n)),
        None => Vec::new(),
    }
}

/// PID named by a pidfd `-y` annotation (`pid:953`).
fn pidfd_annotation(annotation: &str) -> Option<i64> {
    annotation
        .strip_prefix("pid:")
        .and_then(|p| p.parse::<i64>().ok())
        .filter(|pid| *pid > 0)
}

/// Descriptor a completed `clone`/`clone3` with `CLONE_PIDFD` stored for the parent:
/// `clone3`'s `pidfd` field (`pidfd=0x… => [4]`), or `clone`'s `parent_tid=[3]`, the only
/// one-integer array among its arguments (`CLONE_PIDFD` excludes `CLONE_PARENT_SETTID`,
/// which would print one there too).
fn clone_pidfd(ev: &Event) -> Option<i64> {
    let one = |a: &Arg| match unwrap_inout(a) {
        Arg::Array { v, .. } if v.len() == 1 => v.first().and_then(Arg::as_int),
        _ => None,
    };
    let fd = if ev.name == "clone3" {
        ev.arg(0).and_then(|a| field(a, "pidfd")).and_then(one)
    } else {
        let arrays: Vec<i64> = ev.args.iter().skip(2).filter_map(one).collect();
        match arrays.as_slice() {
            [fd] => Some(*fd),
            _ => None,
        }
    };
    fd.filter(|fd| *fd >= 0)
}

/// Maximum bytes of a readiness annotation that are scanned.
const MAX_READINESS_SCAN: usize = 64 * 1024;

/// Member of an `epoll_event` structure: by name (`events`, `data`), or at position `pos`
/// for the older unnamed form `{EPOLLOUT, {u32=6, u64=6}}`.
fn epoll_member<'a>(arg: &'a Arg, key: &str, pos: usize) -> Option<&'a Arg> {
    field(arg, key).or_else(|| match unwrap_inout(arg) {
        Arg::Struct { v, .. } if v.iter().all(|f| f.k.is_none()) => v.get(pos).map(|f| &f.v),
        _ => None,
    })
}

/// User data of an `epoll_event` (`data={u32=6, u64=6}`, `u64` preferred, or `fd`).
fn epoll_data(arg: &Arg) -> Option<i64> {
    let data = epoll_member(arg, "data", 1)?;
    ["u64", "fd", "u32"]
        .iter()
        .find_map(|k| field(data, k))
        .and_then(|a| unwrap_inout(a).as_int())
}

/// The first [`MAX_READINESS_SCAN`] bytes of `text` (at a character boundary).
fn scan_prefix(text: &str) -> &str {
    let mut end = text.len().min(MAX_READINESS_SCAN);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.get(..end).unwrap_or("")
}

/// Descriptor number at the start of `text` (digits), with the rest after it.
fn leading_fd(text: &str) -> Option<(i64, &str)> {
    let end = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let fd = text.get(..end)?.parse::<i64>().ok()?;
    Some((fd, text.get(end..).unwrap_or("")))
}

/// Descriptors a `poll`/`ppoll` return annotation (`([{fd=6, revents=POLLOUT}], …)`)
/// reports writable (`POLLOUT` or `POLLWRNORM` in `revents`).
fn poll_writable(annotation: &str) -> Vec<i64> {
    let text = scan_prefix(annotation);
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("{fd=") {
        rest = rest.get(i + 4..).unwrap_or("");
        let Some((fd, after)) = leading_fd(rest) else {
            continue;
        };
        // The element's `revents`, before the next element starts.
        let next = after.find("{fd=").unwrap_or(after.len());
        let element = after.get(..next).unwrap_or("");
        if let Some(j) = element.find("revents=") {
            let flags = element.get(j + 8..).unwrap_or("");
            let end = flags
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '|'))
                .unwrap_or(flags.len());
            let writable = flags
                .get(..end)
                .unwrap_or("")
                .split('|')
                .any(|f| f == "POLLOUT" || f == "POLLWRNORM");
            if writable {
                out.push(fd);
            }
        }
        rest = after;
    }
    out
}

/// Descriptors in the `out [...]` set of a `select`/`pselect6` return annotation
/// (`(out [6 7], left {…})`). A `-y` annotation after a number (`6<socket:[1]>`) is
/// skipped.
fn select_writable(annotation: &str) -> Vec<i64> {
    let text = scan_prefix(annotation);
    let Some(start) = text
        .find("(out [")
        .map(|i| i + 6)
        .or_else(|| text.find(" out [").map(|i| i + 6))
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut rest = text.get(start..).unwrap_or("");
    loop {
        rest = rest.trim_start_matches([' ', ',']);
        if rest.is_empty() || rest.starts_with(']') {
            break;
        }
        let Some((fd, after)) = leading_fd(rest) else {
            break;
        };
        out.push(fd);
        rest = after;
        if rest.starts_with('<') {
            // Skip a balanced `<…>` annotation.
            let mut depth = 0usize;
            let mut end = None;
            for (k, c) in rest.char_indices() {
                match c {
                    '<' => depth += 1,
                    '>' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            end = Some(k + 1);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let Some(e) = end else { break };
            rest = rest.get(e..).unwrap_or("");
        }
    }
    out
}

/// Argument vector of an exec as strings.
fn argv_strings(arg: Option<&Arg>) -> Vec<String> {
    let Some(Arg::Array { v, truncated }) = arg.map(unwrap_inout) else {
        return Vec::new();
    };
    let mut out: Vec<String> = v
        .iter()
        .map(|a| match a {
            Arg::Str {
                v,
                truncated: false,
            } => v.clone(),
            Arg::Str { v, truncated: true } => format!("{v}..."),
            Arg::Bytes { .. } => text_of(Some(a)).unwrap_or_default(),
            Arg::Redacted { .. } => runfoil_core::redact::MARK.to_string(),
            Arg::Omitted { .. } => "...".to_string(),
            other => crate::args::scalar_text(other).unwrap_or_else(|| "?".to_string()),
        })
        .collect();
    if *truncated {
        out.push("...".to_string());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argv_rendering() {
        let a = Arg::Array {
            v: vec![
                Arg::Str {
                    v: "prog".into(),
                    truncated: false,
                },
                Arg::Str {
                    v: "long".into(),
                    truncated: true,
                },
                Arg::Bytes {
                    hex: "61ff".into(),
                    truncated: false,
                },
                Arg::Redacted {
                    reason: "argv_secret".into(),
                    len: None,
                },
                Arg::Omitted { note: None },
                Arg::Int { v: 3 },
            ],
            truncated: true,
        };
        assert_eq!(
            argv_strings(Some(&a)),
            vec!["prog", "long...", "a\\xff", "[REDACTED]", "...", "3", "..."]
        );
        assert!(argv_strings(None).is_empty());
        assert!(argv_strings(Some(&Arg::Hex { v: "0x1".into() })).is_empty());
    }

    fn mk_event(seq: u64, process: &str, task: u32, name: &str, args: Vec<Arg>, ret: i64) -> Event {
        Event {
            id: format!("e{seq}"),
            seq,
            source: vec![runfoil_core::SourceSpan {
                line: seq,
                byte_start: 0,
                byte_end: 0,
            }],
            task,
            process: process.into(),
            timestamp: None,
            kind: EventKind::Syscall,
            family: runfoil_core::Family::Other,
            name: name.into(),
            args,
            ret: Some(runfoil_core::ReturnValue {
                raw: ret.to_string(),
                value: Some(ret),
                errno: None,
                errno_text: None,
                fd_path: None,
                annotation: None,
            }),
            outcome: Outcome::Completed,
            duration_us: None,
            parse: runfoil_core::ParseQuality::Complete,
            confidence: runfoil_core::Confidence::Verified,
            redacted: false,
            notes: vec![],
        }
    }

    fn mk_process(id: &str, pid: u32, parent: Option<(&str, &str)>) -> runfoil_core::ProcessRecord {
        runfoil_core::ProcessRecord {
            id: id.into(),
            pid,
            generation: 0,
            tasks: vec![pid],
            parent: runfoil_core::ParentLink {
                process: parent.map(|p| p.0.to_string()),
                relation: if parent.is_some() {
                    Relation::Direct
                } else {
                    Relation::Unknown
                },
                event: parent.map(|p| p.1.to_string()),
            },
            first_event: "e1".into(),
            last_event: "e1".into(),
            exec_events: vec![],
            executable: None,
            exit: None,
        }
    }

    /// Parent opens `fds` descriptors, forks one child, the child reads descriptor 3.
    fn fork_doc(fds: u64) -> EvidenceDocument {
        let path = |k: u64| Arg::Str {
            v: format!("/f/{k}"),
            truncated: false,
        };
        let mut events = Vec::new();
        for k in 0..fds {
            let seq = k + 1;
            events.push(mk_event(
                seq,
                "p1",
                10,
                "open",
                vec![
                    path(k),
                    Arg::Sym {
                        v: "O_RDONLY".into(),
                    },
                ],
                i64::try_from(k + 3).unwrap(),
            ));
        }
        let clone_seq = fds + 1;
        events.push(mk_event(clone_seq, "p1", 10, "fork", vec![], 11));
        events.push(mk_event(
            clone_seq + 1,
            "p2",
            11,
            "read",
            vec![Arg::Int { v: 3 }],
            1,
        ));
        let clone_id = format!("e{clone_seq}");
        EvidenceDocument {
            format: "runfoil-evidence".into(),
            format_version: 1,
            capture: runfoil_core::CaptureInfo {
                capture_id: "cap-0000000000000000".into(),
                source: runfoil_core::SourceInfo {
                    kind: runfoil_core::SourceKind::StraceImport,
                    name: None,
                    sha256: "0".repeat(64),
                    bytes: 0,
                },
                created_at: None,
                producer: runfoil_core::Producer {
                    name: "runfoil".into(),
                    version: "0".into(),
                },
                timestamp_format: runfoil_core::TimestampFormat::None,
                redaction: runfoil_core::RedactionInfo {
                    profile: "runfoil-redact/1".into(),
                    payloads: true,
                    env_values: true,
                    home_paths: false,
                    redacted_values: 0,
                },
                completeness: runfoil_core::Completeness {
                    capture: runfoil_core::CaptureCompleteness::Complete,
                    parse: runfoil_core::ParseCompleteness::Complete,
                    reasons: vec![],
                },
                live: None,
            },
            accounting: runfoil_core::Accounting::default(),
            limits: runfoil_core::limits::ParseLimits::default(),
            warnings: vec![],
            processes: vec![
                mk_process("p1", 10, None),
                mk_process("p2", 11, Some(("p1", &clone_id))),
            ],
            events,
        }
    }

    #[test]
    fn copy_budget_just_enough_copies_table() {
        let doc = fork_doc(4);
        let rt = run_with_budget(&doc, &AnalysisLimits::default(), 4);
        assert!(!rt.truncated);
        let read = rt.ops.last().unwrap();
        assert_eq!(read.path.as_ref().unwrap().path, "/f/0");
    }

    #[test]
    fn copy_budget_exhausted_child_table_unknown() {
        let doc = fork_doc(4);
        let rt = run_with_budget(&doc, &AnalysisLimits::default(), 3);
        assert!(rt.truncated);
        assert_eq!(rt.notes, vec![crate::notes::FD_COPY_LIMIT.to_string()]);
        let read = rt.ops.last().unwrap();
        assert_eq!(read.process, "p2");
        assert_eq!(read.path, None);
        // The child still has a state: role inherited despite the empty table.
        assert_eq!(rt.processes[1].exe_chain, vec!["?"]);
    }

    #[test]
    fn default_budget_scales_with_events() {
        let doc = fork_doc(2);
        let rt = run(&doc, &AnalysisLimits::default());
        assert!(!rt.truncated);
    }

    /// `close_range(lo, hi, CLOSE_RANGE_CLOEXEC)` touches every descriptor in range; when
    /// the work budget cannot pay for it the range is forgotten instead (conservative), with
    /// `fd_copy_limit`.
    #[test]
    fn close_range_cloexec_over_budget_forgets_range() {
        let mut doc = fork_doc(4);
        // Replace the fork and the child's read by close_range + read in the parent.
        doc.events.truncate(4);
        doc.processes.truncate(1);
        let cr = mk_event(
            5,
            "p1",
            10,
            "close_range",
            vec![
                Arg::Int { v: 3 },
                Arg::Int { v: 100 },
                Arg::Sym {
                    v: "CLOSE_RANGE_CLOEXEC".into(),
                },
            ],
            0,
        );
        let read = mk_event(6, "p1", 10, "read", vec![Arg::Int { v: 4 }], 1);
        doc.events.push(cr);
        doc.events.push(read);
        let rt = run_with_budget(&doc, &AnalysisLimits::default(), 3);
        assert!(rt.truncated);
        assert_eq!(rt.notes, vec![crate::notes::FD_COPY_LIMIT.to_string()]);
        assert_eq!(rt.ops.last().unwrap().path, None, "range forgotten");
        // With enough budget the flag is set and the descriptor stays known until exec.
        let rt = run_with_budget(&doc, &AnalysisLimits::default(), 4);
        assert!(!rt.truncated);
        assert_eq!(rt.ops.last().unwrap().path.as_ref().unwrap().path, "/f/1");
    }

    fn rc(entries: &[&str]) -> Vec<Rc<str>> {
        entries.iter().map(|e| Rc::from(*e)).collect()
    }

    #[test]
    fn materialize_chain_charges_entries_and_role() {
        let chain = rc(&["/a", "/bb"]);
        // Entries 5 bytes + role "/a>/bb" 6 bytes = 11.
        let mut remaining = 11;
        let (exe, role, cut) = materialize_chain(&chain, &mut remaining);
        assert_eq!(exe, vec!["/a", "/bb"]);
        assert_eq!((role.as_str(), cut, remaining), ("/a>/bb", false, 0));
        // Nothing left: elided to the marker and the newest entry, at no charge.
        let (exe, role, cut) = materialize_chain(&chain, &mut remaining);
        assert_eq!(exe, vec!["...", "/bb"]);
        assert_eq!((role.as_str(), cut, remaining), ("...>/bb", true, 0));
        // An empty chain is the unknown image.
        let mut remaining = 10;
        let (exe, role, cut) = materialize_chain(&[], &mut remaining);
        assert_eq!(exe, vec!["?"]);
        assert_eq!((role.as_str(), cut, remaining), ("?", false, 8));
        // A newest entry over the kept size leaves the marker alone.
        let long = format!("/{}", "x".repeat(MAX_ELIDED_ENTRY_BYTES));
        let (exe, role, cut) = materialize_chain(&rc(&["/a", &long]), &mut 0);
        assert_eq!(exe, vec!["..."]);
        assert_eq!((role.as_str(), cut), ("...", true));
        // A chain already ending in the marker is not repeated.
        let (exe, _, _) = materialize_chain(&rc(&["/a", "..."]), &mut 0);
        assert_eq!(exe, vec!["..."]);
    }

    #[test]
    fn chain_budget_elides_later_processes_with_note() {
        let doc = fork_doc(1);
        // Root chain is `?` (no exec): each process costs 2 bytes; budget for one.
        let rt = run_with_budgets(&doc, &AnalysisLimits::default(), u64::MAX, 3);
        assert_eq!(rt.processes[0].exe_chain, vec!["?"]);
        assert_eq!(rt.processes[1].exe_chain, vec!["...", "?"]);
        assert_eq!(rt.processes[1].role, "...>?");
        assert!(rt.truncated);
        assert_eq!(rt.notes, vec![crate::notes::EXE_CHAIN_LIMIT.to_string()]);
    }

    #[test]
    fn event_order_sorts_numerically() {
        let mut ids = vec!["e10".to_string(), "e9".to_string(), "x".to_string()];
        ids.sort_by_cached_key(|id| event_order(id));
        assert_eq!(ids, vec!["e9", "e10", "x"]);
    }
}
