//! Import state machine: turns classified lines into events, tracks unfinished calls and
//! process identity, keeps the evidence within its byte budget, and assembles the evidence
//! document.
//!
//! Every record is prepared (parsed, redacted and measured) before any of its side effects
//! is applied. A record that would push the persisted evidence over `max_evidence_bytes`
//! is refused like a record over `max_events`: its line is dropped and processing stops.

use std::collections::{BTreeMap, BTreeSet};

use runfoil_core::ids;
use runfoil_core::limits::ParseLimits;
use runfoil_core::model::{
    Accounting, Arg, Confidence, Event, EventKind, ExitKind, Family, Outcome, ParseQuality,
    Relation, ReturnValue, SourceSpan, StopReason, Timestamp, TimestampFormat, TimestampKind,
    Warning,
};
use runfoil_core::redact::Redactor;

use crate::args::{ArgLimits, ArgNotes, parse_args};
use crate::budget::{Budget, EXEC_ENTRY_BYTES, TASK_ENTRY_BYTES};
use crate::codes::{Warn, note, reason};
use crate::families::syscall_family;
use crate::line::{Body, Tail, parse_line, parse_tail};
use crate::safe_redact;

/// Whether the caller should keep feeding lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Flow {
    Continue,
    Stop,
}

struct Slot {
    event: Option<Event>,
    proc: usize,
    /// Budgeted size of the stored event (0 while its call is still open).
    size: u64,
}

struct ExitRec {
    kind: ExitKind,
    code: Option<i32>,
    signal: Option<String>,
    core_dumped: bool,
    slot: usize,
}

/// One entry of an instance's task list.
enum TaskItem {
    /// A task ID attributed to the instance.
    Task(u32),
    /// An instance folded into this one; its tasks follow in place.
    Folded(usize),
}

struct Proc {
    pid: u32,
    generation: u32,
    /// Tasks in attribution order. Folded instances are expanded (and duplicates removed)
    /// only when the document is assembled, so folding is constant time.
    items: Vec<TaskItem>,
    parent: Option<usize>,
    relation: Relation,
    parent_event: Option<usize>,
    /// Slot of the first event attributed when the instance was created.
    first: usize,
    exit: Option<ExitRec>,
    /// Union-find link to the instance this one was folded into.
    merged_into: Option<usize>,
    /// Union-find link of the process tree this instance belongs to: two instances share a
    /// representative when parent links (or folds) connect them. A parent link or fold is
    /// only made between different trees, so parent links can never form a cycle.
    tree: usize,
}

#[derive(Clone, Copy)]
struct Spawn {
    parent: usize,
    slot: usize,
    thread: bool,
}

struct Pending {
    slot: usize,
    /// Task that issued the call (its resume may be printed on another ID, see
    /// [`Builder::superseded`]).
    task: u32,
    name: String,
    args: Vec<Arg>,
    notes: ArgNotes,
    timestamp: Option<Timestamp>,
    span: SourceSpan,
    /// Evidence budget reserved for the largest finalized form of this call.
    reserved: u64,
    /// The call's task ID was reused around it (`ambiguous_pid_reuse`).
    ambiguous: bool,
}

/// Parts of a syscall record handed to [`Builder::prepare_call`].
struct CallParts {
    slot: usize,
    task: u32,
    name: String,
    args: Vec<Arg>,
    arg_notes: ArgNotes,
    timestamp: Option<Timestamp>,
    /// `None` when the closing parenthesis was missing.
    tail: Option<Tail>,
    spans: Vec<SourceSpan>,
    extra_notes: Vec<&'static str>,
    force_partial: bool,
    ambiguous: bool,
}

/// How the task of a record resolves to a process instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TaskPlan {
    /// The task is tracked.
    Known,
    /// A `CLONE_THREAD` clone returned the task: it joins the parent's instance.
    Thread,
    /// A new instance starts.
    New,
    /// A new instance would exceed `max_processes`.
    Limit,
}

/// Exit details applied to the instance when an exit record is stored.
struct ExitParts {
    kind: ExitKind,
    code: Option<i32>,
    signal: Option<String>,
    core_dumped: bool,
}

/// Side effects of a prepared record, applied only after it passed the budget check.
struct Effects {
    task: u32,
    warnings: Vec<(Warn, u64)>,
    reasons: Vec<&'static str>,
    /// New interrupted-call state of the task (`Some(None)` clears it).
    interrupted: Option<Option<String>>,
    /// Child returned by a completed clone-family call, and whether it is a thread.
    clone: Option<(u32, bool)>,
    exit: Option<ExitParts>,
}

impl Effects {
    fn new(task: u32) -> Self {
        Self {
            task,
            warnings: Vec::new(),
            reasons: Vec::new(),
            interrupted: None,
            clone: None,
            exit: None,
        }
    }
}

/// A record ready to be stored: redacted and measured.
struct Prepared {
    event: Event,
    /// Budgeted size of the event element.
    size: u64,
    /// Budgeted process-record entries of the event (exec entries, executable path).
    extra: u64,
    effects: Effects,
}

/// A record admitted into a new slot.
enum Admit {
    Stored(Box<Prepared>),
    Open(Pending),
}

/// Records of a reused task ID that a late clone return makes ambiguous.
struct Ambiguity {
    line: u64,
    /// Stored events with the ambiguity marking applied, and their new size.
    stored: Vec<(usize, Event, u64)>,
    /// Open calls of the task (by pending key) with their new reservation.
    pending: Vec<(u32, u64)>,
    add: u64,
    remove: u64,
}

/// Redaction state restored when a prepared record is refused.
struct Snapshot {
    redactor: Redactor,
    extra_redactions: u64,
}

#[cfg(test)]
thread_local! {
    /// Steps taken by identity resolution (union-find walks and task-list expansion).
    pub(crate) static IDENTITY_STEPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn identity_step() {
    IDENTITY_STEPS.with(|c| c.set(c.get() + 1));
}

/// Import state.
pub(crate) struct Builder {
    limits: ParseLimits,
    arg_limits: ArgLimits,
    redactor: Redactor,
    /// Values replaced by the importer's own partial-record payload rule.
    extra_redactions: u64,
    budget: Budget,
    acct: Accounting,
    warnings: Vec<Warning>,
    max_warnings: usize,
    slots: Vec<Slot>,
    procs: Vec<Proc>,
    /// Instances not folded into another one (the process records the document will hold).
    /// `max_processes` bounds this count, not `procs.len()`.
    live: u64,
    task_map: BTreeMap<u32, usize>,
    next_gen: BTreeMap<u32, u32>,
    expected: BTreeMap<u32, Spawn>,
    unlinked: BTreeMap<u32, usize>,
    pending: BTreeMap<u32, Pending>,
    pending_order: BTreeMap<usize, u32>,
    /// Slots of open clone-family calls.
    pending_clones: BTreeSet<usize>,
    /// Slots of each tracked task recorded while a clone-family call was open (the only
    /// records a late clone return can make ambiguous).
    task_slots: BTreeMap<u32, Vec<usize>>,
    interrupted: BTreeMap<u32, String>,
    ts_kinds: BTreeSet<u8>,
    lines_with_ts: u64,
    lines_without_ts: u64,
    reasons: BTreeSet<&'static str>,
    stop: Option<StopReason>,
}

/// Result of [`Builder::finish`], before capture metadata is attached.
pub(crate) struct Built {
    pub accounting: Accounting,
    pub warnings: Vec<Warning>,
    pub processes: Vec<runfoil_core::model::ProcessRecord>,
    pub events: Vec<Event>,
    pub timestamp_format: TimestampFormat,
    pub reasons: Vec<String>,
    pub capture: runfoil_core::model::CaptureCompleteness,
    pub parse: runfoil_core::model::ParseCompleteness,
    pub redactor: Redactor,
    /// Values replaced outside the core redactor (add to its count).
    pub extra_redactions: u64,
}

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn event_id_for(slot: usize) -> String {
    ids::event_id(to_u64(slot).saturating_add(1))
}

fn ts_kind_tag(k: TimestampKind) -> u8 {
    match k {
        TimestampKind::TimeOfDay => 0,
        TimestampKind::TimeOfDayFraction => 1,
        TimestampKind::Epoch => 2,
        TimestampKind::Relative => 3,
    }
}

fn is_clone_family(name: &str) -> bool {
    matches!(name, "clone" | "clone3" | "fork" | "vfork")
}

fn is_exec(name: &str) -> bool {
    matches!(name, "execve" | "execveat")
}

/// Searches the arguments (iteratively, bounded by their size) for a `CLONE_THREAD` flag.
fn has_clone_thread(args: &[Arg]) -> bool {
    let mut stack: Vec<&Arg> = args.iter().collect();
    while let Some(a) = stack.pop() {
        match a {
            Arg::Flags { .. } | Arg::Sym { .. } if a.has_flag("CLONE_THREAD") => return true,
            Arg::Array { v, .. } => stack.extend(v.iter()),
            Arg::Struct { v, .. } => stack.extend(v.iter().map(|f| &f.v)),
            Arg::Call { args, .. } => stack.extend(args.iter()),
            Arg::InOut { before, after } => {
                stack.push(before);
                stack.push(after);
            }
            _ => {}
        }
    }
    false
}

/// Maps a recorded return value to an observation outcome.
fn outcome_for(name: &str, ret: &ReturnValue, notes: &mut Vec<&'static str>) -> Outcome {
    if let Some(errno) = ret.errno.as_deref() {
        if errno.starts_with("ERESTART") {
            notes.push(note::INTERRUPTED);
            return Outcome::Attempted;
        }
        if name == "connect" && matches!(errno, "EINPROGRESS" | "EALREADY" | "EAGAIN") {
            return Outcome::Pending;
        }
        return Outcome::Failed;
    }
    if ret.raw == "?" {
        if matches!(name, "exit" | "exit_group") {
            notes.push(note::NO_RETURN);
            return Outcome::Attempted;
        }
        return Outcome::Unknown;
    }
    match ret.value {
        Some(v) if v >= 0 => Outcome::Completed,
        Some(_) => Outcome::Unknown,
        // Hex token too large for i64: a non-error value.
        None if ret.raw.starts_with("0x") => Outcome::Completed,
        None => Outcome::Unknown,
    }
}

/// Notes, warnings and reasons for limit-caused argument losses.
fn arg_note_effects(
    n: ArgNotes,
    notes: &mut Vec<&'static str>,
    warnings: &mut Vec<(Warn, u64)>,
    reasons: &mut Vec<&'static str>,
    line: u64,
) {
    if n.args_truncated {
        notes.push(note::ARGS_TRUNCATED);
        reasons.push(reason::ARGS_TRUNCATED);
        warnings.push((Warn::ArgsTruncated, line));
    }
    if n.string_truncated {
        notes.push(note::STRING_TRUNCATED);
        reasons.push(reason::ARGS_TRUNCATED);
        warnings.push((Warn::StringTruncated, line));
    }
}

fn sorted_notes(notes: &[&'static str]) -> Vec<String> {
    let mut out: Vec<String> = notes.iter().map(|n| (*n).to_string()).collect();
    out.sort();
    out.dedup();
    out
}

/// Marks a stored record whose process instance a late clone return made ambiguous.
fn mark_ambiguous(ev: &mut Event) {
    if !ev.notes.iter().any(|n| n == note::AMBIGUOUS_PID_REUSE) {
        ev.notes.push(note::AMBIGUOUS_PID_REUSE.to_string());
        if ev.parse == ParseQuality::UnknownSyscall {
            ev.notes.push(note::UNKNOWN_SYSCALL.to_string());
        }
        ev.notes.sort();
        ev.notes.dedup();
    }
    ev.parse = ParseQuality::Partial;
    ev.confidence = Confidence::Unknown;
}

impl Builder {
    /// New import state. `fixed_bytes` is the evidence budget's allowance for everything
    /// but the `processes` and `events` arrays (see [`crate::budget`]).
    pub(crate) fn new(limits: ParseLimits, redactor: Redactor, fixed_bytes: u64) -> Self {
        Self {
            arg_limits: ArgLimits::from_parse_limits(&limits),
            max_warnings: usize::try_from(limits.max_warnings).unwrap_or(usize::MAX),
            budget: Budget::new(limits.max_evidence_bytes, fixed_bytes),
            limits,
            redactor,
            extra_redactions: 0,
            acct: Accounting::default(),
            warnings: Vec::new(),
            slots: Vec::new(),
            procs: Vec::new(),
            live: 0,
            task_map: BTreeMap::new(),
            next_gen: BTreeMap::new(),
            expected: BTreeMap::new(),
            unlinked: BTreeMap::new(),
            pending: BTreeMap::new(),
            pending_order: BTreeMap::new(),
            pending_clones: BTreeSet::new(),
            task_slots: BTreeMap::new(),
            interrupted: BTreeMap::new(),
            ts_kinds: BTreeSet::new(),
            lines_with_ts: 0,
            lines_without_ts: 0,
            reasons: BTreeSet::new(),
            stop: None,
        }
    }

    fn warn(&mut self, w: Warn, line: Option<u64>) {
        self.acct.warnings_total = self.acct.warnings_total.saturating_add(1);
        if self.warnings.len() < self.max_warnings {
            self.warnings.push(Warning {
                code: w.code().to_string(),
                line,
                message: w.message().to_string(),
            });
        }
    }

    fn count_parsed(&mut self, ts: Option<&Timestamp>) {
        self.acct.lines_parsed = self.acct.lines_parsed.saturating_add(1);
        match ts {
            Some(t) => {
                self.lines_with_ts = self.lines_with_ts.saturating_add(1);
                self.ts_kinds.insert(ts_kind_tag(t.kind));
            }
            None => self.lines_without_ts = self.lines_without_ts.saturating_add(1),
        }
    }

    fn count_dropped(&mut self) {
        self.acct.lines_dropped = self.acct.lines_dropped.saturating_add(1);
    }

    /// Records a consumed line that was dropped before parsing.
    pub(crate) fn dropped_line(&mut self, line: u64, w: Warn) {
        self.acct.input_lines = self.acct.input_lines.saturating_add(1);
        self.count_dropped();
        if w == Warn::LineTooLong {
            self.reasons.insert(reason::LIMIT_MAX_LINE_BYTES);
        }
        self.warn(w, Some(line));
    }

    /// Records that processing stopped for `why`.
    pub(crate) fn set_stop(&mut self, why: StopReason) {
        if self.stop.is_some() {
            return;
        }
        self.stop = Some(why);
        match why {
            StopReason::LimitMaxInputBytes => {
                self.reasons.insert(reason::LIMIT_MAX_INPUT_BYTES);
                self.warn(Warn::LimitMaxInputBytes, None);
            }
            StopReason::LimitMaxEvents => {
                self.reasons.insert(reason::LIMIT_MAX_EVENTS);
            }
            StopReason::LimitMaxEvidenceBytes => {
                self.reasons.insert(reason::LIMIT_MAX_EVIDENCE_BYTES);
            }
            StopReason::ReadError => {
                self.reasons.insert(reason::READ_ERROR);
                self.warn(Warn::ReadError, None);
            }
            StopReason::Eof => {}
        }
    }

    /// Refuses the record of `line` because it would exceed `max_evidence_bytes`: the line
    /// is dropped (and its event, when it would have created one) and processing stops.
    fn over_budget(&mut self, line: u64, event_lost: bool) -> Flow {
        self.count_dropped();
        if event_lost {
            self.acct.events_dropped = self.acct.events_dropped.saturating_add(1);
        }
        self.warn(Warn::LimitMaxEvidenceBytes, Some(line));
        self.set_stop(StopReason::LimitMaxEvidenceBytes);
        Flow::Stop
    }

    fn snapshot(&self) -> Snapshot {
        Snapshot {
            redactor: self.redactor.clone(),
            extra_redactions: self.extra_redactions,
        }
    }

    fn restore(&mut self, s: Snapshot) {
        self.redactor = s.redactor;
        self.extra_redactions = s.extra_redactions;
    }

    /// Processes one complete line (without terminator).
    pub(crate) fn line(&mut self, text: &[u8], span: SourceSpan) -> Flow {
        self.acct.input_lines = self.acct.input_lines.saturating_add(1);
        let parsed = parse_line(text);
        let task = parsed.task;
        let ts = parsed.timestamp;
        match parsed.body {
            Body::Blank => {
                self.acct.blank_lines = self.acct.blank_lines.saturating_add(1);
                Flow::Continue
            }
            Body::Tracer => {
                self.acct.tracer_message_lines = self.acct.tracer_message_lines.saturating_add(1);
                Flow::Continue
            }
            Body::Superseded { old } => self.superseded(task, old, span),
            Body::Malformed => {
                self.acct.lines_malformed = self.acct.lines_malformed.saturating_add(1);
                self.warn(Warn::MalformedLine, Some(span.line));
                Flow::Continue
            }
            Body::Syscall { name, args, tail } => self.syscall(task, ts, name, args, tail, span),
            Body::Unfinished { name, args } => self.unfinished(task, ts, name, args, span),
            Body::Resumed { name, args, tail } => self.resumed(task, ts, name, args, tail, span),
            Body::Signal {
                name,
                info,
                stopped,
            } => self.signal(task, ts, name, info, stopped, span),
            Body::Exited { code } => self.exit_line(
                task,
                ts,
                ExitParts {
                    kind: ExitKind::Exited,
                    code: Some(code),
                    signal: None,
                    core_dumped: false,
                },
                span,
            ),
            Body::Killed {
                signal,
                core_dumped,
            } => self.exit_line(
                task,
                ts,
                ExitParts {
                    kind: ExitKind::Killed,
                    code: None,
                    signal: Some(signal.to_string()),
                    core_dumped,
                },
                span,
            ),
        }
    }

    // ----- process identity -------------------------------------------------------------

    /// Root of `p` (the instance it was folded into, transitively), without compression.
    fn root(&self, mut p: usize) -> usize {
        for _ in 0..=self.procs.len() {
            #[cfg(test)]
            identity_step();
            match self.procs.get(p).and_then(|x| x.merged_into) {
                Some(next) => p = next,
                None => return p,
            }
        }
        p
    }

    /// Root of `p`, compressing the path so later lookups take constant time.
    fn find(&mut self, p: usize) -> usize {
        let r = self.root(p);
        let mut c = p;
        for _ in 0..=self.procs.len() {
            #[cfg(test)]
            identity_step();
            if c == r {
                break;
            }
            let Some(x) = self.procs.get_mut(c) else {
                break;
            };
            let next = x.merged_into;
            x.merged_into = Some(r);
            match next {
                Some(n) => c = n,
                None => break,
            }
        }
        r
    }

    /// Representative of the process tree of `p`, compressing the path.
    fn tree_find(&mut self, p: usize) -> usize {
        let mut r = p;
        for _ in 0..=self.procs.len() {
            #[cfg(test)]
            identity_step();
            match self.procs.get(r).map(|x| x.tree) {
                Some(next) if next != r => r = next,
                _ => break,
            }
        }
        let mut c = p;
        while c != r {
            #[cfg(test)]
            identity_step();
            let Some(x) = self.procs.get_mut(c) else {
                break;
            };
            let next = x.tree;
            x.tree = r;
            c = next;
        }
        r
    }

    /// Joins the process trees of `a` and `b`.
    fn tree_union(&mut self, a: usize, b: usize) {
        let ra = self.tree_find(a);
        let rb = self.tree_find(b);
        if ra == rb {
            return;
        }
        // Link the later instance under the earlier one; path compression keeps it cheap.
        let (child, keep) = if ra > rb { (ra, rb) } else { (rb, ra) };
        if let Some(x) = self.procs.get_mut(child) {
            x.tree = keep;
        }
    }

    /// Whether root instance `x` can be placed under root instance `into` (as its child, or
    /// folded into it) without a parent-link cycle: `x` is the top of its tree (it has no
    /// parent link) and `into` is in another tree, so `x` is not `into`'s ancestor.
    fn can_attach(&mut self, x: usize, into: usize) -> bool {
        x != into
            && self.procs.get(x).is_some_and(|p| p.parent.is_none())
            && self.tree_find(x) != self.tree_find(into)
    }

    /// Records a line whose identity claim contradicts the recorded process tree; the
    /// instances involved stay as they are.
    fn identity_conflict(&mut self, line: u64) {
        self.reasons.insert(reason::IDENTITY_CONFLICT);
        self.warn(Warn::IdentityConflict, Some(line));
    }

    /// How `task` would resolve, without changing any state.
    fn task_plan(&self, task: u32) -> TaskPlan {
        if self.task_map.contains_key(&task) {
            TaskPlan::Known
        } else if self.expected.get(&task).is_some_and(|s| s.thread) {
            TaskPlan::Thread
        } else if self.live >= self.limits.max_processes {
            TaskPlan::Limit
        } else {
            TaskPlan::New
        }
    }

    /// Budget bytes and new instances a record of `plan` adds to the process records.
    fn plan_cost(&self, plan: TaskPlan) -> (u64, u64) {
        match plan {
            TaskPlan::New => (self.budget.process_record, 1),
            TaskPlan::Thread => (TASK_ENTRY_BYTES, 0),
            TaskPlan::Known | TaskPlan::Limit => (0, 0),
        }
    }

    /// Resolves the process instance of `task` for a record about to occupy `next_slot`.
    fn resolve_task(&mut self, task: u32, next_slot: usize, line: u64) -> Option<usize> {
        if let Some(&p) = self.task_map.get(&task) {
            return Some(self.find(p));
        }
        let spawn = self.expected.remove(&task);
        if let Some(sp) = spawn
            && sp.thread
        {
            let parent = self.find(sp.parent);
            if let Some(pr) = self.procs.get_mut(parent) {
                pr.items.push(TaskItem::Task(task));
            }
            self.task_map.insert(task, parent);
            return Some(parent);
        }
        if self.live >= self.limits.max_processes {
            self.reasons.insert(reason::LIMIT_MAX_PROCESSES);
            return None;
        }
        let gen_slot = self.next_gen.entry(task).or_insert(0);
        let generation = *gen_slot;
        *gen_slot = gen_slot.saturating_add(1);
        if generation > 0 {
            self.warn(Warn::PidReuse, Some(line));
        }
        let idx = self.procs.len();
        let (parent, relation, parent_event) = match spawn {
            Some(sp) => (Some(self.find(sp.parent)), Relation::Direct, Some(sp.slot)),
            None => (None, Relation::Unknown, None),
        };
        self.procs.push(Proc {
            pid: task,
            generation,
            items: vec![TaskItem::Task(task)],
            parent,
            relation,
            parent_event,
            first: next_slot,
            exit: None,
            merged_into: None,
            tree: idx,
        });
        self.live = self.live.saturating_add(1);
        if let Some(pp) = parent {
            self.tree_union(idx, pp);
        }
        self.task_map.insert(task, idx);
        if spawn.is_none() {
            self.unlinked.insert(task, idx);
        }
        Some(idx)
    }

    /// Checks the limits that refuse a record before it is parsed: `max_events` (the line is
    /// dropped and processing stops) and `max_processes` (the line is dropped).
    fn slot_available(&mut self, task: u32, line: u64) -> Result<TaskPlan, Flow> {
        if to_u64(self.slots.len()) >= self.limits.max_events {
            self.count_dropped();
            self.acct.events_dropped = self.acct.events_dropped.saturating_add(1);
            self.warn(Warn::LimitMaxEvents, Some(line));
            self.set_stop(StopReason::LimitMaxEvents);
            return Err(Flow::Stop);
        }
        let plan = self.task_plan(task);
        if plan == TaskPlan::Limit {
            self.expected.remove(&task);
            self.reasons.insert(reason::LIMIT_MAX_PROCESSES);
            self.count_dropped();
            self.acct.events_dropped = self.acct.events_dropped.saturating_add(1);
            self.warn(Warn::ProcessLimit, Some(line));
            return Err(Flow::Continue);
        }
        Ok(plan)
    }

    /// Remembers `slot` for `task` while a clone-family call is open.
    fn note_task_slot(&mut self, task: u32, slot: usize) {
        if !self.pending_clones.is_empty() {
            self.task_slots.entry(task).or_default().push(slot);
        }
    }

    /// Stores a prepared record (or opens a call) in a new slot if it fits the evidence
    /// budget; otherwise drops the line and stops.
    fn admit(
        &mut self,
        task: u32,
        plan: TaskPlan,
        line: u64,
        ts: Option<&Timestamp>,
        snap: Option<Snapshot>,
        rec: Admit,
    ) -> Flow {
        let (plan_bytes, new_procs) = self.plan_cost(plan);
        let bytes = match &rec {
            Admit::Stored(p) => p.size.saturating_add(p.extra),
            Admit::Open(p) => p.reserved,
        };
        let add = bytes.saturating_add(plan_bytes);
        let instances = self.live.saturating_add(new_procs);
        if !self.budget.fits(add, 0, 1, instances) {
            if let Some(s) = snap {
                self.restore(s);
            }
            return self.over_budget(line, true);
        }
        let slot = self.slots.len();
        let Some(proc) = self.resolve_task(task, slot, line) else {
            // Not reached: the plan already excluded the process limit.
            if let Some(s) = snap {
                self.restore(s);
            }
            self.count_dropped();
            self.acct.events_dropped = self.acct.events_dropped.saturating_add(1);
            self.warn(Warn::ProcessLimit, Some(line));
            return Flow::Continue;
        };
        self.slots.push(Slot {
            event: None,
            proc,
            size: 0,
        });
        self.note_task_slot(task, slot);
        self.count_parsed(ts);
        self.budget.apply(add, 0, 1);
        match rec {
            Admit::Stored(p) => {
                let p = *p;
                self.apply_effects(proc, slot, p.effects, None, line);
                self.put(slot, p.event, p.size);
            }
            Admit::Open(p) => self.open_call(p),
        }
        Flow::Continue
    }

    fn put(&mut self, slot: usize, ev: Event, size: u64) {
        if let Some(s) = self.slots.get_mut(slot) {
            s.event = Some(ev);
            s.size = size;
        }
    }

    fn apply_effects(
        &mut self,
        proc: usize,
        slot: usize,
        fx: Effects,
        amb: Option<Ambiguity>,
        line: u64,
    ) {
        for (w, line) in fx.warnings {
            self.warn(w, Some(line));
        }
        for r in fx.reasons {
            self.reasons.insert(r);
        }
        match fx.interrupted {
            Some(Some(name)) => {
                self.interrupted.insert(fx.task, name);
            }
            Some(None) => {
                self.interrupted.remove(&fx.task);
            }
            None => {}
        }
        if let Some((child, thread)) = fx.clone {
            self.on_clone(proc, slot, child, thread, amb, line);
        }
        if let Some(x) = fx.exit {
            let root = self.find(proc);
            if let Some(p) = self.procs.get_mut(root)
                && p.pid == fx.task
                && p.exit.is_none()
            {
                p.exit = Some(ExitRec {
                    kind: x.kind,
                    code: x.code,
                    signal: x.signal,
                    core_dumped: x.core_dumped,
                    slot,
                });
            }
            self.task_map.remove(&fx.task);
            self.task_slots.remove(&fx.task);
        }
    }

    /// A clone-family call in `proc` (event `slot`, completed on input line `line`)
    /// returned `child`.
    fn on_clone(
        &mut self,
        proc: usize,
        slot: usize,
        child: u32,
        thread: bool,
        amb: Option<Ambiguity>,
        line: u64,
    ) {
        let parent = self.find(proc);
        if let Some(x) = self.unlinked.remove(&child) {
            let xr = self.find(x);
            let first = self.procs.get(xr).map_or(0, |p| p.first);
            if xr != parent && first > slot {
                if !self.can_attach(xr, parent) {
                    // The child's instance already has a parent, or is an ancestor of the
                    // cloning instance: linking or folding it would form a cycle.
                    self.identity_conflict(line);
                } else if thread {
                    self.merge(xr, parent);
                } else {
                    if let Some(px) = self.procs.get_mut(xr) {
                        px.parent = Some(parent);
                        px.relation = Relation::Direct;
                        px.parent_event = Some(slot);
                    }
                    self.tree_union(xr, parent);
                }
                return;
            }
        }
        if let Some(&cur) = self.task_map.get(&child) {
            let cr = self.find(cur);
            if cr == parent {
                return;
            }
            if self.procs.get(cr).is_some_and(|p| p.first < slot) {
                // The clone return proves the old task with this ID had ended.
                self.task_map.remove(&child);
                self.task_slots.remove(&child);
                if let Some(a) = amb {
                    self.apply_ambiguity(a);
                }
            } else {
                return;
            }
        }
        if to_u64(self.expected.len()) < self.limits.max_processes {
            self.expected.insert(
                child,
                Spawn {
                    parent,
                    slot,
                    thread,
                },
            );
        }
    }

    /// Records of `child` attributed to an older instance after the clone call that returns
    /// `child` started (slot `entry`): either that instance or the new child made them.
    /// Mirrors the decision in [`Builder::on_clone`] without changing state.
    fn plan_ambiguity(
        &mut self,
        clone_proc: usize,
        entry: usize,
        child: u32,
        line: u64,
    ) -> Option<Ambiguity> {
        let parent = self.find(clone_proc);
        if let Some(&x) = self.unlinked.get(&child) {
            let xr = self.find(x);
            if xr != parent && self.procs.get(xr).is_some_and(|p| p.first > entry) {
                return None;
            }
        }
        let cur = *self.task_map.get(&child)?;
        let cr = self.find(cur);
        if cr == parent || !self.procs.get(cr).is_some_and(|p| p.first < entry) {
            return None;
        }
        let later: Vec<usize> = {
            let v = self.task_slots.get(&child)?;
            v.get(v.partition_point(|s| *s <= entry)..)?.to_vec()
        };
        let mut a = Ambiguity {
            line,
            stored: Vec::new(),
            pending: Vec::new(),
            add: 0,
            remove: 0,
        };
        for s in later {
            let Some(proc) = self.slots.get(s).map(|x| x.proc) else {
                continue;
            };
            if self.find(proc) != cr {
                continue;
            }
            let Some(slot) = self.slots.get(s) else {
                continue;
            };
            if let Some(ev) = slot.event.as_ref() {
                let old = slot.size;
                let mut ev = ev.clone();
                mark_ambiguous(&mut ev);
                let size = self.budget.event_bytes(&ev);
                a.add = a.add.saturating_add(size);
                a.remove = a.remove.saturating_add(old);
                a.stored.push((s, ev, size));
            } else if let Some(&key) = self.pending_order.get(&s)
                && let Some(p) = self.pending.get(&key)
                && !p.ambiguous
            {
                let old = p.reserved;
                let ev = self.finalized_event(p, note::UNFINISHED_SUPERSEDED, true, true);
                let new = self.measure_unstored(ev);
                a.add = a.add.saturating_add(new);
                a.remove = a.remove.saturating_add(old);
                a.pending.push((key, new));
            }
        }
        (!a.stored.is_empty() || !a.pending.is_empty()).then_some(a)
    }

    fn apply_ambiguity(&mut self, a: Ambiguity) {
        self.warn(Warn::AmbiguousPidReuse, Some(a.line));
        self.reasons.insert(reason::AMBIGUOUS_PID_REUSE);
        for (s, ev, size) in a.stored {
            self.put(s, ev, size);
        }
        for (key, reserved) in a.pending {
            if let Some(p) = self.pending.get_mut(&key) {
                p.ambiguous = true;
                p.reserved = reserved;
            }
        }
    }

    /// Folds instance `x` into `into` (a thread seen before its creating clone returned, or
    /// a thread named by `superseded by execve`). Callers check [`Builder::can_attach`]
    /// first. Constant time: the tasks of `x` are expanded when the document is assembled.
    /// The folded instance no longer counts toward `max_processes`, and its process record
    /// is released from the budget except for the task entry its ID now takes.
    fn merge(&mut self, x: usize, into: usize) {
        let x = self.find(x);
        let into = self.find(into);
        if x == into {
            return;
        }
        self.tree_union(x, into);
        self.live = self.live.saturating_sub(1);
        let released = self.budget.process_record.saturating_sub(TASK_ENTRY_BYTES);
        self.budget.apply(0, released, 0);
        let (pid, generation) = match self.procs.get_mut(x) {
            Some(px) => {
                px.merged_into = Some(into);
                px.exit = None;
                (px.pid, px.generation)
            }
            None => return,
        };
        if let Some(pi) = self.procs.get_mut(into) {
            pi.items.push(TaskItem::Folded(x));
        }
        if let Some(g) = self.next_gen.get_mut(&pid)
            && *g == generation.saturating_add(1)
        {
            *g = generation;
        }
    }

    /// `leader` was not tracked, but its thread `old` (in instance `r`) exec'd and took the
    /// leader's ID: `r` is the leader's thread group.
    fn adopt_leader(&mut self, r: usize, leader: u32, old: u32) {
        let Some(pr) = self.procs.get_mut(r) else {
            return;
        };
        if pr.pid == old {
            // The instance was started for `old`'s own ID; it is the leader's group.
            let old_generation = pr.generation;
            let g = self.next_gen.entry(leader).or_insert(0);
            pr.generation = *g;
            *g = g.saturating_add(1);
            pr.pid = leader;
            pr.items.insert(0, TaskItem::Task(leader));
            if let Some(g) = self.next_gen.get_mut(&old)
                && *g == old_generation.saturating_add(1)
            {
                *g = old_generation;
            }
            // A late clone return naming the leader may still link the instance.
            if self.unlinked.get(&old) == Some(&r) {
                self.unlinked.remove(&old);
                self.unlinked.insert(leader, r);
            }
        } else {
            pr.items.push(TaskItem::Task(leader));
        }
        self.task_map.insert(leader, r);
    }

    /// `+++ superseded by execve in pid OLD +++` on the leader's task: thread `old` called
    /// `execve` and now carries the leader's ID. The leader's own open call ends
    /// (`unfinished_superseded`), `old`'s open exec moves to the leader so the following
    /// `<... execve resumed>` on the leader's ID pairs with it, and `old` is recorded as a
    /// task of the leader's instance whose ID has ended.
    ///
    /// The line is applied only when `old` can be a thread of the leader's group. When
    /// `old`'s instance is a separately forked process (it has a parent link) or an
    /// ancestor of the leader's instance, the line contradicts the recorded process tree:
    /// nothing is paired, moved or folded, and the warning `identity_conflict` is raised.
    fn superseded(&mut self, leader: u32, old: u32, span: SourceSpan) -> Flow {
        let lp = self.task_map.get(&leader).copied();
        let op = self.task_map.get(&old).copied();
        let adopts = old != leader && lp.is_none() && op.is_some();
        if adopts && !self.budget.fits(TASK_ENTRY_BYTES, 0, 0, self.live) {
            return self.over_budget(span.line, false);
        }
        self.acct.tracer_message_lines = self.acct.tracer_message_lines.saturating_add(1);
        if old == leader {
            return Flow::Continue;
        }
        if !self.superseded_consistent(lp, op, old) {
            self.identity_conflict(span.line);
            return Flow::Continue;
        }
        self.supersede_pending(leader);
        if let Some(p) = self.take_pending(old) {
            if is_exec(&p.name) {
                self.pending_order.insert(p.slot, leader);
                self.pending.insert(leader, p);
            } else {
                self.finalize_pending(p, note::UNFINISHED_SUPERSEDED, Warn::UnfinishedSuperseded);
            }
        }
        match (lp, op) {
            (Some(l), Some(o)) => {
                // Checked by `superseded_consistent`.
                self.merge(o, l);
            }
            (None, Some(o)) => {
                let ro = self.find(o);
                self.adopt_leader(ro, leader, old);
                self.budget.apply(TASK_ENTRY_BYTES, 0, 0);
            }
            _ => {}
        }
        if op.is_some() {
            self.task_map.remove(&old);
            self.task_slots.remove(&old);
            self.interrupted.remove(&old);
        }
        Flow::Continue
    }

    /// Whether a `superseded` line naming tracked task `old` (instance `op`) and the
    /// leader (instance `lp`, if tracked) agrees with the recorded process tree.
    fn superseded_consistent(&mut self, lp: Option<usize>, op: Option<usize>, old: u32) -> bool {
        let Some(o) = op else {
            return true;
        };
        let ro = self.find(o);
        match lp {
            // Same instance: `old` is already one of the leader's threads.
            Some(l) if self.find(l) == ro => true,
            // Fold `old`'s instance into the leader's: only a top-level instance (no parent
            // link, so not a forked child) that is not the leader's ancestor.
            Some(l) => {
                let rl = self.find(l);
                self.can_attach(ro, rl)
            }
            // Adopt: an instance started for `old` itself becomes the leader's, which a
            // separately forked process (one with a parent link) cannot be.
            None => self
                .procs
                .get(ro)
                .is_some_and(|p| p.pid != old || p.parent.is_none()),
        }
    }

    // ----- records ----------------------------------------------------------------------

    fn forget_clone_slot(&mut self, slot: usize) {
        if self.pending_clones.remove(&slot) && self.pending_clones.is_empty() {
            self.task_slots.clear();
        }
    }

    fn take_pending(&mut self, task: u32) -> Option<Pending> {
        let p = self.pending.remove(&task)?;
        self.pending_order.remove(&p.slot);
        self.forget_clone_slot(p.slot);
        Some(p)
    }

    fn supersede_pending(&mut self, task: u32) {
        if let Some(p) = self.take_pending(task) {
            self.finalize_pending(p, note::UNFINISHED_SUPERSEDED, Warn::UnfinishedSuperseded);
        }
    }

    /// Registers an admitted unfinished call and enforces `max_pending_calls`.
    fn open_call(&mut self, p: Pending) {
        let (slot, task) = (p.slot, p.task);
        if is_clone_family(&p.name) {
            self.pending_clones.insert(slot);
        }
        self.pending.insert(task, p);
        self.pending_order.insert(slot, task);
        while to_u64(self.pending.len()) > self.limits.max_pending_calls {
            let Some((_, oldest)) = self.pending_order.pop_first() else {
                break;
            };
            if let Some(p) = self.pending.remove(&oldest) {
                self.forget_clone_slot(p.slot);
                self.reasons.insert(reason::LIMIT_MAX_PENDING_CALLS);
                self.finalize_pending(p, note::PENDING_LIMIT, Warn::PendingLimit);
            }
        }
    }

    fn syscall(
        &mut self,
        task: u32,
        ts: Option<Timestamp>,
        name: &str,
        args: &[u8],
        tail: Option<&[u8]>,
        span: SourceSpan,
    ) -> Flow {
        self.supersede_pending(task);
        let plan = match self.slot_available(task, span.line) {
            Ok(p) => p,
            Err(flow) => return flow,
        };
        let slot = self.slots.len();
        let mut arg_notes = ArgNotes::default();
        let args = parse_args(args, &self.arg_limits, &mut arg_notes);
        let tail = tail.map(|t| parse_tail(t, self.arg_limits.max_string_bytes));
        let snap = self.snapshot();
        let prep = self.prepare_call(CallParts {
            slot,
            task,
            name: name.to_string(),
            args,
            arg_notes,
            timestamp: ts.clone(),
            tail,
            spans: vec![span],
            extra_notes: Vec::new(),
            force_partial: false,
            ambiguous: false,
        });
        self.admit(
            task,
            plan,
            span.line,
            ts.as_ref(),
            Some(snap),
            Admit::Stored(Box::new(prep)),
        )
    }

    fn unfinished(
        &mut self,
        task: u32,
        ts: Option<Timestamp>,
        name: &str,
        args: &[u8],
        span: SourceSpan,
    ) -> Flow {
        self.supersede_pending(task);
        let plan = match self.slot_available(task, span.line) {
            Ok(p) => p,
            Err(flow) => return flow,
        };
        let mut notes = ArgNotes::default();
        let args = parse_args(args, &self.arg_limits, &mut notes);
        let mut p = Pending {
            slot: self.slots.len(),
            task,
            name: name.to_string(),
            args,
            notes,
            timestamp: ts.clone(),
            span,
            reserved: 0,
            ambiguous: false,
        };
        p.reserved = self.reservation(&p);
        self.admit(task, plan, span.line, ts.as_ref(), None, Admit::Open(p))
    }

    fn resumed(
        &mut self,
        task: u32,
        ts: Option<Timestamp>,
        name: &str,
        args: &[u8],
        tail: Option<&[u8]>,
        span: SourceSpan,
    ) -> Flow {
        let matches = self.pending.get(&task).map(|p| p.name == name);
        match matches {
            Some(true) => self.pair(task, ts, args, tail, span),
            Some(false) => {
                if let Some(p) = self.take_pending(task) {
                    self.reasons.insert(reason::MISMATCHED_RESUME);
                    self.finalize_pending(p, note::MISMATCHED_RESUME, Warn::MismatchedResume);
                }
                self.orphan(task, ts, name, args, tail, span)
            }
            None => self.orphan(task, ts, name, args, tail, span),
        }
    }

    /// Completes the open call of `task` with its resumed line.
    fn pair(
        &mut self,
        task: u32,
        ts: Option<Timestamp>,
        args: &[u8],
        tail: Option<&[u8]>,
        span: SourceSpan,
    ) -> Flow {
        let Some(p) = self.pending.get(&task) else {
            return Flow::Continue;
        };
        let mut arg_notes = p.notes;
        let mut all = p.args.clone();
        let (slot, issuer, name, timestamp, first_span, reserved, ambiguous) = (
            p.slot,
            p.task,
            p.name.clone(),
            p.timestamp.clone(),
            p.span,
            p.reserved,
            p.ambiguous,
        );
        let more = parse_args(args, &self.arg_limits, &mut arg_notes);
        for a in more {
            if all.len() < self.arg_limits.max_elements {
                all.push(a);
            } else {
                arg_notes.args_truncated = true;
            }
        }
        let tail = tail.map(|t| parse_tail(t, self.arg_limits.max_string_bytes));
        let snap = self.snapshot();
        let prep = self.prepare_call(CallParts {
            slot,
            task: issuer,
            name,
            args: all,
            arg_notes,
            timestamp,
            tail,
            spans: vec![first_span, span],
            extra_notes: Vec::new(),
            force_partial: false,
            ambiguous,
        });
        let proc = self.slots.get(slot).map_or(0, |s| s.proc);
        let amb = prep
            .effects
            .clone
            .and_then(|(child, _)| self.plan_ambiguity(proc, slot, child, span.line));
        let (amb_add, amb_remove) = amb.as_ref().map_or((0, 0), |a| (a.add, a.remove));
        let add = prep.size.saturating_add(prep.extra).saturating_add(amb_add);
        let remove = reserved.saturating_add(amb_remove);
        if !self.budget.fits(add, remove, 0, self.live) {
            // The open call stays open and is finalized at the stop like any other.
            self.restore(snap);
            return self.over_budget(span.line, false);
        }
        let _ = self.take_pending(task);
        self.count_parsed(ts.as_ref());
        self.acct.resumed_pairs = self.acct.resumed_pairs.saturating_add(1);
        self.budget.apply(add, remove, 0);
        self.apply_effects(proc, slot, prep.effects, amb, span.line);
        self.put(slot, prep.event, prep.size);
        Flow::Continue
    }

    fn orphan(
        &mut self,
        task: u32,
        ts: Option<Timestamp>,
        name: &str,
        args: &[u8],
        tail: Option<&[u8]>,
        span: SourceSpan,
    ) -> Flow {
        let plan = match self.slot_available(task, span.line) {
            Ok(p) => p,
            Err(flow) => return flow,
        };
        let slot = self.slots.len();
        let mut arg_notes = ArgNotes::default();
        let args = parse_args(args, &self.arg_limits, &mut arg_notes);
        let tail = tail.map(|t| parse_tail(t, self.arg_limits.max_string_bytes));
        let snap = self.snapshot();
        let mut prep = self.prepare_call(CallParts {
            slot,
            task,
            name: name.to_string(),
            args,
            arg_notes,
            timestamp: ts.clone(),
            tail,
            spans: vec![span],
            extra_notes: vec![note::ORPHAN_RESUME],
            force_partial: true,
            ambiguous: false,
        });
        prep.effects
            .warnings
            .insert(0, (Warn::OrphanResume, span.line));
        prep.effects.reasons.insert(0, reason::ORPHAN_RESUME);
        self.admit(
            task,
            plan,
            span.line,
            ts.as_ref(),
            Some(snap),
            Admit::Stored(Box::new(prep)),
        )
    }

    fn signal(
        &mut self,
        task: u32,
        ts: Option<Timestamp>,
        name: &str,
        info: Option<&[u8]>,
        stopped: bool,
        span: SourceSpan,
    ) -> Flow {
        let plan = match self.slot_available(task, span.line) {
            Ok(p) => p,
            Err(flow) => return flow,
        };
        let slot = self.slots.len();
        let mut arg_notes = ArgNotes::default();
        let args = info.map_or_else(Vec::new, |i| {
            parse_args(i, &self.arg_limits, &mut arg_notes)
        });
        let mut fx = Effects::new(task);
        let mut notes = Vec::new();
        if stopped {
            notes.push(note::STOPPED);
        }
        arg_note_effects(
            arg_notes,
            &mut notes,
            &mut fx.warnings,
            &mut fx.reasons,
            span.line,
        );
        let base = self.base_event(
            slot,
            task,
            ts.clone(),
            EventKind::Signal,
            Family::Signal,
            name.to_string(),
            args,
            vec![span],
        );
        let event = Event {
            outcome: Outcome::Completed,
            notes: sorted_notes(&notes),
            ..base
        };
        let snap = self.snapshot();
        let prep = self.prepare_stored(event, fx);
        self.admit(
            task,
            plan,
            span.line,
            ts.as_ref(),
            Some(snap),
            Admit::Stored(Box::new(prep)),
        )
    }

    fn exit_line(
        &mut self,
        task: u32,
        ts: Option<Timestamp>,
        exit: ExitParts,
        span: SourceSpan,
    ) -> Flow {
        if let Some(p) = self.take_pending(task) {
            self.finalize_pending(p, note::UNFINISHED_AT_EXIT, Warn::UnfinishedAtExit);
        }
        let plan = match self.slot_available(task, span.line) {
            Ok(p) => p,
            Err(flow) => return flow,
        };
        let slot = self.slots.len();
        let (event_kind, name, args) = match (exit.kind, exit.signal.as_deref()) {
            (ExitKind::Killed, Some(sig)) => (
                EventKind::Killed,
                "killed",
                vec![Arg::Sym { v: sig.to_string() }],
            ),
            _ => (
                EventKind::Exit,
                "exit",
                exit.code
                    .map(|c| vec![Arg::Int { v: i64::from(c) }])
                    .unwrap_or_default(),
            ),
        };
        let mut notes = Vec::new();
        if exit.core_dumped {
            notes.push(note::CORE_DUMPED.to_string());
        }
        let base = self.base_event(
            slot,
            task,
            ts.clone(),
            event_kind,
            Family::Process,
            name.to_string(),
            args,
            vec![span],
        );
        let event = Event {
            outcome: Outcome::Completed,
            notes,
            ..base
        };
        let mut fx = Effects::new(task);
        fx.interrupted = Some(None);
        fx.exit = Some(exit);
        let snap = self.snapshot();
        let prep = self.prepare_stored(event, fx);
        self.admit(
            task,
            plan,
            span.line,
            ts.as_ref(),
            Some(snap),
            Admit::Stored(Box::new(prep)),
        )
    }

    // ----- event construction -----------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    fn base_event(
        &self,
        slot: usize,
        task: u32,
        timestamp: Option<Timestamp>,
        kind: EventKind,
        family: Family,
        name: String,
        args: Vec<Arg>,
        source: Vec<SourceSpan>,
    ) -> Event {
        Event {
            id: event_id_for(slot),
            seq: to_u64(slot).saturating_add(1),
            source,
            task,
            process: String::new(),
            timestamp,
            kind,
            family,
            name,
            args,
            ret: None,
            outcome: Outcome::Unknown,
            duration_us: None,
            parse: ParseQuality::Complete,
            confidence: Confidence::Verified,
            redacted: false,
            notes: Vec::new(),
        }
    }

    fn apply_arg_notes(&mut self, n: ArgNotes, notes: &mut Vec<&'static str>, line: u64) {
        let mut warnings = Vec::new();
        let mut reasons = Vec::new();
        arg_note_effects(n, notes, &mut warnings, &mut reasons, line);
        for r in reasons {
            self.reasons.insert(r);
        }
        for (w, l) in warnings {
            self.warn(w, Some(l));
        }
    }

    /// Budgeted process-record entries of an exec event: its `exec_events` entry and, when
    /// it completed, its path as a possible `executable`.
    fn exec_bytes(&mut self, ev: &Event) -> u64 {
        if ev.kind != EventKind::Syscall || !is_exec(&ev.name) {
            return 0;
        }
        let mut bytes = EXEC_ENTRY_BYTES;
        if ev.outcome == Outcome::Completed
            && let Some(p) = exec_path(ev)
        {
            bytes = bytes.saturating_add(self.budget.path_bytes(&p));
        }
        bytes
    }

    /// Redacts and measures a fully built record. Limit notes that bounding the redacted
    /// arguments adds become deferred warnings and reasons of the record.
    fn prepare_stored(&mut self, mut event: Event, mut effects: Effects) -> Prepared {
        let red = safe_redact::redact_record(&mut self.redactor, &mut event, &self.arg_limits);
        self.extra_redactions = self.extra_redactions.saturating_add(red.extra);
        let added = red.added;
        let line = event.source.last().map_or(0, |s| s.line);
        let mut scratch = Vec::new();
        arg_note_effects(
            added,
            &mut scratch,
            &mut effects.warnings,
            &mut effects.reasons,
            line,
        );
        let size = self.budget.event_bytes(&event);
        let extra = self.exec_bytes(&event);
        Prepared {
            event,
            size,
            extra,
            effects,
        }
    }

    /// Builds, redacts and measures a syscall record; its side effects are deferred.
    fn prepare_call(&mut self, c: CallParts) -> Prepared {
        let line = c.spans.last().map_or(0, |s| s.line);
        let family = syscall_family(&c.name);
        let mut fx = Effects::new(c.task);
        let mut notes: Vec<&'static str> = c.extra_notes;
        let mut partial = c.force_partial;
        let (ret, duration_us, outcome) = match c.tail {
            None => {
                partial = true;
                notes.push(note::TRUNCATED_RECORD);
                (None, None, Outcome::Unknown)
            }
            Some(t) if t.missing => {
                partial = true;
                notes.push(note::MISSING_RETURN);
                (None, t.duration_us, Outcome::Unknown)
            }
            Some(t) => match t.ret {
                Some(r) => {
                    let outcome = if t.malformed {
                        partial = true;
                        notes.push(note::MALFORMED_RETURN);
                        Outcome::Unknown
                    } else {
                        outcome_for(&c.name, &r, &mut notes)
                    };
                    (Some(r), t.duration_us, outcome)
                }
                None => {
                    partial = true;
                    notes.push(note::MALFORMED_RETURN);
                    (None, t.duration_us, Outcome::Unknown)
                }
            },
        };
        if partial && !c.force_partial {
            fx.warnings.push((Warn::PartialRecord, line));
        }
        // Interruption and restart bookkeeping per task.
        if self.interrupted.get(&c.task).is_some_and(|n| *n == c.name)
            || c.name == "restart_syscall"
        {
            notes.push(note::RESTARTED);
        }
        fx.interrupted = Some(notes.contains(&note::INTERRUPTED).then(|| c.name.clone()));
        arg_note_effects(
            c.arg_notes,
            &mut notes,
            &mut fx.warnings,
            &mut fx.reasons,
            line,
        );
        if c.ambiguous {
            notes.push(note::AMBIGUOUS_PID_REUSE);
            partial = true;
        }
        let parse = if partial {
            if family.is_none() {
                notes.push(note::UNKNOWN_SYSCALL);
            }
            ParseQuality::Partial
        } else if family.is_none() {
            fx.warnings.push((Warn::UnknownSyscall, line));
            ParseQuality::UnknownSyscall
        } else {
            ParseQuality::Complete
        };
        let confidence = if partial {
            Confidence::Unknown
        } else {
            Confidence::Verified
        };
        // Process effects that depend on the raw (pre-redaction) record.
        if is_clone_family(&c.name)
            && outcome == Outcome::Completed
            && let Some(child) = ret
                .as_ref()
                .and_then(|r| r.value)
                .filter(|v| *v > 0)
                .and_then(|v| u32::try_from(v).ok())
        {
            fx.clone = Some((child, has_clone_thread(&c.args)));
        }
        let orphan = notes.contains(&note::ORPHAN_RESUME);
        let base = self.base_event(
            c.slot,
            c.task,
            c.timestamp,
            EventKind::Syscall,
            family.unwrap_or(Family::Other),
            c.name,
            c.args,
            c.spans,
        );
        let mut event = Event {
            ret,
            outcome,
            duration_us,
            parse,
            confidence,
            notes: sorted_notes(&notes),
            ..base
        };
        if orphan && self.redactor.policy().payloads && safe_redact::is_payload_syscall(&event.name)
        {
            let n = safe_redact::redact_partial_payload(&mut event);
            self.extra_redactions = self.extra_redactions.saturating_add(n);
        }
        self.prepare_stored(event, fx)
    }

    /// The event an open call becomes when it is finalized without a resume.
    fn finalized_event(
        &self,
        p: &Pending,
        why: &'static str,
        restarted: bool,
        ambiguous: bool,
    ) -> Event {
        let family = syscall_family(&p.name);
        let mut notes = vec![why];
        if family.is_none() {
            notes.push(note::UNKNOWN_SYSCALL);
        }
        if p.notes.args_truncated {
            notes.push(note::ARGS_TRUNCATED);
        }
        if p.notes.string_truncated {
            notes.push(note::STRING_TRUNCATED);
        }
        if restarted {
            notes.push(note::RESTARTED);
        }
        if ambiguous {
            notes.push(note::AMBIGUOUS_PID_REUSE);
        }
        let base = self.base_event(
            p.slot,
            p.task,
            p.timestamp.clone(),
            EventKind::Syscall,
            family.unwrap_or(Family::Other),
            p.name.clone(),
            p.args.clone(),
            vec![p.span],
        );
        Event {
            outcome: Outcome::Attempted,
            parse: ParseQuality::Partial,
            confidence: Confidence::Unknown,
            notes: sorted_notes(&notes),
            ..base
        }
    }

    /// Budget bytes of a record that is not stored now: redacted with a copy of the
    /// redactor, so the redaction count is unchanged.
    fn measure_unstored(&mut self, mut ev: Event) -> u64 {
        let mut r = self.redactor.clone();
        let _ = safe_redact::redact_record(&mut r, &mut ev, &self.arg_limits);
        self.budget
            .event_bytes(&ev)
            .saturating_add(self.exec_bytes(&ev))
    }

    /// Reservation for an open call: its largest finalized form (the longest finalization
    /// note, plus `restarted`), which no later finalization exceeds.
    fn reservation(&mut self, p: &Pending) -> u64 {
        let ev = self.finalized_event(p, note::UNFINISHED_SUPERSEDED, true, p.ambiguous);
        self.measure_unstored(ev)
    }

    /// Finalizes an unfinished call without a matching resume.
    fn finalize_pending(&mut self, p: Pending, why: &'static str, w: Warn) {
        self.warn(w, Some(p.span.line));
        let mut scratch = Vec::new();
        self.apply_arg_notes(p.notes, &mut scratch, p.span.line);
        let restarted = self.interrupted.get(&p.task).is_some_and(|n| *n == p.name);
        if restarted {
            self.interrupted.remove(&p.task);
        }
        let mut ev = self.finalized_event(&p, why, restarted, p.ambiguous);
        let red = safe_redact::redact_record(&mut self.redactor, &mut ev, &self.arg_limits);
        self.extra_redactions = self.extra_redactions.saturating_add(red.extra);
        self.apply_arg_notes(red.added, &mut scratch, p.span.line);
        let size = self.budget.event_bytes(&ev);
        let extra = self.exec_bytes(&ev);
        self.budget.apply(size.saturating_add(extra), p.reserved, 0);
        self.put(p.slot, ev, size);
    }

    /// Current evidence-size estimate (an upper bound of the document once finished).
    #[cfg(test)]
    pub(crate) fn estimate(&self) -> u128 {
        self.budget.estimate(self.live)
    }

    // ----- assembly ---------------------------------------------------------------------

    /// Task IDs of instance `p` in attribution order, with folded instances expanded in
    /// place and duplicates removed.
    fn tasks_of(&self, p: usize) -> Vec<u32> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        let mut stack: Vec<(usize, usize)> = vec![(p, 0)];
        while let Some((q, i)) = stack.pop() {
            #[cfg(test)]
            identity_step();
            let Some(item) = self.procs.get(q).and_then(|x| x.items.get(i)) else {
                continue;
            };
            stack.push((q, i + 1));
            match item {
                TaskItem::Task(t) => {
                    if seen.insert(*t) {
                        out.push(*t);
                    }
                }
                TaskItem::Folded(c) => stack.push((*c, 0)),
            }
        }
        out
    }

    /// Finalizes open calls, resolves process identities and computes accounting.
    pub(crate) fn finish(mut self) -> Built {
        if !self.pending_order.is_empty() {
            self.reasons.insert(reason::UNFINISHED_AT_EOF);
        }
        while let Some((_, task)) = self.pending_order.pop_first() {
            if let Some(p) = self.pending.remove(&task) {
                self.finalize_pending(p, note::UNFINISHED_AT_EOF, Warn::UnfinishedAtEof);
            }
        }

        let roots: Vec<usize> = (0..self.procs.len()).map(|p| self.find(p)).collect();
        let root_of = |p: usize| roots.get(p).copied().unwrap_or(p);
        let n = self.procs.len();
        let mut first: Vec<Option<usize>> = vec![None; n];
        let mut last: Vec<Option<usize>> = vec![None; n];
        let mut execs: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (i, s) in self.slots.iter().enumerate() {
            let r = root_of(s.proc);
            if let Some(f) = first.get_mut(r) {
                f.get_or_insert(i);
            }
            if let Some(l) = last.get_mut(r) {
                *l = Some(i);
            }
            if let Some(ev) = s.event.as_ref()
                && ev.kind == EventKind::Syscall
                && is_exec(&ev.name)
                && let Some(e) = execs.get_mut(r)
            {
                e.push(i);
            }
        }
        let mut alive: Vec<(usize, usize)> = (0..n)
            .filter(|p| root_of(*p) == *p)
            .filter_map(|p| first.get(p).copied().flatten().map(|f| (f, p)))
            .collect();
        alive.sort_unstable();
        let mut ids_by_proc: Vec<Option<String>> = vec![None; n];
        for (ordinal, (_, p)) in alive.iter().enumerate() {
            if let Some(slot) = ids_by_proc.get_mut(*p) {
                *slot = Some(ids::process_id(to_u64(ordinal).saturating_add(1)));
            }
        }
        let id_of = |p: usize| -> String {
            ids_by_proc
                .get(root_of(p))
                .cloned()
                .flatten()
                .unwrap_or_default()
        };
        let slot_roots: Vec<usize> = self.slots.iter().map(|x| root_of(x.proc)).collect();
        let slot_root = |s: usize| slot_roots.get(s).copied();

        let mut events: Vec<Event> = Vec::with_capacity(self.slots.len());
        for (i, s) in self.slots.iter_mut().enumerate() {
            let mut ev = match s.event.take() {
                Some(ev) => ev,
                None => Event {
                    id: event_id_for(i),
                    seq: to_u64(i).saturating_add(1),
                    source: Vec::new(),
                    task: 0,
                    process: String::new(),
                    timestamp: None,
                    kind: EventKind::Syscall,
                    family: Family::Other,
                    name: String::new(),
                    args: Vec::new(),
                    ret: None,
                    outcome: Outcome::Unknown,
                    duration_us: None,
                    parse: ParseQuality::Partial,
                    confidence: Confidence::Unknown,
                    redacted: false,
                    notes: Vec::new(),
                },
            };
            ev.process = id_of(s.proc);
            events.push(ev);
        }

        // Parent link of each persisted instance (its parent's root).
        let mut links: Vec<Option<usize>> = vec![None; n];
        for (_, p) in &alive {
            let Some(pr) = self.procs.get(*p) else {
                continue;
            };
            if let Some(pp) = pr.parent {
                let pr_root = root_of(pp);
                let event_ok = pr
                    .parent_event
                    .is_none_or(|e| slot_root(e) == Some(pr_root));
                if pr_root != *p
                    && event_ok
                    && let Some(l) = links.get_mut(*p)
                {
                    *l = Some(pr_root);
                }
            }
        }
        // Links are only made between different process trees, so they cannot form a cycle;
        // should one appear anyway, the link that closes it is dropped (relation `unknown`)
        // rather than writing evidence that fails verification.
        if break_link_cycles(&mut links, alive.iter().map(|(_, p)| *p)) {
            self.reasons.insert(reason::IDENTITY_CONFLICT);
            self.warn(Warn::IdentityConflict, None);
        }

        let mut processes = Vec::with_capacity(alive.len());
        let mut without_exit = false;
        for (_, p) in &alive {
            let Some(pr) = self.procs.get(*p) else {
                continue;
            };
            let me = id_of(*p);
            let (f, l) = match (
                first.get(*p).copied().flatten(),
                last.get(*p).copied().flatten(),
            ) {
                (Some(f), Some(l)) => (f, l),
                _ => continue,
            };
            let mut parent = runfoil_core::model::ParentLink {
                process: None,
                relation: Relation::Unknown,
                event: None,
            };
            if let Some(pr_root) = links.get(*p).copied().flatten() {
                parent.process = Some(id_of(pr_root));
                parent.relation = pr.relation;
                parent.event = pr.parent_event.map(event_id_for);
            }
            let exec_slots = execs.get(*p).cloned().unwrap_or_default();
            let executable = exec_slots
                .iter()
                .rev()
                .filter_map(|s| events.get(*s))
                .find(|e| e.outcome == Outcome::Completed)
                .and_then(exec_path);
            let exit = pr.exit.as_ref().and_then(|x| {
                (slot_root(x.slot) == Some(*p)).then(|| runfoil_core::model::ProcessExit {
                    kind: x.kind,
                    code: x.code,
                    signal: x.signal.clone(),
                    core_dumped: x.core_dumped,
                    event: event_id_for(x.slot),
                })
            });
            if exit.is_none() {
                without_exit = true;
            }
            processes.push(runfoil_core::model::ProcessRecord {
                id: me,
                pid: pr.pid,
                generation: pr.generation,
                tasks: self.tasks_of(*p),
                parent,
                first_event: event_id_for(f),
                last_event: event_id_for(l),
                exec_events: exec_slots.iter().map(|s| event_id_for(*s)).collect(),
                executable,
                exit,
            });
        }

        let mut acct = self.acct;
        acct.events_total = to_u64(events.len());
        for e in &events {
            match e.parse {
                ParseQuality::Complete => acct.events_complete += 1,
                ParseQuality::Partial => acct.events_partial += 1,
                ParseQuality::UnknownSyscall => acct.events_unknown_syscall += 1,
            }
        }
        acct.warnings_retained = to_u64(self.warnings.len());
        acct.truncated = self.stop.is_some_and(|s| s != StopReason::Eof);
        acct.stop_reason = self.stop.unwrap_or(StopReason::Eof);

        let mut reasons = self.reasons;
        if acct.lines_malformed > 0 {
            reasons.insert(reason::MALFORMED_LINES);
        }
        if acct.lines_dropped > 0 {
            reasons.insert(reason::DROPPED_LINES);
        }
        if acct.events_partial > 0 {
            reasons.insert(reason::PARTIAL_EVENTS);
        }
        if acct.events_dropped > 0 {
            reasons.insert(reason::DROPPED_EVENTS);
        }
        if without_exit {
            reasons.insert(reason::PROCESS_WITHOUT_EXIT);
        }
        let parse_partial = acct.lines_malformed > 0
            || acct.lines_dropped > 0
            || acct.events_partial > 0
            || acct.events_dropped > 0
            || reasons.contains(reason::IDENTITY_CONFLICT);
        let capture_partial = acct.truncated
            || reasons.contains(reason::UNFINISHED_AT_EOF)
            || reasons.contains(reason::AMBIGUOUS_PID_REUSE)
            || without_exit;
        let capture = if capture_partial {
            runfoil_core::model::CaptureCompleteness::Partial
        } else if events.is_empty() {
            reasons.insert(reason::NO_EVENTS);
            runfoil_core::model::CaptureCompleteness::Unknown
        } else {
            runfoil_core::model::CaptureCompleteness::Complete
        };
        let parse = if parse_partial {
            runfoil_core::model::ParseCompleteness::Partial
        } else {
            runfoil_core::model::ParseCompleteness::Complete
        };

        let timestamp_format = if self.lines_with_ts == 0 {
            TimestampFormat::None
        } else if self.lines_without_ts > 0 || self.ts_kinds.len() > 1 {
            TimestampFormat::Mixed
        } else {
            match self.ts_kinds.first() {
                Some(0) => TimestampFormat::TimeOfDay,
                Some(1) => TimestampFormat::TimeOfDayFraction,
                Some(2) => TimestampFormat::Epoch,
                Some(3) => TimestampFormat::Relative,
                _ => TimestampFormat::Mixed,
            }
        };

        Built {
            accounting: acct,
            warnings: self.warnings,
            processes,
            events,
            timestamp_format,
            reasons: reasons.into_iter().map(str::to_string).collect(),
            capture,
            parse,
            redactor: self.redactor,
            extra_redactions: self.extra_redactions,
        }
    }
}

/// Drops every link of `links` (instance -> parent instance) that closes a cycle, walking
/// from each of `nodes`. Linear in the number of instances. Returns whether any was dropped.
fn break_link_cycles(links: &mut [Option<usize>], nodes: impl Iterator<Item = usize>) -> bool {
    // 0: not visited, 1: on the current walk, 2: done.
    let mut state = vec![0u8; links.len()];
    let mut dropped = false;
    let mut path = Vec::new();
    for start in nodes {
        let mut c = start;
        while state.get(c) == Some(&0) {
            if let Some(s) = state.get_mut(c) {
                *s = 1;
            }
            path.push(c);
            match links.get(c).copied().flatten() {
                Some(next) if state.get(next) == Some(&1) => {
                    if let Some(l) = links.get_mut(c) {
                        *l = None;
                    }
                    dropped = true;
                    break;
                }
                Some(next) => c = next,
                None => break,
            }
        }
        for q in path.drain(..) {
            if let Some(s) = state.get_mut(q) {
                *s = 2;
            }
        }
    }
    dropped
}

/// Executable path of a successful exec event: `execve` argument 0, `execveat` argument 1.
fn exec_path(ev: &Event) -> Option<String> {
    let idx = if ev.name == "execveat" { 1 } else { 0 };
    match ev.args.get(idx)? {
        Arg::Str { v, .. } => Some(v.clone()),
        Arg::Bytes { hex, .. } => {
            let bytes: Option<Vec<u8>> = (0..hex.len() / 2)
                .map(|i| {
                    hex.get(i * 2..i * 2 + 2)
                        .and_then(|h| u8::from_str_radix(h, 16).ok())
                })
                .collect();
            bytes.map(|b| String::from_utf8_lossy(&b).into_owned())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::break_link_cycles;

    #[test]
    fn link_cycles_are_broken_and_acyclic_links_kept() {
        // 0 <- 1 <- 2, and 3 -> 4 -> 5 -> 3 (a cycle), 6 -> 6 (self link).
        let mut links = vec![None, Some(0), Some(1), Some(4), Some(5), Some(3), Some(6)];
        assert!(break_link_cycles(&mut links, 0..7));
        assert_eq!(&links[..3], &[None, Some(0), Some(1)]);
        let in_cycle = links[3..6].iter().filter(|l| l.is_none()).count();
        assert_eq!(in_cycle, 1);
        assert_eq!(links[6], None);
        // Every walk now ends.
        for start in 0..7 {
            let mut c = start;
            for _ in 0..8 {
                match links[c] {
                    Some(n) => c = n,
                    None => break,
                }
            }
            assert!(links[c].is_none());
        }
        let mut acyclic = vec![None, Some(0), Some(0), Some(2)];
        assert!(!break_link_cycles(&mut acyclic, [3, 2, 1, 0].into_iter()));
        assert_eq!(acyclic, vec![None, Some(0), Some(0), Some(2)]);
    }
}
