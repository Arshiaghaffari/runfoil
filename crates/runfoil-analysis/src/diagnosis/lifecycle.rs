//! Process lifecycle and coverage rules: RF-D006 (abnormal termination), RF-D007 (failed
//! child initialization) and RF-D009 (incomplete evidence).

use runfoil_core::{
    CaptureCompleteness, Confidence, EventKind, ExitKind, Outcome, ParseCompleteness, ParseQuality,
    Relation, Severity,
};
use runfoil_runtime::{Op, OpKind};

use super::cause::{GroupKill, fault_kind, kernel_reason};
use super::ctx::Ctx;
use super::text::{
    eid, join_and, list_events, list_ops, proc_desc, sender_phrase, term_convention, term_phrase,
};
use super::{ChildReason, Detail, Draft, Match, MatchSet};
use crate::classify::{is_crash_signal, is_loading_read, is_reflink_clone};
use crate::rules::{RF_D006, RF_D007, RF_D009};
use crate::util::{Refs, weaker};

/// Operations after the last successful exec within which a failing child still counts as
/// "failed during initialization".
pub(crate) const INIT_WINDOW_OPS: usize = 256;

pub(super) fn detect(ctx: &Ctx, set: &mut MatchSet, absorbed: &mut [bool]) {
    child_init(ctx, set, absorbed);
    terminations(ctx, set, absorbed);
    coverage(ctx, set);
}

// ----- RF-D007 ----------------------------------------------------------------------------

/// True for a completed op that shows the program doing work (beyond loading itself or
/// reporting an error on stderr): writes other than to stderr, reads of positive length
/// from anything but the program's own loading and runtime data (see
/// [`is_loading_read`]; `own` are the process's task IDs, whose `/proc` entries are its own
/// runtime data), spawns, execs, connections, transfers and file changes.
fn is_work(op: &Op, own: &[u32]) -> bool {
    if op.outcome != Outcome::Completed {
        return false;
    }
    // An in-kernel transfer (`sendfile`, `copy_file_range`, `splice`, `tee`) with a resolved
    // source (`path2`) and a positive count, or a reflink clone (no count), is a read of that
    // file, whatever kind the runtime gave the destination (including `Other` for an
    // unresolved one or a write to stderr). Renames and links carry `path2` without a byte
    // count and are handled below.
    if let Some(src) = &op.path2
        && (op.bytes.is_some_and(|b| b > 0) || is_reflink_clone(op))
        && !is_loading_read(&src.path, own)
    {
        return true;
    }
    match op.kind {
        OpKind::Write => op.fd != Some(2),
        OpKind::Read => {
            op.bytes.is_some_and(|b| b > 0)
                && op.path_str().is_none_or(|p| !is_loading_read(p, own))
        }
        OpKind::Spawn
        | OpKind::Exec
        | OpKind::OpenWriteCapable
        | OpKind::CreateNew
        | OpKind::CreateOrTruncate
        | OpKind::Unlink
        | OpKind::Rename
        | OpKind::Link
        | OpKind::Mkdir
        | OpKind::Rmdir
        | OpKind::Chmod
        | OpKind::Chown
        | OpKind::Truncate
        | OpKind::Connect
        | OpKind::Bind
        | OpKind::Listen
        | OpKind::Accept
        | OpKind::Send
        | OpKind::Recv => true,
        _ => false,
    }
}

/// Event indices of the exec attempts of process `p`: its exec ops, or, when the runtime
/// derived none (an orphan resumed exec whose arguments it does not interpret, for example a
/// failed one), the exec events the evidence lists for the instance.
fn exec_attempts(ctx: &Ctx, p: usize) -> Vec<usize> {
    let ops: Vec<usize> = ctx
        .ops_of(p)
        .filter(|o| o.kind == OpKind::Exec)
        .map(|o| o.event_index)
        .collect();
    if !ops.is_empty() {
        return ops;
    }
    let mut events: Vec<usize> = ctx
        .doc
        .processes
        .get(p)
        .map(|rec| {
            rec.exec_events
                .iter()
                .filter_map(|id| ctx.events.get(id))
                .collect()
        })
        .unwrap_or_default();
    events.sort_unstable();
    events.dedup();
    events
}

fn child_init(ctx: &Ctx, set: &mut MatchSet, absorbed: &mut [bool]) {
    for (p, rec) in ctx.doc.processes.iter().enumerate() {
        if rec.parent.relation != Relation::Direct {
            continue;
        }
        let Some(parent) = rec.parent.process.as_deref().and_then(|id| ctx.proc_of(id)) else {
            continue;
        };
        if parent == p {
            continue;
        }
        let Some(term) = ctx.term(p) else { continue };
        if !term.abnormal {
            continue;
        }
        if ctx.sender(p).is_some() {
            continue; // stopped by another process (RF-D006 names it), not a failed start
        }
        if ctx.is_heir(p) {
            // Records of this child may be among the ambiguous records the evidence
            // attributes to the previous instance of its PID (an exec, or work), so neither
            // "never executed" nor "did no work" is established; RF-D006 reports the
            // termination.
            continue;
        }
        let own: &[u32] = &rec.tasks;
        let execs: Vec<&Op> = ctx.ops_of(p).filter(|o| o.kind == OpKind::Exec).collect();
        let last_ok = execs.iter().rev().find(|o| o.outcome == Outcome::Completed);
        let (reason, after_ops) = match last_ok {
            None if !execs.is_empty() || !rec.exec_events.is_empty() => {
                (ChildReason::ExecFailed, 0)
            }
            None => {
                // A fork-only worker that did work and then failed is a termination, not a
                // failed initialization.
                let before: Vec<&Op> = ctx
                    .ops_of(p)
                    .filter(|o| o.event_index < term.event)
                    .take(INIT_WINDOW_OPS.saturating_add(1))
                    .collect();
                if before.len() > INIT_WINDOW_OPS || before.iter().any(|o| is_work(o, own)) {
                    continue;
                }
                (ChildReason::BeforeExec, 0)
            }
            Some(exec) => {
                let after: Vec<&Op> = ctx
                    .ops_of(p)
                    .filter(|o| o.event_index > exec.event_index && o.event_index < term.event)
                    .take(INIT_WINDOW_OPS.saturating_add(1))
                    .collect();
                if after.len() > INIT_WINDOW_OPS || after.iter().any(|o| is_work(o, own)) {
                    continue;
                }
                (ChildReason::AfterExec, after.len())
            }
        };
        let spawn = rec
            .parent
            .event
            .as_deref()
            .and_then(|id| ctx.events.get(id));
        let mut m = Match::new(RF_D007, ctx, Some(p), rec.id.clone());
        m.severity = Severity::Medium;
        m.outcome = Some(Outcome::Completed);
        m.confidence = if reason == ChildReason::AfterExec {
            Confidence::Derived
        } else {
            Confidence::Verified
        };
        if let Some(s) = spawn {
            m.push_event(s);
        }
        for i in exec_attempts(ctx, p) {
            m.push_event(i);
        }
        // The termination is cited as a symptom (and prioritized as a key event); it is a
        // primary event only when nothing else anchors the finding.
        if m.anchor.is_none() {
            m.push_event(term.event);
        }
        m.detail = Detail::ChildInit {
            parent,
            spawn,
            reason,
            after_exec_ops: after_ops,
        };
        if set.add(m).is_some()
            && let Some(flag) = absorbed.get_mut(p)
        {
            *flag = true;
        }
    }
}

// ----- RF-D006 ----------------------------------------------------------------------------

fn terminations(ctx: &Ctx, set: &mut MatchSet, absorbed: &[bool]) {
    for (p, rec) in ctx.doc.processes.iter().enumerate() {
        let Some(term) = ctx.term(p) else { continue };
        if !term.abnormal || absorbed.get(p).copied().unwrap_or(false) {
            continue;
        }
        let crash = term.core_dumped
            || (term.kind == ExitKind::Killed
                && term.signal.as_deref().is_some_and(is_crash_signal));
        let root = rec.parent.process.is_none();
        let mut m = Match::new(RF_D006, ctx, Some(p), rec.id.clone());
        m.severity = if crash || root {
            Severity::High
        } else {
            Severity::Medium
        };
        m.outcome = Some(Outcome::Completed);
        m.push_event(term.event);
        // The delivery record of the fatal signal, when it was traced.
        if term.kind == ExitKind::Killed
            && let Some(sig) = term.signal.as_deref()
            && let Some(delivery) = ctx
                .ops_of(p)
                .filter(|o| o.kind == OpKind::Signal && o.event_index < term.event)
                .filter(|o| {
                    ctx.event(o.event_index)
                        .is_some_and(|e| e.kind == EventKind::Signal && e.name == sig)
                })
                .last()
        {
            m.extra.push(delivery.event_index);
        }
        if let Some(ev) = ctx.event(term.event) {
            m.confidence = ev.confidence;
        }
        if ctx.sender(p).is_some() {
            // Naming the sender resolves a PID to a process instance (derived).
            m.confidence = weaker(m.confidence, Confidence::Derived);
        }
        set.add(m);
    }
}

// ----- RF-D009 ----------------------------------------------------------------------------

fn coverage(ctx: &Ctx, set: &mut MatchSet) {
    let doc = ctx.doc;
    let c = &doc.capture.completeness;
    let acc = &doc.accounting;
    let triggered = c.capture != CaptureCompleteness::Complete
        || c.parse != ParseCompleteness::Complete
        || !c.reasons.is_empty()
        || ctx.all_limited
        || !ctx.ambiguous_events().is_empty();
    if !triggered {
        return;
    }
    let mut m = Match::new(RF_D009, ctx, None, doc.capture.capture_id.clone());
    m.severity = if acc.truncated
        || acc.events_dropped > 0
        || ctx.rt.truncated
        || c.capture == CaptureCompleteness::Partial
        || !ctx.ambiguous_events().is_empty()
    {
        Severity::Medium
    } else {
        Severity::Low
    };
    // Partial events and records that are ambiguous after PID reuse, in event order.
    let mut ambiguous = Refs::new(ctx.refs_cap);
    for (i, ev) in doc.events.iter().enumerate() {
        let unattributed = ctx.is_ambiguous(i);
        if unattributed {
            ambiguous.push(i);
        }
        if ev.parse != ParseQuality::Complete || unattributed {
            m.push_event(i);
        }
    }
    for rec in &doc.processes {
        if rec.exit.is_none()
            && let Some(i) = ctx.events.get(&rec.last_event)
        {
            m.extra.push(i);
        }
    }
    let mut reasons = c.reasons.clone();
    for n in &ctx.rt.notes {
        reasons.push(format!("runtime:{n}"));
    }
    m.detail = Detail::Coverage { reasons, ambiguous };
    set.add(m);
}

// ----- rendering --------------------------------------------------------------------------

pub(super) fn draft(ctx: &Ctx, m: &Match) -> Draft {
    match m.rule {
        RF_D006 => draft_termination(ctx, m),
        RF_D007 => draft_child(ctx, m),
        _ => draft_coverage(ctx, m),
    }
}

fn draft_termination(ctx: &Ctx, m: &Match) -> Draft {
    let Some(p) = m.process else {
        return Draft::default();
    };
    let Some(term) = ctx.term(p) else {
        return Draft::default();
    };
    let mut statement = format!(
        "{} {} ({}).{}",
        proc_desc(ctx, p, Some(term.event)),
        term_phrase(term),
        eid(ctx, term.event),
        term_convention(term)
    );
    if !m.extra.is_empty() {
        statement.push_str(&format!(
            " The signal delivery was recorded at {}.",
            list_events(ctx, &m.extra)
        ));
    }
    let sender = ctx.sender(p);
    let fault = ctx.fault(p);
    let kernel = ctx.kernel_signal(p);
    let signal = term.signal.as_deref().unwrap_or("?");
    if let Some(s) = sender {
        let resolved = match (s.call, s.group) {
            (false, _) => "",
            (true, None) => "; the target PID resolves to this process instance (derived)",
            (true, Some(GroupKill::All)) => {
                "; this process instance was alive then and is not the sender (derived)"
            }
            (true, Some(_)) => {
                "; this process instance was in that process group then, as the recorded setsid, setpgid and spawn records establish it (derived)"
            }
        };
        statement.push_str(&format!(
            " Another process sent this signal: {}{resolved}.",
            sender_phrase(ctx, s)
        ));
    } else if let Some(f) = fault {
        match &f.code {
            Some(code) => statement.push_str(&format!(
                " The delivery record's si_code {code} shows that the kernel raised the signal for a fault ({}).",
                fault_kind(signal)
            )),
            None => statement.push_str(&format!(
                " No process was recorded sending this signal; the kernel raises it for faults ({}).",
                fault_kind(signal)
            )),
        }
    } else if let Some(k) = kernel {
        statement.push_str(&format!(
            " The delivery record's si_code {} shows that the kernel sent the signal {}; no process is recorded sending it, and it is not a fault.",
            k.code,
            kernel_reason(signal, &k.code)
        ));
    }
    let mut d = Draft {
        title: format!(
            "Abnormal termination: {} {}",
            ctx.proc_id(p),
            term_phrase(term)
        ),
        statement,
        ..Draft::default()
    };
    d.assumptions.push(
        "The termination record reflects the process's final state as reported by the tracer."
            .to_string(),
    );
    if let Some(s) = sender {
        d.cited.push(s.event);
        d.involved.extend(s.process);
        d.assumptions.push(if s.call && s.group.is_some() {
            "The process group is the one the recorded setsid, setpgid and setpgrp calls established and each recorded spawn inherited; changes made before the capture or by untraced processes are not seen."
                .to_string()
        } else {
            "The PID the signal was sent to names the instance alive at that event (a PID is reused only after its process has ended)."
                .to_string()
        });
        let who = s.process.map_or_else(
            || "the sender".to_string(),
            |sp| ctx.proc_id(sp).to_string(),
        );
        d.missing_context.push(format!(
            "Why {who} sent the signal (a timeout, a health check, a shutdown) is not recorded in the trace."
        ));
        d.next_steps.push(format!(
            "Check why {who} stopped {}: its timeout, health-check or shutdown logic and its logs from the same run.",
            ctx.proc_id(p)
        ));
        d.alternatives.push(format!(
            "A failure of {} before the signal made {who} stop it (for example a failed health check); see the failure findings for {}.",
            ctx.proc_id(p),
            ctx.proc_id(p)
        ));
    } else {
        d.missing_context.push(
            "No unresolved failure of this process qualified as a root-cause candidate; the cause may not be visible in system calls."
                .to_string(),
        );
        d.next_steps.push(format!(
            "Review the last failed operations of {} before {} (`runfoil inspect`), then its stderr or logs from the same run.",
            ctx.proc_id(p),
            eid(ctx, term.event)
        ));
    }
    if let Some(e) = fault.and_then(|f| f.event) {
        d.cited.push(e);
    }
    if let Some(k) = kernel {
        d.cited.push(k.event);
        d.missing_context.push(
            "Which terminal, timer or limit made the kernel send the signal is not recorded in the trace."
                .to_string(),
        );
    }
    d.missing_context.push(
        "The program's error message is not recorded (write payloads are redacted).".to_string(),
    );
    d
}

fn draft_child(ctx: &Ctx, m: &Match) -> Draft {
    let (
        Some(p),
        Detail::ChildInit {
            parent,
            spawn,
            reason,
            after_exec_ops,
        },
    ) = (m.process, &m.detail)
    else {
        return Draft::default();
    };
    let Some(term) = ctx.term(p) else {
        return Draft::default();
    };
    let spawned = match spawn {
        Some(s) => format!(
            "spawned by {} at {}",
            proc_desc(ctx, *parent, Some(*s)),
            eid(ctx, *s)
        ),
        None => format!("spawned by {}", proc_desc(ctx, *parent, None)),
    };
    let execs = exec_attempts(ctx, p);
    let exec_refs = Refs::from_slice(ctx.refs_cap.max(1), &execs);
    let child = format!("Child {}", proc_desc(ctx, p, None));
    let ended = format!("{} ({})", term_phrase(term), eid(ctx, term.event));
    let statement = match reason {
        ChildReason::ExecFailed => format!(
            "{child}, {spawned}, never started a new program: {}. It then {ended}.",
            list_ops(ctx, &exec_refs)
        ),
        ChildReason::BeforeExec => {
            format!("{child}, {spawned}, {ended} without executing a program.")
        }
        ChildReason::AfterExec => format!(
            "{child}, {spawned}, executed a program ({}) and {ended} after {after_exec_ops} further operation(s), none of which did work beyond loading itself, reading its runtime data or reporting to standard error (derived classification).",
            list_ops(ctx, &exec_refs)
        ),
    };
    let mut d = Draft {
        title: format!("Child process failed to initialize: {}", ctx.proc_id(p)),
        statement,
        ..Draft::default()
    };
    d.involved.push(*parent);
    d.key_events.push(term.event);
    d.symptoms.push((
        format!(
            "{} {}.{}",
            ctx.proc_id(p),
            term_phrase(term),
            term_convention(term)
        ),
        Refs::from_slice(ctx.refs_cap, &[term.event]),
    ));
    d.assumptions.push(
        "The parent link is directly recorded (the parent's clone/fork returned this PID)."
            .to_string(),
    );
    d.missing_context.push(format!(
        "Whether {} depends on the child's result is not recorded in the trace.",
        ctx.proc_id(*parent)
    ));
    d.next_steps.push(format!(
        "Check the RF-D001/RF-D002/RF-D004 findings for {}, run its command line by hand in the same environment, and check how {} handles the child's exit status.",
        ctx.proc_id(p),
        ctx.proc_id(*parent)
    ));
    d
}

fn draft_coverage(ctx: &Ctx, m: &Match) -> Draft {
    let doc = ctx.doc;
    let c = &doc.capture.completeness;
    let acc = &doc.accounting;
    let (reasons, ambiguous) = match &m.detail {
        Detail::Coverage { reasons, ambiguous } => (reasons.clone(), Some(ambiguous)),
        _ => (Vec::new(), None),
    };
    let capture = match c.capture {
        CaptureCompleteness::Complete => "complete",
        CaptureCompleteness::Partial => "partial",
        CaptureCompleteness::Unknown => "unknown",
    };
    let parse = match c.parse {
        ParseCompleteness::Complete => "complete",
        ParseCompleteness::Partial => "partial",
    };
    let mut facts = Vec::new();
    if acc.truncated {
        facts.push("processing stopped before the end of the input".to_string());
    }
    if acc.lines_malformed > 0 {
        facts.push(format!("{} malformed line(s)", acc.lines_malformed));
    }
    if acc.lines_dropped > 0 {
        facts.push(format!("{} dropped line(s)", acc.lines_dropped));
    }
    if acc.events_dropped > 0 {
        facts.push(format!("{} dropped event(s)", acc.events_dropped));
    }
    if acc.events_partial > 0 {
        facts.push(format!("{} partial event(s)", acc.events_partial));
    }
    let without_exit = doc.processes.iter().filter(|r| r.exit.is_none()).count();
    if without_exit > 0 {
        facts.push(format!(
            "{without_exit} process instance(s) without an exit record"
        ));
    }
    if ctx.rt.truncated {
        facts.push("the runtime reconstruction hit an analysis bound".to_string());
    }
    let mut statement = format!(
        "The evidence is incomplete: capture coverage is {capture} and parser coverage is {parse}"
    );
    if !reasons.is_empty() {
        statement.push_str(&format!(" (reasons: {})", reasons.join(", ")));
    }
    statement.push('.');
    if !facts.is_empty() {
        statement.push_str(&format!(" Observed: {}.", join_and(&facts)));
    }
    let ambiguous = ambiguous.filter(|r| !r.is_empty());
    if let Some(r) = ambiguous {
        statement.push_str(&format!(
            " {} record(s) of a reused task ID were printed after a clone started and before it returned that ID ({}; ambiguous_pid_reuse): the older process instance, where the evidence lists them, or the new child may have made them, so findings attribute them to neither.",
            r.total(),
            list_events(ctx, r)
        ));
    }
    let mut d = Draft {
        title: "Incomplete evidence".to_string(),
        statement,
        ..Draft::default()
    };
    if ambiguous.is_some() {
        d.missing_context.push(
            "Which process instance made the records that are ambiguous after PID reuse is not recorded (a lost or suppressed exit record of the older instance makes its PID look alive)."
                .to_string(),
        );
    }
    d.assumptions.push(
        "The accounting in the evidence document is accurate (checked by `runfoil verify`)."
            .to_string(),
    );
    d.missing_context.push(
        "Events that were not captured or not parsed cannot be analyzed; their absence proves nothing."
            .to_string(),
    );
    d
}
