//! Fixed-template phrases used by the renderers. The output is plain data: paths and other
//! untrusted values are inserted verbatim and must be escaped by whoever renders them.

use std::fmt::Write as _;

use runfoil_core::{ExitKind, Outcome, Relation};
use runfoil_runtime::{Op, OpKind, ResolvedPath};

use super::Match;
use super::cause::{GroupKill, Sender};
use super::ctx::{Ctx, Image, Term};
use crate::classify::exit_status_convention;
use crate::util::Refs;

/// Maximum items spelled out in an inline list.
const MAX_LISTED: usize = 5;

/// Event ID of index `i`.
pub(crate) fn eid(ctx: &Ctx, i: usize) -> String {
    ctx.event(i)
        .map_or_else(|| "e?".to_string(), |e| e.id.clone())
}

/// `p1 (pid 4310, /usr/bin/app)`: the process with the image it was running at event index
/// `at` (the calling image for an exec; the final image when `at` is `None`), as
/// [`Ctx::image_at`] defines it. An image inherited from the parent is marked `inherited
/// image`; a later exec adds `later exec'd <image>` instead of replacing the image. Never
/// renders an empty image.
///
/// When the event at `at` is a record of a reused task ID that may belong to either process
/// instance ([`Ctx::is_ambiguous`]), it is not attributed: `pid 200 (p2 or p3, image unknown:
/// the record is ambiguous after PID reuse)`, naming the instance the evidence lists it under
/// and the next instance of that PID.
pub(crate) fn proc_desc(ctx: &Ctx, p: usize, at: Option<usize>) -> String {
    let Some(rec) = ctx.doc.processes.get(p) else {
        return "an unknown process".to_string();
    };
    if let Some(i) = at
        && ctx.is_ambiguous(i)
    {
        let other = ctx.successor(p).map_or_else(
            || "a later instance of that PID".to_string(),
            |s| ctx.proc_id(s).to_string(),
        );
        return format!(
            "pid {} ({} or {other}, image unknown: the record is ambiguous after PID reuse)",
            rec.pid, rec.id
        );
    }
    let gen_suffix = if rec.generation > 0 {
        format!(" generation {}", rec.generation)
    } else {
        String::new()
    };
    let mut image = match ctx.image_at(p, at) {
        Image::Own(path) => path.to_string(),
        Image::Inherited(path) => format!("{path}, inherited image"),
        Image::Unknown => "image unknown".to_string(),
    };
    if let Some(i) = at
        && let Some(later) = ctx.later_image(p, i)
    {
        match later {
            Some(path) => {
                let _ = write!(image, ", later exec'd {path}");
            }
            None => image.push_str(", later exec'd an unknown image"),
        }
    }
    format!("{} (pid {}{gen_suffix}, {image})", rec.id, rec.pid)
}

/// A short reference to process `p` for next steps: its instance ID, or `pid 200 (p2 or
/// p3)` when the event at `at` is a record that is ambiguous after PID reuse (see
/// [`proc_desc`]).
pub(crate) fn proc_ref(ctx: &Ctx, p: usize, at: Option<usize>) -> String {
    if let Some(i) = at
        && ctx.is_ambiguous(i)
        && let Some(rec) = ctx.doc.processes.get(p)
    {
        let other = ctx.successor(p).map_or_else(
            || "a later instance of that PID".to_string(),
            |s| ctx.proc_id(s).to_string(),
        );
        return format!("pid {} ({} or {other})", rec.pid, rec.id);
    }
    ctx.proc_id(p).to_string()
}

/// Who sent the signal that ended a process: `p1 sent the signal with kill (e9)`,
/// `p1 sent the signal to process group 951 with kill (e9)`, or `the signal delivery record
/// (e12) names pid 950 (p1) as the sender`.
pub(crate) fn sender_phrase(ctx: &Ctx, s: &Sender) -> String {
    if s.call {
        let call = ctx
            .event(s.event)
            .map_or("a signal call", |e| e.name.as_str());
        let who = s.process.map_or_else(
            || "another process".to_string(),
            |sp| proc_desc(ctx, sp, Some(s.event)),
        );
        let to = match s.group {
            None => String::new(),
            Some(GroupKill::Own) => " to its own process group".to_string(),
            Some(GroupKill::Group(g)) => format!(" to process group {g}"),
            Some(GroupKill::All) => " to every process it may signal".to_string(),
        };
        format!(
            "{who} sent the signal{to} with {call} ({})",
            eid(ctx, s.event)
        )
    } else {
        let pid = s.pid.map_or_else(|| "?".to_string(), |v| v.to_string());
        let instance = s
            .process
            .map_or_else(String::new, |sp| format!(" ({})", ctx.proc_id(sp)));
        format!(
            "the signal delivery record ({}) names pid {pid}{instance} as the sender",
            eid(ctx, s.event)
        )
    }
}

/// `exited with status 78` / `was killed by SIGSEGV (core dumped)`.
pub(crate) fn term_phrase(t: &Term) -> String {
    match t.kind {
        ExitKind::Exited => match t.code {
            Some(c) => format!("exited with status {c}"),
            None => "exited".to_string(),
        },
        ExitKind::Killed => format!(
            "was killed by {}{}",
            t.signal.as_deref().unwrap_or("an unrecorded signal"),
            if t.core_dumped { " (core dumped)" } else { "" }
        ),
        ExitKind::Unknown => "terminated in an unrecorded way".to_string(),
    }
}

/// Conventional meaning of the exit status, as a sentence, or empty.
pub(crate) fn term_convention(t: &Term) -> String {
    match (t.kind, t.code.and_then(exit_status_convention)) {
        (ExitKind::Exited, Some(conv)) => format!(
            " By convention, status {} is {conv}; this is a hint, not evidence.",
            t.code.unwrap_or_default()
        ),
        _ => String::new(),
    }
}

/// Outcome phrase for a call.
pub(crate) fn outcome_phrase(outcome: Outcome, errno: Option<&str>) -> String {
    match outcome {
        Outcome::Completed => "succeeded".to_string(),
        Outcome::Failed => format!("failed with {}", errno.unwrap_or("an unrecorded error")),
        Outcome::Pending => format!(
            "returned {} (in progress)",
            errno.unwrap_or("an in-progress status")
        ),
        Outcome::Attempted => "was entered but no result was recorded".to_string(),
        Outcome::Unknown => "has no recorded result".to_string(),
    }
}

/// What an op acted on: path (`a -> b` for rename/link), endpoint key, or nothing.
pub(crate) fn op_target(op: &Op) -> Option<String> {
    match (&op.path, &op.path2) {
        (Some(a), Some(b)) => Some(format!("{} -> {}", a.path, b.path)),
        (Some(a), None) => Some(a.path.clone()),
        (None, Some(b)) => Some(b.path.clone()),
        (None, None) => op.endpoint.as_ref().map(|e| e.key()),
    }
}

/// How the path argument behind `p` was recorded, when the runtime kept it
/// ([`ResolvedPath::literal`]): `recorded as /a/../b/x` when the path is derived from it (a
/// `..` resolved lexically, which a symbolic link can make the kernel resolve elsewhere),
/// `path argument /tmp/d/../shadow` when the path is the kernel-resolved `-y` annotation of
/// an open whose argument names another path. `None` when no argument text was kept.
pub(crate) fn literal_note(p: &ResolvedPath) -> Option<String> {
    let literal = p.literal.as_deref()?;
    Some(if p.relation == Relation::Direct {
        format!("path argument {literal}")
    } else {
        format!("recorded as {literal}")
    })
}

/// A path for display: the path, followed by [`literal_note`] in parentheses when there is
/// one (`/b/x (recorded as /a/../b/x)`), so that both the derived path and what the trace
/// recorded are shown.
pub(crate) fn shown_path(p: &ResolvedPath) -> String {
    match literal_note(p) {
        Some(note) => format!("{} ({note})", p.path),
        None => p.path.clone(),
    }
}

/// [`op_target`] for display: paths through [`shown_path`].
fn op_target_shown(op: &Op) -> Option<String> {
    match (&op.path, &op.path2) {
        (Some(a), Some(b)) => Some(format!("{} -> {}", shown_path(a), shown_path(b))),
        (Some(a), None) => Some(shown_path(a)),
        (None, Some(b)) => Some(shown_path(b)),
        (None, None) => op.endpoint.as_ref().map(|e| e.key()),
    }
}

/// [`literal_note`] for the target path of a finding: the note of the first cited event
/// whose path (or secondary path) is `m.target` and carries a recorded argument, with the
/// number of other recorded forms among the cited events (`recorded as /a/../x and 1 other
/// recorded form`). `None` when no cited event kept one.
pub(crate) fn target_literal(ctx: &Ctx, m: &Match) -> Option<String> {
    let mut notes: Vec<String> = Vec::new();
    for &i in m.events.list() {
        let Some(op) = ctx.op_at(i) else { continue };
        for p in [&op.path, &op.path2].into_iter().flatten() {
            if p.path == m.target
                && let Some(note) = literal_note(p)
                && !notes.contains(&note)
            {
                notes.push(note);
            }
        }
    }
    let mut out = notes.first()?.clone();
    match notes.len().saturating_sub(1) {
        0 => {}
        1 => out.push_str(" and 1 other recorded form"),
        n => {
            let _ = write!(out, " and {n} other recorded forms");
        }
    }
    Some(out)
}

/// `openat of /etc/x failed with ENOENT (e11)`; `write of 77 bytes to /dev/pts/0 (fd 2)
/// succeeded (e23)`; an in-kernel transfer or reflink clone names its destination and its
/// source, `copy_file_range of 100 bytes to /etc/x from /tmp/y (fd 4) succeeded (e5)`
/// (`ioctl to /etc/x from /tmp/y (fd 4) …` for a clone, which records no byte count).
/// Paths are shown with their recorded argument when the runtime kept one
/// ([`shown_path`]: `openat of /etc/app.conf (recorded as /etc/app/../app.conf) failed …`);
/// an exec whose image is not established reads `execve of an unknown image succeeded (e4)`.
pub(crate) fn op_phrase(ctx: &Ctx, i: usize) -> String {
    let Some(ev) = ctx.event(i) else {
        return format!("event {}", eid(ctx, i));
    };
    let op = ctx.op_at(i);
    let outcome = op.map_or(ev.outcome, |o| o.outcome);
    let errno = op.and_then(|o| o.errno.as_deref()).or_else(|| ev.errno());
    let mut s = ev.name.clone();
    if let Some(op) = op {
        let transfer = matches!(
            op.kind,
            OpKind::Read | OpKind::Write | OpKind::Send | OpKind::Recv
        );
        if transfer && outcome == Outcome::Completed {
            if let Some(b) = op.bytes {
                let _ = write!(s, " of {b} bytes");
            }
            if let Some(src) = op
                .path2
                .as_ref()
                .filter(|_| !matches!(op.kind, OpKind::Read | OpKind::Recv))
            {
                // An in-kernel transfer or reflink clone: `path` (or the endpoint) is the
                // destination, `path2` the source.
                let dest = op
                    .path
                    .as_ref()
                    .map(shown_path)
                    .or_else(|| op.endpoint.as_ref().map(|e| e.key()));
                if let Some(dest) = dest {
                    let _ = write!(s, " to {dest}");
                }
                let _ = write!(s, " from {}", shown_path(src));
            } else {
                let dir = if matches!(op.kind, OpKind::Read | OpKind::Recv) {
                    "from"
                } else {
                    "to"
                };
                if let Some(t) = op_target_shown(op) {
                    let _ = write!(s, " {dir} {t}");
                }
            }
            if let Some(fd) = op.fd {
                let _ = write!(s, " (fd {fd})");
            }
        } else if let Some(t) = op_target_shown(op) {
            let _ = write!(s, " of {t}");
        } else if op.kind == OpKind::Exec {
            // An exec whose image the runtime could not establish (an orphan resumed record,
            // or `execveat` on an unknown descriptor): its chain entry is `?`.
            s.push_str(" of an unknown image");
        }
    } else if ev.args.is_empty() && matches!(ev.name.as_str(), "execve" | "execveat") {
        // An exec record without arguments that the runtime derived no operation from (an
        // orphan resumed record, for example a failed one).
        s.push_str(" of an unknown image");
    }
    let _ = write!(s, " {} ({})", outcome_phrase(outcome, errno), ev.id);
    s
}

/// `e3, e5, e9 and 2 more`.
pub(crate) fn list_events(ctx: &Ctx, refs: &Refs) -> String {
    let mut parts: Vec<String> = refs
        .list()
        .iter()
        .take(MAX_LISTED)
        .map(|&i| eid(ctx, i))
        .collect();
    let shown = u64::try_from(parts.len()).unwrap_or(u64::MAX);
    let more = refs.total().saturating_sub(shown);
    if more > 0 {
        parts.push(format!("{more} more"));
    }
    join_and(&parts)
}

/// Joins with commas and a final "and".
pub(crate) fn join_and(parts: &[String]) -> String {
    match parts {
        [] => String::new(),
        [one] => one.clone(),
        [init @ .., last] => format!("{} and {last}", init.join(", ")),
    }
}

/// Up to [`MAX_LISTED`] op phrases of `refs`, joined.
pub(crate) fn list_ops(ctx: &Ctx, refs: &Refs) -> String {
    let mut parts: Vec<String> = refs
        .list()
        .iter()
        .take(MAX_LISTED)
        .map(|&i| op_phrase(ctx, i))
        .collect();
    let shown = u64::try_from(parts.len()).unwrap_or(u64::MAX);
    let more = refs.total().saturating_sub(shown);
    if more > 0 {
        parts.push(format!("{more} more"));
    }
    parts.join("; ")
}

/// `1 time` / `3 times`.
pub(crate) fn times(n: u64) -> String {
    if n == 1 {
        "1 time".to_string()
    } else {
        format!("{n} times")
    }
}
