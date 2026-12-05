//! Behavioral rules RF-B001..RF-B006. These report security-relevant behavior; success,
//! failure and uncertainty are stated independently of the security significance.

use std::collections::{BTreeMap, BTreeSet};

use runfoil_core::{Confidence, Outcome, Severity};
use runfoil_runtime::{Op, OpKind, ResolvedPath};

use super::ctx::{Ctx, path_confidence};
use super::text::{join_and, list_events, list_ops, proc_desc, proc_ref, target_literal};
use super::{ConfigChange, Detail, Draft, Match, MatchSet, NewFile, SensitiveAccess};
use crate::classify::{
    TRANSFER_CALLS, clone_destination, is_config_like, is_create_truncate_open, is_critical_config,
    is_reflink_clone, is_truncating_open, sensitive_category, temp_dir,
};
use crate::rules::{RF_B001, RF_B002, RF_B003, RF_B004, RF_B005, RF_B006};
use crate::util::{Refs, weaker};

pub(super) fn detect(ctx: &Ctx, set: &mut MatchSet) {
    temp_exec(ctx, set);
    sensitive(ctx, set);
    config(ctx, set);
    new_files(ctx, set);
    credentials(ctx, set);
    wx_memory(ctx, set);
}

fn group<K: Ord>(
    groups: &mut BTreeMap<K, usize>,
    set: &mut MatchSet,
    key: K,
    make: impl FnOnce() -> Match,
) -> Option<usize> {
    if let Some(&i) = groups.get(&key) {
        return Some(i);
    }
    let i = set.add(make())?;
    groups.insert(key, i);
    Some(i)
}

// ----- RF-B001 ----------------------------------------------------------------------------

fn temp_exec(ctx: &Ctx, set: &mut MatchSet) {
    let mut groups: BTreeMap<(usize, String), usize> = BTreeMap::new();
    for op in &ctx.rt.ops {
        if op.kind != OpKind::Exec || op.outcome != Outcome::Completed {
            continue;
        }
        let (Some(p), Some(path)) = (ctx.proc_of(&op.process), op.path_str()) else {
            continue;
        };
        let Some(dir) = temp_dir(path) else { continue };
        let Some(i) = group(&mut groups, set, (p, path.to_string()), || {
            let mut m = Match::new(RF_B001, ctx, Some(p), path.to_string());
            m.severity = Severity::Medium;
            m.outcome = Some(Outcome::Completed);
            m.detail = Detail::TempExec { dir };
            m
        }) else {
            continue;
        };
        let Some(m) = set.get_mut(i) else { continue };
        m.push_event(op.event_index);
        m.push_support(ctx, &op.supporting);
        m.confidence = weaker(m.confidence, ctx.op_confidence(op));
    }
}

// ----- RF-B002 ----------------------------------------------------------------------------

/// The source file of a completed in-kernel transfer that moved data (see
/// [`TRANSFER_CALLS`]), or of a completed reflink clone (see [`is_reflink_clone`]; its size
/// is unknown), when its descriptor resolved to a path.
pub(crate) fn transfer_source<'o>(ctx: &Ctx, op: &'o Op) -> Option<&'o ResolvedPath> {
    let name = ctx.event(op.event_index).map(|e| e.name.as_str())?;
    let moved = TRANSFER_CALLS.contains(&name)
        && matches!(op.kind, OpKind::Write | OpKind::Send | OpKind::Other)
        && op.bytes.is_some_and(|b| b > 0);
    let cloned = name == "ioctl" && is_reflink_clone(op);
    let transfer = (moved || cloned) && op.outcome == Outcome::Completed;
    if transfer { op.path2.as_ref() } else { None }
}

/// Files that are sensitive only by the recorded argument that opened them: a path the
/// runtime produced that is not sensitive itself, but for which some operation kept an
/// absolute sensitive recorded argument as `literal`, for example `/etc/shadow` opened after
/// `chroot("/srv/jail")`, whose `-y` annotation is `/srv/jail/etc/shadow`. Every access to
/// such a file (the open, and reads on its descriptor, which carry no argument) is
/// classified by that argument, at confidence at most derived.
fn sensitive_by_argument<'a>(ctx: &Ctx<'a>) -> BTreeMap<&'a str, &'static str> {
    let mut out = BTreeMap::new();
    for op in &ctx.rt.ops {
        for p in [&op.path, &op.path2].into_iter().flatten() {
            if let Some(literal) = p.literal.as_deref().filter(|l| l.starts_with('/'))
                && sensitive_category(&p.path).is_none()
                && let Some(c) = sensitive_category(literal)
            {
                out.entry(p.path.as_str()).or_insert(c);
            }
        }
    }
    out
}

fn sensitive(ctx: &Ctx, set: &mut MatchSet) {
    let mut groups: BTreeMap<(usize, String), usize> = BTreeMap::new();
    let by_argument = sensitive_by_argument(ctx);
    for op in &ctx.rt.ops {
        // (path, level, confidence, derivation events of the path)
        let access: Option<(&str, Level, Confidence, &[String])> =
            if let Some(src) = transfer_source(ctx, op) {
                let ev = ctx
                    .event(op.event_index)
                    .map_or(Confidence::Unknown, |e| e.confidence);
                Some((
                    src.path.as_str(),
                    Level::Read,
                    weaker(ev, path_confidence(src.relation)),
                    src.via.as_slice(),
                ))
            } else {
                let level = match op.kind {
                    OpKind::Probe => Some(Level::Probe),
                    OpKind::OpenRead
                    | OpKind::OpenWriteCapable
                    | OpKind::CreateOrTruncate
                    | OpKind::CreateNew => Some(if op.outcome == Outcome::Completed {
                        Level::Open
                    } else {
                        Level::Attempt
                    }),
                    OpKind::Read
                        if op.outcome == Outcome::Completed && op.bytes.is_some_and(|b| b > 0) =>
                    {
                        Some(Level::Read)
                    }
                    _ => None,
                };
                level.and_then(|l| {
                    op.path_str()
                        .map(|p| (p, l, ctx.op_confidence(op), &[][..]))
                })
            };
        let Some((path, level, conf, via)) = access else {
            continue;
        };
        let (category, conf) = match sensitive_category(path) {
            Some(c) => (c, conf),
            // Classified by the recorded argument, not by the file the kernel opened.
            None => match by_argument.get(path) {
                Some(&c) => (c, weaker(conf, Confidence::Derived)),
                None => continue,
            },
        };
        let Some(p) = ctx.proc_of(&op.process) else {
            continue;
        };
        let cap = ctx.refs_cap;
        let Some(i) = group(&mut groups, set, (p, path.to_string()), || {
            let mut m = Match::new(RF_B002, ctx, Some(p), path.to_string());
            m.detail = Detail::Sensitive(Box::new(SensitiveAccess {
                category,
                probes: Refs::new(cap),
                attempts: Refs::new(cap),
                opens: Refs::new(cap),
                reads: Refs::new(cap),
                bytes_read: 0,
                clones: 0,
                open_confidence: Confidence::Verified,
                read_confidence: Confidence::Verified,
                attempt_errno: None,
                attempt_outcome: None,
                probe_outcome: None,
                probe_errno: None,
            }));
            m
        }) else {
            continue;
        };
        let Some(m) = set.get_mut(i) else { continue };
        m.push_event(op.event_index);
        m.push_support(ctx, &op.supporting);
        m.push_support(ctx, via);
        if let Detail::Sensitive(s) = &mut m.detail {
            match level {
                Level::Probe => {
                    s.probes.push(op.event_index);
                    // A completed probe shows the file exists; otherwise keep the first
                    // failure and its errno.
                    if op.outcome == Outcome::Completed {
                        s.probe_outcome = Some(Outcome::Completed);
                        s.probe_errno = None;
                    } else if s.probe_outcome.is_none() {
                        s.probe_outcome = Some(op.outcome);
                        s.probe_errno.clone_from(&op.errno);
                    }
                }
                Level::Attempt => {
                    s.attempts.push(op.event_index);
                    s.attempt_outcome.get_or_insert(op.outcome);
                    if s.attempt_errno.is_none() {
                        s.attempt_errno.clone_from(&op.errno);
                    }
                }
                Level::Open => {
                    s.opens.push(op.event_index);
                    s.open_confidence = weaker(s.open_confidence, conf);
                }
                Level::Read => {
                    s.reads.push(op.event_index);
                    s.read_confidence = weaker(s.read_confidence, conf);
                    match op.bytes {
                        // A reflink clone: a read of unknown size.
                        None => s.clones = s.clones.saturating_add(1),
                        Some(b) => {
                            s.bytes_read =
                                s.bytes_read.saturating_add(u64::try_from(b).unwrap_or(0));
                        }
                    }
                }
            }
        }
    }
    // Severity, confidence and outcome follow the strongest level observed.
    for m in set.matches.iter_mut().filter(|m| m.rule == RF_B002) {
        let Detail::Sensitive(s) = &m.detail else {
            continue;
        };
        let (severity, confidence, outcome, errno) = if !s.reads.is_empty() {
            (Severity::High, s.read_confidence, Outcome::Completed, None)
        } else if !s.opens.is_empty() {
            (
                Severity::Medium,
                s.open_confidence,
                Outcome::Completed,
                None,
            )
        } else if !s.attempts.is_empty() {
            (
                Severity::Low,
                Confidence::Verified,
                s.attempt_outcome.unwrap_or(Outcome::Unknown),
                s.attempt_errno.clone(),
            )
        } else {
            (
                Severity::Info,
                Confidence::Verified,
                s.probe_outcome.unwrap_or(Outcome::Unknown),
                s.probe_errno.clone(),
            )
        };
        m.severity = severity;
        m.confidence = confidence;
        m.outcome = Some(outcome);
        m.errno = errno;
    }
}

#[derive(Clone, Copy)]
enum Level {
    Probe,
    Attempt,
    Open,
    Read,
}

// ----- RF-B003 ----------------------------------------------------------------------------

/// How a completed operation bears on a configuration file (RF-B003).
#[derive(Clone, Copy, PartialEq, Eq)]
enum ConfigOp {
    /// A recorded change: a write with positive bytes, truncate, unlink, chmod, chown or a
    /// rename onto the path.
    Recorded(&'static str),
    /// A truncation by an open with `O_TRUNC` (see [`is_truncating_open`]), or a creating
    /// open with `O_TRUNC` of a file the trace shows existing just before it.
    Truncated,
    /// A completed reflink clone into the file (see [`clone_destination`]).
    Cloned,
    /// A creating open with `O_TRUNC` (see [`is_create_truncate_open`]) of a file the trace
    /// does not show existing before it: created or truncated, unknown which.
    CreatedOrTruncated,
    /// A write-capable open alone.
    Capable,
}

fn config(ctx: &Ctx, set: &mut MatchSet) {
    let mut groups: BTreeMap<(usize, String), usize> = BTreeMap::new();
    let existing = targets_existing_before(ctx);
    for op in &ctx.rt.ops {
        if op.outcome != Outcome::Completed {
            continue;
        }
        let name = ctx.event(op.event_index).map_or("", |e| e.name.as_str());
        let (path, how) = if is_truncating_open(op) {
            (op.path.as_ref(), ConfigOp::Truncated)
        } else if is_create_truncate_open(op, name) {
            let how = if existing.contains(&op.event_index) {
                ConfigOp::Truncated
            } else {
                ConfigOp::CreatedOrTruncated
            };
            (op.path.as_ref(), how)
        } else if let Some(dest) = clone_destination(op).filter(|_| name == "ioctl") {
            (Some(dest), ConfigOp::Cloned)
        } else {
            match op.kind {
                OpKind::Write if op.bytes.is_some_and(|b| b > 0) => {
                    (op.path.as_ref(), ConfigOp::Recorded("write"))
                }
                OpKind::Truncate => (op.path.as_ref(), ConfigOp::Recorded("truncate")),
                OpKind::Unlink => (op.path.as_ref(), ConfigOp::Recorded("unlink")),
                OpKind::Chmod => (op.path.as_ref(), ConfigOp::Recorded("chmod")),
                OpKind::Chown => (op.path.as_ref(), ConfigOp::Recorded("chown")),
                OpKind::Rename => (op.path2.as_ref(), ConfigOp::Recorded("rename onto")),
                OpKind::OpenWriteCapable | OpKind::CreateOrTruncate => {
                    (op.path.as_ref(), ConfigOp::Capable)
                }
                _ => continue,
            }
        };
        let Some(path) = path else { continue };
        if !is_config_like(&path.path) {
            continue;
        }
        let Some(p) = ctx.proc_of(&op.process) else {
            continue;
        };
        let cap = ctx.refs_cap;
        let target = path.path.clone();
        let critical = is_critical_config(&target);
        let Some(i) = group(&mut groups, set, (p, target.clone()), || {
            let mut m = Match::new(RF_B003, ctx, Some(p), target);
            m.outcome = Some(Outcome::Completed);
            m.detail = Detail::Config(Box::new(ConfigChange {
                confirmed: Refs::new(cap),
                truncating_opens: Refs::new(cap),
                clones: Refs::new(cap),
                capable: Refs::new(cap),
                created_or_truncated: Refs::new(cap),
                kinds: BTreeSet::new(),
                critical,
                recorded_confidence: None,
                implied_confidence: None,
                bytes_written: 0,
            }));
            m
        }) else {
            continue;
        };
        let Some(m) = set.get_mut(i) else { continue };
        m.push_event(op.event_index);
        m.push_support(ctx, &op.supporting);
        let conf = weaker(
            ctx.event(op.event_index)
                .map_or(Confidence::Unknown, |e| e.confidence),
            path_confidence(path.relation),
        );
        let Detail::Config(c) = &mut m.detail else {
            continue;
        };
        let at = op.event_index;
        match how {
            ConfigOp::Recorded(kind) => {
                c.kinds.insert(kind);
                c.confirmed.push(at);
                c.recorded_confidence = Some(weaker(
                    c.recorded_confidence.unwrap_or(Confidence::Verified),
                    conf,
                ));
                if op.kind == OpKind::Write {
                    c.bytes_written = c
                        .bytes_written
                        .saturating_add(op.bytes.and_then(|b| u64::try_from(b).ok()).unwrap_or(0));
                }
            }
            // Implied by the call's documented effect, not recorded: at most derived.
            ConfigOp::Truncated | ConfigOp::Cloned => {
                if how == ConfigOp::Truncated {
                    c.kinds.insert("O_TRUNC truncation");
                    c.truncating_opens.push(at);
                } else {
                    c.kinds.insert("reflink clone of unknown size");
                    c.clones.push(at);
                }
                c.confirmed.push(at);
                c.implied_confidence = Some(weaker(
                    c.implied_confidence.unwrap_or(Confidence::Derived),
                    weaker(conf, Confidence::Derived),
                ));
            }
            ConfigOp::CreatedOrTruncated => {
                c.capable.push(at);
                c.created_or_truncated.push(at);
            }
            ConfigOp::Capable => c.capable.push(at),
        }
    }
    for m in set.matches.iter_mut().filter(|m| m.rule == RF_B003) {
        let Detail::Config(c) = &m.detail else {
            continue;
        };
        // Programs routinely rewrite their own configuration; only files that control
        // authentication, privilege, scheduling, name resolution or the loader rank high.
        // A recorded change sets the confidence; a change implied by a truncating open or a
        // clone alone is at most derived.
        match c.recorded_confidence.or(c.implied_confidence) {
            None => {
                m.severity = Severity::Info;
                m.confidence = Confidence::Verified;
            }
            Some(confidence) => {
                m.severity = if c.critical {
                    Severity::High
                } else {
                    Severity::Low
                };
                m.confidence = confidence;
            }
        }
    }
}

// ----- RF-B004 ----------------------------------------------------------------------------

/// Event indices of completed renames whose destination, and of completed creating opens
/// without `O_EXCL` (`OpKind::CreateOrTruncate`) whose path, the trace shows already
/// existing just before the call: an earlier completed access that implies the path existed
/// (an open, probe, exec, load, read or write through it, mode/owner/size change, creation,
/// or a rename or link onto it), not undone by a later unlink, rmdir, rename away from it or
/// failed lookup (`ENOENT`/`ENOTDIR`). Such a rename replaces a file and creates none (RF-B004);
/// such an open with `O_TRUNC` truncates the file (RF-B003).
fn targets_existing_before(ctx: &Ctx) -> BTreeSet<usize> {
    let mut exists: BTreeMap<&str, bool> = BTreeMap::new();
    let mut out = BTreeSet::new();
    for op in &ctx.rt.ops {
        let path = op.path_str();
        if op.outcome == Outcome::Failed {
            if let Some(p) = path
                && op
                    .errno
                    .as_deref()
                    .is_some_and(|e| e == "ENOENT" || e == "ENOTDIR")
            {
                exists.insert(p, false);
            }
            continue;
        }
        if op.outcome != Outcome::Completed {
            continue;
        }
        match op.kind {
            OpKind::Rename => {
                if let Some(dest) = op.path2.as_ref().map(|p| p.path.as_str()) {
                    if exists.get(dest).copied().unwrap_or(false) {
                        out.insert(op.event_index);
                    }
                    if let Some(src) = path {
                        exists.insert(src, false);
                    }
                    exists.insert(dest, true);
                }
            }
            OpKind::Link => {
                if let Some(dest) = op.path2.as_ref().map(|p| p.path.as_str()) {
                    exists.insert(dest, true);
                }
            }
            OpKind::Unlink | OpKind::Rmdir => {
                if let Some(p) = path {
                    exists.insert(p, false);
                }
            }
            OpKind::CreateOrTruncate => {
                if let Some(p) = path {
                    if exists.get(p).copied().unwrap_or(false) {
                        out.insert(op.event_index);
                    }
                    exists.insert(p, true);
                }
            }
            OpKind::OpenRead
            | OpKind::OpenWriteCapable
            | OpKind::CreateNew
            | OpKind::MapLibrary
            | OpKind::Exec
            | OpKind::Probe
            | OpKind::Read
            | OpKind::Write
            | OpKind::Mkdir
            | OpKind::Chmod
            | OpKind::Chown
            | OpKind::Truncate => {
                if let Some(p) = path {
                    exists.insert(p, true);
                }
            }
            _ => {}
        }
    }
    out
}

fn new_files(ctx: &Ctx, set: &mut MatchSet) {
    let mut groups: BTreeMap<(usize, String), usize> = BTreeMap::new();
    let replaced = targets_existing_before(ctx);
    for op in &ctx.rt.ops {
        if op.outcome != Outcome::Completed {
            continue;
        }
        let name = ctx.event(op.event_index).map_or("", |e| e.name.as_str());
        let noreplace = op.flags.iter().any(|f| f == "RENAME_NOREPLACE");
        let exchange = op.flags.iter().any(|f| f == "RENAME_EXCHANGE");
        let (path, how) = match op.kind {
            OpKind::CreateNew if name.starts_with("mknod") => (op.path.as_ref(), "mknod"),
            OpKind::CreateNew => (op.path.as_ref(), "exclusive create (O_CREAT|O_EXCL)"),
            OpKind::Mkdir => (op.path.as_ref(), "mkdir"),
            OpKind::Link => (op.path2.as_ref(), "link"),
            // RENAME_NOREPLACE succeeds only when the destination did not exist.
            OpKind::Rename if noreplace => (op.path2.as_ref(), "rename onto (RENAME_NOREPLACE)"),
            // An exchange swaps two existing names; a plain rename onto a path the trace
            // shows existing replaces a file. Neither creates one.
            OpKind::Rename if exchange || replaced.contains(&op.event_index) => continue,
            OpKind::Rename => (op.path2.as_ref(), "rename onto"),
            // `O_CREAT` without `O_EXCL` (or `creat`) does not establish a new file: the
            // file may have existed and been truncated. It is not reported here (the graph
            // shows it as a `created_or_truncated` edge).
            _ => continue,
        };
        let (Some(path), Some(p)) = (path, ctx.proc_of(&op.process)) else {
            continue;
        };
        let cap = ctx.refs_cap;
        let target = path.path.clone();
        let Some(i) = group(&mut groups, set, (p, target.clone()), || {
            let mut m = Match::new(RF_B004, ctx, Some(p), target);
            m.outcome = Some(Outcome::Completed);
            m.severity = Severity::Info;
            m.detail = Detail::NewFile(Box::new(NewFile {
                established: Refs::new(cap),
                hows: BTreeSet::new(),
            }));
            m
        }) else {
            continue;
        };
        let Some(m) = set.get_mut(i) else { continue };
        m.push_event(op.event_index);
        m.push_support(ctx, &op.supporting);
        let conf = weaker(
            ctx.event(op.event_index)
                .map_or(Confidence::Unknown, |e| e.confidence),
            path_confidence(path.relation),
        );
        m.confidence = weaker(m.confidence, conf);
        if let Detail::NewFile(n) = &mut m.detail {
            n.hows.insert(how);
            n.established.push(op.event_index);
        }
    }
}

// ----- RF-B005 ----------------------------------------------------------------------------

fn credentials(ctx: &Ctx, set: &mut MatchSet) {
    let mut groups: BTreeMap<usize, usize> = BTreeMap::new();
    for op in &ctx.rt.ops {
        if op.kind != OpKind::SetCredentials || op.outcome != Outcome::Completed {
            continue;
        }
        let Some(p) = ctx.proc_of(&op.process) else {
            continue;
        };
        let name = ctx.event(op.event_index).map_or("", |e| e.name.as_str());
        let caps = name == "capset";
        let to_root = !caps && !name.starts_with("setgroups") && op.flags.iter().any(|f| f == "0");
        let target = ctx.proc_id(p).to_string();
        let Some(i) = group(&mut groups, set, p, || {
            let mut m = Match::new(RF_B005, ctx, Some(p), target);
            m.outcome = Some(Outcome::Completed);
            m.detail = Detail::Credentials {
                to_root: false,
                caps: false,
            };
            m
        }) else {
            continue;
        };
        let Some(m) = set.get_mut(i) else { continue };
        m.push_event(op.event_index);
        if let Some(ev) = ctx.event(op.event_index) {
            m.confidence = weaker(m.confidence, ev.confidence);
        }
        if let Detail::Credentials {
            to_root: r,
            caps: c,
        } = &mut m.detail
        {
            *r |= to_root;
            *c |= caps;
            m.severity = if *r || *c {
                Severity::Medium
            } else {
                Severity::Low
            };
        }
    }
}

// ----- RF-B006 ----------------------------------------------------------------------------

fn wx_memory(ctx: &Ctx, set: &mut MatchSet) {
    let mut groups: BTreeMap<usize, usize> = BTreeMap::new();
    for op in &ctx.rt.ops {
        let wx = matches!(
            op.kind,
            OpKind::MapExecWritable | OpKind::ProtectExecWritable
        );
        if !wx || op.outcome != Outcome::Completed {
            continue;
        }
        let Some(p) = ctx.proc_of(&op.process) else {
            continue;
        };
        let target = ctx.proc_id(p).to_string();
        let Some(i) = group(&mut groups, set, p, || {
            let mut m = Match::new(RF_B006, ctx, Some(p), target);
            m.outcome = Some(Outcome::Completed);
            m.severity = Severity::Low;
            m.detail = Detail::WxMemory { file_backed: false };
            m
        }) else {
            continue;
        };
        let Some(m) = set.get_mut(i) else { continue };
        m.push_event(op.event_index);
        m.push_support(ctx, &op.supporting);
        m.confidence = weaker(m.confidence, ctx.op_confidence(op));
        if op.path.is_some() {
            m.detail = Detail::WxMemory { file_backed: true };
            m.severity = Severity::Medium;
        }
    }
}

// ----- rendering --------------------------------------------------------------------------

pub(super) fn draft(ctx: &Ctx, m: &Match) -> Draft {
    // The process with the image it was running at the anchor event.
    let pd = m.process.map_or_else(
        || "An unknown process".to_string(),
        |p| proc_desc(ctx, p, m.anchor),
    );
    // How the target path was recorded, when the runtime derived it from another text (a
    // `..` resolved lexically) or took it from a `-y` annotation.
    let literal = target_literal(ctx, m);
    let mut d = match &m.detail {
        Detail::TempExec { dir } => Draft {
            title: format!("Execution from a temporary directory: {}", m.target),
            statement: format!(
                "{pd} executed {}{} from {dir} ({} successful exec(s): {}).",
                m.target,
                parenthesized(literal.as_deref()),
                m.events.total(),
                list_events(ctx, &m.events)
            ),
            ..Draft::default()
        },
        Detail::Sensitive(s) => draft_sensitive(ctx, m, &pd, s, literal.as_deref()),
        Detail::Config(c) => draft_config(ctx, m, &pd, c, literal.as_deref()),
        Detail::NewFile(n) => draft_new_file(ctx, m, &pd, n, literal.as_deref()),
        Detail::Credentials { to_root, caps } => {
            let mut statement = format!(
                "{pd} changed its credentials: {}.",
                list_ops(ctx, &m.events)
            );
            if *to_root {
                statement.push_str(" At least one call set a user or group ID to 0.");
            }
            if *caps {
                statement.push_str(" Capabilities were changed with capset.");
            }
            Draft {
                title: format!("Credential change: {}", m.target),
                statement,
                missing_context: vec![
                    "The credentials before the change are not recorded, so whether privileges were gained or dropped is not established."
                        .to_string(),
                ],
                ..Draft::default()
            }
        }
        Detail::WxMemory { file_backed } => {
            let mut statement = format!(
                "{pd} created writable and executable memory {}: {}.",
                super::text::times(m.events.total()),
                list_ops(ctx, &m.events)
            );
            if *file_backed {
                statement.push_str(" At least one mapping is backed by a file.");
            }
            Draft {
                title: format!("Writable and executable memory: {}", m.target),
                statement,
                ..Draft::default()
            }
        }
        _ => Draft::default(),
    };
    if m.rule == RF_B006 || m.rule == RF_B005 {
        d.assumptions
            .push("Each listed call completed as recorded.".to_string());
    } else {
        d.assumptions.push(
            "Descriptor-to-path resolution follows the documented runtime rules (direct `-y` annotations, otherwise the establishing open)."
                .to_string(),
        );
    }
    d
}

/// ` (note)`, or nothing.
fn parenthesized(note: Option<&str>) -> String {
    note.map_or_else(String::new, |n| format!(" ({n})"))
}

/// `; note`, or nothing (appended inside an existing parenthesis).
fn appended(note: Option<&str>) -> String {
    note.map_or_else(String::new, |n| format!("; {n}"))
}

fn draft_sensitive(
    ctx: &Ctx,
    m: &Match,
    pd: &str,
    s: &SensitiveAccess,
    literal: Option<&str>,
) -> Draft {
    let mut levels = Vec::new();
    if !s.reads.is_empty() {
        let total = s.reads.total();
        let sized = total.saturating_sub(s.clones);
        let what = if s.clones == 0 {
            format!(
                "confirmed read of {} byte(s) in {total} read(s)",
                s.bytes_read
            )
        } else if sized == 0 {
            format!(
                "confirmed read by {} reflink clone(s) of unknown size",
                s.clones
            )
        } else {
            format!(
                "confirmed read of {} byte(s) in {sized} read(s) and by {} reflink clone(s) of unknown size",
                s.bytes_read, s.clones
            )
        };
        levels.push(format!("{what} ({})", list_events(ctx, &s.reads)));
    }
    if !s.opens.is_empty() {
        levels.push(format!("succeeded open ({})", list_events(ctx, &s.opens)));
    }
    if !s.attempts.is_empty() {
        levels.push(format!(
            "attempted open without success ({})",
            list_ops(ctx, &s.attempts)
        ));
    }
    if !s.probes.is_empty() {
        levels.push(format!("metadata probe ({})", list_ops(ctx, &s.probes)));
    }
    let strongest = if !s.reads.is_empty() {
        "read"
    } else if !s.opens.is_empty() {
        "opened (no read observed)"
    } else if !s.attempts.is_empty() {
        "attempted (not opened)"
    } else {
        "probed (not opened)"
    };
    let mut d = Draft {
        title: format!("Sensitive file {strongest}: {}", m.target),
        statement: format!(
            "{pd} accessed {} ({}{}): {}. Strongest established level: {strongest}.",
            m.target,
            s.category,
            appended(literal),
            levels.join("; ")
        ),
        ..Draft::default()
    };
    if s.reads.is_empty() && !s.opens.is_empty() {
        d.missing_context.push(
            "No read on a descriptor resolved to this file was observed; memory-mapped access would not appear as a read."
                .to_string(),
        );
    }
    d.next_steps.push(format!(
        "Confirm that {} is expected to use {} and review its parent chain (`runfoil graph`).",
        m.process
            .map_or_else(|| "the process".to_string(), |p| proc_ref(ctx, p, m.anchor)),
        m.target
    ));
    d
}

fn draft_config(ctx: &Ctx, m: &Match, pd: &str, c: &ConfigChange, literal: Option<&str>) -> Draft {
    if c.confirmed.is_empty() {
        return draft_config_capable(ctx, m, pd, c, literal);
    }
    let kinds: Vec<String> = c.kinds.iter().map(|k| k.to_string()).collect();
    let mut statement = format!(
        "{pd} modified {} ({}{}): {}.",
        m.target,
        join_and(&kinds),
        appended(literal),
        list_ops(ctx, &c.confirmed)
    );
    if c.bytes_written > 0 {
        statement.push_str(&format!(" {} byte(s) written in total.", c.bytes_written));
    }
    if !c.truncating_opens.is_empty() {
        let opens = if c.truncating_opens.total() == 1 {
            "open"
        } else {
            "opens"
        };
        statement.push_str(&format!(
            " The {opens} with O_TRUNC ({}) truncated the file to length 0 (derived: O_TRUNC truncates a regular file that exists when it is opened, as the open's flags or an earlier access establish).",
            list_events(ctx, &c.truncating_opens)
        ));
    }
    if !c.clones.is_empty() {
        let clones = if c.clones.total() == 1 {
            "clone"
        } else {
            "clones"
        };
        statement.push_str(&format!(
            " The reflink {clones} ({}) replaced the file's data in the cloned range with the source's (derived: the call returns 0 and does not record how much it cloned).",
            list_events(ctx, &c.clones)
        ));
    }
    if c.critical {
        statement.push_str(
            " The file controls authentication, privilege, scheduling, name resolution or the dynamic loader.",
        );
    }
    let mut d = Draft {
        title: format!("Configuration modified: {}", m.target),
        statement,
        ..Draft::default()
    };
    // A truncation alone writes no content.
    if c.recorded_confidence.is_some() || !c.clones.is_empty() {
        d.missing_context
            .push("The content written is not recorded (payloads are redacted).".to_string());
    }
    if !c.truncating_opens.is_empty() {
        d.missing_context.push(
            "The file type is not recorded; O_TRUNC has no effect on a FIFO or a device."
                .to_string(),
        );
    }
    d.next_steps.push(format!(
        "Compare {} with its packaged or version-controlled state (`rpm -V`, `debsums`, `git diff`).",
        m.target
    ));
    d
}

/// RF-B003 without a confirmed change: write-capable opens only, some of which may be
/// creating opens with `O_TRUNC` of a file not shown existing before (created or truncated,
/// unknown which).
fn draft_config_capable(
    ctx: &Ctx,
    m: &Match,
    pd: &str,
    c: &ConfigChange,
    literal: Option<&str>,
) -> Draft {
    let opened = format!(
        "{pd} opened {}{} write-capable ({})",
        m.target,
        parenthesized(literal),
        list_ops(ctx, &c.capable)
    );
    let mut d = if c.created_or_truncated.is_empty() {
        let mut d = Draft {
            title: format!(
                "Write-capable open of configuration (no write observed): {}",
                m.target
            ),
            statement: format!(
                "{opened}, but no write, truncate, rename onto, unlink, chmod or chown of it was observed; this is a write-capable open (no write observed), not a modification."
            ),
            ..Draft::default()
        };
        d.why = Some(
            "A write-capable descriptor could be used to change the file, but the trace does not show a change."
                .to_string(),
        );
        d
    } else {
        let mut d = Draft {
            title: format!(
                "Configuration created or truncated (unknown which): {}",
                m.target
            ),
            statement: format!(
                "{opened}, and no write, truncate call, rename onto, unlink, chmod or chown of it was observed. An open with O_CREAT and O_TRUNC ({}) truncates the file if it already exists and creates it otherwise; the trace does not show that it existed before, so whether it was modified is unknown.",
                list_events(ctx, &c.created_or_truncated)
            ),
            ..Draft::default()
        };
        d.why = Some(
            "An open with O_TRUNC empties an existing file, but the trace does not show whether this file existed."
                .to_string(),
        );
        d.missing_context.push(
            "Whether the file existed before the open is not recorded; an earlier access to it in the trace would establish that."
                .to_string(),
        );
        d
    };
    d.missing_context.push(
        "Writes through memory mappings or descriptors passed to other processes are not visible."
            .to_string(),
    );
    d
}

fn draft_new_file(ctx: &Ctx, m: &Match, pd: &str, n: &NewFile, literal: Option<&str>) -> Draft {
    let hows: Vec<String> = n.hows.iter().map(|h| h.to_string()).collect();
    let mut statement = format!(
        "{pd} established {}{} as a new name ({}): {}.",
        m.target,
        parenthesized(literal),
        join_and(&hows),
        list_ops(ctx, &n.established)
    );
    let mut d = Draft::default();
    if n.hows.contains("rename onto") {
        statement.push_str(&format!(
            " No earlier access to {} was observed in the trace before the rename.",
            m.target
        ));
        d.missing_context.push(
            "A plain rename silently replaces an existing file; whether a file existed at the destination before is established only when the trace shows an earlier access to it."
                .to_string(),
        );
    }
    d.title = format!("New file created: {}", m.target);
    d.statement = statement;
    d
}
