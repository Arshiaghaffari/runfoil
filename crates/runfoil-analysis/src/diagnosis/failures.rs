//! Failure rules (RF-D001..RF-D005, RF-D008) and the root-cause policy.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use runfoil_core::{Arg, Confidence, Outcome, Relation, Severity};
use runfoil_runtime::{Op, OpKind, file_name};

use super::cause::{fault_kind, kernel_reason};
use super::ctx::{Ctx, MAX_RELATED_SCAN};
use super::text::{
    eid, list_events, list_ops, op_phrase, op_target, proc_desc, sender_phrase, target_literal,
    term_convention, term_phrase, times,
};
use super::{Detail, Draft, Match, MatchSet, RootCause, RootLink, Strength};
use crate::classify::{
    has_extension, is_config_like, is_loader_internal, optional_endpoint, optional_file,
    related_names,
};
use crate::rules::{self, RF_D001, RF_D002, RF_D003, RF_D004, RF_D005, RF_D008};
use crate::util::{Refs, weaker};

/// Errnos that mean "no such file".
const FILE_MISSING: [&str; 2] = ["ENOENT", "ENOTDIR"];
/// Errnos that mean "permission denied".
const DENIED: [&str; 2] = ["EACCES", "EPERM"];
/// Errnos that mean "resource exhausted" on any call.
const RESOURCE: [&str; 5] = ["EMFILE", "ENFILE", "ENOMEM", "ENOSPC", "EDQUOT"];
/// Calls for which `EAGAIN` means a process/thread limit.
const SPAWN_CALLS: [&str; 5] = ["clone", "clone2", "clone3", "fork", "vfork"];
/// RF-D001 target of failed execs whose program the runtime could not establish (an
/// `execveat` on an unknown descriptor): the executable-chain entry for an unknown image.
const UNKNOWN_PROGRAM: &str = "?";
/// Other candidates listed per root-cause finding.
const MAX_OTHER_CANDIDATES: usize = 8;
/// Errnos that report a retry, an interruption, an in-progress operation or a missing kernel
/// feature the C library works around: never an unexplained failure (see [`uncovered`]).
const BENIGN_ERRNOS: [&str; 6] = [
    "EAGAIN",
    "EWOULDBLOCK",
    "EINTR",
    "EINPROGRESS",
    "EALREADY",
    "ENOSYS",
];
/// Calls that block or wait and fail routinely (timeouts, interrupted waits, no children).
const WAIT_CALLS: [&str; 14] = [
    "futex",
    "wait4",
    "waitid",
    "waitpid",
    "poll",
    "ppoll",
    "select",
    "_newselect",
    "pselect6",
    "epoll_wait",
    "epoll_pwait",
    "epoll_pwait2",
    "nanosleep",
    "clock_nanosleep",
];

pub(super) fn detect(ctx: &Ctx, set: &mut MatchSet) {
    exec_failures(ctx, set);
    missing_files(ctx, set);
    permission(ctx, set);
    libraries(ctx, set);
    connections(ctx, set);
    resources(ctx, set);
}

/// Returns the group's match index, creating the match with `make` on first use.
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

// ----- RF-D001 ----------------------------------------------------------------------------

fn exec_failures(ctx: &Ctx, set: &mut MatchSet) {
    let mut groups: BTreeMap<(usize, String), usize> = BTreeMap::new();
    for op in &ctx.rt.ops {
        if op.kind != OpKind::Exec || op.outcome != Outcome::Failed {
            continue;
        }
        let Some(p) = ctx.proc_of(&op.process) else {
            continue;
        };
        let path = op.path_str().unwrap_or(UNKNOWN_PROGRAM);
        let name = file_name(path);
        if ctx.exec_after(p, name, op.event_index) {
            continue; // negative control: the search succeeded later
        }
        let Some(i) = group(&mut groups, set, (p, name.to_string()), || {
            let mut m = Match::new(RF_D001, ctx, Some(p), path.to_string());
            m.strength = Strength::Strong;
            m.outcome = Some(Outcome::Failed);
            m.detail = Detail::Exec { single_path: true };
            m
        }) else {
            continue;
        };
        let Some(m) = set.get_mut(i) else { continue };
        m.push_event(op.event_index);
        m.push_support(ctx, &op.supporting);
        m.confidence = weaker(m.confidence, ctx.op_confidence(op));
        if m.errno.as_deref() != Some("EACCES") {
            m.errno.clone_from(&op.errno);
        }
        if m.target != path {
            m.target = name.to_string();
            m.detail = Detail::Exec { single_path: false };
        }
    }
}

// ----- RF-D002 ----------------------------------------------------------------------------

fn missing_files(ctx: &Ctx, set: &mut MatchSet) {
    let mut groups: BTreeMap<(usize, String), usize> = BTreeMap::new();
    // Fallback chains: (process, file name of a failed open) → the group's path. A later
    // failed open of the same or a related file name in another location joins that group
    // (a configuration search path), so the first location stays the target.
    let mut heads: BTreeMap<(usize, String), String> = BTreeMap::new();
    for op in &ctx.rt.ops {
        let kind_ok = matches!(
            op.kind,
            OpKind::OpenRead | OpKind::OpenWriteCapable | OpKind::Probe
        );
        if !kind_ok || op.outcome != Outcome::Failed || op.is_library_probe() {
            continue;
        }
        if !op
            .errno
            .as_deref()
            .is_some_and(|e| FILE_MISSING.contains(&e))
        {
            continue;
        }
        let (Some(p), Some(path)) = (ctx.proc_of(&op.process), op.path_str()) else {
            continue;
        };
        if is_loader_internal(path) {
            continue; // negative control: the loader probes these on every start
        }
        let name = file_name(path);
        if ctx.alternative_after(p, name, op.event_index).is_some() {
            continue; // negative control: the same file name was found at another location
        }
        // A related name (app.conf for app.conf.local, app.conf.default for app.conf) found
        // later is only a possible fallback: the finding is kept and cites it.
        let fallback = ctx.related_alternative_after(p, name, op.event_index);
        let probe = op.kind == OpKind::Probe;
        let key_path = if probe || groups.contains_key(&(p, path.to_string())) {
            path.to_string()
        } else {
            chain_head(&heads, p, name).unwrap_or_else(|| path.to_string())
        };
        let Some(i) = group(&mut groups, set, (p, key_path.clone()), || {
            let mut m = Match::new(RF_D002, ctx, Some(p), key_path.clone());
            m.outcome = Some(Outcome::Failed);
            m.detail = Detail::MissingFile {
                probe_only: true,
                locations: 1,
                optional: optional_file(&key_path),
                possible_fallback: None,
            };
            m
        }) else {
            continue;
        };
        let joined = key_path != path;
        if joined {
            // Later failures of this location go straight to the chain's group.
            groups.insert((p, path.to_string()), i);
        }
        if !probe {
            heads
                .entry((p, name.to_string()))
                .or_insert_with(|| key_path.clone());
        }
        let Some(m) = set.get_mut(i) else { continue };
        m.push_event(op.event_index);
        m.push_support(ctx, &op.supporting);
        m.confidence = weaker(m.confidence, ctx.op_confidence(op));
        m.errno.clone_from(&op.errno);
        if let Detail::MissingFile {
            probe_only,
            locations,
            optional,
            possible_fallback,
        } = &mut m.detail
        {
            if !probe {
                *probe_only = false;
            }
            if joined {
                *locations = locations.saturating_add(1);
            }
            if optional_file(path).is_none() {
                *optional = None;
            }
            // Relative to the latest failure of the group.
            *possible_fallback = fallback;
        }
    }
    // Candidate tiers (see the root-cause policy): a failed open is strong; a failed probe or
    // a failure with a possible fallback is weak; a well-known optional lookup is optional.
    let indices: BTreeSet<usize> = groups.into_values().collect();
    for i in indices {
        let Some(m) = set.get_mut(i) else { continue };
        if let Detail::MissingFile {
            probe_only,
            optional,
            possible_fallback,
            ..
        } = &m.detail
        {
            m.strength = if optional.is_some() {
                Strength::Optional
            } else if *probe_only || possible_fallback.is_some() {
                Strength::Weak
            } else {
                Strength::Strong
            };
        }
    }
}

/// The group path of an earlier failed open in process `p` whose file name is `name` or a
/// related fallback name (`app.conf` / `app.conf.default`; never the extension-less stem).
fn chain_head(heads: &BTreeMap<(usize, String), String>, p: usize, name: &str) -> Option<String> {
    for n in std::iter::once(name).chain(related_names(name)) {
        if let Some(h) = heads.get(&(p, n.to_string())) {
            return Some(h.clone());
        }
    }
    if !has_extension(name) {
        return None;
    }
    let lo = (p, format!("{name}."));
    let hi = (p, format!("{name}/"));
    heads
        .range(lo..hi)
        .take(MAX_RELATED_SCAN)
        .map(|(_, h)| h.clone())
        .next()
}

// ----- RF-D003 ----------------------------------------------------------------------------

/// What a failed op was aimed at, for grouping and display.
fn target_of(ctx: &Ctx, op: &Op) -> String {
    if let Some(t) = op_target(op) {
        return t;
    }
    let ev = ctx.event(op.event_index);
    let name = ev.map_or("?", |e| e.name.as_str());
    match op.kind {
        OpKind::Signal | OpKind::Ptrace => {
            let idx = usize::from(op.kind == OpKind::Ptrace);
            match ev.and_then(|e| e.arg(idx)).and_then(Arg::as_int) {
                Some(pid) => format!("pid {pid}"),
                None => name.to_string(),
            }
        }
        OpKind::SetCredentials => format!("{name}({})", op.flags.join(", ")),
        _ => match op.fd {
            Some(fd) => format!("{name} on fd {fd}"),
            None => name.to_string(),
        },
    }
}

fn is_open_like(kind: OpKind) -> bool {
    matches!(
        kind,
        OpKind::OpenRead
            | OpKind::OpenWriteCapable
            | OpKind::CreateNew
            | OpKind::CreateOrTruncate
            | OpKind::MapLibrary
            | OpKind::Probe
    )
}

fn permission(ctx: &Ctx, set: &mut MatchSet) {
    let mut groups: BTreeMap<(usize, OpKind, String), usize> = BTreeMap::new();
    for op in &ctx.rt.ops {
        if op.outcome != Outcome::Failed || op.kind == OpKind::Exec || op.is_library_probe() {
            continue;
        }
        if !op.errno.as_deref().is_some_and(|e| DENIED.contains(&e)) {
            continue;
        }
        let Some(p) = ctx.proc_of(&op.process) else {
            continue;
        };
        if is_open_like(op.kind)
            && let Some(path) = op.path_str()
            && ctx
                .alternative_after(p, file_name(path), op.event_index)
                .is_some()
        {
            continue; // negative control: a later attempt (e.g. read-only) succeeded
        }
        let target = target_of(ctx, op);
        let probe = op.kind == OpKind::Probe;
        let action = ctx
            .event(op.event_index)
            .map_or_else(|| op.kind.as_str().to_string(), |e| e.name.clone());
        let Some(i) = group(&mut groups, set, (p, op.kind, target.clone()), || {
            let mut m = Match::new(RF_D003, ctx, Some(p), target);
            m.strength = if probe {
                Strength::Weak
            } else {
                Strength::Strong
            };
            m.outcome = Some(Outcome::Failed);
            m.detail = Detail::Permission { action, probe };
            m
        }) else {
            continue;
        };
        let Some(m) = set.get_mut(i) else { continue };
        m.push_event(op.event_index);
        m.push_support(ctx, &op.supporting);
        m.confidence = weaker(m.confidence, ctx.op_confidence(op));
        m.errno.clone_from(&op.errno);
    }
}

// ----- RF-D004 ----------------------------------------------------------------------------

fn libraries(ctx: &Ctx, set: &mut MatchSet) {
    let satisfied = ctx.rt.library_probe_fallbacks();
    let mut groups: BTreeMap<(usize, String), usize> = BTreeMap::new();
    for (oi, op) in ctx.rt.ops.iter().enumerate() {
        if !op.is_library_probe() || satisfied.contains_key(&oi) {
            continue; // satisfied loader searches are negative controls
        }
        let (Some(p), Some(path)) = (ctx.proc_of(&op.process), op.path_str()) else {
            continue;
        };
        let name = file_name(path);
        if ctx.library_loaded_after(p, name, op.event_index) {
            continue; // negative control: loaded later under this name (through a symlink too)
        }
        let Some(i) = group(&mut groups, set, (p, name.to_string()), || {
            let mut m = Match::new(RF_D004, ctx, Some(p), name.to_string());
            m.strength = Strength::Strong;
            m.outcome = Some(Outcome::Failed);
            m
        }) else {
            continue;
        };
        let Some(m) = set.get_mut(i) else { continue };
        m.push_event(op.event_index);
        m.push_support(ctx, &op.supporting);
        m.confidence = weaker(m.confidence, ctx.op_confidence(op));
        m.errno.clone_from(&op.errno);
    }
}

// ----- RF-D005 ----------------------------------------------------------------------------

fn connections(ctx: &Ctx, set: &mut MatchSet) {
    let mut groups: BTreeMap<(usize, String, bool), usize> = BTreeMap::new();
    for op in &ctx.rt.ops {
        if op.kind != OpKind::Connect || op.outcome == Outcome::Completed {
            continue;
        }
        // `EISCONN` means only that this socket is already connected (whatever address the
        // call names): never a failure. The pending connect on the same descriptor that it
        // shows established is reported completed by the runtime, so it was skipped above.
        if op.errno.as_deref() == Some("EISCONN") {
            continue;
        }
        let Some(p) = ctx.proc_of(&op.process) else {
            continue;
        };
        let key = op.endpoint.as_ref().map(|e| e.key());
        let target = key.clone().unwrap_or_else(|| match op.fd {
            Some(fd) => format!("unknown endpoint (fd {fd})"),
            None => "unknown endpoint".to_string(),
        });
        let unresolved = op.outcome != Outcome::Failed;
        if !unresolved
            && let Some(k) = &key
            && ctx.connect_after(p, k, op.event_index)
        {
            continue; // negative control: a retry to the same endpoint succeeded
        }
        // Address fallback: a later connection to another address on the same port
        // succeeded. Only when both addresses name this host is it established as a fallback
        // (IPv6 then IPv4 loopback); otherwise it is a possible fallback (several addresses
        // of one name) or an unrelated connection the trace cannot tell apart.
        let fallback = match &op.endpoint {
            Some(ep) if !unresolved => ctx.connect_same_port_after(p, ep, op.event_index),
            _ => None,
        };
        let resolved_later = !unresolved
            && ctx
                .event(op.event_index)
                .is_some_and(|e| e.outcome == Outcome::Pending);
        let Some(i) = group(&mut groups, set, (p, target.clone(), unresolved), || {
            let mut m = Match::new(RF_D005, ctx, Some(p), target.clone());
            m.outcome = Some(if unresolved {
                Outcome::Unknown
            } else {
                Outcome::Failed
            });
            if unresolved {
                m.confidence = Confidence::Unknown;
            }
            m.detail = Detail::Connection {
                unresolved,
                resolved_later,
                optional: key.as_deref().and_then(optional_endpoint),
                fallback: None,
            };
            m
        }) else {
            continue;
        };
        let Some(m) = set.get_mut(i) else { continue };
        m.push_event(op.event_index);
        m.push_support(ctx, &op.supporting);
        if unresolved {
            m.errno = None;
        } else {
            m.errno.clone_from(&op.errno);
            let c = if resolved_later {
                Confidence::Derived
            } else {
                ctx.op_confidence(op)
            };
            m.confidence = weaker(m.confidence, c);
        }
        if let Detail::Connection { fallback: f, .. } = &mut m.detail {
            // Relative to the latest failure of the group.
            *f = fallback;
        }
    }
    // Candidate tiers: an unresolved attempt or a failure with an address fallback on the
    // same host is no candidate; a well-known optional local service is optional; a failure
    // with a possible fallback (another host on the same port) is weak; other failures are
    // strong.
    let indices: BTreeSet<usize> = groups.into_values().collect();
    for i in indices {
        let Some(m) = set.get_mut(i) else { continue };
        if let Detail::Connection {
            unresolved,
            optional,
            fallback,
            ..
        } = &m.detail
        {
            let same_host = fallback.as_ref().is_some_and(|f| f.same_host);
            m.strength = if *unresolved || same_host {
                Strength::None
            } else if optional.is_some() {
                Strength::Optional
            } else if fallback.is_some() {
                Strength::Weak
            } else {
                Strength::Strong
            };
            if same_host {
                // "The program fell back" is derived from comparing the two addresses.
                m.confidence = weaker(m.confidence, Confidence::Derived);
            }
        }
    }
}

// ----- RF-D008 ----------------------------------------------------------------------------

fn resources(ctx: &Ctx, set: &mut MatchSet) {
    let mut groups: BTreeMap<(usize, String, String), usize> = BTreeMap::new();
    for (i, ev) in ctx.doc.events.iter().enumerate() {
        if ev.outcome != Outcome::Failed {
            continue;
        }
        let Some(errno) = ev.errno() else { continue };
        let exhausted = RESOURCE.contains(&errno)
            || (errno == "EAGAIN" && SPAWN_CALLS.contains(&ev.name.as_str()));
        if !exhausted {
            continue;
        }
        let Some(p) = ctx.proc_of(&ev.process) else {
            continue;
        };
        let op = ctx.op_at(i);
        let target = op.and_then(op_target).unwrap_or_else(|| ev.name.clone());
        let Some(mi) = group(
            &mut groups,
            set,
            (p, ev.name.clone(), errno.to_string()),
            || {
                let mut m = Match::new(RF_D008, ctx, Some(p), target);
                m.strength = Strength::Strong;
                m.severity = Severity::High;
                m.outcome = Some(Outcome::Failed);
                m.errno = Some(errno.to_string());
                m
            },
        ) else {
            continue;
        };
        let Some(m) = set.get_mut(mi) else { continue };
        m.push_event(i);
        if let Some(op) = op {
            m.push_support(ctx, &op.supporting);
            m.confidence = weaker(m.confidence, ctx.op_confidence(op));
        } else {
            m.confidence = weaker(m.confidence, ev.confidence);
        }
    }
}

// ----- root-cause policy ------------------------------------------------------------------

fn candidate_group(rule: &str) -> u8 {
    rules::spec(rule).map_or(u8::MAX, |s| s.category.rank_group())
}

/// Assigns root-cause links: for every process that terminated abnormally, the primary
/// candidate among its unresolved failures is chosen from the highest tier present (strong,
/// else weak, else optional) by category group, then the latest failure before the
/// termination. No candidate is linked when another process is recorded as sending the
/// signal that ended the process (RF-D006 then names the sender). Returns, per process,
/// whether its termination is now grouped under a finding (so RF-D006 does not report it
/// again).
pub(super) fn assign_roots(ctx: &Ctx, set: &mut MatchSet) -> Vec<bool> {
    let mut absorbed = vec![false; ctx.doc.processes.len()];
    let mut by_proc: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (i, m) in set.matches.iter().enumerate() {
        if m.strength != Strength::None
            && let Some(p) = m.process
        {
            by_proc.entry(p).or_default().push(i);
        }
    }
    for (p, cands) in by_proc {
        let Some(term) = ctx.term(p) else { continue };
        if !term.abnormal || ctx.sender(p).is_some() {
            continue;
        }
        let info = |i: usize| -> Option<(Strength, usize, usize, &'static str)> {
            let m = set.matches.get(i)?;
            Some((m.strength, m.events.last()?, m.anchor?, m.rule))
        };
        let before: Vec<usize> = cands
            .into_iter()
            .filter(|&i| info(i).is_some_and(|(_, last, _, _)| last < term.event))
            .collect();
        let Some(tier) = before.iter().filter_map(|&i| info(i).map(|x| x.0)).max() else {
            continue;
        };
        let pool: Vec<usize> = before
            .iter()
            .copied()
            .filter(|&i| info(i).is_some_and(|(s, ..)| s == tier))
            .collect();
        let Some(primary) = pool.iter().copied().min_by_key(|&i| {
            info(i).map_or(
                (u8::MAX, Reverse(0), usize::MAX),
                |(_, last, anchor, rule)| (candidate_group(rule), Reverse(last), anchor),
            )
        }) else {
            continue;
        };
        let Some((_, primary_last, primary_anchor, _)) = info(primary) else {
            continue;
        };
        // A later exec replaced the program that failed: stderr writes of the new image are
        // no evidence about the failure of the old one.
        let exec_after = ctx.exec_between(p, primary_last, term.event);
        let writes = ctx.stderr_writes(p, primary_last, exec_after.unwrap_or(term.event));
        let uncovered = uncovered(ctx, p, primary_last, term.event);
        let fault = ctx.fault(p).is_some();
        let unattributed = ctx.unattributed_signal(p);
        let kernel_sent = ctx.kernel_signal(p).is_some();
        let children = ctx.failed_children(p, primary_last, term.event);
        let dotdot = set
            .matches
            .get(primary)
            .and_then(|m| dotdot_path(ctx, m))
            .map(str::to_string);
        let confidence = if tier == Strength::Strong
            && pool.len() == 1
            && !writes.is_empty()
            && uncovered.total() == 0
            && !fault
            && !unattributed
            && !kernel_sent
            && exec_after.is_none()
            && children.is_empty()
            && dotdot.is_none()
        {
            Confidence::Correlated
        } else {
            Confidence::Hypothesis
        };
        let others_idx: Vec<usize> = before.iter().copied().filter(|&i| i != primary).collect();
        let others: Vec<(&'static str, usize)> = others_idx
            .iter()
            .filter_map(|&i| info(i).map(|(_, _, anchor, rule)| (rule, anchor)))
            .take(MAX_OTHER_CANDIDATES)
            .collect();
        for &o in &others_idx {
            if let Some(m) = set.get_mut(o) {
                m.shadowed_by = Some(primary_anchor);
            }
        }
        if let Some(m) = set.get_mut(primary) {
            m.root = Some(RootLink {
                term_event: term.event,
                writes,
                confidence,
                others,
                others_total: others_idx.len(),
                rivals: pool.len().saturating_sub(1),
                uncovered,
                fault,
                unattributed,
                kernel_sent,
                exec_after,
                children,
                dotdot,
                tier,
            });
        }
        if let Some(flag) = absorbed.get_mut(p) {
            *flag = true;
        }
    }
    absorbed
}

/// Failed calls of process `p` strictly between event indices `after` and `before` that no
/// failure rule covers and that are not routine (see [`benign_failure`]). Covered: exec
/// failures (RF-D001), missing files and probes (RF-D002), denials (RF-D003), loader probes
/// (RF-D004), connects (RF-D005) and resource errors (RF-D008), including those a rule's
/// negative control dismissed.
fn uncovered(ctx: &Ctx, p: usize, after: usize, before: usize) -> Refs {
    let mut refs = Refs::new(ctx.refs_cap);
    for i in ctx.failed_between(p, after, before) {
        let Some(ev) = ctx.event(i) else { continue };
        let Some(errno) = ev.errno() else { continue };
        if benign_failure(&ev.name, errno) || RESOURCE.contains(&errno) {
            continue;
        }
        let covered = ctx.op_at(i).is_some_and(|op| match op.kind {
            OpKind::Exec | OpKind::Connect => true,
            _ if op.is_library_probe() || DENIED.contains(&errno) => true,
            OpKind::OpenRead | OpKind::OpenWriteCapable | OpKind::Probe => {
                FILE_MISSING.contains(&errno)
            }
            _ => false,
        });
        if !covered {
            refs.push(i);
        }
    }
    refs
}

/// Routine failures that do not compete with a root-cause candidate: retries,
/// interruptions, in-progress results and missing kernel features ([`BENIGN_ERRNOS`],
/// `ERESTART*`); terminal and descriptor queries (`ioctl`); waits and sleeps
/// ([`WAIT_CALLS`]); and well-known probing idioms (lseek on a pipe, readlink of a
/// non-link, mkdir of an existing directory, removing a missing file, closing a closed
/// descriptor, absent extended attributes, unsupported process-control options).
fn benign_failure(name: &str, errno: &str) -> bool {
    if BENIGN_ERRNOS.contains(&errno) || errno.starts_with("ERESTART") {
        return true;
    }
    if name == "ioctl" || WAIT_CALLS.contains(&name) {
        return true;
    }
    match errno {
        "ESPIPE" => matches!(name, "lseek" | "_llseek"),
        "EINVAL" => matches!(
            name,
            "readlink"
                | "readlinkat"
                | "prctl"
                | "arch_prctl"
                | "set_robust_list"
                | "rseq"
                | "prlimit64"
                | "madvise"
        ),
        "EEXIST" => matches!(name, "mkdir" | "mkdirat"),
        "ENOENT" => matches!(name, "unlink" | "unlinkat" | "rmdir"),
        "EBADF" => name == "close",
        "ENODATA" | "EOPNOTSUPP" | "ENOTSUP" => name.contains("xattr"),
        _ => false,
    }
}

/// Final severities of the failure rules (see the rule catalog for the policy).
pub(super) fn finalize(ctx: &Ctx, set: &mut MatchSet) {
    for m in &mut set.matches {
        if let Some(root) = &m.root {
            // A well-known optional lookup stays low even when it is the only candidate.
            m.severity = if root.tier == Strength::Optional {
                Severity::Low
            } else {
                Severity::High
            };
            continue;
        }
        let term = m.process.and_then(|p| ctx.term(p));
        let abnormal = term.is_some_and(|t| t.abnormal);
        let abnormal_or_unseen = term.is_none_or(|t| t.abnormal);
        m.severity = match (&m.detail, m.rule) {
            (_, RF_D001) => Severity::Medium,
            (
                Detail::MissingFile {
                    probe_only,
                    optional,
                    possible_fallback,
                    ..
                },
                _,
            ) if *probe_only || optional.is_some() || possible_fallback.is_some() => Severity::Info,
            (Detail::MissingFile { .. }, _) if abnormal => Severity::Medium,
            (Detail::MissingFile { .. }, _) => Severity::Low,
            (Detail::Permission { probe: true, .. }, _) => Severity::Low,
            (Detail::Permission { .. }, _) => Severity::Medium,
            (_, RF_D004) => Severity::Low,
            (
                Detail::Connection {
                    optional, fallback, ..
                },
                _,
            ) if optional.is_some() || fallback.is_some() => Severity::Info,
            (
                Detail::Connection {
                    unresolved: true, ..
                },
                _,
            ) => Severity::Low,
            (Detail::Connection { .. }, _) if abnormal_or_unseen => Severity::Medium,
            (Detail::Connection { .. }, _) => Severity::Low,
            (_, RF_D008) => Severity::High,
            _ => m.severity,
        };
    }
}

// ----- rendering --------------------------------------------------------------------------

pub(super) fn draft(ctx: &Ctx, m: &Match) -> Draft {
    let mut d = match m.rule {
        RF_D001 => draft_exec(ctx, m),
        RF_D002 => draft_missing(ctx, m),
        RF_D003 => draft_permission(ctx, m),
        RF_D004 => draft_library(ctx, m),
        RF_D005 => draft_connection(ctx, m),
        _ => draft_resource(ctx, m),
    };
    d.assumptions
        .push("Events of one process appear in program order.".to_string());
    if m.root.is_some() {
        root_parts(ctx, m, &mut d);
    } else {
        not_root_note(ctx, m, &mut d);
    }
    d
}

/// The raw path argument of a cited failure on the target path in which a `..` was resolved
/// lexically (the runtime's `derived` path with a recorded literal): the kernel resolves each
/// component in turn, so the missing or denied name may be a directory on that path, or a
/// symbolic link on it may lead elsewhere.
fn dotdot_path<'a>(ctx: &Ctx<'a>, m: &Match) -> Option<&'a str> {
    m.events
        .list()
        .iter()
        .filter_map(|&i| ctx.op_at(i))
        .flat_map(|op| [&op.path, &op.path2])
        .flatten()
        .find(|p| p.path == m.target && p.relation != Relation::Direct && p.literal.is_some())
        .and_then(|p| p.literal.as_deref())
}

/// The target for titles and subjects: with how the path was recorded when the runtime
/// derived it from another text (`/etc/app.conf (recorded as /etc/app/../app.conf)`).
fn shown_target(ctx: &Ctx, m: &Match) -> String {
    match target_literal(ctx, m) {
        Some(note) => format!("{} ({note})", m.target),
        None => m.target.clone(),
    }
}

fn subject_for(ctx: &Ctx, m: &Match) -> String {
    let target = shown_target(ctx, m);
    match m.rule {
        RF_D001 if m.target == UNKNOWN_PROGRAM => {
            "The failed execution of a program whose image is unknown".to_string()
        }
        RF_D001 => format!("The failed execution of {target}"),
        RF_D002 => format!("The missing file {target}"),
        RF_D003 => format!("The denied operation on {target}"),
        RF_D004 => format!("The missing shared library {target}"),
        RF_D005 => format!("The failed connection to {}", m.target),
        _ => format!(
            "The resource exhaustion ({})",
            m.errno.as_deref().unwrap_or("?")
        ),
    }
}

/// Root-cause statement, symptoms and alternatives of a primary candidate.
fn root_parts(ctx: &Ctx, m: &Match, d: &mut Draft) {
    let (Some(link), Some(p)) = (&m.root, m.process) else {
        return;
    };
    let Some(term) = ctx.term(p) else { return };
    let pid = ctx.proc_id(p);
    let term_text = term_phrase(term);
    let possible_fallback = match m.detail {
        Detail::MissingFile {
            possible_fallback, ..
        } => possible_fallback,
        _ => None,
    };
    let connection_fallback = match &m.detail {
        Detail::Connection {
            fallback: Some(f), ..
        } => Some(f.event),
        _ => None,
    };
    let signal = term.signal.as_deref().unwrap_or("?");
    let reason = if link.confidence == Confidence::Correlated {
        "It is the only unresolved failure of its kind before the termination, no later successful alternative was observed, no failed call that no rule explains, exec of another program or abnormal termination of a child came between it and the termination, and the process wrote to standard error after it. The trace does not record causality, so the link is correlated, not verified.".to_string()
    } else {
        let mut why = Vec::new();
        if let Some(e) = link.exec_after {
            why.push(format!(
                "the process replaced its program after the failure ({}), so the termination belongs to the program that replaced the one that failed",
                op_phrase(ctx, e)
            ));
        }
        if let Some(lit) = &link.dotdot {
            why.push(format!(
                "the path was recorded as {lit}, whose `..` was resolved lexically; the kernel resolves each component in turn (following symbolic links), so the missing or denied name may be a directory on the recorded path rather than {}",
                m.target
            ));
        }
        match (&m.detail, link.tier) {
            (
                Detail::MissingFile {
                    optional: Some(r), ..
                },
                _,
            )
            | (
                Detail::Connection {
                    optional: Some(r), ..
                },
                _,
            ) => {
                why.push(format!("{} is {r}", m.target));
            }
            (_, Strength::Weak) => {
                if let Some(f) = possible_fallback {
                    why.push(format!(
                        "a related file name was accessed successfully afterwards ({}), which may be a fallback",
                        eid(ctx, f)
                    ));
                }
                if let Some(f) = connection_fallback {
                    why.push(format!(
                        "a later connection to another address on the same port succeeded ({}), which may be a fallback",
                        eid(ctx, f)
                    ));
                }
                if matches!(
                    m.detail,
                    Detail::MissingFile {
                        probe_only: true,
                        ..
                    } | Detail::Permission { probe: true, .. }
                ) {
                    why.push(
                        "the failure is a probe (stat/access) rather than a use of the file"
                            .to_string(),
                    );
                }
            }
            _ => {}
        }
        if link.rivals > 0 {
            why.push(format!(
                "{} other unresolved failure(s) preceded the same termination",
                link.rivals
            ));
        }
        if link.writes.is_empty() {
            why.push(if link.exec_after.is_some() {
                "no write to standard error followed the failure before that exec".to_string()
            } else {
                "no write to standard error followed the failure".to_string()
            });
        }
        if !link.children.is_empty() {
            let ended: Vec<String> = link
                .children
                .iter()
                .take(MAX_OTHER_CANDIDATES)
                .filter_map(|&(c, t, _)| {
                    let term = ctx.term(c)?;
                    Some(format!(
                        "{} {} ({})",
                        ctx.proc_id(c),
                        term_phrase(term),
                        eid(ctx, t)
                    ))
                })
                .collect();
            let more = link.children.len().saturating_sub(ended.len());
            let more = if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            };
            why.push(format!(
                "{} child process(es) terminated abnormally between the failure and the termination ({}{more})",
                link.children.len(),
                ended.join(", ")
            ));
        }
        if link.uncovered.total() > 0 {
            why.push(format!(
                "{} later failed call(s) that no rule explains came between the failure and the termination ({})",
                link.uncovered.total(),
                list_events(ctx, &link.uncovered)
            ));
        }
        if link.fault {
            why.push(format!(
                "the process {term_text}, a signal the kernel raises for a fault in the program itself ({})",
                fault_kind(signal)
            ));
        }
        if link.kernel_sent
            && let Some(k) = ctx.kernel_signal(p)
        {
            why.push(format!(
                "the process {term_text}, which the kernel sent (si_code {}) {}, not a process the trace records",
                k.code,
                kernel_reason(signal, &k.code)
            ));
        }
        if link.unattributed {
            why.push(format!(
                "the process {term_text} and the trace does not show who sent the signal"
            ));
        }
        if why.is_empty() {
            why.push("the failure is not a strong candidate".to_string());
        }
        let lead = if possible_fallback.is_some() || connection_fallback.is_some() {
            ""
        } else {
            "No later successful alternative was observed. "
        };
        format!(
            "{lead}This is a hypothesis that needs an independent check: {}.",
            why.join("; ")
        )
    };
    let likely = if link.confidence == Confidence::Correlated {
        "the likely"
    } else {
        "a possible"
    };
    d.root_cause = Some(RootCause {
        statement: format!(
            "{} is {likely} cause of the abnormal termination of {pid}, which {term_text} ({}). {reason}",
            subject_for(ctx, m),
            eid(ctx, link.term_event)
        ),
        confidence: link.confidence,
    });
    if !link.writes.is_empty() {
        d.symptoms.push((
            format!(
                "{pid} wrote to standard error (fd 2) {} after the failure and before terminating; the message text is not recorded (payloads are redacted).",
                times(link.writes.total())
            ),
            link.writes.clone(),
        ));
    }
    d.symptoms.push((
        format!("{pid} {term_text}.{}", term_convention(term)),
        Refs::from_slice(ctx.refs_cap, &[link.term_event]),
    ));
    d.key_events.push(link.term_event);
    for &(rule, anchor) in &link.others {
        d.alternatives.push(format!(
            "Another unresolved failure preceded the same termination ({rule}): {}.",
            op_phrase(ctx, anchor)
        ));
    }
    if link.others_total > link.others.len() {
        d.alternatives.push(format!(
            "{} further unresolved failure(s) preceded the same termination.",
            link.others_total.saturating_sub(link.others.len())
        ));
    }
    let listed: Vec<usize> = link
        .uncovered
        .list()
        .iter()
        .copied()
        .take(MAX_OTHER_CANDIDATES)
        .collect();
    for &i in &listed {
        d.alternatives.push(format!(
            "A later failed call that no rule covers came between this failure and the termination: {}.",
            op_phrase(ctx, i)
        ));
        d.cited.push(i);
    }
    let unlisted = link
        .uncovered
        .total()
        .saturating_sub(u64::try_from(listed.len()).unwrap_or(u64::MAX));
    if unlisted > 0 {
        d.alternatives.push(format!(
            "{unlisted} further failed call(s) that no rule covers came between this failure and the termination."
        ));
    }
    if link.fault
        && let Some(fault) = ctx.fault(p)
    {
        let code = fault
            .code
            .as_deref()
            .map_or_else(String::new, |c| format!(" (si_code {c})"));
        d.alternatives.push(format!(
            "The process {term_text}{code}: the kernel raised the signal for a fault ({}), which may be unrelated to this failure.",
            fault_kind(signal)
        ));
        if let Some(e) = fault.event {
            d.cited.push(e);
        }
    }
    if link.kernel_sent
        && let Some(k) = ctx.kernel_signal(p)
    {
        d.alternatives.push(format!(
            "The process {term_text} (si_code {}): the kernel sent the signal {}, so the termination may be unrelated to this failure.",
            k.code,
            kernel_reason(signal, &k.code)
        ));
        d.cited.push(k.event);
    }
    if let Some(e) = link.exec_after {
        d.alternatives.push(format!(
            "The program that replaced the failing one failed for its own reasons: {} came between this failure and the termination.",
            op_phrase(ctx, e)
        ));
        d.cited.push(e);
    }
    for &(c, t, seen) in link.children.iter().take(MAX_OTHER_CANDIDATES) {
        let Some(cterm) = ctx.term(c) else { continue };
        let notified = seen.map_or_else(String::new, |i| {
            let name = ctx.event(i).map_or("?", |e| e.name.as_str());
            format!(", and {pid} was notified of it ({name}, {})", eid(ctx, i))
        });
        d.alternatives.push(format!(
            "Child {} {} ({}){notified}; its failure may have caused this termination instead (see the findings for {}).",
            proc_desc(ctx, c, None),
            term_phrase(cterm),
            eid(ctx, t),
            ctx.proc_id(c)
        ));
        d.cited.push(t);
        d.cited.extend(seen);
        d.involved.push(c);
    }
    if let Some(lit) = &link.dotdot {
        d.alternatives.push(format!(
            "A directory on the recorded path {lit} is missing or not accessible (or a symbolic link on it leads elsewhere), not {} itself.",
            m.target
        ));
    }
    if link.unattributed {
        d.alternatives.push(format!(
            "The process {term_text}: a process outside the capture (a supervisor, a timeout, the out-of-memory killer) may have ended it regardless of this failure."
        ));
    }
    if let Some(f) = possible_fallback {
        d.alternatives.push(format!(
            "The program fell back to a related file and continued: {}.",
            op_phrase(ctx, f)
        ));
        d.cited.push(f);
    }
    if let Some(f) = connection_fallback {
        d.alternatives.push(format!(
            "The program fell back to another address on the same port and continued: {}.",
            op_phrase(ctx, f)
        ));
        d.cited.push(f);
    }
    d.alternatives.push(
        "The termination has a cause that leaves no system-call evidence (argument validation, internal logic, data from another source)."
            .to_string(),
    );
    d.assumptions.push(if link.children.is_empty() {
        "No other process changed the outcome between the failure and the termination (no signal sent to this process by another process, and no abnormal termination of one of its children, was recorded in between)."
            .to_string()
    } else {
        "The abnormal termination of the child process(es) listed under alternatives did not cause this termination."
            .to_string()
    });
    d.missing_context.push(
        "The program's error message is not recorded (write payloads are redacted).".to_string(),
    );
}

/// Explains why a failure is not stated as a root cause.
fn not_root_note(ctx: &Ctx, m: &Match, d: &mut Draft) {
    let Some(p) = m.process else { return };
    match ctx.term(p) {
        Some(t) if !t.abnormal => d.missing_context.push(format!(
            "{} later {} ({}); the failure did not prevent normal termination, so it is not treated as a root cause.",
            ctx.proc_id(p),
            term_phrase(t),
            eid(ctx, t.event)
        )),
        Some(t) => match (ctx.sender(p), m.shadowed_by) {
            (Some(sender), _) => {
                d.missing_context.push(format!(
                    "{} later {} ({}); {}, so this failure is not treated as the root cause of that termination.",
                    ctx.proc_id(p),
                    term_phrase(t),
                    eid(ctx, t.event),
                    sender_phrase(ctx, sender)
                ));
                d.cited.push(sender.event);
            }
            (None, Some(primary)) => d.missing_context.push(format!(
                "{} later {} ({}); another failure ({}) was selected as the primary root-cause candidate for that termination.",
                ctx.proc_id(p),
                term_phrase(t),
                eid(ctx, t.event),
                eid(ctx, primary)
            )),
            (None, None) => d.missing_context.push(format!(
                "{} later {} ({}), but this observation is not a root-cause candidate for it.",
                ctx.proc_id(p),
                term_phrase(t),
                eid(ctx, t.event)
            )),
        },
        None => d.missing_context.push(format!(
            "The termination of {} was not observed, so no root cause is stated.",
            ctx.proc_id(p)
        )),
    }
}

fn anchor_phrase(ctx: &Ctx, m: &Match) -> String {
    m.anchor.map_or_else(String::new, |a| op_phrase(ctx, a))
}

fn more_attempts(ctx: &Ctx, m: &Match) -> String {
    if m.events.total() > 1 {
        format!(
            " All {} attempts: {}.",
            m.events.total(),
            list_ops(ctx, &m.events)
        )
    } else {
        String::new()
    }
}

/// The process at the anchor event, with the image it was running then.
fn pdesc(ctx: &Ctx, m: &Match) -> String {
    m.process.map_or_else(
        || "An unknown process".to_string(),
        |p| proc_desc(ctx, p, m.anchor),
    )
}

fn unknown_base_note(ctx: &Ctx, m: &Match, d: &mut Draft) {
    let unknown = m.events.list().iter().any(|&i| {
        ctx.op_at(i)
            .and_then(|o| o.path.as_ref())
            .is_some_and(|p| p.relation == runfoil_core::Relation::Unknown)
    });
    if unknown {
        d.missing_context.push(
            "The path is relative to a working directory the trace does not establish, so the absolute location is unknown."
                .to_string(),
        );
    }
}

fn draft_exec(ctx: &Ctx, m: &Match) -> Draft {
    if m.target == UNKNOWN_PROGRAM {
        return draft_exec_unknown(ctx, m);
    }
    let single = matches!(m.detail, Detail::Exec { single_path: true });
    let statement = if single && m.events.total() == 1 {
        format!(
            "{}: {}. No later exec of a program with this file name succeeded in this process.",
            pdesc(ctx, m),
            anchor_phrase(ctx, m)
        )
    } else {
        format!(
            "{}: every exec attempt for '{}' failed ({} attempts: {}). No later exec of a program with this file name succeeded in this process.",
            pdesc(ctx, m),
            m.target,
            m.events.total(),
            list_ops(ctx, &m.events)
        )
    };
    let mut d = Draft {
        title: format!("Program could not be executed: {}", shown_target(ctx, m)),
        statement,
        ..Draft::default()
    };
    d.missing_context
        .push("The PATH and environment of the process are not recorded (environment values are redacted).".to_string());
    unknown_base_note(ctx, m, &mut d);
    d.next_steps.push(format!(
        "Check whether '{}' is installed and executable for the traced user (`command -v`, `ls -l`).",
        m.target
    ));
    d
}

/// RF-D001 for failed execs whose program image the runtime could not establish (no path,
/// or `execveat` on a descriptor the trace does not resolve).
fn draft_exec_unknown(ctx: &Ctx, m: &Match) -> Draft {
    let attempts = if m.events.total() == 1 {
        anchor_phrase(ctx, m)
    } else {
        format!(
            "{} attempts: {}",
            m.events.total(),
            list_ops(ctx, &m.events)
        )
    };
    let mut d = Draft {
        title: "Program could not be executed: unknown image".to_string(),
        statement: format!(
            "{}: {attempts}. The program image is not established (no path, or a descriptor the trace does not resolve), so whether a later exec ran the same program is not known.",
            pdesc(ctx, m)
        ),
        ..Draft::default()
    };
    d.missing_context.push(
        "Which program the process tried to execute is not recorded: the descriptor's file was opened before the capture or is otherwise unresolved."
            .to_string(),
    );
    d.next_steps.push(
        "Find which file the process passed to execveat (the open that created the descriptor, or its parent's), then check that it exists and is executable for the traced user."
            .to_string(),
    );
    d
}

fn draft_missing(ctx: &Ctx, m: &Match) -> Draft {
    let (probe_only, locations, optional, possible_fallback) = match m.detail {
        Detail::MissingFile {
            probe_only,
            locations,
            optional,
            possible_fallback,
        } => (probe_only, locations, optional, possible_fallback),
        _ => (false, 1, None, None),
    };
    let config = is_config_like(&m.target);
    let shown = shown_target(ctx, m);
    let title = if optional.is_some() {
        format!("Optional runtime file not found: {shown}")
    } else if probe_only {
        format!("File probe failed: {shown}")
    } else if config {
        format!("Missing configuration file: {shown}")
    } else {
        format!("Missing file: {shown}")
    };
    let fallbacks = if locations > 1 {
        format!(
            " {} other location(s) with the same or a related file name were tried and also failed.",
            locations.saturating_sub(1)
        )
    } else {
        String::new()
    };
    let after = match possible_fallback {
        Some(f) => format!(
            " Afterwards a related file name was accessed successfully, which may be a fallback: {}.",
            op_phrase(ctx, f)
        ),
        None => " No later successful open, exec or probe of the same or a related file name (such as a .default or .local variant) was observed in this process.".to_string(),
    };
    let statement = format!(
        "{}: {}.{}{}{after}",
        pdesc(ctx, m),
        anchor_phrase(ctx, m),
        fallbacks,
        more_attempts(ctx, m)
    );
    let mut d = Draft {
        title,
        statement,
        ..Draft::default()
    };
    if let Some(reason) = optional {
        d.why = Some(format!(
            "{} is {reason}. Programs look it up on most hosts where it does not exist, so its absence alone rarely explains a failure.",
            m.target
        ));
    } else if let Some(f) = possible_fallback {
        if m.root.is_none() {
            d.why = Some(
                "The program may have used the related file instead; the failure matters only if this exact file is required."
                    .to_string(),
            );
            d.alternatives.push(format!(
                "The program fell back to a related file and continued: {}.",
                op_phrase(ctx, f)
            ));
        }
        d.cited.push(f);
    } else if probe_only && m.root.is_none() {
        d.why = Some(
            "Programs often probe optional files with stat/access; the failure matters only if the file is required."
                .to_string(),
        );
    }
    d.missing_context
        .push("Whether the file is required is not recorded in the trace.".to_string());
    unknown_base_note(ctx, m, &mut d);
    if let Some(lit) = dotdot_path(ctx, m) {
        d.missing_context.push(format!(
            "Which component of the recorded path {lit} is missing is not recorded: its `..` was resolved lexically, and the kernel resolves each component in turn."
        ));
    }
    if optional.is_some() {
        d.next_steps.push(format!(
            "Treat {shown} as optional unless the program misbehaves without it; install the package that provides it only if it should be present."
        ));
    } else if let Some(lit) = dotdot_path(ctx, m) {
        d.next_steps.push(format!(
            "Check which component of the recorded path {lit} is missing (`namei -l`), then whether it should exist on this host and which package or deployment step provides it."
        ));
    } else {
        d.next_steps.push(format!(
            "Check whether {shown} should exist on this host and which package or deployment step provides it."
        ));
    }
    d
}

fn draft_permission(ctx: &Ctx, m: &Match) -> Draft {
    let action = match &m.detail {
        Detail::Permission { action, .. } => action.clone(),
        _ => "operation".to_string(),
    };
    let statement = format!(
        "{}: {} (permission denied).{}",
        pdesc(ctx, m),
        anchor_phrase(ctx, m),
        more_attempts(ctx, m)
    );
    let shown = shown_target(ctx, m);
    let mut d = Draft {
        title: format!("Permission denied: {action} {shown}"),
        statement,
        ..Draft::default()
    };
    d.missing_context.push(
        "File modes, ownership, capabilities and LSM decisions are not recorded in the trace."
            .to_string(),
    );
    unknown_base_note(ctx, m, &mut d);
    let along = dotdot_path(ctx, m).unwrap_or(&m.target);
    d.next_steps.push(format!(
        "Inspect the permissions along {along} (`namei -l`) and the credentials the process ran with."
    ));
    d
}

fn draft_library(ctx: &Ctx, m: &Match) -> Draft {
    let statement = format!(
        "{}: the search for shared library {} failed at every location tried ({} attempt(s): {}). No later successful load of {} followed in this process.",
        pdesc(ctx, m),
        m.target,
        m.events.total(),
        list_ops(ctx, &m.events),
        m.target
    );
    let mut d = Draft {
        title: format!("Shared library not found: {}", m.target),
        statement,
        ..Draft::default()
    };
    if m.root.is_none() {
        d.why = Some(
            "A library that is never found breaks the program only if it is required; optional plugins are often probed and skipped."
                .to_string(),
        );
    }
    d.missing_context.push(
        "Whether the library is required (linked) or optional (dlopen) is not recorded in the trace."
            .to_string(),
    );
    d.next_steps.push(format!(
        "Find the package that provides {} and check the program's loader search path (`ldd <program>`, LD_LIBRARY_PATH, /etc/ld.so.conf.d).",
        m.target
    ));
    d
}

fn draft_connection(ctx: &Ctx, m: &Match) -> Draft {
    let (unresolved, resolved_later, optional, fallback) = match &m.detail {
        Detail::Connection {
            unresolved,
            resolved_later,
            optional,
            fallback,
        } => (*unresolved, *resolved_later, *optional, fallback.clone()),
        _ => (false, false, None, None),
    };
    let mut d = Draft::default();
    if unresolved {
        d.title = format!("Connection outcome unknown: {}", m.target);
        d.statement = format!(
            "{}: {}.{} No later getsockopt(SO_ERROR) on the same descriptor established whether the connection succeeded or failed, and no later connect on it returned EISCONN (which would show it established); the outcome is unknown.",
            pdesc(ctx, m),
            anchor_phrase(ctx, m),
            more_attempts(ctx, m)
        );
        d.why = Some(
            "An unresolved connection attempt may have succeeded or failed; neither can be assumed when explaining later behavior."
                .to_string(),
        );
        d.missing_context.push(
            "Readiness notifications (poll/select/epoll) and later data transfer alone are not treated as proof of the connection result; they count only together with a later getsockopt(SO_ERROR) reporting 0."
                .to_string(),
        );
    } else {
        d.title = match (&fallback, optional) {
            (Some(_), _) => format!("Connection failed, another address answered: {}", m.target),
            (None, Some(_)) => format!("Optional local service not reachable: {}", m.target),
            (None, None) => format!("Connection failed: {}", m.target),
        };
        let resolved = if resolved_later {
            " The connect returned an in-progress status and a later getsockopt(SO_ERROR) on the same descriptor reported the error (derived)."
        } else {
            ""
        };
        let after = match &fallback {
            Some(f) if f.same_host => format!(
                " A later connection to another address of this host on the same port succeeded ({}): {}. The program fell back to that address (derived: both addresses name this host).",
                f.key,
                op_phrase(ctx, f.event)
            ),
            Some(f) => format!(
                " A later connection to another address on the same port succeeded ({}): {}. This may be a fallback to another address of the same service (several addresses of one name) or an unrelated connection; the trace does not show which name either address belongs to.",
                f.key,
                op_phrase(ctx, f.event)
            ),
            None => " No later successful connect to the same endpoint, or to another address on the same port, was observed in this process.".to_string(),
        };
        d.statement = format!(
            "{}: {}.{resolved}{}{after}",
            pdesc(ctx, m),
            anchor_phrase(ctx, m),
            more_attempts(ctx, m)
        );
        if let Some(f) = &fallback {
            d.why = Some(if f.same_host {
                "Clients try the addresses of a name in turn; a refused first address is harmless when a later one answers."
                    .to_string()
            } else {
                "Clients try the addresses of a name in turn, and a refused first address is harmless when a later one answers; the later connection may also be unrelated, so the failure matters if this endpoint was required."
                    .to_string()
            });
            if !f.same_host {
                d.missing_context.push(
                    "Which host name each address was resolved from is not recorded in the trace."
                        .to_string(),
                );
            }
            d.cited.push(f.event);
        } else if let Some(reason) = optional {
            d.why = Some(format!(
                "{} is {reason}. Its absence alone rarely explains a failure.",
                m.target
            ));
        }
        d.missing_context.push(
            "Whether the remote service was running, filtered or unreachable is not recorded in the trace."
                .to_string(),
        );
    }
    match (&fallback, optional) {
        (Some(f), _) if f.same_host => d.next_steps.push(format!(
            "No action is needed for {} unless the program should use it; the connection to {} succeeded.",
            m.target, f.key
        )),
        (Some(f), _) => d.next_steps.push(format!(
            "Check whether {} and {} are addresses of the same service (the name the program resolved); if they are not, check that something is listening at {} (`ss -ltnp`) and reachable from the traced host.",
            m.target, f.key, m.target
        )),
        (None, Some(_)) => d.next_steps.push(format!(
            "Start the service behind {} only if this host is meant to run it; clients work without it.",
            m.target
        )),
        (None, None) => d.next_steps.push(format!(
            "Check that something is listening at {} (`ss -ltnp`, `ss -lxp`) and reachable from the traced host.",
            m.target
        )),
    }
    d
}

fn draft_resource(ctx: &Ctx, m: &Match) -> Draft {
    let errno = m.errno.as_deref().unwrap_or("?");
    let meaning = match errno {
        "EMFILE" => "the per-process descriptor limit was reached",
        "ENFILE" => "the system-wide file table was full",
        "ENOMEM" => "memory or address space was exhausted",
        "ENOSPC" => "no space was left on the device",
        "EDQUOT" => "the disk quota was exceeded",
        "EAGAIN" => "a process or thread limit was reached",
        _ => "a resource limit was reached",
    };
    let syscall = m
        .anchor
        .and_then(|a| ctx.event(a))
        .map_or("?", |e| e.name.as_str());
    let mut d = Draft {
        title: format!("Resource exhausted: {errno} in {syscall}"),
        statement: format!(
            "{}: {}; {meaning}.{}",
            pdesc(ctx, m),
            anchor_phrase(ctx, m),
            more_attempts(ctx, m)
        ),
        ..Draft::default()
    };
    d.missing_context.push(
        "The limit that was hit (ulimit, cgroup, quota, disk) is not recorded in the trace."
            .to_string(),
    );
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errno_sets_are_disjoint() {
        for e in FILE_MISSING {
            assert!(!DENIED.contains(&e) && !RESOURCE.contains(&e));
        }
        for e in DENIED {
            assert!(!RESOURCE.contains(&e));
        }
    }

    #[test]
    fn candidate_groups_follow_ranking() {
        assert!(candidate_group(RF_D002) < candidate_group(RF_D003));
        assert!(candidate_group(RF_D003) < candidate_group(RF_D005));
        assert_eq!(candidate_group("RF-X000"), u8::MAX);
    }
}
