//! Shared indexes over the document and runtime used by every rule.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Bound;

use runfoil_core::limits::AnalysisLimits;
use runfoil_core::{
    Arg, Confidence, Event, EventKind, EvidenceDocument, ExitKind, Outcome, ParseQuality, Relation,
    StopReason,
};
use runfoil_runtime::{Endpoint, Op, OpKind, Runtime, file_name};

use super::cause::{self, Fault, KernelSent, Sender};
use crate::classify::{has_extension, related_names};
use crate::util::{EventIndex, Refs, chain_image_before, is_ambiguous_record, weaker};

/// Maximum extensions of a file name examined when looking for a related fallback.
pub(crate) const MAX_RELATED_SCAN: usize = 64;

/// Observed termination of a process instance.
#[derive(Debug, Clone)]
pub(crate) struct Term {
    /// Event index of the `+++ exited/killed +++` record.
    pub(crate) event: usize,
    pub(crate) kind: ExitKind,
    pub(crate) code: Option<i32>,
    pub(crate) signal: Option<String>,
    pub(crate) core_dumped: bool,
    /// Non-zero exit status or killed by a signal.
    pub(crate) abnormal: bool,
}

/// Program image of a process at one event (see [`Ctx::image_at`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Image<'a> {
    /// The image of the process's own last completed exec before the event.
    Own(&'a str),
    /// No own completed exec before the event: the image inherited from the parent.
    Inherited(&'a str),
    /// Not established by the trace.
    Unknown,
}

/// Indexes built once per diagnosis.
pub(crate) struct Ctx<'a> {
    pub(crate) doc: &'a EvidenceDocument,
    pub(crate) rt: &'a Runtime,
    /// Maximum event IDs retained per list (`max_refs_per_finding`).
    pub(crate) refs_cap: usize,
    pub(crate) events: EventIndex<'a>,
    proc_index: BTreeMap<&'a str, usize>,
    /// Op indices per process (document order of processes).
    ops_by_proc: Vec<Vec<usize>>,
    terms: Vec<Option<Term>>,
    /// File name → event index of the last successful open/exec/probe that can be a
    /// fallback, per process. Directories and the process's own images (other than by exec)
    /// are not indexed.
    alt_by_name: Vec<BTreeMap<&'a str, usize>>,
    /// File name → event index of the last successful exec, per process.
    exec_by_name: Vec<BTreeMap<&'a str, usize>>,
    /// File name → event index of the last completed shared-library load, per process.
    lib_by_name: Vec<BTreeMap<&'a str, usize>>,
    /// Endpoint key → event index at which the last connection to it was established, per
    /// process. A connect is established when the runtime reports it completed: directly, or
    /// a pending non-blocking connect that a later `getsockopt(SO_ERROR)` or `EISCONN` connect
    /// on the same descriptor resolved (then the index is the resolver's). A connect that
    /// returns `EISCONN` is not itself an established connection to the address it names.
    connect_ok: Vec<BTreeMap<String, usize>>,
    /// Port → (event index, endpoint) of the established `inet`/`inet6` connections, in
    /// event order, per process.
    connect_ok_port: Vec<BTreeMap<u16, Vec<(usize, &'a Endpoint)>>>,
    /// Completed execs per process: (event index, resolved image path). Execs recorded as
    /// ambiguous after PID reuse are left out: they are not attributed to the instance the
    /// evidence lists them under.
    execs_ok: Vec<Vec<(usize, Option<&'a str>)>>,
    /// Image each process inherited from its parent (before its own first completed exec).
    inherited: Vec<Option<&'a str>>,
    /// Event indices, ascending, of records with the importer note `ambiguous_pid_reuse`
    /// (see [`crate::util::AMBIGUOUS_PID_REUSE`]): treated as unattributed.
    ambiguous: Vec<usize>,
    /// Instance holding ambiguous records → the next instance of the same PID (the new child
    /// that may have made them).
    successors: BTreeMap<usize, usize>,
    /// Instances whose own records may be among their predecessor's ambiguous records.
    heirs: BTreeSet<usize>,
    /// Failed system call events per process (event indices), for the root-cause policy.
    failed: Vec<Vec<usize>>,
    /// Recorded sender of the signal that ended each process, when another process sent it.
    senders: Vec<Option<Sender>>,
    /// Kernel-generated fault that ended each process, when one did.
    faults: Vec<Option<Fault>>,
    /// Kernel-sent signal (not a fault) that ended each process, when one did.
    kernel: Vec<Option<KernelSent>>,
    /// Child instances per process (by recorded parent link).
    children: Vec<Vec<usize>>,
    /// Per process: (child PID, event index) of each completed `wait4`/`waitpid` that
    /// returned that PID, and each `SIGCHLD` delivery whose `si_pid` names it.
    reaps: Vec<BTreeSet<(u32, usize)>>,
    /// Killed by a signal whose sender the trace does not show (not a fault, not self-sent).
    unattributed: Vec<bool>,
    proc_limited: Vec<bool>,
    /// Every finding is coverage-limited (input truncated, dropped or malformed lines or
    /// events, runtime bounded).
    pub(crate) all_limited: bool,
}

impl<'a> Ctx<'a> {
    pub(crate) fn new(doc: &'a EvidenceDocument, rt: &'a Runtime, limits: &AnalysisLimits) -> Self {
        let events = EventIndex::new(doc);
        let n = doc.processes.len();
        let mut proc_index = BTreeMap::new();
        for (i, p) in doc.processes.iter().enumerate() {
            proc_index.entry(p.id.as_str()).or_insert(i);
        }
        let ambiguous: Vec<usize> = doc
            .events
            .iter()
            .enumerate()
            .filter(|(_, ev)| is_ambiguous_record(ev))
            .map(|(i, _)| i)
            .collect();
        let is_ambiguous = |i: usize| ambiguous.binary_search(&i).is_ok();
        let mut ops_by_proc = vec![Vec::new(); n];
        let mut execs_ok: Vec<Vec<(usize, Option<&str>)>> = vec![Vec::new(); n];
        // Completed execs per process including ambiguous ones: each appended an entry to the
        // runtime's executable chain.
        let mut chain_execs = vec![0usize; n];
        // Processes with an ambiguous completed exec.
        let mut ambiguous_exec: BTreeSet<usize> = BTreeSet::new();
        for (oi, op) in rt.ops.iter().enumerate() {
            let Some(&p) = proc_index.get(op.process.as_str()) else {
                continue;
            };
            if let Some(list) = ops_by_proc.get_mut(p) {
                list.push(oi);
            }
            if op.kind == OpKind::Exec && op.outcome == Outcome::Completed {
                if let Some(c) = chain_execs.get_mut(p) {
                    *c = c.saturating_add(1);
                }
                if is_ambiguous(op.event_index) {
                    ambiguous_exec.insert(p);
                } else if let Some(list) = execs_ok.get_mut(p) {
                    list.push((op.event_index, op.path_str().filter(|s| !s.is_empty())));
                }
            }
        }
        let (successors, heirs) = successors(doc, &ambiguous, &proc_index);
        // New children that may have made their predecessor's ambiguous exec.
        let exec_heirs: BTreeSet<usize> = successors
            .iter()
            .filter(|(old, _)| ambiguous_exec.contains(old))
            .map(|(_, &new)| new)
            .collect();
        let inherited: Vec<Option<&str>> = doc
            .processes
            .iter()
            .enumerate()
            .map(|(p, rec)| {
                // The image of a new child that may have made its predecessor's ambiguous exec,
                // or of a child spawned by an ambiguous record, is not established.
                let predecessor_exec = exec_heirs.contains(&p);
                let ambiguous_spawn = rec
                    .parent
                    .event
                    .as_deref()
                    .and_then(|id| events.get(id))
                    .is_some_and(is_ambiguous);
                if predecessor_exec || ambiguous_spawn {
                    return None;
                }
                let own = chain_execs.get(p).copied().unwrap_or(0);
                chain_image_before(&rt.process(&rec.id)?.exe_chain, own)
            })
            .collect();
        // Images a process ran (its inherited image and its own execs): an open or probe of
        // one of them is the program looking at itself, never a fallback for another file.
        let own_images: Vec<BTreeSet<&str>> = (0..n)
            .map(|p| {
                let mut set: BTreeSet<&str> = execs_ok
                    .get(p)
                    .into_iter()
                    .flatten()
                    .filter_map(|(_, path)| *path)
                    .collect();
                set.extend(inherited.get(p).copied().flatten());
                set
            })
            .collect();
        let mut alt_by_name: Vec<BTreeMap<&str, usize>> = vec![BTreeMap::new(); n];
        let mut exec_by_name: Vec<BTreeMap<&str, usize>> = vec![BTreeMap::new(); n];
        let mut lib_by_name: Vec<BTreeMap<&str, usize>> = vec![BTreeMap::new(); n];
        let mut connect_ok: Vec<BTreeMap<String, usize>> = vec![BTreeMap::new(); n];
        let mut connect_ok_port: Vec<BTreeMap<u16, Vec<(usize, &Endpoint)>>> =
            vec![BTreeMap::new(); n];
        for op in &rt.ops {
            let Some(&p) = proc_index.get(op.process.as_str()) else {
                continue;
            };
            // Only the runtime's outcome counts (see `runfoil_runtime`, *Connects*): an
            // `EISCONN` connect shows only that its socket is connected, whatever address it
            // names; the pending connect it resolves is reported completed.
            if op.kind == OpKind::Connect
                && op.outcome == Outcome::Completed
                && let Some(ep) = &op.endpoint
            {
                let at = established_at(doc, &events, op);
                let key = ep.key();
                if let Some(port) = ep.port
                    && matches!(ep.family.as_str(), "inet" | "inet6")
                    && let Some(m) = connect_ok_port.get_mut(p)
                {
                    m.entry(port).or_default().push((at, ep));
                }
                if let Some(m) = connect_ok.get_mut(p) {
                    let slot = m.entry(key).or_insert(at);
                    *slot = (*slot).max(at);
                }
            }
            if op.outcome != Outcome::Completed {
                continue;
            }
            let found = matches!(
                op.kind,
                OpKind::OpenRead
                    | OpKind::OpenWriteCapable
                    | OpKind::CreateNew
                    | OpKind::CreateOrTruncate
                    | OpKind::MapLibrary
                    | OpKind::Exec
                    | OpKind::Probe
            );
            let Some(path) = op.path_str() else { continue };
            if !found {
                continue;
            }
            // The file name of the path, and of the path argument as recorded when the
            // runtime used the kernel-resolved `-y` annotation instead (a symbolic link such
            // as `libfoo.so.1` -> `libfoo.so.1.4.2` was opened under the argument's name).
            let literal = op
                .path
                .as_ref()
                .and_then(|r| r.literal.as_deref())
                .map(file_name)
                .filter(|l| !l.is_empty() && *l != file_name(path));
            let names = std::iter::once(file_name(path)).chain(literal);
            if op.kind == OpKind::Exec
                && let Some(m) = exec_by_name.get_mut(p)
            {
                for name in names.clone() {
                    m.insert(name, op.event_index);
                }
            }
            if op.is_library_load()
                && let Some(m) = lib_by_name.get_mut(p)
            {
                for name in names.clone() {
                    m.insert(name, op.event_index);
                }
            }
            let own_image =
                op.kind != OpKind::Exec && own_images.get(p).is_some_and(|s| s.contains(path));
            let directory = op.flags.iter().any(|f| f == "O_DIRECTORY")
                || doc.events.get(op.event_index).is_some_and(shows_directory);
            if !own_image
                && !directory
                && let Some(m) = alt_by_name.get_mut(p)
            {
                for name in names {
                    m.insert(name, op.event_index);
                }
            }
        }
        let terms: Vec<Option<Term>> = doc
            .processes
            .iter()
            .map(|rec| {
                let x = rec.exit.as_ref()?;
                let event = events.get(&x.event)?;
                let abnormal = match x.kind {
                    ExitKind::Exited => x.code.is_some_and(|c| c != 0),
                    ExitKind::Killed => true,
                    ExitKind::Unknown => false,
                };
                Some(Term {
                    event,
                    kind: x.kind,
                    code: x.code,
                    signal: x.signal.clone(),
                    core_dumped: x.core_dumped,
                    abnormal,
                })
            })
            .collect();
        let mut proc_limited: Vec<bool> = doc.processes.iter().map(|r| r.exit.is_none()).collect();
        for &h in &heirs {
            if let Some(flag) = proc_limited.get_mut(h) {
                *flag = true;
            }
        }
        for list in connect_ok_port.iter_mut().flat_map(|m| m.values_mut()) {
            list.sort_by_key(|&(at, _)| at);
        }
        let mut children: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (c, rec) in doc.processes.iter().enumerate() {
            if let Some(&par) = rec
                .parent
                .process
                .as_deref()
                .and_then(|id| proc_index.get(id))
                && par != c
                && let Some(list) = children.get_mut(par)
            {
                list.push(c);
            }
        }
        let mut reaps: Vec<BTreeSet<(u32, usize)>> = vec![BTreeSet::new(); n];
        let mut failed: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (i, ev) in doc.events.iter().enumerate() {
            let Some(&p) = proc_index.get(ev.process.as_str()) else {
                continue;
            };
            if let Some(pid) = reaped_pid(ev)
                && let Some(set) = reaps.get_mut(p)
            {
                set.insert((pid, i));
            }
            if ev.parse != ParseQuality::Complete
                && let Some(flag) = proc_limited.get_mut(p)
            {
                *flag = true;
            }
            if ev.kind == EventKind::Syscall
                && ev.outcome == Outcome::Failed
                && ev.errno().is_some()
                && let Some(list) = failed.get_mut(p)
            {
                list.push(i);
            }
        }
        let cause::Causes {
            senders,
            faults,
            kernel,
            unattributed,
        } = cause::termination_causes(doc, rt, &events, &proc_index, &terms);
        let acc = &doc.accounting;
        let all_limited = acc.truncated
            || acc.stop_reason != StopReason::Eof
            || acc.events_dropped > 0
            || acc.lines_malformed > 0
            || acc.lines_dropped > 0
            || rt.truncated;
        Self {
            doc,
            rt,
            refs_cap: usize::try_from(limits.max_refs_per_finding).unwrap_or(usize::MAX),
            events,
            proc_index,
            ops_by_proc,
            terms,
            alt_by_name,
            exec_by_name,
            lib_by_name,
            connect_ok,
            connect_ok_port,
            execs_ok,
            inherited,
            ambiguous,
            successors,
            heirs,
            failed,
            senders,
            faults,
            kernel,
            children,
            reaps,
            unattributed,
            proc_limited,
            all_limited,
        }
    }

    /// Index of process instance `id`.
    pub(crate) fn proc_of(&self, id: &str) -> Option<usize> {
        self.proc_index.get(id).copied()
    }

    /// Process instance ID of index `p`.
    pub(crate) fn proc_id(&self, p: usize) -> &str {
        self.doc.processes.get(p).map_or("p?", |r| r.id.as_str())
    }

    /// Termination of process `p`, when observed.
    pub(crate) fn term(&self, p: usize) -> Option<&Term> {
        self.terms.get(p).and_then(Option::as_ref)
    }

    /// The recorded sender of the signal that killed process `p`, when another process sent
    /// it (see [`cause`]).
    pub(crate) fn sender(&self, p: usize) -> Option<&Sender> {
        self.senders.get(p).and_then(Option::as_ref)
    }

    /// The kernel-generated fault that killed process `p`, when one did.
    pub(crate) fn fault(&self, p: usize) -> Option<&Fault> {
        self.faults.get(p).and_then(Option::as_ref)
    }

    /// The kernel-sent signal (terminal, timer, resource limit; not a fault) that killed
    /// process `p`, when one did.
    pub(crate) fn kernel_signal(&self, p: usize) -> Option<&KernelSent> {
        self.kernel.get(p).and_then(Option::as_ref)
    }

    /// Children of process `p` that terminated abnormally strictly between event indices
    /// `after` and `before`: (child, its termination event, the first later event of `p`
    /// before `before` that shows `p` learning of it: a `wait4`/`waitpid` returning its PID
    /// or a `SIGCHLD` delivery naming it), in termination order.
    pub(crate) fn failed_children(
        &self,
        p: usize,
        after: usize,
        before: usize,
    ) -> Vec<(usize, usize, Option<usize>)> {
        let mut out: Vec<(usize, usize, Option<usize>)> = Vec::new();
        for &c in self.children.get(p).into_iter().flatten() {
            let Some(t) = self.term(c) else { continue };
            if !t.abnormal || t.event <= after || t.event >= before {
                continue;
            }
            let pid = self.doc.processes.get(c).map_or(0, |r| r.pid);
            let seen = self.reaps.get(p).and_then(|set| {
                set.range((pid, t.event.saturating_add(1))..(pid, before))
                    .next()
                    .map(|&(_, i)| i)
            });
            out.push((c, t.event, seen));
        }
        out.sort_by_key(|&(_, t, _)| t);
        out
    }

    /// The first completed exec of process `p` (not ambiguous after PID reuse) strictly
    /// between event indices `after` and `before`.
    pub(crate) fn exec_between(&self, p: usize, after: usize, before: usize) -> Option<usize> {
        let execs = self.execs_ok.get(p).map_or(&[][..], Vec::as_slice);
        let k = execs.partition_point(|&(e, _)| e <= after);
        execs.get(k).map(|&(e, _)| e).filter(|&e| e < before)
    }

    /// True when process `p` was killed by a signal whose sender the trace does not show (no
    /// sender call or delivery record naming another process, not a fault, not self-sent).
    pub(crate) fn unattributed_signal(&self, p: usize) -> bool {
        self.unattributed.get(p).copied().unwrap_or(false)
    }

    /// True when the event at index `i` is a record of a reused task ID that may belong to
    /// the older or the newer process instance (`ambiguous_pid_reuse`).
    pub(crate) fn is_ambiguous(&self, i: usize) -> bool {
        self.ambiguous.binary_search(&i).is_ok()
    }

    /// Event indices, ascending, of the records [`Ctx::is_ambiguous`] accepts.
    pub(crate) fn ambiguous_events(&self) -> &[usize] {
        &self.ambiguous
    }

    /// The next instance of the PID of process `p`, when `p` holds ambiguous records that
    /// instance may have made.
    pub(crate) fn successor(&self, p: usize) -> Option<usize> {
        self.successors.get(&p).copied()
    }

    /// True when some records of process `p` may be among the ambiguous records the evidence
    /// attributes to the previous instance of its PID.
    pub(crate) fn is_heir(&self, p: usize) -> bool {
        self.heirs.contains(&p)
    }

    /// True when findings about process `p` are coverage-limited (no exit record, a partial
    /// event, or records that may be attributed to the previous instance of its PID).
    pub(crate) fn proc_limited(&self, p: usize) -> bool {
        self.proc_limited.get(p).copied().unwrap_or(true)
    }

    /// Ops of process `p`, in event order.
    pub(crate) fn ops_of(&self, p: usize) -> impl Iterator<Item = &'a Op> + '_ {
        let rt = self.rt;
        self.ops_by_proc
            .get(p)
            .into_iter()
            .flatten()
            .filter_map(move |&i| rt.ops.get(i))
    }

    /// Failed system call events of process `p` strictly between event indices `after` and
    /// `before`, in event order.
    pub(crate) fn failed_between(
        &self,
        p: usize,
        after: usize,
        before: usize,
    ) -> impl Iterator<Item = usize> + '_ {
        let list = self.failed.get(p).map_or(&[][..], Vec::as_slice);
        let lo = list.partition_point(|&i| i <= after);
        let hi = list.partition_point(|&i| i < before);
        list.get(lo..hi.max(lo)).unwrap_or(&[]).iter().copied()
    }

    /// Event at index `i`.
    pub(crate) fn event(&self, i: usize) -> Option<&'a Event> {
        self.doc.events.get(i)
    }

    /// Op derived from the event at index `i`.
    pub(crate) fn op_at(&self, i: usize) -> Option<&'a Op> {
        self.rt.op_at_event_index(i)
    }

    /// The image process `p` was running at event index `at`: the image of its last completed
    /// exec strictly before `at` (so the image of an exec event is the one that called it),
    /// else the image inherited from its parent. `at = None` gives the final image. Execs
    /// recorded as ambiguous after PID reuse are not the process's own; the inherited image of
    /// a child that may have made such an exec, or that an ambiguous record spawned, is
    /// unknown.
    pub(crate) fn image_at(&self, p: usize, at: Option<usize>) -> Image<'a> {
        let execs = self.execs_ok.get(p).map_or(&[][..], Vec::as_slice);
        let before = match at {
            Some(i) => execs.partition_point(|&(e, _)| e < i),
            None => execs.len(),
        };
        match before.checked_sub(1).and_then(|k| execs.get(k)) {
            Some((_, Some(path))) => Image::Own(path),
            Some((_, None)) => Image::Unknown,
            None => match self.inherited.get(p).copied().flatten() {
                Some(path) => Image::Inherited(path),
                None => Image::Unknown,
            },
        }
    }

    /// The image of the last completed exec of process `p` strictly after event index `at`
    /// (`Some(None)` when that exec's image could not be resolved). Execs recorded as
    /// ambiguous after PID reuse are not counted (see [`Ctx::image_at`]).
    pub(crate) fn later_image(&self, p: usize, at: usize) -> Option<Option<&'a str>> {
        let execs = self.execs_ok.get(p).map_or(&[][..], Vec::as_slice);
        execs
            .last()
            .filter(|&&(e, _)| e > at)
            .map(|&(_, path)| path)
    }

    /// Event index of a later (after event index `after`) successful open, exec or probe of
    /// a path with file name `name` by process `p` that can be a fallback: directories and
    /// the process's own images (other than by exec) do not count.
    pub(crate) fn alternative_after(&self, p: usize, name: &str, after: usize) -> Option<usize> {
        self.alt_by_name
            .get(p)
            .and_then(|m| m.get(name))
            .copied()
            .filter(|&last| last > after)
    }

    /// Like [`Ctx::alternative_after`] for related fallback names only (never `name`
    /// itself): a prefix of `name` that ends before a `.` and keeps an extension (`app.conf`
    /// for `app.conf.local`, never the stem `app`), or, when `name` has an extension, a name
    /// that extends it (`app.conf.default` for `app.conf`, but nothing for `app`). At most
    /// [`MAX_RELATED_SCAN`] extensions are examined. Such a match is only a possible
    /// fallback.
    pub(crate) fn related_alternative_after(
        &self,
        p: usize,
        name: &str,
        after: usize,
    ) -> Option<usize> {
        let map = self.alt_by_name.get(p)?;
        let prefix = related_names(name)
            .filter_map(|n| map.get(n).copied())
            .filter(|&last| last > after)
            .max();
        if !has_extension(name) {
            return prefix;
        }
        let lo = format!("{name}.");
        let hi = format!("{name}/");
        let extension = map
            .range::<str, _>((Bound::Included(lo.as_str()), Bound::Excluded(hi.as_str())))
            .take(MAX_RELATED_SCAN)
            .map(|(_, &last)| last)
            .filter(|&last| last > after)
            .max();
        prefix.max(extension)
    }

    /// True when process `p` later successfully executed a program with file name `name`.
    pub(crate) fn exec_after(&self, p: usize, name: &str, after: usize) -> bool {
        self.exec_by_name
            .get(p)
            .and_then(|m| m.get(name))
            .is_some_and(|&last| last > after)
    }

    /// True when process `p` later (after event index `after`) completed a load of a shared
    /// library with file name `name` (by its resolved path or its path argument).
    pub(crate) fn library_loaded_after(&self, p: usize, name: &str, after: usize) -> bool {
        self.lib_by_name
            .get(p)
            .and_then(|m| m.get(name))
            .is_some_and(|&last| last > after)
    }

    /// True when process `p` later established a connection to endpoint `key` (see
    /// `connect_ok`: the runtime's completed connects, never a connect returning `EISCONN`).
    pub(crate) fn connect_after(&self, p: usize, key: &str, after: usize) -> bool {
        self.connect_ok
            .get(p)
            .and_then(|m| m.get(key))
            .is_some_and(|&last| last > after)
    }

    /// A connection process `p` established after event index `after` to another
    /// `inet`/`inet6` address on the port of `failed`: the first one on the same host as
    /// `failed` (both loopback, or the same IPv4 address in IPv4 and IPv4-mapped IPv6 form)
    /// among the first [`MAX_RELATED_SCAN`] candidates, else the last one.
    pub(crate) fn connect_same_port_after(
        &self,
        p: usize,
        failed: &Endpoint,
        after: usize,
    ) -> Option<SamePort> {
        let port = failed.port?;
        let list = self.connect_ok_port.get(p)?.get(&port)?;
        let start = list.partition_point(|&(at, _)| at <= after);
        let later = list.get(start..)?;
        let key = failed.key();
        let other = |ep: &&Endpoint| ep.key() != key;
        if let Some(&(at, ep)) = later
            .iter()
            .take(MAX_RELATED_SCAN)
            .find(|(_, ep)| other(ep) && same_host(failed, ep))
        {
            return Some(SamePort {
                event: at,
                key: ep.key(),
                same_host: true,
            });
        }
        later
            .iter()
            .rev()
            .find(|(_, ep)| other(ep))
            .map(|&(at, ep)| SamePort {
                event: at,
                key: ep.key(),
                same_host: false,
            })
    }

    /// Completed writes of positive length to descriptor 2 by process `p` strictly between
    /// event indices `after` and `before`.
    pub(crate) fn stderr_writes(&self, p: usize, after: usize, before: usize) -> Refs {
        let mut refs = Refs::new(self.refs_cap);
        for op in self.ops_of(p) {
            if op.event_index <= after || op.event_index >= before {
                continue;
            }
            if op.kind == OpKind::Write
                && op.outcome == Outcome::Completed
                && op.fd == Some(2)
                && op.bytes.is_some_and(|b| b > 0)
            {
                refs.push(op.event_index);
            }
        }
        refs
    }

    /// Confidence of a statement about `op` on its primary path: the event's own
    /// confidence, weakened to `derived` when the path came from a descriptor table, cwd or
    /// dirfd. A path relative to an unknown directory is stated literally (and the missing
    /// base is reported as missing context), so it does not weaken the statement.
    pub(crate) fn op_confidence(&self, op: &Op) -> Confidence {
        let ev = self
            .event(op.event_index)
            .map_or(Confidence::Unknown, |e| e.confidence);
        let path = op
            .path
            .as_ref()
            .map_or(Confidence::Verified, |p| path_confidence(p.relation));
        weaker(ev, path)
    }
}

/// A later established connection to another address on the same port (see
/// [`Ctx::connect_same_port_after`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SamePort {
    /// Event index at which it was established.
    pub(crate) event: usize,
    /// Its endpoint key.
    pub(crate) key: String,
    /// Both addresses name this host (loopback in either family, or one IPv4 address in
    /// IPv4 and IPv4-mapped IPv6 form).
    pub(crate) same_host: bool,
}

/// True when two `inet`/`inet6` endpoints name the same host: both loopback (or
/// unspecified, which connects to this host), or the same IPv4 address in IPv4 and
/// IPv4-mapped IPv6 form.
fn same_host(a: &Endpoint, b: &Endpoint) -> bool {
    let (Some(x), Some(y)) = (ip(a), ip(b)) else {
        return false;
    };
    let local = |v: IpAddr| v.is_loopback() || v.is_unspecified();
    if local(x) && local(y) {
        return true;
    }
    let v4 = |v: IpAddr| match v {
        IpAddr::V4(a) => Some(a),
        IpAddr::V6(a) => a.to_ipv4_mapped(),
    };
    v4(x).is_some_and(|a| Some(a) == v4(y))
}

/// The address of an `inet`/`inet6` endpoint; IPv4-mapped IPv6 loopback counts as loopback.
fn ip(e: &Endpoint) -> Option<IpAddr> {
    let v: IpAddr = match e.family.as_str() {
        "inet" => IpAddr::V4(e.address.parse::<Ipv4Addr>().ok()?),
        "inet6" => IpAddr::V6(e.address.parse::<Ipv6Addr>().ok()?),
        _ => return None,
    };
    Some(match v {
        IpAddr::V6(a) => a.to_ipv4_mapped().map_or(v, IpAddr::V4),
        v => v,
    })
}

/// The event index at which a completed connect was established: its own event, or for a
/// pending connect the runtime resolved, the latest supporting event after it (the
/// resolver).
fn established_at(doc: &EvidenceDocument, events: &EventIndex<'_>, op: &Op) -> usize {
    let pending = doc
        .events
        .get(op.event_index)
        .is_some_and(|e| e.outcome == Outcome::Pending);
    if !pending {
        return op.event_index;
    }
    op.supporting
        .iter()
        .filter_map(|id| events.get(id))
        .fold(op.event_index, usize::max)
}

/// The child PID a process learned had ended: a completed `wait4`/`waitpid` that returned it,
/// or a `SIGCHLD` delivery whose `si_pid` names it.
fn reaped_pid(ev: &Event) -> Option<u32> {
    match ev.kind {
        EventKind::Syscall
            if matches!(ev.name.as_str(), "wait4" | "waitpid")
                && ev.outcome == Outcome::Completed =>
        {
            ev.ret_value().and_then(|v| u32::try_from(v).ok())
        }
        EventKind::Signal if ev.name == "SIGCHLD" => ev.args.iter().find_map(|a| match a {
            Arg::Struct { v, .. } => v
                .iter()
                .find(|f| f.k.as_deref() == Some("si_pid"))
                .and_then(|f| f.v.as_int())
                .and_then(|v| u32::try_from(v).ok()),
            _ => None,
        }),
        _ => None,
    }
    .filter(|&v| v > 0)
}

/// For every process instance holding records with the note `ambiguous_pid_reuse` (the
/// `ambiguous` event indices), the next instance of the same PID (generation + 1), which may
/// have made them; and the set of those next instances.
fn successors(
    doc: &EvidenceDocument,
    ambiguous: &[usize],
    proc_index: &BTreeMap<&str, usize>,
) -> (BTreeMap<usize, usize>, BTreeSet<usize>) {
    let mut successors = BTreeMap::new();
    if ambiguous.is_empty() {
        return (successors, BTreeSet::new());
    }
    let holders: BTreeSet<usize> = ambiguous
        .iter()
        .filter_map(|&i| doc.events.get(i))
        .filter_map(|ev| proc_index.get(ev.process.as_str()).copied())
        .collect();
    let mut by_generation: BTreeMap<(u32, u32), usize> = BTreeMap::new();
    for (i, rec) in doc.processes.iter().enumerate() {
        by_generation.entry((rec.pid, rec.generation)).or_insert(i);
    }
    for old in holders {
        let Some(rec) = doc.processes.get(old) else {
            continue;
        };
        let next = rec
            .generation
            .checked_add(1)
            .and_then(|g| by_generation.get(&(rec.pid, g)).copied())
            .filter(|&new| new != old);
        if let Some(new) = next {
            successors.insert(old, new);
        }
    }
    let heirs = successors.values().copied().collect();
    (successors, heirs)
}

/// Confidence contributed by a path relation (see [`Ctx::op_confidence`]).
pub(crate) fn path_confidence(r: Relation) -> Confidence {
    match r {
        Relation::Direct | Relation::Unknown => Confidence::Verified,
        Relation::Derived => Confidence::Derived,
        Relation::Correlated => Confidence::Correlated,
    }
}

/// True when the event's recorded stat result says the path is a directory
/// (`st_mode=S_IFDIR|...` or `stx_mode=S_IFDIR|...`).
fn shows_directory(ev: &Event) -> bool {
    ev.args.iter().any(|a| {
        let a = match a {
            Arg::InOut { after, .. } => after.as_ref(),
            other => other,
        };
        match a {
            Arg::Struct { v, .. } => v.iter().any(|f| {
                matches!(f.k.as_deref(), Some("st_mode" | "stx_mode")) && f.v.has_flag("S_IFDIR")
            }),
            _ => false,
        }
    })
}
