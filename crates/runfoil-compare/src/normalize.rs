//! `runfoil-norm/1`: turns a document and its runtime state into normalized behaviors.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use runfoil_core::limits::AnalysisLimits;
use runfoil_core::text::truncate_bytes;
use runfoil_core::version::NORMALIZATION_PROFILE;
use runfoil_core::{
    Arg, CaptureCompleteness, EventKind, EvidenceDocument, ExitKind, Outcome, ParseCompleteness,
    ProcessExit,
};
use runfoil_runtime::{Endpoint, Op, OpKind, Runtime, file_name};

use crate::behavior::{
    Behavior, BehaviorKey, BehaviorKind, NormalizationStats, Normalized, OpClass, Role, RoleExits,
    Variant, outcome_str,
};
use crate::notes;
use crate::options::NormalizationOptions;
use crate::paths::normalize_path;

/// Maximum bytes of a target or actor in a behavior key. Longer values are truncated on a
/// character boundary and marked with [`TRUNCATED_MARK`].
pub const MAX_TARGET_BYTES: usize = 16 * 1024;
/// Marker appended to a truncated target or actor.
pub const TRUNCATED_MARK: &str = "<truncated>";
/// Maximum argv elements kept as exec detail (further elements become one `...`).
pub const MAX_ARGV_ITEMS: usize = 32;
/// Maximum bytes per argv element kept as exec detail.
pub const MAX_ARGV_ITEM_BYTES: usize = 256;
/// Separator between the two paths of a rename/link target.
pub const PAIR_SEPARATOR: &str = " -> ";
/// Target of a memory behavior without a backing file.
pub const ANONYMOUS_TARGET: &str = "<anonymous>";
/// Unknown value (target, image or exit code).
pub const UNKNOWN: &str = "?";
/// Executable-chain entry the runtime uses for elided entries
/// ([`runfoil_runtime::ProcInfo::exe_chain`]).
const CHAIN_ELIDED: &str = "...";

/// Normalizes one capture with the `runfoil-norm/1` profile.
///
/// Never fails: unexpected shapes yield fewer behaviors (counted in
/// [`NormalizationStats`]). Output is deterministic for identical input. The number of
/// `(key, outcome, errno)` combinations is bounded by `limits.max_behaviors` (overflow sets
/// `truncated` and the `behavior_limit` note) and supporting event references per variant
/// by `limits.max_refs_per_finding`.
pub fn normalize(
    doc: &EvidenceDocument,
    rt: &Runtime,
    opts: &NormalizationOptions,
    limits: &AnalysisLimits,
) -> Normalized {
    let mut stats = NormalizationStats::default();
    let mut actors = Actors::new(doc, rt, opts);
    let folded = satisfied_probes(rt);
    let mut acc = Accumulator {
        map: BTreeMap::new(),
        lines: 0,
        max_lines: usize::try_from(limits.max_behaviors).unwrap_or(usize::MAX),
        max_refs: usize::try_from(limits.max_refs_per_finding).unwrap_or(usize::MAX),
        truncated: false,
    };
    for (i, op) in rt.ops.iter().enumerate() {
        stats.ops_total = stats.ops_total.saturating_add(1);
        if folded.contains(&i) {
            stats.probes_folded = stats.probes_folded.saturating_add(1);
            continue;
        }
        match classify(doc, rt, &mut actors, op, opts, &mut stats) {
            Class::Ignored => stats.ops_ignored = stats.ops_ignored.saturating_add(1),
            Class::Unresolved => stats.ops_unresolved = stats.ops_unresolved.saturating_add(1),
            Class::Mapped(m) => {
                let key = BehaviorKey {
                    kind: m.kind,
                    actor: actors.actor_at(op, is_ambiguous(doc, op), &mut stats),
                    op: m.class,
                    target: m.target,
                };
                if acc.add(key, op, m.argv) {
                    stats.ops_mapped = stats.ops_mapped.saturating_add(1);
                } else {
                    stats.ops_dropped = stats.ops_dropped.saturating_add(1);
                }
            }
        }
    }
    let truncated = acc.truncated;
    let behaviors = acc.finish();
    let exits = role_exits(rt, &mut actors, &mut stats);

    let completeness = doc.capture.completeness.clone();
    let mut codes = Vec::new();
    match completeness.capture {
        CaptureCompleteness::Complete => {}
        CaptureCompleteness::Partial => codes.push(notes::CAPTURE_PARTIAL),
        CaptureCompleteness::Unknown => codes.push(notes::CAPTURE_UNKNOWN),
    }
    if completeness.parse == ParseCompleteness::Partial {
        codes.push(notes::PARSE_PARTIAL);
    }
    if rt.truncated {
        codes.push(notes::RUNTIME_TRUNCATED);
    }
    if truncated {
        codes.push(notes::BEHAVIOR_LIMIT);
    }
    if behaviors.is_empty() {
        codes.push(notes::NO_BEHAVIORS);
    }
    codes.sort_unstable();
    let partial = !codes.is_empty();
    Normalized {
        profile: NORMALIZATION_PROFILE.to_string(),
        options: *opts,
        capture_id: doc.capture.capture_id.clone(),
        event_count: u64::try_from(doc.events.len()).unwrap_or(u64::MAX),
        completeness,
        partial,
        truncated,
        notes: codes.into_iter().map(notes::note).collect(),
        behaviors,
        exits,
        stats,
    }
}

/// Indices of the library probes that a later successful load of the same file name in the
/// same process satisfied ([`Runtime::library_probe_fallbacks`]). A load also matches by the
/// file name of its recorded path argument ([`runfoil_runtime::ResolvedPath::literal`]) when
/// the runtime keyed it by the kernel-resolved `-y` path: a soname found at a symbolic link
/// (`libfoo.so.1` resolving to `libfoo.so.1.4.2`) satisfies the earlier probes for
/// `libfoo.so.1`.
fn satisfied_probes(rt: &Runtime) -> BTreeSet<usize> {
    let mut out: BTreeSet<usize> = rt.library_probe_fallbacks().into_keys().collect();
    let mut loaded: HashSet<(&str, &str)> = HashSet::new();
    for (i, op) in rt.ops.iter().enumerate().rev() {
        if op.is_library_load() {
            if let Some(p) = &op.path {
                loaded.insert((op.process.as_str(), file_name(&p.path)));
                if let Some(literal) = p.literal.as_deref() {
                    loaded.insert((op.process.as_str(), file_name(literal)));
                }
            }
        } else if op.is_library_probe()
            && let Some(path) = op.path_str()
            && loaded.contains(&(op.process.as_str(), file_name(path)))
        {
            out.insert(i);
        }
    }
    out
}

// ----- actors ---------------------------------------------------------------------------

/// Node of the executable-chain prefix trie: a parent prefix plus one raw chain entry.
/// Node 0 is the empty chain.
struct ChainNode<'r> {
    parent: usize,
    entry: &'r str,
}

/// Role data of one process instance.
struct ProcActor {
    /// Trie node of the complete chain (the final role).
    node: usize,
    /// Chain entries (the depth of `node`).
    depth: usize,
    /// False when the chain cannot be split per exec (see [`chain_is_exact`]): every
    /// operation then uses the final role.
    exact: bool,
    /// Event indices of the process's completed execs that are attributed to it (not
    /// `ambiguous_pid_reuse`), ascending.
    exec_points: Vec<usize>,
}

/// Importer note on a record of a reused task ID printed while a `clone` that returned that
/// ID was in progress: the older process instance the evidence lists it under, or the new
/// child, may have made it.
const AMBIGUOUS_PID_REUSE: &str = "ambiguous_pid_reuse";

/// True when the event of `op` carries the note [`AMBIGUOUS_PID_REUSE`].
fn is_ambiguous(doc: &EvidenceDocument, op: &Op) -> bool {
    doc.events
        .get(op.event_index)
        .filter(|e| e.id == op.event)
        .is_some_and(|e| e.notes.iter().any(|n| n == AMBIGUOUS_PID_REUSE))
}

/// Role lookup: the role of a process at the time of each operation.
///
/// Executable chains are interned in a prefix trie keyed by raw chain entries, so processes
/// that share a chain (every child inherits its parent's) share its nodes. Role strings are
/// built only for the prefixes an operation or exit actually uses, once per node, and then
/// shared ([`Role`]): every behavior key holds a handle to the one string. Memory is
/// therefore proportional to the distinct chain prefixes in use, not to processes × chain
/// entries × chain bytes or to operations × role bytes.
///
/// Records marked `ambiguous_pid_reuse` are attributed to no instance: their actor is `?`,
/// an ambiguous exec is not part of the chain of the instance the evidence lists it under,
/// and the next instance of that PID (which may have made those records) has an unknown
/// inherited image (`?`) before its own execs.
struct Actors<'r> {
    by_id: BTreeMap<&'r str, ProcActor>,
    nodes: Vec<ChainNode<'r>>,
    children: HashMap<(usize, &'r str), usize>,
    /// Normalized, bounded role per node, built on first use.
    roles: Vec<Option<Role>>,
    /// The role `?`.
    unknown: Role,
    opts: NormalizationOptions,
}

impl<'r> Actors<'r> {
    fn new(doc: &EvidenceDocument, rt: &'r Runtime, opts: &NormalizationOptions) -> Self {
        // Completed execs per process, with whether each is ambiguous.
        let mut execs: BTreeMap<&str, Vec<(usize, bool)>> = BTreeMap::new();
        let mut holders: BTreeSet<&str> = BTreeSet::new();
        for op in &rt.ops {
            let ambiguous = is_ambiguous(doc, op);
            if ambiguous {
                holders.insert(op.process.as_str());
            }
            if op.kind == OpKind::Exec && op.outcome == Outcome::Completed {
                execs
                    .entry(op.process.as_str())
                    .or_default()
                    .push((op.event_index, ambiguous));
            }
        }
        let heirs = heirs(doc, &holders);
        let mut actors = Self {
            by_id: BTreeMap::new(),
            nodes: vec![ChainNode {
                parent: 0,
                entry: "",
            }],
            children: HashMap::new(),
            roles: vec![None],
            unknown: Role::new(UNKNOWN),
            opts: *opts,
        };
        for p in &rt.processes {
            if actors.by_id.contains_key(p.id.as_str()) {
                continue;
            }
            let mut own = execs.remove(p.id.as_str()).unwrap_or_default();
            own.sort_unstable();
            let (chain, exec_points) =
                attributed_chain(&p.exe_chain, &own, heirs.contains(p.id.as_str()));
            let mut node = 0;
            for e in &chain {
                node = actors.intern(node, e);
            }
            let exact = chain_is_exact(&chain, exec_points.len());
            actors.by_id.insert(
                p.id.as_str(),
                ProcActor {
                    node,
                    depth: chain.len(),
                    exact,
                    exec_points,
                },
            );
        }
        actors
    }

    /// The child of `parent` for `entry`, created when new.
    fn intern(&mut self, parent: usize, entry: &'r str) -> usize {
        if let Some(&n) = self.children.get(&(parent, entry)) {
            return n;
        }
        let n = self.nodes.len();
        self.nodes.push(ChainNode { parent, entry });
        self.roles.push(None);
        self.children.insert((parent, entry), n);
        n
    }

    /// The role of a trie node: its normalized entries joined with `>`, bounded to
    /// [`MAX_TARGET_BYTES`]. Built once per node; later calls return a shared handle.
    fn role(&mut self, node: usize, stats: &mut NormalizationStats) -> Role {
        if let Some(Some(r)) = self.roles.get(node) {
            return r.clone();
        }
        let mut entries = Vec::new();
        let mut at = node;
        while at != 0 {
            let Some(n) = self.nodes.get(at) else { break };
            entries.push(n.entry);
            at = n.parent;
        }
        entries.reverse();
        let joined = entries
            .iter()
            .map(|e| {
                if *e == UNKNOWN || *e == CHAIN_ELIDED {
                    (*e).to_string()
                } else {
                    normalize_path(e, &self.opts)
                }
            })
            .collect::<Vec<_>>()
            .join(">");
        let role = Role::from(bound(joined, stats));
        if let Some(slot) = self.roles.get_mut(node) {
            *slot = Some(role.clone());
        }
        role
    }

    /// The ancestor `up` levels above `node` (the chain without its last `up` entries).
    fn ancestor(&self, mut node: usize, up: usize) -> usize {
        for _ in 0..up {
            if node == 0 {
                break;
            }
            node = self.nodes.get(node).map_or(0, |n| n.parent);
        }
        node
    }

    /// Role of the acting process at the time of `op`: its executable chain without the
    /// execs it performed at or after `op` (so an exec's actor is the image that called it).
    /// `?` for a record marked `ambiguous_pid_reuse` (`ambiguous`).
    fn actor_at(&mut self, op: &Op, ambiguous: bool, stats: &mut NormalizationStats) -> Role {
        if ambiguous {
            return self.unknown.clone();
        }
        let Some(p) = self.by_id.get(op.process.as_str()) else {
            return self.unknown.clone();
        };
        let node = if p.exact {
            let earlier = p.exec_points.partition_point(|&x| x < op.event_index);
            let later = p.exec_points.len().saturating_sub(earlier);
            self.ancestor(p.node, later.min(p.depth))
        } else {
            p.node
        };
        self.role(node, stats)
    }

    /// Final role of a process instance (its complete normalized chain).
    fn final_role(&mut self, id: &str, stats: &mut NormalizationStats) -> Role {
        match self.by_id.get(id).map(|p| p.node) {
            Some(node) => self.role(node, stats),
            None => self.unknown.clone(),
        }
    }

    /// Bytes of role strings built so far (test hook for the memory bound).
    #[cfg(test)]
    fn role_bytes(&self) -> usize {
        self.roles.iter().flatten().map(|r| r.len()).sum()
    }
}

/// The next instance of the same PID (generation + 1) of every process instance in
/// `holders` (those holding `ambiguous_pid_reuse` records): the new child that may have made
/// those records.
fn heirs<'d>(doc: &'d EvidenceDocument, holders: &BTreeSet<&str>) -> BTreeSet<&'d str> {
    if holders.is_empty() {
        return BTreeSet::new();
    }
    let mut by_generation: BTreeMap<(u32, u32), &str> = BTreeMap::new();
    for rec in &doc.processes {
        by_generation
            .entry((rec.pid, rec.generation))
            .or_insert(rec.id.as_str());
    }
    doc.processes
        .iter()
        .filter(|rec| holders.contains(rec.id.as_str()))
        .filter_map(|rec| {
            let next = rec.generation.checked_add(1)?;
            by_generation
                .get(&(rec.pid, next))
                .copied()
                .filter(|id| *id != rec.id)
        })
        .collect()
}

/// The chain used for a process's roles, and the event indices of the execs attributed to
/// it.
///
/// `own` lists the process's completed execs (event index, ambiguous), ascending. The newest
/// entries of the runtime chain are the images of its newest execs, one each, back to the
/// chain's last elided marker; the entries of ambiguous execs among them are dropped, since
/// the instance may not have made them. For an `heir` (the next instance of a PID whose
/// previous instance holds ambiguous records), the image it inherited is unknown, because it
/// may have made one of those records: its inherited entries become one `?` when the chain
/// is exact.
fn attributed_chain<'r>(
    chain: &'r [String],
    own: &[(usize, bool)],
    heir: bool,
) -> (Vec<&'r str>, Vec<usize>) {
    let tail = chain
        .iter()
        .rev()
        .take_while(|e| e.as_str() != CHAIN_ELIDED)
        .count();
    let paired = tail.min(own.len());
    let mut entries: Vec<&str> = Vec::with_capacity(chain.len());
    let first_paired = chain.len().saturating_sub(paired);
    let first_own = own.len().saturating_sub(paired);
    for (i, e) in chain.iter().enumerate() {
        let ambiguous = i >= first_paired
            && own
                .get(first_own + (i - first_paired))
                .is_some_and(|&(_, a)| a);
        if !ambiguous {
            entries.push(e.as_str());
        }
    }
    let exec_points: Vec<usize> = own.iter().filter(|(_, a)| !a).map(|&(i, _)| i).collect();
    if heir && chain_is_exact(&entries, exec_points.len()) {
        let inherited = entries.len().saturating_sub(exec_points.len());
        entries.splice(..inherited, [UNKNOWN]);
    }
    (entries, exec_points)
}

/// True when the role before each of a process's `execs` completed execs can be read from its
/// executable chain by dropping its last entries: the chain holds no elided entry and at
/// least `execs` entries. An elided entry (`...`) makes the chain inexact wherever it is: in
/// the middle (the runtime's per-chain bound keeps the first entry and the newest ones) or
/// first (its global chain budget keeps `["...", newest]` or `["..."]` alone), since the
/// entries dropped for earlier execs would then reach the marker or the empty launcher role.
/// An inexact chain is used whole: every operation of the process gets its final role, which
/// ends with the newest entry when it was kept.
fn chain_is_exact<S: AsRef<str>>(chain: &[S], execs: usize) -> bool {
    !chain.iter().any(|e| e.as_ref() == CHAIN_ELIDED) && execs <= chain.len()
}

/// Bounds a key field to [`MAX_TARGET_BYTES`].
fn bound(s: String, stats: &mut NormalizationStats) -> String {
    if s.len() <= MAX_TARGET_BYTES {
        return s;
    }
    stats.targets_truncated = stats.targets_truncated.saturating_add(1);
    let mut t = truncate_bytes(&s, MAX_TARGET_BYTES).to_string();
    t.push_str(TRUNCATED_MARK);
    t
}

// ----- classification -------------------------------------------------------------------

struct Mapped {
    kind: BehaviorKind,
    class: OpClass,
    target: String,
    argv: Option<Vec<String>>,
}

enum Class {
    Ignored,
    Unresolved,
    Mapped(Mapped),
}

fn mapped(kind: BehaviorKind, class: OpClass, target: String) -> Class {
    Class::Mapped(Mapped {
        kind,
        class,
        target,
        argv: None,
    })
}

fn classify(
    doc: &EvidenceDocument,
    rt: &Runtime,
    actors: &mut Actors<'_>,
    op: &Op,
    opts: &NormalizationOptions,
    stats: &mut NormalizationStats,
) -> Class {
    use BehaviorKind as B;
    use OpClass as C;
    let norm = |p: &str, stats: &mut NormalizationStats| bound(normalize_path(p, opts), stats);
    let path = |stats: &mut NormalizationStats| op.path_str().map(|p| norm(p, stats));
    let file = |class: OpClass, stats: &mut NormalizationStats| match path(stats) {
        Some(t) => mapped(B::File, class, t),
        None => Class::Unresolved,
    };
    let net = |class: OpClass, local: bool, stats: &mut NormalizationStats| match &op.endpoint {
        Some(ep) => mapped(
            B::Network,
            class,
            bound(endpoint_target(ep, local, opts), stats),
        ),
        None => Class::Unresolved,
    };
    match op.kind {
        OpKind::Exec => {
            let target = path(stats)
                .or_else(|| op.exec.as_ref().map(|e| norm(&e.path, stats)))
                .unwrap_or_else(|| UNKNOWN.to_string());
            Class::Mapped(Mapped {
                kind: B::Exec,
                class: C::Exec,
                target,
                argv: op.exec.as_ref().map(|e| bounded_argv(&e.argv)),
            })
        }
        OpKind::Spawn => {
            let target = op
                .child
                .as_deref()
                .map(|c| actors.final_role(c, stats).to_string())
                .unwrap_or_else(|| UNKNOWN.to_string());
            mapped(B::Process, C::Spawn, target)
        }
        OpKind::Exit => mapped(B::Process, C::Exit, exit_code(doc, rt, op)),
        OpKind::Killed => {
            let signal = op
                .flags
                .iter()
                .find(|f| f.as_str() != "core_dumped")
                .cloned()
                .unwrap_or_else(|| UNKNOWN.to_string());
            let core = op.flags.iter().any(|f| f == "core_dumped");
            let target = if core {
                format!("{signal} core_dumped")
            } else {
                signal
            };
            mapped(B::Process, C::Killed, bound(target, stats))
        }
        OpKind::Ptrace => mapped(
            B::Process,
            C::Ptrace,
            bound(joined_flags(&op.flags, "|"), stats),
        ),
        OpKind::OpenRead => file(C::OpenRead, stats),
        OpKind::OpenWriteCapable => file(C::OpenWriteCapable, stats),
        OpKind::CreateNew => file(C::CreateNew, stats),
        OpKind::CreateOrTruncate => file(C::CreateOrTruncate, stats),
        OpKind::Truncate => file(C::Truncate, stats),
        OpKind::Unlink | OpKind::Rmdir => file(C::Delete, stats),
        OpKind::Mkdir => file(C::Mkdir, stats),
        OpKind::Chown => file(C::Chown, stats),
        OpKind::Chdir => file(C::Chdir, stats),
        OpKind::Chmod => match path(stats) {
            Some(p) => {
                let mode = op
                    .flags
                    .first()
                    .filter(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_digit()));
                let target = match mode {
                    Some(m) => format!("{p} mode={m}"),
                    None => p,
                };
                mapped(B::File, C::Chmod, bound(target, stats))
            }
            None => Class::Unresolved,
        },
        OpKind::Rename | OpKind::Link => {
            let from = path(stats);
            let to = op.path2.as_ref().map(|p| norm(&p.path, stats));
            if from.is_none() && to.is_none() {
                return Class::Unresolved;
            }
            let class = if op.kind == OpKind::Rename {
                C::Rename
            } else {
                C::Link
            };
            let target = format!(
                "{}{PAIR_SEPARATOR}{}",
                from.as_deref().unwrap_or(UNKNOWN),
                to.as_deref().unwrap_or(UNKNOWN)
            );
            mapped(B::File, class, bound(target, stats))
        }
        OpKind::Write => {
            if let Some(ep) = &op.endpoint {
                return mapped(
                    B::Network,
                    C::Send,
                    bound(endpoint_target(ep, false, opts), stats),
                );
            }
            // Only a completed write with a positive byte count is a confirmed write; a
            // completed zero-byte write changes nothing and is not a behavior.
            if op.outcome == Outcome::Completed && !op.bytes.is_some_and(|b| b > 0) {
                return Class::Ignored;
            }
            file(C::Write, stats)
        }
        OpKind::Probe => {
            if op.is_library_probe() {
                match path(stats) {
                    Some(t) => mapped(B::Library, C::Probe, t),
                    None => Class::Unresolved,
                }
            } else {
                file(C::Probe, stats)
            }
        }
        OpKind::MapLibrary => match path(stats) {
            Some(t) => mapped(B::Library, C::Load, t),
            None => Class::Unresolved,
        },
        OpKind::MapExecWritable => {
            let target = path(stats).unwrap_or_else(|| ANONYMOUS_TARGET.to_string());
            mapped(B::Memory, C::MapExecWritable, target)
        }
        OpKind::ProtectExecWritable => mapped(
            B::Memory,
            C::ProtectExecWritable,
            ANONYMOUS_TARGET.to_string(),
        ),
        OpKind::Signal => {
            let delivered = doc
                .events
                .get(op.event_index)
                .filter(|e| e.id == op.event)
                .is_some_and(|e| e.kind == EventKind::Signal);
            if delivered {
                let sig = op
                    .flags
                    .first()
                    .cloned()
                    .unwrap_or_else(|| UNKNOWN.to_string());
                mapped(B::Signal, C::SignalReceived, bound(sig, stats))
            } else {
                mapped(
                    B::Signal,
                    C::SignalSent,
                    bound(joined_flags(&op.flags, "|"), stats),
                )
            }
        }
        OpKind::SetCredentials => {
            let name = doc
                .events
                .get(op.event_index)
                .filter(|e| e.id == op.event)
                .map(|e| e.name.as_str())
                .unwrap_or(UNKNOWN);
            let target = format!("{name} {}", op.flags.join(","));
            mapped(B::Credential, C::SetCredentials, bound(target, stats))
        }
        OpKind::Connect => net(C::Connect, false, stats),
        OpKind::Send => net(C::Send, false, stats),
        OpKind::Bind => net(C::Bind, true, stats),
        OpKind::Listen => net(C::Listen, true, stats),
        OpKind::Accept => net(C::Accept, true, stats),
        OpKind::Read | OpKind::Recv | OpKind::Socket | OpKind::SockOptResult | OpKind::Other => {
            Class::Ignored
        }
    }
}

fn joined_flags(flags: &[String], sep: &str) -> String {
    if flags.is_empty() {
        UNKNOWN.to_string()
    } else {
        flags.join(sep)
    }
}

/// Exit code of an `Exit` op: from the process record when it names this event, else the
/// event's first integer argument, else `?`.
fn exit_code(doc: &EvidenceDocument, rt: &Runtime, op: &Op) -> String {
    rt.process(&op.process)
        .and_then(|p| p.exit.as_ref())
        .filter(|x| x.event == op.event)
        .and_then(|x| x.code)
        .map(i64::from)
        .or_else(|| {
            doc.events
                .get(op.event_index)
                .filter(|e| e.id == op.event)
                .and_then(|e| e.args.first())
                .and_then(Arg::as_int)
        })
        .map(|c| c.to_string())
        .unwrap_or_else(|| UNKNOWN.to_string())
}

/// Normalized endpoint target: `family:address[:port]` (IPv6 bracketed). For local
/// endpoints (bind/listen/accept) port 0, the kernel-assigned ephemeral port, is dropped.
/// Unix socket paths are path-normalized; netlink port IDs other than 0 (the kernel) are
/// replaced by `<pid>`.
pub(crate) fn endpoint_target(ep: &Endpoint, local: bool, opts: &NormalizationOptions) -> String {
    match ep.family.as_str() {
        "inet" | "inet6" => {
            let port = if local && ep.port == Some(0) {
                None
            } else {
                ep.port
            };
            Endpoint {
                family: ep.family.clone(),
                address: ep.address.clone(),
                port,
            }
            .key()
        }
        "unix" => {
            let address = if ep.address.starts_with('/') {
                normalize_path(&ep.address, opts)
            } else if let Some(rest) = ep.address.strip_prefix('@')
                && rest.starts_with('/')
            {
                format!("@{}", normalize_path(rest, opts))
            } else {
                ep.address.clone()
            };
            format!("unix:{address}")
        }
        "netlink" => {
            let address: Vec<String> = ep
                .address
                .split(',')
                .map(|part| match part.strip_prefix("pid=") {
                    Some(n)
                        if n != "0" && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) =>
                    {
                        format!("pid={}", crate::paths::PID_PLACEHOLDER)
                    }
                    _ => part.to_string(),
                })
                .collect();
            format!("netlink:{}", address.join(","))
        }
        _ => ep.key(),
    }
}

fn bounded_argv(argv: &[String]) -> Vec<String> {
    let mut out: Vec<String> = argv
        .iter()
        .take(MAX_ARGV_ITEMS)
        .map(|a| truncate_bytes(a, MAX_ARGV_ITEM_BYTES).to_string())
        .collect();
    if argv.len() > MAX_ARGV_ITEMS {
        out.push("...".to_string());
    }
    out
}

/// Exit status text of a process record.
pub(crate) fn exit_status(exit: Option<&ProcessExit>) -> String {
    match exit {
        None => "not_observed".to_string(),
        Some(x) => match x.kind {
            ExitKind::Exited => format!(
                "exited {}",
                x.code
                    .map_or_else(|| UNKNOWN.to_string(), |c| c.to_string())
            ),
            ExitKind::Killed => {
                let sig = x.signal.as_deref().unwrap_or(UNKNOWN);
                if x.core_dumped {
                    format!("killed {sig} core_dumped")
                } else {
                    format!("killed {sig}")
                }
            }
            ExitKind::Unknown => "unknown".to_string(),
        },
    }
}

fn role_exits(
    rt: &Runtime,
    actors: &mut Actors<'_>,
    stats: &mut NormalizationStats,
) -> Vec<RoleExits> {
    let mut by_role: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for p in &rt.processes {
        by_role
            .entry(actors.final_role(&p.id, stats).to_string())
            .or_default()
            .insert(exit_status(p.exit.as_ref()));
    }
    by_role
        .into_iter()
        .map(|(role, statuses)| RoleExits {
            role,
            statuses: statuses.into_iter().collect(),
        })
        .collect()
}

// ----- accumulation ---------------------------------------------------------------------

struct VarAcc {
    outcome: Outcome,
    count: u64,
    events: Vec<String>,
    omitted: u64,
}

impl VarAcc {
    fn new(op: &Op, max_refs: usize) -> Self {
        let mut v = Self {
            outcome: op.outcome,
            count: 0,
            events: Vec::new(),
            omitted: 0,
        };
        v.bump(op, max_refs);
        v
    }

    fn bump(&mut self, op: &Op, max_refs: usize) {
        self.count = self.count.saturating_add(1);
        if self.events.len() < max_refs {
            self.events.push(op.event.clone());
        } else {
            self.omitted = self.omitted.saturating_add(1);
        }
    }
}

type VariantKey = (&'static str, Option<String>);

struct KeyAcc {
    variants: BTreeMap<VariantKey, VarAcc>,
    argv: Option<Vec<String>>,
}

struct Accumulator {
    map: BTreeMap<BehaviorKey, KeyAcc>,
    lines: usize,
    max_lines: usize,
    max_refs: usize,
    truncated: bool,
}

impl Accumulator {
    /// Adds one operation. Returns false when it was dropped because of `max_lines`.
    fn add(&mut self, key: BehaviorKey, op: &Op, argv: Option<Vec<String>>) -> bool {
        let vkey: VariantKey = (outcome_str(op.outcome), op.errno.clone());
        let (lines, max_lines, max_refs) = (self.lines, self.max_lines, self.max_refs);
        if let Some(k) = self.map.get_mut(&key) {
            if let Some(v) = k.variants.get_mut(&vkey) {
                v.bump(op, max_refs);
                return true;
            }
            if lines >= max_lines {
                self.truncated = true;
                return false;
            }
            k.variants.insert(vkey, VarAcc::new(op, max_refs));
            if k.argv.is_none() {
                k.argv = argv;
            }
            self.lines = lines.saturating_add(1);
            return true;
        }
        if lines >= max_lines {
            self.truncated = true;
            return false;
        }
        let mut variants = BTreeMap::new();
        variants.insert(vkey, VarAcc::new(op, max_refs));
        self.map.insert(key, KeyAcc { variants, argv });
        self.lines = lines.saturating_add(1);
        true
    }

    fn finish(self) -> Vec<Behavior> {
        self.map
            .into_iter()
            .map(|(key, k)| Behavior {
                key,
                variants: k
                    .variants
                    .into_iter()
                    .map(|((_, errno), v)| Variant {
                        outcome: v.outcome,
                        errno,
                        count: v.count,
                        events: v.events,
                        events_omitted: v.omitted,
                    })
                    .collect(),
                argv: k.argv,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ep(family: &str, address: &str, port: Option<u16>) -> Endpoint {
        Endpoint {
            family: family.into(),
            address: address.into(),
            port,
        }
    }

    #[test]
    fn endpoints() {
        let o = NormalizationOptions::default();
        assert_eq!(
            endpoint_target(&ep("inet", "127.0.0.1", Some(7070)), false, &o),
            "inet:127.0.0.1:7070"
        );
        assert_eq!(
            endpoint_target(&ep("inet", "0.0.0.0", Some(0)), true, &o),
            "inet:0.0.0.0"
        );
        assert_eq!(
            endpoint_target(&ep("inet", "0.0.0.0", Some(0)), false, &o),
            "inet:0.0.0.0:0"
        );
        assert_eq!(
            endpoint_target(&ep("inet6", "::1", Some(443)), false, &o),
            "inet6:[::1]:443"
        );
        assert_eq!(
            endpoint_target(&ep("inet", "0.0.0.0", Some(8080)), true, &o),
            "inet:0.0.0.0:8080"
        );
        assert_eq!(
            endpoint_target(&ep("unix", "/tmp/app-a1b2c3d4.sock", None), false, &o),
            "unix:/tmp/app-<tmp>.sock"
        );
        assert_eq!(
            endpoint_target(&ep("unix", "@/tmp/dbus-k3Jd9aXy", None), false, &o),
            "unix:@/tmp/dbus-<tmp>"
        );
        assert_eq!(
            endpoint_target(&ep("unix", "@abstract", None), false, &o),
            "unix:@abstract"
        );
        assert_eq!(
            endpoint_target(&ep("netlink", "pid=4242,groups=1", None), false, &o),
            "netlink:pid=<pid>,groups=1"
        );
        assert_eq!(
            endpoint_target(&ep("netlink", "pid=0", None), false, &o),
            "netlink:pid=0"
        );
        assert_eq!(
            endpoint_target(&ep("other", "AF_PACKET", None), false, &o),
            "other:AF_PACKET"
        );
    }

    #[test]
    fn argv_bounds() {
        let at_limit: Vec<String> = (0..MAX_ARGV_ITEMS).map(|i| i.to_string()).collect();
        assert_eq!(bounded_argv(&at_limit).len(), MAX_ARGV_ITEMS);
        let over: Vec<String> = (0..=MAX_ARGV_ITEMS).map(|i| i.to_string()).collect();
        let b = bounded_argv(&over);
        assert_eq!(b.len(), MAX_ARGV_ITEMS + 1);
        assert_eq!(b.last().map(String::as_str), Some("..."));
        let long = "x".repeat(MAX_ARGV_ITEM_BYTES + 1);
        assert_eq!(bounded_argv(&[long])[0].len(), MAX_ARGV_ITEM_BYTES);
    }

    #[test]
    fn bound_marks_truncation() {
        let mut s = NormalizationStats::default();
        assert_eq!(
            bound("a".repeat(MAX_TARGET_BYTES), &mut s).len(),
            MAX_TARGET_BYTES
        );
        assert_eq!(s.targets_truncated, 0);
        let t = bound("a".repeat(MAX_TARGET_BYTES + 1), &mut s);
        assert!(t.ends_with(TRUNCATED_MARK));
        assert_eq!(s.targets_truncated, 1);
    }

    /// A root that executes 32 programs totalling the 4096-byte chain bound, then spawns
    /// `children` processes that inherit the chain, open one file and exit.
    fn chain_fanout(children: u32) -> (EvidenceDocument, Runtime) {
        let mut text = String::new();
        for k in 0..32 {
            let prog = format!("/d{k:02}{}/prog", "x".repeat(119));
            text.push_str(&format!(
                "100  1.{k:06} execve(\"{prog}\", [\"x\"], 0x1 /* 0 vars */) = 0\n"
            ));
        }
        for i in 0..children {
            let c = 1000 + i;
            text.push_str(&format!(
                "100  2.000000 clone(child_stack=NULL, flags=SIGCHLD, child_tidptr=0x7f) = {c}\n\
                 {c}  2.000001 openat(AT_FDCWD, \"/srv/d\", O_RDONLY) = -1 ENOENT (x)\n\
                 {c}  2.000002 exit_group(0) = ?\n{c}  2.000003 +++ exited with 0 +++\n"
            ));
        }
        let doc = runfoil_strace::import_bytes(
            text.as_bytes(),
            &runfoil_strace::ImportOptions::default(),
        );
        let rt = runfoil_runtime::reconstruct(&doc, &AnalysisLimits::default());
        (doc, rt)
    }

    /// Builds every role normalization would build: the actor of each op and every final
    /// role. Returns (trie nodes, role bytes held).
    fn role_footprint((doc, rt): &(EvidenceDocument, Runtime)) -> (usize, usize) {
        let mut stats = NormalizationStats::default();
        let mut actors = Actors::new(doc, rt, &NormalizationOptions::default());
        for op in &rt.ops {
            actors.actor_at(op, false, &mut stats);
        }
        for p in &rt.processes {
            actors.final_role(&p.id, &mut stats);
        }
        (actors.nodes.len(), actors.role_bytes())
    }

    #[test]
    fn chains_with_elided_entries_are_inexact() {
        let chain = |e: &[&str]| e.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert!(chain_is_exact(&chain(&["/a", "/b"]), 2));
        assert!(!chain_is_exact(&chain(&["/a", "/b"]), 3));
        assert!(chain_is_exact(&chain(&[]), 0));
        // The runtime's global chain budget forms.
        assert!(!chain_is_exact(&chain(&["...", "/b"]), 0));
        assert!(!chain_is_exact(&chain(&["...", "/b"]), 1));
        assert!(!chain_is_exact(&chain(&["..."]), 0));
        // The per-chain bound form.
        assert!(!chain_is_exact(&chain(&["/a", "...", "/y"]), 1));
    }

    /// The runtime's global chain budget replaces a chain by `["...", newest]` (or `["..."]`
    /// when the newest entry is long). Every operation of such a process, before and after its
    /// own exec and the exec itself, uses that final role: never a prefix that drops the newest
    /// entry (`...` alone or the empty launcher role) and never an image the chain no longer
    /// holds.
    #[test]
    fn budget_elided_chains_use_the_final_role() {
        let text = "\
100  1.000001 execve(\"/bin/sh\", [\"sh\"], 0x1 /* 0 vars */) = 0
100  1.000002 clone(child_stack=NULL, flags=SIGCHLD, child_tidptr=0x7f) = 101
101  1.000003 openat(AT_FDCWD, \"/etc/before\", O_RDONLY) = -1 ENOENT (x)
101  1.000004 execve(\"/usr/bin/curl\", [\"curl\"], 0x1 /* 0 vars */) = 0
101  1.000005 openat(AT_FDCWD, \"/etc/after\", O_RDONLY) = -1 ENOENT (x)
101  1.000006 execve(\"/usr/bin/env\", [\"env\"], 0x1 /* 0 vars */) = 0
101  1.000007 exit_group(0) = ?
101  1.000008 +++ exited with 0 +++
100  1.000009 clone(child_stack=NULL, flags=SIGCHLD, child_tidptr=0x7f) = 102
102  1.000010 execve(\"/usr/bin/x\", [\"x\"], 0x1 /* 0 vars */) = 0
102  1.000011 openat(AT_FDCWD, \"/etc/x\", O_RDONLY) = -1 ENOENT (x)
102  1.000012 exit_group(0) = ?
102  1.000013 +++ exited with 0 +++
100  1.000014 exit_group(0) = ?
100  1.000015 +++ exited with 0 +++
";
        let doc = runfoil_strace::import_bytes(
            text.as_bytes(),
            &runfoil_strace::ImportOptions::default(),
        );
        let mut rt = runfoil_runtime::reconstruct(&doc, &AnalysisLimits::default());
        assert_eq!(
            rt.processes[1].exe_chain,
            vec!["/bin/sh", "/usr/bin/curl", "/usr/bin/env"]
        );
        // What the runtime emits once the budget is exhausted.
        rt.processes[1].exe_chain = vec!["...".into(), "/usr/bin/env".into()];
        rt.processes[1].role = "...>/usr/bin/env".into();
        rt.processes[2].exe_chain = vec!["...".into()];
        rt.processes[2].role = "...".into();
        let mut stats = NormalizationStats::default();
        let mut actors = Actors::new(&doc, &rt, &NormalizationOptions::default());
        for (proc, role) in [("p2", "...>/usr/bin/env"), ("p3", "...")] {
            let ops: Vec<&Op> = rt.ops.iter().filter(|o| o.process == proc).collect();
            assert!(ops.iter().any(|o| o.kind == OpKind::Exec), "{proc}");
            for op in ops {
                assert_eq!(
                    actors.actor_at(op, false, &mut stats),
                    role,
                    "{proc} {}",
                    op.event
                );
            }
            assert_eq!(actors.final_role(proc, &mut stats), role);
        }
        // The spawn targets and exits use the same roles.
        let n = normalize(
            &doc,
            &rt,
            &NormalizationOptions::default(),
            &AnalysisLimits::default(),
        );
        let spawned: Vec<&str> = n
            .behaviors
            .iter()
            .filter(|b| b.key.op == OpClass::Spawn)
            .map(|b| b.key.target.as_str())
            .collect();
        assert_eq!(spawned, vec!["...", "...>/usr/bin/env"]);
        let roles: Vec<&str> = n.exits.iter().map(|e| e.role.as_str()).collect();
        assert_eq!(roles, vec!["...", "...>/usr/bin/env", "/bin/sh"]);
        for b in &n.behaviors {
            assert!(!b.key.actor.contains("/usr/bin/curl"), "{:?}", b.key);
            if b.key.target.starts_with("/etc/") && b.key.target != "/etc/x" {
                assert_eq!(b.key.actor, "...>/usr/bin/env", "{:?}", b.key);
            }
        }
    }

    #[test]
    fn roles_are_interned_per_distinct_chain_not_per_process() {
        let few = chain_fanout(10);
        let many = chain_fanout(2000);
        assert_eq!(many.1.processes.len(), 2001);
        assert!(!many.1.truncated);
        let (nodes_few, bytes_few) = role_footprint(&few);
        let (nodes_many, bytes_many) = role_footprint(&many);
        // One trie path for the one chain: the empty root plus 32 entries, however many
        // processes inherit it.
        assert_eq!(nodes_few, 33);
        assert_eq!(nodes_many, 33);
        // Role strings exist once per prefix in use (the 32 exec actors and the full
        // chain), independent of the number of processes: at most 33 prefixes of at most
        // 4096 bytes plus separators. Materializing every prefix per process, as before,
        // would hold about 2001 * 33 prefixes (~135 MB) here.
        assert_eq!(bytes_few, bytes_many);
        assert!(bytes_many <= 33 * (4096 + 32), "{bytes_many}");
    }

    #[test]
    fn exit_statuses() {
        assert_eq!(exit_status(None), "not_observed");
        let mut x = ProcessExit {
            kind: ExitKind::Exited,
            code: Some(3),
            signal: None,
            core_dumped: false,
            event: "e1".into(),
        };
        assert_eq!(exit_status(Some(&x)), "exited 3");
        x.code = None;
        assert_eq!(exit_status(Some(&x)), "exited ?");
        x.kind = ExitKind::Killed;
        x.signal = Some("SIGSEGV".into());
        x.core_dumped = true;
        assert_eq!(exit_status(Some(&x)), "killed SIGSEGV core_dumped");
        x.kind = ExitKind::Unknown;
        assert_eq!(exit_status(Some(&x)), "unknown");
    }
}
