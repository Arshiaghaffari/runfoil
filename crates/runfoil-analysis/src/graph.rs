//! Process and resource graph (`runfoil-graph/1`).
//!
//! Nodes are capture-scoped process instances, program images, files, network endpoints and
//! shared libraries. Edges connect a process to what it acted on (or a parent to the child it
//! spawned) and are anchored to the event IDs that establish them.
//!
//! # Node IDs
//!
//! | Kind | ID | Label |
//! | --- | --- | --- |
//! | `process` | `proc:p<N>` | `p<N> pid <pid>[#gen] <image> [<exit>]`; `<image>` is the runtime's resolved last image (never the empty path argument of `execveat(fd, "", ..., AT_EMPTY_PATH)`), `<image> (inherited)` without an own exec, or `? (image unknown)`. An exec recorded as ambiguous after PID reuse (importer note `ambiguous_pid_reuse`) is not the instance's image: the label shows the image before it, followed by `(a later exec record is ambiguous)`, and the next instance of that PID, which may have made it, shows `? (image unknown)` until its own exec |
//! | `process` (unknown parent) | `proc:unknown-parent-of:p<N>` | explicit "parent not observed" text |
//! | `process` (signal/ptrace target outside the capture) | `proc:pid:<pid>` | `pid <pid> (no instance in capture)` |
//! | `executable` | `exe:<path>` | path |
//! | `file` | `file:<path>` | path |
//! | `library` | `lib:<path>` (file name `*.so`, `*.so.<digits>`) | path |
//! | `endpoint` | `ep:<family>:<address>[:<port>]` | the same key |
//!
//! # Edges
//!
//! Edges are aggregated by `(from, to, kind, relation, outcome)`; `events` lists the
//! anchoring events in event order (at most `max_refs_per_finding`, `event_count` counts
//! all). Edge IDs are `ed<N>`, numbered in output order: by first anchoring event, then
//! kind, endpoints, relation and outcome. `relation` is `direct` (literally recorded),
//! `derived` (descriptor table, cwd or PID-to-instance resolution), `correlated` or
//! `unknown`; an edge anchored to a record that is ambiguous after PID reuse (importer note
//! `ambiguous_pid_reuse`: the older instance, where the evidence lists it, or the new child
//! may have made it) has relation `unknown`. Spawn edges come from the process records
//! (`parent.event` anchors them); a
//! process without a known parent gets an explicit unknown-parent node and a `spawned`
//! edge with relation `unknown`, anchored to its first event. Thread clones never create
//! process nodes or spawn edges. An in-kernel transfer (`sendfile`, `copy_file_range`,
//! `splice`, `tee`) adds a `read` edge to its source file next to the edge for its
//! destination.
//!
//! # Bounds
//!
//! At most `max_graph_nodes` nodes and `max_graph_edges` edges are kept; anything beyond is
//! omitted, `truncated` is set and a note (`node_limit`, `edge_limit`) is recorded.
//! Elements are admitted in a deterministic order (process records first, then events in
//! source order), so a truncated graph is still deterministic.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use runfoil_core::limits::AnalysisLimits;
use runfoil_core::text::escape_dot;
use runfoil_core::version::{GRAPH_FORMAT, GRAPH_FORMAT_VERSION};
use runfoil_core::{
    Event, EventKind, EvidenceDocument, ExitKind, Outcome, ProcessRecord, Relation,
};
use runfoil_runtime::{Op, OpKind, ResolvedPath, Runtime, is_library_path};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::util::{
    CHAIN_ELIDED, CHAIN_UNKNOWN, EventIndex, cap_usize, chain_image_before, is_ambiguous_record,
};

/// Machine-readable note codes that can appear in [`Graph::notes`].
pub mod notes {
    /// `max_graph_nodes` was reached; further nodes (and their edges) were omitted.
    pub const NODE_LIMIT: &str = "node_limit";
    /// `max_graph_edges` was reached; further edges were omitted.
    pub const EDGE_LIMIT: &str = "edge_limit";
    /// At least one edge has more anchoring events than `max_refs_per_finding`; its
    /// `events` list is cut and `event_count` gives the total.
    pub const EDGE_EVENTS_TRUNCATED: &str = "edge_events_truncated";
    /// The runtime reconstruction hit one of its own bounds (descriptor tables, paths,
    /// executable chains); some edges may be missing or less resolved.
    pub const RUNTIME_TRUNCATED: &str = "runtime_truncated";
}

/// The `runfoil-graph/1` document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Graph {
    /// Always `runfoil-graph`.
    pub format: String,
    /// Always 1.
    pub format_version: u32,
    /// Capture the graph was derived from. Node and edge IDs are meaningful only inside it.
    pub capture_id: String,
    /// True when a node or edge limit omitted part of the graph.
    pub truncated: bool,
    /// Limits in force while the graph was built.
    pub limits: GraphLimits,
    /// Sorted, unique note codes (see [`notes`]).
    pub notes: Vec<String>,
    /// Nodes, sorted by kind then ID.
    pub nodes: Vec<Node>,
    /// Edges, in ID order (see the module documentation).
    pub edges: Vec<Edge>,
}

/// Limits applied while building a graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphLimits {
    /// Maximum nodes (`AnalysisLimits::max_graph_nodes`).
    pub max_graph_nodes: u64,
    /// Maximum edges (`AnalysisLimits::max_graph_edges`).
    pub max_graph_edges: u64,
    /// Maximum event IDs listed per edge (`AnalysisLimits::max_refs_per_finding`).
    pub max_events_per_edge: u32,
}

/// A graph node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    /// Deterministic ID (`proc:p1`, `file:/etc/hosts`, `ep:inet:127.0.0.1:80`, ...).
    pub id: String,
    /// Node kind.
    pub kind: NodeKind,
    /// Human-readable label. Contains untrusted text (paths); render it only through
    /// `runfoil_core::text` helpers.
    pub label: String,
}

/// Kind of a graph node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    /// A capture-scoped process instance (or an explicitly unknown one).
    Process,
    /// A program image passed to `execve`/`execveat`.
    Executable,
    /// A file or directory path.
    File,
    /// A socket address.
    Endpoint,
    /// A shared library path (`*.so`, `*.so.<digits>`).
    Library,
}

impl NodeKind {
    /// The snake_case name used in serialized output.
    pub fn as_str(self) -> &'static str {
        match self {
            NodeKind::Process => "process",
            NodeKind::Executable => "executable",
            NodeKind::File => "file",
            NodeKind::Endpoint => "endpoint",
            NodeKind::Library => "library",
        }
    }

    fn prefix(self) -> &'static str {
        match self {
            NodeKind::Process => "proc",
            NodeKind::Executable => "exe",
            NodeKind::File => "file",
            NodeKind::Endpoint => "ep",
            NodeKind::Library => "lib",
        }
    }

    fn dot_shape(self) -> &'static str {
        match self {
            NodeKind::Process => "box",
            NodeKind::Executable => "component",
            NodeKind::File => "note",
            NodeKind::Endpoint => "ellipse",
            NodeKind::Library => "folder",
        }
    }
}

/// A graph edge, anchored to at least one event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Edge {
    /// `ed<N>`, deterministic for identical input.
    pub id: String,
    /// Source node ID (a process node).
    pub from: String,
    /// Target node ID.
    pub to: String,
    /// What the source did to the target.
    pub kind: EdgeKind,
    /// Evidence strength of the link between the event and the target.
    pub relation: Relation,
    /// Outcome of the anchoring events (edges with different outcomes are kept apart).
    pub outcome: Outcome,
    /// Anchoring event IDs in event order (at most `limits.max_events_per_edge`).
    pub events: Vec<String>,
    /// Number of anchoring events, including those not listed.
    pub event_count: u64,
}

/// Kind of a graph edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    /// Parent process created the child process instance.
    Spawned,
    /// Process executed (or attempted to execute) a program image.
    Executed,
    /// Read-only open.
    Opened,
    /// Open with a write-capable access mode (not a write).
    OpenedWritable,
    /// New file or directory established (`O_CREAT|O_EXCL`, `mknod`, `mkdir`).
    Created,
    /// `creat` / `O_CREAT` without `O_EXCL`: created or truncated (unknown which).
    CreatedOrTruncated,
    /// Read-family call on a descriptor resolved to the file, or the source of an in-kernel
    /// transfer (`sendfile`, `copy_file_range`, `splice`, `tee`).
    Read,
    /// Write-family call on a descriptor resolved to the file.
    Wrote,
    /// Existence/metadata probe (stat/access/readlink) or loader search step.
    Probed,
    /// `unlink`/`rmdir`.
    Deleted,
    /// Rename source.
    RenamedFrom,
    /// Rename destination.
    RenamedOnto,
    /// New name created by `link`/`symlink`.
    Linked,
    /// `chmod` family.
    ChangedMode,
    /// `chown` family.
    ChangedOwner,
    /// `truncate`/`ftruncate`.
    Truncated,
    /// `chdir`/`fchdir`.
    ChangedDirectory,
    /// `connect`.
    Connected,
    /// `bind`.
    Bound,
    /// `listen`.
    Listened,
    /// `accept`/`accept4` on a listening socket bound to the endpoint.
    Accepted,
    /// Data sent to the endpoint (send family or write on a connected socket).
    Sent,
    /// Data received from the endpoint (recv family or read on a connected socket).
    Received,
    /// Shared library loaded.
    Loaded,
    /// File mapped writable and executable.
    MappedWritableExecutable,
    /// Signal sent to a process (`kill`, `tkill`, `tgkill`, ...).
    Signaled,
    /// `ptrace` request aimed at a process.
    Traced,
}

impl EdgeKind {
    /// The snake_case name used in serialized output.
    pub fn as_str(self) -> &'static str {
        match self {
            EdgeKind::Spawned => "spawned",
            EdgeKind::Executed => "executed",
            EdgeKind::Opened => "opened",
            EdgeKind::OpenedWritable => "opened_writable",
            EdgeKind::Created => "created",
            EdgeKind::CreatedOrTruncated => "created_or_truncated",
            EdgeKind::Read => "read",
            EdgeKind::Wrote => "wrote",
            EdgeKind::Probed => "probed",
            EdgeKind::Deleted => "deleted",
            EdgeKind::RenamedFrom => "renamed_from",
            EdgeKind::RenamedOnto => "renamed_onto",
            EdgeKind::Linked => "linked",
            EdgeKind::ChangedMode => "changed_mode",
            EdgeKind::ChangedOwner => "changed_owner",
            EdgeKind::Truncated => "truncated",
            EdgeKind::ChangedDirectory => "changed_directory",
            EdgeKind::Connected => "connected",
            EdgeKind::Bound => "bound",
            EdgeKind::Listened => "listened",
            EdgeKind::Accepted => "accepted",
            EdgeKind::Sent => "sent",
            EdgeKind::Received => "received",
            EdgeKind::Loaded => "loaded",
            EdgeKind::MappedWritableExecutable => "mapped_writable_executable",
            EdgeKind::Signaled => "signaled",
            EdgeKind::Traced => "traced",
        }
    }
}

fn outcome_str(o: Outcome) -> &'static str {
    match o {
        Outcome::Attempted => "attempted",
        Outcome::Completed => "completed",
        Outcome::Failed => "failed",
        Outcome::Pending => "pending",
        Outcome::Unknown => "unknown",
    }
}

fn relation_str(r: Relation) -> &'static str {
    match r {
        Relation::Direct => "direct",
        Relation::Derived => "derived",
        Relation::Correlated => "correlated",
        Relation::Unknown => "unknown",
    }
}

/// Builds the graph of `doc` from its reconstructed runtime state `rt`.
///
/// Never fails; malformed documents yield fewer nodes and edges. Output is deterministic
/// for identical input.
pub fn build(doc: &EvidenceDocument, rt: &Runtime, limits: &AnalysisLimits) -> Graph {
    let mut b = Builder::new(doc, limits);
    b.processes(rt);
    for op in &rt.ops {
        b.op(op);
    }
    if rt.truncated {
        b.notes.insert(notes::RUNTIME_TRUNCATED);
    }
    b.finish(limits)
}

impl Graph {
    /// The graph as a JSON value (the `runfoil-graph/1` document).
    pub fn to_json(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    /// Graphviz DOT rendering. Every node ID, label and edge label is escaped with
    /// [`escape_dot`]; the output contains no raw control characters.
    pub fn to_dot(&self) -> String {
        let mut out = String::new();
        let title = format!(
            "{GRAPH_FORMAT}/{GRAPH_FORMAT_VERSION} {}{}",
            self.capture_id,
            if self.truncated { " (truncated)" } else { "" }
        );
        out.push_str("digraph runfoil {\n");
        let _ = writeln!(
            out,
            "  graph [label=\"{}\", labelloc=t, rankdir=LR];",
            escape_dot(&title)
        );
        out.push_str("  node [fontname=\"monospace\", fontsize=10];\n");
        out.push_str("  edge [fontname=\"monospace\", fontsize=9];\n");
        for n in &self.nodes {
            let _ = writeln!(
                out,
                "  \"{}\" [label=\"{}\", shape={}];",
                escape_dot(&n.id),
                escape_dot(&n.label),
                n.kind.dot_shape()
            );
        }
        for e in &self.edges {
            let mut label = format!("{} {}", e.kind.as_str(), outcome_str(e.outcome));
            if e.relation != Relation::Direct {
                let _ = write!(label, " ({})", relation_str(e.relation));
            }
            if e.event_count > 1 {
                let _ = write!(label, " x{}", e.event_count);
            }
            let style = match e.outcome {
                Outcome::Completed => "solid",
                Outcome::Failed => "dashed",
                Outcome::Attempted | Outcome::Pending | Outcome::Unknown => "dotted",
            };
            let _ = writeln!(
                out,
                "  \"{}\" -> \"{}\" [label=\"{}\", style={}];",
                escape_dot(&e.from),
                escape_dot(&e.to),
                escape_dot(&label),
                style
            );
        }
        out.push_str("}\n");
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct EdgeKey {
    from: String,
    to: String,
    kind: EdgeKind,
    relation: Relation,
    outcome: Outcome,
}

struct EdgeAcc {
    first_seq: u64,
    events: Vec<String>,
    count: u64,
}

struct Builder<'a> {
    doc: &'a EvidenceDocument,
    index: EventIndex<'a>,
    max_nodes: usize,
    max_edges: usize,
    max_refs: usize,
    nodes: BTreeMap<String, Node>,
    edges: BTreeMap<EdgeKey, EdgeAcc>,
    notes: BTreeSet<&'static str>,
    truncated: bool,
    /// PID → process record indices, for signal/ptrace target resolution.
    by_pid: BTreeMap<u32, Vec<usize>>,
    /// Task ID → process record indices.
    by_task: BTreeMap<u32, Vec<usize>>,
}

impl<'a> Builder<'a> {
    fn new(doc: &'a EvidenceDocument, limits: &AnalysisLimits) -> Self {
        let mut by_pid: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
        let mut by_task: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
        for (i, p) in doc.processes.iter().enumerate() {
            by_pid.entry(p.pid).or_default().push(i);
            for &t in &p.tasks {
                let list = by_task.entry(t).or_default();
                if list.last() != Some(&i) {
                    list.push(i);
                }
            }
        }
        Self {
            doc,
            index: EventIndex::new(doc),
            max_nodes: cap_usize(limits.max_graph_nodes),
            max_edges: cap_usize(limits.max_graph_edges),
            max_refs: usize::try_from(limits.max_refs_per_finding).unwrap_or(usize::MAX),
            nodes: BTreeMap::new(),
            edges: BTreeMap::new(),
            notes: BTreeSet::new(),
            truncated: false,
            by_pid,
            by_task,
        }
    }

    /// Ensures a node exists; `None` when the node limit prevents adding it.
    fn node(
        &mut self,
        kind: NodeKind,
        key: &str,
        label: impl FnOnce() -> String,
    ) -> Option<String> {
        let id = format!("{}:{}", kind.prefix(), key);
        if self.nodes.contains_key(&id) {
            return Some(id);
        }
        if self.nodes.len() >= self.max_nodes {
            self.truncated = true;
            self.notes.insert(notes::NODE_LIMIT);
            return None;
        }
        self.nodes.insert(
            id.clone(),
            Node {
                id: id.clone(),
                kind,
                label: label(),
            },
        );
        Some(id)
    }

    fn edge(
        &mut self,
        from: &str,
        to: &str,
        kind: EdgeKind,
        relation: Relation,
        outcome: Outcome,
        ev: &Event,
    ) {
        // Which process instance made an ambiguous record is not established.
        let relation = if is_ambiguous_record(ev) {
            Relation::Unknown
        } else {
            relation
        };
        let key = EdgeKey {
            from: from.to_string(),
            to: to.to_string(),
            kind,
            relation,
            outcome,
        };
        if let Some(acc) = self.edges.get_mut(&key) {
            if acc.events.len() < self.max_refs {
                acc.events.push(ev.id.clone());
            } else {
                self.notes.insert(notes::EDGE_EVENTS_TRUNCATED);
            }
            acc.count = acc.count.saturating_add(1);
            return;
        }
        if self.edges.len() >= self.max_edges {
            self.truncated = true;
            self.notes.insert(notes::EDGE_LIMIT);
            return;
        }
        let mut events = Vec::new();
        if self.max_refs > 0 {
            events.push(ev.id.clone());
        } else {
            self.notes.insert(notes::EDGE_EVENTS_TRUNCATED);
        }
        self.edges.insert(
            key,
            EdgeAcc {
                first_seq: ev.seq,
                events,
                count: 1,
            },
        );
    }

    fn event_by_id(&self, id: &str) -> Option<&'a Event> {
        let doc = self.doc;
        self.index.get(id).and_then(|i| doc.events.get(i))
    }

    fn process_node(
        &mut self,
        rec: &ProcessRecord,
        rt: &Runtime,
        images: &ImageFacts<'_>,
    ) -> Option<String> {
        self.node(NodeKind::Process, &rec.id, || {
            process_label(rec, rt, images)
        })
    }

    /// Process nodes and spawn edges (from the process records).
    fn processes(&mut self, rt: &Runtime) {
        let doc = self.doc;
        let images = ImageFacts::new(doc, rt);
        for rec in &doc.processes {
            self.process_node(rec, rt, &images);
        }
        for rec in &doc.processes {
            let Some(child) = self.process_node(rec, rt, &images) else {
                continue;
            };
            let parent = rt
                .process(&rec.id)
                .and_then(|p| p.parent.as_deref())
                .and_then(|pid| doc.process(pid));
            match parent {
                Some(prec) => {
                    let Some(from) = self.process_node(prec, rt, &images) else {
                        continue;
                    };
                    let anchor = rec
                        .parent
                        .event
                        .as_deref()
                        .and_then(|e| self.event_by_id(e));
                    let (ev, relation) = match anchor {
                        Some(ev) => (Some(ev), rec.parent.relation),
                        // The link is recorded but its spawning event is not in the document.
                        None => (self.event_by_id(&rec.first_event), Relation::Unknown),
                    };
                    if let Some(ev) = ev {
                        self.edge(
                            &from,
                            &child,
                            EdgeKind::Spawned,
                            relation,
                            Outcome::Completed,
                            ev,
                        );
                    }
                }
                None => {
                    let Some(first) = self.event_by_id(&rec.first_event) else {
                        continue;
                    };
                    let starts_with_exec = first.kind == EventKind::Syscall
                        && matches!(first.name.as_str(), "execve" | "execveat");
                    let key = format!("unknown-parent-of:{}", rec.id);
                    let label = if starts_with_exec {
                        format!(
                            "parent of {} not observed (capture starts at its exec)",
                            rec.id
                        )
                    } else {
                        format!(
                            "unknown parent of {} (ancestry incomplete: first seen mid-life)",
                            rec.id
                        )
                    };
                    let Some(from) = self.node(NodeKind::Process, &key, || label) else {
                        continue;
                    };
                    self.edge(
                        &from,
                        &child,
                        EdgeKind::Spawned,
                        Relation::Unknown,
                        Outcome::Unknown,
                        first,
                    );
                }
            }
        }
    }

    fn path_edge(
        &mut self,
        from: &str,
        path: Option<&ResolvedPath>,
        kind: EdgeKind,
        op: &Op,
        ev: &Event,
    ) {
        let Some(p) = path else { return };
        let node_kind = if is_library_path(&p.path) {
            NodeKind::Library
        } else {
            NodeKind::File
        };
        if let Some(to) = self.node(node_kind, &p.path, || p.path.clone()) {
            self.edge(from, &to, kind, p.relation, op.outcome, ev);
        }
    }

    fn endpoint_edge(
        &mut self,
        from: &str,
        op: &Op,
        kind: EdgeKind,
        relation: Relation,
        ev: &Event,
    ) {
        let Some(ep) = &op.endpoint else { return };
        let key = ep.key();
        let label = key.clone();
        if let Some(to) = self.node(NodeKind::Endpoint, &key, || label) {
            self.edge(from, &to, kind, relation, op.outcome, ev);
        }
    }

    fn op(&mut self, op: &Op) {
        let doc = self.doc;
        let Some(ev) = doc.events.get(op.event_index) else {
            return;
        };
        let Some(from) = self
            .nodes
            .get(&format!("proc:{}", op.process))
            .map(|n| n.id.clone())
        else {
            return;
        };
        // Endpoint relation for data transfer: recorded on the event (direct) or taken from
        // the socket's connect/bind/accept (derived; the establishing event is in
        // `supporting`).
        let transfer_relation = if op.supporting.is_empty() {
            Relation::Direct
        } else {
            Relation::Derived
        };
        match op.kind {
            OpKind::Exec => {
                if let Some(p) = &op.path
                    && let Some(to) = self.node(NodeKind::Executable, &p.path, || p.path.clone())
                {
                    self.edge(&from, &to, EdgeKind::Executed, p.relation, op.outcome, ev);
                }
            }
            OpKind::OpenRead => self.path_edge(&from, op.path.as_ref(), EdgeKind::Opened, op, ev),
            OpKind::OpenWriteCapable => {
                self.path_edge(&from, op.path.as_ref(), EdgeKind::OpenedWritable, op, ev);
            }
            OpKind::CreateNew | OpKind::Mkdir => {
                self.path_edge(&from, op.path.as_ref(), EdgeKind::Created, op, ev);
            }
            OpKind::CreateOrTruncate => {
                self.path_edge(
                    &from,
                    op.path.as_ref(),
                    EdgeKind::CreatedOrTruncated,
                    op,
                    ev,
                );
            }
            OpKind::Read | OpKind::Recv => {
                if op.endpoint.is_some() {
                    self.endpoint_edge(&from, op, EdgeKind::Received, transfer_relation, ev);
                } else {
                    self.path_edge(&from, op.path.as_ref(), EdgeKind::Read, op, ev);
                }
            }
            OpKind::Write | OpKind::Send => {
                if op.endpoint.is_some() {
                    self.endpoint_edge(&from, op, EdgeKind::Sent, transfer_relation, ev);
                } else {
                    self.path_edge(&from, op.path.as_ref(), EdgeKind::Wrote, op, ev);
                }
            }
            OpKind::Probe => self.path_edge(&from, op.path.as_ref(), EdgeKind::Probed, op, ev),
            OpKind::Unlink | OpKind::Rmdir => {
                self.path_edge(&from, op.path.as_ref(), EdgeKind::Deleted, op, ev);
            }
            OpKind::Rename => {
                self.path_edge(&from, op.path.as_ref(), EdgeKind::RenamedFrom, op, ev);
                self.path_edge(&from, op.path2.as_ref(), EdgeKind::RenamedOnto, op, ev);
            }
            OpKind::Link => self.path_edge(&from, op.path2.as_ref(), EdgeKind::Linked, op, ev),
            OpKind::Chmod => self.path_edge(&from, op.path.as_ref(), EdgeKind::ChangedMode, op, ev),
            OpKind::Chown => {
                self.path_edge(&from, op.path.as_ref(), EdgeKind::ChangedOwner, op, ev);
            }
            OpKind::Truncate => {
                self.path_edge(&from, op.path.as_ref(), EdgeKind::Truncated, op, ev);
            }
            OpKind::Chdir => {
                self.path_edge(&from, op.path.as_ref(), EdgeKind::ChangedDirectory, op, ev);
            }
            OpKind::MapLibrary => self.path_edge(&from, op.path.as_ref(), EdgeKind::Loaded, op, ev),
            OpKind::MapExecWritable => {
                self.path_edge(
                    &from,
                    op.path.as_ref(),
                    EdgeKind::MappedWritableExecutable,
                    op,
                    ev,
                );
            }
            OpKind::Connect => {
                // A pending non-blocking connect that a later `getsockopt(SO_ERROR)` or a
                // connect failing with `EISCONN` resolved (the resolver is in `supporting`):
                // its outcome is derived from that later event, not recorded on this one.
                let relation = if op.outcome == ev.outcome {
                    Relation::Direct
                } else {
                    Relation::Derived
                };
                self.endpoint_edge(&from, op, EdgeKind::Connected, relation, ev);
            }
            OpKind::Bind => self.endpoint_edge(&from, op, EdgeKind::Bound, Relation::Direct, ev),
            OpKind::Listen => {
                self.endpoint_edge(&from, op, EdgeKind::Listened, Relation::Derived, ev);
            }
            OpKind::Accept => {
                self.endpoint_edge(&from, op, EdgeKind::Accepted, Relation::Derived, ev);
            }
            OpKind::Signal if ev.kind == EventKind::Syscall => {
                let by_task = ev.name == "tkill";
                // `pidfd_send_signal` names its target by a descriptor: the runtime resolves
                // the PID behind it (`pid:N` annotation, else the descriptor table).
                let pid = if ev.name == "pidfd_send_signal" {
                    op.pidfd_target
                } else {
                    ev.arg(0).and_then(runfoil_core::Arg::as_int)
                };
                self.pid_edge(&from, ev, pid, by_task, EdgeKind::Signaled, op.outcome);
            }
            OpKind::Ptrace => {
                let pid = ev.arg(1).and_then(runfoil_core::Arg::as_int);
                self.pid_edge(&from, ev, pid, false, EdgeKind::Traced, op.outcome);
            }
            _ => {}
        }
        // An in-kernel transfer (sendfile, copy_file_range, splice, tee) or a reflink clone
        // ioctl also reads its source descriptor's file.
        if (crate::classify::TRANSFER_CALLS.contains(&ev.name.as_str())
            && matches!(op.kind, OpKind::Write | OpKind::Send | OpKind::Other))
            || (ev.name == "ioctl" && crate::classify::is_reflink_clone(op))
        {
            self.path_edge(&from, op.path2.as_ref(), EdgeKind::Read, op, ev);
        }
    }

    /// Edge to the process instance a PID (an argument of `ev`) names, resolved to the
    /// instance alive at the event (derived), or to an explicit outside-the-capture node
    /// (unknown). No edge for a missing PID, or a process group target (0 or below).
    fn pid_edge(
        &mut self,
        from: &str,
        ev: &Event,
        pid: Option<i64>,
        by_task: bool,
        kind: EdgeKind,
        outcome: Outcome,
    ) {
        let Some(pid) = pid.and_then(|v| u32::try_from(v).ok()).filter(|v| *v > 0) else {
            return;
        };
        let candidates = if by_task {
            self.by_task.get(&pid)
        } else {
            self.by_pid.get(&pid)
        };
        let doc = self.doc;
        let alive = candidates.and_then(|list| {
            list.iter().rev().copied().find(|&i| {
                doc.processes
                    .get(i)
                    .is_some_and(|rec| self.alive_at(rec, ev.seq))
            })
        });
        let target = match alive.and_then(|i| doc.processes.get(i)) {
            Some(rec) => self
                .nodes
                .get(&format!("proc:{}", rec.id))
                .map(|n| (n.id.clone(), Relation::Derived)),
            None => self
                .node(NodeKind::Process, &format!("pid:{pid}"), || {
                    format!("pid {pid} (no instance in capture)")
                })
                .map(|id| (id, Relation::Unknown)),
        };
        if let Some((to, relation)) = target {
            self.edge(from, &to, kind, relation, outcome, ev);
        }
    }

    /// True when `rec` is alive at `seq`: from the spawn that returned its PID (or its first
    /// record, when earlier) to its termination record, as the diagnosis resolves senders.
    fn alive_at(&self, rec: &ProcessRecord, seq: u64) -> bool {
        let doc = self.doc;
        let seq_of = |id: &str| {
            self.index
                .get(id)
                .and_then(|i| doc.events.get(i))
                .map(|e| e.seq)
        };
        let first = seq_of(&rec.first_event);
        let spawn = rec.parent.event.as_deref().and_then(seq_of);
        let start = match (first, spawn) {
            (Some(a), Some(b)) => a.min(b),
            (a, b) => a.or(b).unwrap_or(0),
        };
        let end = rec
            .exit
            .as_ref()
            .and_then(|x| self.index.get(&x.event))
            .and_then(|i| doc.events.get(i))
            .map_or(u64::MAX, |e| e.seq);
        start <= seq && seq <= end
    }

    fn finish(self, limits: &AnalysisLimits) -> Graph {
        let mut nodes: Vec<Node> = self.nodes.into_values().collect();
        nodes.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.id.cmp(&b.id)));
        let mut edges: Vec<(EdgeKey, EdgeAcc)> = self.edges.into_iter().collect();
        edges.sort_by(|(ka, a), (kb, b)| {
            a.first_seq
                .cmp(&b.first_seq)
                .then_with(|| ka.kind.cmp(&kb.kind))
                .then_with(|| ka.cmp(kb))
        });
        let edges = edges
            .into_iter()
            .enumerate()
            .map(|(i, (k, acc))| Edge {
                id: format!("ed{}", i.saturating_add(1)),
                from: k.from,
                to: k.to,
                kind: k.kind,
                relation: k.relation,
                outcome: k.outcome,
                events: acc.events,
                event_count: acc.count,
            })
            .collect();
        Graph {
            format: GRAPH_FORMAT.to_string(),
            format_version: GRAPH_FORMAT_VERSION,
            capture_id: self.doc.capture.capture_id.clone(),
            truncated: self.truncated,
            limits: GraphLimits {
                max_graph_nodes: limits.max_graph_nodes,
                max_graph_edges: limits.max_graph_edges,
                max_events_per_edge: limits.max_refs_per_finding,
            },
            notes: self.notes.into_iter().map(str::to_string).collect(),
            nodes,
            edges,
        }
    }
}

/// Per-process exec facts for the image in process labels, from one pass over the ops.
#[derive(Default)]
struct ImageFacts<'a> {
    /// Completed execs per process instance: (all, those recorded as ambiguous after PID
    /// reuse). Ambiguous ones come last: they follow a clone entry after which the older
    /// instance has no unambiguous record.
    execs: BTreeMap<&'a str, (usize, usize)>,
    /// Next instances of a PID whose previous instance holds an ambiguous completed exec.
    heirs: BTreeSet<&'a str>,
}

impl<'a> ImageFacts<'a> {
    fn new(doc: &'a EvidenceDocument, rt: &'a Runtime) -> Self {
        let mut facts = Self::default();
        let mut holders: BTreeSet<&str> = BTreeSet::new();
        for op in &rt.ops {
            if op.kind != OpKind::Exec || op.outcome != Outcome::Completed {
                continue;
            }
            let ambiguous = doc
                .events
                .get(op.event_index)
                .is_some_and(is_ambiguous_record);
            let entry = facts.execs.entry(op.process.as_str()).or_default();
            entry.0 = entry.0.saturating_add(1);
            if ambiguous {
                entry.1 = entry.1.saturating_add(1);
                holders.insert(op.process.as_str());
            }
        }
        if !holders.is_empty() {
            let mut by_generation: BTreeMap<(u32, u32), &str> = BTreeMap::new();
            for rec in &doc.processes {
                by_generation
                    .entry((rec.pid, rec.generation))
                    .or_insert(rec.id.as_str());
            }
            for rec in &doc.processes {
                if holders.contains(rec.id.as_str())
                    && let Some(next) = rec
                        .generation
                        .checked_add(1)
                        .and_then(|g| by_generation.get(&(rec.pid, g)))
                {
                    facts.heirs.insert(next);
                }
            }
        }
        facts
    }
}

fn process_label(rec: &ProcessRecord, rt: &Runtime, images: &ImageFacts<'_>) -> String {
    let mut label = format!("{} pid {}", rec.id, rec.pid);
    if rec.generation > 0 {
        let _ = write!(label, "#{}", rec.generation);
    }
    let chain = rt
        .process(&rec.id)
        .map_or(&[][..], |p| p.exe_chain.as_slice());
    let (execs, ambiguous) = images
        .execs
        .get(rec.id.as_str())
        .copied()
        .unwrap_or_default();
    let image = if ambiguous > 0 {
        // The evidence lists ambiguous execs under this (older) instance; they are not its
        // image. Show the image before them.
        let suffix = "a later exec record is ambiguous";
        match chain_image_before(chain, ambiguous) {
            Some(before) if execs > ambiguous => format!("{before} ({suffix})"),
            Some(before) => format!("{before} (inherited; {suffix})"),
            None => format!("? (image unknown; {suffix})"),
        }
    } else if execs == 0 && images.heirs.contains(rec.id.as_str()) {
        // The ambiguous exec of the previous instance of this PID may have been this child's.
        "? (image unknown)".to_string()
    } else {
        // The runtime's resolved image chain is preferred over the record's executable, which
        // is the literal exec path argument (empty for `execveat(fd, "", ...,
        // AT_EMPTY_PATH)`).
        let own = execs > 0 || rec.executable.is_some();
        match chain.last() {
            Some(last) if !last.is_empty() && last != CHAIN_UNKNOWN && last != CHAIN_ELIDED => {
                if own {
                    last.clone()
                } else {
                    format!("{last} (inherited)")
                }
            }
            // The newest image is not established: an exec the runtime could not resolve (an
            // orphan resumed record, `execveat` on an unknown descriptor), or a process first
            // seen mid-life. The record's path argument does not name it either.
            Some(last) if last == CHAIN_UNKNOWN => "? (image unknown)".to_string(),
            // Elided by the runtime's chain budget, or no runtime state: the record's exec
            // path argument when it names a program.
            _ => match &rec.executable {
                Some(exe) if !exe.is_empty() => exe.clone(),
                _ => "? (image unknown)".to_string(),
            },
        }
    };
    let _ = write!(label, " {image}");
    let threads = rec.tasks.len().saturating_sub(1);
    if threads > 0 {
        let _ = write!(
            label,
            " +{threads} thread{}",
            if threads == 1 { "" } else { "s" }
        );
    }
    match &rec.exit {
        Some(x) => match x.kind {
            ExitKind::Exited => match x.code {
                Some(c) => {
                    let _ = write!(label, " [exited {c}]");
                }
                None => label.push_str(" [exited]"),
            },
            ExitKind::Killed => {
                let _ = write!(
                    label,
                    " [killed {}{}]",
                    x.signal.as_deref().unwrap_or("?"),
                    if x.core_dumped { ", core dumped" } else { "" }
                );
            }
            ExitKind::Unknown => label.push_str(" [termination unknown]"),
        },
        None => label.push_str(" [no exit observed]"),
    }
    label
}
