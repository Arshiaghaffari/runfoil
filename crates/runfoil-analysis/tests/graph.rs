//! Graph construction: process lineage, descriptor resolution, PID reuse, incomplete
//! ancestry, ordering, DOT escaping and bounds.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use common::*;
use runfoil_analysis::graph::{Edge, EdgeKind, Graph, NodeKind, notes};
use runfoil_core::limits::AnalysisLimits;
use runfoil_core::{Outcome, Relation};

fn edges<'a>(g: &'a Graph, from: &str, kind: EdgeKind) -> Vec<&'a Edge> {
    g.edges
        .iter()
        .filter(|e| e.from == from && e.kind == kind)
        .collect()
}

fn edge_to<'a>(g: &'a Graph, to: &str, kind: EdgeKind) -> &'a Edge {
    let v: Vec<&Edge> = g
        .edges
        .iter()
        .filter(|e| e.to == to && e.kind == kind)
        .collect();
    assert_eq!(v.len(), 1, "edges to {to} of kind {kind:?}: {:#?}", g.edges);
    v[0]
}

fn node_label<'a>(g: &'a Graph, id: &str) -> &'a str {
    &g.nodes
        .iter()
        .find(|n| n.id == id)
        .unwrap_or_else(|| panic!("no node {id}"))
        .label
}

#[test]
fn fork_creates_a_process_but_a_thread_does_not() {
    let mut d = Doc::new();
    let p = start(&mut d, 100, "/opt/app/bin/app");
    let fork = d.call(&p, "clone", clone_args(&["SIGCHLD"]), R::Ok(101));
    let c = d.child(101, &p, &fork);
    d.call(
        &p,
        "clone",
        clone_args(&[
            "CLONE_VM",
            "CLONE_FS",
            "CLONE_FILES",
            "CLONE_SIGHAND",
            "CLONE_THREAD",
        ]),
        R::Ok(102),
    );
    d.thread(&p, 102);
    let t_open = d.call_task(
        &p,
        102,
        "openat",
        openat_args("/var/lib/app/t.db", &["O_RDONLY"]),
        R::OkFd(5, "/var/lib/app/t.db"),
    );
    d.exit(&c, 0);
    d.exit(&p, 0);
    let (_, g) = d.graph();
    let procs: Vec<&str> = g
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Process)
        .map(|n| n.id.as_str())
        .collect();
    assert_eq!(
        procs,
        vec!["proc:p1", "proc:p2", "proc:unknown-parent-of:p1"]
    );
    let spawn = edge_to(&g, "proc:p2", EdgeKind::Spawned);
    assert_eq!(spawn.from, "proc:p1");
    assert_eq!(spawn.relation, Relation::Direct);
    assert_eq!(spawn.events, vec![fork]);
    assert_eq!(
        edges(&g, "proc:p1", EdgeKind::Spawned).len(),
        1,
        "the thread clone is no spawn"
    );
    // The thread's activity belongs to its process.
    let open = edge_to(&g, "file:/var/lib/app/t.db", EdgeKind::Opened);
    assert_eq!(open.from, "proc:p1");
    assert_eq!(open.events, vec![t_open]);
    let label = node_label(&g, "proc:p1");
    assert!(
        label.contains("pid 100") && label.contains("/opt/app/bin/app"),
        "{label}"
    );
    assert!(
        label.contains("+1 thread") && label.contains("[exited 0]"),
        "{label}"
    );
}

#[test]
fn failed_exec_is_a_failed_edge_rendered_dashed() {
    let mut d = Doc::new();
    let p = start(&mut d, 100, "/usr/bin/sh");
    let ex = d.call(
        &p,
        "execve",
        execve_args("/opt/missing/tool", &["tool"]),
        R::Err("ENOENT"),
    );
    d.exit(&p, 127);
    let (_, g) = d.graph();
    let e = edge_to(&g, "exe:/opt/missing/tool", EdgeKind::Executed);
    assert_eq!(e.outcome, Outcome::Failed);
    assert_eq!(e.events, vec![ex]);
    let ok = edge_to(&g, "exe:/usr/bin/sh", EdgeKind::Executed);
    assert_eq!(ok.outcome, Outcome::Completed);
    let dot = g.to_dot();
    assert!(
        dot.contains(
            "\"proc:p1\" -> \"exe:/opt/missing/tool\" [label=\"executed failed\", style=dashed];"
        ),
        "{dot}"
    );
    assert!(dot.contains("[exited 127]"));
}

#[test]
fn descriptor_reuse_after_close_resolves_to_the_new_file() {
    let mut d = Doc::new();
    let p = start(&mut d, 100, "/opt/app/bin/app");
    d.call(
        &p,
        "openat",
        openat_args("/data/a.txt", &["O_RDONLY"]),
        R::Ok(3),
    );
    let ra = d.call(&p, "read", read_args(3, 10), R::Ok(10));
    d.call(&p, "close", vec![i(3)], R::Ok(0));
    d.call(
        &p,
        "openat",
        openat_args("/data/b.txt", &["O_RDONLY"]),
        R::Ok(3),
    );
    let rb = d.call(&p, "read", read_args(3, 10), R::Ok(10));
    d.exit(&p, 0);
    let (_, g) = d.graph();
    let a = edge_to(&g, "file:/data/a.txt", EdgeKind::Read);
    assert_eq!(a.events, vec![ra]);
    assert_eq!(
        a.relation,
        Relation::Derived,
        "resolved through the descriptor table"
    );
    let b = edge_to(&g, "file:/data/b.txt", EdgeKind::Read);
    assert_eq!(b.events, vec![rb]);
}

#[test]
fn pid_reuse_and_signal_targets_resolve_to_the_live_instance() {
    let mut d = Doc::new();
    let p = start(&mut d, 100, "/opt/app/bin/supervisor");
    let f1 = d.call(&p, "clone", clone_args(&["SIGCHLD"]), R::Ok(200));
    let w1 = d.child(200, &p, &f1);
    d.call(
        &w1,
        "execve",
        execve_args("/opt/app/bin/worker", &["worker"]),
        R::Ok(0),
    );
    let k1 = d.call(&p, "kill", vec![i(200), sym("SIGTERM")], R::Ok(0));
    d.killed(&w1, "SIGTERM");
    let f2 = d.call(&p, "clone", clone_args(&["SIGCHLD"]), R::Ok(200));
    let w2 = d.child(200, &p, &f2);
    d.call(
        &w2,
        "execve",
        execve_args("/opt/app/bin/worker", &["worker"]),
        R::Ok(0),
    );
    let k2 = d.call(&p, "kill", vec![i(200), sym("SIGTERM")], R::Ok(0));
    d.killed(&w2, "SIGTERM");
    let k3 = d.call(&p, "kill", vec![i(999), sym("SIGHUP")], R::Err("ESRCH"));
    d.exit(&p, 0);
    let (_, g) = d.graph();
    assert_eq!(w1, "p2");
    assert_eq!(w2, "p3");
    let s1 = edge_to(&g, "proc:p2", EdgeKind::Signaled);
    assert_eq!(
        (s1.events.clone(), s1.relation),
        (vec![k1], Relation::Derived)
    );
    let s2 = edge_to(&g, "proc:p3", EdgeKind::Signaled);
    assert_eq!(
        (s2.events.clone(), s2.relation),
        (vec![k2], Relation::Derived)
    );
    let s3 = edge_to(&g, "proc:pid:999", EdgeKind::Signaled);
    assert_eq!(s3.relation, Relation::Unknown);
    assert_eq!(s3.outcome, Outcome::Failed);
    assert_eq!(s3.events, vec![k3]);
    assert!(
        node_label(&g, "proc:p3").contains("pid 200#1"),
        "generation shown"
    );
    assert!(node_label(&g, "proc:p3").contains("[killed SIGTERM]"));
    assert!(node_label(&g, "proc:pid:999").contains("no instance in capture"));
}

#[test]
fn incomplete_ancestry_gets_explicit_unknown_parents() {
    let mut d = Doc::new();
    let a = start(&mut d, 100, "/opt/app/bin/app");
    // Second root first seen mid-life (no exec): ancestry incomplete.
    let b = d.root(300);
    let first_b = d.call(&b, "read", read_args(0, 4), R::Ok(4));
    d.exit(&b, 0);
    d.exit(&a, 0);
    let (_, g) = d.graph();
    let ea = edge_to(&g, "proc:p1", EdgeKind::Spawned);
    assert_eq!(ea.from, "proc:unknown-parent-of:p1");
    assert_eq!(ea.relation, Relation::Unknown);
    assert_eq!(ea.outcome, Outcome::Unknown);
    assert_eq!(ea.events, vec!["e1".to_string()]);
    assert!(node_label(&g, "proc:unknown-parent-of:p1").contains("capture starts at its exec"));
    let eb = edge_to(&g, "proc:p2", EdgeKind::Spawned);
    assert_eq!(eb.from, "proc:unknown-parent-of:p2");
    assert_eq!(eb.events, vec![first_b]);
    assert!(node_label(&g, "proc:unknown-parent-of:p2").contains("ancestry incomplete"));
    let lb = node_label(&g, "proc:p2");
    assert!(lb.contains("? (image unknown)"), "{lb}");
}

#[test]
fn missing_spawn_event_keeps_the_link_with_unknown_relation() {
    let mut d = Doc::new();
    let p = start(&mut d, 100, "/opt/app/bin/app");
    let c = d.child(101, &p, "e999");
    let first = d.call(
        &c,
        "execve",
        execve_args("/usr/bin/true", &["true"]),
        R::Ok(0),
    );
    d.exit(&c, 0);
    d.exit(&p, 0);
    let (_, g) = d.graph();
    let e = edge_to(&g, "proc:p2", EdgeKind::Spawned);
    assert_eq!(e.from, "proc:p1");
    assert_eq!(e.relation, Relation::Unknown);
    assert_eq!(e.events, vec![first]);
}

fn mixed_doc() -> Doc {
    let mut d = Doc::new();
    let p = start(&mut d, 100, "/opt/app/bin/app");
    d.call(
        &p,
        "openat",
        openat_args("/etc/app/app.conf", &["O_RDONLY"]),
        R::OkFd(3, "/etc/app/app.conf"),
    );
    d.call(
        &p,
        "read",
        vec![fdp(3, "/etc/app/app.conf"), payload(10), i(10)],
        R::Ok(10),
    );
    d.call(
        &p,
        "read",
        vec![fdp(3, "/etc/app/app.conf"), payload(10), i(10)],
        R::Ok(10),
    );
    d.call(
        &p,
        "read",
        vec![fdp(3, "/etc/app/app.conf"), payload(10), i(10)],
        R::Ok(10),
    );
    d.call(
        &p,
        "socket",
        vec![sym("AF_INET"), fl(&["SOCK_STREAM"]), sym("IPPROTO_TCP")],
        R::Ok(4),
    );
    d.call(
        &p,
        "connect",
        vec![i(4), sin("127.0.0.1", 7070), i(16)],
        R::Ok(0),
    );
    d.call(
        &p,
        "sendto",
        vec![i(4), payload(5), i(5), fl(&["MSG_NOSIGNAL"]), null(), i(0)],
        R::Ok(5),
    );
    d.call(
        &p,
        "openat",
        openat_args("/usr/lib/libz.so.1", &["O_RDONLY", "O_CLOEXEC"]),
        R::OkFd(5, "/usr/lib/libz.so.1"),
    );
    d.call(
        &p,
        "mmap",
        vec![
            null(),
            i(4096),
            fl(&["PROT_READ", "PROT_EXEC"]),
            fl(&["MAP_PRIVATE", "MAP_DENYWRITE"]),
            fdp(5, "/usr/lib/libz.so.1"),
            i(0),
        ],
        R::Ok(0x7f00_0000),
    );
    d.call(
        &p,
        "unlinkat",
        vec![cwd(), s("/tmp/app.lock"), i(0)],
        R::Ok(0),
    );
    d.exit(&p, 0);
    d
}

#[test]
fn edges_are_aggregated_typed_and_deterministic() {
    let d = mixed_doc();
    let (_, g) = d.graph();
    let r = edge_to(&g, "file:/etc/app/app.conf", EdgeKind::Read);
    assert_eq!(r.event_count, 3);
    assert_eq!(r.events, vec!["e3", "e4", "e5"]);
    assert_eq!(r.relation, Relation::Direct);
    let c = edge_to(&g, "ep:inet:127.0.0.1:7070", EdgeKind::Connected);
    assert_eq!(c.relation, Relation::Direct);
    let s = edge_to(&g, "ep:inet:127.0.0.1:7070", EdgeKind::Sent);
    assert_eq!(
        s.relation,
        Relation::Derived,
        "endpoint taken from the socket's connect"
    );
    assert!(
        g.nodes
            .iter()
            .any(|n| n.id == "lib:/usr/lib/libz.so.1" && n.kind == NodeKind::Library)
    );
    edge_to(&g, "file:/tmp/app.lock", EdgeKind::Deleted);
    // Edge order follows the first anchoring event.
    let firsts: Vec<u64> = g
        .edges
        .iter()
        .map(|e| e.events[0][1..].parse().unwrap())
        .collect();
    assert!(firsts.windows(2).all(|w| w[0] <= w[1]), "{firsts:?}");
    // Determinism: rebuilding gives byte-identical JSON and DOT.
    let (_, g2) = d.graph();
    assert_eq!(
        serde_json::to_string(&g.to_json()).unwrap(),
        serde_json::to_string(&g2.to_json()).unwrap()
    );
    assert_eq!(g.to_dot(), g2.to_dot());
    assert!(!g.truncated);
    assert!(g.notes.is_empty());
    let j = g.to_json();
    assert_eq!(j["format"], "runfoil-graph");
    assert_eq!(j["format_version"], 1);
    assert_eq!(j["edges"][0]["kind"], "spawned");
    assert_eq!(j["edges"][0]["relation"], "unknown");
    assert_eq!(j["edges"][1]["kind"], "executed");
}

/// A connect edge states the event's own outcome as `direct`. A pending non-blocking
/// connect whose outcome the runtime resolved from a later event (`getsockopt(SO_ERROR)`,
/// or a connect failing with `EISCONN`) is `derived`; the resolving connect itself keeps
/// its literal failure as `direct`; an unresolved pending connect stays `direct` and
/// `pending`.
#[test]
fn resolved_pending_connects_are_derived_edges() {
    let socket = |d: &mut Doc, p: &str, fd: i64| {
        d.call(
            p,
            "socket",
            vec![
                sym("AF_INET"),
                fl(&["SOCK_STREAM", "SOCK_NONBLOCK"]),
                sym("IPPROTO_TCP"),
            ],
            R::Ok(fd),
        );
    };
    let mut d = Doc::new();
    let p = start(&mut d, 60, "/opt/app/bin/client");
    socket(&mut d, &p, 3);
    let by_sockopt = d.call(
        &p,
        "connect",
        vec![i(3), sin("10.0.0.1", 443), i(16)],
        R::Pending("EINPROGRESS"),
    );
    d.call(
        &p,
        "getsockopt",
        vec![
            i(3),
            sym("SOL_SOCKET"),
            sym("SO_ERROR"),
            arr(vec![sym("ECONNREFUSED")]),
            arr(vec![i(4)]),
        ],
        R::Ok(0),
    );
    socket(&mut d, &p, 4);
    let by_eisconn = d.call(
        &p,
        "connect",
        vec![i(4), sin("10.0.0.2", 443), i(16)],
        R::Pending("EINPROGRESS"),
    );
    let eisconn = d.call(
        &p,
        "connect",
        vec![i(4), sin("10.0.0.2", 443), i(16)],
        R::Err("EISCONN"),
    );
    socket(&mut d, &p, 5);
    let unresolved = d.call(
        &p,
        "connect",
        vec![i(5), sin("10.0.0.3", 443), i(16)],
        R::Pending("EINPROGRESS"),
    );
    d.exit(&p, 0);
    let (_, g) = d.graph();

    let e = edge_to(&g, "ep:inet:10.0.0.1:443", EdgeKind::Connected);
    assert_eq!(
        (e.relation, e.outcome, e.events.clone()),
        (Relation::Derived, Outcome::Failed, vec![by_sockopt])
    );
    let to_2 = edges(&g, "proc:p1", EdgeKind::Connected)
        .into_iter()
        .filter(|e| e.to == "ep:inet:10.0.0.2:443")
        .map(|e| (e.relation, e.outcome, e.events.clone()))
        .collect::<Vec<_>>();
    assert_eq!(
        to_2,
        vec![
            (Relation::Derived, Outcome::Completed, vec![by_eisconn]),
            (Relation::Direct, Outcome::Failed, vec![eisconn]),
        ]
    );
    let e = edge_to(&g, "ep:inet:10.0.0.3:443", EdgeKind::Connected);
    assert_eq!(
        (e.relation, e.outcome, e.events.clone()),
        (Relation::Direct, Outcome::Pending, vec![unresolved])
    );
    assert!(g.to_dot().contains("connected completed (derived)"));
}

/// Counts double quotes that are not escaped by a backslash.
fn unescaped_quotes(line: &str) -> usize {
    let mut n = 0;
    let mut esc = false;
    for c in line.chars() {
        if esc {
            esc = false;
        } else if c == '\\' {
            esc = true;
        } else if c == '"' {
            n += 1;
        }
    }
    n
}

#[test]
fn hostile_names_are_escaped_in_dot() {
    let hostile = "/tmp/a\"b\\c\nd}e{f<g>h|i\u{7}j\u{1b}[31mk\u{202e}l\tm\rn";
    let mut d = Doc::new();
    let p = start(&mut d, 100, "/opt/app/bin/app");
    d.call(
        &p,
        "openat",
        openat_args(hostile, &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    d.call(&p, "execve", execve_args(hostile, &["x"]), R::Err("ENOENT"));
    d.exit(&p, 1);
    let (_, g) = d.graph();
    assert!(
        g.nodes.iter().any(|n| n.label == hostile),
        "JSON keeps the exact path"
    );
    let dot = g.to_dot();
    let lines: Vec<&str> = dot.lines().collect();
    assert_eq!(lines.first(), Some(&"digraph runfoil {"));
    assert_eq!(lines.last(), Some(&"}"));
    for line in &lines[1..lines.len() - 1] {
        assert!(
            line.starts_with("  "),
            "statement split across lines: {line:?}"
        );
        assert!(line.ends_with("];"), "unterminated statement: {line:?}");
        assert_eq!(unescaped_quotes(line) % 2, 0, "unbalanced quotes: {line:?}");
    }
    for c in dot.chars() {
        assert!(
            c == '\n' || !c.is_control(),
            "raw control character {c:?} in DOT"
        );
        assert_ne!(c, '\u{202e}', "raw bidi override in DOT");
    }
    assert!(dot.contains("a\\\"b\\\\c"));
    assert!(dot.contains("\\}e\\{f\\<g\\>h\\|i"));
}

fn limits() -> AnalysisLimits {
    AnalysisLimits::default()
}

#[test]
fn node_limit_boundaries() {
    let d = mixed_doc();
    let (_, full) = d.graph();
    let n = full.nodes.len() as u64;
    assert!(n > 2);
    let (_, at) = d.graph_with(&AnalysisLimits {
        max_graph_nodes: n,
        ..limits()
    });
    assert!(!at.truncated);
    assert_eq!((&at.nodes, &at.edges), (&full.nodes, &full.edges));
    assert_eq!(
        at.limits.max_graph_nodes, n,
        "the applied limits are recorded"
    );
    let (_, below) = d.graph_with(&AnalysisLimits {
        max_graph_nodes: n - 1,
        ..limits()
    });
    assert!(below.truncated);
    assert_eq!(below.nodes.len() as u64, n - 1);
    assert_eq!(below.notes, vec![notes::NODE_LIMIT.to_string()]);
    let (_, zero) = d.graph_with(&AnalysisLimits {
        max_graph_nodes: 0,
        ..limits()
    });
    assert!(zero.truncated && zero.nodes.is_empty() && zero.edges.is_empty());
    let (_, above) = d.graph_with(&AnalysisLimits {
        max_graph_nodes: n + 1,
        ..limits()
    });
    assert!(!above.truncated);
    assert_eq!((&above.nodes, &above.edges), (&full.nodes, &full.edges));
}

#[test]
fn edge_limit_boundaries() {
    let d = mixed_doc();
    let (_, full) = d.graph();
    let n = full.edges.len() as u64;
    let (_, at) = d.graph_with(&AnalysisLimits {
        max_graph_edges: n,
        ..limits()
    });
    assert!(!at.truncated);
    assert_eq!(at.edges, full.edges);
    let (_, below) = d.graph_with(&AnalysisLimits {
        max_graph_edges: n - 1,
        ..limits()
    });
    assert!(below.truncated);
    assert_eq!(below.edges.len() as u64, n - 1);
    assert_eq!(below.notes, vec![notes::EDGE_LIMIT.to_string()]);
    // Admission is in event order: the kept edges are the first n-1 of the full graph.
    let kept: Vec<_> = below
        .edges
        .iter()
        .map(|e| (&e.from, &e.to, e.kind))
        .collect();
    let first: Vec<_> = full
        .edges
        .iter()
        .take((n - 1) as usize)
        .map(|e| (&e.from, &e.to, e.kind))
        .collect();
    assert_eq!(kept, first);
}

#[test]
fn events_per_edge_boundaries() {
    let d = mixed_doc();
    let read = |g: &Graph| edge_to(g, "file:/etc/app/app.conf", EdgeKind::Read).clone();
    let (_, at) = d.graph_with(&AnalysisLimits {
        max_refs_per_finding: 3,
        ..limits()
    });
    assert_eq!(read(&at).events.len(), 3);
    assert!(at.notes.is_empty());
    let (_, below) = d.graph_with(&AnalysisLimits {
        max_refs_per_finding: 2,
        ..limits()
    });
    let r = read(&below);
    assert_eq!((r.events.len(), r.event_count), (2, 3));
    assert_eq!(r.events, vec!["e3", "e4"]);
    assert_eq!(below.notes, vec![notes::EDGE_EVENTS_TRUNCATED.to_string()]);
    assert!(
        !below.truncated,
        "cutting event lists does not drop graph elements"
    );
    let (_, zero) = d.graph_with(&AnalysisLimits {
        max_refs_per_finding: 0,
        ..limits()
    });
    assert!(
        zero.edges
            .iter()
            .all(|e| e.events.is_empty() && e.event_count >= 1)
    );
    assert_eq!(zero.limits.max_events_per_edge, 0);
}

#[test]
fn empty_document_gives_an_empty_graph() {
    let d = Doc::new();
    let (doc, g) = d.graph();
    assert_eq!(g.capture_id, doc.capture.capture_id);
    assert!(g.nodes.is_empty() && g.edges.is_empty() && !g.truncated);
    assert_eq!(g.to_dot().lines().count(), 5);
}

#[test]
fn metadata_namespace_socket_and_ptrace_edges() {
    let mut d = Doc::new();
    let p = start(&mut d, 100, "/opt/app/bin/app");
    let link = d.call(&p, "link", vec![s("/data/a"), s("/data/b")], R::Ok(0));
    let chmod = d.call(&p, "chmod", vec![s("/data/a"), i(420)], R::Ok(0));
    let chown = d.call(&p, "chown", vec![s("/data/a"), i(0), i(0)], R::Ok(0));
    let trunc = d.call(&p, "truncate", vec![s("/data/c"), i(0)], R::Ok(0));
    let chdir = d.call(&p, "chdir", vec![s("/srv")], R::Ok(0));
    d.call(
        &p,
        "socket",
        vec![sym("AF_INET"), fl(&["SOCK_STREAM"]), sym("IPPROTO_TCP")],
        R::Ok(3),
    );
    let bind = d.call(
        &p,
        "bind",
        vec![i(3), sin("127.0.0.1", 8080), i(16)],
        R::Ok(0),
    );
    let listen = d.call(&p, "listen", vec![i(3), i(128)], R::Ok(0));
    let accept = d.call(
        &p,
        "accept4",
        vec![
            i(3),
            sin("127.0.0.1", 50000),
            arr(vec![i(16)]),
            fl(&["SOCK_CLOEXEC"]),
        ],
        R::Ok(4),
    );
    let fork = d.call(&p, "clone", clone_args(&["SIGCHLD"]), R::Ok(101));
    let c = d.child(101, &p, &fork);
    d.call(&c, "getpid", vec![], R::Ok(101));
    let trace = d.call(
        &p,
        "ptrace",
        vec![sym("PTRACE_SEIZE"), i(101), i(0), i(0)],
        R::Ok(0),
    );
    d.exit(&c, 0);
    d.exit(&p, 0);
    let (_, g) = d.graph();
    let cases = [
        ("file:/data/b", EdgeKind::Linked, &link, Relation::Direct),
        (
            "file:/data/a",
            EdgeKind::ChangedMode,
            &chmod,
            Relation::Direct,
        ),
        (
            "file:/data/a",
            EdgeKind::ChangedOwner,
            &chown,
            Relation::Direct,
        ),
        (
            "file:/data/c",
            EdgeKind::Truncated,
            &trunc,
            Relation::Direct,
        ),
        (
            "file:/srv",
            EdgeKind::ChangedDirectory,
            &chdir,
            Relation::Direct,
        ),
        (
            "ep:inet:127.0.0.1:8080",
            EdgeKind::Bound,
            &bind,
            Relation::Direct,
        ),
        (
            "ep:inet:127.0.0.1:8080",
            EdgeKind::Listened,
            &listen,
            Relation::Derived,
        ),
        (
            "ep:inet:127.0.0.1:8080",
            EdgeKind::Accepted,
            &accept,
            Relation::Derived,
        ),
        ("proc:p2", EdgeKind::Traced, &trace, Relation::Derived),
    ];
    for (to, kind, ev, relation) in cases {
        let e = edge_to(&g, to, kind);
        assert_eq!(e.from, "proc:p1", "{kind:?}");
        assert_eq!(e.events, vec![ev.clone()], "{kind:?}");
        assert_eq!(e.relation, relation, "{kind:?}");
        assert_eq!(e.outcome, Outcome::Completed, "{kind:?}");
    }
    assert_eq!(c, "p2");
}

#[test]
fn in_kernel_transfer_reads_its_source_even_to_an_unknown_descriptor() {
    let mut d = Doc::new();
    let p = start(&mut d, 100, "/opt/app/bin/app");
    d.call(
        &p,
        "openat",
        openat_args("/var/lib/app/data", &["O_RDONLY"]),
        R::OkFd(3, "/var/lib/app/data"),
    );
    // Descriptor 9 was never established in the capture.
    let splice = d.call(
        &p,
        "splice",
        vec![i(3), null(), i(9), null(), i(4096), i(0)],
        R::Ok(512),
    );
    d.exit(&p, 0);
    let (_, g) = d.graph();
    let e = edge_to(&g, "file:/var/lib/app/data", EdgeKind::Read);
    assert_eq!(e.events, vec![splice]);
    assert_eq!(e.relation, Relation::Derived);
}
