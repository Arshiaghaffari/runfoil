//! Property tests: arbitrary synthetic traces (including hostile names and tiny limits) never
//! panic and always yield bounded, well-formed, deterministic graphs and diagnoses.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use common::*;
use proptest::prelude::*;
use runfoil_core::limits::AnalysisLimits;

#[derive(Debug, Clone)]
enum Step {
    Open(usize, u8),
    Probe(usize, bool),
    Read(i64),
    Close(i64),
    Stderr(u64),
    Exec(usize, u8),
    Fork,
    ExitChild(i32),
    Connect(u16, u8),
    SoError(i64, bool),
    SetUid(i64),
    MapWx(bool),
    Kill(u32),
    Partial,
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        (0usize..8, 0u8..6).prop_map(|(p, r)| Step::Open(p, r)),
        (0usize..8, any::<bool>()).prop_map(|(p, ok)| Step::Probe(p, ok)),
        (0i64..8).prop_map(Step::Read),
        (0i64..8).prop_map(Step::Close),
        (0u64..200).prop_map(Step::Stderr),
        (0usize..8, 0u8..3).prop_map(|(p, r)| Step::Exec(p, r)),
        Just(Step::Fork),
        (-1i32..130).prop_map(Step::ExitChild),
        (1u16..5, 0u8..4).prop_map(|(p, r)| Step::Connect(p, r)),
        (0i64..8, any::<bool>()).prop_map(|(fd, ok)| Step::SoError(fd, ok)),
        (0i64..3).prop_map(Step::SetUid),
        any::<bool>().prop_map(Step::MapWx),
        (1u32..400).prop_map(Step::Kill),
        Just(Step::Partial),
    ]
}

fn build(steps: &[Step], paths: &[String], root_exit: Option<i32>) -> Doc {
    let mut d = Doc::new();
    let root = start(&mut d, 100, "/opt/app/bin/app");
    let mut live = vec![root.clone()];
    let mut next_pid = 200u32;
    let path = |i: usize| paths[i % paths.len()].clone();
    for (n, s) in steps.iter().enumerate() {
        let p = live[n % live.len()].clone();
        match s {
            Step::Open(i, r) => {
                let pth = path(*i);
                let flags: &[&str] = if r % 2 == 0 {
                    &["O_RDONLY"]
                } else {
                    &["O_RDWR", "O_CREAT"]
                };
                let ret = match r {
                    0 | 1 => R::OkFd(3 + i64::from(*r), &pth),
                    2 => R::Err("ENOENT"),
                    3 => R::Err("EACCES"),
                    4 => R::Err("EMFILE"),
                    _ => R::Attempted,
                };
                d.call(&p, "openat", openat_args(&pth, flags), ret);
            }
            Step::Probe(i, ok) => {
                let ret = if *ok { R::Ok(0) } else { R::Err("ENOENT") };
                d.call(&p, "newfstatat", stat_args(&path(*i)), ret);
            }
            Step::Read(fd) => {
                d.call(&p, "read", read_args(*fd, 16), R::Ok(16));
            }
            Step::Close(fd) => {
                d.call(&p, "close", vec![i(*fd)], R::Ok(0));
            }
            Step::Stderr(n) => {
                d.call(&p, "write", write_args(2, *n), R::Ok(*n as i64));
            }
            Step::Exec(i, r) => {
                let pth = path(*i);
                let ret = match r {
                    0 => R::Ok(0),
                    1 => R::Err("ENOENT"),
                    _ => R::Err("EACCES"),
                };
                d.call(&p, "execve", execve_args(&pth, &["x"]), ret);
            }
            Step::Fork => {
                if live.len() < 6 {
                    let pid = next_pid;
                    next_pid += 1;
                    let ev = d.call(&p, "clone", clone_args(&["SIGCHLD"]), R::Ok(i64::from(pid)));
                    live.push(d.child(pid, &p, &ev));
                }
            }
            Step::ExitChild(code) => {
                if live.len() > 1 {
                    let c = live.pop().unwrap();
                    if *code < 0 {
                        d.signal(&c, "SIGSEGV");
                        d.killed(&c, "SIGSEGV");
                    } else {
                        d.exit(&c, *code);
                    }
                }
            }
            Step::Connect(port, r) => {
                d.call(
                    &p,
                    "socket",
                    vec![sym("AF_INET"), fl(&["SOCK_STREAM"]), i(0)],
                    R::Ok(6),
                );
                let ret = match r {
                    0 => R::Ok(0),
                    1 => R::Err("ECONNREFUSED"),
                    2 => R::Pending("EINPROGRESS"),
                    _ => R::Attempted,
                };
                d.call(
                    &p,
                    "connect",
                    vec![i(6), sin("127.0.0.1", i64::from(*port) * 1000), i(16)],
                    ret,
                );
            }
            Step::SoError(fd, ok) => {
                let v = if *ok { i(0) } else { sym("ECONNREFUSED") };
                d.call(
                    &p,
                    "getsockopt",
                    vec![
                        i(*fd),
                        sym("SOL_SOCKET"),
                        sym("SO_ERROR"),
                        arr(vec![v]),
                        arr(vec![i(4)]),
                    ],
                    R::Ok(0),
                );
            }
            Step::SetUid(u) => {
                d.call(&p, "setuid", vec![i(*u * 500)], R::Ok(0));
            }
            Step::MapWx(anon) => {
                let fd = if *anon { i(-1) } else { i(3) };
                d.call(
                    &p,
                    "mmap",
                    vec![
                        null(),
                        i(4096),
                        fl(&["PROT_WRITE", "PROT_EXEC"]),
                        fl(&["MAP_PRIVATE"]),
                        fd,
                        i(0),
                    ],
                    R::Ok(0x7000),
                );
            }
            Step::Kill(pid) => {
                d.call(
                    &p,
                    "kill",
                    vec![i(i64::from(*pid)), sym("SIGTERM")],
                    R::Ok(0),
                );
            }
            Step::Partial => d.partial_last("unfinished_at_eof"),
        }
    }
    if let Some(code) = root_exit {
        d.exit(&root, code);
    }
    d
}

fn paths() -> impl Strategy<Value = Vec<String>> {
    let fixed = prop_oneof![
        Just("/etc/app/app.conf".to_string()),
        Just("/etc/shadow".to_string()),
        Just("/tmp/run.bin".to_string()),
        Just("/usr/lib/libx.so.1".to_string()),
        Just("rel/conf.ini".to_string()),
        Just("/home/u/.ssh/id_rsa".to_string()),
    ];
    let hostile = "[\\PC\\x00-\\x1f\"\\\\{}<>|\u{202e}]{0,12}".prop_map(|s| format!("/x/{s}"));
    prop::collection::vec(prop_oneof![fixed, hostile], 1..6)
}

fn small_limits() -> impl Strategy<Value = AnalysisLimits> {
    (0u64..12, 0u64..12, 0u32..6, 0u32..5).prop_map(|(n, e, f, r)| AnalysisLimits {
        max_graph_nodes: n,
        max_graph_edges: e,
        max_rendered_findings: f,
        max_refs_per_finding: r,
        ..AnalysisLimits::default()
    })
}

fn dot_ok(dot: &str) {
    for c in dot.chars() {
        assert!(c == '\n' || !c.is_control());
        assert_ne!(c, '\u{202e}');
    }
    let lines: Vec<&str> = dot.lines().collect();
    assert_eq!(lines.first(), Some(&"digraph runfoil {"));
    assert_eq!(lines.last(), Some(&"}"));
    for l in &lines[1..lines.len() - 1] {
        assert!(l.starts_with("  ") && l.ends_with("];"), "{l:?}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 192, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_traces_yield_valid_output(
        steps in prop::collection::vec(step(), 0..40),
        paths in paths(),
        root_exit in prop::option::of(0i32..130),
    ) {
        let d = build(&steps, &paths, root_exit);
        let (_, diag) = d.diagnose();
        let (_, graph) = d.graph();
        dot_ok(&graph.to_dot());
        // Deterministic.
        let (_, diag2) = d.diagnose();
        prop_assert_eq!(&diag, &diag2);
        // Root causes only for processes that terminated abnormally.
        for f in diag.findings.iter().filter(|f| f.root_cause.is_some()) {
            prop_assert!(f.rule_id.starts_with("RF-D"));
            prop_assert!(!f.symptoms.is_empty());
        }
        // Behavioral findings rank after diagnostic ones.
        let first_b = diag.findings.iter().position(|f| f.rule_id.starts_with("RF-B"));
        if let Some(b) = first_b {
            prop_assert!(diag.findings[b..].iter().all(|f| f.rule_id.starts_with("RF-B")));
        }
        // JSON round trip of the typed documents.
        let back: runfoil_analysis::Diagnosis = serde_json::from_value(diag.to_json()).unwrap();
        prop_assert_eq!(&back, &diag);
        let gback: runfoil_analysis::Graph = serde_json::from_value(graph.to_json()).unwrap();
        prop_assert_eq!(&gback, &graph);
    }

    #[test]
    fn tiny_limits_are_respected(
        steps in prop::collection::vec(step(), 0..30),
        paths in paths(),
        limits in small_limits(),
    ) {
        let d = build(&steps, &paths, Some(1));
        let (_, full) = d.diagnose();
        let (_, diag) = d.diagnose_with(&limits);
        prop_assert_eq!(
            diag.findings.len() as u64 + diag.suppressed.count,
            full.findings.len() as u64 + full.suppressed.count
        );
        // The rendered findings are the top of the full ranking, except that an
        // incomplete-evidence finding (RF-D009) ranked beyond the cap takes the last slot.
        let kept: Vec<&str> = diag.findings.iter().map(|f| f.id.as_str()).collect();
        let mut expected: Vec<&str> = full.findings.iter().take(kept.len()).map(|f| f.id.as_str()).collect();
        if let Some(cov) = full.findings.iter().skip(kept.len()).find(|f| f.rule_id == "RF-D009")
            && expected.pop().is_some()
        {
            expected.push(cov.id.as_str());
        }
        prop_assert_eq!(kept, expected);
        let (_, graph) = d.graph_with(&limits);
        let (_, gfull) = d.graph();
        prop_assert_eq!(graph.truncated, graph.nodes.len() < gfull.nodes.len() || graph.edges.len() < gfull.edges.len());
        dot_ok(&graph.to_dot());
    }
}
