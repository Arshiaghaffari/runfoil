//! Output bounds (rendered findings, references per finding) and privacy of rendered output.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use common::*;
use runfoil_analysis::diagnosis::SUPPRESSED_RENDER_LIMIT;
use runfoil_core::limits::AnalysisLimits;
use runfoil_core::{Arg, EventKind};

const SECRET: &str = "RUNFOIL_DUMMY_SECRET_7f3a9c";

fn five_missing_files() -> Doc {
    let mut d = Doc::new();
    let p = start(&mut d, 10, "/opt/app/bin/app");
    for n in 0..5 {
        d.call(
            &p,
            "openat",
            openat_args(&format!("/etc/app/conf{n}.ini"), &["O_RDONLY"]),
            R::Err("ENOENT"),
        );
    }
    d.exit(&p, 0);
    d
}

fn with_findings(n: u32) -> AnalysisLimits {
    AnalysisLimits {
        max_rendered_findings: n,
        ..AnalysisLimits::default()
    }
}

#[test]
fn rendered_findings_limit_boundaries() {
    let d = five_missing_files();
    let (_, full) = d.diagnose();
    assert_eq!(full.findings.len(), 5);
    assert_eq!(full.suppressed.count, 0);
    assert_eq!(full.suppressed.reason, None);
    let ids = |diag: &runfoil_analysis::Diagnosis| {
        diag.findings
            .iter()
            .map(|f| f.id.clone())
            .collect::<Vec<_>>()
    };

    for (limit, shown, suppressed) in [(6, 5, 0), (5, 5, 0), (4, 4, 1), (1, 1, 4), (0, 0, 5)] {
        let (_, diag) = d.diagnose_with(&with_findings(limit));
        assert_eq!(diag.findings.len(), shown, "limit {limit}");
        assert_eq!(diag.suppressed.count, suppressed, "limit {limit}");
        assert_eq!(
            diag.suppressed.reason.as_deref(),
            (suppressed > 0).then_some(SUPPRESSED_RENDER_LIMIT),
            "limit {limit}"
        );
        // The highest-ranked findings are kept, in the same order.
        assert_eq!(ids(&diag), ids(&full)[..shown]);
    }
}

fn emfile_storm(k: usize) -> (Doc, Vec<String>) {
    let mut d = Doc::new();
    let p = start(&mut d, 10, "/opt/app/bin/app");
    let mut ids = Vec::new();
    for _ in 0..k {
        ids.push(d.call(
            &p,
            "openat",
            openat_args("/var/log/app.log", &["O_WRONLY"]),
            R::Err("EMFILE"),
        ));
    }
    d.exit(&p, 0);
    (d, ids)
}

fn with_refs(n: u32) -> AnalysisLimits {
    AnalysisLimits {
        max_refs_per_finding: n,
        ..AnalysisLimits::default()
    }
}

#[test]
fn references_per_finding_boundaries() {
    let (d, ids) = emfile_storm(5);
    for (cap, listed) in [(6, 5), (5, 5), (4, 4), (1, 1), (0, 0)] {
        let (_, diag) = d.diagnose_with(&with_refs(cap));
        let f = one(&diag, "RF-D008");
        assert_eq!(f.supporting_events.len(), listed, "cap {cap}");
        assert_eq!(
            f.supporting_events_total, 5,
            "cap {cap}: the total counts every cited event"
        );
        assert_eq!(f.supporting_events[..], ids[..listed], "cap {cap}");
        assert_eq!(
            f.id,
            format!("RF-D008@{}", ids[0]),
            "the ID is stable under the cap"
        );
    }
}

#[test]
fn references_cap_keeps_the_anchor_and_key_events_first() {
    // A root cause with many failed attempts: the termination must survive a small cap.
    let mut d = Doc::new();
    let p = start(&mut d, 10, "/opt/app/bin/app");
    let first = d.call(
        &p,
        "openat",
        openat_args("/etc/app/app.conf", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    for _ in 0..10 {
        d.call(
            &p,
            "openat",
            openat_args("/etc/app/app.conf", &["O_RDONLY"]),
            R::Err("ENOENT"),
        );
    }
    let exit = d.exit(&p, 1);
    let (_, diag) = d.diagnose_with(&with_refs(2));
    let f = one(&diag, "RF-D002");
    assert_eq!(f.supporting_events, vec![first, exit]);
    assert_eq!(f.supporting_events_total, 12);
}

#[test]
fn large_input_is_bounded() {
    let (d, _) = emfile_storm(3000);
    let (_, diag) = d.diagnose();
    let f = one(&diag, "RF-D008");
    assert_eq!(f.supporting_events.len(), 50);
    assert_eq!(f.supporting_events_total, 3000);
}

// ----- privacy ------------------------------------------------------------------------------

fn assert_no_secret(doc: &runfoil_core::EvidenceDocument) {
    let limits = AnalysisLimits::default();
    let rt = runfoil_runtime::reconstruct(doc, &limits);
    let diag = runfoil_analysis::diagnose(doc, &rt, &limits);
    let graph = runfoil_analysis::graph::build(doc, &rt, &limits);
    let outputs = [
        serde_json::to_string(&diag.to_json()).unwrap(),
        serde_json::to_string(&graph.to_json()).unwrap(),
        graph.to_dot(),
        format!("{diag:?}"),
    ];
    for o in &outputs {
        assert!(!o.contains(SECRET), "secret leaked into output: {o}");
    }
}

#[test]
fn argv_env_and_payload_values_never_reach_rendered_output() {
    // Synthetic evidence that was NOT redacted: the secret sits in argv, the environment and
    // write/send payloads. Rendered findings and graphs must still not contain it.
    let mut d = Doc::new();
    let p = d.root(10);
    let argv = arr(vec![s("app"), s(&format!("--password={SECRET}"))]);
    let env = arr(vec![s(&format!("TOKEN={SECRET}"))]);
    d.call(
        &p,
        "execve",
        vec![s("/opt/app/bin/app"), argv.clone(), env.clone()],
        R::Ok(0),
    );
    d.call(
        &p,
        "execve",
        vec![s("/opt/app/bin/missing"), argv, env],
        R::Err("ENOENT"),
    );
    d.call(
        &p,
        "write",
        vec![i(2), s(&format!("error: {SECRET}\n")), i(30)],
        R::Ok(30),
    );
    d.call(
        &p,
        "socket",
        vec![sym("AF_INET"), fl(&["SOCK_STREAM"]), i(0)],
        R::Ok(3),
    );
    d.call(
        &p,
        "connect",
        vec![i(3), sin("127.0.0.1", 9), i(16)],
        R::Err("ECONNREFUSED"),
    );
    d.call(
        &p,
        "sendto",
        vec![i(3), s(SECRET), i(27), i(0), null(), i(0)],
        R::Err("EPIPE"),
    );
    d.call(
        &p,
        "openat",
        openat_args("/home/u/.aws/credentials", &["O_RDONLY"]),
        R::OkFd(4, "/home/u/.aws/credentials"),
    );
    d.call(
        &p,
        "read",
        vec![i(4), s(&format!("aws_secret={SECRET}")), i(4096)],
        R::Ok(40),
    );
    d.exit(&p, 1);
    let doc = d.build();
    assert!(
        serde_json::to_string(&doc).unwrap().contains(SECRET),
        "the input does contain it"
    );
    assert_no_secret(&doc);
}

#[test]
fn fixtures_do_not_leak_the_dummy_secret() {
    for f in [
        "notewell-changed.strace",
        "notewell-good.strace",
        "notewell-good-renumbered.strace",
    ] {
        let bytes = fixture_bytes(f);
        assert!(
            String::from_utf8_lossy(&bytes).contains(SECRET),
            "{f} carries the marker"
        );
        assert_no_secret(&import(&bytes));
    }
}

#[test]
fn free_text_fields_are_rendered_from_paths_and_symbols_only() {
    // Arguments that are neither paths nor symbols must not be echoed, whatever their kind.
    let mut d = Doc::new();
    let p = start(&mut d, 10, "/opt/app/bin/app");
    let ev = d.call(
        &p,
        "openat",
        openat_args("/etc/app/app.conf", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    d.exit(&p, 1);
    let mut doc = d.build();
    let e = doc.events.iter_mut().find(|e| e.id == ev).unwrap();
    assert_eq!(e.kind, EventKind::Syscall);
    e.args.push(Arg::Str {
        v: SECRET.into(),
        truncated: false,
    });
    e.notes.push(SECRET.into());
    assert_no_secret(&doc);
}
