//! Positive, negative and incomplete-evidence cases for the behavioral rules RF-B001..B006.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use common::*;
use runfoil_analysis::diagnosis::FindingKind;
use runfoil_core::{Arg, Confidence, Outcome, Severity};

const B001: &str = "RF-B001";
const B002: &str = "RF-B002";
const B003: &str = "RF-B003";
const B004: &str = "RF-B004";
const B005: &str = "RF-B005";
const B006: &str = "RF-B006";

fn behavioral(d: &runfoil_analysis::Diagnosis) -> Vec<&runfoil_analysis::Finding> {
    d.findings
        .iter()
        .filter(|f| f.rule_id.starts_with("RF-B"))
        .collect()
}

// ----- RF-B001 ------------------------------------------------------------------------------

#[test]
fn b001_exec_from_temp_dirs() {
    let mut d = Doc::new();
    let p = start(&mut d, 10, "/usr/bin/sh");
    let c = d.call(&p, "clone", clone_args(&["SIGCHLD"]), R::Ok(11));
    let k = d.child(11, &p, &c);
    let e = d.call(
        &k,
        "execve",
        execve_args("/tmp/x7/run.bin", &["run.bin"]),
        R::Ok(0),
    );
    d.exit(&k, 0);
    let c2 = d.call(&p, "clone", clone_args(&["SIGCHLD"]), R::Ok(12));
    let k2 = d.child(12, &p, &c2);
    d.call(
        &k2,
        "execve",
        execve_args("/dev/shm/payload", &["payload"]),
        R::Ok(0),
    );
    d.exit(&k2, 0);
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    let fs = of(&diag, B001);
    assert_eq!(fs.len(), 2);
    let f = fs.iter().find(|f| f.target == "/tmp/x7/run.bin").unwrap();
    assert_eq!(f.kind, FindingKind::Observation);
    assert!(
        f.root_cause.is_none(),
        "behavioral findings never carry root causes"
    );
    assert_eq!(f.severity, Severity::Medium);
    assert_eq!(f.confidence, Confidence::Verified);
    assert_eq!(f.outcome, Some(Outcome::Completed));
    assert_eq!(f.supporting_events, vec![e]);
    assert!(f.statement.contains("/tmp"));
    assert!(fs.iter().any(|f| f.target == "/dev/shm/payload"));
}

#[test]
fn b001_negative_controls() {
    let mut d = Doc::new();
    let p = start(&mut d, 10, "/usr/bin/sh");
    // A failed exec from /tmp did not execute anything; /tmpfoo is not /tmp.
    d.call(
        &p,
        "execve",
        execve_args("/tmp/missing", &["missing"]),
        R::Err("ENOENT"),
    );
    d.call(&p, "execve", execve_args("/tmpfoo/bin", &["bin"]), R::Ok(0));
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    assert!(of(&diag, B001).is_empty(), "{:#?}", diag.findings);
}

#[test]
fn b001_incomplete_unfinished_exec_is_not_reported() {
    let mut d = Doc::new();
    let p = start(&mut d, 10, "/usr/bin/sh");
    d.call(
        &p,
        "execve",
        execve_args("/tmp/run.bin", &["run.bin"]),
        R::Attempted,
    );
    d.partial_last("unfinished_at_eof");
    let (_, diag) = d.diagnose();
    assert!(of(&diag, B001).is_empty());
    one(&diag, "RF-D009");
}

// ----- RF-B002 ------------------------------------------------------------------------------

#[test]
fn b002_levels_follow_the_strongest_access() {
    let mut d = Doc::new();
    let p = start(&mut d, 20, "/opt/app/bin/app");
    // Probe only.
    let probe = d.call(&p, "newfstatat", stat_args("/etc/shadow"), R::Ok(0));
    // Failed attempt.
    let att = d.call(
        &p,
        "openat",
        openat_args("/etc/gshadow", &["O_RDONLY"]),
        R::Err("EACCES"),
    );
    // Opened, never read.
    d.call(
        &p,
        "openat",
        openat_args("/home/u/.ssh/id_ed25519", &["O_RDONLY"]),
        R::OkFd(3, "/home/u/.ssh/id_ed25519"),
    );
    // Opened and read.
    let o = d.call(
        &p,
        "openat",
        openat_args("/home/u/.aws/credentials", &["O_RDONLY"]),
        R::OkFd(4, "/home/u/.aws/credentials"),
    );
    let r = d.call(
        &p,
        "read",
        vec![fdp(4, "/home/u/.aws/credentials"), payload(120), i(4096)],
        R::Ok(120),
    );
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    let fs = of(&diag, B002);
    assert_eq!(fs.len(), 4, "{fs:#?}");
    let by = |t: &str| *fs.iter().find(|f| f.target == t).unwrap();
    let f = by("/etc/shadow");
    assert_eq!(f.severity, Severity::Info);
    assert_eq!(f.supporting_events, vec![probe]);
    let f = by("/etc/gshadow");
    assert_eq!(f.severity, Severity::Low);
    assert_eq!(f.outcome, Some(Outcome::Failed));
    assert_eq!(f.errno.as_deref(), Some("EACCES"));
    assert_eq!(f.supporting_events, vec![att]);
    let f = by("/home/u/.ssh/id_ed25519");
    assert_eq!(f.severity, Severity::Medium);
    assert_eq!(f.outcome, Some(Outcome::Completed));
    let f = by("/home/u/.aws/credentials");
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.supporting_events, vec![o, r]);
    assert!(f.statement.contains("120"), "{}", f.statement);
    // Ranking: behavioral findings ordered by severity.
    let sev: Vec<Severity> = fs.iter().map(|f| f.severity).collect();
    assert_eq!(
        sev,
        vec![
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info
        ]
    );
}

#[test]
fn b002_negative_controls() {
    let mut d = Doc::new();
    let p = start(&mut d, 20, "/opt/app/bin/app");
    for path in [
        "/etc/passwd",
        "/home/u/.ssh/id_ed25519.pub",
        "/home/u/.ssh/known_hosts",
        "/etc/shadowsocks.json",
    ] {
        d.call(
            &p,
            "openat",
            openat_args(path, &["O_RDONLY"]),
            R::OkFd(3, path),
        );
        d.call(&p, "close", vec![i(3)], R::Ok(0));
    }
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    assert!(of(&diag, B002).is_empty(), "{:#?}", of(&diag, B002));
}

#[test]
fn b002_incomplete_unfinished_open_is_an_attempt_with_unknown_outcome() {
    let mut d = Doc::new();
    let p = start(&mut d, 20, "/opt/app/bin/app");
    d.call(
        &p,
        "openat",
        openat_args("/etc/sudoers", &["O_RDONLY"]),
        R::Attempted,
    );
    d.partial_last("unfinished_at_eof");
    let (_, diag) = d.diagnose();
    let f = one(&diag, B002);
    assert_eq!(f.severity, Severity::Low);
    assert_ne!(f.outcome, Some(Outcome::Completed));
    assert_ne!(f.outcome, Some(Outcome::Failed));
    assert!(f.coverage_limited);
}

// ----- RF-B003 ------------------------------------------------------------------------------

#[test]
fn b003_confirmed_writes_and_critical_paths() {
    let mut d = Doc::new();
    let p = start(&mut d, 30, "/opt/app/bin/app");
    let o = d.call(
        &p,
        "openat",
        openat_args("/etc/app/app.conf", &["O_WRONLY", "O_APPEND"]),
        R::OkFd(3, "/etc/app/app.conf"),
    );
    let w = d.call(
        &p,
        "write",
        vec![fdp(3, "/etc/app/app.conf"), payload(42), i(42)],
        R::Ok(42),
    );
    let ch = d.call(
        &p,
        "chmod",
        vec![s("/etc/sudoers.d/app"), sym("0440")],
        R::Ok(0),
    );
    d.call(
        &p,
        "rename",
        vec![s("/etc/hosts.tmp"), s("/etc/hosts")],
        R::Ok(0),
    );
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    let fs = of(&diag, B003);
    let by = |t: &str| {
        *fs.iter()
            .find(|f| f.target == t)
            .unwrap_or_else(|| panic!("{t}: {fs:#?}"))
    };
    let f = by("/etc/app/app.conf");
    assert_eq!(f.severity, Severity::Low, "ordinary configuration rewrite");
    assert_eq!(f.confidence, Confidence::Verified);
    assert_eq!(f.supporting_events, vec![o, w]);
    assert!(f.statement.contains("42"));
    let f = by("/etc/sudoers.d/app");
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.supporting_events, vec![ch]);
    assert_eq!(by("/etc/hosts").severity, Severity::High);
}

#[test]
fn b003_write_capable_open_without_write_is_info() {
    let mut d = Doc::new();
    let p = start(&mut d, 30, "/opt/app/bin/app");
    d.call(
        &p,
        "openat",
        openat_args("/home/u/.config/app/settings.json", &["O_RDWR"]),
        R::OkFd(3, "/home/u/.config/app/settings.json"),
    );
    d.call(
        &p,
        "read",
        vec![
            fdp(3, "/home/u/.config/app/settings.json"),
            payload(10),
            i(10),
        ],
        R::Ok(10),
    );
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    let f = one(&diag, B003);
    assert_eq!(f.severity, Severity::Info);
    assert!(f.statement.contains("no write observed"), "{}", f.statement);
    assert!(f.title.contains("no write observed"), "{}", f.title);
    assert!(!f.title.contains("modified"), "{}", f.title);
}

#[test]
fn b003_negative_controls() {
    let mut d = Doc::new();
    let p = start(&mut d, 30, "/opt/app/bin/app");
    // Reading config, writing a non-config file, a failed write-open of config, empty write.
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
        "openat",
        openat_args("/var/log/app.log", &["O_WRONLY", "O_APPEND"]),
        R::OkFd(4, "/var/log/app.log"),
    );
    d.call(
        &p,
        "write",
        vec![fdp(4, "/var/log/app.log"), payload(10), i(10)],
        R::Ok(10),
    );
    d.call(
        &p,
        "openat",
        openat_args("/etc/app/other.conf", &["O_WRONLY"]),
        R::Err("EACCES"),
    );
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    assert!(of(&diag, B003).is_empty(), "{:#?}", of(&diag, B003));
}

#[test]
fn b003_incomplete_unfinished_write_is_not_confirmed() {
    let mut d = Doc::new();
    let p = start(&mut d, 30, "/opt/app/bin/app");
    d.call(
        &p,
        "openat",
        openat_args("/etc/app/app.conf", &["O_WRONLY"]),
        R::OkFd(3, "/etc/app/app.conf"),
    );
    d.call(
        &p,
        "write",
        vec![fdp(3, "/etc/app/app.conf"), payload(42), i(42)],
        R::Attempted,
    );
    d.partial_last("unfinished_at_eof");
    let (_, diag) = d.diagnose();
    let f = one(&diag, B003);
    assert_eq!(
        f.severity,
        Severity::Info,
        "only the write-capable open completed"
    );
    assert!(f.coverage_limited);
}

// ----- RF-B004 ------------------------------------------------------------------------------

#[test]
fn b004_established_creation_only() {
    let mut d = Doc::new();
    let p = start(&mut d, 40, "/opt/app/bin/app");
    let x = d.call(
        &p,
        "openat",
        openat_args("/var/lib/app/lock", &["O_WRONLY", "O_CREAT", "O_EXCL"]),
        R::OkFd(3, "/var/lib/app/lock"),
    );
    let m = d.call(
        &p,
        "mkdir",
        vec![s("/var/lib/app/cache"), sym("0755")],
        R::Ok(0),
    );
    let r = d.call(
        &p,
        "rename",
        vec![s("/var/lib/app/data.tmp"), s("/var/lib/app/data")],
        R::Ok(0),
    );
    // O_CREAT without O_EXCL: created or truncated, unknown which; not a new-file claim.
    d.call(
        &p,
        "openat",
        openat_args("/var/lib/app/data.db", &["O_RDWR", "O_CREAT"]),
        R::OkFd(4, "/var/lib/app/data.db"),
    );
    d.call(
        &p,
        "creat",
        vec![s("/var/lib/app/out.txt"), sym("0644")],
        R::Ok(5),
    );
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    let fs = of(&diag, B004);
    let targets: Vec<&str> = fs.iter().map(|f| f.target.as_str()).collect();
    assert_eq!(
        targets,
        vec![
            "/var/lib/app/lock",
            "/var/lib/app/cache",
            "/var/lib/app/data"
        ],
        "ranked by anchor event"
    );
    let by = |t: &str| *fs.iter().find(|f| f.target == t).unwrap();
    let f = by("/var/lib/app/lock");
    assert_eq!(f.confidence, Confidence::Verified);
    assert_eq!(f.severity, Severity::Info);
    assert_eq!(f.supporting_events, vec![x]);
    assert!(f.title.starts_with("New file created"));
    assert_eq!(by("/var/lib/app/cache").supporting_events, vec![m]);
    assert_eq!(by("/var/lib/app/data").supporting_events, vec![r]);
    // The graph keeps the distinction.
    let (_, g) = d.graph();
    assert!(g.edges.iter().any(|e| e.to == "file:/var/lib/app/data.db"
        && e.kind == runfoil_analysis::graph::EdgeKind::CreatedOrTruncated));
}

#[test]
fn b004_negative_and_incomplete() {
    let mut d = Doc::new();
    let p = start(&mut d, 40, "/opt/app/bin/app");
    d.call(
        &p,
        "openat",
        openat_args("/var/lib/app/lock", &["O_WRONLY", "O_CREAT", "O_EXCL"]),
        R::Err("EEXIST"),
    );
    d.call(
        &p,
        "mkdir",
        vec![s("/var/lib/app/cache"), sym("0755")],
        R::Err("EEXIST"),
    );
    d.call(
        &p,
        "openat",
        openat_args("/var/lib/app/data.db", &["O_RDWR"]),
        R::OkFd(3, "/var/lib/app/data.db"),
    );
    d.call(
        &p,
        "mkdir",
        vec![s("/var/lib/app/new"), sym("0755")],
        R::Attempted,
    );
    d.partial_last("unfinished_at_eof");
    let (_, diag) = d.diagnose();
    assert!(of(&diag, B004).is_empty(), "{:#?}", of(&diag, B004));
}

// ----- RF-B005 ------------------------------------------------------------------------------

#[test]
fn b005_credential_changes() {
    let mut d = Doc::new();
    let p = start(&mut d, 50, "/usr/sbin/daemon");
    let a = d.call(&p, "setgroups", vec![i(0), arr(vec![])], R::Ok(0));
    let b = d.call(&p, "setgid", vec![i(1000)], R::Ok(0));
    d.call(&p, "setuid", vec![i(1000)], R::Ok(0));
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    let f = one(&diag, B005);
    assert_eq!(
        f.severity,
        Severity::Low,
        "dropping to uid 1000; setgroups(0, []) is not 'to root'"
    );
    assert_eq!(f.supporting_events.len(), 3);
    assert_eq!(f.supporting_events[0], a);
    assert!(f.supporting_events.contains(&b));
    assert!(
        f.missing_context
            .iter()
            .any(|m| m.contains("gained or dropped"))
    );

    let mut d = Doc::new();
    let p = start(&mut d, 50, "/opt/app/bin/app");
    d.call(&p, "setuid", vec![i(0)], R::Ok(0));
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    let f = one(&diag, B005);
    assert_eq!(f.severity, Severity::Medium);
    assert!(f.statement.contains("to 0"));
}

#[test]
fn b005_negative_and_incomplete() {
    let mut d = Doc::new();
    let p = start(&mut d, 50, "/opt/app/bin/app");
    d.call(&p, "setuid", vec![i(0)], R::Err("EPERM"));
    d.call(&p, "setgid", vec![i(0)], R::Attempted);
    d.partial_last("unfinished_at_eof");
    let (_, diag) = d.diagnose();
    assert!(of(&diag, B005).is_empty());
    // The refused setuid is a permission observation instead.
    let f = one(&diag, "RF-D003");
    assert_eq!(f.errno.as_deref(), Some("EPERM"));
}

// ----- RF-B006 ------------------------------------------------------------------------------

fn mmap_args(prot: &[&str], flags: &[&str], fd: runfoil_core::Arg) -> Vec<runfoil_core::Arg> {
    vec![null(), i(4096), fl(prot), fl(flags), fd, i(0)]
}

#[test]
fn b006_writable_executable_memory() {
    let mut d = Doc::new();
    let p = start(&mut d, 60, "/opt/app/bin/jit");
    let a = d.call(
        &p,
        "mmap",
        mmap_args(
            &["PROT_READ", "PROT_WRITE", "PROT_EXEC"],
            &["MAP_PRIVATE", "MAP_ANONYMOUS"],
            i(-1),
        ),
        R::Ok(0x7f00_0000),
    );
    let b = d.call(
        &p,
        "mprotect",
        vec![
            hex("0x7f0000000000"),
            i(4096),
            fl(&["PROT_READ", "PROT_WRITE", "PROT_EXEC"]),
        ],
        R::Ok(0),
    );
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    let f = one(&diag, B006);
    assert_eq!(
        f.severity,
        Severity::Low,
        "anonymous W+X is common for JITs"
    );
    assert_eq!(f.supporting_events, vec![a, b]);
    assert_eq!(f.target, p);

    let mut d = Doc::new();
    let p = start(&mut d, 60, "/opt/app/bin/app");
    d.call(
        &p,
        "openat",
        openat_args("/opt/app/lib/blob.bin", &["O_RDWR"]),
        R::OkFd(3, "/opt/app/lib/blob.bin"),
    );
    d.call(
        &p,
        "mmap",
        mmap_args(
            &["PROT_WRITE", "PROT_EXEC"],
            &["MAP_SHARED"],
            fdp(3, "/opt/app/lib/blob.bin"),
        ),
        R::Ok(0x7f00_0000),
    );
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    let f = one(&diag, B006);
    assert_eq!(f.severity, Severity::Medium, "file-backed W+X mapping");
}

#[test]
fn b006_negative_and_incomplete() {
    let mut d = Doc::new();
    let p = start(&mut d, 60, "/opt/app/bin/app");
    d.call(
        &p,
        "mmap",
        mmap_args(&["PROT_READ", "PROT_EXEC"], &["MAP_PRIVATE"], i(-1)),
        R::Ok(0x7f00_0000),
    );
    d.call(
        &p,
        "mprotect",
        vec![
            hex("0x7f0000000000"),
            i(4096),
            fl(&["PROT_READ", "PROT_WRITE"]),
        ],
        R::Ok(0),
    );
    d.call(
        &p,
        "mprotect",
        vec![
            hex("0x7f0000000000"),
            i(4096),
            fl(&["PROT_WRITE", "PROT_EXEC"]),
        ],
        R::Err("EACCES"),
    );
    d.call(
        &p,
        "mmap",
        mmap_args(
            &["PROT_WRITE", "PROT_EXEC"],
            &["MAP_PRIVATE", "MAP_ANONYMOUS"],
            i(-1),
        ),
        R::Attempted,
    );
    d.partial_last("unfinished_at_eof");
    let (_, diag) = d.diagnose();
    assert!(of(&diag, B006).is_empty(), "{:#?}", of(&diag, B006));
}

// ----- cross-cutting ------------------------------------------------------------------------

#[test]
fn behavioral_findings_rank_after_diagnostic_ones() {
    let mut d = Doc::new();
    let p = start(&mut d, 70, "/opt/app/bin/app");
    d.call(
        &p,
        "openat",
        openat_args("/home/u/.aws/credentials", &["O_RDONLY"]),
        R::OkFd(3, "/home/u/.aws/credentials"),
    );
    d.call(
        &p,
        "read",
        vec![fdp(3, "/home/u/.aws/credentials"), payload(9), i(9)],
        R::Ok(9),
    );
    d.call(
        &p,
        "openat",
        openat_args("/etc/app/app.conf", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    d.call(
        &p,
        "newfstatat",
        stat_args("/home/u/.app.rc"),
        R::Err("ENOENT"),
    );
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    let first_b = diag
        .findings
        .iter()
        .position(|f| f.rule_id.starts_with("RF-B"))
        .unwrap();
    assert!(
        diag.findings[..first_b]
            .iter()
            .all(|f| f.rule_id.starts_with("RF-D"))
    );
    assert!(
        diag.findings[first_b..]
            .iter()
            .all(|f| f.rule_id.starts_with("RF-B"))
    );
    // A high-severity behavioral finding still ranks after an info-level diagnostic one.
    assert_eq!(behavioral(&diag)[0].severity, Severity::High);
    assert!(
        diag.findings[..first_b]
            .iter()
            .any(|f| f.severity == Severity::Info)
    );
}

#[test]
fn renamed_paths_produce_the_same_behavioral_findings() {
    fn run(name: &str) -> Vec<(String, String, Severity)> {
        let mut d = Doc::new();
        let p = start(&mut d, 80, &format!("/opt/{name}/bin/{name}"));
        let conf = format!("/etc/{name}/{name}.conf");
        d.call(
            &p,
            "openat",
            openat_args(&conf, &["O_WRONLY", "O_TRUNC"]),
            R::OkFd(3, &conf),
        );
        d.call(&p, "write", vec![fdp(3, &conf), payload(5), i(5)], R::Ok(5));
        let tmp = format!("/tmp/{name}-helper");
        d.call(&p, "execve", execve_args(&tmp, &["h"]), R::Ok(0));
        d.exit(&p, 0);
        let (_, diag) = d.diagnose();
        diag.findings
            .iter()
            .map(|f| (f.id.clone(), f.target.replace(name, "<N>"), f.severity))
            .collect()
    }
    let a = run("alpha");
    let b = run("zeta_tool");
    assert!(!a.is_empty());
    assert_eq!(a, b);
}

// ----- process images, transfers and replaced files ----------------------------------------

#[test]
fn actor_image_is_the_image_at_event_time() {
    let mut d = Doc::new();
    let p = start(&mut d, 500, "/tmp/.cache/dropper");
    d.call(
        &p,
        "openat",
        openat_args("/home/u/.aws/credentials", &["O_RDONLY", "O_CLOEXEC"]),
        R::OkFd(3, "/home/u/.aws/credentials"),
    );
    d.call(&p, "read", read_args(3, 32), R::Ok(32));
    d.call(&p, "close", vec![i(3)], R::Ok(0));
    d.call(&p, "execve", execve_args("/usr/bin/ls", &["ls"]), R::Ok(0));
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    let f = one(&diag, B002);
    assert!(
        f.statement
            .starts_with("p1 (pid 500, /tmp/.cache/dropper, later exec'd /usr/bin/ls) accessed"),
        "{}",
        f.statement
    );
    // An exec is attributed to the image that called it.
    let mut d = Doc::new();
    let sh = start(&mut d, 10, "/usr/bin/sh");
    let c = d.call(&sh, "clone", clone_args(&["SIGCHLD"]), R::Ok(11));
    let k = d.child(11, &sh, &c);
    d.call(
        &k,
        "execve",
        execve_args("/tmp/x7/run.bin", &["run.bin"]),
        R::Ok(0),
    );
    d.exit(&k, 0);
    d.exit(&sh, 0);
    let (_, diag) = d.diagnose();
    let f = one(&diag, B001);
    assert!(
        f.statement.starts_with(
            "p2 (pid 11, /usr/bin/sh, inherited image) executed /tmp/x7/run.bin from /tmp"
        ),
        "{}",
        f.statement
    );
}

#[test]
fn execveat_empty_path_is_labelled_with_the_resolved_image() {
    let mut d = Doc::new();
    let p = start(&mut d, 800, "/usr/bin/loader");
    d.call(
        &p,
        "openat",
        openat_args("/tmp/.x/payload", &["O_RDONLY", "O_CLOEXEC"]),
        R::OkFd(3, "/tmp/.x/payload"),
    );
    d.call(
        &p,
        "execveat",
        vec![
            i(3),
            s(""),
            arr(vec![s("payload")]),
            Arg::Omitted { note: None },
            fl(&["AT_EMPTY_PATH"]),
        ],
        R::Ok(0),
    );
    d.call(
        &p,
        "openat",
        openat_args("/etc/shadow", &["O_RDONLY"]),
        R::OkFd(4, "/etc/shadow"),
    );
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    let f = one(&diag, B002);
    assert!(
        f.statement
            .starts_with("p1 (pid 800, /tmp/.x/payload) accessed"),
        "{}",
        f.statement
    );
    let mut doc = d.build();
    // The importer records the literal (empty) path argument as the executable.
    doc.processes[0].executable = Some(String::new());
    let limits = runfoil_core::limits::AnalysisLimits::default();
    let rt = runfoil_runtime::reconstruct(&doc, &limits);
    let g = runfoil_analysis::graph::build(&doc, &rt, &limits);
    let label = &g.nodes.iter().find(|n| n.id == "proc:p1").unwrap().label;
    assert!(label.contains("/tmp/.x/payload"), "{label}");
    assert!(!label.contains("  "), "{label}");
}

#[test]
fn in_kernel_transfers_are_confirmed_reads_of_their_source() {
    let mut d = Doc::new();
    let p = start(&mut d, 840, "/usr/bin/exf");
    let open = d.call(
        &p,
        "openat",
        openat_args("/etc/shadow", &["O_RDONLY"]),
        R::OkFd(3, "/etc/shadow"),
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
        vec![i(4), sin("127.0.0.1", 9000), i(16)],
        R::Ok(0),
    );
    let send = d.call(
        &p,
        "sendfile",
        vec![i(4), i(3), null(), i(4096)],
        R::Ok(1200),
    );
    d.call(
        &p,
        "openat",
        openat_args("/home/u/.aws/credentials", &["O_RDONLY"]),
        R::OkFd(5, "/home/u/.aws/credentials"),
    );
    d.call(
        &p,
        "openat",
        openat_args("/var/tmp/out", &["O_WRONLY", "O_CREAT", "O_EXCL"]),
        R::OkFd(6, "/var/tmp/out"),
    );
    let copy = d.call(
        &p,
        "copy_file_range",
        vec![i(5), null(), i(6), null(), i(65536), i(0)],
        R::Ok(116),
    );
    // A transfer of zero bytes reads nothing.
    d.call(
        &p,
        "openat",
        openat_args("/etc/gshadow", &["O_RDONLY"]),
        R::OkFd(7, "/etc/gshadow"),
    );
    d.call(&p, "pipe2", vec![arr(vec![i(8), i(9)]), i(0)], R::Ok(0));
    d.call(
        &p,
        "splice",
        vec![i(7), null(), i(9), null(), i(65536), i(0)],
        R::Ok(0),
    );
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    let fs = of(&diag, B002);
    let shadow = fs.iter().find(|f| f.target == "/etc/shadow").unwrap();
    assert_eq!(shadow.severity, Severity::High);
    assert!(shadow.title.contains("read"), "{}", shadow.title);
    assert!(
        shadow.statement.contains("confirmed read of 1200 byte(s)"),
        "{}",
        shadow.statement
    );
    assert!(shadow.supporting_events.contains(&open) && shadow.supporting_events.contains(&send));
    assert_eq!(
        shadow.confidence,
        Confidence::Derived,
        "read through a descriptor"
    );
    let creds = fs
        .iter()
        .find(|f| f.target == "/home/u/.aws/credentials")
        .unwrap();
    assert_eq!(creds.severity, Severity::High);
    assert!(creds.supporting_events.contains(&copy));
    assert!(creds.statement.contains("confirmed read of 116 byte(s)"));
    let gshadow = fs.iter().find(|f| f.target == "/etc/gshadow").unwrap();
    assert_eq!(gshadow.severity, Severity::Medium, "opened, nothing read");
    // The graph shows the transfer as a read of the source.
    let (_, g) = d.graph();
    let read = g
        .edges
        .iter()
        .find(|e| e.to == "file:/etc/shadow" && e.kind == runfoil_analysis::graph::EdgeKind::Read)
        .unwrap_or_else(|| panic!("{:#?}", g.edges));
    assert_eq!(read.events, vec![send]);
}

#[test]
fn rename_onto_an_existing_file_is_not_a_new_file() {
    let mut d = Doc::new();
    let p = start(&mut d, 1600, "/usr/bin/cfgtool");
    d.call(
        &p,
        "openat",
        openat_args("/etc/cfgtool/cfgtool.conf", &["O_RDONLY"]),
        R::OkFd(3, "/etc/cfgtool/cfgtool.conf"),
    );
    d.call(&p, "read", read_args(3, 4), R::Ok(4));
    d.call(&p, "close", vec![i(3)], R::Ok(0));
    d.call(
        &p,
        "openat",
        openat_args(
            "/etc/cfgtool/cfgtool.conf.tmp",
            &["O_WRONLY", "O_CREAT", "O_TRUNC"],
        ),
        R::OkFd(3, "/etc/cfgtool/cfgtool.conf.tmp"),
    );
    d.call(&p, "write", write_args(3, 4), R::Ok(4));
    d.call(&p, "close", vec![i(3)], R::Ok(0));
    let replace = d.call(
        &p,
        "rename",
        vec![
            s("/etc/cfgtool/cfgtool.conf.tmp"),
            s("/etc/cfgtool/cfgtool.conf"),
        ],
        R::Ok(0),
    );
    // A file that was removed first: the rename onto it does establish it again.
    d.call(&p, "unlink", vec![s("/var/lib/cfgtool/state")], R::Ok(0));
    d.call(
        &p,
        "openat",
        openat_args(
            "/var/lib/cfgtool/state.new",
            &["O_WRONLY", "O_CREAT", "O_EXCL"],
        ),
        R::OkFd(4, "/var/lib/cfgtool/state.new"),
    );
    let readded = d.call(
        &p,
        "rename",
        vec![s("/var/lib/cfgtool/state.new"), s("/var/lib/cfgtool/state")],
        R::Ok(0),
    );
    // RENAME_NOREPLACE succeeds only when the destination did not exist.
    let noreplace = d.call(
        &p,
        "renameat2",
        vec![
            cwd(),
            s("/var/lib/cfgtool/a"),
            cwd(),
            s("/var/lib/cfgtool/b"),
            fl(&["RENAME_NOREPLACE"]),
        ],
        R::Ok(0),
    );
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    let fs = of(&diag, B004);
    assert!(
        fs.iter().all(|f| f.target != "/etc/cfgtool/cfgtool.conf"),
        "the rename replaced an existing file ({replace}): {fs:#?}"
    );
    let state = fs
        .iter()
        .find(|f| f.target == "/var/lib/cfgtool/state")
        .unwrap();
    assert!(state.supporting_events.contains(&readded));
    assert!(
        state.statement.contains("No earlier access"),
        "{}",
        state.statement
    );
    let b = fs
        .iter()
        .find(|f| f.target == "/var/lib/cfgtool/b")
        .unwrap();
    assert_eq!(b.supporting_events[0], noreplace);
    assert!(b.statement.contains("RENAME_NOREPLACE"), "{}", b.statement);
    // RF-B003 still reports the configuration change.
    assert!(
        of(&diag, B003)
            .iter()
            .any(|f| f.target == "/etc/cfgtool/cfgtool.conf"
                && f.supporting_events.contains(&replace))
    );
}

#[test]
fn next_steps_are_not_repeated() {
    let mut d = Doc::new();
    let p = start(&mut d, 20, "/opt/app/bin/app");
    d.call(
        &p,
        "openat",
        openat_args("/etc/app/app.conf", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    d.call(
        &p,
        "openat",
        openat_args("/etc/shadow", &["O_RDONLY"]),
        R::OkFd(3, "/etc/shadow"),
    );
    d.call(
        &p,
        "openat",
        openat_args("/etc/app/app.ini", &["O_WRONLY", "O_TRUNC"]),
        R::OkFd(4, "/etc/app/app.ini"),
    );
    d.call(&p, "write", write_args(4, 3), R::Ok(3));
    d.exit(&p, 1);
    let (_, diag) = d.diagnose();
    for f in &diag.findings {
        for (n, a) in f.next_steps.iter().enumerate() {
            for b in f.next_steps.iter().skip(n + 1) {
                for phrase in [
                    "should exist on this host",
                    "expected to use",
                    "packaged or version-controlled state",
                ] {
                    assert!(
                        !(a.contains(phrase) && b.contains(phrase)),
                        "{}: near-duplicate next steps {a:?} / {b:?}",
                        f.id
                    );
                }
            }
        }
    }
}
