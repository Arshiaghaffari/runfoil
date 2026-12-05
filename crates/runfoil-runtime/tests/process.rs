//! Process identity, spawn/exec/exit, roles and ancestry.

mod common;

use common::*;
use runfoil_core::{Outcome, Relation};
use runfoil_runtime::{OpKind, notes};

#[test]
fn fork_creates_process_thread_clone_does_not() {
    let mut d = Doc::new();
    let p1 = d.root(100);
    d.call(
        &p1,
        "execve",
        execve_args("/usr/bin/app", &["app"]),
        R::Ok(0),
    );
    let fork = d.call(
        &p1,
        "clone",
        clone_args(&["CLONE_CHILD_SETTID", "SIGCHLD"]),
        R::Ok(101),
    );
    let p2 = d.child(101, &p1, &fork);
    let thread = d.call(
        &p1,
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
    d.thread(&p1, 102);
    // The thread opens a file; the leader later reads it through the shared table.
    let open = d.call_task(
        &p1,
        102,
        "openat",
        openat_args("/data/in.txt", &["O_RDONLY"]),
        R::Ok(3),
    );
    let read = d.call(
        &p1,
        "read",
        vec![i(3), redacted_payload(10), i(10)],
        R::Ok(10),
    );
    d.call(&p2, "exit_group", vec![i(0)], R::Attempted);
    d.exit(&p2, 0);
    d.exit(&p1, 0);
    let (_, rt) = d.run();

    assert_eq!(
        rt.processes.len(),
        2,
        "thread clone must not create a process"
    );
    let spawn = op(&rt, &fork);
    assert_eq!(spawn.kind, OpKind::Spawn);
    assert_eq!(spawn.child.as_deref(), Some(p2.as_str()));
    assert!(spawn.flags.contains(&"SIGCHLD".to_string()));
    let t = op(&rt, &thread);
    assert_eq!(t.kind, OpKind::Other);
    assert_eq!(t.child, None);
    assert!(t.flags.contains(&"CLONE_THREAD".to_string()));
    assert_eq!(op(&rt, &open).process, p1);
    let r = op(&rt, &read);
    assert_eq!(r.path.as_ref().unwrap().path, "/data/in.txt");
    assert_eq!(r.path.as_ref().unwrap().relation, Relation::Derived);
    assert_eq!(rt.process(&p1).unwrap().children, vec![p2.clone()]);
    assert_eq!(
        rt.process(&p2).unwrap().parent.as_deref(),
        Some(p1.as_str())
    );
}

#[test]
fn thread_clone_flags_in_expression_form_are_recognized() {
    let mut d = Doc::new();
    let p1 = d.root(100);
    let thread = d.call(
        &p1,
        "clone3",
        vec![
            st(vec![
                ("flags", Arg_expr("CLONE_VM|CLONE_THREAD|CLONE_SIGHAND")),
                ("exit_signal", i(0)),
            ]),
            i(88),
        ],
        R::Ok(102),
    );
    let (_, rt) = d.run();
    assert_eq!(op(&rt, &thread).kind, OpKind::Other);
}

#[allow(non_snake_case)]
fn Arg_expr(v: &str) -> runfoil_core::Arg {
    runfoil_core::Arg::Expr { v: v.into() }
}

#[test]
fn failed_exec_keeps_chain_and_reports_failure() {
    let mut d = Doc::new();
    let p1 = d.root(200);
    d.call(
        &p1,
        "execve",
        execve_args("/usr/bin/app", &["app"]),
        R::Ok(0),
    );
    d.call(
        &p1,
        "openat",
        openat_args("/etc/app.conf", &["O_RDONLY", "O_CLOEXEC"]),
        R::Ok(3),
    );
    let fork = d.call(&p1, "fork", vec![], R::Ok(201));
    let p2 = d.child(201, &p1, &fork);
    let bad = d.call(
        &p2,
        "execve",
        execve_args("/opt/missing/tool", &["tool"]),
        R::Err("ENOENT"),
    );
    // A failed exec does not drop close-on-exec descriptors.
    let read = d.call(&p2, "read", vec![i(3), redacted_payload(4), i(4)], R::Ok(4));
    d.exit(&p2, 127);
    d.exit(&p1, 0);
    let (_, rt) = d.run();

    let e = op(&rt, &bad);
    assert_eq!(e.kind, OpKind::Exec);
    assert_eq!(e.outcome, Outcome::Failed);
    assert_eq!(e.errno.as_deref(), Some("ENOENT"));
    assert_eq!(e.exec.as_ref().unwrap().path, "/opt/missing/tool");
    assert_eq!(e.exec.as_ref().unwrap().argv, vec!["tool"]);
    let child = rt.process(&p2).unwrap();
    assert_eq!(child.exe_chain, vec!["/usr/bin/app"]);
    assert_eq!(child.role, "/usr/bin/app");
    assert_eq!(child.exit.as_ref().unwrap().code, Some(127));
    assert_eq!(path_of(&rt, &read), Some("/etc/app.conf"));
}

#[test]
fn exec_chain_and_role_follow_ancestry() {
    let mut d = Doc::new();
    let p1 = d.root(300);
    d.call(
        &p1,
        "execve",
        execve_args("/usr/local/bin/app", &["app"]),
        R::Ok(0),
    );
    let c1 = d.call(&p1, "vfork", vec![], R::Ok(301));
    let p2 = d.child(301, &p1, &c1);
    d.call(
        &p2,
        "execve",
        execve_args("/bin/sh", &["sh", "-c", "gzip x"]),
        R::Ok(0),
    );
    let c2 = d.call(&p2, "clone", clone_args(&["SIGCHLD"]), R::Ok(302));
    let p3 = d.child(302, &p2, &c2);
    d.call(
        &p3,
        "execve",
        execve_args("/usr/bin/gzip", &["gzip", "x"]),
        R::Ok(0),
    );
    // A forked child that never execs keeps the parent's chain.
    let c3 = d.call(&p1, "fork", vec![], R::Ok(303));
    let p4 = d.child(303, &p1, &c3);
    d.call(&p4, "getpid", vec![], R::Ok(303));
    let (_, rt) = d.run();

    assert_eq!(rt.process(&p1).unwrap().role, "/usr/local/bin/app");
    assert_eq!(rt.process(&p2).unwrap().role, "/usr/local/bin/app>/bin/sh");
    assert_eq!(
        rt.process(&p3).unwrap().role,
        "/usr/local/bin/app>/bin/sh>/usr/bin/gzip"
    );
    assert_eq!(rt.process(&p4).unwrap().role, "/usr/local/bin/app");
    assert_eq!(
        rt.process(&p1).unwrap().children,
        vec![p2.clone(), p4.clone()]
    );
    assert_eq!(rt.process(&p2).unwrap().children, vec![p3.clone()]);
}

#[test]
fn incomplete_ancestry_role_starts_with_unknown() {
    let mut d = Doc::new();
    // Attached mid-life: first event is not an exec, parent unknown.
    let p1 = d.root(400);
    d.call(&p1, "read", vec![i(0), redacted_payload(1), i(1)], R::Ok(1));
    let c = d.call(&p1, "fork", vec![], R::Ok(401));
    let p2 = d.child(401, &p1, &c);
    d.call(
        &p2,
        "execve",
        execve_args("/usr/bin/worker", &["worker"]),
        R::Ok(0),
    );
    d.call(
        &p1,
        "execve",
        execve_args("/usr/bin/next", &["next"]),
        R::Ok(0),
    );
    let (_, rt) = d.run();

    let root = rt.process(&p1).unwrap();
    assert!(root.role.starts_with('?'), "role {}", root.role);
    assert_eq!(root.exe_chain, vec!["?", "/usr/bin/next"]);
    assert_eq!(rt.process(&p2).unwrap().role, "?>/usr/bin/worker");
    assert_eq!(root.parent, None);
}

#[test]
fn root_whose_first_exec_fails_has_unknown_image() {
    let mut d = Doc::new();
    let p1 = d.root(450);
    d.call(
        &p1,
        "execve",
        execve_args("/nope", &["nope"]),
        R::Err("ENOENT"),
    );
    d.exit(&p1, 1);
    let (_, rt) = d.run();
    assert_eq!(rt.process(&p1).unwrap().role, "?");
}

#[test]
fn pid_reuse_gives_separate_instances_and_fd_tables() {
    let mut d = Doc::new();
    let p1 = d.root(500);
    d.call(
        &p1,
        "execve",
        execve_args("/usr/bin/first", &["first"]),
        R::Ok(0),
    );
    d.call(
        &p1,
        "openat",
        openat_args("/var/one", &["O_RDONLY"]),
        R::Ok(3),
    );
    d.exit(&p1, 0);
    let p2 = d.root(500);
    let read = d.call(&p2, "read", vec![i(3), redacted_payload(1), i(1)], R::Ok(1));
    let (doc, rt) = d.run();

    assert_eq!(doc.processes[1].generation, 1);
    assert_ne!(p1, p2);
    let r = op(&rt, &read);
    assert_eq!(r.process, p2);
    assert_eq!(
        r.path, None,
        "a reused PID must not see the old instance's descriptors"
    );
    assert_eq!(rt.process(&p1).unwrap().role, "/usr/bin/first");
    assert_eq!(rt.process(&p2).unwrap().role, "?");
    assert_eq!(rt.ops_of(&p2).count(), 1);
}

#[test]
fn child_seen_before_parents_clone_returns_still_inherits() {
    let mut d = Doc::new();
    let p1 = d.root(600);
    d.call(
        &p1,
        "execve",
        execve_args("/usr/bin/app", &["app"]),
        R::Ok(0),
    );
    d.call(
        &p1,
        "openat",
        openat_args("/srv/log", &["O_WRONLY", "O_APPEND"]),
        R::Ok(4),
    );
    // With -f the child's first line can precede the parent's clone line.
    let clone_id = format!("e{}", 4);
    let p2 = d.child(601, &p1, &clone_id);
    let early = d.call(
        &p2,
        "write",
        vec![i(4), redacted_payload(3), i(3)],
        R::Ok(3),
    );
    let clone = d.call(&p1, "clone", clone_args(&["SIGCHLD"]), R::Ok(601));
    assert_eq!(clone, clone_id);
    let (_, rt) = d.run();

    assert_eq!(path_of(&rt, &early), Some("/srv/log"));
    assert_eq!(op(&rt, &clone).child.as_deref(), Some(p2.as_str()));
    assert_eq!(rt.process(&p2).unwrap().role, "/usr/bin/app");
}

#[test]
fn exit_killed_and_signal_ops() {
    let mut d = Doc::new();
    let p1 = d.root(700);
    d.call(
        &p1,
        "execve",
        execve_args("/usr/bin/app", &["app"]),
        R::Ok(0),
    );
    let c = d.call(&p1, "fork", vec![], R::Ok(701));
    let p2 = d.child(701, &p1, &c);
    d.call(
        &p2,
        "execve",
        execve_args("/usr/bin/sleep", &["sleep", "9"]),
        R::Ok(0),
    );
    let kill = d.call(&p1, "kill", vec![i(701), sym("SIGTERM")], R::Ok(0));
    let tg = d.call(
        &p1,
        "tgkill",
        vec![i(700), i(700), sym("SIGUSR1")],
        R::Ok(0),
    );
    let killed = d.killed(&p2, "SIGTERM");
    let sig = d.signal(&p1, "SIGCHLD");
    let thread_exit = {
        d.thread(&p1, 702);
        let id = d.next_id();
        d.call_task(&p1, 702, "exit", vec![i(0)], R::Attempted);
        id
    };
    let exit = d.exit(&p1, 0);
    let (_, rt) = d.run();

    assert_eq!(op(&rt, &kill).kind, OpKind::Signal);
    assert_eq!(op(&rt, &kill).flags, vec!["SIGTERM"]);
    assert_eq!(op(&rt, &tg).flags, vec!["SIGUSR1"]);
    let k = op(&rt, &killed);
    assert_eq!(k.kind, OpKind::Killed);
    assert_eq!(k.flags, vec!["SIGTERM"]);
    assert_eq!(op(&rt, &sig).kind, OpKind::Signal);
    assert_eq!(op(&rt, &sig).flags, vec!["SIGCHLD"]);
    assert!(no_op(&rt, &thread_exit), "exit syscall itself yields no op");
    assert_eq!(op(&rt, &exit).kind, OpKind::Exit);
    let exit_info = rt.process(&p1).unwrap().exit.clone().unwrap();
    assert_eq!(exit_info.code, Some(0));
    assert_eq!(
        rt.process(&p2)
            .unwrap()
            .exit
            .as_ref()
            .unwrap()
            .signal
            .as_deref(),
        Some("SIGTERM")
    );
}

#[test]
fn thread_exit_record_is_not_process_exit() {
    let mut d = Doc::new();
    let p1 = d.root(800);
    d.thread(&p1, 801);
    let ev = d.next_id();
    // A `+++ exited +++` record from a non-leader task.
    d.call_task(&p1, 801, "gettid", vec![], R::Ok(801));
    let _ = ev;
    let thread_rec = {
        let id = d.next_id();
        // Build an Exit record attributed to task 801.
        d.call_task(&p1, 801, "exit", vec![i(0)], R::Attempted);
        id
    };
    let (mut doc, _) = d.run();
    let idx = doc.events.iter().position(|e| e.id == thread_rec).unwrap();
    doc.events[idx].kind = runfoil_core::EventKind::Exit;
    let rt = runfoil_runtime::reconstruct(&doc, &Default::default());
    assert!(no_op(&rt, &thread_rec));
}

#[test]
fn credentials_and_ptrace() {
    let mut d = Doc::new();
    let p1 = d.root(900);
    let su = d.call(&p1, "setresuid", vec![i(-1), i(0), i(-1)], R::Err("EPERM"));
    let cap = d.call(&p1, "capset", vec![st(vec![]), st(vec![])], R::Ok(0));
    let pt = d.call(&p1, "ptrace", vec![sym("PTRACE_ATTACH"), i(42)], R::Ok(0));
    let (_, rt) = d.run();
    let o = op(&rt, &su);
    assert_eq!(
        (o.kind, o.outcome),
        (OpKind::SetCredentials, Outcome::Failed)
    );
    assert_eq!(o.flags, vec!["-1", "0", "-1"]);
    assert_eq!(op(&rt, &cap).kind, OpKind::SetCredentials);
    assert_eq!(op(&rt, &pt).kind, OpKind::Ptrace);
    assert_eq!(op(&rt, &pt).flags, vec!["PTRACE_ATTACH"]);
}

#[test]
fn unknown_process_reference_is_skipped_with_note() {
    let mut d = Doc::new();
    let p1 = d.root(1000);
    let good = d.call(&p1, "openat", openat_args("/x", &["O_RDONLY"]), R::Ok(3));
    let bad = d.call(&p1, "openat", openat_args("/y", &["O_RDONLY"]), R::Ok(4));
    let mut doc = d.build();
    doc.events[1].process = "p99".into();
    let rt = runfoil_runtime::reconstruct(&doc, &Default::default());
    assert_refs_valid(&doc, &rt);
    assert!(!no_op(&rt, &good));
    assert!(no_op(&rt, &bad));
    assert_eq!(rt.notes, vec![notes::UNKNOWN_PROCESS_REFERENCE]);
    assert!(!rt.truncated);
}

#[test]
fn dangling_and_self_parent_links_are_dropped_with_note() {
    let mut d = Doc::new();
    let p1 = d.root(1100);
    d.call(&p1, "getpid", vec![], R::Ok(1100));
    let p2 = d.root(1101);
    d.call(&p2, "getpid", vec![], R::Ok(1101));
    let mut doc = d.build();
    doc.processes[0].parent.process = Some("p77".into());
    doc.processes[1].parent.process = Some(p2.clone());
    let rt = runfoil_runtime::reconstruct(&doc, &Default::default());
    assert_refs_valid(&doc, &rt);
    assert_eq!(rt.process(&p1).unwrap().parent, None);
    assert_eq!(rt.process(&p2).unwrap().parent, None);
    assert!(
        rt.notes
            .contains(&notes::INCONSISTENT_PARENT_LINK.to_string())
    );
}

#[test]
fn spawn_without_child_record_and_failed_fork() {
    let mut d = Doc::new();
    let p1 = d.root(1200);
    let lost = d.call(&p1, "clone", clone_args(&["SIGCHLD"]), R::Ok(1201));
    let failed = d.call(&p1, "fork", vec![], R::Err("EAGAIN"));
    let child_side = d.call(&p1, "clone", clone_args(&["SIGCHLD"]), R::Ok(0));
    let (_, rt) = d.run();
    assert_eq!(op(&rt, &lost).kind, OpKind::Spawn);
    assert_eq!(op(&rt, &lost).child, None);
    assert_eq!(op(&rt, &failed).outcome, Outcome::Failed);
    assert!(no_op(&rt, &child_side));
}

#[test]
fn exe_chain_bound_elides_middle() {
    let mut d = Doc::new();
    let p1 = d.root(1300);
    for n in 0..40 {
        d.call(
            &p1,
            "execve",
            execve_args(&format!("/bin/stage{n}"), &["s"]),
            R::Ok(0),
        );
    }
    let (_, rt) = d.run();
    let p = rt.process(&p1).unwrap();
    assert!(p.exe_chain.len() <= 32);
    assert_eq!(p.exe_chain[0], "/bin/stage0");
    assert_eq!(p.exe_chain[1], "...");
    assert_eq!(p.exe_chain.last().unwrap(), "/bin/stage39");
    assert!(rt.truncated);
    assert!(rt.notes.contains(&notes::EXE_CHAIN_LIMIT.to_string()));
}

/// RI-3: building the children lists is linear. One parent with 150,000 children used to
/// cost O(children²) string comparisons (about 1.1·10¹⁰ here; 100,000 children took 27 s in
/// a debug build); the linear version takes well under a second, so the bound leaves a wide
/// margin for loaded machines.
#[test]
fn wide_fan_out_children_are_linear_and_unique() {
    const CHILDREN: u32 = 150_000;
    let mut d = Doc::new();
    let p1 = d.root(1);
    d.call(
        &p1,
        "execve",
        execve_args("/usr/bin/fan", &["fan"]),
        R::Ok(0),
    );
    let mut kids = Vec::with_capacity(CHILDREN as usize);
    for n in 0..CHILDREN {
        let pid = 10 + n;
        let fork = d.call(
            &p1,
            "clone",
            clone_args(&["SIGCHLD"]),
            R::Ok(i64::from(pid)),
        );
        let c = d.child(pid, &p1, &fork);
        d.exit(&c, 0);
        kids.push(c);
    }
    d.exit(&p1, 0);
    let doc = d.build();
    let started = std::time::Instant::now();
    let rt = runfoil_runtime::reconstruct(&doc, &Default::default());
    let elapsed = started.elapsed();
    let parent = rt.process(&p1).unwrap();
    assert_eq!(parent.children, kids, "every child once, in document order");
    assert!(
        elapsed < std::time::Duration::from_secs(20),
        "reconstruct took {elapsed:?} for {CHILDREN} children"
    );
    assert_eq!(rt.capture_id, doc.capture.capture_id);
}

#[test]
fn runtime_carries_the_document_capture_id() {
    let mut d = Doc::new();
    let p = d.root(5);
    d.call(&p, "getpid", vec![], R::Ok(5));
    let (doc, rt) = d.run();
    assert_eq!(rt.capture_id, "cap-0123456789abcdef");
    assert_eq!(rt.capture_id, doc.capture.capture_id);
    let empty = Doc::new().build();
    let rt = runfoil_runtime::reconstruct(&empty, &Default::default());
    assert_eq!(rt.capture_id, empty.capture.capture_id);
}

/// RC-3 (runtime part): an exec from a non-leader thread shows up as `TID execve(...)
/// <unfinished ...>` followed by a resumed line on the leader that the importer cannot pair
/// (note `orphan_resume`). The completed resumed exec changed the image even though its
/// arguments are unreliable: it is an exec of an unknown image (`?` appended, close-on-exec
/// descriptors dropped), not ignored.
#[test]
fn orphan_resumed_exec_is_an_exec_of_an_unknown_image() {
    let mut d = Doc::new();
    let p = d.root(300);
    d.thread(&p, 301);
    d.call(&p, "execve", execve_args("/usr/bin/mt", &["mt"]), R::Ok(0));
    d.call(
        &p,
        "openat",
        openat_args("/data/cloexec", &["O_RDONLY", "O_CLOEXEC"]),
        R::Ok(3),
    );
    d.call(
        &p,
        "openat",
        openat_args("/data/keep", &["O_RDONLY"]),
        R::Ok(4),
    );
    d.call(&p, "fcntl", vec![i(4), sym("F_SETFD"), i(0)], R::Ok(0));
    let attempted = d.call_task(
        &p,
        301,
        "execve",
        execve_args("/tmp/.x/payload", &["payload"]),
        R::Attempted,
    );
    d.note_last("unfinished_at_eof");
    let resumed = d.call(&p, "execve", vec![], R::Ok(0));
    d.note_last("orphan_resume");
    let failed_orphan = d.call(&p, "execve", vec![], R::Err("ENOENT"));
    d.note_last("orphan_resume");
    let r3 = d.call(&p, "read", vec![i(3), redacted_payload(1), i(1)], R::Ok(1));
    let r4 = d.call(&p, "read", vec![i(4), redacted_payload(1), i(1)], R::Ok(1));
    d.exit(&p, 0);
    let (_, rt) = d.run();

    let a = op(&rt, &attempted);
    assert_eq!((a.kind, a.outcome), (OpKind::Exec, Outcome::Attempted));
    let e = op(&rt, &resumed);
    assert_eq!((e.kind, e.outcome), (OpKind::Exec, Outcome::Completed));
    assert_eq!(e.path, None);
    assert_eq!(e.exec, None);
    assert!(e.flags.is_empty());
    assert!(
        no_op(&rt, &failed_orphan),
        "a failed orphan exec changes nothing"
    );
    assert_eq!(rt.processes[0].exe_chain, vec!["/usr/bin/mt", "?"]);
    assert_eq!(rt.processes[0].role, "/usr/bin/mt>?");
    assert_eq!(op(&rt, &r3).path, None, "close-on-exec descriptor dropped");
    assert_eq!(path_of(&rt, &r4), Some("/data/keep"));
    assert!(
        rt.notes
            .contains(&notes::ORPHAN_RESUME_ARGS_IGNORED.to_string())
    );
}

/// RC-3 (coverage): the close-on-exec rule at an orphan resumed exec is the one of any
/// successful exec. Descriptors whose flag is unknown (registered from a `-y` return of an
/// unmodelled call) are dropped too, a pending connect on a dropped socket can no longer be
/// resolved, and a child forked afterwards inherits the chain ending in `?`. An orphan resumed
/// `execveat` behaves the same.
#[test]
fn orphan_resumed_exec_applies_cloexec_and_children_inherit_unknown_image() {
    let mut d = Doc::new();
    let p = d.root(320);
    d.call(&p, "execve", execve_args("/usr/bin/mt", &["mt"]), R::Ok(0));
    d.call(
        &p,
        "unmodelled_open",
        vec![],
        R::OkFd(3, "/data/unknown-flag"),
    );
    d.call(
        &p,
        "socket",
        vec![sym("AF_INET"), fl(&["SOCK_STREAM", "SOCK_CLOEXEC"]), i(0)],
        R::Ok(5),
    );
    let pending = d.call(
        &p,
        "connect",
        vec![i(5), sin("192.0.2.1", 443), i(16)],
        R::Pending("EINPROGRESS"),
    );
    d.call(
        &p,
        "openat",
        openat_args("/data/keep", &["O_RDONLY"]),
        R::Ok(4),
    );
    d.call(&p, "fcntl", vec![i(4), sym("F_SETFD"), i(0)], R::Ok(0));
    let resumed = d.call(&p, "execveat", vec![], R::Ok(0));
    d.note_last("orphan_resume");
    let r3 = d.call(&p, "read", vec![i(3), redacted_payload(1), i(1)], R::Ok(1));
    let r4 = d.call(&p, "read", vec![i(4), redacted_payload(1), i(1)], R::Ok(1));
    let eisconn = d.call(
        &p,
        "connect",
        vec![i(5), hex("0x7ffd"), i(16)],
        R::Err("EISCONN"),
    );
    let fork = d.call(&p, "fork", vec![], R::Ok(321));
    let child = d.child(321, &p, &fork);
    d.exit(&child, 0);
    d.exit(&p, 0);
    let (_, rt) = d.run();

    let e = op(&rt, &resumed);
    assert_eq!((e.kind, e.outcome), (OpKind::Exec, Outcome::Completed));
    assert_eq!((e.path.as_ref(), e.exec.as_ref()), (None, None));
    assert_eq!(op(&rt, &r3).path, None, "unknown-flag descriptor dropped");
    assert_eq!(path_of(&rt, &r4), Some("/data/keep"));
    assert_eq!(
        op(&rt, &pending).outcome,
        Outcome::Pending,
        "the close-on-exec socket was dropped with its pending connect"
    );
    assert!(op(&rt, &eisconn).supporting.is_empty());
    assert_eq!(rt.processes[0].exe_chain, vec!["/usr/bin/mt", "?"]);
    assert_eq!(rt.processes[1].exe_chain, vec!["/usr/bin/mt", "?"]);
    assert_eq!(rt.processes[1].role, "/usr/bin/mt>?");
    assert!(
        rt.notes
            .contains(&notes::ORPHAN_RESUME_ARGS_IGNORED.to_string())
    );
}

/// RC-3: a root whose first event is an orphan resumed exec starts from an unknown image.
#[test]
fn orphan_exec_as_first_event_gives_unknown_chain() {
    let mut d = Doc::new();
    let p = d.root(310);
    d.call(&p, "execveat", vec![], R::Ok(0));
    d.note_last("orphan_resume");
    let (_, rt) = d.run();
    assert_eq!(rt.processes[0].exe_chain, vec!["?"]);
}

/// claims-M6: `execveat(fd, "", ..., AT_EMPTY_PATH)` (fexecve) runs the file behind the
/// descriptor: the chain and role name it. An unknown descriptor gives the unknown image `?`
/// instead of the placeholder directory `.`.
#[test]
fn fexecve_resolves_image_from_descriptor() {
    let mut d = Doc::new();
    let p = d.root(800);
    d.call(
        &p,
        "execve",
        execve_args("/usr/bin/loader", &["loader"]),
        R::Ok(0),
    );
    let open = d.call(
        &p,
        "openat",
        openat_args("/tmp/.x/payload", &["O_RDONLY", "O_CLOEXEC"]),
        R::Ok(3),
    );
    let fexec = d.call(
        &p,
        "execveat",
        vec![
            i(3),
            s(""),
            arr(vec![s("payload")]),
            hex("0x7ffd"),
            sym("AT_EMPTY_PATH"),
        ],
        R::Ok(0),
    );
    let fork = d.call(&p, "fork", vec![], R::Ok(801));
    let c = d.child(801, &p, &fork);
    let unknown = d.call(
        &c,
        "execveat",
        vec![
            i(9),
            s(""),
            arr(vec![s("x")]),
            hex("0x7ffd"),
            sym("AT_EMPTY_PATH"),
        ],
        R::Ok(0),
    );
    let (_, rt) = d.run();
    let e = op(&rt, &fexec);
    assert_eq!(e.kind, OpKind::Exec);
    let path = e.path.as_ref().unwrap();
    assert_eq!(path.path, "/tmp/.x/payload");
    assert_eq!(path.relation, Relation::Derived);
    assert_eq!(path.via, vec![open.clone()]);
    assert_eq!(e.exec.as_ref().unwrap().path, "/tmp/.x/payload");
    assert_eq!(e.flags, vec!["AT_EMPTY_PATH"]);
    assert_eq!(e.supporting, vec![open]);
    let parent = rt.process(&p).unwrap();
    assert_eq!(parent.exe_chain, vec!["/usr/bin/loader", "/tmp/.x/payload"]);
    assert_eq!(parent.role, "/usr/bin/loader>/tmp/.x/payload");
    let u = op(&rt, &unknown);
    assert_eq!((u.path.as_ref(), u.exec.as_ref()), (None, None));
    assert_eq!(
        rt.process(&c).unwrap().role,
        "/usr/bin/loader>/tmp/.x/payload>?"
    );
}

/// RI-4 (runtime part): children share their parent's chain inside the engine, but every
/// `ProcInfo` owns a copy plus a joined role. Across all processes those copies are bounded
/// by a 64 MiB budget; beyond it a chain is elided to `...` plus its newest entry
/// (`exe_chain_limit`, truncated). 10,000 children inheriting a 32-entry, 4096-byte chain
/// used to materialize about 82 MB.
#[test]
fn materialized_chains_share_a_global_budget() {
    const CHILDREN: u32 = 10_000;
    const BUDGET: usize = 64 << 20;
    let mut d = Doc::new();
    let root = d.root(1);
    // 32 entries of 128 bytes: exactly the per-chain bound (4096 bytes), so nothing is
    // elided per chain.
    let entries: Vec<String> = (0..32)
        .map(|n| format!("/d{n:02}{}/prog", "x".repeat(119)))
        .collect();
    for e in &entries {
        d.call(&root, "execve", execve_args(e, &["x"]), R::Ok(0));
    }
    for n in 0..CHILDREN {
        let pid = 10 + n;
        let fork = d.call(&root, "fork", vec![], R::Ok(i64::from(pid)));
        let c = d.child(pid, &root, &fork);
        d.exit(&c, 0);
    }
    let (_, rt) = d.run();
    let cost = |p: &runfoil_runtime::ProcInfo| {
        p.exe_chain.iter().map(String::len).sum::<usize>() + p.role.len()
    };
    let total: usize = rt.processes.iter().map(cost).sum();
    let processes = rt.processes.len();
    assert!(
        total <= BUDGET + processes * (2 * 256 + 8),
        "materialized {total} bytes for {processes} processes"
    );
    let full = entries.join(">");
    assert_eq!(
        rt.processes[0].role, full,
        "the first processes keep full chains"
    );
    assert_eq!(rt.processes[1].exe_chain, entries);
    let last = rt.processes.last().unwrap();
    assert_eq!(last.exe_chain, vec!["...".to_string(), entries[31].clone()]);
    assert_eq!(last.role, format!("...>{}", entries[31]));
    let elided = rt
        .processes
        .iter()
        .filter(|p| p.exe_chain.first().map(String::as_str) == Some("..."))
        .count();
    assert!(elided > 0 && elided < processes);
    assert!(rt.truncated);
    assert!(rt.notes.contains(&notes::EXE_CHAIN_LIMIT.to_string()));
}

/// A `+++ killed by SIG +++` event whose process record carries no signal falls back to the
/// signal named in the event; a thread's own killed record is not the process's end.
#[test]
fn killed_signal_falls_back_to_event_args() {
    let mut d = Doc::new();
    let p = d.root(900);
    d.thread(&p, 901);
    let thread_killed = {
        let id = d.next_id();
        d.call_task(&p, 901, "killed", vec![sym("SIGSEGV")], R::Ok(0));
        id
    };
    let killed = d.killed(&p, "SIGKILL");
    let mut doc = d.build();
    // The thread's record is a plain syscall-shaped event; make it a killed record.
    doc.events[0].kind = runfoil_core::EventKind::Killed;
    for rec in &mut doc.processes {
        if let Some(x) = rec.exit.as_mut() {
            x.signal = None;
            x.core_dumped = true;
        }
    }
    let rt = runfoil_runtime::reconstruct(&doc, &Default::default());
    assert_refs_valid(&doc, &rt);
    assert!(no_op(&rt, &thread_killed));
    let k = op(&rt, &killed);
    assert_eq!(k.kind, OpKind::Killed);
    assert_eq!(k.flags, vec!["SIGKILL", "core_dumped"]);
}

/// `execve("/proc/self/fd/N")` (glibc's `fexecve` fallback) runs the file behind
/// descriptor N, like `execveat(N, "", …, AT_EMPTY_PATH)`: the exec path is that file
/// (`derived`, recorded text as `literal`), and the chain names it. `/dev/fd/N`,
/// `/proc/thread-self/fd/N` and `/proc/<own PID or task>/fd/N` are the same; another
/// process's descriptor link, a descriptor that is not a known path, and a non-numeric
/// suffix keep the recorded text (retest claims-b finding 3).
#[test]
fn exec_through_proc_self_fd_names_the_descriptor_file() {
    let cases: &[(&str, Option<&str>)] = &[
        ("/proc/self/fd/3", Some("/tmp/.x/payload")),
        ("/proc/thread-self/fd/3", Some("/tmp/.x/payload")),
        ("/dev/fd/3", Some("/tmp/.x/payload")),
        ("/proc/803/fd/3", Some("/tmp/.x/payload")),
        ("/proc/804/fd/3", Some("/tmp/.x/payload")),
        ("/proc/999/fd/3", None),
        ("/proc/self/fd/4", None),
        ("/proc/self/fd/9", None),
        ("/proc/self/fd/3x", None),
    ];
    for (text, expected) in cases {
        let mut d = Doc::new();
        let p = d.root(803);
        d.thread(&p, 804);
        d.call(
            &p,
            "execve",
            execve_args("/usr/bin/loader", &["loader"]),
            R::Ok(0),
        );
        let open = d.call(
            &p,
            "openat",
            openat_args("/tmp/.x/payload", &["O_RDONLY"]),
            R::Ok(3),
        );
        d.call(&p, "pipe2", vec![arr(vec![i(4), i(5)]), i(0)], R::Ok(0));
        let task = if text.starts_with("/proc/804") {
            804
        } else {
            803
        };
        let exec = d.call_task(
            &p,
            task,
            "execve",
            execve_args(text, &["payload"]),
            R::Ok(0),
        );
        let (_, rt) = d.run();
        let e = op(&rt, &exec);
        let path = e.path.as_ref().unwrap();
        match expected {
            Some(file) => {
                assert_eq!(path.path, *file, "{text}");
                assert_eq!(path.relation, Relation::Derived);
                assert_eq!(path.literal.as_deref(), Some(*text));
                assert_eq!(e.supporting, vec![open.clone()]);
                assert_eq!(e.exec.as_ref().unwrap().path, *file);
                assert_eq!(
                    rt.process(&p).unwrap().role,
                    format!("/usr/bin/loader>{file}")
                );
            }
            None => {
                assert_eq!(path.path, *text, "{text}");
                assert_eq!(path.relation, Relation::Direct);
                assert_eq!(path.literal, None);
            }
        }
    }
}

/// `pidfd_send_signal` names its target through the descriptor table: `pidfd_open(N)`
/// and `clone`/`clone3` with `CLONE_PIDFD` register a pidfd for that process; a close,
/// reuse or exec (pidfds are close-on-exec) ends it, and a `pid:N` `-y` annotation on the
/// argument wins over the table (hunt-claims finding 10).
#[test]
fn pidfd_send_signal_target_follows_descriptor_lifetime() {
    let mut d = Doc::new();
    let p = d.root(950);
    d.call(
        &p,
        "execve",
        execve_args("/usr/bin/supervisor", &["supervisor"]),
        R::Ok(0),
    );
    let fork = d.call(&p, "clone", clone_args(&["SIGCHLD"]), R::Ok(951));
    d.child(951, &p, &fork);
    let open = d.call(&p, "pidfd_open", vec![i(951), i(0)], R::Ok(3));
    let to_worker = d.call(
        &p,
        "pidfd_send_signal",
        vec![i(3), sym("SIGTERM"), null(), i(0)],
        R::Ok(0),
    );
    d.call(&p, "close", vec![i(3)], R::Ok(0));
    let after_close = d.call(
        &p,
        "pidfd_send_signal",
        vec![i(3), sym("SIGKILL"), null(), i(0)],
        R::Ok(0),
    );
    let pidfd_clone = d.call(
        &p,
        "clone",
        vec![null(), fl(&["CLONE_PIDFD", "SIGCHLD"]), arr(vec![i(3)])],
        R::Ok(952),
    );
    d.child(952, &p, &pidfd_clone);
    let to_helper = d.call(
        &p,
        "pidfd_send_signal",
        vec![i(3), sym("SIGKILL"), null(), i(0)],
        R::Ok(0),
    );
    let clone3 = d.call(
        &p,
        "clone3",
        vec![
            st(vec![
                ("flags", fl(&["CLONE_PIDFD", "CLONE_VM", "CLONE_VFORK"])),
                (
                    "pidfd",
                    runfoil_core::Arg::InOut {
                        before: Box::new(hex("0x7ffc8")),
                        after: Box::new(arr(vec![i(4)])),
                    },
                ),
                ("exit_signal", sym("SIGCHLD")),
            ]),
            i(88),
        ],
        R::Ok(953),
    );
    d.child(953, &p, &clone3);
    let to_third = d.call(
        &p,
        "pidfd_send_signal",
        vec![i(4), sym("SIGTERM"), null(), i(0)],
        R::Ok(0),
    );
    // A dup copies the pidfd; reuse of the number by an ordinary open ends it.
    d.call(&p, "dup2", vec![i(4), i(7)], R::Ok(7));
    let via_dup = d.call(
        &p,
        "pidfd_send_signal",
        vec![i(7), sym("SIGTERM"), null(), i(0)],
        R::Ok(0),
    );
    d.call(
        &p,
        "openat",
        openat_args("/etc/hosts", &["O_RDONLY"]),
        R::Ok(4),
    );
    let reused = d.call(
        &p,
        "pidfd_send_signal",
        vec![i(4), sym("SIGTERM"), null(), i(0)],
        R::Ok(0),
    );
    let annotated = d.call(
        &p,
        "pidfd_send_signal",
        vec![fdp(4, "pid:960"), sym("SIGTERM"), null(), i(0)],
        R::Ok(0),
    );
    let kill = d.call(&p, "kill", vec![i(951), sym("SIGTERM")], R::Ok(0));
    d.call(&p, "pidfd_open", vec![i(952), i(0)], R::Ok(5));
    d.call(
        &p,
        "execve",
        execve_args("/usr/bin/next", &["next"]),
        R::Ok(0),
    );
    let after_exec = d.call(
        &p,
        "pidfd_send_signal",
        vec![i(5), sym("SIGTERM"), null(), i(0)],
        R::Ok(0),
    );
    let (_, rt) = d.run();
    let target = |id: &str| op(&rt, id).pidfd_target;
    assert_eq!(target(&to_worker), Some(951));
    assert_eq!(op(&rt, &to_worker).supporting, vec![open]);
    assert_eq!(op(&rt, &to_worker).fd, Some(3));
    assert_eq!(op(&rt, &to_worker).flags, vec!["SIGTERM"]);
    assert_eq!(target(&after_close), None);
    assert_eq!(target(&to_helper), Some(952));
    assert_eq!(op(&rt, &to_helper).supporting, vec![pidfd_clone]);
    assert_eq!(target(&to_third), Some(953));
    assert_eq!(target(&via_dup), Some(953));
    assert_eq!(target(&reused), None);
    assert_eq!(target(&annotated), Some(960));
    assert_eq!(target(&kill), None);
    assert_eq!(target(&after_exec), None);
}
