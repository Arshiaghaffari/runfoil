//! Descriptor tables, cwd and path resolution.

mod common;

use common::*;
use runfoil_core::Relation;
use runfoil_core::limits::AnalysisLimits;
use runfoil_runtime::{OpKind, notes};

fn read_args(fd: i64) -> Vec<runfoil_core::Arg> {
    vec![i(fd), redacted_payload(8), i(8)]
}

#[test]
fn fd_reuse_after_close_resolves_to_new_path() {
    let mut d = Doc::new();
    let p = d.root(10);
    let open_a = d.call(
        &p,
        "openat",
        openat_args("/data/a", &["O_RDONLY"]),
        R::Ok(3),
    );
    let read_a = d.call(&p, "read", read_args(3), R::Ok(8));
    d.call(&p, "close", vec![i(3)], R::Ok(0));
    let after_close = d.call(&p, "read", read_args(3), R::Err("EBADF"));
    let open_b = d.call(
        &p,
        "openat",
        openat_args("/data/b", &["O_RDONLY"]),
        R::Ok(3),
    );
    let read_b = d.call(&p, "read", read_args(3), R::Ok(8));
    let (_, rt) = d.run();

    let a = op(&rt, &read_a).path.clone().unwrap();
    assert_eq!(
        (a.path.as_str(), a.relation),
        ("/data/a", Relation::Derived)
    );
    assert_eq!(a.via, vec![open_a.clone()]);
    assert_eq!(op(&rt, &after_close).path, None);
    let b = op(&rt, &read_b).path.clone().unwrap();
    assert_eq!(b.path, "/data/b");
    assert_eq!(b.via, vec![open_b.clone()]);
    assert_eq!(op(&rt, &read_b).supporting, vec![open_b]);
    assert_eq!(op(&rt, &read_b).fd, Some(3));
    assert_eq!(op(&rt, &read_b).bytes, Some(8));
}

#[test]
fn reuse_without_observed_close_is_replaced() {
    let mut d = Doc::new();
    let p = d.root(11);
    d.call(
        &p,
        "openat",
        openat_args("/data/a", &["O_RDONLY"]),
        R::Ok(3),
    );
    // close not observed (e.g. close_range bound unparseable or trace gap)
    d.call(
        &p,
        "openat",
        openat_args("/data/b", &["O_RDONLY"]),
        R::Ok(3),
    );
    let r = d.call(&p, "read", read_args(3), R::Ok(1));
    let (_, rt) = d.run();
    assert_eq!(path_of(&rt, &r), Some("/data/b"));
}

#[test]
fn dup2_onto_existing_fd_replaces_it() {
    let mut d = Doc::new();
    let p = d.root(20);
    let open_a = d.call(
        &p,
        "openat",
        openat_args("/logs/out", &["O_WRONLY", "O_APPEND"]),
        R::Ok(3),
    );
    d.call(
        &p,
        "openat",
        openat_args("/logs/other", &["O_WRONLY"]),
        R::Ok(4),
    );
    let dup = d.call(&p, "dup2", vec![i(3), i(4)], R::Ok(4));
    let w = d.call(&p, "write", vec![i(4), redacted_payload(5), i(5)], R::Ok(5));
    let same = d.call(&p, "dup2", vec![i(3), i(3)], R::Ok(3));
    let w3 = d.call(&p, "write", vec![i(3), redacted_payload(5), i(5)], R::Ok(5));
    let dup_new = d.call(&p, "dup", vec![i(3)], R::Ok(7));
    let w7 = d.call(&p, "write", vec![i(7), redacted_payload(5), i(5)], R::Ok(5));
    let dup_unknown = d.call(&p, "dup2", vec![i(9), i(4)], R::Ok(4));
    let w4 = d.call(&p, "write", vec![i(4), redacted_payload(5), i(5)], R::Ok(5));
    let (_, rt) = d.run();

    let wp = op(&rt, &w).path.clone().unwrap();
    assert_eq!(wp.path, "/logs/out");
    assert_eq!(wp.relation, Relation::Derived);
    assert_eq!(wp.via, vec![open_a.clone(), dup.clone()]);
    assert_eq!(op(&rt, &w).kind, OpKind::Write);
    assert!(no_op(&rt, &same));
    assert!(no_op(&rt, &dup_new));
    assert!(no_op(&rt, &dup_unknown));
    assert_eq!(path_of(&rt, &w3), Some("/logs/out"));
    assert_eq!(
        op(&rt, &w7).path.as_ref().unwrap().via,
        vec![open_a, dup_new]
    );
    assert_eq!(
        op(&rt, &w4).path,
        None,
        "dup of an unknown fd leaves the target unknown"
    );
}

#[test]
fn dup3_and_fcntl_cloexec_semantics() {
    let mut d = Doc::new();
    let p = d.root(30);
    d.call(&p, "openat", openat_args("/f/a", &["O_RDONLY"]), R::Ok(3));
    d.call(&p, "dup3", vec![i(3), i(10), fl(&["O_CLOEXEC"])], R::Ok(10));
    d.call(
        &p,
        "fcntl",
        vec![i(3), sym("F_DUPFD_CLOEXEC"), i(20)],
        R::Ok(20),
    );
    d.call(&p, "fcntl", vec![i(3), sym("F_DUPFD"), i(30)], R::Ok(30));
    d.call(&p, "openat", openat_args("/f/b", &["O_RDONLY"]), R::Ok(4));
    d.call(
        &p,
        "fcntl",
        vec![i(4), sym("F_SETFD"), sym("FD_CLOEXEC")],
        R::Ok(0),
    );
    d.call(
        &p,
        "openat",
        openat_args("/f/c", &["O_RDONLY", "O_CLOEXEC"]),
        R::Ok(5),
    );
    d.call(&p, "ioctl", vec![i(5), sym("FIONCLEX")], R::Ok(0));
    d.call(
        &p,
        "execve",
        execve_args("/usr/bin/next", &["next"]),
        R::Ok(0),
    );
    let r3 = d.call(&p, "read", read_args(3), R::Ok(1));
    let r4 = d.call(&p, "read", read_args(4), R::Ok(1));
    let r5 = d.call(&p, "read", read_args(5), R::Ok(1));
    let r10 = d.call(&p, "read", read_args(10), R::Ok(1));
    let r20 = d.call(&p, "read", read_args(20), R::Ok(1));
    let r30 = d.call(&p, "read", read_args(30), R::Ok(1));
    let (_, rt) = d.run();

    assert_eq!(path_of(&rt, &r3), Some("/f/a"));
    assert_eq!(op(&rt, &r4).path, None);
    assert_eq!(path_of(&rt, &r5), Some("/f/c"));
    assert_eq!(op(&rt, &r10).path, None);
    assert_eq!(op(&rt, &r20).path, None);
    assert_eq!(path_of(&rt, &r30), Some("/f/a"));
}

#[test]
fn cloexec_dropped_at_exec_non_cloexec_inherited() {
    let mut d = Doc::new();
    let p = d.root(40);
    d.call(&p, "execve", execve_args("/usr/bin/a", &["a"]), R::Ok(0));
    d.call(
        &p,
        "openat",
        openat_args("/etc/secret.conf", &["O_RDONLY", "O_CLOEXEC"]),
        R::Ok(3),
    );
    let keep = d.call(
        &p,
        "openat",
        openat_args("/var/state", &["O_RDWR"]),
        R::Ok(4),
    );
    let fork = d.call(&p, "fork", vec![], R::Ok(41));
    let c = d.child(41, &p, &fork);
    d.call(&c, "execve", execve_args("/usr/bin/b", &["b"]), R::Ok(0));
    let r3 = d.call(&c, "read", read_args(3), R::Ok(1));
    let r4 = d.call(&c, "read", read_args(4), R::Ok(1));
    // The parent (no exec) still has both.
    let p3 = d.call(&p, "read", read_args(3), R::Ok(1));
    let (_, rt) = d.run();

    assert_eq!(
        op(&rt, &r3).path,
        None,
        "O_CLOEXEC descriptor must be dropped at exec"
    );
    let kept = op(&rt, &r4).path.clone().unwrap();
    assert_eq!(kept.path, "/var/state");
    assert_eq!(kept.via, vec![keep]);
    assert_eq!(path_of(&rt, &p3), Some("/etc/secret.conf"));
}

#[test]
fn child_inherits_copy_of_parent_table() {
    let mut d = Doc::new();
    let p = d.root(50);
    let open = d.call(
        &p,
        "openat",
        openat_args("/srv/shared.db", &["O_RDWR"]),
        R::Ok(3),
    );
    let fork = d.call(&p, "clone", clone_args(&["SIGCHLD"]), R::Ok(51));
    let c = d.child(51, &p, &fork);
    // Parent closes and reuses fd 3 after the fork; the child's copy is unaffected.
    d.call(&p, "close", vec![i(3)], R::Ok(0));
    d.call(
        &p,
        "openat",
        openat_args("/srv/parent-only", &["O_RDONLY"]),
        R::Ok(3),
    );
    let w = d.call(&c, "write", vec![i(3), redacted_payload(4), i(4)], R::Ok(4));
    let pr = d.call(&p, "read", read_args(3), R::Ok(1));
    // Child-side changes do not leak back to the parent either.
    d.call(
        &c,
        "openat",
        openat_args("/srv/child-only", &["O_RDONLY"]),
        R::Ok(9),
    );
    let p9 = d.call(&p, "read", read_args(9), R::Ok(1));
    let (_, rt) = d.run();

    let wp = op(&rt, &w).path.clone().unwrap();
    assert_eq!(wp.path, "/srv/shared.db");
    assert_eq!(wp.relation, Relation::Derived);
    assert_eq!(wp.via, vec![open.clone()]);
    assert_eq!(op(&rt, &w).supporting, vec![open]);
    assert_eq!(path_of(&rt, &pr), Some("/srv/parent-only"));
    assert_eq!(op(&rt, &p9).path, None);
}

#[test]
fn annotation_is_direct_and_wins_over_table() {
    let mut d = Doc::new();
    let p = d.root(60);
    d.call(
        &p,
        "openat",
        openat_args("/lib/x/libc.so.6", &["O_RDONLY"]),
        R::OkFd(3, "/usr/lib/x/libc.so.6"),
    );
    let r = d.call(
        &p,
        "read",
        vec![fdp(3, "/usr/lib/x/libc.so.6"), redacted_payload(8), i(8)],
        R::Ok(8),
    );
    // Unannotated lookup uses the -y return annotation stored in the table.
    let r2 = d.call(&p, "read", read_args(3), R::Ok(8));
    // A stale entry is ignored when the event's own annotation disagrees.
    let r3 = d.call(
        &p,
        "read",
        vec![fdp(3, "/other/file (deleted)"), redacted_payload(8), i(8)],
        R::Ok(8),
    );
    let w = d.call(
        &p,
        "write",
        vec![fdp(1, "/dev/pts/0"), redacted_payload(13), i(13)],
        R::Ok(13),
    );
    let (_, rt) = d.run();

    let rp = op(&rt, &r).path.clone().unwrap();
    assert_eq!(
        (rp.path.as_str(), rp.relation),
        ("/usr/lib/x/libc.so.6", Relation::Direct)
    );
    assert!(rp.via.is_empty());
    assert!(op(&rt, &r).supporting.is_empty());
    assert_eq!(path_of(&rt, &r2), Some("/usr/lib/x/libc.so.6"));
    assert_eq!(path_of(&rt, &r3), Some("/other/file"));
    let wp = op(&rt, &w).path.clone().unwrap();
    assert_eq!(
        (wp.path.as_str(), wp.relation),
        ("/dev/pts/0", Relation::Direct)
    );
}

#[test]
fn dirfd_relative_openat() {
    let mut d = Doc::new();
    let p = d.root(70);
    let dir = d.call(
        &p,
        "openat",
        openat_args("/srv/data", &["O_RDONLY", "O_DIRECTORY"]),
        R::Ok(5),
    );
    let rel = d.call(
        &p,
        "openat",
        vec![i(5), s("sub/../file.txt"), fl(&["O_RDONLY"])],
        R::Ok(6),
    );
    let annotated = d.call(
        &p,
        "openat",
        vec![
            fdp(7, "/home/u/proj"),
            s("./src//main.c"),
            fl(&["O_RDONLY"]),
        ],
        R::Ok(8),
    );
    let unknown_dir = d.call(
        &p,
        "openat",
        vec![i(42), s("x"), fl(&["O_RDONLY"])],
        R::Err("EBADF"),
    );
    let abs_ignores_dirfd = d.call(
        &p,
        "openat",
        vec![i(5), s("/etc/hosts"), fl(&["O_RDONLY"])],
        R::Ok(9),
    );
    let numeric_cwd = d.call(
        &p,
        "openat",
        vec![i(-100), s("rel"), fl(&["O_RDONLY"])],
        R::Err("ENOENT"),
    );
    let (_, rt) = d.run();

    let r = op(&rt, &rel).path.clone().unwrap();
    assert_eq!(
        (r.path.as_str(), r.relation),
        ("/srv/data/file.txt", Relation::Derived)
    );
    assert_eq!(r.via, vec![dir.clone()]);
    assert_eq!(op(&rt, &rel).supporting, vec![dir]);
    let a = op(&rt, &annotated).path.clone().unwrap();
    assert_eq!(
        (a.path.as_str(), a.relation),
        ("/home/u/proj/src/main.c", Relation::Derived)
    );
    assert!(a.via.is_empty());
    let u = op(&rt, &unknown_dir).path.clone().unwrap();
    assert_eq!((u.path.as_str(), u.relation), ("./x", Relation::Unknown));
    let h = op(&rt, &abs_ignores_dirfd).path.clone().unwrap();
    assert_eq!(
        (h.path.as_str(), h.relation),
        ("/etc/hosts", Relation::Direct)
    );
    assert_eq!(path_of(&rt, &numeric_cwd), Some("./rel"));
}

#[test]
fn relative_path_with_unknown_cwd() {
    let mut d = Doc::new();
    let p = d.root(80);
    let o = d.call(
        &p,
        "openat",
        openat_args("conf/app.ini", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    let o2 = d.call(&p, "open", vec![s("./a/../b"), fl(&["O_RDONLY"])], R::Ok(3));
    let st = d.call(&p, "stat", vec![s("../up"), hex("0x7ffd")], R::Ok(0));
    let (_, rt) = d.run();
    let r = op(&rt, &o).path.clone().unwrap();
    assert_eq!(
        (r.path.as_str(), r.relation),
        ("./conf/app.ini", Relation::Unknown)
    );
    assert!(r.via.is_empty());
    assert_eq!(op(&rt, &o).kind, OpKind::OpenRead);
    assert_eq!(path_of(&rt, &o2), Some("./b"));
    assert_eq!(path_of(&rt, &st), Some("./../up"));
    assert_eq!(op(&rt, &st).kind, OpKind::Probe);
}

#[test]
fn chdir_then_relative_open_is_derived() {
    let mut d = Doc::new();
    let p = d.root(90);
    let cd = d.call(&p, "chdir", vec![s("/work")], R::Ok(0));
    let o = d.call(
        &p,
        "openat",
        openat_args("out/../log.txt", &["O_WRONLY", "O_CREAT", "O_TRUNC"]),
        R::Ok(3),
    );
    let cd2 = d.call(&p, "chdir", vec![s("sub")], R::Ok(0));
    let o2 = d.call(&p, "open", vec![s("x"), fl(&["O_RDONLY"])], R::Ok(4));
    let failed_cd = d.call(&p, "chdir", vec![s("/nonexistent")], R::Err("ENOENT"));
    let o3 = d.call(&p, "open", vec![s("y"), fl(&["O_RDONLY"])], R::Ok(5));
    let dirfd = d.call(
        &p,
        "openat",
        openat_args("/tmp", &["O_RDONLY", "O_DIRECTORY"]),
        R::Ok(6),
    );
    let fcd = d.call(&p, "fchdir", vec![i(6)], R::Ok(0));
    let o4 = d.call(&p, "open", vec![s("z"), fl(&["O_RDONLY"])], R::Ok(7));
    let fork = d.call(&p, "fork", vec![], R::Ok(91));
    let c = d.child(91, &p, &fork);
    let co = d.call(
        &c,
        "open",
        vec![s("inherited"), fl(&["O_RDONLY"])],
        R::Ok(3),
    );
    let (_, rt) = d.run();

    assert_eq!(op(&rt, &cd).kind, OpKind::Chdir);
    let r = op(&rt, &o).path.clone().unwrap();
    assert_eq!(
        (r.path.as_str(), r.relation),
        ("/work/log.txt", Relation::Derived)
    );
    assert_eq!(r.via, vec![cd.clone()]);
    assert_eq!(op(&rt, &o).kind, OpKind::CreateOrTruncate);
    let r2 = op(&rt, &o2).path.clone().unwrap();
    assert_eq!(r2.path, "/work/sub/x");
    assert_eq!(r2.via, vec![cd2.clone()]);
    assert_eq!(op(&rt, &failed_cd).outcome, runfoil_core::Outcome::Failed);
    assert_eq!(path_of(&rt, &o3), Some("/work/sub/y"));
    assert_eq!(path_of(&rt, &o4), Some("/tmp/z"));
    assert_eq!(op(&rt, &o4).path.as_ref().unwrap().via, vec![fcd.clone()]);
    assert_eq!(op(&rt, &fcd).path.as_ref().unwrap().via, vec![dirfd]);
    assert_eq!(path_of(&rt, &co), Some("/tmp/inherited"));
}

#[test]
fn relative_chdir_with_unknown_cwd_stays_unknown() {
    let mut d = Doc::new();
    let p = d.root(95);
    let cd = d.call(&p, "chdir", vec![s("build")], R::Ok(0));
    let o = d.call(&p, "open", vec![s("out.o"), fl(&["O_RDONLY"])], R::Ok(3));
    let (_, rt) = d.run();
    let r = op(&rt, &o).path.clone().unwrap();
    assert_eq!(
        (r.path.as_str(), r.relation),
        ("./build/out.o", Relation::Unknown)
    );
    assert_eq!(r.via, vec![cd]);
}

#[test]
fn at_empty_path_uses_the_descriptor() {
    let mut d = Doc::new();
    let p = d.root(96);
    let o = d.call(
        &p,
        "openat",
        openat_args("/etc/passwd", &["O_RDONLY"]),
        R::Ok(3),
    );
    let stat = d.call(
        &p,
        "newfstatat",
        vec![i(3), s(""), hex("0x7ffd"), fl(&["AT_EMPTY_PATH"])],
        R::Ok(0),
    );
    let fstat = d.call(&p, "fstat", vec![i(3), hex("0x7ffd")], R::Ok(0));
    let no_flag = d.call(
        &p,
        "newfstatat",
        vec![i(3), s(""), hex("0x7ffd"), i(0)],
        R::Err("ENOENT"),
    );
    let (_, rt) = d.run();
    let sp = op(&rt, &stat).path.clone().unwrap();
    assert_eq!(sp.path, "/etc/passwd");
    assert_eq!(sp.via, vec![o.clone()]);
    assert_eq!(op(&rt, &stat).fd, Some(3));
    assert_eq!(op(&rt, &stat).kind, OpKind::Probe);
    assert_eq!(path_of(&rt, &fstat), Some("/etc/passwd"));
    assert_eq!(op(&rt, &no_flag).path, None);
}

#[test]
fn close_range_and_pipes() {
    let mut d = Doc::new();
    let p = d.root(97);
    d.call(&p, "openat", openat_args("/a", &["O_RDONLY"]), R::Ok(3));
    d.call(&p, "openat", openat_args("/b", &["O_RDONLY"]), R::Ok(4));
    d.call(&p, "openat", openat_args("/c", &["O_RDONLY"]), R::Ok(9));
    d.call(
        &p,
        "close_range",
        vec![i(4), Arg_expr("~0U"), i(0)],
        R::Ok(0),
    );
    let r3 = d.call(&p, "read", read_args(3), R::Ok(1));
    let r4 = d.call(&p, "read", read_args(4), R::Ok(1));
    let r9 = d.call(&p, "read", read_args(9), R::Ok(1));
    d.call(
        &p,
        "pipe2",
        vec![arr(vec![i(4), i(5)]), fl(&["O_CLOEXEC"])],
        R::Ok(0),
    );
    let w5 = d.call(&p, "write", vec![i(5), redacted_payload(1), i(1)], R::Ok(1));
    d.call(&p, "openat", openat_args("/d", &["O_RDONLY"]), R::Ok(6));
    d.call(
        &p,
        "close_range",
        vec![i(6), i(6), sym("CLOSE_RANGE_CLOEXEC")],
        R::Ok(0),
    );
    d.call(&p, "execve", execve_args("/bin/x", &["x"]), R::Ok(0));
    let r6 = d.call(&p, "read", read_args(6), R::Ok(1));
    let r3b = d.call(&p, "read", read_args(3), R::Ok(1));
    let (_, rt) = d.run();
    assert_eq!(path_of(&rt, &r3), Some("/a"));
    assert_eq!(op(&rt, &r4).path, None);
    assert_eq!(op(&rt, &r9).path, None);
    assert_eq!(op(&rt, &w5).path, None, "a pipe has no path");
    assert_eq!(op(&rt, &w5).endpoint, None);
    assert_eq!(
        op(&rt, &r6).path,
        None,
        "CLOSE_RANGE_CLOEXEC entries are dropped at exec"
    );
    assert_eq!(path_of(&rt, &r3b), Some("/a"));
}

#[allow(non_snake_case)]
fn Arg_expr(v: &str) -> runfoil_core::Arg {
    runfoil_core::Arg::Expr { v: v.into() }
}

fn limits(max_fds: u64) -> AnalysisLimits {
    AnalysisLimits {
        max_fds_per_process: max_fds,
        ..AnalysisLimits::default()
    }
}

fn open_n(d: &mut Doc, p: &str, n: i64) -> Vec<String> {
    (0..n)
        .map(|k| {
            d.call(
                p,
                "openat",
                openat_args(&format!("/f/{k}"), &["O_RDONLY"]),
                R::Ok(3 + k),
            )
        })
        .collect()
}

#[test]
fn fd_limit_just_below_is_not_truncated() {
    let mut d = Doc::new();
    let p = d.root(100);
    open_n(&mut d, &p, 4);
    let r = d.call(&p, "read", read_args(6), R::Ok(1));
    let (_, rt) = d.run_with(&limits(4));
    assert!(!rt.truncated);
    assert!(rt.notes.is_empty());
    assert_eq!(path_of(&rt, &r), Some("/f/3"));
}

#[test]
fn fd_limit_just_above_marks_unknown_and_truncated() {
    let mut d = Doc::new();
    let p = d.root(101);
    open_n(&mut d, &p, 5);
    let r_last = d.call(&p, "read", read_args(7), R::Ok(1));
    let r_first = d.call(&p, "read", read_args(3), R::Ok(1));
    // Replacing an existing descriptor at the limit is still tracked.
    d.call(&p, "dup2", vec![i(3), i(6)], R::Ok(6));
    let r_dup = d.call(&p, "read", read_args(6), R::Ok(1));
    // After a close there is room again.
    d.call(&p, "close", vec![i(4)], R::Ok(0));
    d.call(&p, "openat", openat_args("/f/new", &["O_RDONLY"]), R::Ok(8));
    let r_new = d.call(&p, "read", read_args(8), R::Ok(1));
    let (_, rt) = d.run_with(&limits(4));
    assert!(rt.truncated);
    assert_eq!(rt.notes, vec![notes::FD_LIMIT]);
    assert_eq!(
        op(&rt, &r_last).path,
        None,
        "fd beyond the limit stays unknown"
    );
    assert_eq!(path_of(&rt, &r_first), Some("/f/0"));
    assert_eq!(path_of(&rt, &r_dup), Some("/f/0"));
    assert_eq!(path_of(&rt, &r_new), Some("/f/new"));
}

#[test]
fn fd_limit_zero_tracks_nothing_but_annotations_still_work() {
    let mut d = Doc::new();
    let p = d.root(102);
    d.call(&p, "openat", openat_args("/f/x", &["O_RDONLY"]), R::Ok(3));
    let r = d.call(&p, "read", read_args(3), R::Ok(1));
    let ra = d.call(
        &p,
        "read",
        vec![fdp(3, "/f/x"), redacted_payload(1), i(1)],
        R::Ok(1),
    );
    let (_, rt) = d.run_with(&limits(0));
    assert_eq!(op(&rt, &r).path, None);
    assert_eq!(path_of(&rt, &ra), Some("/f/x"));
    assert!(rt.truncated);
}

#[test]
fn path_limit_keeps_relative_unknown() {
    let mut d = Doc::new();
    let p = d.root(103);
    let long_dir = format!("/{}", "d".repeat(8000));
    d.call(&p, "chdir", vec![s(&long_dir)], R::Ok(0));
    let ok = d.call(&p, "open", vec![s("short"), fl(&["O_RDONLY"])], R::Ok(3));
    let too_long = d.call(
        &p,
        "open",
        vec![s(&"x".repeat(300)), fl(&["O_RDONLY"])],
        R::Ok(4),
    );
    let (_, rt) = d.run();
    assert_eq!(
        op(&rt, &ok).path.as_ref().unwrap().relation,
        Relation::Derived
    );
    let t = op(&rt, &too_long).path.clone().unwrap();
    assert_eq!(t.relation, Relation::Unknown);
    assert!(t.path.starts_with("./x"));
    assert!(rt.truncated);
    assert!(rt.notes.contains(&notes::PATH_LIMIT.to_string()));
}

#[test]
fn non_utf8_paths_are_escaped() {
    let mut d = Doc::new();
    let p = d.root(104);
    let o = d.call(
        &p,
        "openat",
        vec![
            cwd(),
            runfoil_core::Arg::Bytes {
                hex: "2f746d702f61ff".into(),
                truncated: false,
            },
            fl(&["O_RDONLY"]),
        ],
        R::Ok(3),
    );
    let (_, rt) = d.run();
    assert_eq!(path_of(&rt, &o), Some("/tmp/a\\xff"));
}

#[test]
fn orphan_resume_is_not_interpreted_but_annotation_registers() {
    let mut d = Doc::new();
    let p = d.root(105);
    let orphan = d.call(&p, "openat", vec![], R::OkFd(3, "/var/orphan"));
    d.note_last("orphan_resume");
    let r = d.call(&p, "read", read_args(3), R::Ok(1));
    let (_, rt) = d.run();
    assert!(no_op(&rt, &orphan));
    assert_eq!(path_of(&rt, &r), Some("/var/orphan"));
    assert_eq!(rt.notes, vec![notes::ORPHAN_RESUME_ARGS_IGNORED]);
    assert!(!rt.truncated);
}

#[test]
fn unknown_syscall_with_annotated_return_registers_fd() {
    let mut d = Doc::new();
    let p = d.root(106);
    let e = d.call(
        &p,
        "open_by_handle_at",
        vec![i(5), hex("0x1"), fl(&["O_RDONLY"])],
        R::OkFd(7, "/mnt/h"),
    );
    let m = d.call(
        &p,
        "memfd_create",
        vec![s("jit"), fl(&["MFD_CLOEXEC"])],
        R::Ok(8),
    );
    let r = d.call(&p, "read", read_args(7), R::Ok(1));
    let r8 = d.call(&p, "read", read_args(8), R::Ok(1));
    let (_, rt) = d.run();
    assert!(no_op(&rt, &e));
    assert!(no_op(&rt, &m));
    assert_eq!(path_of(&rt, &r), Some("/mnt/h"));
    assert_eq!(op(&rt, &r8).path, None);
}
