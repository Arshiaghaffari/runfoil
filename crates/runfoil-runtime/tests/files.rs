//! Open classification, library loads/probes, memory protections and namespace changes.

mod common;

use common::*;
use runfoil_core::{Outcome, Relation};
use runfoil_runtime::OpKind;

#[test]
fn write_capable_open_without_write_is_not_a_write() {
    let mut d = Doc::new();
    let p = d.root(10);
    let rw = d.call(
        &p,
        "openat",
        openat_args("/var/lib/app/state.db", &["O_RDWR", "O_CLOEXEC"]),
        R::Ok(3),
    );
    let wo = d.call(
        &p,
        "openat",
        openat_args("/var/log/app.log", &["O_WRONLY", "O_APPEND"]),
        R::Ok(4),
    );
    d.call(&p, "close", vec![i(3)], R::Ok(0));
    d.call(&p, "close", vec![i(4)], R::Ok(0));
    let (_, rt) = d.run();
    assert_eq!(op(&rt, &rw).kind, OpKind::OpenWriteCapable);
    assert_eq!(op(&rt, &wo).kind, OpKind::OpenWriteCapable);
    assert_eq!(op(&rt, &rw).flags, vec!["O_RDWR", "O_CLOEXEC"]);
    assert_eq!(op(&rt, &rw).fd, Some(3));
    assert!(
        rt.ops.iter().all(|o| o.kind != OpKind::Write),
        "no write op without a write call"
    );
    assert!(
        rt.ops
            .iter()
            .all(|o| o.kind != OpKind::CreateNew && o.kind != OpKind::CreateOrTruncate)
    );
}

#[test]
fn confirmed_write_requires_write_call() {
    let mut d = Doc::new();
    let p = d.root(11);
    let open = d.call(
        &p,
        "openat",
        vec![
            cwd(),
            s("/var/lib/app/daily.db"),
            fl(&["O_RDWR", "O_CREAT", "O_CLOEXEC"]),
            num("0600"),
        ],
        R::OkFd(4, "/var/lib/app/daily.db"),
    );
    let w = d.call(
        &p,
        "write",
        vec![fdp(4, "/var/lib/app/daily.db"), redacted_payload(29), i(29)],
        R::Ok(29),
    );
    let w0 = d.call(&p, "write", vec![i(4), redacted_payload(0), i(0)], R::Ok(0));
    let wf = d.call(
        &p,
        "pwrite64",
        vec![i(4), redacted_payload(9), i(9), i(0)],
        R::Err("ENOSPC"),
    );
    let (_, rt) = d.run();
    assert_eq!(op(&rt, &open).kind, OpKind::CreateOrTruncate);
    let wr = op(&rt, &w);
    assert_eq!(
        (wr.kind, wr.outcome, wr.bytes),
        (OpKind::Write, Outcome::Completed, Some(29))
    );
    assert_eq!(wr.path.as_ref().unwrap().relation, Relation::Direct);
    assert_eq!(op(&rt, &w0).bytes, Some(0));
    assert_eq!(op(&rt, &wf).bytes, None);
    assert_eq!(op(&rt, &wf).errno.as_deref(), Some("ENOSPC"));
    assert_eq!(
        op(&rt, &wf).path.as_ref().unwrap().path,
        "/var/lib/app/daily.db"
    );
}

#[test]
fn create_new_vs_create_or_truncate() {
    let mut d = Doc::new();
    let p = d.root(20);
    let excl = d.call(
        &p,
        "openat",
        openat_args("/out/new.gz", &["O_WRONLY", "O_CREAT", "O_EXCL"]),
        R::Ok(3),
    );
    let excl_fail = d.call(
        &p,
        "openat",
        openat_args("/out/new.gz", &["O_WRONLY", "O_CREAT", "O_EXCL"]),
        R::Err("EEXIST"),
    );
    let creat_noexcl = d.call(
        &p,
        "openat",
        openat_args("/out/maybe", &["O_WRONLY", "O_CREAT", "O_TRUNC"]),
        R::Ok(4),
    );
    let creat = d.call(&p, "creat", vec![s("/out/legacy"), num("0644")], R::Ok(5));
    let creat_fail = d.call(
        &p,
        "creat",
        vec![s("/ro/legacy"), num("0644")],
        R::Err("EROFS"),
    );
    let how = d.call(
        &p,
        "openat2",
        vec![
            cwd(),
            s("/out/how"),
            st(vec![
                ("flags", fl(&["O_RDWR", "O_CREAT", "O_EXCL"])),
                ("mode", num("0600")),
            ]),
            i(24),
        ],
        R::Ok(6),
    );
    let mknod = d.call(
        &p,
        "mknodat",
        vec![cwd(), s("/out/fifo"), fl(&["S_IFIFO", "0600"]), i(0)],
        R::Ok(0),
    );
    let ro_creat = d.call(
        &p,
        "open",
        vec![s("/out/rocreat"), fl(&["O_RDONLY", "O_CREAT"]), num("0600")],
        R::Ok(7),
    );
    let attempted = d.call(
        &p,
        "openat",
        openat_args("/out/unfinished", &["O_RDONLY"]),
        R::Attempted,
    );
    let (_, rt) = d.run();
    assert_eq!(op(&rt, &excl).kind, OpKind::CreateNew);
    assert_eq!(op(&rt, &excl_fail).kind, OpKind::OpenWriteCapable);
    assert_eq!(op(&rt, &excl_fail).outcome, Outcome::Failed);
    assert_eq!(op(&rt, &creat_noexcl).kind, OpKind::CreateOrTruncate);
    assert_eq!(op(&rt, &creat).kind, OpKind::CreateOrTruncate);
    assert_eq!(op(&rt, &creat).fd, Some(5));
    assert_eq!(op(&rt, &creat_fail).kind, OpKind::OpenWriteCapable);
    assert_eq!(op(&rt, &how).kind, OpKind::CreateNew);
    assert_eq!(op(&rt, &how).flags, vec!["O_RDWR", "O_CREAT", "O_EXCL"]);
    assert_eq!(op(&rt, &mknod).kind, OpKind::CreateNew);
    assert_eq!(op(&rt, &ro_creat).kind, OpKind::CreateOrTruncate);
    assert_eq!(op(&rt, &attempted).kind, OpKind::OpenRead);
    assert_eq!(op(&rt, &attempted).outcome, Outcome::Attempted);
    assert_eq!(op(&rt, &attempted).fd, None);
}

#[test]
fn single_symbol_flags_are_understood() {
    let mut d = Doc::new();
    let p = d.root(21);
    let o = d.call(&p, "open", vec![s("/etc/hosts"), sym("O_RDONLY")], R::Ok(3));
    let w = d.call(&p, "open", vec![s("/tmp/w"), sym("O_WRONLY")], R::Ok(4));
    let (_, rt) = d.run();
    assert_eq!(op(&rt, &o).kind, OpKind::OpenRead);
    assert_eq!(op(&rt, &w).kind, OpKind::OpenWriteCapable);
}

#[test]
fn library_probe_fallback_helper() {
    let mut d = Doc::new();
    let p = d.root(30);
    d.call(
        &p,
        "execve",
        execve_args("/usr/bin/app", &["app"]),
        R::Ok(0),
    );
    let cache = d.call(
        &p,
        "openat",
        openat_args("/etc/ld.so.cache", &["O_RDONLY", "O_CLOEXEC"]),
        R::OkFd(3, "/etc/ld.so.cache"),
    );
    let cache_map = d.call(
        &p,
        "mmap",
        vec![
            null(),
            i(27346),
            sym("PROT_READ"),
            sym("MAP_PRIVATE"),
            fdp(3, "/etc/ld.so.cache"),
            i(0),
        ],
        R::Ok(0x7f00),
    );
    d.call(&p, "close", vec![i(3)], R::Ok(0));
    let probe1 = d.call(
        &p,
        "openat",
        openat_args("/opt/app/lib/tls/libfoo.so.1", &["O_RDONLY", "O_CLOEXEC"]),
        R::Err("ENOENT"),
    );
    let probe2 = d.call(
        &p,
        "newfstatat",
        vec![cwd(), s("/opt/app/lib/libfoo.so.1"), hex("0x7ffd"), i(0)],
        R::Err("ENOENT"),
    );
    let unsatisfied = d.call(
        &p,
        "openat",
        openat_args("/opt/app/lib/libbar.so.2", &["O_RDONLY", "O_CLOEXEC"]),
        R::Err("ENOENT"),
    );
    let load = d.call(
        &p,
        "openat",
        openat_args("/usr/lib/libfoo.so.1", &["O_RDONLY", "O_CLOEXEC"]),
        R::Ok(3),
    );
    let read = d.call(
        &p,
        "read",
        vec![i(3), redacted_payload(832), i(832)],
        R::Ok(832),
    );
    let map = d.call(
        &p,
        "mmap",
        vec![
            null(),
            i(4096),
            fl(&["PROT_READ", "PROT_EXEC"]),
            fl(&["MAP_PRIVATE", "MAP_DENYWRITE"]),
            i(3),
            i(0),
        ],
        R::Ok(0x7f01),
    );
    let deny_only = d.call(
        &p,
        "mmap",
        vec![
            null(),
            i(4096),
            sym("PROT_READ"),
            fl(&["MAP_PRIVATE", "MAP_DENYWRITE"]),
            i(3),
            i(0),
        ],
        R::Ok(0x7f02),
    );
    d.call(&p, "close", vec![i(3)], R::Ok(0));
    let probe_after = d.call(
        &p,
        "openat",
        openat_args("/x/libfoo.so.1", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    let (_, rt) = d.run();

    assert_eq!(
        op(&rt, &cache).kind,
        OpKind::OpenRead,
        "ld.so.cache is not a library"
    );
    assert!(
        no_op(&rt, &cache_map),
        "a read-only private mapping has no op"
    );
    assert_eq!(op(&rt, &probe1).kind, OpKind::Probe);
    assert_eq!(op(&rt, &probe2).kind, OpKind::Probe);
    assert_eq!(op(&rt, &load).kind, OpKind::MapLibrary);
    assert_eq!(op(&rt, &read).kind, OpKind::Read);
    let m = op(&rt, &map);
    assert_eq!(m.kind, OpKind::MapLibrary);
    assert_eq!(m.path.as_ref().unwrap().path, "/usr/lib/libfoo.so.1");
    assert_eq!(m.path.as_ref().unwrap().relation, Relation::Derived);
    assert_eq!(m.supporting, vec![load.clone()]);
    assert_eq!(op(&rt, &deny_only).kind, OpKind::MapLibrary);

    let idx = |id: &str| rt.ops.iter().position(|o| o.event == id).unwrap();
    assert!(rt.ops[idx(&probe1)].is_library_probe());
    assert_eq!(rt.probe_satisfied_by(idx(&probe1)), Some(idx(&load)));
    assert_eq!(rt.probe_satisfied_by(idx(&probe2)), Some(idx(&load)));
    assert_eq!(rt.probe_satisfied_by(idx(&unsatisfied)), None);
    assert_eq!(
        rt.probe_satisfied_by(idx(&probe_after)),
        None,
        "a load must come later"
    );
    assert_eq!(rt.probe_satisfied_by(idx(&load)), None, "not a probe");
    assert_eq!(rt.probe_satisfied_by(usize::MAX), None);
    let all = rt.library_probe_fallbacks();
    assert_eq!(all.len(), 2);
    assert_eq!(all.get(&idx(&probe1)), Some(&idx(&load)));
    assert_eq!(all.get(&idx(&probe2)), Some(&idx(&load)));
}

/// Analysis/compare CR: a completed open's `path` is the kernel-resolved `-y` annotation and
/// the argument is kept in `literal`, so a soname found through a symbolic link
/// (`openat(…/libfoo.so.1) = 3</…/libfoo.so.1.4.2>`) is a load of `libfoo.so.1.4.2`. It
/// still satisfies the earlier probes for `libfoo.so.1` (by the argument's file name), and the
/// earliest such load is the one reported. Shape of
/// research/lab/scenarios/04-missing-dependency/fallback.strace.
#[test]
fn library_probe_satisfied_by_load_through_symlink() {
    let mut d = Doc::new();
    let p = d.root(3471);
    d.call(
        &p,
        "execve",
        execve_args("/usr/bin/glyphpress", &["glyphpress"]),
        R::Ok(0),
    );
    let hwcaps = d.call(
        &p,
        "openat",
        openat_args(
            "/usr/lib/glyphpress/glibc-hwcaps/x86-64-v3/libfoo.so.1",
            &["O_RDONLY", "O_CLOEXEC"],
        ),
        R::Err("ENOENT"),
    );
    let rpath = d.call(
        &p,
        "openat",
        openat_args(
            "/usr/lib/glyphpress/libfoo.so.1",
            &["O_RDONLY", "O_CLOEXEC"],
        ),
        R::Err("ENOENT"),
    );
    let other = d.call(
        &p,
        "openat",
        openat_args(
            "/usr/lib/glyphpress/libbar.so.2",
            &["O_RDONLY", "O_CLOEXEC"],
        ),
        R::Err("ENOENT"),
    );
    let load = d.call(
        &p,
        "openat",
        openat_args(
            "/usr/lib/x86_64-linux-gnu/libfoo.so.1",
            &["O_RDONLY", "O_CLOEXEC"],
        ),
        R::OkFd(3, "/usr/lib/x86_64-linux-gnu/libfoo.so.1.4.2"),
    );
    let map = d.call(
        &p,
        "mmap",
        vec![
            null(),
            i(53248),
            fl(&["PROT_READ", "PROT_EXEC"]),
            fl(&["MAP_PRIVATE", "MAP_FIXED", "MAP_DENYWRITE"]),
            fdp(3, "/usr/lib/x86_64-linux-gnu/libfoo.so.1.4.2"),
            hex("0x4000"),
        ],
        R::Ok(0x7f00),
    );
    d.call(&p, "close", vec![i(3)], R::Ok(0));
    // A later probe and load under the resolved name: matched by the path's file name.
    let probe_resolved = d.call(
        &p,
        "openat",
        openat_args("/opt/libfoo.so.1.4.2", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    let load_resolved = d.call(
        &p,
        "openat",
        openat_args("/usr/lib/libfoo.so.1.4.2", &["O_RDONLY"]),
        R::OkFd(4, "/usr/lib/libfoo.so.1.4.2"),
    );
    let (_, rt) = d.run();

    let l = op(&rt, &load);
    assert_eq!(l.kind, OpKind::MapLibrary);
    let lp = l.path.as_ref().unwrap();
    assert_eq!(lp.path, "/usr/lib/x86_64-linux-gnu/libfoo.so.1.4.2");
    assert_eq!(
        lp.literal.as_deref(),
        Some("/usr/lib/x86_64-linux-gnu/libfoo.so.1")
    );
    assert_eq!(op(&rt, &map).kind, OpKind::MapLibrary);
    assert_eq!(op(&rt, &map).path.as_ref().unwrap().literal, None);

    let idx = |id: &str| rt.ops.iter().position(|o| o.event == id).unwrap();
    for probe in [&hwcaps, &rpath] {
        assert!(rt.ops[idx(probe)].is_library_probe());
        assert_eq!(
            rt.probe_satisfied_by(idx(probe)),
            Some(idx(&load)),
            "{probe} is satisfied by the load through the symlink"
        );
    }
    assert_eq!(rt.probe_satisfied_by(idx(&other)), None);
    assert_eq!(
        rt.probe_satisfied_by(idx(&probe_resolved)),
        Some(idx(&load_resolved))
    );
    let all = rt.library_probe_fallbacks();
    assert_eq!(all.len(), 3);
    assert_eq!(all.get(&idx(&hwcaps)), Some(&idx(&load)));
    assert_eq!(all.get(&idx(&rpath)), Some(&idx(&load)));
    assert_eq!(all.get(&idx(&probe_resolved)), Some(&idx(&load_resolved)));
    // Both helpers agree on every probe.
    for (i, o) in rt.ops.iter().enumerate() {
        if o.is_library_probe() {
            assert_eq!(rt.probe_satisfied_by(i), all.get(&i).copied());
        }
    }
}

#[test]
fn library_fallback_requires_same_process() {
    let mut d = Doc::new();
    let p = d.root(31);
    let probe = d.call(
        &p,
        "openat",
        openat_args("/a/libz.so.1", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    let fork = d.call(&p, "fork", vec![], R::Ok(32));
    let c = d.child(32, &p, &fork);
    d.call(
        &c,
        "openat",
        openat_args("/usr/lib/libz.so.1", &["O_RDONLY"]),
        R::Ok(3),
    );
    // Through a symbolic link (matched by the argument's file name) in the child only.
    d.call(
        &c,
        "openat",
        openat_args("/lib/libz.so.1", &["O_RDONLY"]),
        R::OkFd(4, "/usr/lib/libz.so.1.3"),
    );
    let (_, rt) = d.run();
    let pi = rt.ops.iter().position(|o| o.event == probe).unwrap();
    assert_eq!(rt.probe_satisfied_by(pi), None);
    assert!(rt.library_probe_fallbacks().is_empty());
}

#[test]
fn failed_write_open_of_library_is_not_a_probe() {
    let mut d = Doc::new();
    let p = d.root(33);
    let o = d.call(
        &p,
        "openat",
        openat_args("/build/libout.so", &["O_WRONLY", "O_CREAT", "O_TRUNC"]),
        R::Err("EACCES"),
    );
    let (_, rt) = d.run();
    assert_eq!(op(&rt, &o).kind, OpKind::OpenWriteCapable);
}

#[test]
fn exec_writable_mappings_and_protections() {
    let mut d = Doc::new();
    let p = d.root(40);
    let anon_wx = d.call(
        &p,
        "mmap",
        vec![
            null(),
            i(4096),
            fl(&["PROT_READ", "PROT_WRITE", "PROT_EXEC"]),
            fl(&["MAP_PRIVATE", "MAP_ANONYMOUS"]),
            i(-1),
            i(0),
        ],
        R::Ok(0x1000),
    );
    let anon_rw = d.call(
        &p,
        "mmap",
        vec![
            null(),
            i(4096),
            fl(&["PROT_READ", "PROT_WRITE"]),
            fl(&["MAP_PRIVATE", "MAP_ANONYMOUS"]),
            i(-1),
            i(0),
        ],
        R::Ok(0x2000),
    );
    let anon_x = d.call(
        &p,
        "mmap",
        vec![
            null(),
            i(4096),
            fl(&["PROT_READ", "PROT_EXEC"]),
            fl(&["MAP_PRIVATE", "MAP_ANONYMOUS"]),
            i(-1),
            i(0),
        ],
        R::Ok(0x3000),
    );
    let unresolved_x = d.call(
        &p,
        "mmap",
        vec![
            null(),
            i(4096),
            fl(&["PROT_READ", "PROT_EXEC"]),
            sym("MAP_PRIVATE"),
            i(9),
            i(0),
        ],
        R::Ok(0x4000),
    );
    let mp = d.call(
        &p,
        "mprotect",
        vec![
            hex("0x1000"),
            i(4096),
            fl(&["PROT_READ", "PROT_WRITE", "PROT_EXEC"]),
        ],
        R::Err("EACCES"),
    );
    let mp_ro = d.call(
        &p,
        "mprotect",
        vec![hex("0x1000"), i(4096), sym("PROT_READ")],
        R::Ok(0),
    );
    let pk = d.call(
        &p,
        "pkey_mprotect",
        vec![
            hex("0x1000"),
            i(4096),
            fl(&["PROT_WRITE", "PROT_EXEC"]),
            i(1),
        ],
        R::Ok(0),
    );
    let (_, rt) = d.run();
    let a = op(&rt, &anon_wx);
    assert_eq!((a.kind, a.path.clone()), (OpKind::MapExecWritable, None));
    assert!(a.flags.contains(&"MAP_ANONYMOUS".to_string()));
    assert!(no_op(&rt, &anon_rw));
    assert!(no_op(&rt, &anon_x));
    assert_eq!(op(&rt, &unresolved_x).kind, OpKind::Other);
    assert_eq!(op(&rt, &unresolved_x).fd, Some(9));
    let m = op(&rt, &mp);
    assert_eq!(
        (m.kind, m.outcome),
        (OpKind::ProtectExecWritable, Outcome::Failed)
    );
    assert!(no_op(&rt, &mp_ro));
    assert_eq!(op(&rt, &pk).kind, OpKind::ProtectExecWritable);
}

#[test]
fn namespace_operations() {
    let mut d = Doc::new();
    let p = d.root(50);
    d.call(&p, "chdir", vec![s("/srv")], R::Ok(0));
    let ul = d.call(&p, "unlink", vec![s("old.tmp")], R::Ok(0));
    let ula = d.call(
        &p,
        "unlinkat",
        vec![cwd(), s("cache"), sym("AT_REMOVEDIR")],
        R::Ok(0),
    );
    let ulf = d.call(&p, "unlinkat", vec![cwd(), s("x"), i(0)], R::Err("ENOENT"));
    let rd = d.call(&p, "rmdir", vec![s("/srv/empty")], R::Ok(0));
    let mk = d.call(&p, "mkdir", vec![s("/srv/new"), num("0755")], R::Ok(0));
    let mka = d.call(
        &p,
        "mkdirat",
        vec![cwd(), s("rel"), num("0700")],
        R::Err("EEXIST"),
    );
    let rn = d.call(&p, "rename", vec![s("a.tmp"), s("/srv/a")], R::Ok(0));
    d.call(
        &p,
        "openat",
        openat_args("/srv/dir", &["O_RDONLY", "O_DIRECTORY"]),
        R::Ok(3),
    );
    let rn2 = d.call(
        &p,
        "renameat2",
        vec![i(3), s("x"), cwd(), s("y"), sym("RENAME_NOREPLACE")],
        R::Ok(0),
    );
    let ln = d.call(&p, "link", vec![s("/srv/a"), s("/srv/b")], R::Ok(0));
    let lnat = d.call(
        &p,
        "linkat",
        vec![i(3), s(""), cwd(), s("/srv/c"), sym("AT_EMPTY_PATH")],
        R::Ok(0),
    );
    let sl = d.call(
        &p,
        "symlink",
        vec![s("../lib/libx.so"), s("/srv/bin/libx.so")],
        R::Ok(0),
    );
    let sla = d.call(
        &p,
        "symlinkat",
        vec![s("/etc/target"), i(3), s("link")],
        R::Ok(0),
    );
    let sl_unknown = d.call(&p, "symlinkat", vec![s("t"), i(77), s("l")], R::Ok(0));
    let ch = d.call(&p, "chmod", vec![s("run.sh"), num("0755")], R::Ok(0));
    let fch = d.call(
        &p,
        "fchmodat",
        vec![cwd(), s("/srv/a"), num("0600")],
        R::Ok(0),
    );
    let chn = d.call(
        &p,
        "fchownat",
        vec![cwd(), s("/srv/a"), i(0), i(0), i(0)],
        R::Err("EPERM"),
    );
    let tr = d.call(&p, "truncate", vec![s("/srv/a"), i(0)], R::Ok(0));
    let ftr = d.call(&p, "ftruncate", vec![i(3), i(0)], R::Err("EISDIR"));
    let acc = d.call(&p, "access", vec![s("/srv/a"), sym("R_OK")], R::Ok(0));
    let rl = d.call(
        &p,
        "readlinkat",
        vec![cwd(), s("/proc/self/exe"), hex("0x7ffd"), i(4096)],
        R::Ok(12),
    );
    let sx = d.call(
        &p,
        "statx",
        vec![
            cwd(),
            s("cfg"),
            sym("AT_STATX_SYNC_AS_STAT"),
            sym("STATX_ALL"),
            hex("0x7ffd"),
        ],
        R::Err("ENOENT"),
    );
    let (_, rt) = d.run();

    assert_eq!(
        (op(&rt, &ul).kind, path_of(&rt, &ul)),
        (OpKind::Unlink, Some("/srv/old.tmp"))
    );
    assert_eq!(op(&rt, &ula).kind, OpKind::Rmdir);
    assert_eq!(op(&rt, &ulf).kind, OpKind::Unlink);
    assert_eq!(op(&rt, &rd).kind, OpKind::Rmdir);
    assert_eq!(op(&rt, &mk).kind, OpKind::Mkdir);
    assert_eq!(op(&rt, &mk).flags, vec!["0755"]);
    assert_eq!(path_of(&rt, &mka), Some("/srv/rel"));
    let r = op(&rt, &rn);
    assert_eq!(r.kind, OpKind::Rename);
    assert_eq!(r.path.as_ref().unwrap().path, "/srv/a.tmp");
    assert_eq!(r.path2.as_ref().unwrap().path, "/srv/a");
    assert_eq!(r.path2.as_ref().unwrap().relation, Relation::Direct);
    let r2 = op(&rt, &rn2);
    assert_eq!(r2.path.as_ref().unwrap().path, "/srv/dir/x");
    assert_eq!(r2.path2.as_ref().unwrap().path, "/srv/y");
    assert_eq!(r2.flags, vec!["RENAME_NOREPLACE"]);
    assert_eq!(op(&rt, &ln).kind, OpKind::Link);
    assert_eq!(op(&rt, &lnat).path.as_ref().unwrap().path, "/srv/dir");
    assert_eq!(op(&rt, &lnat).path2.as_ref().unwrap().path, "/srv/c");
    let s1 = op(&rt, &sl);
    assert_eq!(s1.path.as_ref().unwrap().path, "/srv/lib/libx.so");
    assert_eq!(s1.path.as_ref().unwrap().relation, Relation::Derived);
    assert_eq!(s1.path2.as_ref().unwrap().path, "/srv/bin/libx.so");
    let s2 = op(&rt, &sla);
    assert_eq!(s2.path.as_ref().unwrap().path, "/etc/target");
    assert_eq!(s2.path2.as_ref().unwrap().path, "/srv/dir/link");
    let s3 = op(&rt, &sl_unknown);
    assert_eq!(s3.path.as_ref().unwrap().path, "./t");
    assert_eq!(s3.path.as_ref().unwrap().relation, Relation::Unknown);
    assert_eq!(s3.path2.as_ref().unwrap().path, "./l");
    assert_eq!(
        (op(&rt, &ch).kind, path_of(&rt, &ch)),
        (OpKind::Chmod, Some("/srv/run.sh"))
    );
    assert_eq!(op(&rt, &ch).flags, vec!["0755"]);
    assert_eq!(op(&rt, &fch).kind, OpKind::Chmod);
    assert_eq!(op(&rt, &chn).kind, OpKind::Chown);
    assert_eq!(op(&rt, &tr).kind, OpKind::Truncate);
    assert_eq!(
        (op(&rt, &ftr).kind, path_of(&rt, &ftr)),
        (OpKind::Truncate, Some("/srv/dir"))
    );
    assert_eq!(op(&rt, &acc).flags, vec!["R_OK"]);
    assert_eq!(op(&rt, &rl).kind, OpKind::Probe);
    assert_eq!(path_of(&rt, &sx), Some("/srv/cfg"));
}

#[test]
fn tmpfile_open_does_not_attribute_writes_to_the_directory() {
    let mut d = Doc::new();
    let p = d.root(60);
    let o = d.call(
        &p,
        "openat",
        openat_args("/tmp", &["O_RDWR", "O_TMPFILE"]),
        R::Ok(3),
    );
    let w = d.call(&p, "write", vec![i(3), redacted_payload(4), i(4)], R::Ok(4));
    let (_, rt) = d.run();
    assert_eq!(op(&rt, &o).kind, OpKind::OpenWriteCapable);
    assert_eq!(path_of(&rt, &o), Some("/tmp"));
    assert_eq!(op(&rt, &w).path, None);
}

/// RC-6: `/tmp/d/../shadow` is collapsed lexically to `/tmp/shadow`, but `/tmp/d` may be a
/// symbolic link (to `/etc/ssh` here), so the result is not literally recorded: `derived`,
/// with the recorded text kept as `literal`. A `..` at the root cancels nothing.
#[test]
fn dotdot_absolute_path_is_not_direct() {
    let mut d = Doc::new();
    let p = d.root(1400);
    d.call(
        &p,
        "execve",
        execve_args("/usr/bin/reader", &["reader"]),
        R::Ok(0),
    );
    let link = d.call(
        &p,
        "symlinkat",
        vec![s("/etc/ssh"), cwd(), s("/tmp/d")],
        R::Ok(0),
    );
    let open = d.call(
        &p,
        "openat",
        openat_args("/tmp/d/../shadow", &["O_RDONLY"]),
        R::Ok(3),
    );
    let read = d.call(
        &p,
        "read",
        vec![i(3), redacted_payload(11), i(4096)],
        R::Ok(11),
    );
    let root = d.call(
        &p,
        "stat",
        vec![s("/../etc/hosts"), hex("0x7ffd")],
        R::Ok(0),
    );
    let target = d.call(&p, "symlink", vec![s("/srv/a/../b"), s("/tmp/l")], R::Ok(0));
    let (_, rt) = d.run();
    assert_eq!(
        op(&rt, &link).path.as_ref().unwrap().relation,
        Relation::Direct
    );
    let o = op(&rt, &open).path.as_ref().unwrap();
    assert_eq!(o.path, "/tmp/shadow");
    assert_eq!(o.relation, Relation::Derived);
    assert!(o.via.is_empty());
    assert_eq!(o.literal.as_deref(), Some("/tmp/d/../shadow"));
    let r = op(&rt, &read).path.as_ref().unwrap();
    assert_eq!(r.path, "/tmp/shadow");
    assert_eq!(r.relation, Relation::Derived);
    assert_eq!(r.via, vec![open.clone()]);
    let st = op(&rt, &root).path.as_ref().unwrap();
    assert_eq!(
        (st.path.as_str(), st.relation, st.literal.as_deref()),
        ("/etc/hosts", Relation::Direct, None)
    );
    let t = op(&rt, &target).path.as_ref().unwrap();
    assert_eq!(
        (t.path.as_str(), t.relation, t.literal.as_deref()),
        ("/srv/b", Relation::Derived, Some("/srv/a/../b"))
    );
}

/// RC-6: a completed open whose returned descriptor carries a path-like `-y` annotation names
/// the kernel-resolved file (`direct`); the argument is kept as `literal` when it resolves to
/// something else, so the open and the later read through the descriptor agree.
#[test]
fn open_prefers_ret_fd_path_annotation() {
    let mut d = Doc::new();
    let p = d.root(1401);
    let open = d.call(
        &p,
        "openat",
        openat_args("/tmp/d/../shadow", &["O_RDONLY"]),
        R::OkFd(3, "/etc/shadow"),
    );
    let read = d.call(
        &p,
        "read",
        vec![fdp(3, "/etc/shadow"), redacted_payload(11), i(4096)],
        R::Ok(11),
    );
    let sudoers = d.call(
        &p,
        "openat",
        openat_args("/tmp/e/../sudoers", &["O_WRONLY", "O_APPEND"]),
        R::OkFd(4, "/etc/sudoers"),
    );
    let lib = d.call(
        &p,
        "openat",
        openat_args(
            "/lib/x86_64-linux-gnu/libc.so.6",
            &["O_RDONLY", "O_CLOEXEC"],
        ),
        R::OkFd(5, "/usr/lib/x86_64-linux-gnu/libc.so.6"),
    );
    let rel = d.call(
        &p,
        "openat",
        openat_args("conf/app.ini", &["O_RDONLY"]),
        R::OkFd(6, "/srv/app/conf/app.ini"),
    );
    let same = d.call(
        &p,
        "open",
        vec![s("/etc/hosts"), fl(&["O_RDONLY"])],
        R::OkFd(7, "/etc/hosts"),
    );
    let creat = d.call(
        &p,
        "creat",
        vec![s("/var/tmp/../tmp/out"), num("0644")],
        R::OkFd(8, "/var/tmp/out"),
    );
    let how = d.call(
        &p,
        "openat2",
        vec![
            cwd(),
            s("/run/link/x"),
            st(vec![("flags", fl(&["O_RDONLY"]))]),
            i(24),
        ],
        R::OkFd(9, "/run/real/x"),
    );
    let socket_ann = d.call(
        &p,
        "openat",
        openat_args("/run/odd", &["O_RDONLY"]),
        R::OkFd(10, "socket:[42]"),
    );
    let failed = d.call(
        &p,
        "openat",
        openat_args("/tmp/f/../missing", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    let (_, rt) = d.run();

    let o = op(&rt, &open).path.as_ref().unwrap();
    assert_eq!(
        (o.path.as_str(), o.relation, o.literal.as_deref()),
        ("/etc/shadow", Relation::Direct, Some("/tmp/d/../shadow"))
    );
    assert!(op(&rt, &open).supporting.is_empty());
    assert_eq!(path_of(&rt, &read), Some("/etc/shadow"));
    let w = op(&rt, &sudoers);
    assert_eq!(w.kind, OpKind::OpenWriteCapable);
    assert_eq!(w.path.as_ref().unwrap().path, "/etc/sudoers");
    let l = op(&rt, &lib);
    assert_eq!(l.kind, OpKind::MapLibrary);
    assert_eq!(
        l.path.as_ref().unwrap().literal.as_deref(),
        Some("/lib/x86_64-linux-gnu/libc.so.6")
    );
    assert_eq!(
        l.path_str(),
        Some("/usr/lib/x86_64-linux-gnu/libc.so.6"),
        "the kernel-resolved library path"
    );
    let r = op(&rt, &rel).path.as_ref().unwrap();
    assert_eq!(
        (r.path.as_str(), r.relation, r.literal.as_deref()),
        (
            "/srv/app/conf/app.ini",
            Relation::Direct,
            Some("conf/app.ini")
        )
    );
    let sm = op(&rt, &same).path.as_ref().unwrap();
    assert_eq!(
        (sm.path.as_str(), sm.relation, sm.literal.as_deref()),
        ("/etc/hosts", Relation::Direct, None)
    );
    assert_eq!(op(&rt, &creat).kind, OpKind::CreateOrTruncate);
    assert_eq!(path_of(&rt, &creat), Some("/var/tmp/out"));
    assert_eq!(path_of(&rt, &how), Some("/run/real/x"));
    // A non-path annotation is not a path: the argument stays.
    assert_eq!(path_of(&rt, &socket_ann), Some("/run/odd"));
    let f = op(&rt, &failed).path.as_ref().unwrap();
    assert_eq!(
        (f.path.as_str(), f.relation),
        ("/tmp/missing", Relation::Derived)
    );
}

/// A relative path whose `..` cancels a component keeps the recorded argument as `literal`.
#[test]
fn dotdot_relative_join_keeps_literal() {
    let mut d = Doc::new();
    let p = d.root(1402);
    let cd = d.call(&p, "chdir", vec![s("/srv/app")], R::Ok(0));
    let o = d.call(
        &p,
        "openat",
        openat_args("cache/../data.db", &["O_RDONLY"]),
        R::Ok(3),
    );
    let plain = d.call(
        &p,
        "openat",
        openat_args("data.db", &["O_RDONLY"]),
        R::Ok(4),
    );
    let (_, rt) = d.run();
    let rp = op(&rt, &o).path.as_ref().unwrap();
    assert_eq!(
        (rp.path.as_str(), rp.relation, rp.literal.as_deref()),
        (
            "/srv/app/data.db",
            Relation::Derived,
            Some("cache/../data.db")
        )
    );
    assert_eq!(rp.via, vec![cd]);
    assert_eq!(op(&rt, &plain).path.as_ref().unwrap().literal, None);
}

/// privacy-M1: with `capture.redaction.home_paths`, a user name that only appears as a
/// relative component (cwd join, dirfd join) or that normalization brings next to `/home/`
/// is replaced by `[USER]` in every produced path, executable chain and exec path.
#[test]
fn redact_home_applies_to_joined_paths() {
    fn scenario(redact: bool) -> (Vec<String>, runfoil_runtime::Runtime) {
        let mut d = Doc::new();
        if redact {
            d.redact_home();
        }
        let p = d.root(100);
        let mut ids = Vec::new();
        d.call(
            &p,
            "execve",
            execve_args("/usr/bin/app", &["app"]),
            R::Ok(0),
        );
        ids.push(d.call(&p, "chdir", vec![s("/home")], R::Ok(0)));
        ids.push(d.call(&p, "chdir", vec![s("vjoinuser")], R::Ok(0)));
        ids.push(d.call(
            &p,
            "openat",
            openat_args(".config/app/settings.conf", &["O_RDONLY"]),
            R::Err("ENOENT"),
        ));
        ids.push(d.call(
            &p,
            "openat",
            vec![cwd(), s("/Users"), fl(&["O_RDONLY", "O_DIRECTORY"])],
            R::OkFd(3, "/Users"),
        ));
        ids.push(d.call(
            &p,
            "openat",
            vec![
                fdp(3, "/Users"),
                s("vjoinuser2/secret.db"),
                fl(&["O_RDONLY"]),
            ],
            R::Err("EACCES"),
        ));
        ids.push(d.call(
            &p,
            "stat",
            vec![s("/home/[USER]/../vjoinuser3/.ssh"), hex("0x7ffd")],
            R::Ok(0),
        ));
        ids.push(d.call(
            &p,
            "stat",
            vec![s("/home//vjoinuser4/x"), hex("0x7ffd")],
            R::Ok(0),
        ));
        ids.push(d.call(&p, "execve", execve_args("bin/tool", &["tool"]), R::Ok(0)));
        d.call(&p, "chdir", vec![s("/home")], R::Ok(0));
        ids.push(d.call(
            &p,
            "openat",
            openat_args("vjoinuser5/link.txt", &["O_RDONLY"]),
            R::OkFd(3, "/home/[USER]/real.txt"),
        ));
        d.exit(&p, 0);
        let (_, rt) = d.run();
        (ids, rt)
    }

    let (ids, rt) = scenario(true);
    let paths: Vec<&str> = ids[..8]
        .iter()
        .map(|id| path_of(&rt, id).unwrap())
        .collect();
    assert_eq!(
        paths,
        vec![
            "/home",
            "/home/[USER]",
            "/home/[USER]/.config/app/settings.conf",
            "/Users",
            "/Users/[USER]/secret.db",
            "/home/[USER]/.ssh",
            "/home/[USER]/x",
            "/home/[USER]/bin/tool",
        ]
    );
    let exec = op(&rt, &ids[7]);
    assert_eq!(exec.exec.as_ref().unwrap().path, "/home/[USER]/bin/tool");
    assert_eq!(rt.processes[0].role, "/usr/bin/app>/home/[USER]/bin/tool");
    // The recorded text names the user in a position the importer did not redact; it is
    // not repeated as `literal`.
    let stat = op(&rt, &ids[5]).path.as_ref().unwrap();
    assert_eq!(
        (stat.relation, stat.literal.as_deref()),
        (Relation::Derived, None)
    );
    let annotated = op(&rt, &ids[8]).path.as_ref().unwrap();
    assert_eq!(
        (annotated.path.as_str(), annotated.literal.as_deref()),
        ("/home/[USER]/real.txt", None)
    );
    let json = serde_json::to_string(&rt).unwrap();
    assert!(!json.contains("vjoinuser"), "{json}");

    // Without --redact-home the same joins keep the names.
    let (ids, rt) = scenario(false);
    assert_eq!(
        path_of(&rt, &ids[2]),
        Some("/home/vjoinuser/.config/app/settings.conf")
    );
    assert_eq!(path_of(&rt, &ids[4]), Some("/Users/vjoinuser2/secret.db"));
    let stat = op(&rt, &ids[5]).path.as_ref().unwrap();
    assert_eq!(
        (stat.path.as_str(), stat.literal.as_deref()),
        (
            "/home/vjoinuser3/.ssh",
            Some("/home/[USER]/../vjoinuser3/.ssh")
        )
    );
    assert_eq!(
        op(&rt, &ids[8]).path.as_ref().unwrap().literal.as_deref(),
        Some("vjoinuser5/link.txt")
    );
}

/// strace prints `-y` annotations with C-style escapes (the importer keeps them as printed)
/// while string arguments are stored decoded. Annotations are decoded the same way, so an
/// open preferring its annotation, a read through an annotated descriptor and a failed open
/// of the same non-ASCII name all name one path.
#[test]
fn escaped_annotations_match_decoded_arguments() {
    let mut d = Doc::new();
    let p = d.root(1403);
    let name = "/srv/caf\u{e9}-\u{202e}gpj.conf";
    let printed = r"/srv/caf\303\251-\342\200\256gpj.conf";
    let failed = d.call(
        &p,
        "openat",
        openat_args(name, &["O_RDONLY"]),
        R::Err("EACCES"),
    );
    let open = d.call(
        &p,
        "openat",
        openat_args(name, &["O_RDONLY", "O_CLOEXEC"]),
        R::OkFd(3, printed),
    );
    let read = d.call(
        &p,
        "read",
        vec![fdp(3, printed), redacted_payload(4), i(4)],
        R::Ok(4),
    );
    let angle = d.call(
        &p,
        "openat",
        openat_args("/srv/<x>", &["O_RDONLY"]),
        R::OkFd(4, r"/srv/\74x\76"),
    );
    let (_, rt) = d.run();
    assert_eq!(path_of(&rt, &failed), Some(name));
    let o = op(&rt, &open).path.as_ref().unwrap();
    assert_eq!(
        (o.path.as_str(), o.relation, o.literal.as_deref()),
        (name, Relation::Direct, None)
    );
    assert_eq!(path_of(&rt, &read), Some(name));
    assert_eq!(path_of(&rt, &angle), Some("/srv/<x>"));
    assert_eq!(op(&rt, &angle).path.as_ref().unwrap().literal, None);
}

/// Under `--redact-home`, the recorded argument of an open whose `-y` annotation is known is
/// not repeated as `literal` when the working directory is unknown: a relative argument
/// (`alice/.aws/credentials` run from `/home`, `../alice/…` from a sibling home directory)
/// can name a user that no rule recognizes (hunt-privacy finding 0). A `..` join against an
/// unknown base drops its `literal` the same way. Absolute arguments, arguments joined onto
/// a known directory, and documents imported without `--redact-home` keep it.
#[test]
fn redact_home_drops_literal_of_relative_argument_with_unknown_base() {
    fn scenario(redact: bool) -> (Vec<String>, runfoil_runtime::Runtime) {
        let mut d = Doc::new();
        if redact {
            d.redact_home();
        }
        let p = d.root(9501);
        d.call(
            &p,
            "execve",
            execve_args("/usr/bin/cat", &["cat"]),
            R::Ok(0),
        );
        let mut ids = vec![
            d.call(
                &p,
                "openat",
                openat_args("rvuserlitq/.aws/credentials", &["O_RDONLY"]),
                R::OkFd(3, "/home/[USER]/.aws/credentials"),
            ),
            d.call(
                &p,
                "openat",
                openat_args("../rvuserlitc/.aws/credentials", &["O_RDONLY"]),
                R::OkFd(4, "/home/[USER]/.aws/credentials"),
            ),
            d.call(
                &p,
                "stat",
                vec![s("rvuserdot/../x"), hex("0x7ffd")],
                R::Ok(0),
            ),
            d.call(
                &p,
                "openat",
                openat_args("/etc/alternatives/editor", &["O_RDONLY"]),
                R::OkFd(5, "/usr/bin/vim.basic"),
            ),
        ];
        d.call(&p, "chdir", vec![s("/srv")], R::Ok(0));
        ids.push(d.call(
            &p,
            "openat",
            openat_args("link/conf", &["O_RDONLY"]),
            R::OkFd(6, "/data/conf"),
        ));
        let (_, rt) = d.run();
        (ids, rt)
    }
    let lit =
        |rt: &runfoil_runtime::Runtime, id: &str| op(rt, id).path.as_ref().unwrap().literal.clone();
    let (ids, rt) = scenario(true);
    assert_eq!(path_of(&rt, &ids[0]), Some("/home/[USER]/.aws/credentials"));
    assert_eq!(lit(&rt, &ids[0]), None);
    assert_eq!(lit(&rt, &ids[1]), None);
    assert_eq!(path_of(&rt, &ids[2]), Some("./x"));
    assert_eq!(lit(&rt, &ids[2]), None);
    assert_eq!(
        lit(&rt, &ids[3]).as_deref(),
        Some("/etc/alternatives/editor")
    );
    assert_eq!(lit(&rt, &ids[4]).as_deref(), Some("link/conf"));
    let json = serde_json::to_string(&rt).unwrap();
    assert!(!json.contains("rvuser"), "{json}");

    let (ids, rt) = scenario(false);
    assert_eq!(
        lit(&rt, &ids[0]).as_deref(),
        Some("rvuserlitq/.aws/credentials")
    );
    assert_eq!(
        lit(&rt, &ids[1]).as_deref(),
        Some("../rvuserlitc/.aws/credentials")
    );
    assert_eq!(lit(&rt, &ids[2]).as_deref(), Some("rvuserdot/../x"));
}

/// After `chroot`, strace prints `-y` annotations relative to its own root, so an open of
/// `/etc/shadow` is annotated `/srv/jail/etc/shadow`. The runtime path is the annotation;
/// the argument stays available as `literal` (with and without `--redact-home`) for
/// consumers that classify what the process asked for (hunt-claims finding 6).
#[test]
fn chrooted_open_keeps_argument_as_literal() {
    for redact in [false, true] {
        let mut d = Doc::new();
        if redact {
            d.redact_home();
        }
        let p = d.root(1400);
        d.call(
            &p,
            "execve",
            execve_args("/usr/bin/reader", &["reader"]),
            R::Ok(0),
        );
        d.call(&p, "chroot", vec![s("/srv/jail")], R::Ok(0));
        let open = d.call(
            &p,
            "openat",
            openat_args("/etc/shadow", &["O_RDONLY"]),
            R::OkFd(3, "/srv/jail/etc/shadow"),
        );
        let (_, rt) = d.run();
        let o = op(&rt, &open).path.as_ref().unwrap();
        assert_eq!(
            (o.path.as_str(), o.relation, o.literal.as_deref()),
            (
                "/srv/jail/etc/shadow",
                Relation::Direct,
                Some("/etc/shadow")
            )
        );
    }
}
