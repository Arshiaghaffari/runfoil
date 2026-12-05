//! End-to-end scenarios modelled on the synthetic acceptance runs (built by hand, no parser),
//! determinism, renamed variants and property-based invariants.

mod common;

use common::*;
use proptest::prelude::*;
use runfoil_core::limits::AnalysisLimits;
use runfoil_core::{Outcome, Relation};
use runfoil_runtime::{OpKind, reconstruct};

const DUMMY_SECRET: &str = "RUNFOIL_DUMMY_SECRET_7f3a9c";

/// A known-good run of a small note-taking program named `app`, mirroring the shape of the
/// hand-written acceptance trace (`-f -ttt -T -y` style: annotated descriptors).
fn good_run(app: &str, pid: u32, fd_shift: i64) -> Doc {
    let mut d = Doc::new();
    let p = d.root(pid);
    let conf_dir = format!("/etc/{app}");
    let store = format!("/var/lib/{app}");
    let f3 = 3 + fd_shift;
    let f4 = 4 + fd_shift;
    let f5 = 5 + fd_shift;
    d.call(
        &p,
        "execve",
        execve_args(
            &format!("/usr/local/bin/{app}"),
            &[app, "--profile", "daily", "--password=[REDACTED]"],
        ),
        R::Ok(0),
    );
    d.call(&p, "brk", vec![null()], R::Ok(0x55d0));
    d.call(
        &p,
        "openat",
        openat_args("/etc/ld.so.cache", &["O_RDONLY", "O_CLOEXEC"]),
        R::OkFd(f3, "/etc/ld.so.cache"),
    );
    d.call(
        &p,
        "fstat",
        vec![
            fdp(f3, "/etc/ld.so.cache"),
            st(vec![("st_mode", fl(&["S_IFREG", "0644"]))]),
        ],
        R::Ok(0),
    );
    d.call(
        &p,
        "mmap",
        vec![
            null(),
            i(27346),
            sym("PROT_READ"),
            sym("MAP_PRIVATE"),
            fdp(f3, "/etc/ld.so.cache"),
            i(0),
        ],
        R::Ok(0x7f3c),
    );
    d.call(&p, "close", vec![fdp(f3, "/etc/ld.so.cache")], R::Ok(0));
    d.call(
        &p,
        "openat",
        openat_args(
            "/lib/x86_64-linux-gnu/libc.so.6",
            &["O_RDONLY", "O_CLOEXEC"],
        ),
        R::OkFd(f3, "/usr/lib/x86_64-linux-gnu/libc.so.6"),
    );
    d.call(
        &p,
        "read",
        vec![
            fdp(f3, "/usr/lib/x86_64-linux-gnu/libc.so.6"),
            redacted_payload(832),
            i(832),
        ],
        R::Ok(832),
    );
    d.call(
        &p,
        "mmap",
        vec![
            null(),
            i(2264656),
            sym("PROT_READ"),
            fl(&["MAP_PRIVATE", "MAP_DENYWRITE"]),
            fdp(f3, "/usr/lib/x86_64-linux-gnu/libc.so.6"),
            i(0),
        ],
        R::Ok(0x7f3d),
    );
    d.call(
        &p,
        "close",
        vec![fdp(f3, "/usr/lib/x86_64-linux-gnu/libc.so.6")],
        R::Ok(0),
    );
    let conf = format!("{conf_dir}/{app}.conf");
    d.call(
        &p,
        "openat",
        openat_args(&conf, &["O_RDONLY", "O_CLOEXEC"]),
        R::OkFd(f3, &conf),
    );
    d.call(
        &p,
        "read",
        vec![fdp(f3, &conf), redacted_payload(58), i(4096)],
        R::Ok(58),
    );
    d.call(&p, "close", vec![fdp(f3, &conf)], R::Ok(0));
    d.call(
        &p,
        "newfstatat",
        vec![
            cwd(),
            s(&format!("/home/alice/.{app}.local.conf")),
            hex("0x7ffd"),
            i(0),
        ],
        R::Err("ENOENT"),
    );
    let db = format!("{store}/daily.db");
    d.call(
        &p,
        "openat",
        vec![
            cwd(),
            s(&db),
            fl(&["O_RDWR", "O_CREAT", "O_CLOEXEC"]),
            num("0600"),
        ],
        R::OkFd(f4, &db),
    );
    d.call(
        &p,
        "write",
        vec![fdp(f4, &db), redacted_payload(29), i(29)],
        R::Ok(29),
    );
    d.call(&p, "close", vec![fdp(f4, &db)], R::Ok(0));
    d.call(
        &p,
        "socket",
        vec![
            sym("AF_INET"),
            fl(&["SOCK_STREAM", "SOCK_CLOEXEC"]),
            sym("IPPROTO_TCP"),
        ],
        R::OkFd(f5, "TCP:[118034]"),
    );
    d.call(
        &p,
        "connect",
        vec![fdp(f5, "TCP:[118034]"), sin("127.0.0.1", 7070), i(16)],
        R::Ok(0),
    );
    d.call(
        &p,
        "sendto",
        vec![
            fdp(f5, "TCP:[127.0.0.1:43122->127.0.0.1:7070]"),
            redacted_payload(76),
            i(76),
            sym("MSG_NOSIGNAL"),
            null(),
            i(0),
        ],
        R::Ok(76),
    );
    d.call(
        &p,
        "close",
        vec![fdp(f5, "TCP:[127.0.0.1:43122->127.0.0.1:7070]")],
        R::Ok(0),
    );
    let clone = d.call(
        &p,
        "clone",
        clone_args(&["CLONE_CHILD_CLEARTID", "CLONE_CHILD_SETTID", "SIGCHLD"]),
        R::Ok(i64::from(pid) + 1),
    );
    let c = d.child(pid + 1, &p, &clone);
    d.call(
        &p,
        "wait4",
        vec![i(i64::from(pid) + 1)],
        R::Ok(i64::from(pid) + 1),
    );
    d.call(
        &c,
        "execve",
        execve_args("/usr/bin/gzip", &["gzip", "-k", &db]),
        R::Ok(0),
    );
    let gz = format!("{db}.gz");
    d.call(
        &c,
        "openat",
        vec![
            cwd(),
            s(&gz),
            fl(&["O_WRONLY", "O_CREAT", "O_EXCL"]),
            num("0600"),
        ],
        R::OkFd(f3, &gz),
    );
    d.call(&c, "close", vec![fdp(f3, &gz)], R::Ok(0));
    d.call(&c, "exit_group", vec![i(0)], R::Attempted);
    d.exit(&c, 0);
    d.signal(&p, "SIGCHLD");
    d.call(
        &p,
        "write",
        vec![fdp(1, "/dev/pts/0"), redacted_payload(13), i(13)],
        R::Ok(13),
    );
    d.call(&p, "exit_group", vec![i(0)], R::Attempted);
    d.exit(&p, 0);
    d
}

/// Op signature independent of capture-scoped IDs and descriptor numbers.
fn signature(rt: &runfoil_runtime::Runtime) -> Vec<String> {
    let role = |id: &str| rt.process(id).map(|p| p.role.clone()).unwrap_or_default();
    rt.ops
        .iter()
        .map(|o| {
            format!(
                "{}|{}|{:?}|{:?}|{}|{}|{:?}",
                role(&o.process),
                o.kind,
                o.outcome,
                o.errno,
                o.path.as_ref().map(|p| p.path.clone()).unwrap_or_default(),
                o.endpoint.as_ref().map(|e| e.key()).unwrap_or_default(),
                o.bytes
            )
        })
        .collect()
}

#[test]
fn good_run_reconstruction() {
    let (_, rt) = good_run("notewell", 4242, 0).run();
    let k = kinds(&rt);
    assert_eq!(
        k,
        vec![
            OpKind::Exec,
            OpKind::OpenRead,   // ld.so.cache
            OpKind::Probe,      // fstat
            OpKind::MapLibrary, // libc open
            OpKind::Read,       // ELF header
            OpKind::MapLibrary, // libc mmap (MAP_DENYWRITE)
            OpKind::OpenRead,   // config
            OpKind::Read,
            OpKind::Probe, // optional local config
            OpKind::CreateOrTruncate,
            OpKind::Write,
            OpKind::Socket,
            OpKind::Connect,
            OpKind::Send,
            OpKind::Spawn,
            OpKind::Exec,      // child gzip
            OpKind::CreateNew, // O_CREAT|O_EXCL
            OpKind::Exit,
            OpKind::Signal,
            OpKind::Write, // stdout
            OpKind::Exit,
        ]
    );
    let roles: Vec<&str> = rt.processes.iter().map(|p| p.role.as_str()).collect();
    assert_eq!(
        roles,
        vec![
            "/usr/local/bin/notewell",
            "/usr/local/bin/notewell>/usr/bin/gzip"
        ]
    );
    let write = rt.ops.iter().find(|o| o.kind == OpKind::Write).unwrap();
    assert_eq!(
        write.path.as_ref().unwrap().path,
        "/var/lib/notewell/daily.db"
    );
    assert_eq!(write.path.as_ref().unwrap().relation, Relation::Direct);
    assert_eq!(write.bytes, Some(29));
    let send = rt.ops.iter().find(|o| o.kind == OpKind::Send).unwrap();
    assert_eq!(send.endpoint.as_ref().unwrap().key(), "inet:127.0.0.1:7070");
    let probe = rt
        .ops
        .iter()
        .filter(|o| o.kind == OpKind::Probe)
        .nth(1)
        .unwrap();
    assert_eq!(probe.outcome, Outcome::Failed);
    assert_eq!(probe.errno.as_deref(), Some("ENOENT"));
    assert!(!probe.is_library_probe());
    assert!(rt.library_probe_fallbacks().is_empty());
    assert!(!rt.truncated);
    assert!(rt.notes.is_empty());
    let exec = &rt.ops[0];
    assert_eq!(exec.exec.as_ref().unwrap().argv[3], "--password=[REDACTED]");
}

#[test]
fn renamed_and_renumbered_variant_has_same_shape() {
    let (_, a) = good_run("notewell", 4242, 0).run();
    let (_, b) = good_run("quillbox", 7001, 3).run();
    let sa: Vec<String> = signature(&a)
        .iter()
        .map(|s| s.replace("notewell", "APP"))
        .collect();
    let sb: Vec<String> = signature(&b)
        .iter()
        .map(|s| s.replace("quillbox", "APP"))
        .collect();
    assert_eq!(sa, sb);
    assert_eq!(b.processes[1].role, "/usr/local/bin/quillbox>/usr/bin/gzip");
    // Renumbered descriptors and PIDs do not change the derived semantics.
    let (_, c) = good_run("notewell", 7001, 3).run();
    assert_eq!(signature(&a), signature(&c));
}

#[test]
fn reconstruction_is_deterministic_and_serializable() {
    let doc = good_run("notewell", 4242, 0).build();
    let limits = AnalysisLimits::default();
    let a = reconstruct(&doc, &limits);
    let b = reconstruct(&doc, &limits);
    assert_eq!(a, b);
    let ja = serde_json::to_string(&a).unwrap();
    let jb = serde_json::to_string(&b).unwrap();
    assert_eq!(ja, jb);
    let back: runfoil_runtime::Runtime = serde_json::from_str(&ja).unwrap();
    assert_eq!(back, a);
    let v: serde_json::Value = serde_json::from_str(&ja).unwrap();
    assert_eq!(v["ops"][0]["kind"], "exec");
    assert_eq!(v["ops"][9]["kind"], "create_or_truncate");
    assert_eq!(v["ops"][9]["path"]["relation"], "direct");
    let idx: Vec<usize> = a.ops.iter().map(|o| o.event_index).collect();
    let mut sorted = idx.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(idx, sorted, "ops in strictly increasing event order");
}

#[test]
fn derived_output_carries_no_secret_marker_from_redacted_input() {
    // Payloads and the password were redacted upstream; the runtime must not reintroduce
    // anything, and its notes are fixed codes.
    let (_, rt) = good_run("notewell", 4242, 0).run();
    let json = serde_json::to_string(&rt).unwrap();
    assert!(!json.contains(DUMMY_SECRET));
    // Even if an unredacted value reached the runtime it is never copied into notes.
    let mut d = Doc::new();
    let p = d.root(1);
    d.call(
        &p,
        "openat",
        openat_args(&format!("/tmp/{DUMMY_SECRET}"), &["O_RDONLY"]),
        R::Ok(3),
    );
    d.call(
        &p,
        "connect",
        vec![i(9), sin(DUMMY_SECRET, 1), i(16)],
        R::Ok(0),
    );
    let (_, rt) = d.run();
    assert!(rt.notes.iter().all(|n| !n.contains(DUMMY_SECRET)));
}

#[test]
fn empty_document() {
    let d = Doc::new();
    let (_, rt) = d.run();
    assert!(rt.ops.is_empty());
    assert!(rt.processes.is_empty());
    assert!(!rt.truncated);
}

#[test]
fn malformed_args_never_panic() {
    use runfoil_core::Arg;
    let mut d = Doc::new();
    let p = d.root(2);
    let weird = vec![
        Arg::Omitted { note: None },
        Arg::Redacted {
            reason: "payload".into(),
            len: None,
        },
        Arg::Expr { v: "???".into() },
        Arg::Struct {
            v: vec![],
            truncated: true,
        },
    ];
    for name in [
        "execve",
        "execveat",
        "clone",
        "clone3",
        "open",
        "openat",
        "openat2",
        "creat",
        "read",
        "write",
        "sendfile",
        "copy_file_range",
        "stat",
        "fstat",
        "newfstatat",
        "statx",
        "faccessat2",
        "unlinkat",
        "rename",
        "renameat2",
        "linkat",
        "symlink",
        "symlinkat",
        "chmod",
        "fchownat",
        "chdir",
        "fchdir",
        "socket",
        "socketpair",
        "connect",
        "bind",
        "listen",
        "accept4",
        "sendmsg",
        "recvmsg",
        "getsockopt",
        "mmap",
        "mprotect",
        "kill",
        "tgkill",
        "setuid",
        "ptrace",
        "close",
        "close_range",
        "dup",
        "dup2",
        "dup3",
        "fcntl",
        "ioctl",
        "pipe2",
        "eventfd2",
        "unknown_call",
    ] {
        d.call(&p, name, weird.clone(), R::Ok(3));
        d.call(&p, name, vec![], R::Err("EINVAL"));
        d.call(&p, name, vec![], R::Pending("EINPROGRESS"));
        d.call(&p, name, vec![], R::Attempted);
    }
    let (_, rt) = d.run();
    assert!(!rt.ops.is_empty());
}

#[test]
fn many_forks_inherit_within_default_budget() {
    // Many inherited descriptors and many forks stay well within the default copy budget
    // (budget exhaustion itself is covered by the engine unit tests).
    let mut d = Doc::new();
    let p = d.root(3);
    for k in 0..64 {
        d.call(
            &p,
            "openat",
            openat_args(&format!("/f/{k}"), &["O_RDONLY"]),
            R::Ok(3 + k),
        );
    }
    let mut children = Vec::new();
    for n in 0..20u32 {
        let clone = d.call(&p, "fork", vec![], R::Ok(i64::from(100 + n)));
        let c = d.child(100 + n, &p, &clone);
        let r = d.call(&c, "read", vec![i(3), redacted_payload(1), i(1)], R::Ok(1));
        children.push(r);
    }
    let (_, rt) = d.run();
    // Default budget is large: everything is inherited.
    assert!(!rt.truncated);
    for r in &children {
        assert_eq!(path_of(&rt, r), Some("/f/0"));
    }
}

// ----- property-based invariants -----------------------------------------------------------

#[derive(Debug, Clone)]
enum Step {
    Open(u8, u8, bool),
    Close(u8),
    Dup2(u8, u8),
    Read(u8),
    Fork,
    Exec(u8),
    Chdir(u8),
    Socket(u8),
    Connect(u8, bool),
    SoError(u8, bool),
    Switch(u8),
    Exit,
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        (0u8..8, 0u8..4, any::<bool>()).prop_map(|(f, p, c)| Step::Open(f, p, c)),
        (0u8..8).prop_map(Step::Close),
        (0u8..8, 0u8..8).prop_map(|(a, b)| Step::Dup2(a, b)),
        (0u8..8).prop_map(Step::Read),
        Just(Step::Fork),
        (0u8..3).prop_map(Step::Exec),
        (0u8..3).prop_map(Step::Chdir),
        (0u8..8).prop_map(Step::Socket),
        (0u8..8, any::<bool>()).prop_map(|(f, p)| Step::Connect(f, p)),
        (0u8..8, any::<bool>()).prop_map(|(f, ok)| Step::SoError(f, ok)),
        (0u8..6).prop_map(Step::Switch),
        Just(Step::Exit),
    ]
}

fn build(steps: &[Step]) -> Doc {
    let mut d = Doc::new();
    let mut procs = vec![d.root(1000)];
    let mut alive = vec![true];
    let mut cur = 0usize;
    let mut next_pid = 1001u32;
    let paths = ["/a", "rel/b", "../c", "/d/./e"];
    for step in steps {
        let p = procs[cur].clone();
        if !alive[cur] {
            if let Step::Switch(n) = step {
                cur = usize::from(*n) % procs.len();
            }
            continue;
        }
        match step {
            Step::Open(fd, path, cloexec) => {
                let mut f = vec!["O_RDONLY"];
                if *cloexec {
                    f.push("O_CLOEXEC");
                }
                d.call(
                    &p,
                    "openat",
                    openat_args(paths[usize::from(*path)], &f),
                    R::Ok(i64::from(*fd)),
                );
            }
            Step::Close(fd) => {
                d.call(&p, "close", vec![i(i64::from(*fd))], R::Ok(0));
            }
            Step::Dup2(a, b) => {
                d.call(
                    &p,
                    "dup2",
                    vec![i(i64::from(*a)), i(i64::from(*b))],
                    R::Ok(i64::from(*b)),
                );
            }
            Step::Read(fd) => {
                d.call(
                    &p,
                    "read",
                    vec![i(i64::from(*fd)), redacted_payload(1), i(1)],
                    R::Ok(1),
                );
            }
            Step::Fork => {
                let clone = d.call(&p, "fork", vec![], R::Ok(i64::from(next_pid)));
                procs.push(d.child(next_pid, &p, &clone));
                alive.push(true);
                next_pid += 1;
            }
            Step::Exec(n) => {
                d.call(
                    &p,
                    "execve",
                    execve_args(&format!("/bin/x{n}"), &["x"]),
                    R::Ok(0),
                );
            }
            Step::Chdir(n) => {
                let target = ["/w", "sub", ".."][usize::from(*n)];
                d.call(&p, "chdir", vec![s(target)], R::Ok(0));
            }
            Step::Socket(fd) => {
                d.call(
                    &p,
                    "socket",
                    vec![sym("AF_INET"), sym("SOCK_STREAM"), i(0)],
                    R::Ok(i64::from(*fd)),
                );
            }
            Step::Connect(fd, pending) => {
                let ret = if *pending {
                    R::Pending("EINPROGRESS")
                } else {
                    R::Ok(0)
                };
                d.call(
                    &p,
                    "connect",
                    vec![i(i64::from(*fd)), sin("10.0.0.1", 80), i(16)],
                    ret,
                );
            }
            Step::SoError(fd, ok) => {
                let v = if *ok { i(0) } else { sym("ECONNREFUSED") };
                d.call(
                    &p,
                    "getsockopt",
                    vec![
                        i(i64::from(*fd)),
                        sym("SOL_SOCKET"),
                        sym("SO_ERROR"),
                        arr(vec![v]),
                        arr(vec![i(4)]),
                    ],
                    R::Ok(0),
                );
            }
            Step::Switch(n) => cur = usize::from(*n) % procs.len(),
            Step::Exit => {
                d.exit(&p, 0);
                alive[cur] = false;
            }
        }
    }
    d
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn invariants_hold_for_random_traces(steps in proptest::collection::vec(step(), 0..120), max_fds in 0u64..6) {
        let d = build(&steps);
        let limits = AnalysisLimits { max_fds_per_process: max_fds, ..AnalysisLimits::default() };
        let (doc, rt) = d.run_with(&limits);
        // Deterministic.
        prop_assert_eq!(&reconstruct(&doc, &limits), &rt);
        for op in &rt.ops {
            // Paths are normalized.
            for p in [&op.path, &op.path2].into_iter().flatten() {
                prop_assert!(!p.path.contains("//"));
                prop_assert!(!p.path.split('/').skip(1).any(|c| c == "."));
                if p.path.starts_with('/') {
                    prop_assert!(!p.path.split('/').any(|c| c == ".."));
                    prop_assert!(p.relation != Relation::Unknown);
                } else {
                    prop_assert_eq!(p.relation, Relation::Unknown);
                    prop_assert!(p.path == "." || p.path.starts_with("./"));
                }
                if p.relation == Relation::Direct {
                    prop_assert!(p.via.is_empty());
                }
            }
            // Only connects can deviate from the event outcome, and only from pending. The
            // resolver is the getsockopt(SO_ERROR); a completion (SO_ERROR 0) also cites the
            // readiness event it relied on (here a read of one byte on the descriptor).
            let ev = &doc.events[op.event_index];
            if op.outcome != ev.outcome {
                prop_assert_eq!(op.kind, OpKind::Connect);
                prop_assert_eq!(ev.outcome, Outcome::Pending);
                let expected = if op.outcome == Outcome::Completed { 2 } else { 1 };
                prop_assert_eq!(op.supporting.len(), expected, "{:?}", op);
            }
        }
        if max_fds >= 8 {
            prop_assert!(!rt.truncated);
        }
    }

    #[test]
    fn normalization_is_idempotent(parts in proptest::collection::vec(prop_oneof![Just("."), Just(".."), Just(""), Just("a"), Just("bc")], 0..12), absolute in any::<bool>()) {
        let joined = parts.join("/");
        let input = if absolute { format!("/{joined}") } else { joined };
        let once = runfoil_runtime::normalize_path(&input);
        prop_assert_eq!(runfoil_runtime::normalize_path(&once), once.clone());
        prop_assert_eq!(once.starts_with('/'), input.starts_with('/'));
        prop_assert!(!once.contains("//"));
    }
}
