//! The `runfoil-norm/1` profile on synthetic traces: what is dropped, kept and configurable,
//! and the limits it enforces.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use runfoil_compare::*;
use runfoil_core::Outcome;
use runfoil_core::limits::AnalysisLimits;

#[test]
fn pids_descriptors_timestamps_and_addresses_are_dropped() {
    let a = Synth::default().load();
    let b = Synth {
        pid: 31_000,
        fd: 977,
        t0: 1_800_000_000,
        ..Synth::default()
    }
    .load();
    assert_ne!(a.doc.capture.capture_id, b.doc.capture.capture_id);
    assert_eq!(
        canonical_bytes(&a.norm(&default_opts())),
        canonical_bytes(&b.norm(&default_opts()))
    );
    let d = diff(a.side(), b.side(), &default_opts(), &limits());
    assert!(!d.has_differences(), "{:#?}", d);
}

#[test]
fn temp_path_normalization_is_configurable() {
    let a = Synth::default().load();
    let b = Synth {
        temp_dir: "tmp.Xk4Lm9Zq2W".into(),
        ..Synth::default()
    }
    .load();
    // Default: random tokens under /tmp are replaced; the runs are equivalent.
    let n = a.norm(&default_opts());
    assert!(
        find(
            &n,
            BehaviorKind::File,
            OpClass::CreateNew,
            "/tmp/tmp.<tmp>/out.txt"
        )
        .is_some()
    );
    assert!(
        find(
            &n,
            BehaviorKind::File,
            OpClass::Write,
            "/tmp/tmp.<tmp>/out.txt"
        )
        .is_some()
    );
    assert_eq!(
        a.fp(&default_opts()).fingerprint,
        b.fp(&default_opts()).fingerprint
    );
    assert!(!diff(a.side(), b.side(), &default_opts(), &limits()).has_differences());

    // keep_temp_paths: the paths stay verbatim and the runs differ.
    let keep = opts(true, false);
    let nk = a.norm(&keep);
    assert!(
        find(
            &nk,
            BehaviorKind::File,
            OpClass::CreateNew,
            "/tmp/tmp.Qp7Zr2mW0b/out.txt"
        )
        .is_some()
    );
    assert_ne!(a.fp(&keep).fingerprint, b.fp(&keep).fingerprint);
    let d = diff(a.side(), b.side(), &keep, &limits());
    assert_eq!(d.summary.added, 2);
    assert_eq!(d.summary.removed, 2);
    assert_eq!(d.options, keep);
    // A meaningful, non-random temp name is kept even by default.
    let c = Synth {
        temp_dir: "reports".into(),
        ..Synth::default()
    }
    .load();
    assert!(
        find(
            &c.norm(&default_opts()),
            BehaviorKind::File,
            OpClass::CreateNew,
            "/tmp/reports/out.txt"
        )
        .is_some()
    );
}

#[test]
fn satisfied_loader_probes_are_folded_and_unsatisfied_ones_kept() {
    let a = Synth::default().load();
    let n = a.norm(&default_opts());
    assert_eq!(n.stats.probes_folded, 1);
    assert!(
        find(
            &n,
            BehaviorKind::Library,
            OpClass::Load,
            "/usr/lib/libsamp.so.1"
        )
        .is_some()
    );
    assert!(
        !n.behaviors
            .iter()
            .any(|b| b.key.op == OpClass::Probe && b.key.kind == BehaviorKind::Library)
    );

    let text = "\
600  1.000001 execve(\"/usr/bin/x\", [\"x\"], 0x1 /* 1 var */) = 0
600  1.000002 openat(AT_FDCWD, \"/opt/x/libmissing.so.3\", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
600  1.000003 exit_group(127) = ?
600  1.000004 +++ exited with 127 +++
";
    let m = load_text(text).norm(&default_opts());
    let probe = find(
        &m,
        BehaviorKind::Library,
        OpClass::Probe,
        "/opt/x/libmissing.so.3",
    )
    .unwrap();
    assert_eq!(probe.variants[0].outcome, Outcome::Failed);
    assert_eq!(probe.variants[0].errno.as_deref(), Some("ENOENT"));
    assert_eq!(m.stats.probes_folded, 0);
    assert!(find(&m, BehaviorKind::Process, OpClass::Exit, "127").is_some());
}

/// The loader searches for the soname `libfoo.so.1` and finds it at a symbolic link: the
/// `-y` annotation of the successful open names the file the link resolves to.
const SONAME_FALLBACK: &str = "\
610  1.000001 execve(\"/usr/bin/g\", [\"g\"], 0x1 /* 1 var */) = 0
610  1.000002 openat(AT_FDCWD, \"/usr/lib/g/glibc-hwcaps/x86-64-v3/libfoo.so.1\", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
610  1.000003 openat(AT_FDCWD, \"/usr/lib/g/libfoo.so.1\", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
610  1.000004 openat(AT_FDCWD, \"/usr/lib/x86_64-linux-gnu/libfoo.so.1\", O_RDONLY|O_CLOEXEC) = 3</usr/lib/x86_64-linux-gnu/libfoo.so.1.4.2>
610  1.000005 mmap(NULL, 90136, PROT_READ, MAP_PRIVATE|MAP_DENYWRITE, 3</usr/lib/x86_64-linux-gnu/libfoo.so.1.4.2>, 0) = 0x7f5d10e26000
610  1.000006 close(3</usr/lib/x86_64-linux-gnu/libfoo.so.1.4.2>) = 0
610  1.000007 openat(AT_FDCWD, \"/usr/lib/g/libbar.so.2\", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
610  1.000008 exit_group(0) = ?
610  1.000009 +++ exited with 0 +++
";

#[test]
fn probes_satisfied_through_a_symbolic_link_are_folded() {
    let n = load_text(SONAME_FALLBACK).norm(&default_opts());
    let probes: Vec<&str> = n
        .behaviors
        .iter()
        .filter(|b| b.key.kind == BehaviorKind::Library && b.key.op == OpClass::Probe)
        .map(|b| b.key.target.as_str())
        .collect();
    // Both probes for libfoo.so.1 are satisfied by the later load of that soname, whatever
    // file the link resolves to; the probe for libbar.so.2 never is.
    assert_eq!(probes, vec!["/usr/lib/g/libbar.so.2"], "{n:#?}");
    assert_eq!(n.stats.probes_folded, 2);
    assert!(
        n.behaviors
            .iter()
            .any(|b| b.key.kind == BehaviorKind::Library && b.key.op == OpClass::Load),
        "{n:#?}"
    );
}

const MISC: &str = "\
700  1.000001 execve(\"/usr/sbin/svc\", [\"svc\"], 0x1 /* 1 var */) = 0
700  1.000002 openat(AT_FDCWD, \"/proc/700/status\", O_RDONLY) = 3</proc/700/status>
700  1.000003 close(3</proc/700/status>) = 0
700  1.000004 socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) = 4<TCP:[1]>
700  1.000005 bind(4<TCP:[1]>, {sa_family=AF_INET, sin_port=htons(0), sin_addr=inet_addr(\"0.0.0.0\")}, 16) = 0
700  1.000006 bind(4<TCP:[1]>, {sa_family=AF_INET, sin_port=htons(8080), sin_addr=inet_addr(\"0.0.0.0\")}, 16) = 0
700  1.000007 listen(4<TCP:[1]>, 128) = 0
700  1.000008 rename(\"/var/lib/svc/a.tmp\", \"/var/lib/svc/a\") = 0
700  1.000009 symlink(\"/etc/svc/target\", \"/var/lib/svc/link\") = 0
700  1.000010 chmod(\"/var/lib/svc/a\", 0644) = 0
700  1.000011 unlink(\"/var/lib/svc/old\") = 0
700  1.000012 mkdir(\"/var/lib/svc/d\", 0755) = 0
700  1.000013 write(1</dev/pts/3>, \"\", 0) = 0
700  1.000014 write(1</dev/pts/3>, \"x\", 1) = -1 EIO (Input/output error)
700  1.000015 setuid(1000) = 0
700  1.000016 kill(9999, SIGTERM) = 0
700  1.000017 newfstatat(AT_FDCWD, \"/etc/svc/optional.conf\", 0x7ffd5e8a0f00, 0) = -1 ENOENT (No such file or directory)
700  1.000018 openat(AT_FDCWD, \"/var/lib/svc/state\", O_WRONLY|O_CLOEXEC) = -1 EACCES (Permission denied)
700  1.000019 +++ killed by SIGKILL +++
";

#[test]
fn operation_classes_and_targets() {
    let n = load_text(MISC).norm(&default_opts());
    let actor = "/usr/sbin/svc";
    let get = |kind, op, target: &str| {
        let b = find(&n, kind, op, target).unwrap_or_else(|| panic!("{op} {target}: {n:#?}"));
        assert_eq!(b.key.actor, actor);
        b
    };
    use BehaviorKind as B;
    use OpClass as C;
    get(B::File, C::OpenRead, "/proc/<pid>/status");
    // Ephemeral port 0 dropped from a local endpoint; an explicit port kept.
    get(B::Network, C::Bind, "inet:0.0.0.0");
    get(B::Network, C::Bind, "inet:0.0.0.0:8080");
    get(B::Network, C::Listen, "inet:0.0.0.0:8080");
    get(B::File, C::Rename, "/var/lib/svc/a.tmp -> /var/lib/svc/a");
    get(B::File, C::Link, "/etc/svc/target -> /var/lib/svc/link");
    get(B::File, C::Chmod, "/var/lib/svc/a mode=0644");
    get(B::File, C::Delete, "/var/lib/svc/old");
    get(B::File, C::Mkdir, "/var/lib/svc/d");
    // A zero-byte write is not a behavior; a failed write is kept with its errno.
    let w = get(B::File, C::Write, "/dev/pts/<pty>");
    assert_eq!(w.variants.len(), 1);
    assert_eq!(w.variants[0].outcome, Outcome::Failed);
    assert_eq!(w.variants[0].errno.as_deref(), Some("EIO"));
    get(B::Credential, C::SetCredentials, "setuid 1000");
    // The destination PID of kill is dropped; the signal is kept.
    get(B::Signal, C::SignalSent, "SIGTERM");
    get(B::File, C::Probe, "/etc/svc/optional.conf");
    let denied = get(B::File, C::OpenWriteCapable, "/var/lib/svc/state");
    assert_eq!(denied.variants[0].errno.as_deref(), Some("EACCES"));
    get(B::Process, C::Killed, "SIGKILL");
    assert!(n.stats.ops_ignored >= 1);
    assert_eq!(n.exits[0].statuses, vec!["killed SIGKILL"]);
    // No key contains the PID.
    assert!(n.behaviors.iter().all(|b| !b.key.target.contains("700")));
}

#[test]
fn unknown_descriptors_are_unresolved_not_guessed() {
    let text = "\
800  1.000001 execve(\"/usr/bin/y\", [\"y\"], 0x1 /* 1 var */) = 0
800  1.000002 write(7, \"abc\", 3) = 3
800  1.000003 connect(9, {sa_family=AF_UNSPEC}, 16) = 0
800  1.000004 exit_group(0) = ?
800  1.000005 +++ exited with 0 +++
";
    let n = load_text(text).norm(&default_opts());
    assert!(n.stats.ops_unresolved >= 1);
    assert!(!n.behaviors.iter().any(|b| b.key.op == OpClass::Write));
}

#[test]
fn behavior_limit_boundary() {
    let good = load_fixture(GOOD);
    let full = good.norm(&default_opts());
    let lines = full.line_count() as u64;
    assert!(lines > 2);
    let at = AnalysisLimits {
        max_behaviors: lines,
        ..AnalysisLimits::default()
    };
    let n = normalize(&good.doc, &good.rt, &default_opts(), &at);
    assert!(!n.truncated);
    assert!(!n.partial);
    assert_eq!(n.line_count() as u64, lines);
    assert_eq!(n.stats.ops_dropped, 0);

    let below = AnalysisLimits {
        max_behaviors: lines - 1,
        ..AnalysisLimits::default()
    };
    let t = normalize(&good.doc, &good.rt, &default_opts(), &below);
    assert!(t.truncated);
    assert!(t.partial);
    assert_eq!(t.line_count() as u64, lines - 1);
    assert!(t.stats.ops_dropped >= 1);
    assert!(t.notes.iter().any(|x| x.code == "behavior_limit"));
    let fp = fingerprint_normalized(&t);
    assert!(fp.partial);

    let zero = AnalysisLimits {
        max_behaviors: 0,
        ..AnalysisLimits::default()
    };
    let z = normalize(&good.doc, &good.rt, &default_opts(), &zero);
    assert!(z.behaviors.is_empty());
    assert!(z.truncated && z.partial);
}

#[test]
fn reference_bound_boundary() {
    let three = Synth {
        children: 3,
        ..Synth::default()
    }
    .load();
    let at = AnalysisLimits {
        max_refs_per_finding: 3,
        ..AnalysisLimits::default()
    };
    let n = normalize(&three.doc, &three.rt, &default_opts(), &at);
    let exec = find(&n, BehaviorKind::Exec, OpClass::Exec, "/usr/bin/gzip").unwrap();
    assert_eq!(exec.variants[0].count, 3);
    assert_eq!(exec.variants[0].events.len(), 3);
    assert_eq!(exec.variants[0].events_omitted, 0);

    let below = AnalysisLimits {
        max_refs_per_finding: 2,
        ..AnalysisLimits::default()
    };
    let n = normalize(&three.doc, &three.rt, &default_opts(), &below);
    let exec = find(&n, BehaviorKind::Exec, OpClass::Exec, "/usr/bin/gzip").unwrap();
    assert_eq!(exec.variants[0].count, 3);
    assert_eq!(exec.variants[0].events.len(), 2);
    assert_eq!(exec.variants[0].events_omitted, 1);
    // References are in event order.
    let seqs: Vec<u64> = exec.variants[0]
        .events
        .iter()
        .map(|e| runfoil_core::ids::parse_event_id(e).unwrap())
        .collect();
    assert!(seqs.windows(2).all(|w| w[0] < w[1]));
}

#[test]
fn partial_and_empty_inputs_are_flagged() {
    let partial = Synth {
        finish: false,
        ..Synth::default()
    }
    .load();
    let n = partial.norm(&default_opts());
    assert!(n.partial);
    assert!(n.notes.iter().any(|x| x.code == "capture_partial"));
    assert!(
        n.exits
            .iter()
            .any(|e| e.statuses.contains(&"not_observed".to_string()))
    );

    let empty = load_text("");
    let e = empty.norm(&default_opts());
    assert!(e.behaviors.is_empty());
    assert!(e.partial);
    assert!(e.notes.iter().any(|x| x.code == "no_behaviors"));

    let garbage = load_text("this is not strace output\n\u{1b}[31m\n");
    let g = garbage.norm(&default_opts());
    assert!(g.partial);
    assert!(g.notes.iter().any(|x| x.code == "parse_partial"));
}

#[test]
fn long_exec_chains_fall_back_to_the_final_role() {
    let mut text = String::new();
    for i in 0..40 {
        text.push_str(&format!(
            "900  1.{:06} execve(\"/usr/bin/step{i}\", [\"step\"], 0x1 /* 1 var */) = 0\n",
            i + 1
        ));
    }
    text.push_str("900  2.000000 exit_group(0) = ?\n900  2.000001 +++ exited with 0 +++\n");
    let l = load_text(&text);
    assert!(l.rt.truncated);
    let n = l.norm(&default_opts());
    assert!(n.partial);
    assert!(n.notes.iter().any(|x| x.code == "runtime_truncated"));
    let role = &n.exits[0].role;
    assert!(role.contains("..."));
    // Every exec of the elided chain uses the final role (the chain cannot be split).
    assert!(
        n.behaviors
            .iter()
            .filter(|b| b.key.kind == BehaviorKind::Exec)
            .all(|b| &b.key.actor == role)
    );
}

#[test]
fn control_characters_never_reach_text_output() {
    let text = "\
950  1.000001 execve(\"/usr/bin/z\", [\"z\"], 0x1 /* 1 var */) = 0
950  1.000002 openat(AT_FDCWD, \"/etc/\\33[31mevil\\tname\\nx\\\\y\", O_RDONLY) = -1 ENOENT (No such file or directory)
950  1.000003 exit_group(0) = ?
950  1.000004 +++ exited with 0 +++
";
    let a = load_text(text);
    let b = Synth::default().load();
    let n = a.norm(&default_opts());
    let canon = String::from_utf8(canonical_bytes(&n)).unwrap();
    // Escaped inside the canonical field: each line still has exactly six fields.
    assert!(canon.contains("/etc/\u{1b}[31mevil\\tname\\nx\\\\y"));
    for line in canon.lines() {
        assert_eq!(line.split('\t').count(), 6, "{line:?}");
    }
    let d = diff(b.side(), a.side(), &default_opts(), &limits());
    let rendered = render_diff_text(&d, 100);
    assert!(!rendered.contains('\u{1b}'));
    assert!(!rendered.contains('\t'));
    assert!(rendered.contains("\\u{1b}[31mevil"));
}

/// Operation kinds that the other tests do not reach: a write on a connected socket (a
/// send), accept, writable-and-executable memory, ptrace, truncate, chown, chdir and a
/// termination by signal.
const MORE_KINDS: &str = "\
301  1.000001 execve(\"/usr/bin/w\", [\"w\"], 0x1 /* 1 var */) = 0
301  1.000003 socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) = 3
301  1.000004 connect(3, {sa_family=AF_INET, sin_port=htons(9000), sin_addr=inet_addr(\"127.0.0.1\")}, 16) = 0
301  1.000005 write(3, \"x\", 1) = 1
301  1.000006 socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) = 4
301  1.000007 bind(4, {sa_family=AF_INET, sin_port=htons(8080), sin_addr=inet_addr(\"127.0.0.1\")}, 16) = 0
301  1.000008 listen(4, 5) = 0
301  1.000009 accept4(4, {sa_family=AF_INET, sin_port=htons(40000), sin_addr=inet_addr(\"127.0.0.1\")}, [16], SOCK_CLOEXEC) = 5
301  1.000010 mmap(NULL, 4096, PROT_READ|PROT_WRITE|PROT_EXEC, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) = 0x7f0000000000
301  1.000011 mprotect(0x7f0000000000, 4096, PROT_READ|PROT_WRITE|PROT_EXEC) = 0
301  1.000012 ptrace(PTRACE_TRACEME) = 0
301  1.000013 truncate(\"/var/lib/w/data\", 0) = 0
301  1.000014 chown(\"/var/lib/w/data\", 1000, 1000) = 0
301  1.000015 chdir(\"/var/lib/w\") = 0
301  1.000016 exit_group(0) = ?
301  1.000017 +++ killed by SIGKILL +++
";

#[test]
fn remaining_operation_kinds_map_to_their_classes() {
    let n = load_text(MORE_KINDS).norm(&default_opts());
    use BehaviorKind as B;
    use OpClass as C;
    for (kind, op, target) in [
        // The write goes to a descriptor connected to 127.0.0.1:9000: a send, not a file
        // write; the destination is the connected peer.
        (B::Network, C::Send, "inet:127.0.0.1:9000"),
        (B::Network, C::Connect, "inet:127.0.0.1:9000"),
        // An accepted connection is keyed by the listening endpoint, not the peer.
        (B::Network, C::Accept, "inet:127.0.0.1:8080"),
        (B::Memory, C::MapExecWritable, ANONYMOUS_TARGET),
        (B::Memory, C::ProtectExecWritable, ANONYMOUS_TARGET),
        (B::Process, C::Ptrace, "PTRACE_TRACEME"),
        (B::File, C::Truncate, "/var/lib/w/data"),
        (B::File, C::Chown, "/var/lib/w/data"),
        (B::File, C::Chdir, "/var/lib/w"),
        (B::Process, C::Killed, "SIGKILL"),
    ] {
        let b = find(&n, kind, op, target).unwrap_or_else(|| panic!("{op} {target}: {n:#?}"));
        assert_eq!(b.key.actor, "/usr/bin/w");
        assert_eq!(b.variants.len(), 1);
        assert_eq!(b.variants[0].outcome, Outcome::Completed);
        assert_eq!(b.variants[0].count, 1);
    }
    // The socket write is not also a file write, and the peer port of the accepted
    // connection never becomes a key.
    assert!(!n.behaviors.iter().any(|b| b.key.op == OpClass::Write));
    assert!(n.behaviors.iter().all(|b| !b.key.target.contains("40000")));
    assert_eq!(n.exits[0].statuses, vec!["killed SIGKILL"]);
}

#[test]
fn one_path_that_fails_and_succeeds_is_one_key_with_two_variants() {
    let text = "\
302  1.000001 execve(\"/usr/bin/v\", [\"v\"], 0x1 /* 1 var */) = 0
302  1.000002 openat(AT_FDCWD, \"/etc/v.conf\", O_RDONLY) = -1 ENOENT (No such file or directory)
302  1.000003 openat(AT_FDCWD, \"/etc/v.conf\", O_RDONLY) = 3</etc/v.conf>
302  1.000004 close(3</etc/v.conf>) = 0
302  1.000005 openat(AT_FDCWD, \"/etc/v.conf\", O_RDONLY) = -1 ENOENT (No such file or directory)
302  1.000006 exit_group(0) = ?
302  1.000007 +++ exited with 0 +++
";
    let l = load_text(text);
    for o in [opts(false, false), opts(false, true)] {
        let n = l.norm(&o);
        let b = find(&n, BehaviorKind::File, OpClass::OpenRead, "/etc/v.conf").unwrap();
        // Variants are sorted by (outcome, errno): completed before failed.
        let got: Vec<(Outcome, Option<&str>, u64, Vec<&str>)> = b
            .variants
            .iter()
            .map(|v| {
                (
                    v.outcome,
                    v.errno.as_deref(),
                    v.count,
                    v.events.iter().map(String::as_str).collect(),
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![
                (Outcome::Completed, None, 1, vec!["e3"]),
                (Outcome::Failed, Some("ENOENT"), 2, vec!["e2", "e5"]),
            ]
        );
        // Two canonical lines for the one key: exec, two open variants, exit.
        assert_eq!(n.line_count(), 4);
        assert_eq!(fingerprint_normalized(&n).behavior_count, 4);
        let canon = String::from_utf8(canonical_bytes(&n)).unwrap();
        let count_field = if o.count_multiplicity { "\t2" } else { "" };
        assert!(canon.contains(&format!(
            "file\t/usr/bin/v\topen_read\t/etc/v.conf\tfailed\tENOENT{count_field}\n"
        )));
        assert!(canon.contains("file\t/usr/bin/v\topen_read\t/etc/v.conf\tcompleted\t"));
    }
}

/// A root that executes 32 programs whose paths add up to exactly the 4096-byte chain bound,
/// then spawns `children` processes that each open one file and exit.
fn long_chain_fanout(children: u32) -> String {
    let mut text = String::new();
    let mut t = 0u64;
    let mut ts = || {
        t += 1;
        format!("1.{t:06}")
    };
    for k in 0..32 {
        // 4 + 119 + 5 = 128 bytes per entry, 32 entries = 4096 bytes.
        let prog = format!("/d{k:02}{}/prog", "x".repeat(119));
        text.push_str(&format!(
            "100  {} execve(\"{prog}\", [\"x\"], 0x1 /* 0 vars */) = 0\n",
            ts()
        ));
    }
    for i in 0..children {
        let c = 1000 + i;
        text.push_str(&format!(
            "100  {} clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f) = {c}\n",
            ts()
        ));
        text.push_str(&format!(
            "{c}  {} openat(AT_FDCWD, \"/srv/data\", O_RDONLY) = -1 ENOENT (No such file or directory)\n",
            ts()
        ));
        text.push_str(&format!("{c}  {} exit_group(0) = ?\n", ts()));
        text.push_str(&format!("{c}  {} +++ exited with 0 +++\n", ts()));
    }
    text.push_str(&format!("100  {} exit_group(0) = ?\n", ts()));
    text.push_str(&format!("100  {} +++ exited with 0 +++\n", ts()));
    text
}

#[test]
fn children_sharing_a_long_chain_share_one_role() {
    let l = load_text(&long_chain_fanout(500));
    assert!(
        !l.rt.truncated,
        "the chain must fit the runtime bound exactly"
    );
    let n = l.norm(&default_opts());
    let full: Vec<String> = (0..32)
        .map(|k| format!("/d{k:02}{}/prog", "x".repeat(119)))
        .collect();
    let role = full.join(">");
    // Every child acts with the inherited chain; 500 children are one behavior.
    let open = find(&n, BehaviorKind::File, OpClass::OpenRead, "/srv/data").unwrap();
    assert_eq!(open.key.actor, role);
    assert_eq!(open.variants[0].count, 500);
    let spawn = find(&n, BehaviorKind::Process, OpClass::Spawn, &role).unwrap();
    assert_eq!(spawn.key.actor, role);
    assert_eq!(spawn.variants[0].count, 500);
    // Each exec is attributed to the chain before it: the k-th exec's actor is the first
    // k entries.
    for (k, prog) in full.iter().enumerate() {
        let exec = find(&n, BehaviorKind::Exec, OpClass::Exec, prog).unwrap();
        assert_eq!(exec.key.actor, full[..k].join(">"), "exec {k}");
    }
    assert_eq!(n.exits.len(), 1);
    assert_eq!(n.exits[0].role, role);
    assert_eq!(n.stats.targets_truncated, 0);
    // The same capture with fewer children normalizes to the same keys.
    let few = load_text(&long_chain_fanout(3)).norm(&default_opts());
    let keys = |n: &Normalized| {
        n.behaviors
            .iter()
            .map(|b| b.key.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(keys(&few), keys(&n));
}

/// PID 200 is reused while its first instance has no exit record: the exec of `/tmp/b` and the
/// open of `/etc/shadow` are printed between the second clone's entry and its return, so the
/// importer marks them `ambiguous_pid_reuse` (either instance may have made them).
const PID_REUSE_AMBIGUOUS: &str = "\
100 execve(\"/bin/sup\", [\"sup\"], 0x7ffd /* 1 vars */) = 0
100 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f) = 200
200 execve(\"/bin/a\", [\"a\"], 0x7ffd /* 1 vars */) = 0
100 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f <unfinished ...>
200 execve(\"/tmp/b\", [\"b\"], 0x7ffd /* 1 vars */) = 0
200 openat(AT_FDCWD, \"/etc/shadow\", O_RDONLY) = 3
100 <... clone resumed>) = 200
200 exit_group(0) = ?
200 +++ exited with 0 +++
100 exit_group(0) = ?
100 +++ exited with 0 +++
";

/// RC-11: records marked `ambiguous_pid_reuse` are attributed to neither process instance,
/// as the analysis does: their actor is `?`, the ambiguous exec is not part of the older
/// instance's role (so neither its spawn target nor its exit names `/tmp/b`), and the next
/// instance of the PID, which may have made them, has an unknown inherited image.
#[test]
fn ambiguous_pid_reuse_records_are_attributed_to_no_instance() {
    let l = load_text(PID_REUSE_AMBIGUOUS);
    let ambiguous: Vec<&str> = l
        .doc
        .events
        .iter()
        .filter(|e| e.notes.iter().any(|n| n == "ambiguous_pid_reuse"))
        .map(|e| e.name.as_str())
        .collect();
    assert_eq!(ambiguous, vec!["execve", "openat"], "importer premise");
    let n = l.norm(&default_opts());
    let exec = find(&n, BehaviorKind::Exec, OpClass::Exec, "/tmp/b").unwrap();
    assert_eq!(exec.key.actor, UNKNOWN);
    let shadow = find(&n, BehaviorKind::File, OpClass::OpenRead, "/etc/shadow").unwrap();
    assert_eq!(shadow.key.actor, UNKNOWN);
    // The older instance keeps the role it established: its spawn target and exit role do
    // not include the ambiguous exec.
    let spawned: Vec<&str> = n
        .behaviors
        .iter()
        .filter(|b| b.key.op == OpClass::Spawn)
        .map(|b| b.key.target.as_str())
        .collect();
    assert_eq!(spawned, vec!["/bin/sup>/bin/a", UNKNOWN]);
    for b in &n.behaviors {
        assert!(
            !b.key.actor.contains("/tmp/b"),
            "attributed to an instance: {:?}",
            b.key
        );
        if b.key.op == OpClass::Spawn {
            assert!(!b.key.target.contains("/tmp/b"), "{:?}", b.key);
        }
    }
    let roles: Vec<&str> = n.exits.iter().map(|e| e.role.as_str()).collect();
    assert!(roles.iter().all(|r| !r.contains("/tmp/b")), "{roles:?}");
    // The run without the second clone attributes the same exec of /bin/a in the same way.
    let base = load_text(
        &PID_REUSE_AMBIGUOUS
            .lines()
            .filter(|l| !l.contains("clone") || l.contains("= 200") && !l.contains("resumed"))
            .filter(|l| !l.contains("/tmp/b") && !l.contains("shadow"))
            .map(|l| format!("{l}\n"))
            .collect::<String>(),
    )
    .norm(&default_opts());
    let a = find(&base, BehaviorKind::Exec, OpClass::Exec, "/bin/a").unwrap();
    assert_eq!(
        find(&n, BehaviorKind::Exec, OpClass::Exec, "/bin/a")
            .unwrap()
            .key,
        a.key
    );
}
