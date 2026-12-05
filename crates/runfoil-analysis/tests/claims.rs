//! Claims that must match what the trace establishes: connections an `EISCONN` connect does
//! not show, signal senders (kills before a child's first record, process-group kills,
//! already handled earlier kills), kernel-sent signals that are not faults, competing
//! evidence for a root cause (a failed child, an exec that replaced the program, a `..` in
//! the failing path), address fallbacks matched by port only, RF-D007's notion of work, next
//! steps for records that are ambiguous after PID reuse, `pidfd_send_signal` targets,
//! RF-B002 for reflink clones and opens under `chroot`, and RF-B003 for reflink clones into
//! and `O_TRUNC` opens of configuration files.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use common::*;
use runfoil_analysis::Diagnosis;
use runfoil_analysis::graph::EdgeKind;
use runfoil_core::{Confidence, Severity};

fn diagnose_text(text: &str) -> Diagnosis {
    let doc = import(text.as_bytes());
    analyze(&doc).1
}

/// Import with or without `--redact-home`.
fn import_with(bytes: &[u8], home_paths: bool) -> runfoil_core::EvidenceDocument {
    let opts = runfoil_strace::ImportOptions {
        redaction: runfoil_core::redact::RedactionPolicy {
            home_paths,
            ..runfoil_core::redact::RedactionPolicy::default()
        },
        ..runfoil_strace::ImportOptions::default()
    };
    runfoil_strace::import_bytes(bytes, &opts)
}

fn all_text(d: &Diagnosis) -> String {
    serde_json::to_string(&d.to_json()).unwrap()
}

// ----- EISCONN --------------------------------------------------------------------------------

/// fd 6 is connected to 127.0.0.1:9000; a connect on it naming 10.0.0.7:5432 returns EISCONN.
/// That shows only that fd 6 is connected, never that 10.0.0.7:5432 answered.
const EISCONN_OTHER_SOCKET: &str = "\
700 execve(\"/usr/bin/client\", [\"client\"], 0x7ffd /* 1 vars */) = 0
700 socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) = 5
700 connect(5, {sa_family=AF_INET, sin_port=htons(5432), sin_addr=inet_addr(\"10.0.0.7\")}, 16) = -1 ECONNREFUSED (Connection refused)
700 close(5) = 0
700 socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) = 6
700 connect(6, {sa_family=AF_INET, sin_port=htons(9000), sin_addr=inet_addr(\"127.0.0.1\")}, 16) = 0
700 connect(6, {sa_family=AF_INET, sin_port=htons(5432), sin_addr=inet_addr(\"ADDR\")}, 16) = -1 EISCONN (Transport endpoint is already connected)
700 write(2, \"client: db unreachable\\n\", 23) = 23
700 exit_group(1) = ?
700 +++ exited with 1 +++
";

#[test]
fn an_eisconn_connect_is_no_connection_to_the_address_it_names() {
    // Same address: no negative control. Another address on the port: no fallback.
    for addr in ["10.0.0.7", "10.0.0.8"] {
        let d = diagnose_text(&EISCONN_OTHER_SOCKET.replace("ADDR", addr));
        let f = one(&d, "RF-D005");
        assert_eq!(f.target, "inet:10.0.0.7:5432", "{addr}");
        assert_eq!(f.errno.as_deref(), Some("ECONNREFUSED"));
        assert!(
            !f.statement.contains("fell back"),
            "{addr}: {}",
            f.statement
        );
        assert!(
            !f.statement.contains("A later connection"),
            "{addr}: {}",
            f.statement
        );
        let rc = f
            .root_cause
            .as_ref()
            .expect("the refused connect is the root cause");
        assert_eq!(rc.confidence, Confidence::Correlated, "{addr}");
    }
}

#[test]
fn eisconn_still_completes_the_pending_connect_on_its_descriptor() {
    let text = "\
700 execve(\"/usr/bin/client\", [\"client\"], 0x7ffd /* 1 vars */) = 0
700 socket(AF_INET, SOCK_STREAM|SOCK_NONBLOCK, IPPROTO_TCP) = 5
700 connect(5, {sa_family=AF_INET, sin_port=htons(5432), sin_addr=inet_addr(\"10.0.0.7\")}, 16) = -1 ECONNREFUSED (Connection refused)
700 close(5) = 0
700 socket(AF_INET, SOCK_STREAM|SOCK_NONBLOCK, IPPROTO_TCP) = 6
700 connect(6, {sa_family=AF_INET, sin_port=htons(5432), sin_addr=inet_addr(\"10.0.0.7\")}, 16) = -1 EINPROGRESS (Operation now in progress)
700 connect(6, {sa_family=AF_INET, sin_port=htons(5432), sin_addr=inet_addr(\"10.0.0.7\")}, 16) = -1 EISCONN (Transport endpoint is already connected)
700 exit_group(0) = ?
700 +++ exited with 0 +++
";
    let d = diagnose_text(text);
    // The retry on fd 6 was established (the runtime resolves the pending connect), so the
    // earlier refusal is dismissed by the negative control, and EISCONN is no failure.
    assert!(of(&d, "RF-D005").is_empty(), "{:#?}", d.findings);
}

// ----- signal senders ---------------------------------------------------------------------

#[test]
fn a_kill_right_after_the_clone_return_names_the_parent() {
    let text = "\
950 execve(\"/usr/bin/supervisor\", [\"supervisor\"], 0x7ffd /* 1 vars */) = 0
950 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f) = 951
950 kill(951, SIGKILL) = 0
951 +++ killed by SIGKILL +++
950 exit_group(0) = ?
950 +++ exited with 0 +++
";
    let (_, d, g) = analyze(&import(text.as_bytes()));
    // The graph resolves the target like the diagnosis: the child is alive from the clone
    // that returned its PID.
    assert!(
        g.edges
            .iter()
            .any(|e| e.from == "proc:p1" && e.to == "proc:p2" && e.kind == EdgeKind::Signaled),
        "{:#?}",
        g.edges
    );
    assert!(of(&d, "RF-D007").is_empty(), "{:#?}", d.findings);
    let f = one(&d, "RF-D006");
    assert!(
        f.statement
            .contains("p1 (pid 950, /usr/bin/supervisor) sent the signal with kill (e3)"),
        "{}",
        f.statement
    );
    assert_eq!(f.confidence, Confidence::Derived);
}

/// The supervisor's pidfd 3 for 951 is closed; fd 3 is then the `CLONE_PIDFD` descriptor of
/// 952, and `pidfd_send_signal(3, SIGKILL)` kills 952, not 951.
const PIDFD_REUSED: &str = "\
950 execve(\"/usr/bin/supervisor\", [\"supervisor\"], 0x7ffd /* 1 vars */) = 0
950 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f) = 951
951 execve(\"/usr/bin/worker\", [\"worker\"], 0x7ffd /* 1 vars */) = 0
950 pidfd_open(951, 0) = 3
950 close(3) = 0
950 clone(child_stack=NULL, flags=CLONE_PIDFD|SIGCHLD, parent_tid=[3]) = 952
952 execve(\"/usr/bin/helper\", [\"helper\"], 0x7ffd /* 1 vars */) = 0
950 pidfd_send_signal(3, SIGKILL, NULL, 0) = 0
951 openat(AT_FDCWD, \"/etc/worker/worker.conf\", O_RDONLY) = -1 ENOENT (No such file or directory)
951 write(2, \"worker: no config\\n\", 18) = 18
952 +++ killed by SIGKILL +++
951 nanosleep({tv_sec=1, tv_nsec=0}, NULL) = 0
951 +++ killed by SIGKILL +++
950 exit_group(0) = ?
950 +++ exited with 0 +++
";

#[test]
fn a_pidfd_signal_names_the_process_behind_the_descriptor_at_that_event() {
    let (_, d, g) = analyze(&import(PIDFD_REUSED.as_bytes()));
    let senders: Vec<&str> = of(&d, "RF-D006")
        .iter()
        .filter(|f| {
            f.statement
                .contains("sent the signal with pidfd_send_signal (e8)")
        })
        .map(|f| f.statement.as_str())
        .collect();
    // Only 952 (p3) was signalled through the descriptor.
    assert_eq!(senders.len(), 1, "{:#?}", d.findings);
    assert!(senders[0].starts_with("p3 (pid 952"), "{}", senders[0]);
    // 951's missing configuration is not explained away by a signal it never received.
    let missing = one(&d, "RF-D002");
    assert!(
        !all_text(&d).contains("p2 later was killed by SIGKILL (e13); p1"),
        "{missing:#?}"
    );
    // The graph draws the edge to the instance behind the descriptor, never to a PID equal
    // to the descriptor number.
    assert!(
        g.edges
            .iter()
            .any(|e| e.from == "proc:p1" && e.to == "proc:p3" && e.kind == EdgeKind::Signaled),
        "{:#?}",
        g.edges
    );
    assert!(
        !g.edges.iter().any(|e| e.to == "proc:pid:3"),
        "{:#?}",
        g.edges
    );
}

const GROUP_KILL: &str = "\
950 execve(\"/usr/bin/supervisor\", [\"supervisor\"], 0x7ffd /* 1 vars */) = 0
950 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f) = 951
951 SETGROUP = 0
951 execve(\"/usr/bin/worker\", [\"worker\"], 0x7ffd /* 1 vars */) = 0
951 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f) = 952
952 execve(\"/usr/bin/helper\", [\"helper\"], 0x7ffd /* 1 vars */) = 0
950 kill(-951, SIGKILL) = 0
952 +++ killed by SIGKILL +++
951 +++ killed by SIGKILL +++
950 exit_group(0) = ?
950 +++ exited with 0 +++
";

#[test]
fn a_group_kill_names_the_sender_for_every_member_of_the_group() {
    for set in [
        "setpgid(0, 0)",
        "setpgid(951, 951)",
        "setsid()",
        "setpgrp()",
    ] {
        let d = diagnose_text(&GROUP_KILL.replace("SETGROUP", set));
        assert!(of(&d, "RF-D007").is_empty(), "{set}: {:#?}", d.findings);
        let fs = of(&d, "RF-D006");
        // The group leader and the grandchild that inherited its group.
        assert_eq!(fs.len(), 2, "{set}: {fs:#?}");
        for f in fs {
            assert!(
                f.statement
                    .contains("sent the signal to process group 951 with kill (e7)"),
                "{set}: {}",
                f.statement
            );
            assert!(
                f.statement.contains("was in that process group then"),
                "{}",
                f.statement
            );
        }
    }
}

#[test]
fn a_group_kill_is_not_attributed_to_an_instance_whose_group_is_not_established() {
    // The child never set its group, so whether it is in group 951 is unknown.
    let d = diagnose_text(&GROUP_KILL.replace("SETGROUP", "getpid()"));
    for f in of(&d, "RF-D006") {
        assert!(!f.statement.contains("sent the signal"), "{}", f.statement);
    }
}

#[test]
fn a_kill_of_the_own_group_reaches_children_that_inherited_it() {
    let text = "\
950 execve(\"/usr/bin/supervisor\", [\"supervisor\"], 0x7ffd /* 1 vars */) = 0
950 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f) = 951
951 execve(\"/usr/bin/worker\", [\"worker\"], 0x7ffd /* 1 vars */) = 0
950 kill(0, SIGKILL) = 0
951 +++ killed by SIGKILL +++
950 +++ killed by SIGKILL +++
";
    let d = diagnose_text(text);
    assert!(of(&d, "RF-D007").is_empty(), "{:#?}", d.findings);
    let fs = of(&d, "RF-D006");
    let child = fs.iter().find(|f| f.target == "p2").unwrap();
    assert!(
        child
            .statement
            .contains("sent the signal to its own process group with kill (e4)"),
        "{}",
        child.statement
    );
    // The sender killed itself with the same call: no sender, and not unattributed.
    let parent = fs.iter().find(|f| f.target == "p1").unwrap();
    assert!(
        !parent.statement.contains("sent the signal"),
        "{}",
        parent.statement
    );
}

const HANDLED_THEN_KILLED: &str = "\
950 execve(\"/usr/bin/supervisor\", [\"supervisor\"], 0x7ffd /* 1 vars */) = 0
950 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f) = 951
951 execve(\"/usr/bin/worker\", [\"worker\"], 0x7ffd /* 1 vars */) = 0
950 kill(951, SIGTERM) = 0
951 --- SIGTERM {si_signo=SIGTERM, si_code=SI_USER, si_pid=950, si_uid=0} ---
951 rt_sigreturn({mask=[]}) = 0
951 openat(AT_FDCWD, \"/etc/worker/worker.conf\", O_RDONLY) = -1 ENOENT (No such file or directory)
951 write(2, \"worker: no config\\n\", 18) = 18
SECOND
951 --- SIGTERM {si_signo=SIGTERM, si_code=SI_USER, si_pid=FATAL, si_uid=0} ---
951 +++ killed by SIGTERM +++
950 exit_group(0) = ?
950 +++ exited with 0 +++
";

#[test]
fn an_earlier_handled_kill_is_not_the_sender_of_a_later_fatal_signal() {
    // The fatal delivery names pid 4242: the handled kill at e4 is not its sender.
    let d = diagnose_text(
        &HANDLED_THEN_KILLED
            .replace("SECOND\n", "")
            .replace("FATAL", "4242"),
    );
    let f = one(&d, "RF-D006");
    assert!(
        f.statement
            .contains("the signal delivery record (e9) names pid 4242 as the sender"),
        "{}",
        f.statement
    );
    assert!(!f.statement.contains("with kill"), "{}", f.statement);
    let missing = one(&d, "RF-D002");
    assert!(
        missing
            .missing_context
            .iter()
            .any(|m| m.contains("pid 4242")),
        "{:#?}",
        missing.missing_context
    );
    // Even without siginfo naming another PID, a kill consumed by an earlier delivery does
    // not count.
    let d = diagnose_text(
        &HANDLED_THEN_KILLED
            .replace("SECOND\n", "")
            .replace(", si_code=SI_USER, si_pid=FATAL, si_uid=0", ""),
    );
    assert!(!all_text(&d).contains("with kill"), "{:#?}", d.findings);
    let rc = one(&d, "RF-D002").root_cause.as_ref().unwrap();
    assert_eq!(rc.confidence, Confidence::Hypothesis);
    assert!(
        rc.statement
            .contains("the trace does not show who sent the signal"),
        "{}",
        rc.statement
    );
    // A second kill by the parent after the handled delivery is the sender.
    let d = diagnose_text(
        &HANDLED_THEN_KILLED
            .replace("SECOND", "950 kill(951, SIGTERM) = 0")
            .replace("FATAL", "950"),
    );
    let f = one(&d, "RF-D006");
    assert!(
        f.statement.contains("sent the signal with kill (e9)"),
        "{}",
        f.statement
    );
}

// ----- kernel-sent signals ----------------------------------------------------------------

const KERNEL_SENT: &str = "\
800 execve(\"/usr/bin/job\", [\"job\"], 0x7ffd /* 1 vars */) = 0
800 alarm(5) = 0
800 openat(AT_FDCWD, \"/etc/job/job.conf\", O_RDONLY) = -1 ENOENT (No such file or directory)
800 write(2, \"job: no config\\n\", 15) = 15
800 pause() = ? ERESTARTNOHAND (To be restarted if no handler)
800 --- XSIG {si_signo=XSIG, si_code=SI_KERNEL} ---
800 +++ killed by XSIG +++
";

#[test]
fn si_kernel_is_worded_by_signal_and_never_called_a_fault_without_a_fault_signal() {
    for (sig, why) in [
        ("SIGINT", "interrupt key of a terminal"),
        ("SIGQUIT", "quit key of a terminal"),
        ("SIGHUP", "hangs up"),
        ("SIGALRM", "timer the process set expires"),
        ("SIGTERM", "kernel event"),
    ] {
        let d = diagnose_text(&KERNEL_SENT.replace("XSIG", sig));
        let text = all_text(&d);
        for claim in ["for a fault", "a fault in the program", "memory access"] {
            assert!(!text.contains(claim), "{sig}: {claim}: {text}");
        }
        let f = one(&d, "RF-D002");
        let rc = f.root_cause.as_ref().unwrap();
        assert_eq!(rc.confidence, Confidence::Hypothesis, "{sig}");
        assert!(
            rc.statement
                .contains("which the kernel sent (si_code SI_KERNEL)")
        );
        assert!(rc.statement.contains(why), "{sig}: {}", rc.statement);
        assert!(
            f.alternatives.iter().any(|a| a.contains(why)),
            "{sig}: {:#?}",
            f.alternatives
        );
    }
    // Without the failure, RF-D006 states it at confidence verified.
    let text = KERNEL_SENT
        .replace("XSIG", "SIGINT")
        .lines()
        .filter(|l| !l.contains("openat") && !l.contains("write("))
        .collect::<Vec<_>>()
        .join("\n");
    let d = diagnose_text(&text);
    let f = one(&d, "RF-D006");
    assert!(
        f.statement
            .contains("the kernel sent the signal as it does for the interrupt key"),
        "{}",
        f.statement
    );
    assert!(f.statement.contains("it is not a fault"), "{}", f.statement);
    assert!(!f.statement.contains("memory"), "{}", f.statement);
}

#[test]
fn a_fault_signal_with_si_kernel_is_still_a_fault_named_by_its_kind() {
    for (sig, kind) in [
        ("SIGSEGV", "invalid memory access"),
        ("SIGILL", "illegal instruction"),
    ] {
        let d = diagnose_text(&KERNEL_SENT.replace("XSIG", sig));
        let f = one(&d, "RF-D002");
        let rc = f.root_cause.as_ref().unwrap();
        assert!(rc.statement.contains("for a fault"), "{}", rc.statement);
        assert!(rc.statement.contains(kind), "{sig}: {}", rc.statement);
        assert!(
            f.alternatives
                .iter()
                .any(|a| a.contains(kind) && a.contains("si_code SI_KERNEL")),
            "{sig}: {:#?}",
            f.alternatives
        );
        if sig == "SIGILL" {
            assert!(!all_text(&d).contains("memory access"));
        }
    }
}

// ----- competing evidence for a root cause ------------------------------------------------

#[test]
fn a_child_that_failed_before_the_parent_competes_with_the_parents_failure() {
    let text = "\
950 execve(\"/usr/bin/runner\", [\"runner\"], 0x7ffd /* 1 vars */) = 0
950 openat(AT_FDCWD, \"/etc/runner/local.conf\", O_RDONLY) = -1 ENOENT (No such file or directory)
950 openat(AT_FDCWD, \"/etc/runner/runner.conf\", O_RDONLY) = 3
950 close(3) = 0
950 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f) = 951
951 execve(\"/usr/bin/worker\", [\"worker\"], 0x7ffd /* 1 vars */) = 0
951 openat(AT_FDCWD, \"/etc/worker/worker.conf\", O_RDONLY) = -1 ENOENT (No such file or directory)
951 write(2, \"worker: no config\\n\", 18) = 18
951 exit_group(1) = ?
951 +++ exited with 1 +++
950 wait4(951, [{WIFEXITED(s) && WEXITSTATUS(s) == 1}], 0, NULL) = 951
950 write(2, \"runner: worker failed\\n\", 22) = 22
950 exit_group(1) = ?
950 +++ exited with 1 +++
";
    let d = diagnose_text(text);
    let fs = of(&d, "RF-D002");
    let parent = fs
        .iter()
        .find(|f| f.target == "/etc/runner/local.conf")
        .unwrap();
    let rc = parent.root_cause.as_ref().unwrap();
    assert_eq!(rc.confidence, Confidence::Hypothesis, "{}", rc.statement);
    assert!(
        rc.statement
            .contains("1 child process(es) terminated abnormally"),
        "{}",
        rc.statement
    );
    assert!(
        parent.alternatives.iter().any(|a| a.starts_with(
            "Child p2 (pid 951, /usr/bin/worker) exited with status 1 (e10), and p1 was notified of it (wait4, e11)"
        )),
        "{:#?}",
        parent.alternatives
    );
    for e in ["e10", "e11"] {
        assert!(parent.supporting_events.iter().any(|s| s == e), "{e}");
    }
    // The child's own failure keeps its correlated root cause.
    let child = fs
        .iter()
        .find(|f| f.target == "/etc/worker/worker.conf")
        .unwrap();
    assert_eq!(
        child.root_cause.as_ref().unwrap().confidence,
        Confidence::Correlated
    );
}

#[test]
fn a_failure_before_an_exec_is_no_correlated_cause_of_the_new_programs_exit() {
    let text = "\
1000 execve(\"/bin/sh\", [\"sh\", \"/usr/bin/app-wrapper\"], 0x7ffd /* 1 vars */) = 0
1000 openat(AT_FDCWD, \"/etc/app/env.conf\", O_RDONLY) = -1 ENOENT (No such file or directory)
1000 execve(\"/usr/bin/app\", [\"app\"], 0x7ffd /* 1 vars */) = 0
1000 openat(AT_FDCWD, \"/srv/app/data.db\", O_RDONLY) = 3
1000 read(3, \"xx\", 4096) = 2
1000 write(2, \"app: invalid data\\n\", 18) = 18
1000 exit_group(1) = ?
1000 +++ exited with 1 +++
";
    let d = diagnose_text(text);
    let f = one(&d, "RF-D002");
    let rc = f.root_cause.as_ref().unwrap();
    assert_eq!(rc.confidence, Confidence::Hypothesis);
    assert!(
        rc.statement
            .contains("the process replaced its program after the failure (execve of /usr/bin/app succeeded (e3))"),
        "{}",
        rc.statement
    );
    // The stderr write of the new image is no evidence about the old one.
    assert!(
        rc.statement
            .contains("no write to standard error followed the failure before that exec"),
        "{}",
        rc.statement
    );
    assert!(
        f.symptoms
            .iter()
            .all(|s| !s.statement.contains("standard error"))
    );
    assert!(
        f.alternatives
            .iter()
            .any(|a| a.contains("The program that replaced the failing one")),
        "{:#?}",
        f.alternatives
    );
}

#[test]
fn a_path_whose_dotdot_was_resolved_lexically_is_named_as_recorded_and_capped() {
    let text = "\
1400 execve(\"/usr/bin/reader\", [\"reader\"], 0x7ffd /* 1 vars */) = 0
1400 openat(AT_FDCWD, \"/etc/app/../app.conf\", O_RDONLY) = -1 ENOENT (No such file or directory)
1400 write(2, \"x\\n\", 2) = 2
1400 exit_group(1) = ?
1400 +++ exited with 1 +++
";
    let d = diagnose_text(text);
    let f = one(&d, "RF-D002");
    assert_eq!(
        f.title,
        "Missing configuration file: /etc/app.conf (recorded as /etc/app/../app.conf)"
    );
    let rc = f.root_cause.as_ref().unwrap();
    assert_eq!(rc.confidence, Confidence::Hypothesis);
    assert!(
        rc.statement.starts_with(
            "The missing file /etc/app.conf (recorded as /etc/app/../app.conf) is a possible cause"
        ),
        "{}",
        rc.statement
    );
    assert!(
        f.next_steps
            .iter()
            .any(|s| s.contains("component of the recorded path /etc/app/../app.conf")),
        "{:#?}",
        f.next_steps
    );
}

// ----- address fallback -------------------------------------------------------------------

const SAME_PORT: &str = "\
862 execve(\"/usr/bin/licd\", [\"licd\"], 0x7ffd /* 1 vars */) = 0
862 socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) = 3
862 connect(3, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr(\"192.0.2.10\")}, 16) = -1 ECONNREFUSED (Connection refused)
862 close(3) = 0
862 socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) = 3
862 connect(3, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr(\"OTHER\")}, 16) = 0
862 sendto(3, \"report\", 6, MSG_NOSIGNAL, NULL, 0) = 6
862 close(3) = 0
862 write(2, \"license server unreachable\\n\", 27) = 27
862 exit_group(EXIT) = ?
862 +++ exited with EXIT +++
";

#[test]
fn another_host_on_the_same_port_is_only_a_possible_fallback() {
    let d = diagnose_text(
        &SAME_PORT
            .replace("OTHER", "198.51.100.20")
            .replace("EXIT", "1"),
    );
    let f = one(&d, "RF-D005");
    assert!(!f.statement.contains("fell back"), "{}", f.statement);
    assert!(
        f.statement
            .contains("This may be a fallback to another address of the same service"),
        "{}",
        f.statement
    );
    assert_eq!(f.confidence, Confidence::Verified);
    // A weak candidate: the abnormal exit still has a (hypothetical) root cause.
    let rc = f.root_cause.as_ref().unwrap();
    assert_eq!(rc.confidence, Confidence::Hypothesis);
    assert!(
        rc.statement.contains("which may be a fallback"),
        "{}",
        rc.statement
    );
    assert!(of(&d, "RF-D006").is_empty());
    // With a normal exit it stays an info observation.
    let d = diagnose_text(
        &SAME_PORT
            .replace("OTHER", "198.51.100.20")
            .replace("EXIT", "0"),
    );
    let f = one(&d, "RF-D005");
    assert_eq!(f.severity, Severity::Info);
    assert!(f.root_cause.is_none());
}

#[test]
fn the_same_host_in_ipv4_mapped_form_is_an_established_fallback() {
    let text = SAME_PORT
        .replace(
            "862 socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) = 3\n862 connect(3, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr(\"OTHER\")}, 16) = 0",
            "862 socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP) = 3\n862 connect(3, {sa_family=AF_INET6, sin6_port=htons(443), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, \"::ffff:192.0.2.10\", &sin6_addr), sin6_scope_id=0}, 28) = 0",
        )
        .replace("EXIT", "1");
    let d = diagnose_text(&text);
    let f = one(&d, "RF-D005");
    assert!(
        f.statement.contains(
            "The program fell back to that address (derived: both addresses name this host)"
        ),
        "{}",
        f.statement
    );
    assert_eq!(f.confidence, Confidence::Derived);
    assert!(f.root_cause.is_none());
    assert_eq!(f.severity, Severity::Info);
}

// ----- RF-D007: work ----------------------------------------------------------------------

#[test]
fn reading_input_under_dev_or_another_processes_proc_entries_is_work() {
    for input in [
        "/dev/shm/users",
        "/dev/stdin",
        "/proc/1/stat",
        "/proc/self/fd/0",
    ] {
        let text = format!(
            "\
920 execve(\"/usr/bin/sh\", [\"sh\"], 0x7ffd /* 1 vars */) = 0
920 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f) = 921
921 execve(\"/usr/bin/grep\", [\"grep\"], 0x7ffd /* 1 vars */) = 0
921 openat(AT_FDCWD, \"{input}\", O_RDONLY) = 3
921 read(3, \"root\\nbob\\n\", 98304) = 9
921 read(3, \"\", 98304) = 0
921 exit_group(1) = ?
921 +++ exited with 1 +++
920 exit_group(0) = ?
920 +++ exited with 0 +++
"
        );
        let d = diagnose_text(&text);
        assert!(of(&d, "RF-D007").is_empty(), "{input}: {:#?}", d.findings);
        assert_eq!(of(&d, "RF-D006").len(), 1, "{input}");
    }
    // The process's own runtime data is still no work.
    for data in [
        "/proc/self/status",
        "/proc/921/status",
        "/dev/urandom",
        "/proc/meminfo",
    ] {
        let text = format!(
            "\
920 execve(\"/usr/bin/sh\", [\"sh\"], 0x7ffd /* 1 vars */) = 0
920 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f) = 921
921 execve(\"/usr/bin/tool\", [\"tool\"], 0x7ffd /* 1 vars */) = 0
921 openat(AT_FDCWD, \"{data}\", O_RDONLY) = 3
921 read(3, \"abc\", 4096) = 3
921 exit_group(1) = ?
921 +++ exited with 1 +++
920 exit_group(0) = ?
920 +++ exited with 0 +++
"
        );
        let d = diagnose_text(&text);
        assert_eq!(of(&d, "RF-D007").len(), 1, "{data}: {:#?}", d.findings);
    }
}

// ----- RF-B002 next steps after PID reuse -------------------------------------------------

#[test]
fn next_steps_for_an_ambiguous_record_name_both_instances() {
    let text = "\
100 execve(\"/bin/sup\", [\"sup\"], 0x7ffd /* 1 vars */) = 0
100 clone(child_stack=NULL, flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM, child_tidptr=0x7f) = 101
100 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f) = 200
200 execve(\"/bin/a\", [\"a\"], 0x7ffd /* 1 vars */) = 0
101 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f <unfinished ...>
200 openat(AT_FDCWD, \"/etc/shadow\", O_RDONLY) = 3
200 read(3, \"x\", 10) = 1
101 <... clone resumed>) = 200
200 exit_group(0) = ?
200 +++ exited with 0 +++
100 exit_group(0) = ?
100 +++ exited with 0 +++
";
    let d = diagnose_text(text);
    let f = one(&d, "RF-B002");
    assert!(
        f.statement.starts_with("pid 200 (p2 or p3"),
        "{}",
        f.statement
    );
    assert!(
        f.next_steps.iter().any(
            |s| s.starts_with("Confirm that pid 200 (p2 or p3) is expected to use /etc/shadow")
        ),
        "{:#?}",
        f.next_steps
    );
}

// ----- RF-B002: reflink clones and chrooted opens ------------------------------------------

/// `cp --reflink` of two credential files: `FICLONE` (printed with its btrfs alias) and
/// `FICLONERANGE`; then a clone that failed.
const REFLINK: &str = "\
851 execve(\"/usr/bin/cp\", [\"cp\", \"/etc/shadow\", \"/tmp/x\"], 0x7ffd /* 1 vars */) = 0
851 openat(AT_FDCWD, \"/etc/shadow\", O_RDONLY) = 3
851 openat(AT_FDCWD, \"/tmp/x\", O_WRONLY|O_CREAT|O_EXCL, 0600) = 4
851 ioctl(4, BTRFS_IOC_CLONE or FICLONE, 3) = 0
851 close(4) = 0
851 close(3) = 0
851 openat(AT_FDCWD, \"/root/.ssh/id_rsa\", O_RDONLY) = 5
851 openat(AT_FDCWD, \"/tmp/y\", O_WRONLY|O_CREAT|O_EXCL, 0600) = 6
851 ioctl(6, FICLONERANGE, {src_fd=5, src_offset=0, src_length=0, dest_offset=0}) = 0
851 openat(AT_FDCWD, \"/etc/gshadow\", O_RDONLY) = 7
851 openat(AT_FDCWD, \"/mnt/other/z\", O_WRONLY|O_CREAT|O_EXCL, 0600) = 8
851 ioctl(8, FICLONE, 7) = -1 EXDEV (Invalid cross-device link)
851 exit_group(0) = ?
851 +++ exited with 0 +++
";

#[test]
fn a_reflink_clone_of_a_sensitive_file_is_a_read_of_unknown_size() {
    let (_, d, g) = analyze(&import(REFLINK.as_bytes()));
    let b002 = of(&d, "RF-B002");
    for (target, clone) in [("/etc/shadow", "e4"), ("/root/.ssh/id_rsa", "e9")] {
        let f = b002
            .iter()
            .find(|f| f.target == target)
            .unwrap_or_else(|| panic!("{target}: {:#?}", d.findings));
        assert_eq!(f.severity, Severity::High, "{target}");
        assert!(
            f.statement.contains(&format!(
                "confirmed read by 1 reflink clone(s) of unknown size ({clone})"
            )),
            "{}",
            f.statement
        );
        assert!(!f.statement.contains("0 byte(s)"), "{}", f.statement);
        assert!(
            g.edges.iter().any(|e| e.from == "proc:p1"
                && e.to == format!("file:{target}")
                && e.kind == EdgeKind::Read
                && e.events == [clone]),
            "{target}: {:#?}",
            g.edges
        );
    }
    // A clone that failed read nothing.
    let f = b002.iter().find(|f| f.target == "/etc/gshadow").unwrap();
    assert_eq!(f.severity, Severity::Medium, "{}", f.statement);
    assert!(
        f.statement.contains("opened (no read observed)"),
        "{}",
        f.statement
    );
}

/// `/etc/shadow` opened after `chroot("/srv/jail")`: the kernel's `-y` path is the jail's
/// file; the recorded argument names the password file.
const CHROOTED: &str = "\
1400 execve(\"/usr/bin/reader\", [\"reader\"], 0x7ffd /* 1 vars */) = 0
1400 chroot(\"/srv/jail\") = 0
1400 openat(AT_FDCWD, \"/etc/shadow\", O_RDONLY) = 3</srv/jail/etc/shadow>
1400 read(3</srv/jail/etc/shadow>, \"root:$6$abc\", 4096) = 11
1400 exit_group(0) = ?
1400 +++ exited with 0 +++
";

#[test]
fn a_sensitive_path_argument_opened_under_chroot_is_classified_by_the_argument() {
    for home in [false, true] {
        let doc = import_with(CHROOTED.as_bytes(), home);
        let (_, d, _) = analyze(&doc);
        let f = one(&d, "RF-B002");
        assert_eq!(f.target, "/srv/jail/etc/shadow", "home {home}");
        assert_eq!(f.severity, Severity::High, "home {home}");
        // Classified by the recorded argument, not by the file: at most derived.
        assert_eq!(f.confidence, Confidence::Derived, "home {home}");
        assert!(
            f.statement
                .contains("(password hashes; path argument /etc/shadow): confirmed read of 11 byte(s) in 1 read(s) (e4)"),
            "{}",
            f.statement
        );
    }
    // The same file opened by its own name is not the password file of this system.
    let direct = CHROOTED
        .replace("chroot(\"/srv/jail\") = 0", "getpid() = 1400")
        .replace("\"/etc/shadow\"", "\"/srv/jail/etc/shadow\"");
    let d = diagnose_text(&direct);
    assert!(of(&d, "RF-B002").is_empty(), "{:#?}", d.findings);
}

// ----- RF-B003: reflink clones and truncating opens ---------------------------------------

/// `cp --reflink=always /tmp/src <config>`: a write-capable open of the destination, then a
/// completed clone into it. `OPEN_FLAGS` and `CLONE` vary.
const CLONE_INTO_CONFIG: &str = "\
851 execve(\"/usr/bin/cp\", [\"cp\", \"--reflink=always\", \"/tmp/src\", \"DEST\"], 0x7ffd /* 1 vars */) = 0
851 openat(AT_FDCWD, \"/tmp/src\", O_RDONLY) = 3
851 openat(AT_FDCWD, \"DEST\", O_WRONLY) = 4
851 CLONE
851 close(4) = 0
851 exit_group(0) = ?
851 +++ exited with 0 +++
";

#[test]
fn a_reflink_clone_into_configuration_is_a_modification_of_unknown_size() {
    for (dest, clone) in [
        ("/etc/shadow", "ioctl(4, FICLONE, 3) = 0"),
        ("/etc/shadow", "ioctl(4, BTRFS_IOC_CLONE or FICLONE, 3) = 0"),
        (
            "/etc/ld.so.preload",
            "ioctl(4, FICLONERANGE, {src_fd=3, src_offset=0, src_length=4096, dest_offset=0}) = 0",
        ),
        // The source descriptor never resolved: the destination still changed.
        ("/etc/shadow", "ioctl(4, FICLONE, 9) = 0"),
    ] {
        let text = CLONE_INTO_CONFIG
            .replace("DEST", dest)
            .replace("CLONE", clone);
        let (_, d, g) = analyze(&import(text.as_bytes()));
        let f = one(&d, "RF-B003");
        assert_eq!(f.target, dest, "{clone}");
        assert_eq!(
            f.title,
            format!("Configuration modified: {dest}"),
            "{clone}"
        );
        assert_eq!(
            f.severity,
            Severity::High,
            "{clone}: critical configuration"
        );
        assert_eq!(f.confidence, Confidence::Derived, "{clone}: size unknown");
        assert!(
            f.statement.contains(&format!(
                "modified {dest} (reflink clone of unknown size): ioctl to {dest}"
            )),
            "{}",
            f.statement
        );
        assert!(f.statement.contains("succeeded (e4)"), "{}", f.statement);
        assert!(
            !f.statement.contains("not a modification"),
            "{}",
            f.statement
        );
        assert!(f.supporting_events.iter().any(|e| e == "e4"), "{f:#?}");
        // The graph records the same clone as a write to the file.
        assert!(
            g.edges.iter().any(|e| e.to == format!("file:{dest}")
                && e.kind == EdgeKind::Wrote
                && e.events == ["e4"]),
            "{clone}: {:#?}",
            g.edges
        );
    }
    // A clone that failed changed nothing: the open alone stays a write-capable open.
    let text = CLONE_INTO_CONFIG.replace("DEST", "/etc/shadow").replace(
        "CLONE",
        "ioctl(4, FICLONE, 3) = -1 EXDEV (Invalid cross-device link)",
    );
    let d = diagnose_text(&text);
    let f = one(&d, "RF-B003");
    assert_eq!(f.severity, Severity::Info, "{}", f.statement);
    assert!(
        f.statement.contains("not a modification"),
        "{}",
        f.statement
    );
}

#[test]
fn an_in_kernel_transfer_names_its_destination_and_its_source() {
    let text = CLONE_INTO_CONFIG
        .replace("DEST", "/etc/shadow")
        .replace("CLONE", "copy_file_range(3, NULL, 4, NULL, 4096, 0) = 100");
    let d = diagnose_text(&text);
    let f = one(&d, "RF-B003");
    assert!(
        f.statement.contains(
            "modified /etc/shadow (write): copy_file_range of 100 bytes to /etc/shadow from /tmp/src (fd 4) succeeded (e4)."
        ),
        "{}",
        f.statement
    );
    assert!(!f.statement.contains(" -> "), "{}", f.statement);
}

/// A program that opens a configuration file with `OPEN` (`O_TRUNC` in some form) and
/// closes it without writing; `BEFORE` may establish that the file existed.
const TRUNCATING_OPEN: &str = "\
852 execve(\"/usr/bin/x\", [\"x\"], 0x7ffd /* 1 vars */) = 0
852 BEFORE
852 OPEN
852 close(4) = 0
852 exit_group(0) = ?
852 +++ exited with 0 +++
";

fn truncating_open(before: &str, open: &str) -> Diagnosis {
    diagnose_text(
        &TRUNCATING_OPEN
            .replace("BEFORE", before)
            .replace("OPEN", open),
    )
}

#[test]
fn an_o_trunc_open_alone_truncates_the_configuration_file() {
    let none = "getpid() = 852";
    for (before, open) in [
        (
            none,
            "openat(AT_FDCWD, \"/etc/ld.so.preload\", O_WRONLY|O_TRUNC) = 4",
        ),
        (
            none,
            "openat(AT_FDCWD, \"/etc/ld.so.preload\", O_WRONLY|O_TRUNC|O_CLOEXEC) = 4</etc/ld.so.preload>",
        ),
        // Linux truncates on O_RDONLY|O_TRUNC too.
        (
            none,
            "openat(AT_FDCWD, \"/etc/ld.so.preload\", O_RDONLY|O_TRUNC) = 4",
        ),
        // A creating open truncates a file the trace shows existing before it.
        (
            "newfstatat(AT_FDCWD, \"/etc/ld.so.preload\", {st_mode=S_IFREG|0644, st_size=20, ...}, 0) = 0",
            "openat(AT_FDCWD, \"/etc/ld.so.preload\", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 4",
        ),
        (
            "openat(AT_FDCWD, \"/etc/ld.so.preload\", O_RDONLY) = 5",
            "creat(\"/etc/ld.so.preload\", 0644) = 4",
        ),
    ] {
        let d = truncating_open(before, open);
        let f = one(&d, "RF-B003");
        assert_eq!(f.target, "/etc/ld.so.preload", "{open}");
        assert_eq!(
            f.title, "Configuration modified: /etc/ld.so.preload",
            "{open}"
        );
        assert_eq!(f.severity, Severity::High, "{open}: loader configuration");
        assert_eq!(f.confidence, Confidence::Derived, "{open}");
        assert!(
            f.statement
                .contains("modified /etc/ld.so.preload (O_TRUNC truncation): "),
            "{}",
            f.statement
        );
        assert!(
            f.statement
                .contains("The open with O_TRUNC (e3) truncated the file to length 0 (derived:"),
            "{}",
            f.statement
        );
        assert!(
            !f.statement.contains("no write, truncate"),
            "{}",
            f.statement
        );
        assert!(
            !f.statement.contains("not a modification"),
            "{}",
            f.statement
        );
        assert_eq!(
            f.missing_context,
            ["The file type is not recorded; O_TRUNC has no effect on a FIFO or a device."],
            "{open}: a truncation writes no content"
        );
    }
}

#[test]
fn a_creating_o_trunc_open_of_a_file_not_shown_existing_is_created_or_truncated() {
    let open = "openat(AT_FDCWD, \"/etc/ld.so.preload\", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 4";
    for before in [
        "getpid() = 852",
        // A lookup failed first: the open created the file.
        "newfstatat(AT_FDCWD, \"/etc/ld.so.preload\", 0x7ffd, 0) = -1 ENOENT (No such file or directory)",
    ] {
        let d = truncating_open(before, open);
        let f = one(&d, "RF-B003");
        assert_eq!(f.severity, Severity::Info, "{before}");
        assert_eq!(f.confidence, Confidence::Verified, "{before}");
        assert_eq!(
            f.title,
            "Configuration created or truncated (unknown which): /etc/ld.so.preload"
        );
        assert!(
            f.statement
                .contains("An open with O_CREAT and O_TRUNC (e3) truncates the file if it already exists and creates it otherwise; the trace does not show that it existed before, so whether it was modified is unknown."),
            "{}",
            f.statement
        );
        assert!(
            !f.statement.contains("not a modification"),
            "{}",
            f.statement
        );
    }
    // The file was removed first: the unlink is the change, and the open created it again.
    let d = truncating_open("unlink(\"/etc/ld.so.preload\") = 0", open);
    let f = one(&d, "RF-B003");
    assert!(
        f.statement
            .contains("modified /etc/ld.so.preload (unlink): unlink of"),
        "{}",
        f.statement
    );
    assert!(!f.statement.contains("O_TRUNC"), "{}", f.statement);
    // Without O_TRUNC a creating open changes no existing content.
    let d = truncating_open(
        "getpid() = 852",
        "openat(AT_FDCWD, \"/etc/app.conf\", O_WRONLY|O_CREAT|O_APPEND, 0644) = 4",
    );
    let f = one(&d, "RF-B003");
    assert_eq!(f.severity, Severity::Info);
    assert!(
        f.statement.contains("not a modification"),
        "{}",
        f.statement
    );
    // O_PATH ignores O_TRUNC; a failed open truncated nothing.
    for open in [
        "openat(AT_FDCWD, \"/etc/ld.so.preload\", O_RDONLY|O_PATH|O_TRUNC) = 4",
        "openat(AT_FDCWD, \"/etc/ld.so.preload\", O_WRONLY|O_TRUNC) = -1 EACCES (Permission denied)",
    ] {
        let d = truncating_open("getpid() = 852", open);
        assert!(of(&d, "RF-B003").is_empty(), "{open}: {:#?}", d.findings);
    }
}

#[test]
fn a_recorded_write_keeps_its_confidence_next_to_a_truncating_open() {
    let text = "\
853 execve(\"/usr/bin/quillset\", [\"quillset\"], 0x7ffd /* 1 vars */) = 0
853 openat(AT_FDCWD, \"/etc/quillset/quillset.conf\", O_WRONLY|O_TRUNC|O_CLOEXEC) = 3</etc/quillset/quillset.conf>
853 write(3</etc/quillset/quillset.conf>, \"theme=dark\\nfont=serif\\n\", 22) = 22
853 close(3</etc/quillset/quillset.conf>) = 0
853 exit_group(0) = ?
853 +++ exited with 0 +++
";
    let d = diagnose_text(text);
    let f = one(&d, "RF-B003");
    assert_eq!(f.severity, Severity::Low);
    assert_eq!(f.confidence, Confidence::Verified, "the write is recorded");
    assert_eq!(f.supporting_events, ["e2", "e3"]);
    assert!(
        f.statement
            .contains("modified /etc/quillset/quillset.conf (O_TRUNC truncation and write): "),
        "{}",
        f.statement
    );
    assert!(
        f.statement.contains("22 byte(s) written in total."),
        "{}",
        f.statement
    );
}
