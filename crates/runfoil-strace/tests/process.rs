//! Process identity: parent links, threads, late clone returns, PID reuse, executables.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::import;
use runfoil_core::model::{CaptureCompleteness, ExitKind, Relation};

#[test]
fn fork_child_is_linked_directly_to_the_clone_event() {
    let doc = import(concat!(
        "100 execve(\"/bin/sh\", [\"sh\"], 0x1 /* 1 var */) = 0\n",
        "100 clone(child_stack=NULL, flags=CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f) = 101\n",
        "101 execve(\"/bin/true\", [\"true\"], 0x1 /* 1 var */) = 0\n",
        "101 exit_group(0) = ?\n",
        "101 +++ exited with 0 +++\n",
        "100 +++ exited with 0 +++\n",
    ));
    assert_eq!(doc.processes.len(), 2);
    let root = &doc.processes[0];
    assert_eq!(root.parent.process, None);
    assert_eq!(root.parent.relation, Relation::Unknown);
    let child = &doc.processes[1];
    assert_eq!(child.pid, 101);
    assert_eq!(child.parent.process.as_deref(), Some("p1"));
    assert_eq!(child.parent.relation, Relation::Direct);
    assert_eq!(child.parent.event.as_deref(), Some("e2"));
    assert_eq!(child.executable.as_deref(), Some("/bin/true"));
    assert_eq!(
        doc.capture.completeness.capture,
        CaptureCompleteness::Complete
    );
}

#[test]
fn clone_thread_adds_a_task_not_a_process() {
    let doc = import(concat!(
        "200 clone(child_stack=0x7f, flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM, parent_tid=[201], tls=0x7f, child_tidptr=0x7f) = 201\n",
        "201 futex(0x7f, FUTEX_WAIT_PRIVATE, 2, NULL) = 0\n",
        "201 +++ exited with 0 +++\n",
        "200 exit_group(0) = ?\n",
        "200 +++ exited with 0 +++\n",
    ));
    assert_eq!(doc.processes.len(), 1);
    let p = &doc.processes[0];
    assert_eq!(p.tasks, vec![200, 201]);
    assert_eq!(doc.events[1].process, "p1");
    assert_eq!(doc.events[1].task, 201);
    // The thread's exit is an event, but only the leader's exit is the process exit.
    assert_eq!(p.exit.as_ref().unwrap().event, "e5");
}

#[test]
fn clone3_struct_flags_are_honoured() {
    let doc = import(concat!(
        "300 clone3({flags=CLONE_VM|CLONE_THREAD|CLONE_SIGHAND, exit_signal=0, stack=0x7f, stack_size=0x100}, 88) = 301\n",
        "301 gettid() = 301\n",
    ));
    assert_eq!(doc.processes.len(), 1);
    assert_eq!(doc.processes[0].tasks, vec![300, 301]);
}

#[test]
fn child_seen_before_clone_returns_is_patched() {
    let doc = import(concat!(
        "[pid 400] clone(child_stack=NULL, flags=CLONE_CHILD_SETTID|SIGCHLD <unfinished ...>\n",
        "[pid 401] execve(\"/bin/echo\", [\"echo\"], 0x1 /* 1 var */) = 0\n",
        "[pid 400] <... clone resumed>, child_tidptr=0x7f) = 401\n",
        "[pid 401] +++ exited with 0 +++\n",
        "[pid 400] +++ exited with 0 +++\n",
    ));
    assert_eq!(doc.processes.len(), 2);
    let child = &doc.processes[1];
    assert_eq!(child.parent.process.as_deref(), Some("p1"));
    assert_eq!(child.parent.relation, Relation::Direct);
    assert_eq!(child.parent.event.as_deref(), Some("e1"));
    let clone = &doc.events[0];
    assert_eq!(clone.source.len(), 2);
    assert_eq!(clone.args.len(), 3);
}

#[test]
fn thread_seen_before_clone_returns_is_merged_into_the_parent() {
    let doc = import(concat!(
        "500 clone(child_stack=0x7f, flags=CLONE_VM|CLONE_THREAD|CLONE_SIGHAND <unfinished ...>\n",
        "501 set_robust_list(0x7f, 24) = 0\n",
        "500 <... clone resumed>, tls=0x7f) = 501\n",
        "501 exit(0) = ?\n",
        "501 +++ exited with 0 +++\n",
        "500 +++ exited with 0 +++\n",
    ));
    assert_eq!(doc.processes.len(), 1, "{:?}", doc.processes);
    let p = &doc.processes[0];
    assert_eq!(p.tasks, vec![500, 501]);
    assert_eq!(p.generation, 0);
    assert!(doc.events.iter().all(|e| e.process == "p1"));
    assert_eq!(p.exit.as_ref().unwrap().event, "e5");
}

#[test]
fn pid_reuse_starts_a_new_generation() {
    let doc = import(concat!(
        "600 clone(child_stack=NULL, flags=SIGCHLD) = 601\n",
        "601 +++ exited with 1 +++\n",
        "600 clone(child_stack=NULL, flags=SIGCHLD) = 601\n",
        "601 getpid() = 601\n",
        "601 +++ killed by SIGTERM +++\n",
        "600 +++ exited with 0 +++\n",
    ));
    assert_eq!(doc.processes.len(), 3);
    let first = &doc.processes[1];
    let second = &doc.processes[2];
    assert_eq!((first.pid, first.generation), (601, 0));
    assert_eq!((second.pid, second.generation), (601, 1));
    assert_eq!(second.parent.event.as_deref(), Some("e3"));
    assert_eq!(first.exit.as_ref().unwrap().code, Some(1));
    let k = second.exit.as_ref().unwrap();
    assert_eq!(
        (k.kind, k.signal.as_deref()),
        (ExitKind::Killed, Some("SIGTERM"))
    );
    assert!(doc.warnings.iter().any(|w| w.code == "pid_reuse"));
}

#[test]
fn reappearance_without_clone_also_reuses_with_unknown_parent() {
    let doc = import("700 getpid() = 700\n700 +++ exited with 0 +++\n700 getpid() = 700\n");
    assert_eq!(doc.processes.len(), 2);
    assert_eq!(doc.processes[1].generation, 1);
    assert_eq!(doc.processes[1].parent.relation, Relation::Unknown);
    assert_eq!(
        doc.capture.completeness.capture,
        CaptureCompleteness::Partial
    );
    assert!(
        doc.capture
            .completeness
            .reasons
            .contains(&"process_without_exit".to_string())
    );
}

#[test]
fn executable_is_last_successful_exec() {
    let doc = import(concat!(
        "800 execve(\"/usr/bin/a\", [\"a\"], 0x1 /* 1 var */) = 0\n",
        "800 execve(\"/missing/b\", [\"b\"], 0x1 /* 1 var */) = -1 ENOENT (No such file or directory)\n",
        "800 execveat(AT_FDCWD, \"/usr/bin/c\", [\"c\"], 0x1 /* 1 var */, 0) = 0\n",
        "800 execve(\"/missing/d\", [\"d\"], 0x1 /* 1 var */) = -1 EACCES (Permission denied)\n",
        "800 +++ exited with 0 +++\n",
    ));
    let p = &doc.processes[0];
    assert_eq!(p.exec_events, vec!["e1", "e2", "e3", "e4"]);
    assert_eq!(p.executable.as_deref(), Some("/usr/bin/c"));
    let none = import("801 execve(\"/missing\", [\"x\"], 0x1 /* 1 var */) = -1 ENOENT (x)\n");
    assert_eq!(none.processes[0].executable, None);
}

#[test]
fn unprefixed_trace_is_a_single_task_zero() {
    let doc = import(
        "execve(\"/bin/ls\", [\"ls\"], 0x1 /* 1 var */) = 0\nclone(child_stack=NULL, flags=SIGCHLD) = 55\n+++ exited with 0 +++\n",
    );
    assert_eq!(doc.processes.len(), 1);
    let p = &doc.processes[0];
    assert_eq!((p.pid, p.tasks.clone()), (0, vec![0]));
    assert_eq!(p.exit.as_ref().unwrap().code, Some(0));
}

#[test]
fn identical_pids_in_separate_imports_have_different_capture_ids() {
    let a = import("42 getpid() = 42\n42 +++ exited with 0 +++\n");
    let b = import("42 getppid() = 1\n42 +++ exited with 0 +++\n");
    assert_eq!(a.processes[0].pid, b.processes[0].pid);
    assert_eq!(a.processes[0].id, b.processes[0].id);
    assert_ne!(a.capture.capture_id, b.capture.capture_id);
    // identical bytes give identical, reproducible documents
    let a2 = import("42 getpid() = 42\n42 +++ exited with 0 +++\n");
    assert_eq!(a, a2);
}

#[test]
fn vfork_child_runs_before_the_parent_resumes() {
    let doc = import(concat!(
        "900 vfork( <unfinished ...>\n",
        "901 execve(\"/bin/true\", [\"true\"], 0x1 /* 1 var */) = 0\n",
        "901 +++ exited with 0 +++\n",
        "900 <... vfork resumed>) = 901\n",
        "900 +++ exited with 0 +++\n",
    ));
    assert_eq!(doc.processes[1].parent.process.as_deref(), Some("p1"));
    assert_eq!(doc.processes[1].parent.event.as_deref(), Some("e1"));
}

/// Nested thread creation printed with every clone open until the innermost one returns:
/// each late return folds the previous instance into its creator's.
fn nested_thread_chain(n: u32) -> String {
    let mut s = String::new();
    for k in (1..=n).rev() {
        s.push_str(&format!(
            "{} clone(child_stack=NULL, flags=CLONE_VM|CLONE_THREAD|CLONE_SIGHAND <unfinished ...>\n",
            1000 + k
        ));
    }
    s.push_str("1000 getpid() = 1000\n");
    for k in 1..=n {
        s.push_str(&format!(
            "{} <... clone resumed>) = {}\n",
            1000 + k,
            1000 + k - 1
        ));
    }
    s
}

#[test]
fn nested_thread_clone_chain_folds_in_linear_time() {
    let n = 20_000u32;
    let text = nested_thread_chain(n);
    let start = std::time::Instant::now();
    let doc = import(&text);
    let elapsed = start.elapsed();
    assert_eq!(doc.processes.len(), 1);
    let p = &doc.processes[0];
    assert_eq!(p.pid, 1000 + n);
    let expected: Vec<u32> = (0..=n).rev().map(|k| 1000 + k).collect();
    assert_eq!(p.tasks, expected);
    assert!(doc.events.iter().all(|e| e.process == "p1"));
    assert_eq!(doc.accounting.resumed_pairs, u64::from(n));
    // Folding used to copy every task list into its creator's (quadratic: ~15 s in release
    // for this input); it is now constant time per fold.
    assert!(
        elapsed < std::time::Duration::from_secs(20),
        "took {elapsed:?}"
    );
}

/// A clone returns a task ID that had records after the clone started.
const LATE_REUSE: &str = concat!(
    "100 execve(\"/bin/sup\", [\"sup\"], 0x7ffd /* 1 vars */) = 0\n",
    "100 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f) = 200\n",
    "200 execve(\"/bin/a\", [\"a\"], 0x7ffd /* 1 vars */) = 0\n",
    "100 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f <unfinished ...>\n",
    "200 execve(\"/tmp/b\", [\"b\"], 0x7ffd /* 1 vars */) = 0\n",
    "200 openat(AT_FDCWD, \"/etc/hostname\", O_RDONLY) = 3\n",
    "100 <... clone resumed>) = 200\n",
    "200 exit_group(0) = ?\n",
    "200 +++ exited with 0 +++\n",
    "100 exit_group(0) = ?\n",
    "100 +++ exited with 0 +++\n",
);

#[test]
fn pid_reuse_events_before_late_clone_return_are_ambiguous() {
    let doc = import(LATE_REUSE);
    // Lines 5 and 6 may belong to the old task 200 or to the new child; neither is assumed.
    for line in [5, 6] {
        let e = common::event_at_line(&doc, line);
        assert!(
            e.notes.contains(&"ambiguous_pid_reuse".to_string()),
            "{line}: {:?}",
            e.notes
        );
        assert_eq!(e.parse, runfoil_core::model::ParseQuality::Partial);
        assert_eq!(e.confidence, runfoil_core::model::Confidence::Unknown);
        assert_eq!(e.outcome, runfoil_core::model::Outcome::Completed);
    }
    // Records before the clone started are not ambiguous.
    let e3 = common::event_at_line(&doc, 3);
    assert!(e3.notes.is_empty());
    assert!(
        doc.warnings
            .iter()
            .any(|w| w.code == "ambiguous_pid_reuse" && w.line == Some(7))
    );
    let reasons = &doc.capture.completeness.reasons;
    assert!(reasons.contains(&"ambiguous_pid_reuse".to_string()));
    assert_eq!(
        doc.capture.completeness.capture,
        CaptureCompleteness::Partial
    );
    assert_eq!(
        doc.capture.completeness.parse,
        runfoil_core::model::ParseCompleteness::Partial
    );
    // Instances are not merged or reassigned.
    assert_eq!(doc.processes.len(), 3);
    assert_eq!(
        (doc.processes[2].pid, doc.processes[2].generation),
        (200, 1)
    );
}

#[test]
fn open_call_of_a_reused_task_is_marked_when_finalized() {
    let doc = import(concat!(
        "100 clone(child_stack=NULL, flags=SIGCHLD) = 200\n",
        "200 getpid() = 200\n",
        "100 clone(child_stack=NULL, flags=SIGCHLD <unfinished ...>\n",
        "200 wait4(-1,  <unfinished ...>\n",
        "100 <... clone resumed>) = 200\n",
    ));
    let w = common::event_at_line(&doc, 4);
    assert_eq!(w.name, "wait4");
    assert!(w.notes.contains(&"ambiguous_pid_reuse".to_string()));
    assert!(w.notes.contains(&"unfinished_at_eof".to_string()));
    assert!(
        !common::event_at_line(&doc, 2)
            .notes
            .contains(&"ambiguous_pid_reuse".to_string())
    );
}

#[test]
fn late_clone_return_relinks_an_unlinked_child() {
    // The child's records arrive before its creator's clone returns: the child is first an
    // unlinked instance, then linked to the clone event once the return names it.
    let doc = import(concat!(
        "100 clone(child_stack=NULL, flags=SIGCHLD <unfinished ...>\n",
        "200 execve(\"/bin/true\", [\"true\"], 0x1 /* 1 var */) = 0\n",
        "100 <... clone resumed>) = 200\n",
        "200 +++ exited with 0 +++\n",
        "100 +++ exited with 0 +++\n",
    ));
    assert_eq!(doc.processes.len(), 2);
    let child = &doc.processes[1];
    assert_eq!(child.pid, 200);
    assert_eq!(child.parent.process.as_deref(), Some("p1"));
    assert_eq!(child.parent.relation, Relation::Direct);
    assert_eq!(child.parent.event.as_deref(), Some("e1"));
    assert!(doc.warnings.iter().all(|w| w.code != "ambiguous_pid_reuse"));
    assert_eq!(
        doc.capture.completeness.capture,
        CaptureCompleteness::Complete
    );
}

fn warning_lines(doc: &runfoil_core::model::EvidenceDocument, code: &str) -> Vec<Option<u64>> {
    doc.warnings
        .iter()
        .filter(|w| w.code == code)
        .map(|w| w.line)
        .collect()
}

fn has_reason(doc: &runfoil_core::model::EvidenceDocument, r: &str) -> bool {
    doc.capture.completeness.reasons.iter().any(|x| x == r)
}

/// A `superseded by execve` line whose thread is an ancestor of the leader (a crafted or
/// corrupted trace) is not applied: folding would make the instance its own ancestor and
/// the evidence would fail verification. `import` checks that the evidence verifies.
#[test]
fn superseded_line_never_folds_an_ancestor_into_its_descendant() {
    for (text, first_line) in [
        (
            concat!(
                "1001 execve(\"/usr/bin/app\", [\"app\"], 0x7ffd /* 3 vars */) = 0\n",
                "1001 clone(child_stack=NULL, flags=SIGCHLD, child_tidptr=0x7f) = 1002\n",
                "1002 clone(child_stack=NULL, flags=SIGCHLD, child_tidptr=0x7f) = 1003\n",
                "1003 getpid() = 1003\n",
                "1003 +++ superseded by execve in pid 1001 +++\n",
            ),
            5,
        ),
        (
            concat!(
                "1001 <... clone resumed>, child_tidptr=0x7f) = 1002\n",
                "1002 clone(child_stack=NULL, flags=SIGCHLD, child_tidptr=0x7f) = 1003\n",
                "1003 getpid() = 1003\n",
                "1003 +++ superseded by execve in pid 1001 +++\n",
            ),
            4,
        ),
    ] {
        let doc = import(text);
        let shape: Vec<(u32, Vec<u32>, Option<&str>)> = doc
            .processes
            .iter()
            .map(|p| (p.pid, p.tasks.clone(), p.parent.process.as_deref()))
            .collect();
        assert_eq!(
            shape,
            vec![
                (1001, vec![1001], None),
                (1002, vec![1002], Some("p1")),
                (1003, vec![1003], Some("p2")),
            ]
        );
        assert_eq!(
            warning_lines(&doc, "identity_conflict"),
            vec![Some(first_line)]
        );
        assert!(has_reason(&doc, "identity_conflict"));
        assert_eq!(
            doc.capture.completeness.parse,
            runfoil_core::model::ParseCompleteness::Partial
        );
        assert_eq!(doc.accounting.tracer_message_lines, 1);
    }
}

/// A `superseded by execve` line naming a separately forked child (one created by a
/// recorded non-thread clone) does not fold it into the leader: the child's records stay
/// its own, and the leader's resumed exec stays unpaired.
#[test]
fn superseded_line_does_not_fold_a_forked_child_into_the_leader() {
    let doc = import(concat!(
        "300 execve(\"/usr/bin/sup\", [\"sup\"], 0x7ffd /* 3 vars */) = 0\n",
        "300 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f) = 400\n",
        "400 execve(\"/usr/bin/child\", [\"child\"], 0x7ffd /* 3 vars */) = 0\n",
        "400 openat(AT_FDCWD, \"/etc/shadow\", O_RDONLY) = 3\n",
        "400 execve(\"/tmp/.x/payload\", [\"payload\"], 0x7ffd /* 3 vars */ <unfinished ...>\n",
        "300 +++ superseded by execve in pid 400 +++\n",
        "300 <... execve resumed>) = 0\n",
        "300 exit_group(0) = ?\n",
        "300 +++ exited with 0 +++\n",
    ));
    assert_eq!(doc.processes.len(), 2);
    let child = &doc.processes[1];
    assert_eq!((child.pid, child.tasks.clone()), (400, vec![400]));
    assert_eq!(child.parent.process.as_deref(), Some("p1"));
    assert_eq!(child.executable.as_deref(), Some("/usr/bin/child"));
    assert_eq!(doc.processes[0].tasks, vec![300]);
    let open = doc.events.iter().find(|e| e.name == "openat").unwrap();
    assert_eq!(open.process, "p2");
    let resumed = doc.events.iter().find(|e| e.source[0].line == 7).unwrap();
    assert!(resumed.notes.contains(&"orphan_resume".to_string()));
    assert_eq!(resumed.process, "p1");
    assert_eq!(warning_lines(&doc, "identity_conflict"), vec![Some(6)]);
    assert_ne!(
        doc.capture.completeness.parse,
        runfoil_core::model::ParseCompleteness::Complete
    );
    // Adopting the leader's ID is refused for a forked child just the same.
    let doc = import(concat!(
        "300 clone(child_stack=NULL, flags=SIGCHLD) = 400\n",
        "300 +++ exited with 0 +++\n",
        "400 execve(\"/bin/next\", [\"next\"], 0x1 /* 1 var */ <unfinished ...>\n",
        "300 +++ superseded by execve in pid 400 +++\n",
    ));
    assert_eq!(doc.processes[1].pid, 400);
    assert_eq!(doc.processes[1].tasks, vec![400]);
    assert_eq!(warning_lines(&doc, "identity_conflict"), vec![Some(4)]);
}

/// A late clone return that would link (or fold) an instance under one of its own
/// descendants is not applied.
#[test]
fn late_clone_return_never_links_an_instance_under_its_descendant() {
    for flags in ["SIGCHLD", "CLONE_VM|CLONE_THREAD"] {
        let text = format!(
            concat!(
                "1 clone(child_stack=NULL, flags=CLONE_VM|CLONE_THREAD) = 2\n",
                "2 clone(child_stack=NULL, flags={} <unfinished ...>\n",
                "5 getpid() = 5\n",
                "5 clone(child_stack=NULL, flags=SIGCHLD) = 6\n",
                "6 getpid() = 6\n",
                "6 +++ superseded by execve in pid 1 +++\n",
                "2 <... clone resumed>) = 5\n",
            ),
            flags
        );
        let doc = import(&text);
        let shape: Vec<(u32, Vec<u32>, Option<&str>)> = doc
            .processes
            .iter()
            .map(|p| (p.pid, p.tasks.clone(), p.parent.process.as_deref()))
            .collect();
        // The thread group of 1 is folded into 6 (it had no parent); 5 stays 6's parent.
        assert_eq!(
            shape,
            vec![(6, vec![6, 1, 2], Some("p2")), (5, vec![5], None)],
            "{flags}"
        );
        assert_eq!(warning_lines(&doc, "identity_conflict"), vec![Some(7)]);
    }
}
