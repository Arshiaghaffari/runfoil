//! How findings and graph labels attribute records and images: records that are ambiguous
//! after PID reuse, execs whose image is unknown, elided executable chains, and paths the
//! runtime derived from (or resolved away from) the recorded argument.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use common::*;
use runfoil_analysis::graph::Graph;
use runfoil_core::Relation;

fn label<'g>(g: &'g Graph, id: &str) -> &'g str {
    &g.nodes
        .iter()
        .find(|n| n.id == id)
        .unwrap_or_else(|| panic!("no node {id}: {:#?}", g.nodes))
        .label
}

// ----- PID reuse around a late clone return (RC-11) ----------------------------------------

/// Task 200 is first an instance (p2) without an exit record. The second clone of 100 starts,
/// 200 execs `/tmp/b` and opens `/etc/shadow`, and only then does the clone return 200: those
/// two records may belong to p2 or to the new child p3. The importer keeps them on p2 with the
/// note `ambiguous_pid_reuse`.
const LATE_REUSE: &str = "\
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

#[test]
fn ambiguous_records_after_pid_reuse_are_cited_and_not_attributed() {
    let doc = import(LATE_REUSE.as_bytes());
    // The importer contract this relies on: e5 (exec of /tmp/b) and e6 (open of /etc/shadow)
    // are listed under the older instance p2 with the note.
    for id in ["e5", "e6"] {
        let ev = doc.events.iter().find(|e| e.id == id).unwrap();
        assert_eq!(ev.process, "p2");
        assert!(ev.notes.iter().any(|n| n == "ambiguous_pid_reuse"), "{id}");
    }
    assert_eq!(doc.processes[1].executable.as_deref(), Some("/tmp/b"));
    let (_, diag, graph) = analyze(&doc);

    // RF-D009 names and cites the ambiguous records.
    let cov = one(&diag, "RF-D009");
    assert!(
        cov.statement.contains("(e5 and e6; ambiguous_pid_reuse)"),
        "{}",
        cov.statement
    );
    assert!(cov.statement.contains("findings attribute them to neither"));
    for id in ["e5", "e6"] {
        assert!(
            cov.supporting_events.iter().any(|e| e == id),
            "{:?}",
            cov.supporting_events
        );
    }
    assert!(
        cov.missing_context
            .iter()
            .any(|m| m.contains("ambiguous after PID reuse"))
    );

    // Findings about the ambiguous records name both candidate instances and no image.
    let ambiguous = "pid 200 (p2 or p3, image unknown: the record is ambiguous after PID reuse)";
    for rule in ["RF-B001", "RF-B002"] {
        let f = one(&diag, rule);
        assert!(
            f.statement.starts_with(ambiguous),
            "{rule}: {}",
            f.statement
        );
        assert!(f.coverage_limited, "{rule}");
    }
    // The exec of /tmp/b is never presented as p2's image.
    for f in &diag.findings {
        assert!(
            !f.statement.contains("p2 (pid 200, /tmp/b"),
            "{}",
            f.statement
        );
        assert!(
            !f.statement.contains("later exec'd /tmp/b"),
            "{}",
            f.statement
        );
        assert!(
            !f.statement.contains("p2 (pid 200, /bin/a)"),
            "{}",
            f.statement
        );
    }

    // Graph: p2's label keeps the image it had before the ambiguous exec; p3, which may have
    // made that exec, has no established image; edges of ambiguous records are `unknown`.
    let p2 = label(&graph, "proc:p2");
    assert!(
        p2.contains("/bin/a (a later exec record is ambiguous)"),
        "{p2}"
    );
    assert!(!p2.contains("/tmp/b"), "{p2}");
    let p3 = label(&graph, "proc:p3");
    assert!(p3.contains("? (image unknown)"), "{p3}");
    for e in &graph.edges {
        let ambiguous_record = e.events.iter().any(|id| id == "e5" || id == "e6");
        if ambiguous_record {
            assert_eq!(e.relation, Relation::Unknown, "{e:?}");
        }
    }
    let exec_b = graph
        .edges
        .iter()
        .find(|e| e.to == "exe:/tmp/b")
        .expect("exec edge of /tmp/b");
    assert_eq!(exec_b.relation, Relation::Unknown);
    let exec_a = graph
        .edges
        .iter()
        .find(|e| e.to == "exe:/bin/a")
        .expect("exec edge of /bin/a");
    assert_eq!(exec_a.relation, Relation::Direct);
}

#[test]
fn a_child_that_may_own_ambiguous_records_is_not_called_a_failed_start() {
    // As above, but the new child p3 exits 1 without an exec of its own: the ambiguous exec of
    // /tmp/b may have been its own, so "never executed a program" is not established.
    let text = "\
100 execve(\"/bin/sup\", [\"sup\"], 0x7ffd /* 1 vars */) = 0
100 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f) = 200
200 execve(\"/bin/a\", [\"a\"], 0x7ffd /* 1 vars */) = 0
100 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f <unfinished ...>
200 execve(\"/tmp/b\", [\"b\"], 0x7ffd /* 1 vars */) = 0
100 <... clone resumed>) = 200
200 exit_group(1) = ?
200 +++ exited with 1 +++
100 exit_group(0) = ?
100 +++ exited with 0 +++
";
    let (_, diag, _) = analyze(&import(text.as_bytes()));
    assert!(
        of(&diag, "RF-D007").is_empty(),
        "{:#?}",
        of(&diag, "RF-D007")
    );
    let term = one(&diag, "RF-D006");
    assert_eq!(term.target, "p3");
    assert!(
        term.statement
            .starts_with("p3 (pid 200 generation 1, image unknown) exited with status 1"),
        "{}",
        term.statement
    );
    assert!(term.coverage_limited);
}

// ----- execs whose image is unknown (claims-M6) ---------------------------------------------

#[test]
fn an_exec_without_an_established_image_is_named_as_such() {
    // A completed orphan resumed exec: the runtime appends `?` to the chain.
    let completed = "\
300 execve(\"/bin/sh\", [\"sh\"], 0x7ffd /* 1 vars */) = 0
300 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f) = 301
301 <... execve resumed>) = 0
301 openat(AT_FDCWD, \"/etc/shadow\", O_RDONLY) = 3
301 exit_group(1) = ?
301 +++ exited with 1 +++
300 exit_group(0) = ?
300 +++ exited with 0 +++
";
    let (_, diag, graph) = analyze(&import(completed.as_bytes()));
    let child = one(&diag, "RF-D007");
    assert!(
        child
            .statement
            .contains("executed a program (execve of an unknown image succeeded (e3))"),
        "{}",
        child.statement
    );
    assert!(
        one(&diag, "RF-B002")
            .statement
            .starts_with("p2 (pid 301, image unknown) accessed")
    );
    assert!(label(&graph, "proc:p2").contains("? (image unknown)"));

    // A failed orphan resumed exec gives the runtime no operation: the exec attempt is still
    // cited and named.
    let failed = "\
500 execve(\"/bin/sh\", [\"sh\"], 0x7ffd /* 1 vars */) = 0
500 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f) = 501
501 <... execve resumed>) = -1 ENOENT (No such file or directory)
501 write(2, \"sh: x: not found\\n\", 17) = 17
501 exit_group(127) = ?
501 +++ exited with 127 +++
500 exit_group(1) = ?
500 +++ exited with 1 +++
";
    let (_, diag, _) = analyze(&import(failed.as_bytes()));
    let child = one(&diag, "RF-D007");
    assert!(
        child.statement.contains(
            "never started a new program: execve of an unknown image failed with ENOENT (e3). It then exited with status 127 (e6)."
        ),
        "{}",
        child.statement
    );
    assert!(child.supporting_events.iter().any(|e| e == "e3"));
}

#[test]
fn a_failed_exec_of_an_unknown_image_is_not_named_by_a_placeholder() {
    // `execveat` on a descriptor the trace never opened: the runtime has no program path.
    let text = "\
800 execve(\"/usr/bin/loader\", [\"loader\"], 0x7ffd /* 1 vars */) = 0
800 execveat(7, \"\", [\"payload\"], 0x7ffd /* 1 vars */, AT_EMPTY_PATH) = -1 ENOEXEC (Exec format error)
800 write(2, \"err\\n\", 4) = 4
800 exit_group(1) = ?
800 +++ exited with 1 +++
";
    let (_, diag, _) = analyze(&import(text.as_bytes()));
    let f = one(&diag, "RF-D001");
    assert_eq!(f.title, "Program could not be executed: unknown image");
    assert!(
        f.statement.starts_with(
            "p1 (pid 800, /usr/bin/loader): execveat of an unknown image failed with ENOEXEC (e2). The program image is not established"
        ),
        "{}",
        f.statement
    );
    let rc = f.root_cause.as_ref().expect("root cause");
    assert!(
        rc.statement
            .starts_with("The failed execution of a program whose image is unknown is"),
        "{}",
        rc.statement
    );
    for text in [&f.title, &f.statement, &rc.statement] {
        assert!(!text.contains(" ?"), "{text}");
    }
    assert!(f.next_steps.iter().all(|s| !s.contains("'?'")));
}

#[test]
fn graph_label_never_names_a_superseded_image_when_the_last_exec_is_unknown() {
    let mut d = Doc::new();
    let p = start(&mut d, 400, "/bin/a");
    // An orphan resumed exec: no arguments, image unknown.
    d.call(&p, "execve", vec![], R::Ok(0));
    d.partial_last("orphan_resume");
    d.exit(&p, 0);
    let mut doc = d.build();
    // Even if the record's executable still names the earlier program, the newest image is
    // the unknown one.
    doc.processes[0].executable = Some("/bin/a".to_string());
    let limits = runfoil_core::limits::AnalysisLimits::default();
    let rt = runfoil_runtime::reconstruct(&doc, &limits);
    assert_eq!(rt.processes[0].exe_chain, vec!["/bin/a", "?"]);
    let g = runfoil_analysis::graph::build(&doc, &rt, &limits);
    let l = label(&g, "proc:p1");
    assert!(l.contains("? (image unknown)"), "{l}");
    assert!(!l.contains("/bin/a"), "{l}");
}

// ----- elided executable chains -------------------------------------------------------------

#[test]
fn an_inherited_image_is_not_read_across_an_elided_chain_entry() {
    // p1 runs /a then /b and spawns p2, which runs 31 programs: its chain exceeds 32 entries
    // and becomes [/a, ..., /c2 .. /c31]. The image p2 inherited (/b) was elided; /a, the
    // entry before the marker, is not it.
    let mut text = String::from(
        "10 execve(\"/a\", [\"a\"], 0x1 /* 1 var */) = 0\n\
         10 execve(\"/b\", [\"b\"], 0x1 /* 1 var */) = 0\n\
         10 clone(child_stack=NULL, flags=SIGCHLD, child_tidptr=0x7f) = 11\n\
         11 execve(\"/tmp/c1\", [\"c\"], 0x1 /* 1 var */) = 0\n",
    );
    for k in 2..=31 {
        text.push_str(&format!(
            "11 execve(\"/c{k}\", [\"c\"], 0x1 /* 1 var */) = 0\n"
        ));
    }
    text.push_str(
        "11 exit_group(0) = ?\n11 +++ exited with 0 +++\n10 exit_group(0) = ?\n10 +++ exited with 0 +++\n",
    );
    let doc = import(text.as_bytes());
    let (rt, diag, _) = analyze(&doc);
    let chain = &rt.processes[1].exe_chain;
    assert_eq!(chain.len(), 32);
    assert_eq!((chain[0].as_str(), chain[1].as_str()), ("/a", "..."));
    let f = one(&diag, "RF-B001");
    assert!(
        f.statement
            .starts_with("p2 (pid 11, image unknown, later exec'd /c31) executed /tmp/c1"),
        "{}",
        f.statement
    );
}

// ----- recorded path arguments next to derived paths (RC-6 display) -------------------------

#[test]
fn derived_paths_are_shown_with_the_recorded_argument() {
    // A `..` resolved lexically: the path is derived and the argument is shown next to it.
    let text = "\
1400 execve(\"/usr/bin/reader\", [\"reader\"], 0x7ffd /* 1 vars */) = 0
1400 openat(AT_FDCWD, \"/etc/app/../app.conf\", O_RDONLY) = -1 ENOENT (No such file or directory)
1400 write(2, \"no config\\n\", 10) = 10
1400 exit_group(1) = ?
1400 +++ exited with 1 +++
";
    let (_, diag, _) = analyze(&import(text.as_bytes()));
    let f = one(&diag, "RF-D002");
    assert_eq!(f.target, "/etc/app.conf");
    assert!(
        f.statement.contains(
            "openat of /etc/app.conf (recorded as /etc/app/../app.conf) failed with ENOENT (e2)"
        ),
        "{}",
        f.statement
    );

    // The kernel resolved the argument elsewhere (`-y`): the opened file is direct and the
    // argument is shown as such.
    let text = "\
1400 execve(\"/usr/bin/reader\", [\"reader\"], 0x7ffd /* 1 vars */) = 0
1400 symlinkat(\"/etc/ssh\", AT_FDCWD, \"/tmp/d\") = 0
1400 openat(AT_FDCWD, \"/tmp/d/../shadow\", O_RDONLY) = 3</etc/shadow>
1400 read(3</etc/shadow>, \"root:$6$abc\", 4096) = 11
1400 exit_group(0) = ?
1400 +++ exited with 0 +++
";
    let (_, diag, _) = analyze(&import(text.as_bytes()));
    let f = one(&diag, "RF-B002");
    assert_eq!(f.target, "/etc/shadow");
    assert!(
        f.statement
            .contains("accessed /etc/shadow (password hashes; path argument /tmp/d/../shadow)"),
        "{}",
        f.statement
    );

    // A relative argument with `..` joined onto a known directory, in a list of operations
    // and in the target of a behavioral finding.
    let text = "\
1500 execve(\"/usr/bin/inst\", [\"inst\"], 0x7ffd /* 1 vars */) = 0
1500 chdir(\"/etc/app\") = 0
1500 openat(AT_FDCWD, \"../hosts.d/../app2.conf\", O_WRONLY|O_CREAT|O_EXCL, 0644) = 3
1500 write(3, \"x=1\\n\", 4) = 4
1500 exit_group(0) = ?
1500 +++ exited with 0 +++
";
    let (_, diag, _) = analyze(&import(text.as_bytes()));
    let created = one(&diag, "RF-B004");
    assert_eq!(created.target, "/etc/app2.conf");
    assert!(
        created.statement.contains(
            "established /etc/app2.conf (recorded as ../hosts.d/../app2.conf) as a new name"
        ),
        "{}",
        created.statement
    );
    assert!(
        created.statement.contains(
            "openat of /etc/app2.conf (recorded as ../hosts.d/../app2.conf) succeeded (e3)"
        ),
        "{}",
        created.statement
    );
    let modified = one(&diag, "RF-B003");
    assert!(
        modified
            .statement
            .contains("modified /etc/app2.conf (write"),
        "{}",
        modified.statement
    );
}
