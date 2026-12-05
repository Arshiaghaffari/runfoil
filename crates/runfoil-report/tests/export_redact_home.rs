//! `--redact-home` in the JSONL export: a recorded relative path argument (or one in which a
//! `..` moves a component under `/home/`) can name a home user that import redaction could
//! not see. When the runtime resolved the argument to a home path that redaction rewrote,
//! the export replaces exactly the components that named the user, and nothing else.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use common::*;
use runfoil_core::redact::RedactionPolicy;
use runfoil_core::{Arg, EvidenceDocument};
use runfoil_report::export_jsonl;
use runfoil_strace::{ImportOptions, import_bytes};
use serde_json::Value;

/// The join repro: the runtime's cwd is `/home/bob`, and `../alice/x` resolves to
/// `/home/alice/x`; plus the other ways a user name reaches a joined path, and arguments
/// whose components must stay as recorded.
const JOIN: &str = r#"100 execve("/usr/bin/app", ["app"], 0x7ffd /* 3 vars */) = 0
100 chdir("/home/bob") = 0
100 openat(AT_FDCWD, "../alice/x", O_RDONLY) = -1 ENOENT (No such file or directory)
100 openat(AT_FDCWD, "../alice/y", O_RDONLY) = 3</home/alice/y>
100 stat("../x/x", 0x7ffd) = -1 ENOENT (No such file or directory)
100 openat(AT_FDCWD, ".config/app/settings.conf", O_RDONLY) = -1 ENOENT (No such file or directory)
100 openat(AT_FDCWD, "docs/../notes.txt", O_RDONLY) = -1 ENOENT (No such file or directory)
100 openat(AT_FDCWD, "/home/bob/../carol/z", O_RDONLY) = -1 ENOENT (No such file or directory)
100 chdir("/home") = 0
100 chdir("dave") = 0
100 openat(AT_FDCWD, "/Users", O_RDONLY|O_DIRECTORY) = 4</Users>
100 openat(4</Users>, "erin/secret.db", O_RDONLY) = -1 EACCES (Permission denied)
100 exit_group(0) = ?
100 +++ exited with 0 +++
"#;

/// User names that occur in [`JOIN`] only as relative components (or behind a `..`).
const HIDDEN_USERS: [&str; 5] = ["alice", "bob", "carol", "dave", "erin"];

fn import_with(text: &str, home_paths: bool) -> EvidenceDocument {
    let opts = ImportOptions {
        redaction: RedactionPolicy {
            home_paths,
            ..RedactionPolicy::default()
        },
        ..ImportOptions::default()
    };
    import_bytes(text.as_bytes(), &opts)
}

fn events(export: &str) -> Vec<Value> {
    jsonl(export)
        .into_iter()
        .filter(|r| r["record"] == "event")
        .collect()
}

/// The `v` of the string argument at `index` of the event with sequence number `seq`.
fn str_arg(events: &[Value], seq: u64, index: usize) -> String {
    let e = events.iter().find(|e| e["seq"] == seq).unwrap();
    assert_eq!(e["args"][index]["t"], "str", "{e}");
    e["args"][index]["v"].as_str().unwrap().to_string()
}

fn event(events: &[Value], seq: u64) -> &Value {
    events.iter().find(|e| e["seq"] == seq).unwrap()
}

/// The recorded string argument at `index` of event `seq` in the evidence document.
fn recorded(doc: &EvidenceDocument, seq: u64, index: usize) -> String {
    let e = doc.events.iter().find(|e| e.seq == seq).unwrap();
    match &e.args[index] {
        Arg::Str { v, .. } => v.clone(),
        other => panic!("not a string argument: {other:?}"),
    }
}

#[test]
fn join_repro_export_reveals_no_home_user_name() {
    let b = Bundle::verified(import_with(JOIN, true));
    // The evidence keeps the relative components as recorded (import cannot resolve them).
    assert_eq!(recorded(&b.doc, 3, 1), "../alice/x");
    assert_eq!(recorded(&b.doc, 10, 0), "dave");

    let export = export_jsonl(&b.ctx());
    for user in HIDDEN_USERS {
        assert!(!export.contains(user), "{user} is in the export:\n{export}");
    }
    let ev = events(&export);

    // cwd /home/bob + ../alice/x: the runtime resolved /home/[USER]/x.
    assert_eq!(event(&ev, 3)["op"]["path"], "/home/[USER]/x");
    assert_eq!(str_arg(&ev, 3, 1), "../[USER]/x");
    assert_eq!(event(&ev, 3)["redacted"], true);
    // The same with a -y annotation, which import already redacted.
    assert_eq!(str_arg(&ev, 4, 1), "../[USER]/y");
    // Only the component in the user-name position: the file named like the user stays.
    assert_eq!(event(&ev, 5)["op"]["path"], "/home/[USER]/x");
    assert_eq!(str_arg(&ev, 5, 0), "../[USER]/x");
    // An absolute argument whose `..` moves a component under /home/: import already
    // redacts it lexically, so the export has nothing left to replace.
    assert_eq!(recorded(&b.doc, 8, 1), "/home/[USER]/../[USER]/z");
    assert_eq!(str_arg(&ev, 8, 1), "/home/[USER]/../[USER]/z");
    // A relative cwd component (chdir("/home") then chdir("dave")).
    assert_eq!(event(&ev, 10)["op"]["path"], "/home/[USER]");
    assert_eq!(str_arg(&ev, 10, 0), "[USER]");
    // A relative component under a directory descriptor (`4</Users>`).
    assert_eq!(str_arg(&ev, 12, 1), "[USER]/secret.db");

    // Unrelated components are never redacted, and events without a user name keep their
    // recorded arguments and flag.
    assert_eq!(str_arg(&ev, 6, 1), ".config/app/settings.conf");
    assert_eq!(event(&ev, 6)["redacted"], false);
    assert_eq!(str_arg(&ev, 7, 1), "docs/../notes.txt");
    assert_eq!(event(&ev, 7)["redacted"], false);
    assert_eq!(str_arg(&ev, 1, 0), "/usr/bin/app");
}

#[test]
fn without_redact_home_the_export_keeps_recorded_arguments() {
    let b = Bundle::verified(import_with(JOIN, false));
    let ev = events(&export_jsonl(&b.ctx()));
    assert_eq!(event(&ev, 3)["op"]["path"], "/home/alice/x");
    for e in &b.doc.events {
        let exported = event(&ev, e.seq);
        assert_eq!(
            exported["args"],
            serde_json::to_value(&e.args).unwrap(),
            "e{}",
            e.seq
        );
        assert_eq!(exported["redacted"], e.redacted, "e{}", e.seq);
    }
}

#[test]
fn redact_home_export_changes_only_user_name_components() {
    // Every exported argument equals the recorded one, except for components that became
    // `[USER]`: same component count, and each changed component is now `[USER]`.
    let b = Bundle::verified(import_with(JOIN, true));
    let ev = events(&export_jsonl(&b.ctx()));
    let mut changed = 0;
    for e in &b.doc.events {
        let exported = event(&ev, e.seq);
        for (i, a) in e.args.iter().enumerate() {
            let Arg::Str { v, .. } = a else {
                assert_eq!(exported["args"][i], serde_json::to_value(a).unwrap());
                continue;
            };
            let out = exported["args"][i]["v"].as_str().unwrap();
            let before: Vec<&str> = v.split('/').collect();
            let after: Vec<&str> = out.split('/').collect();
            assert_eq!(before.len(), after.len(), "{v} -> {out}");
            for (x, y) in before.iter().zip(&after) {
                if x != y {
                    assert_eq!(*y, "[USER]", "{v} -> {out}");
                    // `x` is the user of `../x/x` (cwd /home/bob).
                    assert!(HIDDEN_USERS.contains(x) || *x == "x", "{v} -> {out}");
                    changed += 1;
                }
            }
        }
    }
    // alice twice, x, dave and erin (carol, behind a `..` of an absolute argument, is
    // already redacted at import).
    assert_eq!(changed, 5);
}

/// Relative `AF_UNIX` socket paths under the known cwd `/home`: in a socket address and in
/// the `msg_name` of a `msghdr`; then one under `/srv`, which names no user.
const SOCK: &str = r#"100 execve("/usr/bin/app", ["app"], 0x7ffd /* 3 vars */) = 0
100 chdir("/home") = 0
100 socket(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC, 0) = 5
100 connect(5, {sa_family=AF_UNIX, sun_path="alice/agent.sock"}, 110) = -1 ENOENT (No such file or directory)
100 socket(AF_UNIX, SOCK_DGRAM|SOCK_CLOEXEC, 0) = 6
100 sendmsg(6, {msg_name={sa_family=AF_UNIX, sun_path="bob/s.sock"}, msg_namelen=110, msg_iov=[{iov_base="x", iov_len=1}], msg_iovlen=1, msg_controllen=0, msg_flags=0}, 0) = 1
100 chdir("/srv") = 0
100 connect(5, {sa_family=AF_UNIX, sun_path="run/app.sock"}, 110) = -1 ENOENT (No such file or directory)
100 exit_group(0) = ?
100 +++ exited with 0 +++
"#;

/// The `sun_path` field of the socket address argument of event `seq`; `msg_name` selects
/// the address inside a `msghdr`.
fn sun_path(events: &[Value], seq: u64, index: usize, msg_name: bool) -> String {
    let mut a = &event(events, seq)["args"][index];
    if msg_name {
        a = &a["v"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["k"] == "msg_name")
            .unwrap()["v"];
    }
    let f = a["v"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["k"] == "sun_path")
        .unwrap();
    f["v"]["v"].as_str().unwrap().to_string()
}

#[test]
fn relative_unix_socket_paths_are_exported_without_the_user_name() {
    let b = Bundle::verified(import_with(SOCK, true));
    let export = export_jsonl(&b.ctx());
    for user in ["alice", "bob"] {
        assert!(!export.contains(user), "{user} is in the export:\n{export}");
    }
    let ev = events(&export);
    assert_eq!(
        event(&ev, 4)["op"]["endpoint"],
        "unix:/home/[USER]/agent.sock"
    );
    assert_eq!(sun_path(&ev, 4, 1, false), "[USER]/agent.sock");
    assert_eq!(event(&ev, 4)["redacted"], true);
    assert_eq!(sun_path(&ev, 6, 1, true), "[USER]/s.sock");
    assert_eq!(event(&ev, 6)["redacted"], true);
    // A socket path without a user name keeps its recorded form.
    assert_eq!(event(&ev, 8)["op"]["endpoint"], "unix:/srv/run/app.sock");
    assert_eq!(sun_path(&ev, 8, 1, false), "run/app.sock");
    assert_eq!(event(&ev, 8)["redacted"], false);

    // The evidence keeps the recorded arguments, and without --redact-home so does the
    // export.
    let plain = Bundle::verified(import_with(SOCK, false));
    let ev = events(&export_jsonl(&plain.ctx()));
    assert_eq!(sun_path(&ev, 4, 1, false), "alice/agent.sock");
    assert_eq!(sun_path(&ev, 6, 1, true), "bob/s.sock");
}

#[test]
fn check_export_forbid_finds_no_user_name() {
    // The documented leak check agrees: none of the user names is in the export, in any
    // encoded form.
    if std::process::Command::new("python3")
        .arg("--version")
        .output()
        .map_or(true, |o| !o.status.success())
    {
        assert!(
            std::env::var("RUNFOIL_SKIP_PYTHON_TESTS").is_ok_and(|v| v == "1"),
            "python3 is required for this test (set RUNFOIL_SKIP_PYTHON_TESTS=1 to skip)"
        );
        return;
    }
    let b = Bundle::verified(import_with(JOIN, true));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("export.jsonl");
    std::fs::write(&path, export_jsonl(&b.ctx())).unwrap();
    let mut cmd = std::process::Command::new("python3");
    cmd.arg("-I").arg(repo_path("scripts/check-export.py"));
    for user in HIDDEN_USERS {
        cmd.arg("--forbid").arg(user);
    }
    let o = cmd.arg(&path).output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}

/// A program path relative to the cwd `/home/bob`: the process record's `executable` is a
/// copy of that recorded argument.
const RELATIVE_EXEC: &str = r#"100 execve("/usr/bin/sh", ["sh"], 0x7ffd /* 3 vars */) = 0
100 chdir("/home/bob") = 0
100 execve("../alice/bin/tool", ["tool"], 0x7ffd /* 3 vars */) = 0
100 exit_group(0) = ?
100 +++ exited with 0 +++
"#;

#[test]
fn relative_program_path_hides_the_user_in_process_records_and_tables() {
    let b = Bundle::verified(import_with(RELATIVE_EXEC, true));
    assert_eq!(
        b.doc.processes[0].executable.as_deref(),
        Some("../alice/bin/tool")
    );
    let ctx = b.ctx();
    let export = export_jsonl(&ctx);
    assert!(!export.contains("alice"), "{export}");
    let process = jsonl(&export)
        .into_iter()
        .find(|r| r["record"] == "process")
        .unwrap();
    assert_eq!(process["executable"], "../[USER]/bin/tool");
    assert_eq!(process["role"], "/usr/bin/sh>/home/[USER]/bin/tool");
    assert_eq!(str_arg(&events(&export), 3, 0), "../[USER]/bin/tool");

    // The report and inspect process tables show the same label.
    let report: Value = serde_json::from_str(&runfoil_report::report_json(&ctx)).unwrap();
    assert_eq!(
        report["processes"]["rows"][0]["executable"],
        "../[USER]/bin/tool"
    );
    for out in [
        runfoil_report::render_text(&ctx),
        runfoil_report::render_markdown(&ctx),
        runfoil_report::render_html(&ctx),
    ] {
        assert!(!out.contains("alice"), "{out}");
    }
    let i = runfoil_report::inspect(&b.evidence(), None).unwrap();
    let v: Value = serde_json::from_str(&runfoil_report::inspect_json(&i)).unwrap();
    assert_eq!(
        v["processes"]["rows"][0]["executable"],
        "../[USER]/bin/tool"
    );
    assert!(!runfoil_report::render_inspect_text(&i).contains("alice"));

    // Without --redact-home the recorded path is shown as recorded.
    let plain = Bundle::verified(import_with(RELATIVE_EXEC, false));
    let process = jsonl(&export_jsonl(&plain.ctx()))
        .into_iter()
        .find(|r| r["record"] == "process")
        .unwrap();
    assert_eq!(process["executable"], "../alice/bin/tool");
}
