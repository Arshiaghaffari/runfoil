//! Process labels in the report outputs: an exec whose program path the evidence records as
//! empty (`execveat(fd, "", ..., AT_EMPTY_PATH)`, as `fexecve` issues it) is labelled with
//! the image the runtime resolved from the descriptor, never with an empty string; and the
//! process table keeps the whole-lifetime image apart from the per-event images in `role`.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use common::*;
use runfoil_report::{inspect, inspect_json, render_html, render_markdown, render_text};
use serde_json::Value;

/// `fexecve` of a descriptor opened on a payload, then a credential-file open.
const FEXECVE: &str = r#"800 execve("/usr/bin/loader", ["loader"], 0x7ffd /* 1 vars */) = 0
800 openat(AT_FDCWD, "/tmp/.x/payload", O_RDONLY|O_CLOEXEC) = 3
800 execveat(3, "", ["payload"], 0x7ffd /* 1 vars */, AT_EMPTY_PATH) = 0
800 openat(AT_FDCWD, "/etc/shadow", O_RDONLY) = 4
800 exit_group(0) = ?
800 +++ exited with 0 +++
"#;

/// The same, but the descriptor was never opened in the trace: the image is unknown.
const FEXECVE_UNRESOLVED: &str = r#"810 execve("/usr/bin/loader", ["loader"], 0x7ffd /* 1 vars */) = 0
810 execveat(7, "", ["payload"], 0x7ffd /* 1 vars */, AT_EMPTY_PATH) = 0
810 exit_group(0) = ?
810 +++ exited with 0 +++
"#;

fn report_rows(b: &Bundle) -> Vec<Value> {
    let v: Value = serde_json::from_str(&runfoil_report::report_json(&b.ctx())).unwrap();
    v["processes"]["rows"].as_array().unwrap().clone()
}

fn export_processes(b: &Bundle) -> Vec<Value> {
    jsonl(&runfoil_report::export_jsonl(&b.ctx()))
        .into_iter()
        .filter(|r| r["record"] == "process")
        .collect()
}

fn inspect_rows(b: &Bundle) -> Vec<Value> {
    let i = inspect(&b.evidence(), None).unwrap();
    let v: Value = serde_json::from_str(&inspect_json(&i)).unwrap();
    v["processes"]["rows"].as_array().unwrap().clone()
}

/// The Markdown process-table cells of `p1`.
fn markdown_row(md: &str) -> Vec<String> {
    let line = md
        .lines()
        .find(|l| l.starts_with("| p1 |"))
        .expect("process row for p1");
    line.trim_matches('|')
        .split(" | ")
        .map(|c| md_unescape(c.trim()))
        .collect()
}

#[test]
fn empty_exec_path_is_labelled_with_the_resolved_image() {
    let b = Bundle::from_text(FEXECVE);
    // The evidence records the literal (empty) execveat path argument.
    assert_eq!(b.doc.processes[0].executable.as_deref(), Some(""));
    let resolved = "/tmp/.x/payload";

    let rows = report_rows(&b);
    assert_eq!(rows[0]["executable"], resolved);
    assert_eq!(rows[0]["role"], "/usr/bin/loader>/tmp/.x/payload");

    let exported = export_processes(&b);
    assert_eq!(exported[0]["executable"], resolved);

    let inspected = inspect_rows(&b);
    assert_eq!(inspected[0]["executable"], resolved);
    // The inspect summary still shows no roles.
    assert!(inspected[0]["role"].is_null());

    let ctx = b.ctx();
    let cells = markdown_row(&render_markdown(&ctx));
    // Process, PID, Gen, Parent, Executable, Role, ...
    assert_eq!(cells[4], resolved, "{cells:?}");
    let text = render_text(&ctx);
    let p1 = text
        .lines()
        .find(|l| l.trim_start().starts_with("p1 "))
        .unwrap();
    assert!(p1.contains(resolved), "{p1}");
    let html = render_html(&ctx);
    let row = html
        .lines()
        .find(|l| l.starts_with("<tr><td>p1</td>"))
        .expect("HTML process row for p1");
    assert!(row.contains("<td>/tmp/.x/payload</td>"), "{row}");
    assert!(!row.contains("<td></td>"), "{row}");
    let summary = runfoil_report::render_inspect_text(&inspect(&b.evidence(), None).unwrap());
    assert!(summary.contains(resolved), "{summary}");
}

/// An `execve` whose resumed half is orphaned: it completed, but its path is not recorded.
const ORPHAN_EXEC: &str = r#"900 execve("/usr/bin/sh", ["sh"], 0x7ffd /* 1 vars */) = 0
900 <... execve resumed>) = 0
900 exit_group(0) = ?
900 +++ exited with 0 +++
"#;

/// A child that never execs (it keeps its parent's image) and a failed exec.
const NO_OWN_EXEC: &str = r#"700 execve("/usr/bin/sup", ["sup"], 0x7ffd /* 1 vars */) = 0
700 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f) = 701
701 execve("/nonexistent", ["x"], 0x7ffd /* 1 vars */) = -1 ENOENT (No such file or directory)
701 exit_group(1) = ?
701 +++ exited with 1 +++
700 exit_group(0) = ?
700 +++ exited with 0 +++
"#;

/// The executable cell of process `id` in the text, Markdown and HTML reports and in the
/// inspect summary.
fn executable_cells(b: &Bundle, id: &str) -> [String; 4] {
    let ctx = b.ctx();
    let md = render_markdown(&ctx);
    let line = md
        .lines()
        .find(|l| l.starts_with(&format!("| {id} |")))
        .expect("markdown process row");
    let cells: Vec<String> = line
        .trim_matches('|')
        .split(" | ")
        .map(|c| md_unescape(c.trim()))
        .collect();
    let html = render_html(&ctx);
    let row = html
        .lines()
        .find(|l| l.starts_with(&format!("<tr><td>{id}</td>")))
        .expect("HTML process row");
    let html_cell = row
        .split("<td>")
        .nth(5)
        .unwrap()
        .trim_end_matches("</td>")
        .to_string();
    let text = render_text(&ctx);
    let text_row = text
        .lines()
        .find(|l| l.trim_start().starts_with(&format!("{id} ")))
        .unwrap()
        .to_string();
    let summary = runfoil_report::render_inspect_text(&inspect(&b.evidence(), None).unwrap());
    let summary_row = summary
        .lines()
        .find(|l| l.trim_start().starts_with(&format!("{id} ")))
        .unwrap()
        .to_string();
    [cells[4].clone(), html_cell, text_row, summary_row]
}

#[test]
fn unresolved_empty_exec_path_is_shown_as_unknown_not_empty() {
    let b = Bundle::from_text(FEXECVE_UNRESOLVED);
    assert_eq!(b.doc.processes[0].executable.as_deref(), Some(""));
    // JSON keeps `null`: the label is not a path.
    assert!(report_rows(&b)[0]["executable"].is_null());
    assert!(export_processes(&b)[0]["executable"].is_null());
    assert!(inspect_rows(&b)[0]["executable"].is_null());
    // The tables say the image is unknown, as the graph label does, instead of `-`
    // ("no exec of its own observed").
    let [md, html, text, summary] = executable_cells(&b, "p1");
    assert_eq!(md, "? (image unknown)");
    assert_eq!(html, "? (image unknown)");
    assert!(text.contains("  ? (image unknown)  "), "{text}");
    assert!(summary.contains("  ? (image unknown)  "), "{summary}");
}

#[test]
fn orphaned_exec_image_is_shown_as_unknown() {
    let b = Bundle::from_text(ORPHAN_EXEC);
    let p = &b.doc.processes[0];
    assert_eq!(p.executable, None, "{p:?}");
    assert_eq!(p.exec_events.len(), 2);
    assert!(report_rows(&b)[0]["executable"].is_null());
    let [md, html, text, summary] = executable_cells(&b, "p1");
    assert_eq!(md, "? (image unknown)");
    assert_eq!(html, "? (image unknown)");
    assert!(text.contains("  ? (image unknown)  "), "{text}");
    assert!(summary.contains("  ? (image unknown)  "), "{summary}");
}

#[test]
fn process_without_a_successful_exec_keeps_the_dash() {
    let b = Bundle::from_text(NO_OWN_EXEC);
    let child = b
        .doc
        .processes
        .iter()
        .find(|p| p.pid == 701)
        .expect("child record");
    assert_eq!(child.executable, None);
    let [md, html, text, summary] = executable_cells(&b, &child.id);
    assert_eq!(md, "-");
    assert_eq!(html, "-");
    assert!(!text.contains("image unknown"), "{text}");
    assert!(!summary.contains("image unknown"), "{summary}");
    // The parent's recorded image is unchanged.
    let [md, ..] = executable_cells(&b, "p1");
    assert_eq!(md, "/usr/bin/sup");
}

#[test]
fn recorded_executables_are_kept_as_recorded() {
    // A plain execve: the evidence's program path is shown unchanged everywhere.
    let b = Bundle::from_text(&fixture("notewell-good.strace"));
    let rows = report_rows(&b);
    let exported = export_processes(&b);
    let inspected = inspect_rows(&b);
    for (i, p) in b.doc.processes.iter().enumerate() {
        let want = p
            .executable
            .as_deref()
            .map_or(Value::Null, |e| Value::String(e.to_string()));
        assert_eq!(rows[i]["executable"], want);
        assert_eq!(exported[i]["executable"], want);
        assert_eq!(inspected[i]["executable"], want);
    }
}

#[test]
fn process_table_image_is_the_last_one_and_role_keeps_the_order() {
    // The process runs a dropper image first and exec's /usr/bin/ls afterwards: the table's
    // executable is the last image, and the role lists both in order, so a reader can tell
    // that the credential read happened under the earlier image.
    let trace = r#"500 execve("/tmp/.cache/dropper", ["dropper"], 0x7ffd /* 1 vars */) = 0
500 openat(AT_FDCWD, "/home/bob/.aws/credentials", O_RDONLY|O_CLOEXEC) = 3
500 read(3, "[default]\n", 4096) = 10
500 close(3) = 0
500 execve("/usr/bin/ls", ["ls"], 0x7ffd /* 1 vars */) = 0
500 exit_group(0) = ?
500 +++ exited with 0 +++
"#;
    let b = Bundle::from_text(trace);
    let rows = report_rows(&b);
    assert_eq!(rows[0]["executable"], "/usr/bin/ls");
    assert_eq!(rows[0]["role"], "/tmp/.cache/dropper>/usr/bin/ls");
    let cells = markdown_row(&render_markdown(&b.ctx()));
    assert_eq!(cells[4], "/usr/bin/ls");
    assert_eq!(cells[5], "/tmp/.cache/dropper>/usr/bin/ls");
}
