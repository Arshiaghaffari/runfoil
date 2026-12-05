//! JSON Schemas (draft 2020-12) for the report (`runfoil-report/1`) and the JSONL export
//! (`runfoil-export/1`), and their examples.
//!
//! The examples in `schemas/examples/` are generated from a neutral synthetic trace by
//! running this test with `RUNFOIL_BLESS_EXAMPLES=1`; without it they are checked: they must
//! validate and equal what this build generates (so a format change cannot go unnoticed).
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use std::fs;
use std::path::PathBuf;

use common::*;
use runfoil_core::io::{Overwrite, write_file};
use runfoil_report::{ReportContext, export_jsonl, report_json};
use serde_json::Value;

const REPORT_SCHEMA: &str = "report.v1.schema.json";
const EXPORT_SCHEMA: &str = "export.v1.schema.json";
const REPORT_EXAMPLE: &str = "examples/report.v1.example.json";
const EXPORT_EXAMPLE: &str = "examples/export.v1.example.jsonl";

fn schema_path(rel: &str) -> PathBuf {
    repo_path("schemas").join(rel)
}

fn load(rel: &str) -> Value {
    let p = schema_path(rel);
    serde_json::from_slice(&fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display())))
        .unwrap()
}

fn validator(rel: &str) -> jsonschema::Validator {
    let schema = load(rel);
    assert!(
        jsonschema::draft202012::meta::is_valid(&schema),
        "{rel} is not a valid draft 2020-12 schema"
    );
    jsonschema::draft202012::new(&schema).unwrap()
}

fn errors(v: &jsonschema::Validator, instance: &Value) -> Vec<String> {
    v.iter_errors(instance)
        .map(|e| format!("{} at {}", e, e.instance_path()))
        .collect()
}

fn assert_valid(v: &jsonschema::Validator, instance: &Value, what: &str) {
    let errs = errors(v, instance);
    assert!(errs.is_empty(), "{what}: {errs:#?}");
}

fn assert_invalid(v: &jsonschema::Validator, instance: &Value, what: &str) {
    assert!(!errors(v, instance).is_empty(), "{what} must be rejected");
}

/// Neutral synthetic service (no fixture involved): a refused connection, a new state file,
/// a missing configuration file, a helper child, an error message and exit status 78.
pub fn sample_trace(config_ok: bool) -> String {
    let conf = if config_ok {
        "4100  1700000000.100900 openat(AT_FDCWD, \"/etc/sample/sampled.conf\", O_RDONLY|O_CLOEXEC) = 4</etc/sample/sampled.conf> <0.000012>\n"
    } else {
        "4100  1700000000.100900 openat(AT_FDCWD, \"/etc/sample/sampled.conf\", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory) <0.000012>\n"
    };
    let connect = if config_ok {
        "= 0 <0.000030>"
    } else {
        "= -1 ECONNREFUSED (Connection refused) <0.000030>"
    };
    let tail = if config_ok {
        "4100  1700000000.101800 exit_group(0) = ?\n4100  1700000000.101900 +++ exited with 0 +++\n"
    } else {
        "4100  1700000000.101700 write(2</dev/pts/0>, \"sampled: missing configuration\\n\", 31) = 31 <0.000010>\n\
         4100  1700000000.101800 exit_group(78) = ?\n4100  1700000000.101900 +++ exited with 78 +++\n"
    };
    format!(
        "4100  1700000000.100000 execve(\"/opt/sample/bin/sampled\", [\"sampled\", \"--config\", \"/etc/sample/sampled.conf\"], 0x7ffd00000000 /* 8 vars */) = 0 <0.000300>\n\
         4100  1700000000.100100 openat(AT_FDCWD, \"/etc/ld.so.cache\", O_RDONLY|O_CLOEXEC) = 3</etc/ld.so.cache> <0.000010>\n\
         4100  1700000000.100200 close(3</etc/ld.so.cache>) = 0 <0.000004>\n\
         4100  1700000000.100300 socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC, IPPROTO_TCP) = 3<TCP:[1001]> <0.000010>\n\
         4100  1700000000.100400 connect(3<TCP:[1001]>, {{sa_family=AF_INET, sin_port=htons(6379), sin_addr=inet_addr(\"127.0.0.1\")}}, 16) {connect}\n\
         4100  1700000000.100500 close(3<TCP:[1001]>) = 0 <0.000004>\n\
         4100  1700000000.100600 openat(AT_FDCWD, \"/var/lib/sample/state.db\", O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC, 0600) = 3</var/lib/sample/state.db> <0.000020>\n\
         4100  1700000000.100700 write(3</var/lib/sample/state.db>, \"state\", 5) = 5 <0.000010>\n\
         4100  1700000000.100800 close(3</var/lib/sample/state.db>) = 0 <0.000004>\n\
         {conf}\
         4100  1700000000.101000 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f0000000a10) = 4101 <0.000100>\n\
         4100  1700000000.101100 wait4(4101,  <unfinished ...>\n\
         4101  1700000000.101200 execve(\"/usr/bin/true\", [\"true\"], 0x7ffd00000000 /* 8 vars */) = 0 <0.000200>\n\
         4101  1700000000.101300 exit_group(0) = ?\n\
         4101  1700000000.101400 +++ exited with 0 +++\n\
         4100  1700000000.101500 <... wait4 resumed>[{{WIFEXITED(s) && WEXITSTATUS(s) == 0}}], 0, NULL) = 4101 <0.000400>\n\
         4100  1700000000.101600 --- SIGCHLD {{si_signo=SIGCHLD, si_code=CLD_EXITED, si_pid=4101, si_uid=1000, si_status=0, si_utime=0, si_stime=0}} ---\n\
         {tail}"
    )
}

fn sample() -> Full {
    Full::new(&sample_trace(true), &sample_trace(false))
}

fn bless() -> bool {
    std::env::var("RUNFOIL_BLESS_EXAMPLES").is_ok_and(|v| v == "1")
}

fn check_or_bless(rel: &str, generated: &str) {
    let p = schema_path(rel);
    if bless() {
        write_file(&p, generated.as_bytes(), Overwrite::Replace).unwrap();
        // `write_file` creates private (0600) files; a committed example is world-readable
        // like every other file in `schemas/examples/`.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        }
        return;
    }
    let on_disk = fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    assert_eq!(
        on_disk, generated,
        "{rel} is out of date; regenerate with RUNFOIL_BLESS_EXAMPLES=1"
    );
}

fn validate_export(v: &jsonschema::Validator, export: &str, what: &str) -> Vec<Value> {
    let recs = jsonl(export);
    for (i, r) in recs.iter().enumerate() {
        assert_valid(v, r, &format!("{what} line {}", i + 1));
    }
    recs
}

#[test]
fn schemas_are_valid_draft_2020_12() {
    let _ = validator(REPORT_SCHEMA);
    let _ = validator(EXPORT_SCHEMA);
}

#[test]
fn examples_validate_and_match_this_build() {
    let s = sample();
    let ctx = s.ctx();
    let report = report_json(&ctx);
    let export = export_jsonl(&ctx);
    // The sample exercises every section of the report.
    let v: Value = serde_json::from_str(&report).unwrap();
    for key in ["graph", "baseline", "diff", "fingerprint"] {
        assert!(!v[key].is_null(), "sample report lacks {key}");
    }
    assert!(!v["findings"]["items"].as_array().unwrap().is_empty());
    check_or_bless(REPORT_EXAMPLE, &report);
    check_or_bless(EXPORT_EXAMPLE, &export);

    let rv = validator(REPORT_SCHEMA);
    let example: Value =
        serde_json::from_str(&fs::read_to_string(schema_path(REPORT_EXAMPLE)).unwrap()).unwrap();
    assert_valid(&rv, &example, REPORT_EXAMPLE);
    let ev = validator(EXPORT_SCHEMA);
    let recs = validate_export(
        &ev,
        &fs::read_to_string(schema_path(EXPORT_EXAMPLE)).unwrap(),
        EXPORT_EXAMPLE,
    );
    let kinds: Vec<&str> = recs.iter().map(|r| r["record"].as_str().unwrap()).collect();
    for k in [
        "header",
        "process",
        "event",
        "finding",
        "accounting",
        "trailer",
    ] {
        assert!(kinds.contains(&k), "example export lacks a {k} record");
    }
}

fn fixture_contexts() -> Vec<(String, Bundle)> {
    let mut v = Vec::new();
    for name in [
        "notewell-good.strace",
        "notewell-good-renumbered.strace",
        "notewell-changed.strace",
    ] {
        v.push((name.to_string(), Bundle::from_text(&fixture(name))));
        v.push((
            format!("{name} (unverified)"),
            Bundle::unverified(import(&fixture(name))),
        ));
    }
    v
}

#[test]
fn fixture_outputs_validate() {
    let rv = validator(REPORT_SCHEMA);
    let ev = validator(EXPORT_SCHEMA);
    for (what, b) in fixture_contexts() {
        let ctx = b.ctx();
        let report: Value = serde_json::from_str(&report_json(&ctx)).unwrap();
        assert_valid(&rv, &report, &what);
        validate_export(&ev, &export_jsonl(&ctx), &what);
    }
    let full = Full::new(
        &fixture("notewell-good.strace"),
        &fixture("notewell-changed.strace"),
    );
    let ctx = full.ctx();
    let report: Value = serde_json::from_str(&report_json(&ctx)).unwrap();
    assert_valid(&rv, &report, "full changed report");
    validate_export(&ev, &export_jsonl(&ctx), "full changed export");
}

#[test]
fn live_capture_and_partial_outputs_validate() {
    let rv = validator(REPORT_SCHEMA);
    let ev = validator(EXPORT_SCHEMA);
    // Truncated trace: an unfinished call at EOF and a process without exit.
    let text = "300  1700000000.000001 execve(\"/bin/x\", [\"x\"], 0x1 /* 1 vars */) = 0 <0.000010>\n\
                300  1700000000.000002 read(0,  <unfinished ...>\n\
                garbage line that is not strace\n";
    let mut doc = import(text);
    doc.capture.source.kind = runfoil_core::SourceKind::LiveCapture;
    doc.capture.live = Some(runfoil_core::LiveCaptureInfo {
        argv: vec!["x".into()],
        completion: runfoil_core::CompletionReason::Timeout,
        child_exit: None,
        wall_time_ms: 1000,
        timeout_ms: Some(1000),
        max_trace_bytes: 1 << 20,
        tracer_version: Some("6.8".into()),
        tracer_options: vec!["-f".into(), "-ttt".into()],
        platform: runfoil_core::Platform {
            os: "linux".into(),
            arch: "x86_64".into(),
        },
    });
    let b = Bundle::verified(doc);
    let ctx = b.ctx();
    let report: Value = serde_json::from_str(&report_json(&ctx)).unwrap();
    assert_valid(&rv, &report, "partial live report");
    assert_eq!(report["environment"]["live"]["platform"]["os"], "linux");
    assert_eq!(report["coverage"]["capture"], "partial");
    let recs = validate_export(&ev, &export_jsonl(&ctx), "partial live export");
    assert_eq!(recs[0]["live"]["completion"], "timeout");
}

#[test]
fn empty_exec_path_outputs_validate_and_an_empty_executable_is_rejected() {
    // `fexecve` (execveat with an empty path and AT_EMPTY_PATH): the evidence records the
    // empty program path, the outputs show the resolved image, and the schemas refuse an
    // empty executable.
    let trace = "800 execve(\"/usr/bin/loader\", [\"loader\"], 0x7ffd /* 1 vars */) = 0\n\
                 800 openat(AT_FDCWD, \"/tmp/.x/payload\", O_RDONLY|O_CLOEXEC) = 3\n\
                 800 execveat(3, \"\", [\"payload\"], 0x7ffd /* 1 vars */, AT_EMPTY_PATH) = 0\n\
                 800 exit_group(0) = ?\n800 +++ exited with 0 +++\n";
    let b = Bundle::from_text(trace);
    assert_eq!(b.doc.processes[0].executable.as_deref(), Some(""));
    let rv = validator(REPORT_SCHEMA);
    let ev = validator(EXPORT_SCHEMA);
    let ctx = b.ctx();
    let report: Value = serde_json::from_str(&report_json(&ctx)).unwrap();
    assert_valid(&rv, &report, "fexecve report");
    assert_eq!(
        report["processes"]["rows"][0]["executable"],
        "/tmp/.x/payload"
    );
    let recs = validate_export(&ev, &export_jsonl(&ctx), "fexecve export");
    let process = recs.iter().find(|r| r["record"] == "process").unwrap();
    assert_eq!(process["executable"], "/tmp/.x/payload");

    let mut bad = report.clone();
    bad["processes"]["rows"][0]["executable"] = Value::from("");
    assert_invalid(&rv, &bad, "report process row with an empty executable");
    let mut bad = process.clone();
    bad["executable"] = Value::from("");
    assert_invalid(&ev, &bad, "export process with an empty executable");
    // Unknown stays expressible as null.
    let mut unknown = process.clone();
    unknown["executable"] = Value::Null;
    assert_valid(&ev, &unknown, "export process with an unknown executable");
}

#[test]
fn schemas_reject_malformed_records() {
    let rv = validator(REPORT_SCHEMA);
    let ev = validator(EXPORT_SCHEMA);
    let s = sample();
    let ctx: ReportContext<'_> = s.ctx();
    let report: Value = serde_json::from_str(&report_json(&ctx)).unwrap();

    let mut bad = report.clone();
    bad["format_version"] = Value::from(2);
    assert_invalid(&rv, &bad, "report format_version 2");
    let mut bad = report.clone();
    bad.as_object_mut().unwrap().remove("verification");
    assert_invalid(&rv, &bad, "report without verification");
    let mut bad = report.clone();
    bad["unexpected"] = Value::from(1);
    assert_invalid(&rv, &bad, "report with an unknown field");
    let mut bad = report.clone();
    bad["verification"]["status"] = Value::from("trusted");
    assert_invalid(&rv, &bad, "report with an unknown verification status");
    let mut bad = report.clone();
    bad["findings"]["items"][0]["confidence"] = Value::from("certain");
    assert_invalid(&rv, &bad, "finding with an unknown confidence");

    let recs = jsonl(&export_jsonl(&ctx));
    let event = recs
        .iter()
        .find(|r| r["record"] == "event")
        .unwrap()
        .clone();
    let mut bad = event.clone();
    bad.as_object_mut().unwrap().remove("source");
    assert_invalid(&ev, &bad, "event without source spans");
    let mut bad = event.clone();
    bad["source"] = Value::Array(vec![]);
    assert_invalid(&ev, &bad, "event with no span");
    let mut bad = event.clone();
    bad["ref"] = Value::from("e1");
    assert_invalid(&ev, &bad, "event with an unqualified ref");
    let mut bad = event.clone();
    bad["schema"] = Value::from("runfoil-export/2");
    assert_invalid(&ev, &bad, "unknown export schema version");
    let mut bad = event.clone();
    bad["raw_line"] = Value::from("4100 openat(...)");
    assert_invalid(&ev, &bad, "event with an extra raw_line field");
    let mut bad = event;
    bad["record"] = Value::from("unknown");
    assert_invalid(&ev, &bad, "unknown record type");
    let header = recs[0].clone();
    let mut bad = header.clone();
    bad["verification"]["status"] = Value::from("maybe");
    assert_invalid(&ev, &bad, "header with an unknown status");
    let mut bad = header;
    bad.as_object_mut().unwrap().remove("capture_id");
    assert_invalid(&ev, &bad, "header without capture_id");
    let trailer = recs.last().unwrap().clone();
    let mut bad = trailer;
    bad["counts"]["header"] = Value::from(2);
    assert_invalid(&ev, &bad, "trailer counting two headers");
}
