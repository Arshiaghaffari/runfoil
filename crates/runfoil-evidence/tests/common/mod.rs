//! Hand-built synthetic evidence documents for tests (no parser involved).
//!
//! The default document models a two-process run: the root process executes, fails to open
//! a configuration file (ENOENT), clones a child, waits for it (an unfinished/resumed pair
//! with two source spans), the child executes and exits 0, then the root exits 1.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};

use runfoil_core::digest;
use runfoil_core::ids;
use runfoil_core::limits::ParseLimits;
use runfoil_core::model::*;
use runfoil_core::redact::Redactor;
use runfoil_core::version::{EVIDENCE_FORMAT, EVIDENCE_FORMAT_VERSION, TOOL_NAME, TOOL_VERSION};
use runfoil_evidence::{Overwrite, manifest_path_for, write_bundle};

/// Dummy secret marker used by privacy tests.
pub const DUMMY_SECRET: &str = "RUNFOIL_DUMMY_SECRET_7f3a9c";

/// Parameters of the synthetic run.
#[derive(Debug, Clone)]
pub struct Spec {
    /// Root executable path.
    pub app: String,
    /// Child executable path.
    pub child_exe: String,
    /// Root PID.
    pub parent_pid: u32,
    /// Child PID.
    pub child_pid: u32,
    /// When false the trace ends early: the wait is unfinished at EOF and no process exits.
    pub complete: bool,
    /// Live capture instead of an import.
    pub live: bool,
    /// Creation time.
    pub created_at: Option<String>,
}

impl Default for Spec {
    fn default() -> Self {
        Self {
            app: "/usr/local/bin/demo-app".into(),
            child_exe: "/usr/bin/gzip".into(),
            parent_pid: 1000,
            child_pid: 1001,
            complete: true,
            live: false,
            created_at: None,
        }
    }
}

fn base(p: &str) -> String {
    p.rsplit('/').next().unwrap().to_string()
}

struct Raw {
    text: String,
    line: u64,
}

impl Raw {
    fn push(&mut self, s: &str) -> SourceSpan {
        let start = self.text.len() as u64;
        self.text.push_str(s);
        let end = self.text.len() as u64;
        self.text.push('\n');
        self.line += 1;
        SourceSpan {
            line: self.line,
            byte_start: start,
            byte_end: end,
        }
    }
}

fn ts(raw: &str) -> Option<Timestamp> {
    let (s, f) = raw.split_once('.').unwrap();
    let micros = s.parse::<i64>().unwrap() * 1_000_000 + f.parse::<i64>().unwrap();
    Some(Timestamp {
        raw: raw.to_string(),
        kind: TimestampKind::Epoch,
        micros: Some(micros),
    })
}

fn ret_ok(v: i64) -> Option<ReturnValue> {
    Some(ReturnValue {
        raw: v.to_string(),
        value: Some(v),
        errno: None,
        errno_text: None,
        fd_path: None,
        annotation: None,
    })
}

fn ret_err(errno: &str, text: &str) -> Option<ReturnValue> {
    Some(ReturnValue {
        raw: "-1".into(),
        value: Some(-1),
        errno: Some(errno.into()),
        errno_text: Some(text.into()),
        fd_path: None,
        annotation: None,
    })
}

fn ret_unknown() -> Option<ReturnValue> {
    Some(ReturnValue {
        raw: "?".into(),
        value: None,
        errno: None,
        errno_text: None,
        fd_path: None,
        annotation: None,
    })
}

fn s(v: &str) -> Arg {
    Arg::Str {
        v: v.into(),
        truncated: false,
    }
}

#[allow(clippy::too_many_arguments)]
fn event(
    seq: u64,
    spans: Vec<SourceSpan>,
    task: u32,
    process: &str,
    timestamp: &str,
    kind: EventKind,
    family: Family,
    name: &str,
    args: Vec<Arg>,
    ret: Option<ReturnValue>,
    outcome: Outcome,
    duration_us: Option<u64>,
) -> Event {
    Event {
        id: ids::event_id(seq),
        seq,
        source: spans,
        task,
        process: process.into(),
        timestamp: ts(timestamp),
        kind,
        family,
        name: name.into(),
        args,
        ret,
        outcome,
        duration_us,
        parse: ParseQuality::Complete,
        confidence: Confidence::Verified,
        redacted: false,
        notes: vec![],
    }
}

/// Builds the synthetic document for `spec`.
pub fn build(spec: &Spec) -> EvidenceDocument {
    let pp = spec.parent_pid;
    let cp = spec.child_pid;
    let app_base = base(&spec.app);
    let child_base = base(&spec.child_exe);
    let conf = format!("/etc/{app_base}/{app_base}.conf");
    let mut raw = Raw {
        text: String::new(),
        line: 0,
    };
    let mut events = Vec::new();
    let mut seq = 0u64;
    let mut next = || {
        seq += 1;
        seq
    };

    let l1 = raw.push(&format!(
        "{pp}  1700000000.000100 execve(\"{}\", [\"{app_base}\"], 0x7ffc00000000 /* 3 vars */) = 0 <0.000200>",
        spec.app
    ));
    let e_exec = next();
    let mut e = event(
        e_exec,
        vec![l1],
        pp,
        "p1",
        "1700000000.000100",
        EventKind::Syscall,
        Family::Process,
        "execve",
        vec![
            s(&spec.app),
            Arg::Array {
                v: vec![s(&app_base)],
                truncated: false,
            },
            Arg::Array {
                v: vec![Arg::Redacted {
                    reason: "env_value".into(),
                    len: Some(12),
                }],
                truncated: true,
            },
        ],
        ret_ok(0),
        Outcome::Completed,
        Some(200),
    );
    e.redacted = true;
    events.push(e);

    let l2 = raw.push(&format!(
        "{pp}  1700000000.000300 openat(AT_FDCWD, \"{conf}\", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory) <0.000010>"
    ));
    let e_open = next();
    events.push(event(
        e_open,
        vec![l2],
        pp,
        "p1",
        "1700000000.000300",
        EventKind::Syscall,
        Family::File,
        "openat",
        vec![
            Arg::Sym {
                v: "AT_FDCWD".into(),
            },
            s(&conf),
            Arg::Flags {
                v: vec!["O_RDONLY".into(), "O_CLOEXEC".into()],
            },
        ],
        ret_err("ENOENT", "No such file or directory"),
        Outcome::Failed,
        Some(10),
    ));

    let l3 = raw.push(&format!(
        "{pp}  1700000000.000400 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f0000000a10) = {cp} <0.000050>"
    ));
    let e_clone = next();
    events.push(event(
        e_clone,
        vec![l3],
        pp,
        "p1",
        "1700000000.000400",
        EventKind::Syscall,
        Family::Process,
        "clone",
        vec![Arg::Struct {
            v: vec![
                Field {
                    k: Some("child_stack".into()),
                    v: Arg::Sym { v: "NULL".into() },
                },
                Field {
                    k: Some("flags".into()),
                    v: Arg::Flags {
                        v: vec![
                            "CLONE_CHILD_CLEARTID".into(),
                            "CLONE_CHILD_SETTID".into(),
                            "SIGCHLD".into(),
                        ],
                    },
                },
                Field {
                    k: Some("child_tidptr".into()),
                    v: Arg::Hex {
                        v: "0x7f0000000a10".into(),
                    },
                },
            ],
            truncated: false,
        }],
        ret_ok(i64::from(cp)),
        Outcome::Completed,
        Some(50),
    ));

    let l4 = raw.push(&format!(
        "{pp}  1700000000.000450 wait4({cp},  <unfinished ...>"
    ));
    let e_wait = next();
    let wait_index = events.len();
    events.push(event(
        e_wait,
        vec![l4],
        pp,
        "p1",
        "1700000000.000450",
        EventKind::Syscall,
        Family::Process,
        "wait4",
        vec![Arg::Int { v: i64::from(cp) }],
        None,
        Outcome::Attempted,
        None,
    ));

    let l5 = raw.push(&format!(
        "{cp}  1700000000.000500 execve(\"{}\", [\"{child_base}\", \"-k\"], 0x7ffd00000000 /* 3 vars */) = 0 <0.000300>",
        spec.child_exe
    ));
    let e_child_exec = next();
    events.push(event(
        e_child_exec,
        vec![l5],
        cp,
        "p2",
        "1700000000.000500",
        EventKind::Syscall,
        Family::Process,
        "execve",
        vec![
            s(&spec.child_exe),
            Arg::Array {
                v: vec![s(&child_base), s("-k")],
                truncated: false,
            },
            Arg::Omitted {
                note: Some("3 vars".into()),
            },
        ],
        ret_ok(0),
        Outcome::Completed,
        Some(300),
    ));

    let mut p1_exit = None;
    let mut p2_exit = None;
    let mut p1_last = ids::event_id(e_wait);
    let mut p2_last = ids::event_id(e_child_exec);
    let mut warnings = Vec::new();

    if spec.complete {
        let l6 = raw.push(&format!("{cp}  1700000000.000900 exit_group(0) = ?"));
        let e_cexit = next();
        events.push(event(
            e_cexit,
            vec![l6],
            cp,
            "p2",
            "1700000000.000900",
            EventKind::Syscall,
            Family::Process,
            "exit_group",
            vec![Arg::Int { v: 0 }],
            ret_unknown(),
            Outcome::Attempted,
            None,
        ));
        let l7 = raw.push(&format!("{cp}  1700000000.001000 +++ exited with 0 +++"));
        let e_cdone = next();
        events.push(event(
            e_cdone,
            vec![l7],
            cp,
            "p2",
            "1700000000.001000",
            EventKind::Exit,
            Family::Process,
            "exit",
            vec![],
            None,
            Outcome::Completed,
            None,
        ));
        p2_last = ids::event_id(e_cdone);
        p2_exit = Some(ProcessExit {
            kind: ExitKind::Exited,
            code: Some(0),
            signal: None,
            core_dumped: false,
            event: ids::event_id(e_cdone),
        });

        let l8 = raw.push(&format!(
            "{pp}  1700000000.001100 <... wait4 resumed>[{{WIFEXITED(s) && WEXITSTATUS(s) == 0}}], 0, NULL) = {cp} <0.000650>"
        ));
        let w = &mut events[wait_index];
        w.source.push(l8);
        w.args.extend([
            Arg::Array {
                v: vec![Arg::Expr {
                    v: "{WIFEXITED(s) && WEXITSTATUS(s) == 0}".into(),
                }],
                truncated: false,
            },
            Arg::Int { v: 0 },
            Arg::Sym { v: "NULL".into() },
        ]);
        w.ret = ret_ok(i64::from(cp));
        w.outcome = Outcome::Completed;
        w.duration_us = Some(650);

        let l9 = raw.push(&format!("{pp}  1700000000.001200 exit_group(1) = ?"));
        let e_pexit = next();
        events.push(event(
            e_pexit,
            vec![l9],
            pp,
            "p1",
            "1700000000.001200",
            EventKind::Syscall,
            Family::Process,
            "exit_group",
            vec![Arg::Int { v: 1 }],
            ret_unknown(),
            Outcome::Attempted,
            None,
        ));
        let l10 = raw.push(&format!("{pp}  1700000000.001300 +++ exited with 1 +++"));
        let e_pdone = next();
        events.push(event(
            e_pdone,
            vec![l10],
            pp,
            "p1",
            "1700000000.001300",
            EventKind::Exit,
            Family::Process,
            "exit",
            vec![],
            None,
            Outcome::Completed,
            None,
        ));
        p1_last = ids::event_id(e_pdone);
        p1_exit = Some(ProcessExit {
            kind: ExitKind::Exited,
            code: Some(1),
            signal: None,
            core_dumped: false,
            event: ids::event_id(e_pdone),
        });
    } else {
        let w = &mut events[wait_index];
        w.parse = ParseQuality::Partial;
        w.confidence = Confidence::Unknown;
        w.notes = vec!["unfinished_at_eof".into()];
        warnings.push(Warning {
            code: "unfinished_at_eof".into(),
            line: Some(4),
            message: "call was still unfinished at end of input".into(),
        });
    }

    let sha = digest::sha256_hex(raw.text.as_bytes());
    let len = raw.text.len() as u64;
    let n_events = events.len() as u64;
    let n_partial = events
        .iter()
        .filter(|e| e.parse == ParseQuality::Partial)
        .count() as u64;
    let resumed = events.iter().filter(|e| e.source.len() == 2).count() as u64;

    let completeness = if spec.complete {
        Completeness {
            capture: CaptureCompleteness::Complete,
            parse: ParseCompleteness::Complete,
            reasons: vec![],
        }
    } else {
        Completeness {
            capture: CaptureCompleteness::Partial,
            parse: ParseCompleteness::Partial,
            reasons: vec![
                "partial_events".into(),
                "process_without_exit".into(),
                "unfinished_at_eof".into(),
            ],
        }
    };

    let live = spec.live.then(|| LiveCaptureInfo {
        argv: vec![spec.app.clone()],
        completion: if spec.complete {
            CompletionReason::ChildExited
        } else {
            CompletionReason::Timeout
        },
        child_exit: Some(match &p1_exit {
            Some(x) => ChildExit {
                kind: ExitKind::Exited,
                code: x.code,
                signal: None,
                event: Some(x.event.clone()),
            },
            None => ChildExit {
                kind: ExitKind::Unknown,
                code: None,
                signal: None,
                event: None,
            },
        }),
        wall_time_ms: 15,
        timeout_ms: Some(60_000),
        max_trace_bytes: 64 * 1024 * 1024,
        tracer_version: Some("6.8".into()),
        tracer_options: vec![
            "-f".into(),
            "-ttt".into(),
            "-T".into(),
            "-y".into(),
            "-s".into(),
            "256".into(),
        ],
        platform: Platform {
            os: "linux".into(),
            arch: "x86_64".into(),
        },
    });

    let redaction = {
        let mut info = Redactor::new(Default::default()).info();
        info.redacted_values = 1;
        info
    };
    let limits = ParseLimits::default();
    EvidenceDocument {
        format: EVIDENCE_FORMAT.into(),
        format_version: EVIDENCE_FORMAT_VERSION,
        capture: CaptureInfo {
            capture_id: ids::derive_capture_id(&sha, &limits, &redaction).unwrap(),
            source: SourceInfo {
                kind: if spec.live {
                    SourceKind::LiveCapture
                } else {
                    SourceKind::StraceImport
                },
                name: (!spec.live).then(|| format!("{app_base}.strace")),
                sha256: sha,
                bytes: len,
            },
            created_at: spec.created_at.clone(),
            producer: Producer {
                name: TOOL_NAME.into(),
                version: TOOL_VERSION.into(),
            },
            timestamp_format: TimestampFormat::Epoch,
            redaction,
            completeness,
            live,
        },
        accounting: Accounting {
            input_bytes: Some(len),
            bytes_read: len,
            input_lines: raw.line,
            blank_lines: 0,
            lines_parsed: raw.line,
            tracer_message_lines: 0,
            lines_malformed: 0,
            lines_dropped: 0,
            events_total: n_events,
            events_complete: n_events - n_partial,
            events_partial: n_partial,
            events_unknown_syscall: 0,
            events_dropped: 0,
            resumed_pairs: resumed,
            warnings_total: warnings.len() as u64,
            warnings_retained: warnings.len() as u64,
            truncated: false,
            stop_reason: StopReason::Eof,
        },
        limits,
        warnings,
        processes: vec![
            ProcessRecord {
                id: "p1".into(),
                pid: pp,
                generation: 0,
                tasks: vec![pp],
                parent: ParentLink {
                    process: None,
                    relation: Relation::Unknown,
                    event: None,
                },
                first_event: ids::event_id(e_exec),
                last_event: p1_last,
                exec_events: vec![ids::event_id(e_exec)],
                executable: Some(spec.app.clone()),
                exit: p1_exit,
            },
            ProcessRecord {
                id: "p2".into(),
                pid: cp,
                generation: 0,
                tasks: vec![cp],
                parent: ParentLink {
                    process: Some("p1".into()),
                    relation: Relation::Direct,
                    event: Some(ids::event_id(e_clone)),
                },
                first_event: ids::event_id(e_child_exec),
                last_event: p2_last,
                exec_events: vec![ids::event_id(e_child_exec)],
                executable: Some(spec.child_exe.clone()),
                exit: p2_exit,
            },
        ],
        events,
    }
}

/// The default complete two-process document.
pub fn two_process_doc() -> EvidenceDocument {
    build(&Spec::default())
}

/// A valid partial document (trace ended early).
pub fn partial_doc() -> EvidenceDocument {
    build(&Spec {
        complete: false,
        ..Spec::default()
    })
}

/// Writes a committed bundle `<dir>/<name>` and returns the evidence path.
pub fn bundle(dir: &Path, name: &str, doc: &EvidenceDocument) -> PathBuf {
    let ev = dir.join(name);
    write_bundle(&ev, doc, Overwrite::Refuse).unwrap();
    ev
}

/// Recommits `doc` over an existing bundle (recomputes digest, length and counts).
pub fn recommit(ev: &Path, doc: &EvidenceDocument) {
    write_bundle(ev, doc, Overwrite::Replace).unwrap();
}

/// Overwrites the manifest of `ev` with raw bytes.
pub fn put_manifest(ev: &Path, bytes: &[u8]) {
    fs::write(manifest_path_for(ev), bytes).unwrap();
}

/// Reads the manifest of `ev` as a JSON value.
pub fn manifest_json(ev: &Path) -> serde_json::Value {
    serde_json::from_slice(&fs::read(manifest_path_for(ev)).unwrap()).unwrap()
}

/// Writes a JSON value as the manifest of `ev`.
pub fn put_manifest_json(ev: &Path, v: &serde_json::Value) {
    put_manifest(ev, &serde_json::to_vec_pretty(v).unwrap());
}

/// Re-derives the capture ID after a test changed the source digest, limits or redaction
/// policy, as an honest producer would.
pub fn rederive_capture_id(doc: &mut EvidenceDocument) {
    doc.capture.capture_id = ids::derive_capture_id(
        &doc.capture.source.sha256,
        &doc.limits,
        &doc.capture.redaction,
    )
    .unwrap();
}

/// Removes event `id` from `doc` and fixes the event accounting (not the references).
pub fn remove_event(doc: &mut EvidenceDocument, id: &str) {
    let pos = doc.events.iter().position(|e| e.id == id).unwrap();
    let ev = doc.events.remove(pos);
    doc.accounting.events_total -= 1;
    match ev.parse {
        ParseQuality::Complete => doc.accounting.events_complete -= 1,
        ParseQuality::Partial => doc.accounting.events_partial -= 1,
        ParseQuality::UnknownSyscall => doc.accounting.events_unknown_syscall -= 1,
    }
}

/// Sorted, de-duplicated error classes of a report.
pub fn classes(r: &runfoil_evidence::VerifyReport) -> Vec<runfoil_evidence::ErrorClass> {
    let mut v: Vec<_> = r.errors.iter().map(|e| e.class).collect();
    v.sort();
    v.dedup();
    v
}

/// Path of a file in the repository's `schemas/` directory.
pub fn schema_path(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas")
        .join(rel)
}

/// A named in-place edit of a JSON value.
pub type JsonEdit<'a> = Box<dyn Fn(&mut serde_json::Value) + 'a>;

/// A named in-place edit of a document.
pub type DocEdit<'a> = Box<dyn Fn(&mut EvidenceDocument) + 'a>;
