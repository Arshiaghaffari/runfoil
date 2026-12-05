//! Test helpers: a hand-written builder for synthetic evidence documents (no parser
//! involved), fixture loading through the real importer, and output invariants.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::collections::BTreeSet;
use std::path::PathBuf;

use runfoil_analysis::diagnosis::{Diagnosis, Finding};
use runfoil_analysis::graph::Graph;
use runfoil_core::limits::{AnalysisLimits, ParseLimits};
use runfoil_core::*;
use runfoil_runtime::{Runtime, reconstruct};

/// Return value of a synthetic syscall.
pub enum R<'a> {
    Ok(i64),
    OkFd(i64, &'a str),
    Err(&'a str),
    Pending(&'a str),
    Attempted,
}

struct ProcSpec {
    id: String,
    pid: u32,
    generation: u32,
    tasks: Vec<u32>,
    parent: ParentLink,
}

/// Synthetic document builder.
#[derive(Default)]
pub struct Doc {
    procs: Vec<ProcSpec>,
    events: Vec<Event>,
    pub completeness: Option<Completeness>,
    pub accounting: Option<Accounting>,
}

impl Doc {
    pub fn new() -> Self {
        Self::default()
    }

    fn add_proc(&mut self, pid: u32, parent: ParentLink) -> String {
        let id = format!("p{}", self.procs.len() + 1);
        let generation = self.procs.iter().filter(|p| p.pid == pid).count() as u32;
        self.procs.push(ProcSpec {
            id: id.clone(),
            pid,
            generation,
            tasks: vec![pid],
            parent,
        });
        id
    }

    /// Process with an unknown parent.
    pub fn root(&mut self, pid: u32) -> String {
        self.add_proc(
            pid,
            ParentLink {
                process: None,
                relation: Relation::Unknown,
                event: None,
            },
        )
    }

    /// Process created by `clone_event` of `parent`.
    pub fn child(&mut self, pid: u32, parent: &str, clone_event: &str) -> String {
        self.add_proc(
            pid,
            ParentLink {
                process: Some(parent.to_string()),
                relation: Relation::Direct,
                event: Some(clone_event.to_string()),
            },
        )
    }

    /// Registers an extra (thread) task of `proc`.
    pub fn thread(&mut self, proc: &str, tid: u32) {
        if let Some(p) = self.procs.iter_mut().find(|p| p.id == proc) {
            p.tasks.push(tid);
        }
    }

    fn pid_of(&self, proc: &str) -> u32 {
        self.procs
            .iter()
            .find(|p| p.id == proc)
            .map(|p| p.pid)
            .unwrap_or(0)
    }

    fn push(
        &mut self,
        proc: &str,
        task: u32,
        kind: EventKind,
        name: &str,
        args: Vec<Arg>,
        ret: R,
    ) -> String {
        let seq = self.events.len() as u64 + 1;
        let id = format!("e{seq}");
        let (ret, outcome) = match ret {
            R::Ok(v) => (Some(rv(v, None, None)), Outcome::Completed),
            R::OkFd(v, p) => (Some(rv(v, Some(p), None)), Outcome::Completed),
            R::Err(e) => (Some(rv(-1, None, Some(e))), Outcome::Failed),
            R::Pending(e) => (Some(rv(-1, None, Some(e))), Outcome::Pending),
            R::Attempted => (None, Outcome::Attempted),
        };
        let outcome = if kind == EventKind::Syscall {
            outcome
        } else {
            Outcome::Completed
        };
        self.events.push(Event {
            id: id.clone(),
            seq,
            source: vec![SourceSpan {
                line: seq,
                byte_start: 0,
                byte_end: 0,
            }],
            task,
            process: proc.to_string(),
            timestamp: None,
            kind,
            family: Family::Other,
            name: name.to_string(),
            args,
            ret,
            outcome,
            duration_us: None,
            parse: ParseQuality::Complete,
            confidence: Confidence::Verified,
            redacted: false,
            notes: Vec::new(),
        });
        id
    }

    /// Syscall by the process leader.
    pub fn call(&mut self, proc: &str, name: &str, args: Vec<Arg>, ret: R) -> String {
        let task = self.pid_of(proc);
        self.push(proc, task, EventKind::Syscall, name, args, ret)
    }

    /// Syscall by a specific task of the process.
    pub fn call_task(
        &mut self,
        proc: &str,
        task: u32,
        name: &str,
        args: Vec<Arg>,
        ret: R,
    ) -> String {
        self.push(proc, task, EventKind::Syscall, name, args, ret)
    }

    /// Marks the last event partial with `note`.
    pub fn partial_last(&mut self, note: &str) {
        if let Some(e) = self.events.last_mut() {
            e.notes.push(note.to_string());
            e.parse = ParseQuality::Partial;
            e.confidence = Confidence::Unknown;
        }
    }

    pub fn exit(&mut self, proc: &str, code: i32) -> String {
        let task = self.pid_of(proc);
        self.push(
            proc,
            task,
            EventKind::Exit,
            "exit",
            vec![Arg::Int { v: code as i64 }],
            R::Ok(0),
        )
    }

    pub fn killed(&mut self, proc: &str, sig: &str) -> String {
        let task = self.pid_of(proc);
        self.push(
            proc,
            task,
            EventKind::Killed,
            "killed",
            vec![sym(sig)],
            R::Ok(0),
        )
    }

    pub fn signal(&mut self, proc: &str, sig: &str) -> String {
        let task = self.pid_of(proc);
        self.push(proc, task, EventKind::Signal, sig, vec![], R::Ok(0))
    }

    /// Signal delivery record with siginfo (`--- SIGTERM {si_signo=SIGTERM, si_code=SI_USER,
    /// si_pid=N} ---`); `pid` is omitted when `None`.
    pub fn signal_info(&mut self, proc: &str, sig: &str, code: &str, pid: Option<i64>) -> String {
        let task = self.pid_of(proc);
        let mut fields = vec![("si_signo", sym(sig)), ("si_code", sym(code))];
        if let Some(pid) = pid {
            fields.push(("si_pid", i(pid)));
        }
        self.push(
            proc,
            task,
            EventKind::Signal,
            sig,
            vec![st(fields)],
            R::Ok(0),
        )
    }

    /// Finished document; process records are derived from the events.
    pub fn build(&self) -> EvidenceDocument {
        let processes: Vec<ProcessRecord> = self
            .procs
            .iter()
            .map(|p| {
                let evs: Vec<&Event> = self.events.iter().filter(|e| e.process == p.id).collect();
                let exec_events: Vec<String> = evs
                    .iter()
                    .filter(|e| e.name == "execve" || e.name == "execveat")
                    .map(|e| e.id.clone())
                    .collect();
                let executable = evs
                    .iter()
                    .filter(|e| e.name == "execve" && e.outcome == Outcome::Completed)
                    .filter_map(|e| e.arg(0).and_then(Arg::as_str).map(str::to_string))
                    .next_back();
                let exit = evs
                    .iter()
                    .filter(|e| {
                        matches!(e.kind, EventKind::Exit | EventKind::Killed) && e.task == p.pid
                    })
                    .map(|e| ProcessExit {
                        kind: if e.kind == EventKind::Exit {
                            ExitKind::Exited
                        } else {
                            ExitKind::Killed
                        },
                        code: e
                            .arg(0)
                            .and_then(Arg::as_int)
                            .map(|c| c as i32)
                            .filter(|_| e.kind == EventKind::Exit),
                        signal: (e.kind == EventKind::Killed)
                            .then(|| {
                                e.arg(0)
                                    .and_then(|a| a.flag_names().first().map(|s| s.to_string()))
                            })
                            .flatten(),
                        core_dumped: false,
                        event: e.id.clone(),
                    })
                    .next_back();
                ProcessRecord {
                    id: p.id.clone(),
                    pid: p.pid,
                    generation: p.generation,
                    tasks: p.tasks.clone(),
                    parent: p.parent.clone(),
                    first_event: evs
                        .first()
                        .map(|e| e.id.clone())
                        .unwrap_or_else(|| "e1".into()),
                    last_event: evs
                        .last()
                        .map(|e| e.id.clone())
                        .unwrap_or_else(|| "e1".into()),
                    exec_events,
                    executable,
                    exit,
                }
            })
            .collect();
        let any_partial = self
            .events
            .iter()
            .any(|e| e.parse != ParseQuality::Complete);
        let any_no_exit = processes.iter().any(|p| p.exit.is_none());
        let mut reasons = Vec::new();
        if any_no_exit {
            reasons.push("process_without_exit".to_string());
        }
        if any_partial {
            reasons.push("partial_events".to_string());
        }
        reasons.sort();
        let completeness = self.completeness.clone().unwrap_or(Completeness {
            capture: if any_no_exit {
                CaptureCompleteness::Partial
            } else {
                CaptureCompleteness::Complete
            },
            parse: if any_partial {
                ParseCompleteness::Partial
            } else {
                ParseCompleteness::Complete
            },
            reasons,
        });
        let mut accounting = self.accounting.clone().unwrap_or_default();
        accounting.events_total = self.events.len() as u64;
        EvidenceDocument {
            format: "runfoil-evidence".into(),
            format_version: 1,
            capture: CaptureInfo {
                capture_id: "cap-0123456789abcdef".into(),
                source: SourceInfo {
                    kind: SourceKind::StraceImport,
                    name: None,
                    sha256: "0".repeat(64),
                    bytes: 0,
                },
                created_at: None,
                producer: Producer {
                    name: "runfoil".into(),
                    version: "0.1.0".into(),
                },
                timestamp_format: TimestampFormat::None,
                redaction: RedactionInfo {
                    profile: "runfoil-redact/1".into(),
                    payloads: true,
                    env_values: true,
                    home_paths: false,
                    redacted_values: 0,
                },
                completeness,
                live: None,
            },
            accounting,
            limits: ParseLimits::default(),
            warnings: vec![],
            processes,
            events: self.events.clone(),
        }
    }

    pub fn run(&self) -> (EvidenceDocument, Runtime) {
        let doc = self.build();
        let rt = reconstruct(&doc, &AnalysisLimits::default());
        (doc, rt)
    }

    /// Diagnosis with default limits; checks the output invariants.
    pub fn diagnose(&self) -> (EvidenceDocument, Diagnosis) {
        self.diagnose_with(&AnalysisLimits::default())
    }

    pub fn diagnose_with(&self, limits: &AnalysisLimits) -> (EvidenceDocument, Diagnosis) {
        let doc = self.build();
        let rt = reconstruct(&doc, limits);
        let d = runfoil_analysis::diagnose(&doc, &rt, limits);
        assert_diagnosis_valid(&doc, &d, limits);
        (doc, d)
    }

    /// Graph with default limits; checks the output invariants.
    pub fn graph(&self) -> (EvidenceDocument, Graph) {
        self.graph_with(&AnalysisLimits::default())
    }

    pub fn graph_with(&self, limits: &AnalysisLimits) -> (EvidenceDocument, Graph) {
        let doc = self.build();
        let rt = reconstruct(&doc, limits);
        let g = runfoil_analysis::graph::build(&doc, &rt, limits);
        assert_graph_valid(&doc, &g, limits);
        (doc, g)
    }
}

fn rv(value: i64, fd_path: Option<&str>, errno: Option<&str>) -> ReturnValue {
    ReturnValue {
        raw: value.to_string(),
        value: Some(value),
        errno: errno.map(str::to_string),
        errno_text: None,
        fd_path: fd_path.map(str::to_string),
        annotation: None,
    }
}

// ----- argument constructors ---------------------------------------------------------------

pub fn s(v: &str) -> Arg {
    Arg::Str {
        v: v.into(),
        truncated: false,
    }
}
pub fn i(v: i64) -> Arg {
    Arg::Int { v }
}
pub fn sym(v: &str) -> Arg {
    Arg::Sym { v: v.into() }
}
pub fn fl(v: &[&str]) -> Arg {
    Arg::Flags {
        v: v.iter().map(|s| s.to_string()).collect(),
    }
}
pub fn hex(v: &str) -> Arg {
    Arg::Hex { v: v.into() }
}
pub fn fdp(v: i64, path: &str) -> Arg {
    Arg::Fd {
        v,
        path: path.into(),
    }
}
pub fn null() -> Arg {
    sym("NULL")
}
pub fn cwd() -> Arg {
    sym("AT_FDCWD")
}
pub fn arr(v: Vec<Arg>) -> Arg {
    Arg::Array {
        v,
        truncated: false,
    }
}
pub fn st(fields: Vec<(&str, Arg)>) -> Arg {
    Arg::Struct {
        v: fields
            .into_iter()
            .map(|(k, v)| Field {
                k: if k.is_empty() {
                    None
                } else {
                    Some(k.to_string())
                },
                v,
            })
            .collect(),
        truncated: false,
    }
}
pub fn call(name: &str, args: Vec<Arg>) -> Arg {
    Arg::Call {
        name: name.into(),
        args,
    }
}
pub fn payload(len: u64) -> Arg {
    Arg::Redacted {
        reason: "payload".into(),
        len: Some(len),
    }
}
pub fn sin(addr: &str, port: i64) -> Arg {
    st(vec![
        ("sa_family", sym("AF_INET")),
        ("sin_port", call("htons", vec![i(port)])),
        ("sin_addr", call("inet_addr", vec![s(addr)])),
    ])
}
pub fn sin6(addr: &str, port: i64) -> Arg {
    st(vec![
        ("sa_family", sym("AF_INET6")),
        ("sin6_port", call("htons", vec![i(port)])),
        (
            "sin6_addr",
            call("inet_pton", vec![sym("AF_INET6"), s(addr)]),
        ),
    ])
}
pub fn sun(path: &str) -> Arg {
    st(vec![("sa_family", sym("AF_UNIX")), ("sun_path", s(path))])
}
pub fn execve_args(path: &str, argv: &[&str]) -> Vec<Arg> {
    vec![
        s(path),
        arr(argv.iter().map(|a| s(a)).collect()),
        Arg::Omitted {
            note: Some("3 vars".into()),
        },
    ]
}
pub fn clone_args(flags: &[&str]) -> Vec<Arg> {
    vec![null(), fl(flags), hex("0x7f0000000010")]
}
pub fn openat_args(path: &str, flags: &[&str]) -> Vec<Arg> {
    vec![cwd(), s(path), fl(flags)]
}
pub fn stat_args(path: &str) -> Vec<Arg> {
    vec![cwd(), s(path), hex("0x7ffc00000000"), i(0)]
}
pub fn write_args(fd: i64, len: u64) -> Vec<Arg> {
    vec![i(fd), payload(len), i(len as i64)]
}
pub fn read_args(fd: i64, len: u64) -> Vec<Arg> {
    vec![i(fd), payload(len), i(len as i64)]
}

/// A standard program start: `execve(path)` by a root process.
pub fn start(d: &mut Doc, pid: u32, path: &str) -> String {
    let p = d.root(pid);
    let name = path.rsplit('/').next().unwrap_or(path).to_string();
    d.call(&p, "execve", execve_args(path, &[&name]), R::Ok(0));
    p
}

// ----- fixtures ----------------------------------------------------------------------------

pub fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/acceptance")
}

pub fn fixture_bytes(name: &str) -> Vec<u8> {
    let p = fixture_dir().join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

pub fn import(bytes: &[u8]) -> EvidenceDocument {
    runfoil_strace::import_bytes(bytes, &runfoil_strace::ImportOptions::default())
}

pub fn analyze(doc: &EvidenceDocument) -> (Runtime, Diagnosis, Graph) {
    let limits = AnalysisLimits::default();
    let rt = reconstruct(doc, &limits);
    let d = runfoil_analysis::diagnose(doc, &rt, &limits);
    let g = runfoil_analysis::graph::build(doc, &rt, &limits);
    assert_diagnosis_valid(doc, &d, &limits);
    assert_graph_valid(doc, &g, &limits);
    (rt, d, g)
}

// ----- invariants --------------------------------------------------------------------------

pub fn assert_diagnosis_valid(doc: &EvidenceDocument, d: &Diagnosis, limits: &AnalysisLimits) {
    let ids: BTreeSet<&str> = doc.events.iter().map(|e| e.id.as_str()).collect();
    assert_eq!(d.format, "runfoil-diagnosis");
    assert_eq!(d.format_version, 1);
    assert_eq!(d.capture_id, doc.capture.capture_id);
    assert!(d.findings.len() <= limits.max_rendered_findings as usize);
    let mut seen = BTreeSet::new();
    for (n, f) in d.findings.iter().enumerate() {
        assert_eq!(f.rank as usize, n + 1, "ranks are 1-based and dense");
        assert!(seen.insert(f.id.clone()), "duplicate finding id {}", f.id);
        assert!(f.id.starts_with(&format!("{}@", f.rule_id)), "{}", f.id);
        if let Some(first) = f.supporting_events.first() {
            let base = f.id.split('#').next().unwrap();
            assert_eq!(base, format!("{}@{first}", f.rule_id));
        }
        assert!(f.supporting_events.len() <= limits.max_refs_per_finding as usize);
        assert!(f.supporting_events_total >= f.supporting_events.len() as u64);
        let mut uniq = BTreeSet::new();
        for e in &f.supporting_events {
            assert!(ids.contains(e.as_str()), "{} cites unknown {e}", f.id);
            assert!(uniq.insert(e.clone()), "{} cites {e} twice", f.id);
        }
        // After the anchor, supporting events are in event order.
        let seqs: Vec<u64> = f
            .supporting_events
            .iter()
            .skip(1)
            .map(|e| e[1..].parse::<u64>().unwrap())
            .collect();
        assert!(
            seqs.windows(2).all(|w| w[0] < w[1]),
            "{}: {:?}",
            f.id,
            f.supporting_events
        );
        for s in &f.symptoms {
            assert!(s.events.len() <= limits.max_refs_per_finding as usize);
            for e in &s.events {
                assert!(ids.contains(e.as_str()));
            }
        }
        match &f.root_cause {
            Some(rc) => {
                assert_eq!(f.kind, runfoil_analysis::diagnosis::FindingKind::Diagnosis);
                assert!(
                    matches!(
                        rc.confidence,
                        Confidence::Correlated | Confidence::Hypothesis
                    ),
                    "root cause confidence must never be verified/derived: {:?}",
                    rc.confidence
                );
            }
            None => assert_eq!(
                f.kind,
                runfoil_analysis::diagnosis::FindingKind::Observation
            ),
        }
        assert!(!f.statement.is_empty() && !f.title.is_empty() && !f.why_it_matters.is_empty());
        assert!(!f.next_steps.is_empty(), "{} has no next step", f.id);
        assert!(!f.alternatives.is_empty(), "{} has no alternatives", f.id);
        if f.outcome == Some(Outcome::Failed) {
            assert!(f.errno.is_some(), "{}: failed without errno", f.id);
        }
    }
    let total = d.findings.len() as u64 + d.suppressed.count;
    assert_eq!(d.suppressed.reason.is_some(), d.suppressed.count > 0);
    assert!(total >= d.findings.len() as u64);
}

pub fn assert_graph_valid(doc: &EvidenceDocument, g: &Graph, limits: &AnalysisLimits) {
    let ids: BTreeSet<&str> = doc.events.iter().map(|e| e.id.as_str()).collect();
    assert_eq!(g.format, "runfoil-graph");
    assert_eq!(g.format_version, 1);
    assert!(g.nodes.len() as u64 <= limits.max_graph_nodes);
    assert!(g.edges.len() as u64 <= limits.max_graph_edges);
    let nodes: BTreeSet<&str> = g.nodes.iter().map(|n| n.id.as_str()).collect();
    assert_eq!(nodes.len(), g.nodes.len(), "node ids unique");
    let mut sorted = g.nodes.clone();
    sorted.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.id.cmp(&b.id)));
    assert_eq!(sorted, g.nodes, "nodes sorted by kind then id");
    for (n, e) in g.edges.iter().enumerate() {
        assert_eq!(e.id, format!("ed{}", n + 1));
        assert!(
            nodes.contains(e.from.as_str()),
            "edge from unknown {}",
            e.from
        );
        assert!(nodes.contains(e.to.as_str()), "edge to unknown {}", e.to);
        assert!(e.event_count >= 1, "every edge anchored");
        assert!(e.events.len() as u64 <= e.event_count);
        assert!(e.events.len() <= limits.max_refs_per_finding as usize);
        if limits.max_refs_per_finding > 0 {
            assert!(!e.events.is_empty());
        }
        for ev in &e.events {
            assert!(ids.contains(ev.as_str()), "edge cites unknown {ev}");
        }
    }
    let mut sorted_notes = g.notes.clone();
    sorted_notes.sort();
    sorted_notes.dedup();
    assert_eq!(sorted_notes, g.notes);
}

/// Findings of `rule`.
pub fn of<'a>(d: &'a Diagnosis, rule: &str) -> Vec<&'a Finding> {
    d.findings.iter().filter(|f| f.rule_id == rule).collect()
}

/// The single finding of `rule`.
pub fn one<'a>(d: &'a Diagnosis, rule: &str) -> &'a Finding {
    let v = of(d, rule);
    assert_eq!(v.len(), 1, "expected one {rule}, got {:#?}", d.findings);
    v[0]
}
