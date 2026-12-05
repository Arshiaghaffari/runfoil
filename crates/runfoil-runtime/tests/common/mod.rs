//! Hand-written builder for synthetic evidence documents (no parser involved).
#![allow(dead_code)]

use runfoil_core::limits::{AnalysisLimits, ParseLimits};
use runfoil_core::*;
use runfoil_runtime::{Op, OpKind, Runtime, reconstruct};

/// Return value of a synthetic syscall.
pub enum R<'a> {
    /// Success with a value.
    Ok(i64),
    /// Success returning a descriptor annotated by `-y`.
    OkFd(i64, &'a str),
    /// Success with a return annotation (`= 1 ([{fd=3, revents=POLLOUT}])`).
    OkAnn(i64, &'a str),
    /// Failure with an errno.
    Err(&'a str),
    /// In-progress result (e.g. `EINPROGRESS`).
    Pending(&'a str),
    /// No result recorded (unfinished / non-returning).
    Attempted,
}

struct ProcSpec {
    id: String,
    pid: u32,
    generation: u32,
    tasks: Vec<u32>,
    parent: ParentLink,
}

/// Synthetic document builder. Every operation is O(log n), so documents with hundreds of
/// thousands of processes and events can be built in tests.
#[derive(Default)]
pub struct Doc {
    procs: Vec<ProcSpec>,
    events: Vec<Event>,
    /// Process ID → index into `procs`.
    index: std::collections::BTreeMap<String, usize>,
    /// PID → number of instances so far.
    generations: std::collections::BTreeMap<u32, u32>,
    /// Value of `capture.redaction.home_paths`.
    home_paths: bool,
}

impl Doc {
    pub fn new() -> Self {
        Self::default()
    }

    /// Marks the document as imported with `--redact-home`.
    pub fn redact_home(&mut self) {
        self.home_paths = true;
    }

    fn add_proc(&mut self, pid: u32, parent: ParentLink) -> String {
        let id = format!("p{}", self.procs.len() + 1);
        let count = self.generations.entry(pid).or_insert(0);
        let generation = *count;
        *count += 1;
        self.index.insert(id.clone(), self.procs.len());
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
        if let Some(&k) = self.index.get(proc) {
            self.procs[k].tasks.push(tid);
        }
    }

    /// ID the next event will get.
    pub fn next_id(&self) -> String {
        format!("e{}", self.events.len() + 1)
    }

    fn pid_of(&self, proc: &str) -> u32 {
        self.index
            .get(proc)
            .map(|&k| self.procs[k].pid)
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
            R::OkAnn(v, a) => {
                let mut r = rv(v, None, None);
                r.annotation = Some(a.to_string());
                (Some(r), Outcome::Completed)
            }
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

    /// Adds a note to the last event.
    pub fn note_last(&mut self, note: &str) {
        if let Some(e) = self.events.last_mut() {
            e.notes.push(note.to_string());
            e.parse = ParseQuality::Partial;
        }
    }

    /// `+++ exited with code +++`.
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

    /// `+++ killed by sig +++`.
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

    /// `--- sig {...} ---`.
    pub fn signal(&mut self, proc: &str, sig: &str) -> String {
        let task = self.pid_of(proc);
        self.push(proc, task, EventKind::Signal, sig, vec![], R::Ok(0))
    }

    /// Finished document; process records are derived from the events.
    pub fn build(&self) -> EvidenceDocument {
        let mut by_proc: std::collections::BTreeMap<&str, Vec<&Event>> =
            std::collections::BTreeMap::new();
        for e in &self.events {
            by_proc.entry(e.process.as_str()).or_default().push(e);
        }
        let processes = self
            .procs
            .iter()
            .map(|p| {
                let evs: Vec<&Event> = by_proc.get(p.id.as_str()).cloned().unwrap_or_default();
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
                    home_paths: self.home_paths,
                    redacted_values: 0,
                },
                completeness: Completeness {
                    capture: CaptureCompleteness::Complete,
                    parse: ParseCompleteness::Complete,
                    reasons: vec![],
                },
                live: None,
            },
            accounting: Accounting::default(),
            limits: ParseLimits::default(),
            warnings: vec![],
            processes,
            events: self.events.clone(),
        }
    }

    /// Builds and reconstructs with default limits; also checks reference validity.
    pub fn run(&self) -> (EvidenceDocument, Runtime) {
        self.run_with(&AnalysisLimits::default())
    }

    /// Builds and reconstructs with `limits`; also checks reference validity.
    pub fn run_with(&self, limits: &AnalysisLimits) -> (EvidenceDocument, Runtime) {
        let doc = self.build();
        let rt = reconstruct(&doc, limits);
        assert_refs_valid(&doc, &rt);
        (doc, rt)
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
pub fn num(v: &str) -> Arg {
    Arg::Num { v: v.into() }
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
pub fn redacted_payload(len: u64) -> Arg {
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
        ("sin6_flowinfo", call("htonl", vec![i(0)])),
        (
            "",
            call(
                "inet_pton",
                vec![
                    sym("AF_INET6"),
                    s(addr),
                    Arg::Expr {
                        v: "&sin6_addr".into(),
                    },
                ],
            ),
        ),
        ("sin6_scope_id", i(0)),
    ])
}
pub fn sun(path: &str) -> Arg {
    st(vec![("sa_family", sym("AF_UNIX")), ("sun_path", s(path))])
}

/// `execve(path, [argv...], envp)`.
pub fn execve_args(path: &str, argv: &[&str]) -> Vec<Arg> {
    vec![
        s(path),
        arr(argv.iter().map(|a| s(a)).collect()),
        Arg::Omitted {
            note: Some("12 vars".into()),
        },
    ]
}

/// `clone(child_stack=NULL, flags=..., child_tidptr=...)` as positional args.
pub fn clone_args(flags: &[&str]) -> Vec<Arg> {
    vec![null(), fl(flags), hex("0x7f3c1a2b3a10")]
}

/// `openat(AT_FDCWD, path, flags[, mode])`.
pub fn openat_args(path: &str, flags: &[&str]) -> Vec<Arg> {
    vec![cwd(), s(path), fl(flags)]
}

// ----- assertions --------------------------------------------------------------------------

/// Every event/process reference in `rt` exists in `doc`; ops are in strictly increasing
/// event order and their `event`/`event_index`/`process` agree with the document.
pub fn assert_refs_valid(doc: &EvidenceDocument, rt: &Runtime) {
    let ids: std::collections::BTreeSet<&str> = doc.events.iter().map(|e| e.id.as_str()).collect();
    let procs: std::collections::BTreeSet<&str> =
        doc.processes.iter().map(|p| p.id.as_str()).collect();
    let mut last: Option<usize> = None;
    for op in &rt.ops {
        assert!(
            ids.contains(op.event.as_str()),
            "op event {} missing",
            op.event
        );
        let ev = &doc.events[op.event_index];
        assert_eq!(ev.id, op.event);
        assert_eq!(ev.process, op.process);
        assert!(procs.contains(op.process.as_str()));
        if let Some(l) = last {
            assert!(op.event_index > l, "ops out of order");
        }
        last = Some(op.event_index);
        for s in &op.supporting {
            assert!(ids.contains(s.as_str()), "supporting {s} missing");
            assert_ne!(s, &op.event);
        }
        for p in [&op.path, &op.path2].into_iter().flatten() {
            for v in &p.via {
                assert!(ids.contains(v.as_str()), "via {v} missing");
                assert!(op.supporting.contains(v), "via {v} not in supporting");
            }
        }
        if let Some(c) = &op.child {
            assert!(procs.contains(c.as_str()), "child {c} missing");
        }
    }
    assert_eq!(rt.processes.len(), doc.processes.len());
    for p in &rt.processes {
        assert!(procs.contains(p.id.as_str()));
        if let Some(parent) = &p.parent {
            assert!(procs.contains(parent.as_str()));
        }
        for c in &p.children {
            assert!(procs.contains(c.as_str()));
        }
        assert_eq!(p.role, p.exe_chain.join(">"));
        assert!(!p.exe_chain.is_empty());
    }
    let mut sorted = rt.notes.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted, rt.notes, "notes must be sorted and unique");
    for n in &rt.notes {
        assert!(
            runfoil_runtime::notes::ALL.contains(&n.as_str()),
            "unknown note {n}"
        );
    }
}

/// The op derived from event `id`.
pub fn op<'a>(rt: &'a Runtime, id: &str) -> &'a Op {
    rt.ops
        .iter()
        .find(|o| o.event == id)
        .unwrap_or_else(|| panic!("no op for {id}"))
}

/// True when event `id` produced no op.
pub fn no_op(rt: &Runtime, id: &str) -> bool {
    rt.ops.iter().all(|o| o.event != id)
}

/// Kinds of all ops, in order.
pub fn kinds(rt: &Runtime) -> Vec<OpKind> {
    rt.ops.iter().map(|o| o.kind).collect()
}

/// Path text of op `id`.
pub fn path_of<'a>(rt: &'a Runtime, id: &str) -> Option<&'a str> {
    op(rt, id).path.as_ref().map(|p| p.path.as_str())
}
