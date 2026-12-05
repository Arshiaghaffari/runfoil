//! Run context shared by all checks: the CLI, the private work directory, imported
//! captures, recorded outputs (for the secret scan) and JSON documents (for schemas).

use crate::cli::{Cli, Output};
use crate::lines::{self, LineSpan};
use crate::util::{self, create_private_dir, sanitize, write_private};
use serde_json::Value;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

/// Build an argument vector from strings and paths.
#[macro_export]
macro_rules! argv {
    ($($x:expr),* $(,)?) => { vec![$(std::ffi::OsString::from($x)),*] };
}

/// Fixture file names. The harness owns these names; product code never references them.
pub const GOOD: &str = "notewell-good.strace";
/// The changed run.
pub const CHANGED: &str = "notewell-changed.strace";
/// The equivalent run with renumbered PIDs, timestamps and descriptors.
pub const RENUMBERED: &str = "notewell-good-renumbered.strace";
/// Hand labels.
pub const LABELS: &str = "labels.json";
/// The product name used in the fixtures, replaced in the renamed variant.
pub const PRODUCT: &str = "notewell";
/// The benign replacement name for the renamed variant (same length as [`PRODUCT`]).
pub const RENAMED_PRODUCT: &str = "quillbox";

/// Maximum characters of evidence or reason text per check.
const MAX_TEXT: usize = 600;

/// Outcome of one check.
#[derive(Debug, Clone)]
pub struct CheckResult {
    /// Stable identifier.
    pub id: String,
    /// Mission item (1 to 6) the check covers.
    pub item: u8,
    /// Whether it passed.
    pub passed: bool,
    /// What the check establishes.
    pub description: String,
    /// Short sanitized evidence.
    pub evidence: String,
    /// Why it failed (sanitized), for failures.
    pub reason: Option<String>,
}

/// A JSON document produced by the CLI, kept for schema validation.
#[derive(Debug, Clone)]
pub struct Doc {
    /// Schema kind (`evidence`, `manifest`, `verify`, …).
    pub kind: &'static str,
    /// Where it came from.
    pub label: String,
    /// The document.
    pub value: Value,
}

/// Standard output and error of one invocation, kept for the secret scan.
#[derive(Debug, Clone)]
pub struct Transcript {
    /// Command label.
    pub label: String,
    /// Standard output.
    pub stdout: Vec<u8>,
    /// Standard error.
    pub stderr: Vec<u8>,
}

/// An imported capture: the raw input and the evidence document the CLI wrote for it.
#[derive(Debug, Clone)]
pub struct Capture {
    /// Short key (`good`, `changed`, …).
    pub key: String,
    /// Base name of the raw input.
    pub raw_name: String,
    /// Absolute path of the raw input.
    pub raw_path: PathBuf,
    /// Raw input bytes.
    pub raw: Vec<u8>,
    /// Line spans of the raw input.
    pub lines: Vec<LineSpan>,
    /// Evidence file name inside the output directory.
    pub evidence: String,
    /// Evidence file bytes.
    pub bytes: Vec<u8>,
    /// Parsed evidence.
    pub doc: Value,
    /// Capture ID.
    pub id: String,
}

impl Capture {
    /// All events.
    pub fn events(&self) -> &[Value] {
        arr(&self.doc, "/events")
    }

    /// All process records.
    pub fn processes(&self) -> &[Value] {
        arr(&self.doc, "/processes")
    }

    /// Event by local ID.
    pub fn event(&self, id: &str) -> Option<&Value> {
        self.events()
            .iter()
            .find(|e| e.get("id").and_then(Value::as_str) == Some(id))
    }

    /// Process record by local ID.
    pub fn process(&self, id: &str) -> Option<&Value> {
        self.processes()
            .iter()
            .find(|p| p.get("id").and_then(Value::as_str) == Some(id))
    }

    /// The root process: the first process record without a recorded parent.
    pub fn root_process(&self) -> Option<&Value> {
        self.processes()
            .iter()
            .find(|p| p.pointer("/parent/process").is_some_and(Value::is_null))
    }

    /// Events with a source span on `line`.
    pub fn events_on_line(&self, line: u64) -> Vec<&Value> {
        self.events()
            .iter()
            .filter(|e| span_lines(e).contains(&line))
            .collect()
    }

    /// Resolve a local event ID and compare its spans with the raw input bytes.
    pub fn resolve_local(&self, id: &str) -> Result<(&Value, Vec<u64>), String> {
        let ev = self
            .event(id)
            .ok_or_else(|| format!("{id} is not an event of {}", self.id))?;
        for sp in arr(ev, "/source") {
            let (l, bs, be) =
                span_parts(sp).ok_or_else(|| format!("{id}: malformed source span"))?;
            lines::check_span(&self.lines, l, bs, be).map_err(|e| format!("{id}: {e}"))?;
        }
        Ok((ev, span_lines(ev)))
    }

    /// Resolve a qualified reference `cap-…:eN`, which must name this capture.
    pub fn resolve_qref(&self, qref: &str) -> Result<(&Value, Vec<u64>), String> {
        let (cap, ev) =
            util::split_qref(qref).ok_or_else(|| format!("malformed reference {qref}"))?;
        if cap != self.id {
            return Err(format!(
                "{qref} names {cap}, expected {} ({})",
                self.id, self.key
            ));
        }
        self.resolve_local(ev)
    }
}

/// The `(line, byte_start, byte_end)` of a span object.
pub fn span_parts(sp: &Value) -> Option<(u64, u64, u64)> {
    Some((
        sp.get("line")?.as_u64()?,
        sp.get("byte_start")?.as_u64()?,
        sp.get("byte_end")?.as_u64()?,
    ))
}

/// Line numbers of an event's source spans, in order.
pub fn span_lines(ev: &Value) -> Vec<u64> {
    arr(ev, "/source")
        .iter()
        .filter_map(|s| s.get("line").and_then(Value::as_u64))
        .collect()
}

/// Array at a JSON pointer, or an empty slice.
pub fn arr<'a>(v: &'a Value, pointer: &str) -> &'a [Value] {
    v.pointer(pointer)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// String at a JSON pointer.
pub fn s<'a>(v: &'a Value, pointer: &str) -> Option<&'a str> {
    v.pointer(pointer).and_then(Value::as_str)
}

/// Unsigned integer at a JSON pointer.
pub fn u(v: &Value, pointer: &str) -> Option<u64> {
    v.pointer(pointer).and_then(Value::as_u64)
}

/// `Err(msg)` unless `cond`.
pub fn ensure(cond: bool, msg: impl Into<String>) -> Result<(), String> {
    if cond { Ok(()) } else { Err(msg.into()) }
}

/// `N` for an exit code, or `none` when the process had none.
pub fn code_str(code: Option<i32>) -> String {
    code.map_or_else(|| "none".to_string(), |c| c.to_string())
}

/// The string, or `-` when absent.
pub fn q(v: Option<&str>) -> &str {
    v.unwrap_or("-")
}

/// First 12 hex digits of a digest, for evidence text.
pub fn short(hex: &str) -> &str {
    hex.get(..12).unwrap_or(hex)
}

/// ` (error[class])` when the output names an error class.
pub fn class_suffix(o: &Output) -> String {
    o.error_class()
        .map(|c| format!(" (error[{c}])"))
        .unwrap_or_default()
}

/// The run context.
pub struct Ctx {
    /// CLI under test.
    pub cli: Cli,
    /// Canonical fixtures directory.
    pub fixtures: PathBuf,
    /// Output directory (the CLI's working directory).
    pub out: PathBuf,
    /// Generated raw inputs (variants of the fixtures).
    pub inputs: PathBuf,
    /// Tampered bundle copies.
    pub tamper: PathBuf,
    /// Parsed `labels.json`.
    pub labels: Value,
    /// Imported captures by key.
    pub caps: BTreeMap<String, Capture>,
    /// Cached diagnosis JSON by capture key.
    pub diag: BTreeMap<String, Value>,
    /// Check results in execution order.
    pub results: Vec<CheckResult>,
    /// JSON documents for schema validation.
    pub docs: Vec<Doc>,
    /// Outputs for the secret scan.
    pub transcripts: Vec<Transcript>,
    /// Prefix replacements applied to evidence text.
    pub replacements: Vec<(String, &'static str)>,
    /// Tampered evidence paths kept for the refusal check.
    pub tampered: BTreeMap<&'static str, PathBuf>,
}

impl Ctx {
    /// Create the context and the work subdirectories.
    pub fn new(cli: Cli, fixtures: PathBuf, root: PathBuf, labels: Value) -> std::io::Result<Ctx> {
        let out = root.join("out");
        let inputs = root.join("inputs");
        let tamper = root.join("tamper");
        for d in [&out, &inputs, &tamper] {
            create_private_dir(d)?;
        }
        let mut replacements = vec![
            (root.display().to_string(), "<work>"),
            (fixtures.display().to_string(), "<fixtures>"),
        ];
        if let Some(home) = std::env::var_os("HOME").map(|h| h.to_string_lossy().into_owned())
            && home.len() > 1
        {
            replacements.push((home, "$HOME"));
        }
        let cli = Cli {
            path: cli.path,
            cwd: out.clone(),
        };
        Ok(Ctx {
            cli,
            fixtures,
            out,
            inputs,
            tamper,
            labels,
            caps: BTreeMap::new(),
            diag: BTreeMap::new(),
            results: Vec::new(),
            docs: Vec::new(),
            transcripts: Vec::new(),
            replacements,
            tampered: BTreeMap::new(),
        })
    }

    /// Run one check, recording PASS or FAIL. A panic inside a check is recorded as a
    /// failure of that check; the run continues.
    pub fn check<F>(&mut self, item: u8, id: &str, description: &str, f: F)
    where
        F: FnOnce(&mut Ctx) -> Result<String, String>,
    {
        let outcome = catch_unwind(AssertUnwindSafe(|| f(self)))
            .unwrap_or_else(|_| Err("internal error in the acceptance runner (panic)".into()));
        let (passed, evidence, reason) = match outcome {
            Ok(ev) => (true, self.clean(&ev), None),
            Err(r) => (false, String::new(), Some(self.clean(&r))),
        };
        self.results.push(CheckResult {
            id: id.to_string(),
            item,
            passed,
            description: description.to_string(),
            evidence,
            reason,
        });
    }

    /// Sanitize text for the report.
    pub fn clean(&self, text: &str) -> String {
        sanitize(text, &self.replacements, MAX_TEXT)
    }

    /// Run the CLI and keep the output for the secret scan.
    pub fn run(&mut self, args: Vec<OsString>) -> Output {
        let o = self.cli.run(&args);
        self.transcripts.push(Transcript {
            label: o.args.join(" "),
            stdout: o.stdout.clone(),
            stderr: o.stderr.clone(),
        });
        o
    }

    /// Run the CLI without adding the output to the secret scan. Used only for
    /// `inspect --source`, which prints raw input lines unredacted by design.
    pub fn run_raw_source(&mut self, args: Vec<OsString>) -> Output {
        self.cli.run(&args)
    }

    /// Run and require an exit code; returns the output.
    pub fn run_expect(&mut self, args: Vec<OsString>, code: i32) -> Result<Output, String> {
        let o = self.run(args);
        if o.code != Some(code) {
            return Err(format!(
                "`runfoil {}`: expected exit {code}, got {}{}",
                o.args.join(" "),
                o.status(),
                class_suffix(&o)
            ));
        }
        Ok(o)
    }

    /// Parse standard output as JSON and register it for schema validation.
    pub fn json_of(
        &mut self,
        o: &Output,
        kind: Option<&'static str>,
        label: &str,
    ) -> Result<Value, String> {
        let v: Value = serde_json::from_slice(&o.stdout)
            .map_err(|e| format!("`runfoil {}`: output is not JSON ({e})", o.args.join(" ")))?;
        if let Some(kind) = kind {
            self.register(kind, label, v.clone());
        }
        Ok(v)
    }

    /// Register a document for schema validation.
    pub fn register(&mut self, kind: &'static str, label: &str, value: Value) {
        self.docs.push(Doc {
            kind,
            label: label.to_string(),
            value,
        });
    }

    /// Save bytes as a private file in the output directory (persisted artifact).
    pub fn save(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        write_private(&self.out.join(name), bytes).map_err(|e| format!("cannot write {name}: {e}"))
    }

    /// Read a file from the output directory.
    pub fn read_out(&self, name: &str) -> Result<Vec<u8>, String> {
        fs::read(self.out.join(name)).map_err(|e| format!("cannot read {name}: {}", e.kind()))
    }

    /// Path of a fixture file.
    pub fn fixture_path(&self, name: &str) -> PathBuf {
        self.fixtures.join(name)
    }

    /// A clone of an imported capture.
    pub fn cap(&self, key: &str) -> Result<Capture, String> {
        self.caps
            .get(key)
            .cloned()
            .ok_or_else(|| format!("the {key} capture was not imported (see its import check)"))
    }

    /// Labels of one fixture.
    pub fn fixture_labels(&self, fixture: &str) -> Result<Value, String> {
        self.labels
            .get("fixtures")
            .and_then(|f| f.get(fixture))
            .cloned()
            .ok_or_else(|| format!("labels.json has no entry for {fixture}"))
    }

    /// The labelled exit code of a fixture's root process (`root_exit_code`).
    pub fn root_exit_label(&self, fixture: &str) -> Result<i64, String> {
        self.fixture_labels(fixture)?
            .get("root_exit_code")
            .and_then(Value::as_i64)
            .ok_or_else(|| format!("labels.json has no root_exit_code for {fixture}"))
    }

    /// Diagnose a capture (JSON), cached; saved as `diagnosis-<key>.json`.
    pub fn diagnose(&mut self, key: &str) -> Result<Value, String> {
        if let Some(v) = self.diag.get(key) {
            return Ok(v.clone());
        }
        let cap = self.cap(key)?;
        let o = self.run_expect(argv!["diagnose", &cap.evidence, "--format", "json"], 0)?;
        let v = self.json_of(&o, Some("diagnosis"), &format!("diagnose {key}"))?;
        self.save(&format!("diagnosis-{key}.json"), &o.stdout)?;
        if s(&v, "/capture_id") != Some(cap.id.as_str()) {
            return Err(format!(
                "diagnosis of {key} names capture {:?}",
                s(&v, "/capture_id")
            ));
        }
        self.diag.insert(key.to_string(), v.clone());
        Ok(v)
    }

    /// Import a raw trace as `<evidence>` and record the capture.
    pub fn import(&mut self, key: &str, raw_path: &Path, evidence: &str) -> Result<String, String> {
        self.import_with(key, raw_path, evidence, &[])
    }

    /// Import a raw trace as `<evidence>` with extra `import strace` options (for example
    /// `--max-line-bytes N`) and record the capture.
    pub fn import_with(
        &mut self,
        key: &str,
        raw_path: &Path,
        evidence: &str,
        options: &[&str],
    ) -> Result<String, String> {
        let raw = crate::util::read_regular(raw_path, crate::util::INPUT_LIMIT)
            .map_err(|e| format!("cannot read raw input: {}", crate::util::read_error(&e)))?;
        let raw_name = raw_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut args = argv!["import", "strace"];
        args.extend(options.iter().map(OsString::from));
        args.extend(argv![raw_path, "-o", evidence]);
        let o = self.run_expect(args, 0)?;
        ensure(o.stdout.is_empty(), "import wrote to standard output")?;
        let manifest = format!("{evidence}.manifest.json");
        let bytes = self.read_out(evidence)?;
        let mbytes = self.read_out(&manifest)?;
        let mut modes = String::from("modes not checked (not Unix)");
        if let (Some(me), Some(mm)) = (
            util::mode_of(&self.out.join(evidence)),
            util::mode_of(&self.out.join(&manifest)),
        ) {
            ensure(
                me == 0o600 && mm == 0o600,
                format!("file modes are {me:o} (evidence) and {mm:o} (manifest), expected 600"),
            )?;
            modes = "modes 0600/0600".into();
        }
        let doc: Value =
            serde_json::from_slice(&bytes).map_err(|e| format!("evidence is not JSON: {e}"))?;
        let man: Value =
            serde_json::from_slice(&mbytes).map_err(|e| format!("manifest is not JSON: {e}"))?;
        ensure(
            s(&doc, "/format") == Some("runfoil-evidence") && u(&doc, "/format_version") == Some(1),
            "evidence is not runfoil-evidence/1",
        )?;
        let id = s(&doc, "/capture/capture_id")
            .filter(|i| util::is_capture_id(i))
            .ok_or("evidence has no valid capture_id")?
            .to_string();
        let digest = util::sha256_hex(&bytes);
        let events = arr(&doc, "/events").len();
        let procs = arr(&doc, "/processes").len();
        ensure(
            s(&man, "/evidence/sha256") == Some(digest.as_str())
                && u(&man, "/evidence/bytes") == Some(bytes.len() as u64),
            "manifest digest or length does not match the evidence file bytes",
        )?;
        ensure(
            s(&man, "/capture_id") == Some(id.as_str())
                && s(&man, "/evidence/file") == Some(evidence)
                && u(&man, "/event_count") == Some(events as u64)
                && u(&man, "/process_count") == Some(procs as u64),
            "manifest capture ID, file name or counts disagree with the evidence",
        )?;
        self.register("evidence", evidence, doc.clone());
        self.register("manifest", &manifest, man);
        let lines = lines::line_spans(&raw);
        self.caps.insert(
            key.to_string(),
            Capture {
                key: key.to_string(),
                raw_name,
                raw_path: raw_path.to_path_buf(),
                raw,
                lines,
                evidence: evidence.to_string(),
                bytes: bytes.clone(),
                doc,
                id: id.clone(),
            },
        );
        let raw_name = self
            .caps
            .get(key)
            .map(|c| c.raw_name.clone())
            .unwrap_or_default();
        Ok(format!(
            "{raw_name}: exit 0, stdout empty; {id}; {events} events, {procs} processes; evidence sha256 {}... ({} bytes) matches its manifest; {modes}",
            short(&digest),
            bytes.len()
        ))
    }

    /// Resolve a local event ID through `runfoil inspect` (JSON, local and qualified
    /// forms) and compare the reported spans and raw source lines with the raw input.
    pub fn resolve_via_inspect(&mut self, cap: &Capture, id: &str) -> Result<String, String> {
        let o = self.run_expect(
            argv!["inspect", &cap.evidence, "--event", id, "--format", "json"],
            0,
        )?;
        let v = self.json_of(&o, None, "inspect")?;
        let qref = format!("{}:{id}", cap.id);
        ensure(
            s(&v, "/event/id") == Some(id) && s(&v, "/event/ref") == Some(qref.as_str()),
            format!("inspect {id} reported event {:?}", s(&v, "/event/ref")),
        )?;
        let spans = arr(&v, "/event/source").to_vec();
        ensure(!spans.is_empty(), format!("inspect {id}: no source spans"))?;
        let (ev, _) = cap.resolve_local(id)?;
        ensure(
            arr(ev, "/source") == spans.as_slice(),
            format!("inspect {id}: spans differ from the evidence document"),
        )?;
        let mut shown = Vec::new();
        for sp in &spans {
            let (l, bs, be) = span_parts(sp).ok_or_else(|| format!("{id}: malformed span"))?;
            lines::check_span(&cap.lines, l, bs, be).map_err(|e| format!("{id}: {e}"))?;
            shown.push(format!("{l}:{bs}-{be}"));
        }
        // Raw source lines via the qualified reference. Not scanned for secrets: this
        // view prints raw input unredacted by design.
        let raw_path = cap.raw_path.clone();
        let o2 = self.run_raw_source(argv![
            "inspect",
            &cap.evidence,
            "--event",
            &qref,
            "--source",
            &raw_path,
            "--format",
            "json"
        ]);
        ensure(
            o2.code == Some(0),
            format!(
                "inspect {qref} --source: {}{}",
                o2.status(),
                class_suffix(&o2)
            ),
        )?;
        let v2: Value = serde_json::from_slice(&o2.stdout)
            .map_err(|e| format!("inspect --source output is not JSON: {e}"))?;
        let src = arr(&v2, "/source_lines");
        ensure(
            src.len() == spans.len(),
            format!(
                "inspect {qref} --source printed {} lines for {} spans",
                src.len(),
                spans.len()
            ),
        )?;
        for (line, sp) in src.iter().zip(&spans) {
            let n = u(sp, "/line").unwrap_or(0);
            let raw = lines::line_bytes(&cap.raw, &cap.lines, n)
                .ok_or_else(|| format!("{id}: line {n} not in raw input"))?;
            ensure(
                s(line, "/text").map(str::as_bytes) == Some(raw.as_slice())
                    && line.get("truncated") == Some(&Value::Bool(false)),
                format!("{qref} --source: line {n} text differs from the raw input"),
            )?;
        }
        Ok(format!("{id}->{}", shown.join("+")))
    }

    /// Prepare a tamper case directory holding `good.json` and optionally its manifest.
    pub fn tamper_case(
        &self,
        case: &str,
        evidence: &[u8],
        manifest: Option<&[u8]>,
    ) -> Result<PathBuf, String> {
        let dir = self.tamper.join(case);
        create_private_dir(&dir).map_err(|e| format!("cannot create tamper dir: {e}"))?;
        let ev = dir.join("good.json");
        write_private(&ev, evidence).map_err(|e| format!("cannot write tampered evidence: {e}"))?;
        if let Some(m) = manifest {
            write_private(&dir.join("good.json.manifest.json"), m)
                .map_err(|e| format!("cannot write tampered manifest: {e}"))?;
        }
        Ok(ev)
    }

    /// `runfoil verify --format json` on a path; returns the exit code and the report.
    pub fn verify_json(
        &mut self,
        path: &Path,
        label: &str,
    ) -> Result<(Option<i32>, Value), String> {
        let o = self.run(argv!["verify", path, "--format", "json"]);
        let v = self.json_of(&o, Some("verify"), label)?;
        Ok((o.code, v))
    }

    /// Error classes of a verify report.
    pub fn error_classes(report: &Value) -> Vec<String> {
        arr(report, "/errors")
            .iter()
            .filter_map(|e| s(e, "/class").map(str::to_string))
            .collect()
    }

    /// All files in the output directory (recursively), with their bytes.
    pub fn out_files(&self) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        let mut stack = vec![self.out.clone()];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else { continue };
            let mut entries: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
            entries.sort();
            for p in entries {
                if p.is_dir() {
                    stack.push(p);
                } else if let Ok(bytes) = fs::read(&p) {
                    let name = p
                        .strip_prefix(&self.out)
                        .map(|r| r.display().to_string())
                        .unwrap_or_default();
                    out.push((name, bytes));
                }
            }
        }
        out
    }
}
