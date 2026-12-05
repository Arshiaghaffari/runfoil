//! Shared helpers for the CLI integration tests: run the compiled binary in a private
//! temporary directory, locate the acceptance fixtures, and build renamed variants.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    missing_docs
)]

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;
use tempfile::TempDir;

/// Dummy privacy marker injected into the fixtures.
pub const SECRET: &str = "RUNFOIL_DUMMY_SECRET_7f3a9c";
/// Known-good run.
pub const GOOD: &str = "notewell-good.strace";
/// Same behavior, different PIDs, timestamps and descriptors.
pub const RENUMBERED: &str = "notewell-good-renumbered.strace";
/// Changed run: failed configuration open, extra child, exit 78.
pub const CHANGED: &str = "notewell-changed.strace";
/// Demo application name in the fixtures (replaced in renamed variants).
pub const APP: &str = "notewell";
/// Replacement name for renamed variants.
pub const RENAMED_APP: &str = "quillpad";
/// Fixed SOURCE_DATE_EPOCH used by default.
pub const EPOCH: &str = "1733300000";

/// Path of the compiled binary.
pub fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_runfoil")
}

/// Repository root.
pub fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Path of an acceptance fixture.
pub fn fixture(name: &str) -> PathBuf {
    repo().join("fixtures/acceptance").join(name)
}

/// Text of an acceptance fixture.
pub fn fixture_text(name: &str) -> String {
    fs::read_to_string(fixture(name)).unwrap()
}

/// Fixture text with the demo application renamed.
pub fn renamed_text(name: &str) -> String {
    fixture_text(name).replace(APP, RENAMED_APP)
}

/// 1-based line `n` of a fixture.
pub fn fixture_line(name: &str, n: usize) -> String {
    fixture_text(name).lines().nth(n - 1).unwrap().to_string()
}

/// Result of one run of the binary.
#[derive(Debug)]
pub struct Out {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: String,
}

impl Out {
    fn from(o: Output) -> Self {
        Self {
            code: o.status.code().unwrap_or(-1),
            stdout: o.stdout,
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        }
    }

    /// Standard output as text.
    pub fn text(&self) -> String {
        String::from_utf8(self.stdout.clone()).unwrap()
    }

    /// Standard output parsed as one JSON document (asserts no ANSI escapes).
    pub fn json(&self) -> Value {
        assert_no_ansi(&self.stdout);
        serde_json::from_slice(&self.stdout)
            .unwrap_or_else(|e| panic!("stdout is not JSON ({e}): {}", self.text()))
    }

    /// Asserts the exit code, printing both streams on failure.
    #[track_caller]
    pub fn expect(&self, code: i32) -> &Self {
        assert_eq!(
            self.code,
            code,
            "unexpected exit code\n--- stdout\n{}\n--- stderr\n{}",
            String::from_utf8_lossy(&self.stdout),
            self.stderr
        );
        self
    }

    /// Asserts a usage/operational failure: exit 2, a `runfoil: error[` line on stderr, and
    /// nothing on stdout.
    #[track_caller]
    pub fn expect_operational(&self) -> &Self {
        self.expect(2);
        assert!(self.stdout.is_empty(), "stdout not empty: {}", self.text());
        assert!(
            self.stderr.contains("runfoil: error["),
            "stderr: {}",
            self.stderr
        );
        self
    }

    /// Asserts that stderr names an error class.
    #[track_caller]
    pub fn expect_class(&self, class: &str) -> &Self {
        let needle = format!("error[{class}]");
        assert!(
            self.stderr.contains(&needle),
            "{needle} not in stderr: {}",
            self.stderr
        );
        self
    }
}

/// Asserts that `bytes` contain no ESC (ANSI escape introducer) and no C1 CSI.
#[track_caller]
pub fn assert_no_ansi(bytes: &[u8]) {
    assert!(!bytes.contains(&0x1b), "ANSI escape in output");
    assert!(
        !String::from_utf8_lossy(bytes).contains('\u{9b}'),
        "C1 CSI in output"
    );
}

/// Every stderr line starts with `runfoil: ` (help/usage tails are indented under it).
#[track_caller]
pub fn assert_stderr_prefixed(stderr: &str) {
    for line in stderr.lines() {
        assert!(
            line.starts_with("runfoil: "),
            "stderr line without prefix: {line:?}"
        );
    }
}

/// A private working directory for one test.
pub struct Work {
    pub dir: TempDir,
}

impl Default for Work {
    fn default() -> Self {
        Self::new()
    }
}

impl Work {
    pub fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    /// Path inside the working directory.
    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Path inside the working directory, as a string argument.
    pub fn arg(&self, name: &str) -> String {
        self.path(name).to_str().unwrap().to_string()
    }

    /// Runs the binary with `args` in the working directory, with SOURCE_DATE_EPOCH set.
    pub fn run<S: AsRef<OsStr>>(&self, args: &[S]) -> Out {
        self.run_env(args, &[("SOURCE_DATE_EPOCH", Some(EPOCH))])
    }

    /// Runs the binary with explicit environment changes (`None` removes a variable).
    pub fn run_env<S: AsRef<OsStr>>(&self, args: &[S], env: &[(&str, Option<&str>)]) -> Out {
        let mut cmd = Command::new(bin());
        cmd.args(args).current_dir(self.dir.path());
        for (k, v) in env {
            match v {
                Some(v) => {
                    cmd.env(k, v);
                }
                None => {
                    cmd.env_remove(k);
                }
            }
        }
        Out::from(cmd.output().unwrap())
    }

    /// Runs the binary like [`Work::run`], but kills it and panics if it has not exited
    /// after `secs` seconds (for inputs that could block, such as FIFOs).
    pub fn run_bounded<S: AsRef<OsStr>>(&self, args: &[S], secs: u64) -> Out {
        use std::process::Stdio;
        use std::time::{Duration, Instant};
        let mut child = Command::new(bin())
            .args(args)
            .current_dir(self.dir.path())
            .env("SOURCE_DATE_EPOCH", EPOCH)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let start = Instant::now();
        while child.try_wait().unwrap().is_none() {
            if start.elapsed() > Duration::from_secs(secs) {
                let _ = child.kill();
                let _ = child.wait();
                let shown: Vec<String> = args
                    .iter()
                    .map(|a| a.as_ref().to_string_lossy().into_owned())
                    .collect();
                panic!("runfoil {} did not exit within {secs} s", shown.join(" "));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Out::from(child.wait_with_output().unwrap())
    }

    /// Writes `text` as a raw trace file and returns its path.
    pub fn write(&self, name: &str, text: impl AsRef<[u8]>) -> PathBuf {
        let p = self.path(name);
        fs::write(&p, text).unwrap();
        p
    }

    /// Imports `raw` into `out` (asserting success) and returns the evidence path.
    pub fn import_path(&self, raw: &Path, out: &str) -> PathBuf {
        let o = self.run(&[
            "import",
            "strace",
            raw.to_str().unwrap(),
            "-o",
            &self.arg(out),
        ]);
        o.expect(0);
        assert!(o.stdout.is_empty(), "import wrote to stdout");
        self.path(out)
    }

    /// Imports an acceptance fixture.
    pub fn import_fixture(&self, fixture_name: &str, out: &str) -> PathBuf {
        self.import_path(&fixture(fixture_name), out)
    }

    /// Imports trace text written to `<out>.strace`.
    pub fn import_text(&self, text: &str, out: &str) -> PathBuf {
        let raw = self.write(&format!("{out}.strace"), text);
        self.import_path(&raw, out)
    }

    /// Reads a file of the working directory.
    pub fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.path(name)).unwrap()
    }

    /// Reads a JSON file of the working directory.
    pub fn read_json(&self, name: &str) -> Value {
        serde_json::from_slice(&self.read(name)).unwrap()
    }

    /// Names of the entries of the working directory, sorted.
    pub fn entries(&self) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(self.dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }
}

/// A draft 2020-12 validator for `schemas/<name>`.
pub fn schema(name: &str) -> jsonschema::Validator {
    let p = repo().join("schemas").join(name);
    let s: Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    jsonschema::draft202012::new(&s).unwrap()
}

/// Asserts that `v` validates against `schemas/<name>`.
#[track_caller]
pub fn assert_schema(name: &str, v: &Value) {
    let validator = schema(name);
    let errors: Vec<String> = validator
        .iter_errors(v)
        .map(|e| format!("{e} at {}", e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{name}: {errors:#?}");
}

/// Recomputes the manifest of an evidence file after its bytes were edited, so that only
/// the intended defect remains.
pub fn recommit(evidence: &Path) {
    let bytes = fs::read(evidence).unwrap();
    let manifest_path = runfoil_evidence::manifest_path_for(evidence);
    let mut manifest: Value = serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
    manifest["evidence"]["sha256"] = Value::String(runfoil_core::digest::sha256_hex(&bytes));
    manifest["evidence"]["bytes"] = Value::from(bytes.len() as u64);
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
}

/// Edits the evidence JSON with `f`, writes it back pretty-printed and recommits the
/// manifest digest and length.
pub fn edit_evidence(evidence: &Path, f: impl FnOnce(&mut Value)) {
    let mut v: Value = serde_json::from_slice(&fs::read(evidence).unwrap()).unwrap();
    f(&mut v);
    let mut bytes = serde_json::to_vec_pretty(&v).unwrap();
    bytes.push(b'\n');
    fs::write(evidence, bytes).unwrap();
    recommit(evidence);
}

/// Event of an evidence JSON document by ID.
pub fn event<'a>(doc: &'a Value, id: &str) -> &'a Value {
    doc["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == id)
        .unwrap_or_else(|| panic!("no event {id}"))
}
