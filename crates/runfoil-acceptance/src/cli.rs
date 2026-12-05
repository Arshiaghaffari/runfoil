//! Running the CLI under test as a black box.

use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Fixed creation time for reproducible evidence and baselines (2024-12-04T08:13:20Z).
pub const SOURCE_DATE_EPOCH: &str = "1733300000";

/// Upper bound for one CLI invocation.
const TIMEOUT: Duration = Duration::from_secs(120);

/// What one invocation produced.
#[derive(Debug, Clone)]
pub struct Output {
    /// The arguments, for diagnostics.
    pub args: Vec<String>,
    /// Exit code; `None` when killed by a signal, timed out or not started.
    pub code: Option<i32>,
    /// Standard output.
    pub stdout: Vec<u8>,
    /// Standard error.
    pub stderr: Vec<u8>,
    /// Why the process did not run to completion, if it did not.
    pub failure: Option<String>,
}

impl Output {
    /// `exit N`, or the reason there is no exit code.
    pub fn status(&self) -> String {
        match (self.code, &self.failure) {
            (Some(c), _) => format!("exit {c}"),
            (None, Some(f)) => f.clone(),
            (None, None) => "terminated by a signal".into(),
        }
    }

    /// Standard output as (lossy) UTF-8.
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    /// Standard error as (lossy) UTF-8.
    pub fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }

    /// The first `error[class]` on standard error, if any.
    pub fn error_class(&self) -> Option<String> {
        let text = self.stderr_text();
        let pos = text.find("error[")?;
        let rest = &text[pos + 6..];
        let end = rest.find(']')?;
        Some(rest[..end].to_string())
    }
}

/// Runs the CLI binary with a minimal, fixed environment in a working directory.
#[derive(Debug, Clone)]
pub struct Cli {
    /// Canonical path of the binary.
    pub path: PathBuf,
    /// Working directory for every invocation.
    pub cwd: PathBuf,
}

impl Cli {
    /// Run with `args`; never panics, never blocks longer than the timeout.
    pub fn run<S: AsRef<std::ffi::OsStr>>(&self, args: &[S]) -> Output {
        let args_os: Vec<OsString> = args.iter().map(|a| a.as_ref().to_os_string()).collect();
        let shown: Vec<String> = args_os
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        run_command(&self.path, &args_os, &self.cwd, shown)
    }
}

fn run_command(program: &Path, args: &[OsString], cwd: &Path, shown: Vec<String>) -> Output {
    let mut out = Output {
        args: shown,
        code: None,
        stdout: Vec::new(),
        stderr: Vec::new(),
        failure: None,
    };
    let mut child = match Command::new(program)
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .env("SOURCE_DATE_EPOCH", SOURCE_DATE_EPOCH)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            out.failure = Some(format!("could not start: {}", e.kind()));
            return out;
        }
    };
    let reader = |pipe: Option<Box<dyn Read + Send>>| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut p) = pipe {
                let _ = p.read_to_end(&mut buf);
            }
            buf
        })
    };
    let so = reader(
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let se = reader(
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                out.code = status.code();
                break;
            }
            Ok(None) if started.elapsed() > TIMEOUT => {
                let _ = child.kill();
                let _ = child.wait();
                out.failure = Some(format!("timed out after {} s", TIMEOUT.as_secs()));
                break;
            }
            Ok(None) => thread::sleep(Duration::from_millis(2)),
            Err(e) => {
                out.failure = Some(format!("wait failed: {}", e.kind()));
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
        }
    }
    out.stdout = so.join().unwrap_or_default();
    out.stderr = se.join().unwrap_or_default();
    out
}
