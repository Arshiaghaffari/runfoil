//! Shared helpers for the integration tests: fake tracers written as small POSIX `sh`
//! scripts in temporary directories. A fake tracer answers `-V` and (optionally)
//! `--kill-on-exit -V`, records its own argument vector, parses `-o FILE` and the `--`
//! boundary like strace, records the spool directory and file modes, and then runs a
//! test-specific body (writing canned strace text to the spool, printing tracer messages,
//! sleeping, starting descendants, ...).
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use runfoil_capture::{CaptureError, CaptureOptions, CaptureOutcome, capture};
use tempfile::TempDir;

/// Dummy privacy marker used by every privacy test.
pub const SECRET: &str = "RUNFOIL_DUMMY_SECRET_7f3a9c";

/// A minimal complete trace: the root executes and exits with `code`.
pub fn trace_exit(code: i32) -> String {
    format!(
        "500  1733300000.000001 execve(\"/usr/bin/prog\", [\"prog\"], 0x7ffd0000 /* 3 vars */) = 0 <0.000100>\n\
         500  1733300000.000100 brk(NULL) = 0x55d0c2a3e000 <0.000008>\n\
         500  1733300000.000200 exit_group({code}) = ?\n\
         500  1733300000.000300 +++ exited with {code} +++\n"
    )
}

/// A trace whose root executed but has no exit record yet.
pub fn trace_running() -> String {
    "500  1733300000.000001 execve(\"/usr/bin/prog\", [\"prog\"], 0x7ffd0000 /* 3 vars */) = 0 <0.000100>\n\
     500  1733300000.000100 brk(NULL) = 0x55d0c2a3e000 <0.000008>\n"
        .to_string()
}

/// A fake tracer and its working directories.
pub struct Fake {
    /// Holds the script, side files and the spool parent.
    pub dir: TempDir,
    /// Script path.
    pub tracer: PathBuf,
    /// Directory for side files written by the script.
    pub side: PathBuf,
    /// Parent directory for spool directories.
    pub spool_parent: PathBuf,
}

/// Builder for a fake tracer.
pub struct FakeSpec {
    /// Accept `--kill-on-exit`.
    pub kill_on_exit: bool,
    /// Exit status of `-V` (non-zero makes the tracer unusable).
    pub version_status: i32,
    /// Canned trace written as `$SIDE/canned.strace` (the body decides what to do with it).
    pub canned: Option<Vec<u8>>,
    /// Shell code run after option parsing. Variables: `$out` (spool path), `$SIDE`, and
    /// `"$@"` = program and arguments.
    pub body: String,
}

impl Default for FakeSpec {
    fn default() -> Self {
        Self {
            kill_on_exit: true,
            version_status: 0,
            canned: None,
            body: "exit 0".to_string(),
        }
    }
}

impl FakeSpec {
    /// Writes `trace` to the spool and exits with `status`.
    pub fn canned(trace: impl Into<Vec<u8>>, status: i32) -> Self {
        Self {
            canned: Some(trace.into()),
            body: format!("cat \"$SIDE/canned.strace\" > \"$out\"\nexit {status}"),
            ..Self::default()
        }
    }

    /// Builds the fake tracer.
    pub fn build(self) -> Fake {
        let dir = tempfile::tempdir().unwrap();
        let side = dir.path().join("side");
        let spool_parent = dir.path().join("spool-parent");
        fs::create_dir(&side).unwrap();
        fs::create_dir(&spool_parent).unwrap();
        let side_str = side.to_str().unwrap();
        assert!(!side_str.contains('\''), "temp path with a quote");
        if let Some(c) = &self.canned {
            fs::write(side.join("canned.strace"), c).unwrap();
        }
        let koe = if self.kill_on_exit { "yes" } else { "no" };
        let script = format!(
            r#"#!/bin/sh
SIDE='{side_str}'
if [ "$1" = "-V" ]; then
  echo "strace -- version 6.8 (fake)"
  exit {vs}
fi
if [ "$1" = "--kill-on-exit" ] && [ "$2" = "-V" ]; then
  if [ "{koe}" != yes ]; then
    echo "strace: unrecognized option '--kill-on-exit'" >&2
    exit 1
  fi
  echo "strace -- version 6.8 (fake)"
  exit 0
fi
printf '%s\n' "$@" > "$SIDE/argv"
out=
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out=$2; shift 2 ;;
    -s) shift 2 ;;
    --) shift; break ;;
    *) shift ;;
  esac
done
ls -ld "$(dirname "$out")" > "$SIDE/spool-dir-mode"
ls -l "$out" > "$SIDE/spool-file-mode"
{body}
"#,
            vs = self.version_status,
            body = self.body,
        );
        let tracer = dir.path().join("fake-strace");
        fs::write(&tracer, script).unwrap();
        fs::set_permissions(&tracer, fs::Permissions::from_mode(0o755)).unwrap();
        wait_executable(&tracer);
        Fake {
            dir,
            tracer,
            side,
            spool_parent,
        }
    }
}

/// Retries a harmless exec until the freshly written script is not "text file busy" (a
/// concurrent fork in another test thread can briefly hold its write descriptor).
pub fn wait_executable(path: &Path) {
    for _ in 0..200 {
        match Command::new(path).arg("-V").output() {
            Ok(_) => return,
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("cannot run fake tracer: {e}"),
        }
    }
    panic!("fake tracer stayed busy");
}

impl Fake {
    /// Options for this fake tracer: quiet stderr, short grace period.
    pub fn options(&self, program: &str, args: &[&str]) -> CaptureOptions {
        let mut o = CaptureOptions::new(program, args.iter().copied());
        o.strace = Some(self.tracer.clone());
        o.spool_parent = Some(self.spool_parent.clone());
        o.forward_stderr = false;
        o.kill_grace = Duration::from_millis(500);
        o
    }

    /// Side file content.
    pub fn side(&self, name: &str) -> String {
        fs::read_to_string(self.side.join(name)).unwrap_or_default()
    }

    /// The argument vector the fake tracer received for the capture run.
    pub fn received_argv(&self) -> Vec<String> {
        self.side("argv").lines().map(str::to_string).collect()
    }

    /// True when no spool directory is left behind.
    pub fn spool_parent_is_empty(&self) -> bool {
        fs::read_dir(&self.spool_parent).unwrap().count() == 0
    }

    /// Runs a capture with a fresh, unset interrupt flag.
    pub fn run(&self, opts: &CaptureOptions) -> Result<CaptureOutcome, CaptureError> {
        capture(opts, Arc::new(AtomicBool::new(false)))
    }
}

/// True when `pid` no longer names a live (non-zombie) process.
pub fn process_gone(pid: u32) -> bool {
    let out = Command::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
        .unwrap();
    let stat = String::from_utf8_lossy(&out.stdout);
    let stat = stat.trim();
    stat.is_empty() || stat.starts_with('Z')
}

/// Polls until `pid` is gone, up to `limit`.
pub fn wait_gone(pid: u32, limit: Duration) -> bool {
    let start = Instant::now();
    loop {
        if process_gone(pid) {
            return true;
        }
        if start.elapsed() > limit {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Reads a PID written by a fake tracer.
pub fn read_pid(fake: &Fake, name: &str) -> u32 {
    let start = Instant::now();
    loop {
        let s = fake.side(name);
        if let Ok(pid) = s.trim().parse() {
            return pid;
        }
        assert!(start.elapsed() < Duration::from_secs(3), "no pid in {name}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Path of an acceptance fixture.
pub fn fixture(name: &str) -> Vec<u8> {
    fs::read(format!(
        "{}/../../fixtures/acceptance/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}
