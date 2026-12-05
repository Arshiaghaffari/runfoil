//! Tracer resolution and probing.
//!
//! The tracer is resolved without a shell: an explicit path is checked directly, and a bare
//! name is searched in the **absolute** entries of `PATH` only (empty and relative entries,
//! which would resolve against the current directory, are skipped). Probes run the tracer
//! with fixed arguments (`-V`, `--kill-on-exit -V`) in their own process group, with closed
//! standard input, bounded output and a wall-time limit.

use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;

use runfoil_core::io::read_bounded;
use runfoil_core::text::{sanitize_terminal, truncate_bytes};

use crate::error::CaptureError;
use crate::group::{GroupSignal, signal_group};

/// Tracer executable name searched in `PATH` when no override is given.
pub const DEFAULT_TRACER: &str = "strace";

/// Location of the Yama ptrace policy setting. Runfoil only reads it.
pub const YAMA_PTRACE_SCOPE_PATH: &str = "/proc/sys/kernel/yama/ptrace_scope";

/// Search path used when `PATH` is unset.
const DEFAULT_SEARCH_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// Maximum `PATH` entries examined.
const MAX_PATH_ENTRIES: usize = 256;
/// Wall-time limit for one probe run.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// Poll interval while waiting for a probe.
const PROBE_POLL: Duration = Duration::from_millis(5);
/// Probe stdout bytes kept.
const PROBE_KEEP_BYTES: usize = 4096;
/// Probe stdout bytes read at most (the pipe is closed after that).
const PROBE_MAX_READ_BYTES: usize = 64 * 1024;
/// How long to wait for the probe's output reader after the probe exited.
const PROBE_READER_WAIT: Duration = Duration::from_secs(1);
/// Maximum bytes of the recorded tracer version line.
pub(crate) const MAX_VERSION_BYTES: usize = 128;
/// Maximum bytes read from `/proc` policy files.
const MAX_PROC_FILE_BYTES: u64 = 64 * 1024;

/// What `runfoil doctor` reports about live-capture readiness. Every field is read-only
/// information; probing never changes host state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TracerProbe {
    /// Resolved tracer path, if one was found (lossy UTF-8).
    pub path: Option<String>,
    /// First line of the tracer's `-V` output, sanitized and bounded.
    pub version: Option<String>,
    /// Whether the tracer accepts `--kill-on-exit`.
    pub supports_kill_on_exit: bool,
    /// Whether the tracer was found and answered the version probe.
    pub usable: bool,
    /// Value of `/proc/sys/kernel/yama/ptrace_scope`, if present and readable.
    pub yama_ptrace_scope: Option<u8>,
    /// `Seccomp:` mode of the probing process from `/proc/self/status` (0 none, 1 strict,
    /// 2 filter), if available.
    pub seccomp_mode: Option<u8>,
    /// Operating system (`std::env::consts::OS`).
    pub os: String,
    /// CPU architecture (`std::env::consts::ARCH`).
    pub arch: String,
    /// Human-readable observations, fixed templates, in a fixed order.
    pub notes: Vec<String>,
}

/// Facts about a resolved, working tracer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TracerInfo {
    /// Resolved path.
    pub path: PathBuf,
    /// First line of `-V` output, sanitized and bounded.
    pub version: Option<String>,
    /// `--kill-on-exit` accepted.
    pub kill_on_exit: bool,
}

/// Resolves the tracer from an override or `PATH`.
pub(crate) fn resolve_tracer(requested: Option<&Path>) -> Result<PathBuf, CaptureError> {
    resolve_with_path(requested, std::env::var_os("PATH").as_deref())
}

/// Resolution with an explicit `PATH` value (testable without touching the environment).
pub(crate) fn resolve_with_path(
    requested: Option<&Path>,
    path_var: Option<&OsStr>,
) -> Result<PathBuf, CaptureError> {
    match requested {
        Some(p) if p.as_os_str().is_empty() => Err(CaptureError::TracerNotFound {
            requested: Some(p.to_path_buf()),
        }),
        Some(p) if p.as_os_str().as_bytes().contains(&b'/') => {
            check_executable(p)?;
            Ok(p.to_path_buf())
        }
        Some(name) => {
            search_path(name.as_os_str(), path_var).ok_or_else(|| CaptureError::TracerNotFound {
                requested: Some(name.to_path_buf()),
            })
        }
        None => search_path(OsStr::new(DEFAULT_TRACER), path_var)
            .ok_or(CaptureError::TracerNotFound { requested: None }),
    }
}

fn is_executable_file(meta: &fs::Metadata) -> bool {
    meta.is_file() && meta.permissions().mode() & 0o111 != 0
}

fn check_executable(p: &Path) -> Result<(), CaptureError> {
    match fs::metadata(p) {
        Ok(meta) if !meta.is_file() => Err(CaptureError::TracerUnusable {
            path: p.to_path_buf(),
            reason: "not a regular file".to_string(),
        }),
        Ok(meta) if !is_executable_file(&meta) => Err(CaptureError::TracerUnusable {
            path: p.to_path_buf(),
            reason: "not executable".to_string(),
        }),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Err(CaptureError::TracerNotFound {
            requested: Some(p.to_path_buf()),
        }),
        Err(e) => Err(CaptureError::TracerUnusable {
            path: p.to_path_buf(),
            reason: format!("cannot be inspected: {}", e.kind()),
        }),
    }
}

fn search_path(name: &OsStr, path_var: Option<&OsStr>) -> Option<PathBuf> {
    if name.is_empty() || name.as_bytes().contains(&b'/') {
        return None;
    }
    let path_var = path_var.unwrap_or(OsStr::new(DEFAULT_SEARCH_PATH));
    std::env::split_paths(path_var)
        .take(MAX_PATH_ENTRIES)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|cand| fs::metadata(cand).is_ok_and(|m| is_executable_file(&m)))
}

/// Result of one bounded probe run.
#[derive(Debug, Default)]
struct ProbeRun {
    success: bool,
    timed_out: bool,
    stdout: Vec<u8>,
}

fn map_spawn_error(path: &Path, e: io::Error) -> CaptureError {
    match e.kind() {
        io::ErrorKind::NotFound => CaptureError::TracerNotFound {
            requested: Some(path.to_path_buf()),
        },
        kind => CaptureError::TracerUnusable {
            path: path.to_path_buf(),
            reason: format!("cannot be started: {kind}"),
        },
    }
}

/// Runs the tracer with fixed arguments, bounded in time and output.
fn run_probe(path: &Path, args: &[&str]) -> Result<ProbeRun, CaptureError> {
    let mut child = Command::new(path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|e| map_spawn_error(path, e))?;
    let (tx, rx) = mpsc::channel();
    if let Some(mut out) = child.stdout.take() {
        thread::spawn(move || {
            let mut kept = Vec::new();
            let mut buf = [0u8; 4096];
            let mut total = 0usize;
            while total < PROBE_MAX_READ_BYTES {
                match out.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        total = total.saturating_add(n);
                        let room = PROBE_KEEP_BYTES.saturating_sub(kept.len());
                        kept.extend_from_slice(buf.get(..n.min(room)).unwrap_or_default());
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
            let _ = tx.send(kept);
        });
    }
    let deadline = Instant::now().checked_add(PROBE_TIMEOUT);
    let mut run = ProbeRun::default();
    let pgid = child.id();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                run.success = status.success();
                break;
            }
            Ok(None) => {}
            Err(e) => return Err(CaptureError::Io(e)),
        }
        if deadline.is_none_or(|d| Instant::now() >= d) {
            run.timed_out = true;
            let _ = signal_group(pgid, GroupSignal::Kill);
            let _ = child.kill();
            let _ = child.wait();
            break;
        }
        thread::sleep(PROBE_POLL);
    }
    // Anything the probe left behind in its own group is not wanted.
    let _ = signal_group(pgid, GroupSignal::Kill);
    run.stdout = rx.recv_timeout(PROBE_READER_WAIT).unwrap_or_default();
    Ok(run)
}

/// First non-empty line of probe output, sanitized and bounded.
pub(crate) fn version_line(stdout: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(stdout);
    let line = text.lines().map(str::trim).find(|l| !l.is_empty())?;
    let clean = sanitize_terminal(line);
    Some(truncate_bytes(&clean, MAX_VERSION_BYTES).to_string())
}

/// Validates a resolved tracer: it must answer `-V` successfully within the probe timeout.
/// Also detects `--kill-on-exit` support (`--kill-on-exit -V` exits successfully only when
/// the option is recognized, because option parsing stops at `-V`).
pub(crate) fn inspect_tracer(path: &Path) -> Result<TracerInfo, CaptureError> {
    let v = run_probe(path, &["-V"])?;
    if v.timed_out {
        return Err(CaptureError::TracerUnusable {
            path: path.to_path_buf(),
            reason: "did not answer the version probe (-V) in time".to_string(),
        });
    }
    if !v.success {
        return Err(CaptureError::TracerUnusable {
            path: path.to_path_buf(),
            reason: "the version probe (-V) failed".to_string(),
        });
    }
    let kill_on_exit = run_probe(path, &["--kill-on-exit", "-V"])
        .map(|r| r.success && !r.timed_out)
        .unwrap_or(false);
    Ok(TracerInfo {
        path: path.to_path_buf(),
        version: version_line(&v.stdout),
        kill_on_exit,
    })
}

/// Parses the content of `/proc/sys/kernel/yama/ptrace_scope`.
pub(crate) fn parse_yama(bytes: &[u8]) -> Option<u8> {
    std::str::from_utf8(bytes).ok()?.trim().parse().ok()
}

/// Reads the Yama ptrace scope, if present.
pub(crate) fn read_yama_ptrace_scope() -> Option<u8> {
    read_bounded(Path::new(YAMA_PTRACE_SCOPE_PATH), MAX_PROC_FILE_BYTES)
        .ok()
        .and_then(|b| parse_yama(&b))
}

/// Parses the `Seccomp:` field of `/proc/<pid>/status`.
pub(crate) fn parse_seccomp(status: &[u8]) -> Option<u8> {
    let text = String::from_utf8_lossy(status);
    text.lines()
        .find_map(|l| l.strip_prefix("Seccomp:"))
        .and_then(|v| v.trim().parse().ok())
}

fn read_seccomp_mode() -> Option<u8> {
    read_bounded(Path::new("/proc/self/status"), MAX_PROC_FILE_BYTES)
        .ok()
        .and_then(|b| parse_seccomp(&b))
}

/// Facts that determine the doctor notes.
#[derive(Debug, Clone, Default)]
pub(crate) struct ProbeFacts {
    pub os: String,
    pub found: bool,
    pub usable: bool,
    pub unusable_reason: Option<String>,
    pub kill_on_exit: bool,
    pub yama: Option<u8>,
    pub seccomp: Option<u8>,
}

/// Fixed-template notes for the doctor report.
pub(crate) fn probe_notes(f: &ProbeFacts) -> Vec<String> {
    let mut notes = Vec::new();
    if f.os != "linux" {
        notes.push(
            "live capture with strace requires Linux; offline import, verification and \
             analysis work on this platform"
                .to_string(),
        );
    }
    if !f.found {
        notes.push(
            "strace was not found in the absolute entries of PATH; install it (for example \
             the distribution's strace package) or pass the tracer path explicitly"
                .to_string(),
        );
    } else if !f.usable {
        notes.push(format!(
            "the tracer was found but is unusable: {}",
            f.unusable_reason.as_deref().unwrap_or("unknown reason")
        ));
    } else if !f.kill_on_exit {
        notes.push(
            "the tracer does not support --kill-on-exit; traced descendants that leave the \
             capture's process group can outlive a stopped capture"
                .to_string(),
        );
    }
    match f.yama {
        Some(0) => notes.push("Yama ptrace_scope 0: classic ptrace permissions".to_string()),
        Some(1) => notes.push(
            "Yama ptrace_scope 1: tracing is limited to descendants, which is sufficient \
             because the tracer launches the program itself"
                .to_string(),
        ),
        Some(2) => notes.push(
            "Yama ptrace_scope 2: only processes with CAP_SYS_PTRACE may trace; capture as an \
             unprivileged user will fail with ptrace_denied"
                .to_string(),
        ),
        Some(3) => notes.push(
            "Yama ptrace_scope 3: ptrace is disabled until reboot; capture will fail with \
             ptrace_denied"
                .to_string(),
        ),
        Some(v) => notes.push(format!("Yama ptrace_scope has an unrecognized value {v}")),
        None if f.os == "linux" => notes.push(
            "Yama ptrace_scope is not present or not readable; ptrace is governed by classic \
             permissions and any LSM policy"
                .to_string(),
        ),
        None => {}
    }
    if f.seccomp == Some(2) {
        notes.push(
            "a seccomp filter is active (common in containers); if it blocks ptrace, capture \
             fails with ptrace_denied"
                .to_string(),
        );
    }
    notes.push(
        "Runfoil only reads host policy (Yama, seccomp, SELinux, AppArmor, container \
         settings); it never changes it"
            .to_string(),
    );
    notes
}

/// Probes live-capture readiness for `runfoil doctor`. Never fails and never changes host
/// state: it resolves the tracer, runs `-V` and `--kill-on-exit -V`, and reads Yama and
/// seccomp status from `/proc`.
pub fn probe_tracer(requested: Option<&Path>) -> TracerProbe {
    let os = std::env::consts::OS.to_string();
    let mut facts = ProbeFacts {
        os: os.clone(),
        yama: read_yama_ptrace_scope(),
        seccomp: read_seccomp_mode(),
        ..ProbeFacts::default()
    };
    let resolved = resolve_tracer(requested);
    let mut probe = TracerProbe {
        path: None,
        version: None,
        supports_kill_on_exit: false,
        usable: false,
        yama_ptrace_scope: facts.yama,
        seccomp_mode: facts.seccomp,
        os,
        arch: std::env::consts::ARCH.to_string(),
        notes: Vec::new(),
    };
    match resolved {
        Ok(path) => {
            facts.found = true;
            probe.path = Some(path.to_string_lossy().into_owned());
            match inspect_tracer(&path) {
                Ok(info) => {
                    facts.usable = true;
                    facts.kill_on_exit = info.kill_on_exit;
                    probe.version = info.version;
                    probe.supports_kill_on_exit = info.kill_on_exit;
                    probe.usable = true;
                }
                Err(e) => facts.unusable_reason = Some(e.to_string()),
            }
        }
        Err(CaptureError::TracerUnusable { path, reason }) => {
            facts.found = true;
            probe.path = Some(path.to_string_lossy().into_owned());
            facts.unusable_reason = Some(reason);
        }
        Err(_) => {}
    }
    probe.notes = probe_notes(&facts);
    probe
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    fn write_exec(dir: &Path, name: &str, mode: u32) -> PathBuf {
        let p = dir.join(name);
        fs::write(&p, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    #[test]
    fn path_search_finds_first_absolute_executable() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        write_exec(a.path(), "strace", 0o644); // not executable: skipped
        let good = write_exec(b.path(), "strace", 0o755);
        let path_var = std::env::join_paths([a.path(), b.path()]).unwrap();
        assert_eq!(resolve_with_path(None, Some(&path_var)).unwrap(), good);
    }

    #[test]
    fn relative_and_empty_path_entries_are_ignored() {
        let path_var = OsString::from(":.:relative/dir");
        assert!(matches!(
            resolve_with_path(None, Some(&path_var)),
            Err(CaptureError::TracerNotFound { requested: None })
        ));
    }

    #[test]
    fn missing_tracer_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let path_var = OsString::from(dir.path());
        assert!(matches!(
            resolve_with_path(None, Some(&path_var)),
            Err(CaptureError::TracerNotFound { requested: None })
        ));
        let missing = dir.path().join("strace");
        assert!(matches!(
            resolve_with_path(Some(&missing), Some(&path_var)),
            Err(CaptureError::TracerNotFound { requested: Some(_) })
        ));
        assert!(matches!(
            resolve_with_path(Some(Path::new("")), Some(&path_var)),
            Err(CaptureError::TracerNotFound { .. })
        ));
    }

    #[test]
    fn bare_override_is_searched_in_path() {
        let dir = tempfile::tempdir().unwrap();
        let p = write_exec(dir.path(), "mytracer", 0o755);
        let path_var = OsString::from(dir.path());
        assert_eq!(
            resolve_with_path(Some(Path::new("mytracer")), Some(&path_var)).unwrap(),
            p
        );
        assert!(matches!(
            resolve_with_path(Some(Path::new("othertracer")), Some(&path_var)),
            Err(CaptureError::TracerNotFound { requested: Some(_) })
        ));
    }

    #[test]
    fn unusable_override() {
        let dir = tempfile::tempdir().unwrap();
        let p = write_exec(dir.path(), "strace", 0o600);
        assert!(matches!(
            resolve_with_path(Some(&p), None),
            Err(CaptureError::TracerUnusable { .. })
        ));
        assert!(matches!(
            resolve_with_path(Some(dir.path()), None),
            Err(CaptureError::TracerUnusable { .. })
        ));
    }

    #[test]
    fn path_entry_bound_is_enforced() {
        // The executable sits in entry MAX_PATH_ENTRIES + 1 and must not be found; one entry
        // earlier it is found.
        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("bin");
        fs::create_dir(&good).unwrap();
        write_exec(&good, "strace", 0o755);
        let filler = dir.path().join("empty");
        fs::create_dir(&filler).unwrap();
        let mut entries = vec![filler.clone(); MAX_PATH_ENTRIES];
        entries.push(good.clone());
        let beyond = std::env::join_paths(&entries).unwrap();
        assert!(resolve_with_path(None, Some(&beyond)).is_err());
        let mut entries = vec![filler; MAX_PATH_ENTRIES - 1];
        entries.push(good);
        let within = std::env::join_paths(&entries).unwrap();
        assert!(resolve_with_path(None, Some(&within)).is_ok());
    }

    #[test]
    fn version_line_is_sanitized_and_bounded() {
        assert_eq!(
            version_line(b"\n  strace -- version 6.8\nCopyright\n").as_deref(),
            Some("strace -- version 6.8")
        );
        assert_eq!(version_line(b""), None);
        assert_eq!(version_line(b"\n \n"), None);
        let v = version_line(b"v\x1b[31m1").unwrap();
        assert!(!v.contains('\x1b'));
        let long = vec![b'a'; 1000];
        assert_eq!(version_line(&long).unwrap().len(), MAX_VERSION_BYTES);
    }

    #[test]
    fn yama_and_seccomp_parsing() {
        assert_eq!(parse_yama(b"1\n"), Some(1));
        assert_eq!(parse_yama(b" 3 "), Some(3));
        assert_eq!(parse_yama(b"x"), None);
        assert_eq!(parse_yama(b"\xff"), None);
        assert_eq!(parse_yama(b"999"), None);
        assert_eq!(
            parse_seccomp(b"Name:\tx\nSeccomp:\t2\nSeccomp_filters:\t1\n"),
            Some(2)
        );
        assert_eq!(parse_seccomp(b"Name:\tx\n"), None);
    }

    #[test]
    fn notes_cover_each_policy_state() {
        let base = ProbeFacts {
            os: "linux".into(),
            found: true,
            usable: true,
            kill_on_exit: true,
            ..ProbeFacts::default()
        };
        for (yama, needle) in [
            (Some(0), "classic"),
            (Some(1), "descendants"),
            (Some(2), "CAP_SYS_PTRACE"),
            (Some(3), "disabled"),
            (Some(9), "unrecognized"),
            (None, "not present"),
        ] {
            let n = probe_notes(&ProbeFacts {
                yama,
                ..base.clone()
            });
            assert!(n.iter().any(|l| l.contains(needle)), "{needle}: {n:?}");
            assert!(n.last().unwrap().contains("never changes"));
        }
        let n = probe_notes(&ProbeFacts {
            os: "macos".into(),
            found: false,
            ..ProbeFacts::default()
        });
        assert!(n.iter().any(|l| l.contains("requires Linux")));
        assert!(n.iter().any(|l| l.contains("not found")));
        assert!(!n.iter().any(|l| l.starts_with("Yama")));
        let n = probe_notes(&ProbeFacts {
            kill_on_exit: false,
            seccomp: Some(2),
            ..base.clone()
        });
        assert!(n.iter().any(|l| l.contains("--kill-on-exit")));
        assert!(n.iter().any(|l| l.contains("seccomp")));
        let n = probe_notes(&ProbeFacts {
            usable: false,
            unusable_reason: Some("not executable".into()),
            ..base
        });
        assert!(n.iter().any(|l| l.contains("not executable")));
    }
}
