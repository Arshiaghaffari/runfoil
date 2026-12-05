//! End-to-end test: run the acceptance runner against the workspace's own `runfoil`
//! binary, which this test builds with the cargo that runs it. There is no skip path: if
//! the binary cannot be built or located, the test fails.

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;

fn workspace_root() -> PathBuf {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..");
    dir.canonicalize()
        .unwrap_or_else(|e| panic!("cannot resolve the workspace root {}: {e}", dir.display()))
}

fn runner() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_runfoil-acceptance"))
}

/// The workspace's `runfoil` binary, built once per test process with `$CARGO build -p
/// runfoil` (same target directory as the running test). Cargo reports the executable
/// path in its JSON messages, so no target-directory layout is assumed.
fn runfoil_binary() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(build_runfoil)
}

fn build_runfoil() -> PathBuf {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let out = Command::new(&cargo)
        .current_dir(workspace_root())
        .args([
            "build",
            "--locked",
            "-p",
            "runfoil",
            "--bin",
            "runfoil",
            "--message-format=json-render-diagnostics",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()
        .unwrap_or_else(|e| panic!("cannot start {cargo:?} to build the runfoil binary: {e}"));
    assert!(
        out.status.success(),
        "`cargo build --locked -p runfoil` failed ({}); the end-to-end test needs that binary",
        out.status
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines() {
        let Ok(msg) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let is_bin = msg["reason"] == "compiler-artifact"
            && msg["target"]["name"] == "runfoil"
            && msg["target"]["kind"]
                .as_array()
                .is_some_and(|k| k.iter().any(|x| x == "bin"));
        if is_bin && let Some(exe) = msg["executable"].as_str() {
            let path = PathBuf::from(exe);
            assert!(path.is_file(), "cargo reported {exe}, which is not a file");
            return path;
        }
    }
    panic!("`cargo build -p runfoil` succeeded but reported no runfoil executable");
}

fn run(args: &[&std::ffi::OsStr]) -> Output {
    Command::new(runner())
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot start runfoil-acceptance: {e}"))
}

fn fixtures() -> PathBuf {
    workspace_root().join("fixtures").join("acceptance")
}

fn schemas() -> PathBuf {
    workspace_root().join("schemas")
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn os(s: &str) -> &std::ffi::OsStr {
    std::ffi::OsStr::new(s)
}

fn full_run(cli: &Path, work: &Path, format: &str) -> Output {
    run(&[
        os("--cli"),
        cli.as_os_str(),
        os("--fixtures"),
        fixtures().as_os_str(),
        os("--schemas"),
        schemas().as_os_str(),
        os("--work"),
        work.as_os_str(),
        os("--format"),
        os(format),
    ])
}

fn checks_of(report: &Value) -> Vec<(String, u64, String)> {
    report["checks"]
        .as_array()
        .unwrap_or_else(|| panic!("report has no checks array: {report}"))
        .iter()
        .map(|c| {
            (
                c["id"].as_str().unwrap_or_default().to_string(),
                c["item"].as_u64().unwrap_or(0),
                c["status"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

fn dir_is_empty(dir: &Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|mut d| d.next().is_none())
}

#[test]
fn every_check_passes_against_the_workspace_binary() {
    let cli = runfoil_binary();
    let canonical = cli.canonicalize().unwrap();
    let bytes = std::fs::read(&canonical).unwrap();
    let work = tempfile::tempdir().unwrap();

    // JSON report.
    let out = full_run(cli, work.path(), "json");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["format"], "runfoil-acceptance");
    assert_eq!(report["format_version"], 1);
    assert_eq!(report["cli"]["path"], canonical.display().to_string());
    assert_eq!(report["cli"]["sha256"], sha256_hex(&bytes));
    assert_eq!(report["cli"]["bytes"], bytes.len() as u64);
    assert!(
        report["cli"]["version"]
            .as_str()
            .is_some_and(|v| v.starts_with("runfoil ")),
        "{}",
        report["cli"]
    );
    let files: Vec<&str> = report["fixtures"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["file"].as_str().unwrap())
        .collect();
    assert_eq!(
        files,
        [
            "labels.json",
            "notewell-changed.strace",
            "notewell-good-renumbered.strace",
            "notewell-good.strace"
        ]
    );
    for f in report["fixtures"].as_array().unwrap() {
        let data = std::fs::read(fixtures().join(f["file"].as_str().unwrap())).unwrap();
        assert_eq!(f["sha256"], sha256_hex(&data));
    }
    let checks = checks_of(&report);
    let failed: Vec<&(String, u64, String)> =
        checks.iter().filter(|(_, _, st)| st != "PASS").collect();
    assert!(failed.is_empty(), "failed checks: {failed:?}\n{stdout}");
    let ids: BTreeSet<&str> = checks.iter().map(|(id, _, _)| id.as_str()).collect();
    assert_eq!(ids.len(), checks.len(), "check IDs are not unique");
    let items: BTreeSet<u64> = checks.iter().map(|(_, item, _)| *item).collect();
    assert_eq!(items, (1..=6).collect::<BTreeSet<u64>>());
    for id in [
        "M1-LABELS-CHANGED",
        "M2-ID-OPTIONS",
        "M2-HARDENED-EVIDENCE",
        "M2-RESOLVE-PAIR",
        "M2-PID-HISTORIES",
        "M3-HARDENED-BASELINE",
        "M3-COMPARE-CHANGED",
        "M3-COMPARE-RENUMBERED",
        "M4-NEGATIVE-CONTROL",
        "M4-RENAMED",
        "M5-SECRET-SCAN",
        "M6-DANGLING-REFERENCE",
        "M6-CAPTURE-ID-EDITED",
        "M6-ANALYSIS-REFUSES",
        "S-EXPORT",
    ] {
        assert!(ids.contains(id), "check {id} is missing");
    }
    assert_eq!(
        checks
            .iter()
            .filter(|(id, _, _)| id.starts_with("S-"))
            .count(),
        11,
        "one schema check per schema kind"
    );
    assert_eq!(report["summary"]["passed"], checks.len() as u64);
    assert_eq!(report["summary"]["failed"], 0);
    for c in report["checks"].as_array().unwrap() {
        let ev = c["evidence"].as_str().unwrap();
        assert!(!ev.is_empty(), "{} has no evidence", c["id"]);
        assert!(!ev.contains(work.path().to_str().unwrap()), "{ev}");
    }
    assert!(
        dir_is_empty(work.path()),
        "the work directory was not removed"
    );

    // Text report: same checks in the same order, contract header and summary lines.
    let out = full_run(cli, work.path(), "text");
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines[0],
        format!("runfoil-acceptance {}", env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(
        lines[1],
        format!(
            "cli: {} sha256 {} bytes {}",
            canonical.display(),
            sha256_hex(&bytes),
            bytes.len()
        )
    );
    assert!(
        lines[2].starts_with("cli version: runfoil "),
        "{}",
        lines[2]
    );
    let body = &lines[3..lines.len() - 1];
    assert_eq!(body.len(), checks.len());
    for (line, (id, _, _)) in body.iter().zip(&checks) {
        assert!(line.starts_with(&format!("PASS {id} ")), "{line}");
    }
    assert_eq!(
        lines[lines.len() - 1],
        format!("summary: {} passed, 0 failed", checks.len())
    );
    assert!(
        dir_is_empty(work.path()),
        "the work directory was not removed"
    );

    // A CLI that fails every command: every check still runs and fails, nothing stops
    // at the first failure, and the exit status is 1.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let bin = tempfile::tempdir().unwrap();
        let fake = bin.path().join("runfoil");
        std::fs::write(
            &fake,
            "#!/bin/sh\nif [ \"$1\" = version ]; then echo 'runfoil 0.0.0-broken'; exit 0; fi\n\
             echo 'runfoil: error[usage]: broken on purpose' >&2\nexit 2\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let out = run(&[
            os("--cli"),
            fake.as_os_str(),
            os("--fixtures"),
            fixtures().as_os_str(),
            os("--schemas"),
            schemas().as_os_str(),
            os("--work"),
            work.path().as_os_str(),
            os("--keep-work"),
            os("--format"),
            os("json"),
        ]);
        assert_eq!(out.status.code(), Some(1));
        let broken: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(broken["cli"]["version"], "runfoil 0.0.0-broken");
        let broken_checks = checks_of(&broken);
        let same_ids: Vec<&str> = broken_checks.iter().map(|(id, _, _)| id.as_str()).collect();
        let real_ids: Vec<&str> = checks.iter().map(|(id, _, _)| id.as_str()).collect();
        assert_eq!(same_ids, real_ids, "the broken run did not run every check");
        assert!(broken_checks.iter().all(|(_, _, st)| st == "FAIL"));
        assert_eq!(broken["summary"]["passed"], 0);
        assert_eq!(broken["summary"]["failed"], checks.len() as u64);
        for c in broken["checks"].as_array().unwrap() {
            assert!(c["evidence"].as_str().unwrap().starts_with("FAIL: "), "{c}");
        }
        // --keep-work keeps a private directory and names it on standard error.
        let kept: Vec<PathBuf> = std::fs::read_dir(work.path())
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(kept.len(), 1, "{kept:?}");
        let mode = std::fs::metadata(&kept[0]).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("kept work directory"), "{err}");
    }
}

#[test]
fn environment_and_usage_errors_exit_2() {
    // Any executable stands in for the CLI where the run stops before invoking it.
    let exe = runner();
    let missing = workspace_root().join("no-such-runfoil-binary");
    let tmp = tempfile::tempdir().unwrap();
    let not_exec = tmp.path().join("runfoil");
    std::fs::write(&not_exec, "not a program").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&not_exec, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let empty_fixtures = tmp.path().join("fixtures");
    std::fs::create_dir(&empty_fixtures).unwrap();
    let fx = fixtures();
    let cases: Vec<(&str, Vec<&std::ffi::OsStr>)> = vec![
        (
            "missing CLI",
            vec![
                os("--cli"),
                missing.as_os_str(),
                os("--fixtures"),
                fx.as_os_str(),
            ],
        ),
        #[cfg(unix)]
        (
            "CLI not executable",
            vec![
                os("--cli"),
                not_exec.as_os_str(),
                os("--fixtures"),
                fx.as_os_str(),
            ],
        ),
        (
            "fixtures directory missing",
            vec![
                os("--cli"),
                exe.as_os_str(),
                os("--fixtures"),
                missing.as_os_str(),
            ],
        ),
        (
            "fixtures unreadable",
            vec![
                os("--cli"),
                exe.as_os_str(),
                os("--fixtures"),
                empty_fixtures.as_os_str(),
            ],
        ),
        ("no arguments", vec![]),
        ("no --fixtures", vec![os("--cli"), exe.as_os_str()]),
        (
            "bad format",
            vec![
                os("--cli"),
                exe.as_os_str(),
                os("--fixtures"),
                fx.as_os_str(),
                os("--format"),
                os("xml"),
            ],
        ),
    ];
    for (name, args) in cases {
        let out = run(&args);
        assert_eq!(out.status.code(), Some(2), "{name}");
        assert!(out.stdout.is_empty(), "{name}: wrote a report");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("runfoil-acceptance: error"),
            "{name}"
        );
    }
    let help = run(&[os("--help")]);
    assert_eq!(help.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&help.stdout).starts_with("Usage: runfoil-acceptance --cli PATH")
    );
}

/// A FIFO (or any other non-regular file) in place of a fixture is refused with the
/// environment exit code instead of blocking the runner forever in `open`/`read`. The
/// runner is spawned under a watchdog: if it is still running after the deadline, the test
/// kills that child (and only that child) and fails.
#[cfg(unix)]
#[test]
fn a_fifo_in_the_fixtures_directory_is_refused_not_read() {
    use std::time::{Duration, Instant};
    let exe = runner();
    for fifo_name in ["labels.json", "notewell-changed.strace"] {
        let dir = tempfile::tempdir().unwrap();
        for entry in std::fs::read_dir(fixtures()).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name();
            if name.to_str() == Some(fifo_name) {
                continue;
            }
            std::fs::copy(entry.path(), dir.path().join(&name)).unwrap();
        }
        let fifo = dir.path().join(fifo_name);
        let made = Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap_or_else(|e| panic!("cannot run mkfifo: {e}"));
        assert!(made.success(), "mkfifo failed");
        let mut child = Command::new(&exe)
            .args([
                os("--cli"),
                exe.as_os_str(),
                os("--fixtures"),
                dir.path().as_os_str(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{fifo_name}: the runner blocked on a FIFO fixture for 30 s");
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let out = child.wait_with_output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(status.code(), Some(2), "{fifo_name}: {stderr}");
        assert!(out.stdout.is_empty(), "{fifo_name}: wrote a report");
        assert!(
            stderr.contains(&format!(
                "fixture {fifo_name} is unreadable: not a regular file"
            )),
            "{fifo_name}: {stderr}"
        );
    }
}
