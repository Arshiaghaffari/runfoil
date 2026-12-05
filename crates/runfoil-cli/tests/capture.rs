//! `runfoil capture` through the compiled binary, with fake tracers: small POSIX `sh`
//! scripts that answer the version probe, parse `-o FILE` and `--` like strace, and then
//! write a canned trace, print tracer messages or sleep. No real tracer is needed and no
//! host setting is touched.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use tempfile::TempDir;

/// A minimal complete trace: the root executes and exits with `code`.
fn trace_exit(code: i32) -> String {
    format!(
        "500  1733300000.000001 execve(\"/usr/bin/prog\", [\"prog\"], 0x7ffd0000 /* 3 vars */) = 0 <0.000100>\n\
         500  1733300000.000100 brk(NULL) = 0x55d0c2a3e000 <0.000008>\n\
         500  1733300000.000200 exit_group({code}) = ?\n\
         500  1733300000.000300 +++ exited with {code} +++\n"
    )
}

/// A trace whose root executed but has no exit record yet.
fn trace_running() -> String {
    "500  1733300000.000001 execve(\"/usr/bin/prog\", [\"prog\"], 0x7ffd0000 /* 3 vars */) = 0 <0.000100>\n\
     500  1733300000.000100 brk(NULL) = 0x55d0c2a3e000 <0.000008>\n"
        .to_string()
}

/// A fake tracer, its side-file directory and a private spool parent (`TMPDIR`).
struct Fake {
    _dir: TempDir,
    tracer: PathBuf,
    side: PathBuf,
    spool: PathBuf,
}

impl Fake {
    /// Builds a fake tracer. `body` runs after option parsing with `$out` (spool file),
    /// `$SIDE` and `"$@"` (program and arguments); `canned` is available as
    /// `$SIDE/canned.strace`.
    fn new(canned: Option<&str>, body: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let side = dir.path().join("side");
        let spool = dir.path().join("spool");
        fs::create_dir(&side).unwrap();
        fs::create_dir(&spool).unwrap();
        let side_str = side.to_str().unwrap();
        assert!(!side_str.contains('\''));
        if let Some(c) = canned {
            fs::write(side.join("canned.strace"), c).unwrap();
        }
        let script = format!(
            r#"#!/bin/sh
SIDE='{side_str}'
if [ "$1" = "-V" ]; then
  echo "strace -- version 6.8 (fake)"
  exit 0
fi
if [ "$1" = "--kill-on-exit" ] && [ "$2" = "-V" ]; then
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
{body}
"#
        );
        let tracer = dir.path().join("fake-strace");
        fs::write(&tracer, script).unwrap();
        fs::set_permissions(&tracer, fs::Permissions::from_mode(0o755)).unwrap();
        wait_executable(&tracer);
        Self {
            _dir: dir,
            tracer,
            side,
            spool,
        }
    }

    /// Writes `trace` to the spool and exits with `status`.
    fn canned(trace: &str, status: i32) -> Self {
        Self::new(
            Some(trace),
            &format!("cat \"$SIDE/canned.strace\" > \"$out\"\nexit {status}"),
        )
    }

    fn side(&self, name: &str) -> String {
        fs::read_to_string(self.side.join(name)).unwrap_or_default()
    }

    fn spool_is_empty(&self) -> bool {
        fs::read_dir(&self.spool).unwrap().count() == 0
    }

    fn env(&self) -> Vec<(&'static str, Option<String>)> {
        vec![
            ("SOURCE_DATE_EPOCH", Some(EPOCH.to_string())),
            ("TMPDIR", Some(self.spool.to_str().unwrap().to_string())),
        ]
    }

    /// Runs `runfoil capture --strace <fake> <extra> -- <program...>` in `w`.
    fn capture(&self, w: &Work, extra: &[&str], program: &[&str]) -> Out {
        let mut args: Vec<String> = vec![
            "capture".into(),
            "--strace".into(),
            self.tracer.to_str().unwrap().into(),
        ];
        args.extend(extra.iter().map(|s| s.to_string()));
        args.push("--".into());
        args.extend(program.iter().map(|s| s.to_string()));
        let env = self.env();
        let env: Vec<(&str, Option<&str>)> = env.iter().map(|(k, v)| (*k, v.as_deref())).collect();
        w.run_env(&args, &env)
    }
}

/// Retries a harmless exec until the freshly written script is not "text file busy" (a
/// concurrent fork in another test thread can briefly hold its write descriptor).
fn wait_executable(path: &Path) {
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

#[test]
fn missing_tracer_exits_5_and_writes_nothing() {
    let w = Work::new();
    let spool = tempfile::tempdir().unwrap();
    let o = w.run_env(
        &[
            "capture",
            "-o",
            "e.json",
            "--strace",
            "/nonexistent",
            "--",
            "/bin/true",
        ],
        &[
            ("SOURCE_DATE_EPOCH", Some(EPOCH)),
            ("TMPDIR", Some(spool.path().to_str().unwrap())),
        ],
    );
    o.expect(5).expect_class("tracer_not_found");
    assert!(o.stdout.is_empty());
    assert_stderr_prefixed(&o.stderr);
    assert!(w.entries().is_empty(), "{:?}", w.entries());
    assert_eq!(fs::read_dir(spool.path()).unwrap().count(), 0);
}

#[test]
fn unusable_tracer_exits_5() {
    let w = Work::new();
    // A file that is not executable.
    let p = w.write("not-a-tracer", b"#!/bin/sh\nexit 0\n");
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    let o = w.run(&[
        "capture",
        "-o",
        "e.json",
        "--strace",
        p.to_str().unwrap(),
        "--",
        "/bin/true",
    ]);
    o.expect(5);
    assert!(o.stdout.is_empty());
    assert!(!w.path("e.json").exists());
}

#[test]
fn completed_capture_exits_0_and_verifies() {
    let w = Work::new();
    let fake = Fake::canned(&trace_exit(7), 0);
    let o = fake.capture(&w, &["-o", "e.json"], &["prog", "arg one"]);
    o.expect(0);
    assert!(o.stdout.is_empty());
    assert!(
        o.stderr.contains("traced program exited with code 7"),
        "{}",
        o.stderr
    );
    assert!(o.stderr.contains("completion child_exited"));
    assert_stderr_prefixed(&o.stderr);
    assert!(fake.spool_is_empty(), "spool left behind");
    // The tracer received the program after `--`.
    let argv = fake.side("argv");
    assert!(argv.lines().any(|l| l == "arg one"), "{argv}");

    let v = w.run(&["verify", "e.json", "--format", "json"]);
    v.expect(0);
    assert_eq!(v.json()["status"], "pass");
    let doc = w.read_json("e.json");
    assert_schema("evidence.v1.schema.json", &doc);
    assert_eq!(doc["capture"]["source"]["kind"], "live_capture");
    assert_eq!(doc["capture"]["created_at"], "2024-12-04T08:13:20Z");
    let live = &doc["capture"]["live"];
    assert_eq!(live["completion"], "child_exited");
    assert_eq!(live["child_exit"]["code"], 7);
    assert_eq!(live["argv"][0], "prog");
    assert_eq!(live["argv"][1], "arg one");
    for f in ["e.json", "e.json.manifest.json"] {
        let mode = fs::metadata(w.path(f)).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{f}");
    }
    // The evidence feeds the analysis commands.
    w.run(&["diagnose", "e.json"]).expect(0);
    w.run(&["report", "e.json", "--format", "json"]).expect(0);
}

#[test]
fn ptrace_denied_exits_5_with_its_class() {
    let w = Work::new();
    let fake = Fake::new(
        None,
        "echo 'strace: Process 1 attached' >&2\n\
         echo 'strace: test_ptrace_get_syscall_info: PTRACE_TRACEME: Operation not permitted' >&2\n\
         exit 1",
    );
    let o = fake.capture(&w, &["-o", "e.json"], &["prog"]);
    o.expect(5).expect_class("ptrace_denied");
    assert!(o.stdout.is_empty());
    assert!(o.stderr.contains("PTRACE_TRACEME: Operation not permitted"));
    assert_stderr_prefixed(&o.stderr);
    assert!(w.entries().is_empty(), "{:?}", w.entries());
    assert!(fake.spool_is_empty());
}

#[test]
fn launch_failure_exits_5() {
    let w = Work::new();
    let fake = Fake::new(
        None,
        "echo \"strace: Can't stat '$1': No such file or directory\" >&2\nexit 1",
    );
    let o = fake.capture(&w, &["-o", "e.json"], &["no-such-program"]);
    o.expect(5).expect_class("launch_failed");
    assert!(w.entries().is_empty());
}

#[test]
fn timeout_writes_partial_evidence_and_exits_4() {
    let w = Work::new();
    let fake = Fake::new(
        Some(&trace_running()),
        "cat \"$SIDE/canned.strace\" > \"$out\"\nsleep 30\n",
    );
    let start = Instant::now();
    let o = fake.capture(&w, &["-o", "e.json", "--timeout", "1"], &["prog"]);
    assert!(start.elapsed() < Duration::from_secs(20));
    o.expect(4);
    assert!(o.stdout.is_empty());
    assert!(o.stderr.contains("completion timeout"), "{}", o.stderr);
    assert!(o.stderr.contains("partial evidence was written"));
    w.run(&["verify", "e.json"]).expect(0);
    let doc = w.read_json("e.json");
    assert_eq!(doc["capture"]["live"]["completion"], "timeout");
    assert_eq!(doc["capture"]["completeness"]["capture"], "partial");
    assert!(fake.spool_is_empty());
}

#[test]
fn interrupt_writes_partial_evidence_and_exits_4() {
    let w = Work::new();
    let fake = Fake::new(
        Some(&trace_running()),
        "cat \"$SIDE/canned.strace\" > \"$out\"\necho started > \"$SIDE/started\"\nsleep 30\n",
    );
    let mut cmd = Command::new(bin());
    cmd.args([
        "capture",
        "--strace",
        fake.tracer.to_str().unwrap(),
        "-o",
        "e.json",
        "--",
        "prog",
    ])
    .current_dir(w.dir.path())
    .env("SOURCE_DATE_EPOCH", EPOCH)
    .env("TMPDIR", &fake.spool)
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let child = cmd.spawn().unwrap();
    let start = Instant::now();
    while fake.side("started").is_empty() {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "tracer never started"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let status = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(4), "{stderr}");
    assert!(out.stdout.is_empty());
    assert!(stderr.contains("completion interrupted"), "{stderr}");
    w.run(&["verify", "e.json"]).expect(0);
    assert_eq!(
        w.read_json("e.json")["capture"]["live"]["completion"],
        "interrupted"
    );
    assert!(fake.spool_is_empty());
}

#[test]
fn max_trace_bytes_boundary() {
    let trace = trace_exit(0);
    let len = trace.len() as u64;
    let fake = Fake::canned(&trace, 0);
    let w = Work::new();
    let o = fake.capture(
        &w,
        &["-o", "at.json", "--max-trace-bytes", &len.to_string()],
        &["prog"],
    );
    o.expect(0);
    let o = fake.capture(
        &w,
        &[
            "-o",
            "below.json",
            "--max-trace-bytes",
            &(len - 1).to_string(),
        ],
        &["prog"],
    );
    o.expect(4);
    assert!(o.stderr.contains("output_limit"), "{}", o.stderr);
    w.run(&["verify", "below.json"]).expect(0);
    let doc = w.read_json("below.json");
    assert_eq!(doc["capture"]["live"]["completion"], "output_limit");
    assert_eq!(doc["accounting"]["bytes_read"], len - 1);
    // Zero is not a valid limit.
    fake.capture(&w, &["-o", "z.json", "--max-trace-bytes", "0"], &["prog"])
        .expect_operational()
        .expect_class("usage");
}

#[test]
fn existing_output_is_refused_before_the_tracer_runs() {
    let w = Work::new();
    let fake = Fake::canned(&trace_exit(0), 0);
    w.write("e.json", b"keep");
    let o = fake.capture(&w, &["-o", "e.json"], &["prog"]);
    o.expect_operational().expect_class("output_exists");
    assert_eq!(w.read("e.json"), b"keep");
    assert!(fake.side("argv").is_empty(), "the tracer ran");
    // A leftover manifest also blocks.
    fs::remove_file(w.path("e.json")).unwrap();
    w.write("e.json.manifest.json", b"keep");
    let o = fake.capture(&w, &["-o", "e.json"], &["prog"]);
    o.expect_operational().expect_class("output_exists");
    assert!(fake.side("argv").is_empty(), "the tracer ran");
    // --force replaces both.
    let o = fake.capture(&w, &["-o", "e.json", "--force"], &["prog"]);
    o.expect(0);
    w.run(&["verify", "e.json"]).expect(0);
}

#[test]
fn secrets_in_arguments_and_trace_are_not_recorded() {
    let w = Work::new();
    let trace = format!(
        "500  1733300000.000001 execve(\"/usr/bin/prog\", [\"prog\", \"--password\", \"{SECRET}\"], 0x7ffd0000 /* 3 vars */) = 0 <0.000100>\n\
         500  1733300000.000100 write(1</dev/pts/0>, \"token={SECRET}\\n\", 34) = 34 <0.000010>\n\
         500  1733300000.000200 exit_group(0) = ?\n\
         500  1733300000.000300 +++ exited with 0 +++\n"
    );
    let fake = Fake::canned(&trace, 0);
    let token = format!("--token={SECRET}");
    let o = fake.capture(
        &w,
        &["-o", "e.json"],
        &["prog", "--password", SECRET, &token],
    );
    o.expect(0);
    assert!(!o.stderr.contains(SECRET));
    let text = String::from_utf8(w.read("e.json")).unwrap();
    assert!(!text.contains(SECRET));
    for args in [
        &["report", "e.json", "--format", "json"][..],
        &["export", "e.json"],
        &["inspect", "e.json", "--format", "json"],
    ] {
        let r = w.run(args);
        r.expect(0);
        assert!(!r.text().contains(SECRET), "{args:?}");
    }
    // The tracer still received the real arguments.
    assert!(fake.side("argv").contains(SECRET));
}

#[test]
fn capture_is_reproducible_with_source_date_epoch() {
    let fake = Fake::canned(&trace_exit(0), 0);
    let a = Work::new();
    let b = Work::new();
    fake.capture(&a, &["-o", "e.json"], &["prog"]).expect(0);
    fake.capture(&b, &["-o", "e.json"], &["prog"]).expect(0);
    let strip = |w: &Work| {
        let mut v = w.read_json("e.json");
        // Wall time varies between runs; everything else is fixed by the trace, the
        // arguments and SOURCE_DATE_EPOCH.
        v["capture"]["live"]["wall_time_ms"] = serde_json::Value::Null;
        v
    };
    assert_eq!(strip(&a)["capture"]["created_at"], "2024-12-04T08:13:20Z");
    assert_eq!(strip(&a), strip(&b));
}

/// Process state letter from `ps` (`T` stopped, `Z` zombie), or `None` when the process
/// does not exist.
fn ps_state(pid: u32) -> Option<char> {
    let out = Command::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().chars().next()
}

/// Polls `cond` every 20 ms for up to 10 s.
#[track_caller]
fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let start = Instant::now();
    while !cond() {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "timed out: {what}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn gone(pid: u32) -> bool {
    matches!(ps_state(pid), None | Some('Z'))
}

fn signal(sig: &str, pid: u32) {
    let status = Command::new("kill")
        .args([&format!("-{sig}"), &pid.to_string()])
        .status()
        .unwrap();
    assert!(status.success(), "kill -{sig} {pid}");
}

impl Fake {
    /// Starts `runfoil capture --strace <fake> -o e.json <extra> -- prog` in the background,
    /// as the leader of its own process group: its parent (this test) is in another group
    /// of the same session, so the group is never orphaned and job control applies to it
    /// whatever group the test runner itself is in.
    fn spawn(&self, w: &Work, extra: &[&str]) -> std::process::Child {
        use std::os::unix::process::CommandExt;
        Command::new(bin())
            .process_group(0)
            .args([
                "capture",
                "--strace",
                self.tracer.to_str().unwrap(),
                "-o",
                "e.json",
            ])
            .args(extra)
            .args(["--", "prog"])
            .current_dir(w.dir.path())
            .env("SOURCE_DATE_EPOCH", EPOCH)
            .env("TMPDIR", &self.spool)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    /// The PID the fake tracer wrote to `$SIDE/<name>`.
    fn pid(&self, name: &str) -> u32 {
        let mut pid = 0;
        wait_for(name, || {
            pid = self.side(name).trim().parse().unwrap_or(0);
            pid > 0
        });
        pid
    }

    /// Size of the single spool file under the spool parent.
    fn spool_len(&self) -> u64 {
        let mut total = 0;
        for d in fs::read_dir(&self.spool).unwrap() {
            let d = d.unwrap().path();
            if let Ok(m) = fs::metadata(d.join("trace.strace")) {
                total += m.len();
            }
        }
        total
    }
}

/// A fake tracer that writes the running trace, records its PID, and then appends one trace
/// line every 50 ms for up to 60 s.
fn growing_fake() -> Fake {
    Fake::new(
        Some(&trace_running()),
        "cat \"$SIDE/canned.strace\" > \"$out\"\necho $$ > \"$SIDE/tracer.pid\"\n\
         i=0\nwhile [ $i -lt 1200 ]; do\n\
           echo '500  1733300000.000400 getpid() = 500 <0.000001>' >> \"$out\"\n\
           sleep 0.05\n  i=$((i+1))\ndone\n",
    )
}

/// FS-2: Ctrl-\ (SIGQUIT) takes the same graceful path as Ctrl-C: the capture group is
/// stopped, partial evidence is written and the spool is removed.
#[test]
fn quit_signal_writes_partial_evidence_and_cleans_up() {
    let w = Work::new();
    let fake = growing_fake();
    let child = fake.spawn(&w, &[]);
    let tracer = fake.pid("tracer.pid");
    signal("QUIT", child.id());
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(4), "{stderr}");
    assert!(stderr.contains("completion interrupted"), "{stderr}");
    w.run(&["verify", "e.json"]).expect(0);
    assert_eq!(
        w.read_json("e.json")["capture"]["live"]["completion"],
        "interrupted"
    );
    wait_for("tracer gone", || gone(tracer));
    assert!(fake.spool_is_empty(), "spool left behind");
}

/// fs-M4: Ctrl-Z (SIGTSTP) suspends the capture, not only Runfoil: the tracer is paused (so
/// its tracees wait at their next system call) and the spool stops growing; after SIGCONT
/// the tracer runs again and supervision continues.
#[test]
fn suspend_pauses_the_tracer_until_runfoil_is_continued() {
    let w = Work::new();
    let fake = growing_fake();
    let child = fake.spawn(&w, &[]);
    let runfoil = child.id();
    let tracer = fake.pid("tracer.pid");
    signal("TSTP", runfoil);
    wait_for("runfoil stopped", || ps_state(runfoil) == Some('T'));
    // Runfoil sends SIGSTOP to the tracer before it stops itself.
    wait_for("the tracer paused", || ps_state(tracer) == Some('T'));
    // The shell's current `sleep 0.05` may still append once; then nothing more.
    std::thread::sleep(Duration::from_millis(200));
    let paused = fake.spool_len();
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(fake.spool_len(), paused, "the spool grew while suspended");
    signal("CONT", runfoil);
    wait_for("tracer continued", || ps_state(tracer) != Some('T'));
    wait_for("spool grows again", || fake.spool_len() > paused);
    signal("INT", runfoil);
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(4), "{stderr}");
    assert!(stderr.contains("completion interrupted"), "{stderr}");
    assert!(stderr.contains("suspended 1 time (SIGTSTP)"), "{stderr}");
    w.run(&["verify", "e.json"]).expect(0);
    wait_for("tracer gone", || gone(tracer));
    assert!(fake.spool_is_empty());
}

/// FS-6: SIGTERM to Runfoil and the tracer at once is recorded as `interrupted`.
#[test]
fn sigterm_to_runfoil_and_tracer_is_interrupted() {
    let w = Work::new();
    let fake = Fake::new(
        Some(&trace_running()),
        "cat \"$SIDE/canned.strace\" > \"$out\"\necho $$ > \"$SIDE/tracer.pid\"\nsleep 30\n",
    );
    let child = fake.spawn(&w, &[]);
    let tracer = fake.pid("tracer.pid");
    let status = Command::new("kill")
        .args(["-TERM", &child.id().to_string(), &tracer.to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(4), "{stderr}");
    assert!(stderr.contains("completion interrupted"), "{stderr}");
    assert!(!stderr.contains("tracer_failed"), "{stderr}");
    assert_eq!(
        w.read_json("e.json")["capture"]["live"]["completion"],
        "interrupted"
    );
    assert!(fake.spool_is_empty());
}

/// FS-2: when Runfoil is killed with SIGKILL, its spool directory stays behind (and on
/// Linux the kernel kills the tracer, PR_SET_PDEATHSIG); the next capture with the same
/// spool parent removes the stale directory.
#[test]
fn killed_runfoil_leaves_a_spool_that_the_next_capture_removes() {
    let w = Work::new();
    let fake = growing_fake();
    let mut child = fake.spawn(&w, &[]);
    let tracer = fake.pid("tracer.pid");
    wait_for("spool written", || fake.spool_len() > 0);
    signal("KILL", child.id());
    // Not `wait_with_output`: without a parent-death signal the orphaned tracer keeps the
    // output pipes open until it is killed below.
    let status = child.wait().unwrap();
    assert_eq!(status.code(), None);
    if cfg!(target_os = "linux") {
        wait_for("tracer killed with Runfoil", || gone(tracer));
    } else {
        // No parent-death signal on this system: end the orphaned fake tracer here.
        signal("KILL", tracer);
        wait_for("tracer gone", || gone(tracer));
    }
    assert!(!w.path("e.json").exists());
    assert!(!fake.spool_is_empty(), "expected a stale spool directory");
    let next = Fake::canned(&trace_exit(0), 0);
    let args = [
        "capture",
        "--strace",
        next.tracer.to_str().unwrap(),
        "-o",
        "next.json",
        "--",
        "prog",
    ];
    let o = w.run_env(
        &args,
        &[
            ("SOURCE_DATE_EPOCH", Some(EPOCH)),
            ("TMPDIR", Some(fake.spool.to_str().unwrap())),
        ],
    );
    o.expect(0);
    assert!(
        o.stderr.contains("removed 1 stale spool directory"),
        "{}",
        o.stderr
    );
    assert!(fake.spool_is_empty(), "stale spool not removed");
}

/// fs-M1: an output whose directory is missing, is not a directory, or that is itself a
/// directory is refused before the tracer (and so the program) runs, also with --force.
#[test]
fn unusable_destination_is_refused_before_the_tracer_runs() {
    let w = Work::new();
    let fake = Fake::canned(&trace_exit(0), 0);
    w.write("plain", b"x");
    fs::create_dir(w.path("outdir")).unwrap();
    w.write("outdir.manifest.json", b"keep");
    for force in [false, true] {
        for (out, needle) in [
            ("missing-dir/e.json", "does not exist"),
            ("plain/e.json", "plain"),
            ("outdir", "is a directory"),
        ] {
            let mut extra = vec!["-o", out];
            if force {
                extra.push("--force");
            }
            let o = fake.capture(&w, &extra, &["prog"]);
            o.expect_operational().expect_class("invalid_output");
            assert!(o.stderr.contains(needle), "{out}: {}", o.stderr);
            assert!(fake.side("argv").is_empty(), "the tracer ran for {out}");
        }
    }
    // The manifest next to the directory destination was not touched.
    assert_eq!(w.read("outdir.manifest.json"), b"keep");
    assert!(fake.spool_is_empty());
}

/// FS-5: an evidence name whose manifest name (`<name>.manifest.json`) would not fit in a
/// 255-byte file name is refused before the tracer (and so the program) runs, also with
/// --force; the longest name that fits is captured and committed.
#[test]
fn overlong_output_name_is_refused_before_the_tracer_runs() {
    let w = Work::new();
    let fake = Fake::canned(&trace_exit(0), 0);
    let longest = 255 - ".manifest.json".len();
    let too_long = format!("{}.json", "a".repeat(longest + 1 - 5));
    for extra in [&[][..], &["--force"]] {
        let mut args = vec!["-o", too_long.as_str()];
        args.extend_from_slice(extra);
        let o = fake.capture(&w, &args, &["prog"]);
        o.expect_operational().expect_class("invalid_output");
        assert!(
            o.stderr.contains("255-byte file name limit"),
            "{}",
            o.stderr
        );
        assert!(fake.side("argv").is_empty(), "the tracer ran");
    }
    let ok = format!("{}.json", "b".repeat(longest - 5));
    fake.capture(&w, &["-o", &ok], &["prog"]).expect(0);
    w.run(&["verify", &ok]).expect(0);
    assert_eq!(w.entries(), [ok.clone(), format!("{ok}.manifest.json")]);
    assert!(fake.spool_is_empty());
}

/// The evidence budget flag reaches the import and is recorded in the evidence limits. A
/// budget the trace does not fit in stops the import with limit_max_evidence_bytes: the
/// capture is `output_limit` (exit 4), standard error names the limit and the budget, and
/// the partial evidence stays within the budget and verifies.
#[test]
fn max_evidence_bytes_is_recorded() {
    let w = Work::new();
    let fake = Fake::canned(&trace_exit(0), 0);
    fake.capture(
        &w,
        &["-o", "e.json", "--max-evidence-bytes", "1048576"],
        &["prog"],
    )
    .expect(0);
    assert_eq!(
        w.read_json("e.json")["limits"]["max_evidence_bytes"],
        1_048_576
    );

    let o = fake.capture(
        &w,
        &["-o", "small.json", "--max-evidence-bytes", "4096"],
        &["prog"],
    );
    o.expect(4);
    assert!(o.stderr.contains("completion output_limit"), "{}", o.stderr);
    assert!(
        o.stderr
            .contains("warning: input processing stopped early (limit_max_evidence_bytes)"),
        "{}",
        o.stderr
    );
    assert!(o.stderr.contains("4096-byte budget"), "{}", o.stderr);
    let doc = w.read_json("small.json");
    assert_eq!(doc["accounting"]["stop_reason"], "limit_max_evidence_bytes");
    assert_eq!(doc["capture"]["live"]["completion"], "output_limit");
    assert!(w.read("small.json").len() <= 4096);
    w.run(&["verify", "small.json"]).expect(0);

    for bad in ["0", "1073741824"] {
        fake.capture(
            &w,
            &["-o", "z.json", "--max-evidence-bytes", bad],
            &["prog"],
        )
        .expect_operational()
        .expect_class("usage");
    }
    assert!(fake.spool_is_empty());
}

/// On Linux the tracer dies with Runfoil (PR_SET_PDEATHSIG), even when the test sends no
/// signal to the tracer itself.
#[cfg(target_os = "linux")]
#[test]
fn tracer_dies_with_runfoil_on_linux() {
    let w = Work::new();
    let fake = growing_fake();
    let mut child = fake.spawn(&w, &[]);
    let tracer = fake.pid("tracer.pid");
    signal("KILL", child.id());
    // `wait`, not `wait_with_output`: a surviving tracer would hold the output pipes open
    // and hide the failure behind the pipe wait.
    let _ = child.wait().unwrap();
    let start = Instant::now();
    wait_for("tracer killed with Runfoil", || gone(tracer));
    assert!(start.elapsed() < Duration::from_secs(2));
}

/// retest:fs F2: a terminating signal that Runfoil used not to handle (here `SIGUSR1` and
/// `SIGALRM`) takes the graceful interrupt path instead of killing Runfoil and orphaning the
/// tracer and the spool.
#[test]
fn other_terminating_signals_interrupt_gracefully() {
    for sig in ["USR1", "ALRM"] {
        let w = Work::new();
        let fake = growing_fake();
        let child = fake.spawn(&w, &[]);
        let tracer = fake.pid("tracer.pid");
        wait_for("spool written", || fake.spool_len() > 0);
        signal(sig, child.id());
        let out = child.wait_with_output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(4), "SIG{sig}: {stderr}");
        assert!(stderr.contains("completion interrupted"), "{stderr}");
        w.run(&["verify", "e.json"]).expect(0);
        wait_for("tracer gone", || gone(tracer));
        assert!(fake.spool_is_empty(), "spool left behind");
    }
}

/// hunt-fs F2, retest:fs N1: signals that are ignored when Runfoil starts (as under
/// `nohup`, or for a background job of a non-interactive shell) stay ignored: they neither
/// interrupt nor suspend the capture.
#[test]
fn signals_ignored_at_startup_stay_ignored() {
    let w = Work::new();
    let fake = Fake::new(
        Some(&trace_exit(0)),
        "cat \"$SIDE/canned.strace\" > \"$out\"\necho $$ > \"$SIDE/tracer.pid\"\nsleep 2\nexit 0\n",
    );
    let child = Command::new("/bin/sh")
        .args([
            "-c",
            "trap '' QUIT HUP INT USR1 TSTP; exec \"$0\" \"$@\"",
            bin(),
            "capture",
            "--strace",
            fake.tracer.to_str().unwrap(),
            "-o",
            "e.json",
            "--timeout",
            "30",
            "--",
            "prog",
        ])
        .current_dir(w.dir.path())
        .env("SOURCE_DATE_EPOCH", EPOCH)
        .env("TMPDIR", &fake.spool)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let runfoil = child.id();
    fake.pid("tracer.pid");
    for sig in ["QUIT", "HUP", "INT", "USR1", "TSTP"] {
        signal(sig, runfoil);
        std::thread::sleep(Duration::from_millis(100));
        assert_ne!(ps_state(runfoil), Some('T'), "stopped by SIG{sig}");
    }
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(stderr.contains("completion child_exited"), "{stderr}");
    assert!(!stderr.contains("suspended"), "{stderr}");
    assert!(fake.spool_is_empty());
}

/// hunt-fs F2, retest:fs N1: in an orphaned process group the kernel discards `SIGTSTP`
/// (nothing could ever continue the process); Runfoil follows the same rule, so the
/// capture is not frozen and `--timeout` still ends it.
#[test]
fn suspend_is_discarded_in_an_orphaned_process_group() {
    use std::os::unix::process::CommandExt;
    let w = Work::new();
    let fake = growing_fake();
    // `sh` starts Runfoil and a control `sleep` in a new process group and exits, so both
    // are reparented outside the session's other groups: the group is orphaned.
    let script = "\"$0\" capture --strace \"$1\" -o e.json --timeout 3 -- prog \
                  </dev/null >out.txt 2>err.txt & echo $! > rf.pid; \
                  /bin/sleep 30 </dev/null >/dev/null 2>&1 & echo $! > ctl.pid";
    let status = Command::new("/bin/sh")
        .args(["-c", script, bin(), fake.tracer.to_str().unwrap()])
        .process_group(0)
        .current_dir(w.dir.path())
        .env("SOURCE_DATE_EPOCH", EPOCH)
        .env("TMPDIR", &fake.spool)
        .status()
        .unwrap();
    assert!(status.success());
    let read_pid = |name: &str| -> u32 {
        let mut pid = 0;
        wait_for(name, || {
            pid = fs::read_to_string(w.path(name))
                .unwrap_or_default()
                .trim()
                .parse()
                .unwrap_or(0);
            pid > 0
        });
        pid
    };
    let runfoil = read_pid("rf.pid");
    let control = read_pid("ctl.pid");
    let tracer = fake.pid("tracer.pid");
    signal("TSTP", control);
    std::thread::sleep(Duration::from_millis(300));
    let orphaned = ps_state(control) != Some('T');
    signal("CONT", control);
    signal("KILL", control);
    if !orphaned {
        // This environment does not orphan the group (for example the test runs in the
        // same session as the process that adopts orphans): nothing to check here.
        signal("INT", runfoil);
        wait_for("runfoil gone", || gone(runfoil));
        return;
    }
    signal("TSTP", runfoil);
    std::thread::sleep(Duration::from_millis(500));
    let states = (ps_state(runfoil), ps_state(tracer));
    if states.0 == Some('T') || states.1 == Some('T') {
        // Do not leave stopped processes behind when the check fails.
        signal("CONT", runfoil);
        let _ = Command::new("kill")
            .args(["-CONT", &tracer.to_string()])
            .status();
    }
    assert_ne!(states.0, Some('T'), "Runfoil stopped in an orphaned group");
    assert_ne!(states.1, Some('T'), "the tracer stayed stopped");
    // The timeout still ends the capture.
    wait_for("runfoil gone", || gone(runfoil));
    let err = fs::read_to_string(w.path("err.txt")).unwrap();
    assert!(err.contains("completion timeout"), "{err}");
    assert!(!err.contains("suspended"), "{err}");
    w.run(&["verify", "e.json"]).expect(0);
    wait_for("tracer gone", || gone(tracer));
    assert!(fake.spool_is_empty());
}

/// hunt-cli F1: a tracer message glued to a partial line of the program's standard error
/// is still filtered, redacted and counted, never forwarded.
#[test]
fn tracer_message_after_partial_program_output_is_filtered() {
    let w = Work::new();
    let fake = Fake::new(
        Some(&trace_exit(0)),
        "cat \"$SIDE/canned.strace\" > \"$out\"\nprintf 'working... ' >&2\n\
         printf 'strace: some warning token=RUNFOIL_DUMMY_SECRET_F3_3\\n' >&2\n\
         printf 'done\\n' >&2\nexit 0\n",
    );
    let o = fake.capture(&w, &["-o", "e.json"], &["prog"]);
    o.expect(0);
    assert!(
        !o.stderr.contains("RUNFOIL_DUMMY_SECRET_F3_3"),
        "{}",
        o.stderr
    );
    assert!(o.stderr.contains("working... done\n"), "{}", o.stderr);
    assert!(
        o.stderr.contains("runfoil: tracer messages: 1 (1 kept)"),
        "{}",
        o.stderr
    );
    assert!(
        o.stderr
            .contains("runfoil: tracer: strace: some warning token="),
        "{}",
        o.stderr
    );
}

/// hunt-fs F0: a spool replaced by a FIFO does not hang the capture.
#[test]
fn spool_swapped_for_a_fifo_does_not_hang() {
    let w = Work::new();
    let fake = Fake::new(
        Some(&trace_exit(0)),
        "exec 3>\"$out\"\ncat \"$SIDE/canned.strace\" >&3\nrm -f \"$out\" && mkfifo \"$out\"\nexit 0\n",
    );
    let mut child = Command::new(bin())
        .args(["capture", "--strace", fake.tracer.to_str().unwrap()])
        .args(["-o", "e.json", "--timeout", "5", "--", "prog"])
        .current_dir(w.dir.path())
        .env("SOURCE_DATE_EPOCH", EPOCH)
        .env("TMPDIR", &fake.spool)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > Duration::from_secs(30) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the capture hung on a FIFO at the spool path");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(stderr.contains("completion child_exited"), "{stderr}");
    w.run(&["verify", "e.json"]).expect(0);
    assert!(fake.spool_is_empty(), "spool left behind");
}

/// hunt-fs F1: capture refuses a destination the writer would reject before the tracer
/// starts, also with `--force`, and keeps a sibling manifest.
#[test]
fn capture_refuses_paths_without_a_file_name_before_the_tracer_starts() {
    let w = Work::new();
    w.write("x.manifest.json", b"keep");
    let fake = Fake::canned(&trace_exit(0), 0);
    for out in ["newdir/", "x/", "x/.", "ev.json/."] {
        for extra in [&[][..], &["--force"][..]] {
            let mut args = vec!["-o", out];
            args.extend_from_slice(extra);
            let o = fake.capture(&w, &args, &["prog"]);
            o.expect(2).expect_class("invalid_output");
        }
    }
    assert!(fake.side("argv").is_empty(), "the tracer ran");
    assert_eq!(w.read("x.manifest.json"), b"keep");
}
