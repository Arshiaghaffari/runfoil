#!/usr/bin/env python3
"""Runfoil benchmark harness: times whole `runfoil` processes on deterministic datasets.

    python3 -I run_bench.py --cli PATH [--out DIR] [--quick] [options]

Normally started through `research/bench/run-bench.sh`. Python 3.8+ standard library only.

For every dataset size the harness generates two traces with the lab generator
(`research/lab/scenarios/14-large-trace/generate.py`, seeds 1414 and 1415), imports both
once (untimed setup), then times `import strace`, `verify`, `graph --format json`,
`diagnose --format json`, `diff --format json`, `fingerprint --format json`,
`report --format markdown` and `export` as whole processes: one warm-up round and N
measured rounds, round-robin over the commands. Every sample is kept. It also times
`runfoil --version` (process start and exit only) and, on Linux with a usable tracer,
the overhead of live capture on two benign shell workloads.

Timing boundary of one sample: from just before the harness spawns the measurement tool
(`/usr/bin/time -l` on macOS, `/usr/bin/time -v` on Linux) until the harness has reaped
it. This includes starting the time tool and the runfoil process (exec, dynamic loading),
reading every input file, all computation, writing every output (the `-o` file, or
standard output redirected to a file in the work directory), and process exit. Removing
the previous run's outputs, hashing outputs and reading the time tool's report happen
outside the boundary.

Results go to --out: results.json (format runfoil-bench/1, every sample included),
samples.csv (one row per sample) and summary.md. Absolute paths are never recorded: the
repository, the work directory, the output directory and $HOME are written as <repo>,
<work>, <out> and $HOME.

Exit status: 0 every measurement completed with the expected exit codes and identical
outputs across runs; 1 at least one measurement failed or was skipped (the reason is in
the results); 2 usage or environment error (CLI missing or not executable, generator
missing, unusable output directory). Live tracing overhead being unavailable is recorded,
not a failure.
"""

import argparse
import csv
import datetime
import hashlib
import json
import math
import os
import platform
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time

FORMAT = "runfoil-bench"
FORMAT_VERSION = 1
HARNESS_VERSION = "1.0.0"

DEFAULT_SIZES = [10000, 100000, 800000]
DEFAULT_RUNS = 5
QUICK_RUNS = 3
DEFAULT_WARMUP = 1
SEED_LEFT = 1414
SEED_RIGHT = 1415
# Fixed creation time for the evidence the harness imports, so import outputs are
# byte-identical across runs (CLI_REFERENCE.md, SOURCE_DATE_EPOCH). It does not affect timing.
SOURCE_DATE_EPOCH = "1796380000"
DEFAULT_TIMEOUT_S = 900
# Evidence larger than this is refused by every analysis command (docs/CLI_REFERENCE.md,
# "Evidence files larger than 1 GiB are refused"). Recorded next to the dataset sizes.
EVIDENCE_READ_LIMIT = 1 << 30
# Between the two largest sizes, a scaling exponent above this is flagged for a closer look.
SUPERLINEAR_EXPONENT = 1.2

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
GENERATOR = os.path.join(REPO, "research", "lab", "scenarios", "14-large-trace", "generate.py")
GENERATOR_EXPECTED = os.path.join(REPO, "research", "lab", "scenarios", "14-large-trace", "expected.json")

TIMED_COMMANDS = ["import", "verify", "graph", "diagnose", "diff", "fingerprint", "report", "export"]

LIVE_WORKLOADS = [
    {
        "name": "shell-io-loop",
        "description": "POSIX shell loop of N truncating redirections to a file in the work "
                       "directory (openat/dup/close in one process, no fork)",
        "iterations": 20000,
        "script": 'i=0; while [ "$i" -lt {n} ]; do : > bench-io.tmp; i=$((i+1)); done; rm -f bench-io.tmp',
    },
    {
        "name": "shell-exec-loop",
        "description": "POSIX shell loop that starts the `true` program N times (fork/exec/wait heavy)",
        "iterations": 300,
        "script": 'i=0; while [ "$i" -lt {n} ]; do {true}; i=$((i+1)); done',
    },
]


class UsageError(Exception):
    """A usage or environment problem: exit status 2."""


# --------------------------------------------------------------------------- utilities

def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def log(msg):
    sys.stderr.write("run-bench: " + msg + "\n")
    sys.stderr.flush()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def remove_quietly(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def exit_code_from_status(status):
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    if os.WIFSIGNALED(status):
        return -os.WTERMSIG(status)
    return -1


def run_capture(argv, cwd=None, env=None, timeout=120):
    """Runs a short helper command and returns (exit_code, stdout, stderr) as text."""
    try:
        p = subprocess.run(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as e:
        return None, "", str(e)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def stat_summary(values):
    vals = [v for v in values if v is not None]
    if not vals:
        return None
    return {"n": len(vals), "median": statistics.median(vals), "min": min(vals), "max": max(vals)}


def fmt_s(x):
    return "-" if x is None else "%.3f" % x


def fmt_mib(x):
    return "-" if x is None else "%.1f" % (x / (1 << 20))


def fmt_rate(x):
    if x is None:
        return "-"
    if x >= 1e6:
        return "%.2fM" % (x / 1e6)
    if x >= 1e3:
        return "%.1fk" % (x / 1e3)
    return "%.0f" % x


def error_classes(text):
    return sorted(set(re.findall(r"error\[([a-z_]+)\]", text)))


class Sanitizer:
    """Replaces private absolute paths with placeholders in every recorded string."""

    def __init__(self):
        self.pairs = []

    def add(self, path, placeholder):
        if not path:
            return
        for p in {path, os.path.realpath(path)}:
            p = p.rstrip("/")
            if p and p != "/" and (p, placeholder) not in self.pairs:
                self.pairs.append((p, placeholder))
        self.pairs.sort(key=lambda pr: len(pr[0]), reverse=True)

    def __call__(self, text):
        if not isinstance(text, str):
            return text
        for p, r in self.pairs:
            text = text.replace(p, r)
        return text

    def deep(self, obj):
        if isinstance(obj, str):
            return self(obj)
        if isinstance(obj, list):
            return [self.deep(x) for x in obj]
        if isinstance(obj, dict):
            return {k: self.deep(v) for k, v in obj.items()}
        return obj


# --------------------------------------------------------------------------- measurement tool

class TimeTool:
    """Wraps each sample in the platform's /usr/bin/time (or falls back to os.wait4 rusage)."""

    def __init__(self):
        self.system = platform.system()
        self.kind = None
        self.argv = []
        self.rss_unit = None
        self.description = None
        self.probe_note = None
        path = "/usr/bin/time"
        if self.system == "Darwin":
            flag, unit = "-l", "bytes"
        elif self.system == "Linux":
            flag, unit = "-v", "KiB"
        else:
            flag, unit = None, None
        if flag and os.access(path, os.X_OK):
            code, _, err = run_capture([path, flag, sys.executable, "-I", "-c", "pass"])
            parsed = self.parse_report(err, kind="darwin" if self.system == "Darwin" else "gnu")
            if code == 0 and parsed.get("max_rss_bytes"):
                self.kind = "darwin" if self.system == "Darwin" else "gnu"
                self.argv = [path, flag]
                self.rss_unit = unit
                self.description = "%s %s (maximum resident set size reported in %s)" % (path, flag, unit)
                return
            self.probe_note = "%s %s did not produce a usable report (exit %s)" % (path, flag, code)
        elif flag:
            self.probe_note = "%s not found or not executable" % path
        else:
            self.probe_note = "no known /usr/bin/time report format for %s" % self.system
        self.kind = "wait4"
        self.argv = []
        self.rss_unit = "bytes" if self.system == "Darwin" else "KiB"
        self.description = ("python os.wait4() rusage of the runfoil process (ru_maxrss in %s); "
                            "fallback because %s" % (self.rss_unit, self.probe_note))

    @staticmethod
    def parse_report(text, kind):
        out = {}
        if kind == "darwin":
            m = re.findall(r"^\s*([0-9.]+) real\s+([0-9.]+) user\s+([0-9.]+) sys\s*$", text, re.M)
            if m:
                real, user, sys_ = m[-1]
                out.update(real_s=float(real), user_s=float(user), sys_s=float(sys_))
            m = re.findall(r"^\s*(\d+)\s+maximum resident set size\s*$", text, re.M)
            if m:
                out["max_rss_bytes"] = int(m[-1])
            m = re.findall(r"^\s*(\d+)\s+peak memory footprint\s*$", text, re.M)
            if m:
                out["peak_footprint_bytes"] = int(m[-1])
        elif kind == "gnu":
            m = re.findall(r"^\s*Maximum resident set size \(kbytes\): (\d+)\s*$", text, re.M)
            if m:
                out["max_rss_bytes"] = int(m[-1]) * 1024
            m = re.findall(r"^\s*User time \(seconds\): ([0-9.]+)\s*$", text, re.M)
            if m:
                out["user_s"] = float(m[-1])
            m = re.findall(r"^\s*System time \(seconds\): ([0-9.]+)\s*$", text, re.M)
            if m:
                out["sys_s"] = float(m[-1])
            m = re.findall(r"^\s*Elapsed \(wall clock\) time \(h:mm:ss or m:ss\): ([0-9:.]+)\s*$", text, re.M)
            if m:
                parts = m[-1].split(":")
                secs = 0.0
                for part in parts:
                    secs = secs * 60 + float(part)
                out["real_s"] = secs
        return out

    def strip_report(self, text):
        """Returns the child's own standard error without the time tool's report."""
        if self.kind == "darwin":
            m = list(re.finditer(r"^\s*[0-9.]+ real\s+[0-9.]+ user\s+[0-9.]+ sys\s*$", text, re.M))
            return text[:m[-1].start()] if m else text
        if self.kind == "gnu":
            idx = text.rfind("\tCommand being timed:")
            if idx < 0:
                idx = text.rfind("Command being timed:")
            head = text[:idx] if idx >= 0 else text
            return re.sub(r"(?m)^Command (exited with non-zero status|terminated by signal) .*\n?", "", head)
        return text

    def run(self, argv, cwd, env, stdout_path, timeout_s):
        """Runs one sample. Returns a dict with elapsed_s, exit_code, rusage fields, stderr."""
        cmd = self.argv + argv
        err_file = tempfile.TemporaryFile()
        out_file = open(stdout_path, "wb") if stdout_path else None
        timed_out = []
        try:
            t0 = time.perf_counter_ns()
            # A new session makes the time tool and runfoil one process group, so a timeout
            # stops both (killing only /usr/bin/time would leave runfoil running).
            p = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                 stdout=out_file if out_file else subprocess.DEVNULL, stderr=err_file,
                                 start_new_session=True)

            def on_timeout():
                timed_out.append(True)
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except OSError:
                    pass

            timer = threading.Timer(timeout_s, on_timeout)
            timer.start()
            try:
                _, status, rusage = os.wait4(p.pid, 0)
            finally:
                timer.cancel()
            t1 = time.perf_counter_ns()
            p.returncode = exit_code_from_status(status)
        finally:
            if out_file:
                out_file.close()
        err_file.seek(0)
        err = err_file.read().decode("utf-8", "replace")
        err_file.close()
        res = {"elapsed_s": (t1 - t0) / 1e9, "exit_code": p.returncode, "timed_out": bool(timed_out)}
        if self.kind == "wait4":
            scale = 1 if self.rss_unit == "bytes" else 1024
            res.update(max_rss_bytes=int(rusage.ru_maxrss) * scale, user_s=rusage.ru_utime,
                       sys_s=rusage.ru_stime, real_s=None)
            res["stderr"] = err
        else:
            res.update(self.parse_report(err, self.kind))
            res["stderr"] = self.strip_report(err)
        return res


# --------------------------------------------------------------------------- environment

def sysctl(name):
    code, out, _ = run_capture(["/usr/sbin/sysctl", "-n", name])
    return out.strip() if code == 0 and out.strip() else None


def read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def environment_info(cli, sanitize):
    system = platform.system()
    env = {
        "os": {"system": system, "kernel_release": platform.release()},
        "arch": platform.machine(),
        "cpu": {},
        "memory_bytes": None,
        "python": platform.python_version(),
    }
    if system == "Darwin":
        name = run_capture(["/usr/bin/sw_vers", "-productName"])[1].strip()
        ver = run_capture(["/usr/bin/sw_vers", "-productVersion"])[1].strip()
        build = run_capture(["/usr/bin/sw_vers", "-buildVersion"])[1].strip()
        env["os"].update(name=name or None, version=ver or None, build=build or None)
        env["hardware_model"] = sysctl("hw.model")
        env["cpu"] = {
            "model": sysctl("machdep.cpu.brand_string"),
            "logical_cores": int(sysctl("hw.logicalcpu") or 0) or None,
            "physical_cores": int(sysctl("hw.physicalcpu") or 0) or None,
            "performance_cores": int(sysctl("hw.perflevel0.physicalcpu") or 0) or None,
            "efficiency_cores": int(sysctl("hw.perflevel1.physicalcpu") or 0) or None,
        }
        mem = sysctl("hw.memsize")
        env["memory_bytes"] = int(mem) if mem and mem.isdigit() else None
    elif system == "Linux":
        osr = read_text("/etc/os-release") or ""
        m = re.search(r'^PRETTY_NAME="?([^"\n]*)"?', osr, re.M)
        env["os"].update(name=m.group(1) if m else "Linux", version=platform.release())
        cpuinfo = read_text("/proc/cpuinfo") or ""
        model = None
        for key in ("model name", "Model", "Hardware", "cpu model"):
            mm = re.search(r"^%s\s*:\s*(.+)$" % re.escape(key), cpuinfo, re.M)
            if mm:
                model = mm.group(1).strip()
                break
        try:
            avail = len(os.sched_getaffinity(0))
        except (AttributeError, OSError):
            avail = None
        env["cpu"] = {"model": model, "logical_cores": os.cpu_count(), "available_cores": avail}
        meminfo = read_text("/proc/meminfo") or ""
        mm = re.search(r"^MemTotal:\s+(\d+) kB", meminfo, re.M)
        env["memory_bytes"] = int(mm.group(1)) * 1024 if mm else None
    else:
        env["os"].update(name=system, version=platform.release())
        env["cpu"] = {"model": platform.processor() or None, "logical_cores": os.cpu_count()}

    # Toolchain: what rustc resolves to in the repository (rust-toolchain.toml applies), and
    # the rustc commit hashes embedded in the binary (panic locations under /rustc/<hash>/).
    rust = {"rustc_vV": None, "release": None, "commit_hash": None, "host": None, "llvm": None,
            "toolchain_file_channel": None, "binary_rustc_commits": [], "binary_matches_rustc": None}
    tc = read_text(os.path.join(REPO, "rust-toolchain.toml"))
    if tc:
        m = re.search(r'^\s*channel\s*=\s*"([^"]+)"', tc, re.M)
        rust["toolchain_file_channel"] = m.group(1) if m else None
    rustc = shutil.which("rustc")
    if rustc:
        code, out, _ = run_capture([rustc, "-vV"], cwd=REPO if os.path.isdir(REPO) else None)
        if code == 0:
            first = out.splitlines()[0] if out.splitlines() else ""
            rust["rustc_vV"] = first
            for key, field in (("release", "release"), ("commit-hash", "commit_hash"), ("host", "host"),
                               ("LLVM version", "llvm")):
                m = re.search(r"^%s:\s*(.+)$" % re.escape(key), out, re.M)
                rust[field] = m.group(1).strip() if m else None
    try:
        with open(cli, "rb") as f:
            data = f.read()
        rust["binary_rustc_commits"] = sorted(set(h.decode() for h in re.findall(rb"/rustc/([0-9a-f]{40})/", data)))
    except OSError:
        pass
    if rust["commit_hash"] and rust["binary_rustc_commits"]:
        rust["binary_matches_rustc"] = rust["binary_rustc_commits"] == [rust["commit_hash"]]
    env["rust"] = rust

    # Release profile settings as written in the workspace manifest.
    profile = {"source": "<repo>/Cargo.toml [profile.release]", "settings": None,
               "note": "keys not listed take Cargo's defaults for the release profile; the harness "
                       "cannot prove which profile the binary was built with"}
    manifest = read_text(os.path.join(REPO, "Cargo.toml"))
    if manifest is not None:
        settings = None
        try:
            import tomllib  # Python 3.11+
            settings = tomllib.loads(manifest).get("profile", {}).get("release", {})
        except ImportError:
            settings = {}
            m = re.search(r"^\[profile\.release\]\s*$(.*?)(?=^\[|\Z)", manifest, re.M | re.S)
            if m:
                for line in m.group(1).splitlines():
                    kv = re.match(r'^\s*([A-Za-z0-9_-]+)\s*=\s*(.+?)\s*$', line)
                    if kv and not line.lstrip().startswith("#"):
                        settings[kv.group(1)] = kv.group(2).strip('"')
        except Exception as e:  # malformed manifest: record, do not abort
            profile["error"] = str(e)
        profile["settings"] = settings
    else:
        profile["note"] = "Cargo.toml not found next to the harness; release profile unknown"
    env["release_profile"] = profile
    env["load_average_start"] = list(os.getloadavg()) if hasattr(os, "getloadavg") else None
    return sanitize.deep(env)


def cli_info(cli, env, sanitize):
    info = {"path": sanitize(cli), "sha256": sha256_file(cli), "bytes": os.path.getsize(cli),
            "version": None, "version_json": None,
            "path_suggests_release_build": "/release/" in cli.replace(os.sep, "/")}
    code, out, _ = run_capture([cli, "--version"], env=env)
    if code == 0:
        info["version"] = out.strip()
    code, out, _ = run_capture([cli, "version", "--format", "json"], env=env)
    if code == 0:
        try:
            v = json.loads(out)
            info["version_json"] = {"tool": v.get("tool"), "ruleset_version": v.get("ruleset_version"),
                                    "normalization_profile": v.get("normalization_profile"),
                                    "fingerprint_algorithm": v.get("fingerprint_algorithm")}
        except ValueError:
            pass
    return info


# --------------------------------------------------------------------------- datasets

def load_pins():
    try:
        with open(GENERATOR_EXPECTED, "r", encoding="utf-8") as f:
            exp = json.load(f)
        per = exp["expected"]["generator"]["per_size"]
        seed = exp["expected"]["generator"].get("seed", SEED_LEFT)
        return {int(k): v for k, v in per.items()}, seed
    except (OSError, ValueError, KeyError, TypeError):
        return {}, None


def generate(lines, seed, out_path):
    code, out, err = run_capture([sys.executable, "-I", GENERATOR, "--lines", str(lines), "--out", out_path,
                                  "--seed", str(seed), "--stats"], timeout=1800)
    if code != 0:
        raise RuntimeError("generator failed (exit %s): %s" % (code, err.strip()[-500:]))
    stats = json.loads(out)
    stats["bytes"] = os.path.getsize(out_path)
    return stats


def setup_import(cli, trace, evidence, cwd, env):
    """Untimed import used as the input of the analysis commands; returns inspect data."""
    for p in (evidence, evidence + ".manifest.json"):
        remove_quietly(os.path.join(cwd, p))
    code, _, err = run_capture([cli, "import", "strace", trace, "-o", evidence], cwd=cwd, env=env, timeout=1800)
    res = {"import_exit": code, "import_errors": error_classes(err)}
    path = os.path.join(cwd, evidence)
    res["evidence_bytes"] = os.path.getsize(path) if os.path.exists(path) else None
    res["exceeds_evidence_read_limit"] = (res["evidence_bytes"] > EVIDENCE_READ_LIMIT
                                          if res["evidence_bytes"] is not None else None)
    # The import summary on standard error ("imported F: N events, P processes from L lines")
    # still gives the event count when the evidence cannot be read back.
    m = re.search(r"imported .*?: (\d+) events, (\d+) processes from (\d+) lines", err)
    if m:
        res["events"] = int(m.group(1))
        res["processes"] = int(m.group(2))
        res["input_lines"] = int(m.group(3))
        res["counts_source"] = "import summary on standard error"
    if code != 0:
        res["usable"] = False
        res["reason"] = "setup import exited %s %s" % (code, " ".join("error[%s]" % c for c in res["import_errors"]))
        return res
    code, out, err = run_capture([cli, "inspect", evidence, "--format", "json"], cwd=cwd, env=env, timeout=1800)
    res["inspect_exit"] = code
    if code != 0:
        res["usable"] = False
        res["reason"] = ("evidence refused by `runfoil inspect`: exit %s %s" %
                         (code, " ".join("error[%s]" % c for c in error_classes(err))))
        return res
    doc = json.loads(out)
    acc = doc.get("accounting", {})
    res["counts_source"] = "runfoil inspect --format json"
    res.update({
        "usable": True,
        "integrity": doc.get("integrity"),
        "completeness": doc.get("completeness"),
        "events": acc.get("events_total"),
        "input_lines": acc.get("input_lines"),
        "lines_malformed": acc.get("lines_malformed"),
        "lines_dropped": acc.get("lines_dropped"),
        "events_dropped": acc.get("events_dropped"),
        "resumed_pairs": acc.get("resumed_pairs"),
        "truncated": acc.get("truncated"),
        "stop_reason": acc.get("stop_reason"),
        "processes": len((doc.get("processes") or {}).get("rows") or []) + int((doc.get("processes") or {}).get("not_shown") or 0),
    })
    return res


def command_specs(left, right, trace_lines, trace_bytes):
    """The timed commands. Paths are relative to the size's work directory."""
    ev_l, ev_r = left.get("events"), right.get("events")
    eb_l, eb_r = left.get("evidence_bytes"), right.get("evidence_bytes")
    both_events = ev_l + ev_r if ev_l is not None and ev_r is not None else None
    both_bytes = eb_l + eb_r if eb_l is not None and eb_r is not None else None
    analysis = {"needs_evidence": True, "events": ev_l, "input_bytes": eb_l, "lines": None}
    return [
        dict(name="import", argv=["import", "strace", "left.strace", "-o", "out/import.json"],
             output="out/import.json", extra_cleanup=["out/import.json.manifest.json"], stdout=None,
             expected=[0], needs_evidence=False, events=ev_l, input_bytes=trace_bytes, lines=trace_lines,
             input_desc="trace"),
        dict(name="verify", argv=["verify", "left.json"], output="out/verify.txt", stdout="out/verify.txt",
             expected=[0], input_desc="evidence", **analysis),
        dict(name="graph", argv=["graph", "left.json", "--format", "json", "-o", "out/graph.json"],
             output="out/graph.json", stdout=None, expected=[0], input_desc="evidence", **analysis),
        dict(name="diagnose", argv=["diagnose", "left.json", "--format", "json"], output="out/diagnose.json",
             stdout="out/diagnose.json", expected=[0], input_desc="evidence", **analysis),
        dict(name="diff", argv=["diff", "left.json", "right.json", "--format", "json"], output="out/diff.json",
             stdout="out/diff.json", expected=[1], needs_evidence=True, events=both_events,
             input_bytes=both_bytes, lines=None, input_desc="two evidence files (seeds 1414 and 1415)"),
        dict(name="fingerprint", argv=["fingerprint", "left.json", "--format", "json"],
             output="out/fingerprint.json", stdout="out/fingerprint.json", expected=[0], input_desc="evidence",
             **analysis),
        dict(name="report", argv=["report", "left.json", "--format", "markdown", "-o", "out/report.md"],
             output="out/report.md", stdout=None, expected=[0], input_desc="evidence", **analysis),
        dict(name="export", argv=["export", "left.json", "-o", "out/export.jsonl"], output="out/export.jsonl",
             stdout=None, expected=[0], input_desc="evidence", **analysis),
    ]


# --------------------------------------------------------------------------- measuring

def measure_rounds(tool, cli, specs, cwd, env, warmup, runs, timeout_s, label, sanitize):
    """Round-robin: each round runs every spec once; returns {name: [samples]}."""
    samples = {s["name"]: [] for s in specs}
    total = warmup + runs
    for rnd in range(total):
        phase = "warmup" if rnd < warmup else "measured"
        for spec in specs:
            out_path = os.path.join(cwd, spec["output"]) if spec.get("output") else None
            for rel in [spec.get("output")] + list(spec.get("extra_cleanup") or []):
                if rel:
                    remove_quietly(os.path.join(cwd, rel))
            stdout_path = os.path.join(cwd, spec["stdout"]) if spec.get("stdout") else None
            res = tool.run([cli] + spec["argv"], cwd, env, stdout_path, timeout_s)
            sample = {
                "phase": phase,
                "round": rnd - warmup + 1 if phase == "measured" else rnd + 1,
                "elapsed_s": round(res["elapsed_s"], 6),
                "time_tool_real_s": res.get("real_s"),
                "user_s": res.get("user_s"),
                "sys_s": res.get("sys_s"),
                "max_rss_bytes": res.get("max_rss_bytes"),
                "peak_footprint_bytes": res.get("peak_footprint_bytes"),
                "exit_code": res["exit_code"],
                "timed_out": res["timed_out"],
                "ok": res["exit_code"] in spec["expected"] and not res["timed_out"],
                "output_bytes": None,
                "output_sha256": None,
            }
            if out_path and os.path.exists(out_path):
                sample["output_bytes"] = os.path.getsize(out_path)
                sample["output_sha256"] = sha256_file(out_path)
            if not sample["ok"]:
                tail = "\n".join(res["stderr"].strip().splitlines()[-12:])
                sample["stderr_tail"] = sanitize(tail)
                sample["error_classes"] = error_classes(res["stderr"])
            for rel in [spec.get("output")] + list(spec.get("extra_cleanup") or []):
                if rel:
                    remove_quietly(os.path.join(cwd, rel))
            samples[spec["name"]].append(sample)
            log("%s %s %d/%d %-11s %8.3fs rss %s MiB exit %s%s" % (
                label, phase, rnd + 1, total, spec["name"], sample["elapsed_s"],
                fmt_mib(sample["max_rss_bytes"]), sample["exit_code"], "" if sample["ok"] else "  UNEXPECTED"))
    return samples


def summarize(spec, samples, size_lines):
    measured = [s for s in samples if s["phase"] == "measured"]
    warm = [s for s in samples if s["phase"] == "warmup"]
    failures = [s for s in samples if not s["ok"]]
    shas = set(s["output_sha256"] for s in samples if s["output_sha256"])
    entry = {
        "size_lines": size_lines,
        "command": spec["name"],
        "argv": ["runfoil"] + spec["argv"],
        "stdout_to": spec.get("stdout"),
        "expected_exit": spec["expected"],
        "input": spec.get("input_desc"),
        "events": spec.get("events"),
        "lines": spec.get("lines"),
        "input_bytes": spec.get("input_bytes"),
        "warmup_runs": len(warm),
        "measured_runs": len(measured),
        "status": "ok" if not failures and measured else "failed",
        "elapsed_s": stat_summary([s["elapsed_s"] for s in measured]),
        "time_tool_real_s": stat_summary([s["time_tool_real_s"] for s in measured]),
        "user_s": stat_summary([s["user_s"] for s in measured]),
        "sys_s": stat_summary([s["sys_s"] for s in measured]),
        "max_rss_bytes": stat_summary([s["max_rss_bytes"] for s in measured]),
        "peak_footprint_bytes": stat_summary([s["peak_footprint_bytes"] for s in measured]),
        "first_run": ({"elapsed_s": warm[0]["elapsed_s"], "max_rss_bytes": warm[0]["max_rss_bytes"],
                       "note": "first (warm-up) run of this command at this size; NOT a cold start: "
                               "the inputs had just been written and were in the OS file cache"}
                      if warm else None),
        "output_bytes": stat_summary([s["output_bytes"] for s in measured]),
        "outputs_identical_across_runs": (len(shas) == 1) if shas else None,
        "samples": samples,
    }
    if failures:
        f = failures[0]
        entry["reason"] = "exit %s (expected %s)%s%s" % (
            f["exit_code"], "/".join(map(str, spec["expected"])), " timed out" if f["timed_out"] else "",
            "".join(" error[%s]" % c for c in f.get("error_classes") or []))
    elif shas and len(shas) != 1:
        entry["status"] = "failed"
        entry["reason"] = "output differs between runs (%d distinct sha256 values)" % len(shas)
    med = entry["elapsed_s"]["median"] if entry["elapsed_s"] else None
    if med:
        entry["events_per_s"] = spec["events"] / med if spec.get("events") else None
        entry["lines_per_s"] = spec["lines"] / med if spec.get("lines") else None
        entry["input_mib_per_s"] = spec["input_bytes"] / (1 << 20) / med if spec.get("input_bytes") else None
        entry["us_per_event"] = med / spec["events"] * 1e6 if spec.get("events") else None
    rss = entry["max_rss_bytes"]["median"] if entry["max_rss_bytes"] else None
    if rss and spec.get("input_bytes"):
        entry["rss_per_input_byte"] = rss / spec["input_bytes"]
    if rss and spec.get("events"):
        entry["rss_bytes_per_event"] = rss / spec["events"]
    return entry


def skipped_entry(spec, size_lines, reason):
    return {"size_lines": size_lines, "command": spec["name"], "argv": ["runfoil"] + spec["argv"],
            "expected_exit": spec["expected"], "status": "skipped", "reason": reason, "samples": []}


def scaling(entries, startup_median):
    """Ratios between consecutive sizes, and smallest to largest, per command."""
    by_cmd = {}
    for e in entries:
        if e["status"] == "ok" and e.get("events") and e.get("elapsed_s"):
            by_cmd.setdefault(e["command"], []).append(e)
    rows = []
    for cmd in TIMED_COMMANDS:
        es = sorted(by_cmd.get(cmd, []), key=lambda e: e["size_lines"])
        pairs = list(zip(es, es[1:]))
        if len(es) > 2:
            pairs.append((es[0], es[-1]))
        for i, (a, b) in enumerate(pairs):
            ev_ratio = b["events"] / a["events"]
            ta, tb = a["elapsed_s"]["median"], b["elapsed_s"]["median"]
            row = {"command": cmd, "from_lines": a["size_lines"], "to_lines": b["size_lines"],
                   "events_ratio": ev_ratio, "time_ratio": tb / ta,
                   "time_exponent": math.log(tb / ta) / math.log(ev_ratio) if ev_ratio > 1 else None}
            if startup_median is not None and ta > startup_median and tb > startup_median:
                na, nb = ta - startup_median, tb - startup_median
                row["net_time_ratio"] = nb / na
                row["net_time_exponent"] = math.log(nb / na) / math.log(ev_ratio) if ev_ratio > 1 else None
            ra = a["max_rss_bytes"]["median"] if a.get("max_rss_bytes") else None
            rb = b["max_rss_bytes"]["median"] if b.get("max_rss_bytes") else None
            if ra and rb:
                row["rss_ratio"] = rb / ra
                row["rss_exponent"] = math.log(rb / ra) / math.log(ev_ratio) if ev_ratio > 1 else None
            flags = []
            largest_pair = (b is es[-1] and a is es[-2]) if len(es) >= 2 else False
            if largest_pair:
                k = row.get("net_time_exponent")
                if k is None:
                    k = row.get("time_exponent")
                if k is not None and k > SUPERLINEAR_EXPONENT:
                    flags.append("superlinear-time")
                if (row.get("rss_exponent") or 0) > SUPERLINEAR_EXPONENT:
                    flags.append("superlinear-memory")
            row["largest_pair"] = largest_pair
            row["flags"] = flags
            rows.append(row)
    return rows


# --------------------------------------------------------------------------- live overhead

LINUX_MANUAL = [
    "# On Linux with strace installed and ptrace permitted (check: runfoil doctor):",
    "W=$(mktemp -d) && cd \"$W\"",
    "LOOP='i=0; while [ \"$i\" -lt 20000 ]; do : > bench-io.tmp; i=$((i+1)); done; rm -f bench-io.tmp'",
    "# direct: 1 warm-up + 5 measured runs",
    "for r in 0 1 2 3 4 5; do /usr/bin/time -v /bin/sh -c \"$LOOP\" 2>&1 | grep -E 'Elapsed|Maximum resident'; done",
    "# under capture: 1 warm-up + 5 measured runs (same workload, same directory)",
    "for r in 0 1 2 3 4 5; do rm -f cap.json cap.json.manifest.json; /usr/bin/time -v runfoil capture -o cap.json -- /bin/sh -c \"$LOOP\" 2>&1 | grep -E 'Elapsed|Maximum resident|capture finished|wrote evidence'; done",
    "runfoil inspect cap.json --format json | python3 -c 'import json,sys; print(json.load(sys.stdin)[\"live\"][\"wall_time_ms\"])'",
    "# or let the harness do all of it: research/bench/run-bench.sh --cli \"$(command -v runfoil)\" --out results",
]


def live_overhead(tool, cli, work, env, warmup, runs, timeout_s, sanitize, skip):
    res = {"status": "unavailable", "reason": None, "doctor": None, "probe": None, "workloads": [],
           "method": ("the same benign workload is timed directly and under `runfoil capture` with the same "
                      "measurement tool, working directory and environment, interleaved run by run; capture "
                      "time includes tracing, the import of the trace and writing the evidence bundle; "
                      "capture.live.wall_time_ms (launch to tracer exit) is read from the evidence"),
           "linux_commands": LINUX_MANUAL}
    if skip:
        res["reason"] = "skipped (--skip-live)"
        return res
    code, out, err = run_capture([cli, "doctor", "--format", "json"], env=env)
    status = None
    if code == 0:
        try:
            d = json.loads(out)
            cap = d.get("capture") or {}
            probe = d.get("probe") or {}
            status = cap.get("status")
            res["doctor"] = {"capture_status": status, "reasons": cap.get("reasons"), "os": probe.get("os"),
                             "arch": probe.get("arch"), "tracer_version": probe.get("version"),
                             "yama_ptrace_scope": probe.get("yama_ptrace_scope")}
        except ValueError:
            res["doctor"] = {"error": "doctor output is not JSON"}
    else:
        res["doctor"] = {"error": "doctor exited %s" % code}
    live_dir = os.path.join(work, "live")
    os.makedirs(live_dir, exist_ok=True)
    true_bin = shutil.which("true") or "/bin/true"
    if status not in ("ready", "degraded"):
        # Observe what capture actually does here (benign: no tracer means nothing is traced).
        pc, _, perr = run_capture([cli, "capture", "-o", "probe.json", "--", "/bin/sh", "-c", "exit 0"],
                                  cwd=live_dir, env=env, timeout=120)
        res["probe"] = {"argv": ["runfoil", "capture", "-o", "probe.json", "--", "/bin/sh", "-c", "exit 0"],
                        "exit_code": pc, "error_classes": error_classes(perr)}
        res["reason"] = ("live capture unavailable on this host: doctor capture.status=%s (%s); a probe capture "
                         "exited %s %s" % (status, "; ".join((res["doctor"] or {}).get("reasons") or []) or "-",
                                           pc, " ".join("error[%s]" % c for c in error_classes(perr))))
        return sanitize.deep(res)
    any_ok = False
    for wl in LIVE_WORKLOADS:
        script = wl["script"].replace("{n}", str(wl["iterations"])).replace("{true}", true_bin)
        direct = ["/bin/sh", "-c", script]
        capture = [cli, "capture", "-o", "cap.json", "--"] + direct
        samples = {"direct": [], "capture": []}
        failure = None
        for rnd in range(warmup + runs):
            phase = "warmup" if rnd < warmup else "measured"
            for mode, argv in (("direct", direct), ("capture", capture)):
                remove_quietly(os.path.join(live_dir, "cap.json"))
                remove_quietly(os.path.join(live_dir, "cap.json.manifest.json"))
                r = tool.run(argv, live_dir, env, None, timeout_s)
                s = {"phase": phase, "elapsed_s": round(r["elapsed_s"], 6), "max_rss_bytes": r.get("max_rss_bytes"),
                     "user_s": r.get("user_s"), "sys_s": r.get("sys_s"), "exit_code": r["exit_code"]}
                if mode == "capture":
                    if r["exit_code"] == 0:
                        c2, o2, _ = run_capture([cli, "inspect", "cap.json", "--format", "json"], cwd=live_dir, env=env)
                        if c2 == 0:
                            try:
                                doc = json.loads(o2)
                                s["live_wall_time_ms"] = (doc.get("live") or {}).get("wall_time_ms")
                                s["events"] = (doc.get("accounting") or {}).get("events_total")
                            except ValueError:
                                pass
                    else:
                        s["error_classes"] = error_classes(r["stderr"])
                        failure = failure or ("capture exited %s %s" % (
                            r["exit_code"], " ".join("error[%s]" % c for c in s["error_classes"])))
                elif r["exit_code"] != 0:
                    failure = failure or "direct workload exited %s" % r["exit_code"]
                samples[mode].append(s)
                log("live %s %s %d/%d %-7s %8.3fs exit %s" % (wl["name"], phase, rnd + 1, warmup + runs, mode,
                                                              s["elapsed_s"], s["exit_code"]))
            if failure:
                break
        entry = {"name": wl["name"], "description": wl["description"], "iterations": wl["iterations"],
                 "argv_direct": direct, "argv_capture": ["runfoil", "capture", "-o", "cap.json", "--"] + direct,
                 "samples": samples}
        if failure:
            entry["status"] = "unavailable"
            entry["reason"] = failure
        else:
            md = statistics.median([s["elapsed_s"] for s in samples["direct"] if s["phase"] == "measured"])
            mc = statistics.median([s["elapsed_s"] for s in samples["capture"] if s["phase"] == "measured"])
            entry.update(status="measured",
                         direct_elapsed_s=stat_summary([s["elapsed_s"] for s in samples["direct"] if s["phase"] == "measured"]),
                         capture_elapsed_s=stat_summary([s["elapsed_s"] for s in samples["capture"] if s["phase"] == "measured"]),
                         capture_live_wall_time_ms=stat_summary([s.get("live_wall_time_ms") for s in samples["capture"] if s["phase"] == "measured"]),
                         capture_max_rss_bytes=stat_summary([s.get("max_rss_bytes") for s in samples["capture"] if s["phase"] == "measured"]),
                         events=stat_summary([s.get("events") for s in samples["capture"] if s["phase"] == "measured"]),
                         overhead_ratio=mc / md if md > 0 else None, overhead_s=mc - md)
            any_ok = True
        res["workloads"].append(entry)
    if any_ok:
        res["status"] = "measured"
        res["reason"] = None
    else:
        res["reason"] = "; ".join("%s: %s" % (w["name"], w.get("reason")) for w in res["workloads"])
    return sanitize.deep(res)


# --------------------------------------------------------------------------- reporting

def write_csv(path, entries, startup):
    cols = ["size_lines", "command", "phase", "round", "elapsed_s", "time_tool_real_s", "user_s", "sys_s",
            "max_rss_bytes", "peak_footprint_bytes", "exit_code", "ok", "output_bytes", "output_sha256"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(cols)
        for e in ([startup] if startup else []) + entries:
            for s in e.get("samples") or []:
                w.writerow([e["size_lines"] if e["size_lines"] is not None else "", e["command"]] +
                           ["" if s.get(c) is None else s.get(c) for c in cols[2:]])


def summary_markdown(res):
    L = []
    env = res["environment"]
    if res["provisional"]:
        L.append("# PROVISIONAL Runfoil benchmark results")
        L.append("")
        L.append("> **PROVISIONAL.** These numbers were taken on a host that was not quiet. They prove that "
                 "the harness works; they are not the reference measurement. Repeat the run on a quiet "
                 "machine before quoting any figure.")
    else:
        L.append("# Runfoil benchmark results")
    L.append("")
    if res.get("note"):
        L.append("Note: " + res["note"])
        L.append("")
    L.append("Generated by `research/bench/run_bench.py` %s (format `%s/%d`), started %s, finished %s." % (
        res["harness_version"], res["format"], res["format_version"], res["started_at"], res["finished_at"]))
    L.append("")
    L.append("## Environment")
    L.append("")
    osd = env["os"]
    cpu = env["cpu"]
    rust = env["rust"]
    rows = [
        ("OS", "%s %s (%s, kernel %s)" % (osd.get("name"), osd.get("version"), osd.get("build") or osd.get("system"),
                                          osd.get("kernel_release"))),
        ("Architecture", env["arch"]),
        ("CPU", "%s; %s logical cores%s" % (cpu.get("model"), cpu.get("logical_cores"),
                                            ("; %s performance + %s efficiency" % (cpu.get("performance_cores"), cpu.get("efficiency_cores"))
                                             if cpu.get("performance_cores") else ""))),
        ("Hardware model", env.get("hardware_model") or "-"),
        ("Memory", "%s GiB" % ("%.1f" % (env["memory_bytes"] / (1 << 30)) if env.get("memory_bytes") else "-")),
        ("Load average (1/5/15 min) at start", " / ".join("%.2f" % x for x in env.get("load_average_start") or []) or "-"),
        ("Load average at end", " / ".join("%.2f" % x for x in res.get("load_average_end") or []) or "-"),
        ("rustc (resolved in <repo>)", rust.get("rustc_vV") or "unavailable"),
        ("rust-toolchain.toml channel", rust.get("toolchain_file_channel") or "-"),
        ("rustc commit embedded in the binary", ", ".join(c[:12] for c in rust.get("binary_rustc_commits") or []) or "-"),
        ("Binary built by that rustc", {True: "yes (commit hashes match)", False: "NO (commit hashes differ)", None: "unknown"}[rust.get("binary_matches_rustc")]),
        ("Release profile (Cargo.toml)", json.dumps(env["release_profile"].get("settings"), sort_keys=True)),
        ("Binary", "%s, %d bytes, sha256 `%s`" % (res["cli"]["path"], res["cli"]["bytes"], res["cli"]["sha256"])),
        ("Binary version", res["cli"].get("version") or "-"),
        ("Measurement tool", res["measurement"]["tool"]),
        ("Python", env["python"]),
    ]
    L.append("| Item | Value |")
    L.append("| --- | --- |")
    for k, v in rows:
        L.append("| %s | %s |" % (k, str(v).replace("|", "\\|")))
    L.append("")
    L.append("## Method")
    L.append("")
    m = res["measurement"]
    L.append("* Timing boundary: " + m["timing_boundary"])
    L.append("* Rounds: %d warm-up + %d measured per size, round-robin over the commands; every sample is kept "
             "(`results.json`, `samples.csv`). Statistics are over measured runs only: median, min, max." % (
                 m["warmup_runs"], m["measured_runs"]))
    L.append("* events/s = events of the input evidence (left + right for `diff`) / median elapsed time; "
             "`import` also reports lines/s and input MiB/s.")
    L.append("* Peak RSS = maximum resident set size of the runfoil process as reported by the measurement tool.")
    L.append("* Cold starts: " + m["cold_start"])
    L.append("")
    L.append("## Datasets")
    L.append("")
    L.append("| lines | side | seed | bytes | events | processes | evidence bytes | evidence/input | sha256 (trace) | pinned sha256 |")
    L.append("| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |")
    for ds in res["datasets"]:
        for side in ("left", "right"):
            d = ds[side]
            ev = d.get("setup") or {}
            eb = ev.get("evidence_bytes")
            L.append("| %d | %s | %d | %d | %s | %s | %s | %s | `%s…` | %s |" % (
                ds["lines"], side, d["seed"], d["bytes"], ev.get("events", "-"), ev.get("processes", "-"),
                eb if eb is not None else "-", "%.2f" % (eb / d["bytes"]) if eb else "-", d["sha256"][:16],
                d.get("pinned_sha256_check") or "-"))
    L.append("")
    lim = [ds for ds in res["datasets"] if any((ds[s].get("setup") or {}).get("usable") is False for s in ("left", "right"))]
    for ds in lim:
        for side in ("left", "right"):
            st = ds[side].get("setup") or {}
            if st.get("usable") is False:
                L.append("* %d lines, %s: %s" % (ds["lines"], side, st.get("reason")))
    if lim:
        L.append("")
    st = res.get("startup")
    if st and st.get("elapsed_s"):
        L.append("## Process start floor")
        L.append("")
        L.append("`runfoil --version` (start, print, exit; no input): median %s s, min %s s, max %s s, peak RSS %s MiB (%d runs)." % (
            fmt_s(st["elapsed_s"]["median"]), fmt_s(st["elapsed_s"]["min"]), fmt_s(st["elapsed_s"]["max"]),
            fmt_mib(st["max_rss_bytes"]["median"] if st.get("max_rss_bytes") else None), st["measured_runs"]))
        L.append("")
    L.append("## Results")
    L.append("")
    L.append("| lines | command | status | runs | median s | min s | max s | first run s | events/s | MiB/s in | peak RSS MiB (median, max) | output MiB | same output every run |")
    L.append("| ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |")
    for e in res["results"]:
        el = e.get("elapsed_s") or {}
        rss = e.get("max_rss_bytes") or {}
        ob = e.get("output_bytes") or {}
        status = e["status"] if e["status"] == "ok" else "**%s**: %s" % (e["status"], e.get("reason", ""))
        same = {True: "yes", False: "NO", None: "-"}[e.get("outputs_identical_across_runs")]
        L.append("| %d | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s, %s | %s | %s |" % (
            e["size_lines"], e["command"], status, e.get("measured_runs", 0), fmt_s(el.get("median")),
            fmt_s(el.get("min")), fmt_s(el.get("max")),
            fmt_s((e.get("first_run") or {}).get("elapsed_s")), fmt_rate(e.get("events_per_s")),
            "%.1f" % e["input_mib_per_s"] if e.get("input_mib_per_s") else "-",
            fmt_mib(rss.get("median")), fmt_mib(rss.get("max")), fmt_mib(ob.get("median")), same))
    L.append("")
    imp = [e for e in res["results"] if e["command"] == "import" and e.get("lines_per_s")]
    if imp:
        L.append("Import throughput: " + "; ".join("%d lines: %s lines/s, %.1f MiB/s" % (
            e["size_lines"], fmt_rate(e["lines_per_s"]), e["input_mib_per_s"]) for e in imp) + ".")
        L.append("")
    if res["scaling"]:
        L.append("## Scaling")
        L.append("")
        L.append("Exponent k in time ∝ events^k between two sizes (1.0 = linear). `net` subtracts the "
                 "`--version` start floor from both medians. Flags are raised only between the two largest "
                 "sizes, when an exponent exceeds %.2f; on a noisy host treat them as leads, not results." % SUPERLINEAR_EXPONENT)
        L.append("")
        L.append("| command | lines | events ratio | time ratio | time k | net k | RSS ratio | RSS k | flags |")
        L.append("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |")
        for r in res["scaling"]:
            L.append("| %s | %d → %d | %.2f | %.2f | %s | %s | %s | %s | %s |" % (
                r["command"], r["from_lines"], r["to_lines"], r["events_ratio"], r["time_ratio"],
                "%.2f" % r["time_exponent"] if r.get("time_exponent") is not None else "-",
                "%.2f" % r["net_time_exponent"] if r.get("net_time_exponent") is not None else "-",
                "%.2f" % r["rss_ratio"] if r.get("rss_ratio") else "-",
                "%.2f" % r["rss_exponent"] if r.get("rss_exponent") is not None else "-",
                ", ".join(r["flags"]) or "-"))
        L.append("")
        mem = [e for e in res["results"] if e["status"] == "ok" and e.get("rss_per_input_byte")]
        if mem:
            big = max(e["size_lines"] for e in mem)
            L.append("Peak RSS per input byte at %d lines (import: per trace byte; diff: per byte of both "
                     "evidence files; others: per evidence byte): " % big + ", ".join(
                "%s %.2f" % (e["command"], e["rss_per_input_byte"]) for e in mem if e["size_lines"] == big) + ".")
            L.append("")
    lo = res["live_overhead"]
    L.append("## Live tracing overhead")
    L.append("")
    if lo["status"] == "measured":
        L.append("| workload | iterations | direct median s | capture median s | overhead × | overhead s | capture.live.wall_time_ms median | events |")
        L.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for w in lo["workloads"]:
            if w["status"] != "measured":
                L.append("| %s | %d | unavailable: %s | | | | | |" % (w["name"], w["iterations"], w.get("reason")))
                continue
            L.append("| %s | %d | %s | %s | %.2f | %s | %s | %s |" % (
                w["name"], w["iterations"], fmt_s(w["direct_elapsed_s"]["median"]), fmt_s(w["capture_elapsed_s"]["median"]),
                w["overhead_ratio"], fmt_s(w["overhead_s"]),
                (w.get("capture_live_wall_time_ms") or {}).get("median", "-"), (w.get("events") or {}).get("median", "-")))
        L.append("")
        L.append(lo["method"] + ".")
    else:
        L.append("**Unavailable.** " + (lo.get("reason") or ""))
        L.append("")
        L.append("Run on Linux (the harness does this automatically when `runfoil doctor` reports capture "
                 "`ready` or `degraded`):")
        L.append("")
        L.append("```sh")
        L.extend(lo["linux_commands"])
        L.append("```")
    L.append("")
    return "\n".join(L)


def privacy_check(paths, cli=None):
    """Returns a list of problems: private strings found in the written result files (the
    home directory, user and host names, the absolute path of the binary under test, and
    whatever scripts/secret-scan.py reports)."""
    needles = []
    if cli:
        for c in {cli, os.path.realpath(cli)}:
            needles.append(("absolute path of the binary under test", c))
    home = os.path.expanduser("~")
    if home and home != "/":
        needles.append(("home directory path", home))
    try:
        import getpass
        user = getpass.getuser()
        if user and len(user) >= 3:
            needles.append(("user name", user))
    except Exception:
        pass
    try:
        host = socket.gethostname().split(".")[0]
        if host and len(host) >= 3:
            needles.append(("host name", host))
    except OSError:
        pass
    problems = []
    for p in paths:
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            continue
        for what, needle in needles:
            if re.search(r"(?<![A-Za-z0-9])%s(?![A-Za-z0-9])" % re.escape(needle), text):
                problems.append("%s found in %s" % (what, os.path.basename(p)))
    scanner = os.path.join(REPO, "scripts", "secret-scan.py")
    existing = [p for p in paths if os.path.isfile(p)]
    if os.path.isfile(scanner) and existing:
        try:
            r = subprocess.run([sys.executable, "-I", "-B", scanner, "--quiet",
                                "--root", os.path.dirname(existing[0])] + existing,
                               capture_output=True, text=True, timeout=300)
            if r.returncode == 1:
                problems.extend("secret-scan: %s" % line for line in r.stdout.splitlines() if line.strip())
            elif r.returncode != 0:
                problems.append("secret-scan exited %d" % r.returncode)
        except (OSError, subprocess.TimeoutExpired) as e:
            problems.append("secret-scan could not run: %s" % type(e).__name__)
    return problems


# --------------------------------------------------------------------------- main

def parse_args(argv):
    ap = argparse.ArgumentParser(prog="run-bench.sh",
                                 description="Time runfoil commands on deterministic synthetic traces.")
    ap.add_argument("--cli", required=True, help="runfoil binary to measure (a release build)")
    ap.add_argument("--out", help="results directory to create (must not exist or be empty); "
                                  "default: ./runfoil-bench-<UTC timestamp>")
    ap.add_argument("--quick", action="store_true", help="smallest size only, %d measured runs" % QUICK_RUNS)
    ap.add_argument("--sizes", help="comma-separated trace sizes in lines (default %s)" %
                                    ",".join(str(s) for s in DEFAULT_SIZES))
    ap.add_argument("--runs", type=int, help="measured runs per command (default %d, --quick %d)" % (DEFAULT_RUNS, QUICK_RUNS))
    ap.add_argument("--warmup", type=int, default=DEFAULT_WARMUP, help="warm-up runs (default %d)" % DEFAULT_WARMUP)
    ap.add_argument("--work", help="parent directory for the temporary work directory (default: system temp)")
    ap.add_argument("--keep-work", action="store_true", help="keep the work directory (datasets, evidence)")
    ap.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_S, help="per-sample timeout in seconds (default %d)" % DEFAULT_TIMEOUT_S)
    ap.add_argument("--skip-live", action="store_true", help="do not attempt the live tracing overhead measurement")
    ap.add_argument("--provisional", action="store_true", help="label the results PROVISIONAL (noisy host)")
    ap.add_argument("--note", help="free-text note recorded in the results (do not put private data here)")
    args = ap.parse_args(argv)
    return args


def main(argv):
    try:
        args = parse_args(argv)
    except SystemExit as e:
        return 2 if e.code not in (0, None) else 0
    try:
        return run(args)
    except UsageError as e:
        log("error: %s" % e)
        return 2
    except KeyboardInterrupt:
        log("interrupted")
        return 2


def run(args):
    cli = os.path.abspath(args.cli)
    if not os.path.isfile(cli) or not os.access(cli, os.X_OK):
        raise UsageError("--cli is not an executable file: %s" % args.cli)
    if not os.path.isfile(GENERATOR):
        raise UsageError("dataset generator not found next to the harness (research/lab/scenarios/14-large-trace/generate.py)")
    if args.sizes:
        try:
            sizes = sorted(set(int(x) for x in args.sizes.split(",") if x.strip()))
        except ValueError:
            raise UsageError("--sizes must be comma-separated integers")
    else:
        sizes = list(DEFAULT_SIZES)
    if not sizes or min(sizes) < 100:
        raise UsageError("every size must be at least 100 lines")
    if args.quick:
        sizes = sizes[:1]
    runs = args.runs if args.runs is not None else (QUICK_RUNS if args.quick else DEFAULT_RUNS)
    if runs < 1 or args.warmup < 0 or args.timeout < 1:
        raise UsageError("--runs must be >= 1, --warmup >= 0, --timeout >= 1")

    started = utc_now()
    out = os.path.abspath(args.out or "runfoil-bench-" + started.replace(":", "").replace("-", ""))
    if os.path.exists(out) and (not os.path.isdir(out) or os.listdir(out)):
        raise UsageError("--out exists and is not an empty directory: %s" % (args.out or out))
    os.makedirs(out, exist_ok=True)
    parent = os.path.abspath(args.work) if args.work else None
    if parent:
        os.makedirs(parent, exist_ok=True)
    work = tempfile.mkdtemp(prefix="runfoil-bench-", dir=parent)

    sanitize = Sanitizer()
    # The binary is recorded by its base name, size and sha256 only: its directory can be a
    # private build or temporary directory that none of the placeholders below covers.
    sanitize.add(cli, "<cli-dir>/" + os.path.basename(cli))
    sanitize.add(work, "<work>")
    sanitize.add(out, "<out>")
    sanitize.add(REPO, "<repo>")
    sanitize.add(os.path.expanduser("~"), "$HOME")

    env = dict(os.environ)
    env["SOURCE_DATE_EPOCH"] = SOURCE_DATE_EPOCH
    env["LC_ALL"] = "C"

    tool = TimeTool()
    log("measurement tool: %s" % tool.description)
    log("work directory: %s" % work)
    try:
        environment = environment_info(cli, sanitize)
        cinfo = cli_info(cli, env, sanitize)
        pins, pin_seed = load_pins()
        results = {
            "format": FORMAT,
            "format_version": FORMAT_VERSION,
            "harness_version": HARNESS_VERSION,
            "provisional": bool(args.provisional),
            "note": args.note,
            "started_at": started,
            "finished_at": None,
            "invocation": {"quick": bool(args.quick), "sizes": sizes, "runs": runs, "warmup": args.warmup,
                           "timeout_s": args.timeout, "skip_live": bool(args.skip_live)},
            "environment": environment,
            "cli": cinfo,
            "measurement": {
                "tool": tool.description,
                "tool_kind": tool.kind,
                "clock": "Python time.perf_counter_ns() in the harness (monotonic), around spawning and reaping the measurement tool",
                "timing_boundary": ("each sample is one whole runfoil process: from just before the harness spawns "
                                    "the measurement tool until the harness has reaped it. Included: starting the time "
                                    "tool and runfoil (exec, dynamic loading), reading every input file, all "
                                    "computation, writing every output (the -o file, or standard output redirected "
                                    "to a file in the work directory) and process exit. Excluded: deleting the "
                                    "previous outputs, hashing outputs, parsing the time report. Inputs are in "
                                    "the OS file cache (written or read moments before)."),
                "time_tool_real_s": "the time tool's own wall-clock figure (10 ms resolution), kept as a cross-check",
                "warmup_runs": args.warmup,
                "measured_runs": runs,
                "order": "round-robin: each round runs every command once, in the order " + ", ".join(TIMED_COMMANDS),
                "cold_start": ("no genuine cold start was measured. Dropping the OS file cache needs root (Linux: "
                               "sync; echo 3 > /proc/sys/vm/drop_caches; macOS: sudo purge), which the harness never "
                               "does. The first (warm-up) run of every command is kept separately as `first_run` "
                               "and is not a cold start: its inputs had just been written or read."),
                "environment_variables_set": {"SOURCE_DATE_EPOCH": SOURCE_DATE_EPOCH, "LC_ALL": "C"},
            },
            "generator": {"path": "<repo>/research/lab/scenarios/14-large-trace/generate.py",
                          "sha256": sha256_file(GENERATOR), "seeds": {"left": SEED_LEFT, "right": SEED_RIGHT},
                          "pinned_sizes": sorted(pins), "pinned_seed": pin_seed},
            "evidence_read_limit_bytes": EVIDENCE_READ_LIMIT,
            "datasets": [],
            "startup": None,
            "results": [],
            "scaling": [],
            "live_overhead": None,
            "failures": [],
        }

        # Process start floor.
        st_spec = dict(name="startup", argv=["--version"], expected=[0], events=None, lines=None,
                       input_bytes=None, output=None, stdout=None, input_desc="none")
        st_samples = measure_rounds(tool, cli, [st_spec], work, env, args.warmup, max(runs, 5), args.timeout,
                                    "startup", sanitize)["startup"]
        startup = summarize(st_spec, st_samples, None)
        startup["command"] = "startup (--version)"
        results["startup"] = startup
        if startup["status"] != "ok":
            results["failures"].append("startup: %s" % startup.get("reason"))
        startup_median = startup["elapsed_s"]["median"] if startup.get("elapsed_s") else None

        for n in sizes:
            sdir = os.path.join(work, "size-%d" % n)
            os.makedirs(os.path.join(sdir, "out"), exist_ok=True)
            log("size %d: generating datasets" % n)
            ds = {"lines": n}
            for side, seed in (("left", SEED_LEFT), ("right", SEED_RIGHT)):
                trace = os.path.join(sdir, side + ".strace")
                stats = generate(n, seed, trace)
                d = {"seed": seed, "file": side + ".strace", "bytes": stats["bytes"], "sha256": stats["sha256"],
                     "generator_stats": {k: v for k, v in stats.items() if k not in ("sha256", "bytes")}}
                if seed == pin_seed and n in pins:
                    ok = pins[n].get("sha256") == stats["sha256"]
                    d["pinned_sha256_check"] = "match" if ok else "MISMATCH"
                    if not ok:
                        raise UsageError("generated %d-line trace does not match the sha256 pinned in "
                                         "research/lab/scenarios/14-large-trace/expected.json" % n)
                log("size %d: setup import of %s (untimed)" % (n, side))
                d["setup"] = setup_import(cli, side + ".strace", side + ".json", sdir, env)
                ds[side] = d
            results["datasets"].append(sanitize.deep(ds))
            specs = command_specs(ds["left"]["setup"], ds["right"]["setup"], n, ds["left"]["bytes"])
            runnable = []
            for spec in specs:
                need = spec["needs_evidence"]
                bad = [s for s in ("left", "right") if (ds[s]["setup"].get("usable") is False)
                       and (s == "left" or spec["name"] == "diff")]
                if need and bad:
                    reason = "input evidence unusable: " + "; ".join(ds[s]["setup"]["reason"] for s in bad)
                    results["results"].append(skipped_entry(spec, n, sanitize(reason)))
                    results["failures"].append("%d %s: skipped: %s" % (n, spec["name"], sanitize(reason)))
                else:
                    runnable.append(spec)
            samples = measure_rounds(tool, cli, runnable, sdir, env, args.warmup, runs, args.timeout,
                                     "size %d" % n, sanitize) if runnable else {}
            for spec in specs:
                if spec["name"] in samples:
                    e = summarize(spec, samples[spec["name"]], n)
                    results["results"].append(sanitize.deep(e))
                    if e["status"] != "ok":
                        results["failures"].append("%d %s: %s" % (n, spec["name"], sanitize(e.get("reason", ""))))
            order = {c: i for i, c in enumerate(TIMED_COMMANDS)}
            results["results"].sort(key=lambda e: (e["size_lines"], order.get(e["command"], 99)))
            if not args.keep_work:
                shutil.rmtree(sdir, ignore_errors=True)

        results["scaling"] = scaling(results["results"], startup_median)
        results["live_overhead"] = live_overhead(tool, cli, work, env, args.warmup, runs, args.timeout,
                                                 sanitize, args.skip_live)
        results["load_average_end"] = list(os.getloadavg()) if hasattr(os, "getloadavg") else None
        results["finished_at"] = utc_now()
        flagged = [r for r in results["scaling"] if r["flags"]]
        results["flags"] = ["%s %d->%d: %s" % (r["command"], r["from_lines"], r["to_lines"], ", ".join(r["flags"]))
                            for r in flagged]

        paths = [os.path.join(out, "results.json"), os.path.join(out, "samples.csv"), os.path.join(out, "summary.md")]
        with open(paths[0], "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, sort_keys=False)
            f.write("\n")
        write_csv(paths[1], results["results"], results["startup"])
        with open(paths[2], "w", encoding="utf-8") as f:
            f.write(summary_markdown(results))
        problems = privacy_check(paths, cli)
        for p in problems:
            log("privacy check: %s" % p)
        if problems:
            results["failures"].append("privacy check failed: " + "; ".join(problems))
    finally:
        if args.keep_work:
            log("work directory kept: %s" % work)
        else:
            shutil.rmtree(work, ignore_errors=True)

    sys.stdout.write("runfoil-bench %s: %d result rows, %d failures%s\n" % (
        HARNESS_VERSION, len(results["results"]), len(results["failures"]),
        " (PROVISIONAL)" if args.provisional else ""))
    for e in results["results"]:
        el = e.get("elapsed_s") or {}
        sys.stdout.write("  %8d %-11s %-7s median %ss  min %ss  max %ss  events/s %s  rss %s MiB\n" % (
            e["size_lines"], e["command"], e["status"], fmt_s(el.get("median")), fmt_s(el.get("min")),
            fmt_s(el.get("max")), fmt_rate(e.get("events_per_s")),
            fmt_mib((e.get("max_rss_bytes") or {}).get("median"))))
    sys.stdout.write("  live tracing overhead: %s\n" % results["live_overhead"]["status"])
    for fl in results["flags"]:
        sys.stdout.write("  flag: %s\n" % fl)
    for fl in results["failures"]:
        sys.stdout.write("  failure: %s\n" % fl)
    sys.stdout.write("results: %s\n" % out)
    return 1 if results["failures"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
