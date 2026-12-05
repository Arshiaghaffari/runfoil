#!/usr/bin/env python3
"""Deterministic generator of a large synthetic strace trace for the Runfoil lab (scenario 14).

Writes exactly N lines of valid, interleaved, multi-process strace 6.x text in
`strace -f -ttt -T -y -s 256` style (per-line "%-5d " PID prefix, epoch timestamps,
<duration> suffixes, -y descriptor annotations, unfinished/resumed pairs, exit records).

    python3 generate.py --lines N --out PATH [--seed S] [--stats]

Shape of the trace: one root process `bulkhaul` (pid 2000) keeps up to 6 worker children
alive. Each worker is forked by the root (`clone`), execs `/usr/lib/bulkhaul/bulkhaul-worker`,
performs openat/read/write/close/newfstatat/socket/connect/sendto cycles under
/var/lib/bulkhaul and against 127.0.0.1:7600-7603, some reads/writes split into
`<unfinished ...>` / `<... resumed>` pairs interleaved with other tasks, then exits 0; the
root receives SIGCHLD and reaps it with wait4. At the end every live worker is finished, then
the root exits 0, so the trace is complete (every process has an exit record, no call is
pending at EOF). Output is a pure function of (--lines, --seed): Python stdlib only, a private
random.Random(seed) instance, no clock or environment input.

--stats prints a JSON summary (line kinds, process count, sha256 of the output) to stdout.
"""
import argparse
import hashlib
import json
import random
import sys

ROOT_PID = 2000
FIRST_WORKER_PID = 2001
MAX_WORKERS = 6
T0_US = 1796380000 * 1_000_000  # 2026-12-04T09:06:40Z
WORKER_EXE = "/usr/lib/bulkhaul/bulkhaul-worker"
ERR = {"ENOENT": "No such file or directory", "ECONNREFUSED": "Connection refused"}


def fmt_t(us):
    return f"{us // 1_000_000}.{us % 1_000_000:06d}"


def q(s):
    out = []
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


class Worker:
    def __init__(self, pid, shard, cycles):
        self.pid = pid
        self.shard = shard
        self.cycles = cycles
        self.execd = False
        self.queue = []  # pending line specs for the current cycle
        self.pending = None  # (resumed_body_without_duration, start_us)
        self.exiting = 0  # 0 = running, 1 = exit_group emitted, 2 = done
        self.obj = 0


class Gen:
    def __init__(self, n_lines, seed, out):
        self.n = n_lines
        self.rng = random.Random(seed)
        self.out = out
        self.emitted = 0
        self.t = T0_US
        self.next_pid = FIRST_WORKER_PID
        self.workers = []  # live workers (no +++ exited yet)
        self.root_queue = []  # reap lines owed by the root
        self.sock_ino = 900000
        self.busy_until = {}
        self.h = hashlib.sha256()
        self.buf = []
        self.stats = {"lines": 0, "syscall_lines": 0, "unfinished_lines": 0, "resumed_lines": 0,
                      "exit_lines": 0, "signal_lines": 0, "failed_syscalls": 0, "processes": 1,
                      "execve_lines": 0, "clone_lines": 0}

    # ------------------------------------------------------------ output
    def tick(self, pid):
        # Global time is monotonic; a task never starts a syscall before its previous one ended.
        self.t = max(self.t + self.rng.randint(4, 45), self.busy_until.get(pid, 0) + 2)

    def line(self, pid, body, dur=True, kind="syscall"):
        self.tick(pid)
        text = f"{pid:<5d} {fmt_t(self.t)} {body}"
        self.busy_until[pid] = self.t
        if dur:
            d = self.rng.randint(3, 60)
            text += f" <{fmt_t(d)}>"
            self.busy_until[pid] = self.t + d
        self.buf.append(text + "\n")
        if len(self.buf) >= 4096:
            self.flush()
        self.emitted += 1
        self.stats["lines"] += 1
        key = {"syscall": "syscall_lines", "unfinished": "unfinished_lines", "resumed": "resumed_lines",
               "exit": "exit_lines", "signal": "signal_lines"}[kind]
        self.stats[key] += 1
        if kind in ("syscall", "unfinished") and " = -1 " in body:
            self.stats["failed_syscalls"] += 1

    def resumed(self, pid, body, start):
        self.tick(pid)
        self.busy_until[pid] = self.t
        text = f"{pid:<5d} {fmt_t(self.t)} {body} <{fmt_t(self.t - start + self.rng.randint(1, 9))}>"
        self.buf.append(text + "\n")
        self.emitted += 1
        self.stats["lines"] += 1
        self.stats["resumed_lines"] += 1

    def flush(self):
        data = "".join(self.buf).encode("ascii")
        self.h.update(data)
        self.out.write(data)
        self.buf = []

    # ------------------------------------------------------------ budget
    def closing_needed(self):
        need = 2 + len(self.root_queue)  # root exit_group + exited, owed reaps
        for w in self.workers:
            need += (0 if w.execd else 1) + (1 if w.pending else 0)
            need += {0: 2, 1: 1, 2: 0}[w.exiting] + 2  # exit lines + root SIGCHLD/wait4
        return need

    # ------------------------------------------------------------ workers
    def new_cycle(self, w):
        r = self.rng.random()
        w.obj += 1
        shard = f"/var/lib/bulkhaul/shard-{w.shard:02d}"
        obj = f"{shard}/obj-{w.pid:04d}-{w.obj:05d}.dat"
        if r < 0.40:
            payload = f"blk {w.obj:05d} crc={self.rng.getrandbits(32):08x}\n"
            fd = f"3<{obj}>"
            w.queue = [
                ("plain", f'openat(AT_FDCWD, "{obj}", O_RDONLY|O_CLOEXEC) = {fd}'),
                ("read", fd, payload),
                ("plain", f"close({fd}) = 0"),
            ]
        elif r < 0.62:
            src = obj
            dst = f"/var/lib/bulkhaul/out/w{w.pid:04d}-{w.obj:05d}.part"
            payload = f"rec {w.obj:05d} len={self.rng.randint(1, 9999)}\n"
            w.queue = [
                ("plain", f'openat(AT_FDCWD, "{src}", O_RDONLY|O_CLOEXEC) = 3<{src}>'),
                ("plain", f'openat(AT_FDCWD, "{dst}", O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC, 0640) = 4<{dst}>'),
                ("read", f"3<{src}>", payload),
                ("write", f"4<{dst}>", payload),
                ("plain", f"close(4<{dst}>) = 0"),
                ("plain", f"close(3<{src}>) = 0"),
            ]
        elif r < 0.78:
            w.queue = [("plain", f'newfstatat(AT_FDCWD, "{shard}", {{st_mode=S_IFDIR|0755, st_size=4096, ...}}, 0) = 0')]
        elif r < 0.86:
            idx = obj[:-4] + ".idx"
            w.queue = [("plain", f'newfstatat(AT_FDCWD, "{idx}", 0x7ffd3c2a1e40, 0) = -1 ENOENT ({ERR["ENOENT"]})')]
        else:
            self.sock_ino += 1
            port = 7600 + self.rng.randint(0, 3)
            s0 = f"3<TCP:[{self.sock_ino}]>"
            sa = f'{{sa_family=AF_INET, sin_port=htons({port}), sin_addr=inet_addr("127.0.0.1")}}, 16'
            if self.rng.random() < 0.1:
                w.queue = [
                    ("plain", f"socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC, IPPROTO_TCP) = {s0}"),
                    ("plain", f"connect({s0}, {sa}) = -1 ECONNREFUSED ({ERR['ECONNREFUSED']})"),
                    ("plain", f"close({s0}) = 0"),
                ]
            else:
                s1 = f"3<TCP:[127.0.0.1:{self.rng.randint(32768, 60999)}->127.0.0.1:{port}]>"
                msg = f"PUT obj-{w.pid:04d}-{w.obj:05d}\n"
                w.queue = [
                    ("plain", f"socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC, IPPROTO_TCP) = {s0}"),
                    ("plain", f"connect({s0}, {sa}) = 0"),
                    ("plain", f"sendto({s1}, {q(msg)}, {len(msg)}, MSG_NOSIGNAL, NULL, 0) = {len(msg)}"),
                    ("plain", f"close({s1}) = 0"),
                ]

    def emit_spec(self, w, spec):
        kind = spec[0]
        if kind == "plain":
            self.line(w.pid, spec[1])
            return
        fd, payload = spec[1], spec[2]
        n = len(payload)
        split = self.rng.random() < 0.08
        if kind == "read":
            if split:
                self.line(w.pid, f"read({fd},  <unfinished ...>", dur=False, kind="unfinished")
                w.pending = (f"<... read resumed>{q(payload)}, 4096) = {n}", self.t)
            else:
                self.line(w.pid, f"read({fd}, {q(payload)}, 4096) = {n}")
        else:
            if split:
                self.line(w.pid, f"write({fd}, {q(payload)}, {n} <unfinished ...>", dur=False, kind="unfinished")
                w.pending = (f"<... write resumed>) = {n}", self.t)
            else:
                self.line(w.pid, f"write({fd}, {q(payload)}, {n}) = {n}")

    def emit_exec(self, w):
        self.line(w.pid, f'execve("{WORKER_EXE}", ["bulkhaul-worker", "--shard", "{w.shard:02d}"], '
                         f"0x7ffc4e2b19d8 /* 12 vars */) = 0")
        self.stats["execve_lines"] += 1
        w.execd = True

    def finish_exit(self, w, code=0):
        if w.exiting == 0:
            self.line(w.pid, f"exit_group({code}) = ?", dur=False)
            w.exiting = 1
        if w.exiting == 1:
            self.line(w.pid, f"+++ exited with {code} +++", dur=False, kind="exit")
            w.exiting = 2
            self.workers.remove(w)
            self.root_queue.append(("sig", w.pid))
            self.root_queue.append(("wait", w.pid))

    def worker_step(self, w):
        if w.pending:
            body, start = w.pending
            w.pending = None
            self.resumed(w.pid, body, start)
        elif not w.execd:
            self.emit_exec(w)
        elif w.exiting == 1:
            self.finish_exit(w)
        elif w.queue:
            self.emit_spec(w, w.queue.pop(0))
        elif w.cycles <= 0:
            self.line(w.pid, "exit_group(0) = ?", dur=False)
            w.exiting = 1
        else:
            w.cycles -= 1
            self.new_cycle(w)
            self.emit_spec(w, w.queue.pop(0))

    # ------------------------------------------------------------ root
    def root_reap(self):
        what, pid = self.root_queue.pop(0)
        if what == "sig":
            self.line(ROOT_PID, f"--- SIGCHLD {{si_signo=SIGCHLD, si_code=CLD_EXITED, si_pid={pid}, si_uid=1000, "
                                f"si_status=0, si_utime=0, si_stime=0}} ---", dur=False, kind="signal")
        else:
            self.line(ROOT_PID, f"wait4({pid}, [{{WIFEXITED(s) && WEXITSTATUS(s) == 0}}], WNOHANG, NULL) = {pid}")

    def spawn(self):
        pid = self.next_pid
        self.next_pid += 1
        self.line(ROOT_PID, "clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, "
                            f"child_tidptr=0x7f1e2c3d4a10) = {pid}")
        self.stats["clone_lines"] += 1
        self.stats["processes"] += 1
        self.workers.append(Worker(pid, self.rng.randint(0, 63), self.rng.randint(30, 300)))

    def root_filler(self):
        self.line(ROOT_PID, 'newfstatat(AT_FDCWD, "/var/lib/bulkhaul/spool", '
                            "{st_mode=S_IFDIR|0755, st_size=4096, ...}, 0) = 0")

    # ------------------------------------------------------------ main
    def run(self):
        if self.n < 4:
            raise SystemExit("--lines must be at least 4")
        self.line(ROOT_PID, 'execve("/usr/bin/bulkhaul", ["bulkhaul", "--workers", "6"], '
                            "0x7ffc4e2b19d8 /* 12 vars */) = 0")
        self.stats["execve_lines"] += 1
        self.line(ROOT_PID, "brk(NULL) = 0x55d7a1c3e000")
        while self.n - self.emitted - self.closing_needed() > 8:
            if self.root_queue and self.rng.random() < 0.5:
                self.root_reap()
            elif len(self.workers) < MAX_WORKERS and self.rng.random() < 0.3:
                self.spawn()
            elif self.workers:
                self.worker_step(self.rng.choice(self.workers))
            else:
                self.root_filler()
        while self.n - self.emitted > self.closing_needed():
            self.root_filler()
        # Closing: finish every worker cleanly, then reap, then exit the root.
        for w in list(self.workers):
            if w.pending:
                body, start = w.pending
                w.pending = None
                self.resumed(w.pid, body, start)
            if not w.execd:
                self.emit_exec(w)
            self.finish_exit(w)
        while self.root_queue:
            self.root_reap()
        self.line(ROOT_PID, "exit_group(0) = ?", dur=False)
        self.line(ROOT_PID, "+++ exited with 0 +++", dur=False, kind="exit")
        self.flush()
        if self.emitted != self.n:
            raise SystemExit(f"internal error: emitted {self.emitted} lines, wanted {self.n}")
        self.stats["sha256"] = self.h.hexdigest()
        return self.stats


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--lines", type=int, required=True, help="exact number of lines to write")
    ap.add_argument("--out", required=True, help="output path")
    ap.add_argument("--seed", type=int, default=1414, help="PRNG seed (default 1414)")
    ap.add_argument("--stats", action="store_true", help="print a JSON summary to stdout")
    args = ap.parse_args()
    with open(args.out, "wb") as f:
        stats = Gen(args.lines, args.seed, f).run()
    stats["seed"] = args.seed
    stats["events_if_resumed_lines_merge"] = stats["lines"] - stats["resumed_lines"]
    if args.stats:
        json.dump(stats, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
