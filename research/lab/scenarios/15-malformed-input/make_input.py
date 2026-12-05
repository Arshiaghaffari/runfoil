#!/usr/bin/env python3
"""Write input.strace for lab scenario 15 (malformed input). Run once; output is byte-deterministic.

    python3 make_input.py [OUT]      (default: input.strace next to this script)

The file mixes valid strace 6.x `-f -ttt -T -y` lines from a small app `scrapyard`
(pid 4515) with deliberately broken lines. Raw bytes that are not valid UTF-8, a NUL byte,
a CRLF terminator and a >70000-byte line are written as real bytes, so the file must be
handled as bytes, not text.
"""
import os
import sys

PID = 4515
T0 = 1796380800_000000  # 2026-12-04T09:20:00Z in microseconds


def ts(i):
    us = T0 + i * 137
    return f"{us // 1_000_000}.{us % 1_000_000:06d}".encode()


def L(i, body):
    return f"{PID:<5d} ".encode() + ts(i) + b" " + body


LONG = b"A" * 70000

LINES = [
    # (label, bytes without terminator, terminator)
    ("valid_execve", L(1, b'execve("/usr/bin/scrapyard", ["scrapyard", "--scan"], 0x7ffe6a1c0b98 /* 10 vars */) = 0 <0.000431>'), b"\n"),
    ("valid_brk", L(2, b"brk(NULL) = 0x55e0c0de1000 <0.000006>"), b"\n"),
    ("valid_open", L(3, b'openat(AT_FDCWD, "/etc/scrapyard/scrapyard.conf", O_RDONLY|O_CLOEXEC) = 3</etc/scrapyard/scrapyard.conf> <0.000018>'), b"\n"),
    ("garbage_text", b"LAB15_GARBAGE_TOKEN this is not strace output at all ~~~ 0xDEADBEEF", b"\n"),
    ("invalid_utf8_in_string", L(5, b'read(3</etc/scrapyard/scrapyard.conf>, "mode=\xff\xfe\\n", 4096) = 8 <0.000009>'), b"\n"),
    ("valid_close", L(6, b"close(3</etc/scrapyard/scrapyard.conf>) = 0 <0.000005>"), b"\n"),
    ("blank", b"", b"\n"),
    ("unbalanced_paren", L(8, b'openat(AT_FDCWD, "/etc/scrapyard/rules.d", O_RDONLY|O_DIRECTORY = 3 <0.000012>'), b"\n"),
    ("unbalanced_quote", L(9, b'openat(AT_FDCWD, "/etc/scrapyard/extra.conf, O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory) <0.000009>'), b"\n"),
    ("orphan_resume", L(10, b'<... read resumed>"orphan", 4096) = 6 <0.000011>'), b"\n"),
    ("unfinished_before_mismatch", L(11, b"read(0</dev/null>,  <unfinished ...>"), b"\n"),
    ("mismatched_resume", L(12, b"<... write resumed>) = 5 <0.000020>"), b"\n"),
    ("deep_nesting_40", L(13, b"ioctl(1</dev/pts/0>, TCGETS, " + b"[" * 40 + b"1" + b"]" * 40 + b") = 0 <0.000004>"), b"\n"),
    ("unknown_syscall_name", L(14, b"frobnicate_widgets(3, 0x7ffd5e8a0f00) = 0 <0.000004>"), b"\n"),
    ("raw_syscall_number", L(15, b"syscall_0x1c7(0x1, 0x7ffd5e8a0f00, 0, 0, 0, 0) = -1 ENOSYS (Function not implemented) <0.000003>"), b"\n"),
    ("garbage_punct", b")))) = = <<< ??? LAB15_GARBAGE_TOKEN2 >>>", b"\n"),
    ("nul_byte", L(17, b'newfstatat(AT_FDCWD, "/var/lib/scrapyard/a\x00b", 0x7ffd5e8a0e10, 0) = -1 ENOENT (No such file or directory) <0.000007>'), b"\n"),
    ("crlf", L(18, b"getuid() = 1000 <0.000003>"), b"\r\n"),
    ("line_over_70000_bytes", L(19, b'write(1</dev/pts/0>, "' + LONG + b'"..., 70000) = 70000 <0.000120>'), b"\n"),
    ("valid_write", L(20, b'write(1</dev/pts/0>, "scan done\\n", 10) = 10 <0.000015>'), b"\n"),
    ("valid_exit_group", L(21, b"exit_group(0) = ?"), b"\n"),
    ("valid_exited", L(22, b"+++ exited with 0 +++"), b"\n"),
]


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "input.strace")
    data = b"".join(body + term for _, body, term in LINES)
    with open(out, "wb") as f:
        f.write(data)
    for n, (label, body, term) in enumerate(LINES, 1):
        print(f"{n:3d} {len(body) + len(term):6d} {label}")
    print(f"total bytes {len(data)}, lines {len(LINES)}")


if __name__ == "__main__":
    main()
