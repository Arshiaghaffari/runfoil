#!/usr/bin/env python3
"""Scan files for credentials, private paths, dummy secret markers and repository
metadata before anything is packaged or published.

Standard library only. Run it with `python3 -I` so nothing from the current directory is
imported.

    git ls-files -z | python3 -I scripts/secret-scan.py \\
        --allowlist packaging/secret-scan-allowlist.txt --files-from -
    python3 -I scripts/secret-scan.py --root EXTRACTED --allowlist FILE EXTRACTED
    python3 -I scripts/secret-scan.py --forbid-env HOME some/file.json

Every finding is printed as `PATH:LINE: RULE` (text files) or `PATH:byte OFFSET: RULE`
(binary files) and never includes the matched value. PATH is relative to --root (default:
the current directory).

Rules:
  private-key          PEM/OpenSSH/PGP private key blocks
  aws-access-key-id    AWS access key IDs (AKIA..., ASIA..., ...)
  aws-secret-key       an AWS secret access key assignment
  github-token         GitHub personal, OAuth, app and fine-grained tokens
  gitlab-token         GitLab personal, pipeline, deploy and runner tokens
  slack-token          Slack tokens and incoming-webhook URLs
  jwt                  JSON Web Token shapes (three base64url segments, eyJ...)
  password-assignment  password=VALUE / "password": "VALUE" with a non-placeholder value
                       (a value without letters or digits, or one that starts with
                       `,` `;` `+` `)` `]` `}`, is the text between two string literals)
  url-userinfo         scheme://user:password@host with a non-placeholder password
  dummy-marker         RUNFOIL_DUMMY_SECRET_* values (allowed only where the allowlist says)
  home-path            /Users/NAME, /home/NAME or C:\\Users\\NAME (placeholders excepted)
  private-path         host-private locations (synced desktop folders, per-user temp dirs)
  forbidden-literal    a value given with --forbid or --forbid-env; an absolute path
                       value matches only as a whole path prefix (not inside a longer
                       path such as /cargo/registry/src for the value /src, and not
                       followed by more of a file name); the root directory and values
                       shorter than 2 characters are skipped with a note
  raw-trace            three or more lines of strace output in one file
  git-metadata         a .git directory or file
  build-cache          build or interpreter caches and desktop metadata files
  symlink              a symbolic link (not followed)
  unscanned            a file larger than --max-bytes (reported, never silently skipped)

Allowlist file format (one entry per line, `#` starts a comment):

    RULE[=NAME]  PATH-GLOB  [reason...]

RULE is a rule ID above; `home-path=alice` allows only that user name. PATH-GLOB is matched
against the root-relative path: `*` and `?` stay within one path segment, `**` crosses
segments. Entries that match nothing are reported as unused (a warning).

`--only RULE` (repeatable) reports only the named rules, for example
`--only forbidden-literal` to check a binary for build-host paths alone.

Exit status: 0 no findings, 1 findings, 2 usage or I/O error.
"""

import argparse
import os
import re
import stat
import sys

BINARY_SNIFF = 8192
DEFAULT_MAX_BYTES = 256 * 1024 * 1024

RULE_IDS = (
    "private-key",
    "aws-access-key-id",
    "aws-secret-key",
    "github-token",
    "gitlab-token",
    "slack-token",
    "jwt",
    "password-assignment",
    "url-userinfo",
    "dummy-marker",
    "home-path",
    "private-path",
    "forbidden-literal",
    "raw-trace",
    "git-metadata",
    "build-cache",
    "symlink",
    "unscanned",
)

# Values that are obviously not real secrets.
PLACEHOLDER_RE = re.compile(
    r"""^(
        |\*+|x+|X+|\.\.\.|…
        |<[^<>]*>|\[[^\[\]]*\]|\{[^{}]*\}|%[a-z]|%\([a-z_]+\)s
        |\$\{?[A-Za-z_][A-Za-z0-9_]*\}?
        |(?i:redacted|\[redacted\]|placeholder|example|changeme|change-me|password|passwd
            |secret|hunter2|dummy|test|none|null|nil|empty|unset|omitted|hidden|value
            |your[-_]?password|my[-_]?password|pass|pwd|user|username|token)
    )$""",
    re.VERBOSE,
)

# Home directory names that are placeholders, not people.
HOME_PLACEHOLDERS = {
    "user",
    "username",
    "USER",
    "USERNAME",
    "NAME",
    "name",
    "you",
    "me",
    "someone",
    "example",
    "runfoil",
}

TEXT_RULES = [
    (
        "private-key",
        re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"),
        None,
    ),
    (
        "aws-access-key-id",
        re.compile(
            r"(?<![A-Z0-9])(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|AROA|APKA)"
            r"[A-Z2-7]{16}(?![A-Z0-9])"
        ),
        None,
    ),
    (
        "aws-secret-key",
        re.compile(
            r"(?i)aws[_-]?secret[_-]?(?:access[_-]?)?key[\"']?\s*[:=]\s*[\"']?"
            r"([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])"
        ),
        1,
    ),
    (
        "github-token",
        re.compile(r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})"),
        None,
    ),
    (
        "gitlab-token",
        re.compile(
            r"(?<![A-Za-z0-9_])gl(?:pat|ptt|dt|rt|cbt|soat|ffct|oas|agent)-[A-Za-z0-9_-]{20,}"
        ),
        None,
    ),
    (
        "slack-token",
        re.compile(
            r"(?<![A-Za-z0-9])xox[abposre]-[0-9]{4,}-[A-Za-z0-9-]{8,}"
            r"|(?<![A-Za-z0-9])xapp-[0-9]-[A-Z0-9]{6,}-[0-9]{4,}-[A-Za-z0-9]{16,}"
            r"|hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+"
        ),
        None,
    ),
    (
        "jwt",
        re.compile(
            r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
        ),
        None,
    ),
    (
        # Quoted values after `=` or `:`, or unquoted values directly after `=` (no space):
        # `password: String` and `password = read()` in source code are not literals.
        "password-assignment",
        re.compile(
            # `_` and `-` may precede the keyword: DB_PASSWORD=..., mysql-password: "...".
            r"(?i)(?<![A-Za-z0-9])(?:pass(?:word|wd)?|pwd)[\"']?"
            r"(?:\s*[:=]\s*(?:\"([^\"\n]{0,200})\"|'([^'\n]{0,200})')"
            r"|=([^\s\"',;&)>`|]{1,200}))"
        ),
        (1, 2, 3),
    ),
    (
        "url-userinfo",
        re.compile(
            r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{1,20}://"
            r"[^\s/:@\"'<>`]{1,100}:([^\s/@\"'<>`]{1,200})@[A-Za-z0-9\[]"
        ),
        1,
    ),
    ("dummy-marker", re.compile(r"RUNFOIL_DUMMY_SECRET_[A-Za-z0-9_]+"), None),
    (
        "private-path",
        re.compile(
            r"Mobile Documents/com[~]apple[~]CloudDocs"
            r"|/var/folders/[A-Za-z0-9_+-]{2}/[A-Za-z0-9_+-]{8,}"
            r"|/tmp/claude-[0-9]+"
        ),
        None,
    ),
]

HOME_RE = re.compile(
    r"(?<![A-Za-z0-9_.~-])/(?:Users|home)/([^/\s\x00-\x1f\x7f\"'<>()\[\]{}:;,|*$\\`=]+)"
    r"|(?<![A-Za-z0-9])[A-Za-z]:\\\\?Users\\\\?([^\\\s\x00-\x1f\x7f\"'<>()\[\]{}:;,|*$`]+)"
)

# strace output lines: optional PID or [pid N] prefix, optional -t/-tt/-ttt timestamp,
# then a system call with arguments and `= RESULT`, or an exit/signal/resume marker.
TRACE_LINE_RE = re.compile(
    r"^(?:\[pid +\d+\] |\d+ +)?(?:\d{1,2}:\d{2}:\d{2}(?:\.\d+)? |\d{9,10}\.\d{3,9} )?"
    r"(?:[a-z_][a-z0-9_]*\(.*\)\s+= .*|\+\+\+ (?:exited|killed) .*\+\+\+|--- SIG[A-Z]+ .*---"
    r"|<\.\.\. [a-z_0-9]+ resumed>.*)$"
)
RAW_TRACE_MIN_LINES = 3

BUILD_CACHE_NAMES = {
    "__pycache__",
    ".fingerprint",
    "incremental",
    ".DS_Store",
    "CACHEDIR.TAG",
    ".rustc_info.json",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "Thumbs.db",
    "desktop.ini",
}


def placeholder(value):
    if value is None:
        return True
    # Source code such as `["--password=", "token="]` ends a string literal right after
    # `=`; the "quoted value" is then the text between two literals (`, `). Such text has
    # no letters or digits, or starts with a separator or operator.
    if re.match(r"\s*[,;+)\]}]", value):
        return True
    v = value.strip()
    if not re.search(r"[A-Za-z0-9]", v):
        return True
    if PLACEHOLDER_RE.match(v):
        return True
    # A marker is a dummy value by definition; the dummy-marker rule reports it.
    if v.startswith("RUNFOIL_DUMMY_SECRET_"):
        return True
    # Format strings and template references.
    if v.startswith(("{", "$", "%", "<", "@")):
        return True
    if re.search(r"\{[A-Za-z_][A-Za-z0-9_]*\}|\$\{[A-Za-z_][A-Za-z0-9_]*\}", v):
        return True
    return False


def glob_to_regex(pattern):
    out = []
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
            continue
        if pattern.startswith("**", i):
            out.append(".*")
            i += 2
            continue
        if c == "*":
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(c))
        i += 1
    return re.compile("^" + "".join(out) + "$")


class Allowlist:
    def __init__(self):
        self.entries = []  # (rule, name, glob, regex, source, used)

    def load(self, path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                lines = f.read().splitlines()
        except OSError as e:
            raise SystemExit(usage_error(f"cannot read allowlist {path}: {e.strerror}"))
        for n, raw in enumerate(lines, 1):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) < 2:
                raise SystemExit(usage_error(f"{path}:{n}: expected RULE[=NAME] PATH-GLOB"))
            rule, _, name = parts[0].partition("=")
            if rule not in RULE_IDS:
                raise SystemExit(usage_error(f"{path}:{n}: unknown rule {rule!r}"))
            self.entries.append(
                {
                    "rule": rule,
                    "name": name or None,
                    "glob": parts[1],
                    "re": glob_to_regex(parts[1]),
                    "where": f"{os.path.basename(path)}:{n}",
                    "used": 0,
                }
            )

    def allows(self, rule, relpath, name=None):
        for e in self.entries:
            if e["rule"] != rule:
                continue
            if e["name"] is not None and e["name"] != name:
                continue
            if e["re"].match(relpath):
                e["used"] += 1
                return True
        return False

    def unused(self):
        return [e for e in self.entries if e["used"] == 0]


def usage_error(msg):
    sys.stderr.write(f"secret-scan: {msg}\n")
    return 2


# A character that can continue a file or directory name. A forbidden path value preceded
# by one is the tail of a longer path (`/cargo/registry/src` for `/src`); followed by one,
# it is the start of a longer name (`/srcx` for `/src`).
PATH_NAME_CHAR = r"[A-Za-z0-9._~+-]"


def forbidden_matcher(value):
    """(kind, matcher) for one --forbid value, or None when the value is too trivial to check.

    An absolute path is matched as a whole path prefix only; anything else is a plain
    substring."""
    if value.startswith("/"):
        trimmed = value.rstrip("/")
        if len(trimmed) < 2:
            return None
        return re.compile(
            "(?<!" + PATH_NAME_CHAR + ")" + re.escape(trimmed) + "(?!" + PATH_NAME_CHAR + ")"
        )
    if len(value) < 2:
        return None
    return value


class Scanner:
    def __init__(self, root, allowlist, forbidden, max_bytes, only=None):
        self.root = root
        self.allow = allowlist
        self.forbidden = []
        for f in forbidden:
            if not f:
                continue
            m = forbidden_matcher(f)
            if m is None:
                sys.stderr.write(
                    "secret-scan: note: a --forbid value is the root directory or shorter "
                    "than 2 characters; it is not checked\n"
                )
                continue
            self.forbidden.append(m)
        self.only = set(only) if only else None
        self.max_bytes = max_bytes
        self.findings = []  # (relpath, location, rule)
        self.allowed = 0
        self.files = 0
        self.io_errors = 0

    def rel(self, path):
        try:
            r = os.path.relpath(path, self.root)
        except ValueError:
            r = path
        r = r.replace(os.sep, "/")
        return r

    def report(self, relpath, location, rule, name=None):
        if self.only is not None and rule not in self.only:
            return
        if self.allow.allows(rule, relpath, name):
            self.allowed += 1
            return
        self.findings.append((relpath, location, rule))

    def path_rules(self, path, relpath, is_dir):
        parts = relpath.split("/")
        base = parts[-1]
        if base == ".git":
            self.report(relpath, "path", "git-metadata")
            return True
        if base in BUILD_CACHE_NAMES or (not is_dir and base.endswith((".pyc", ".pyo"))):
            self.report(relpath, "path", "build-cache")
            return is_dir
        if is_dir and base == "target" and os.path.exists(os.path.join(path, "CACHEDIR.TAG")):
            self.report(relpath, "path", "build-cache")
            return True
        return False

    def scan_path(self, path):
        relpath = self.rel(path)
        try:
            st = os.lstat(path)
        except OSError as e:
            sys.stderr.write(f"secret-scan: cannot stat {relpath}: {e.strerror}\n")
            self.io_errors += 1
            return
        if stat.S_ISLNK(st.st_mode):
            self.report(relpath, "path", "symlink")
            return
        if stat.S_ISDIR(st.st_mode):
            if relpath != "." and self.path_rules(path, relpath, True):
                return
            try:
                names = sorted(os.listdir(path))
            except OSError as e:
                sys.stderr.write(f"secret-scan: cannot list {relpath}: {e.strerror}\n")
                self.io_errors += 1
                return
            for name in names:
                self.scan_path(os.path.join(path, name))
            return
        if not stat.S_ISREG(st.st_mode):
            sys.stderr.write(f"secret-scan: not a regular file: {relpath}\n")
            self.io_errors += 1
            return
        if self.path_rules(path, relpath, False):
            return
        self.scan_file(path, relpath, st.st_size)

    def scan_file(self, path, relpath, size):
        self.files += 1
        if size > self.max_bytes:
            self.report(relpath, "path", "unscanned")
            return
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError as e:
            sys.stderr.write(f"secret-scan: cannot read {relpath}: {e.strerror}\n")
            self.io_errors += 1
            return
        binary = b"\0" in data[:BINARY_SNIFF]
        # latin-1 maps every byte to one code point, so offsets stay byte offsets and
        # every ASCII pattern still matches inside binaries.
        if binary:
            text = data.decode("latin-1")
        else:
            text = data.decode("utf-8", errors="replace")
        self.scan_text(relpath, text, binary)

    def location(self, text, offset, binary, line_starts):
        if binary:
            return f"byte {offset}"
        # bisect over line starts
        lo, hi = 0, len(line_starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if line_starts[mid] <= offset:
                lo = mid
            else:
                hi = mid - 1
        return str(lo + 1)

    def scan_text(self, relpath, text, binary):
        line_starts = [0]
        if not binary:
            line_starts.extend(m.end() for m in re.finditer(r"\n", text))
        seen = set()

        def emit(offset, rule, name=None):
            loc = self.location(text, offset, binary, line_starts)
            key = (loc, rule)
            if key in seen:
                return
            seen.add(key)
            self.report(relpath, loc, rule, name)

        for rule, rx, groups in TEXT_RULES:
            if binary and rule == "password-assignment":
                # Compiled-in option names and format strings are not assignments.
                continue
            for m in rx.finditer(text):
                if groups is not None:
                    gs = groups if isinstance(groups, tuple) else (groups,)
                    value = next((m.group(g) for g in gs if m.group(g) is not None), None)
                    if placeholder(value):
                        continue
                emit(m.start(), rule)
        for m in HOME_RE.finditer(text):
            name = m.group(1) if m.group(1) is not None else m.group(2)
            name = name.rstrip(".")
            if not name or name in HOME_PLACEHOLDERS or name.startswith(("%", "$")):
                continue
            emit(m.start(), "home-path", name)
        for value in self.forbidden:
            if isinstance(value, str):
                start = 0
                while True:
                    i = text.find(value, start)
                    if i < 0:
                        break
                    emit(i, "forbidden-literal")
                    start = i + 1
            else:
                for m in value.finditer(text):
                    emit(m.start(), "forbidden-literal")
        if not binary:
            hits = [
                i for i, line in enumerate(text.splitlines()) if TRACE_LINE_RE.match(line)
            ]
            if len(hits) >= RAW_TRACE_MIN_LINES:
                emit(line_starts[hits[0]], "raw-trace")


def read_list(src):
    if src == "-":
        data = sys.stdin.buffer.read()
    else:
        try:
            with open(src, "rb") as f:
                data = f.read()
        except OSError as e:
            raise SystemExit(usage_error(f"cannot read {src}: {e.strerror}"))
    sep = b"\0" if b"\0" in data else b"\n"
    return [p.decode("utf-8", errors="surrogateescape") for p in data.split(sep) if p]


def main(argv):
    ap = argparse.ArgumentParser(
        prog="secret-scan.py",
        description="Scan files for credentials, private paths and repository metadata.",
    )
    ap.add_argument("paths", nargs="*", help="files or directories to scan")
    ap.add_argument("--files-from", metavar="FILE", help="read paths (NUL or newline separated; - for stdin)")
    ap.add_argument("--root", default=".", help="base for reported paths and allowlist globs")
    ap.add_argument("--allowlist", action="append", default=[], metavar="FILE")
    ap.add_argument("--forbid", action="append", default=[], metavar="VALUE",
                    help="literal that must not appear (never printed)")
    ap.add_argument("--forbid-env", action="append", default=[], metavar="NAME",
                    help="like --forbid, with the value of environment variable NAME")
    ap.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES)
    ap.add_argument("--only", action="append", default=[], metavar="RULE",
                    help="report only this rule (repeatable)")
    ap.add_argument("--quiet", action="store_true", help="print findings only, no summary")
    ap.add_argument("--report-unused", action="store_true",
                    help="warn about allowlist entries that matched nothing")
    args = ap.parse_args(argv)

    paths = list(args.paths)
    if args.files_from:
        root_for_list = args.root
        paths.extend(os.path.join(root_for_list, p) for p in read_list(args.files_from))
    if not paths:
        return usage_error("nothing to scan (give paths or --files-from)")

    allow = Allowlist()
    for a in args.allowlist:
        allow.load(a)
    forbidden = list(args.forbid)
    for name in args.forbid_env:
        v = os.environ.get(name, "")
        if len(v) >= 6:
            forbidden.append(v)
    for r in args.only:
        if r not in RULE_IDS:
            return usage_error(f"--only: unknown rule {r!r}")
    root = os.path.abspath(args.root)
    scanner = Scanner(root, allow, forbidden, args.max_bytes, args.only)
    for p in paths:
        scanner.scan_path(os.path.abspath(p))

    def order(finding):
        relpath, loc, rule = finding
        num = int(loc.split()[-1]) if loc != "path" else -1
        return (relpath, num, rule)

    for relpath, loc, rule in sorted(scanner.findings, key=order):
        if loc == "path":
            print(f"{relpath}: {rule}")
        else:
            print(f"{relpath}:{loc}: {rule}")
    if args.report_unused:
        for e in allow.unused():
            sys.stderr.write(
                f"secret-scan: warning: unused allowlist entry {e['where']} "
                f"({e['rule']}{'=' + e['name'] if e['name'] else ''} {e['glob']})\n"
            )
    if not args.quiet:
        sys.stderr.write(
            f"secret-scan: {scanner.files} files scanned, {len(scanner.findings)} findings, "
            f"{scanner.allowed} allowlisted, {scanner.io_errors} I/O errors\n"
        )
    if scanner.io_errors:
        return 2
    return 1 if scanner.findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
