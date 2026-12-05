#!/usr/bin/env python3
"""Check that relative links in Markdown files, and repository document paths named in
code spans, resolve to files that exist.

Usage:
  check_links.py [--root DIR] [--code-paths] [--files-from FILE] [PATH ...]
  check_links.py --self-test

PATH is a Markdown or Rust file, or a directory (searched for *.md; dot directories and
target/ are skipped). --files-from reads more paths (NUL or newline separated; - for
standard input), for example from `git ls-files -z`.

Checked in Markdown files (outside fenced code blocks and code spans):
  * inline links and images `[text](target)` and reference definitions `[id]: target`
    whose target is relative (no URL scheme): the file or directory must exist under
    --root, the link must not leave --root, and a `#fragment` on a Markdown target (or a
    bare `#fragment`) must name a heading (GitHub-style slug) or an explicit
    `<a id="...">` / `<a name="...">` anchor in that file.
With --code-paths, also in Markdown and Rust files: every code span `` `docs/....md` ``
(optionally with `#fragment`) must name an existing file relative to --root, with the same
fragment check. Paths containing `*`, `<` or `{` are templates and are skipped.

Only file names, line numbers and the (ASCII-escaped) link target are printed.

Exit status: 0 every link resolves; 1 at least one broken link; 2 usage or I/O error.
"""

import argparse
import os
import re
import sys
import tempfile
import unicodedata
import urllib.parse

SKIP_DIRS = {"target", "node_modules"}
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
ATX = re.compile(r"^ {0,3}(#{1,6})[ \t]+(.*?)[ \t]*#*[ \t]*$")
SETEXT = re.compile(r"^ {0,3}(=+|-+)[ \t]*$")
CODE_SPAN = re.compile(r"(`+)(.+?)\1")
INLINE_LINK = re.compile(r"!?\[(?:[^\[\]]|\[[^\[\]]*\])*\]\(\s*(<[^>]*>|[^)\s]+)(?:\s+\"[^\"]*\")?\s*\)")
REF_DEF = re.compile(r"^ {0,3}\[[^\]]+\]:\s*(<[^>]*>|\S+)")
HTML_ANCHOR = re.compile(r"<a\s[^>]*\b(?:id|name)\s*=\s*\"([^\"]+)\"", re.IGNORECASE)
DOC_PATH = re.compile(r"^docs/[A-Za-z0-9_./-]+\.md(?:#[A-Za-z0-9_-]+)?$")
SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def show(s):
    return ascii(s)[1:-1]


def slug(text):
    """GitHub heading anchor: rendered text, lowercased, punctuation removed, spaces -> '-'."""
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", text)  # links and images -> text
    text = re.sub(r"<[^>]+>", "", text)  # inline HTML
    text = text.replace("`", "")
    out = []
    for c in text.lower():
        cat = unicodedata.category(c)
        if c in " -" or cat[0] in "LMN" or cat == "Pc":
            out.append("-" if c == " " else c)
    return "".join(out)


def strip_code_spans(line):
    return CODE_SPAN.sub(lambda m: " " * len(m.group(0)), line)


class Doc:
    """Lines of a Markdown file with fenced blocks marked, its anchors and code spans."""

    def __init__(self, text):
        self.lines = text.splitlines()
        self.in_fence = []
        fence = None
        for line in self.lines:
            m = FENCE.match(line)
            if fence is None and m:
                fence = m.group(1)[0] * len(m.group(1))
                self.in_fence.append(True)
            elif fence is not None:
                self.in_fence.append(True)
                if m and m.group(1).startswith(fence) and line.strip() == m.group(1):
                    fence = None
            else:
                self.in_fence.append(False)
        self._anchors = None

    def anchors(self):
        if self._anchors is not None:
            return self._anchors
        seen = {}
        anchors = set()
        prev = None
        for i, line in enumerate(self.lines):
            if self.in_fence[i]:
                prev = None
                continue
            heading = None
            m = ATX.match(line)
            if m:
                heading = m.group(2)
            elif prev is not None and prev.strip() and SETEXT.match(line):
                if not ATX.match(prev) and not prev.lstrip().startswith(("-", "*", ">", "|")):
                    heading = prev.strip()
            if heading is not None:
                base = slug(heading)
                n = seen.get(base, 0)
                anchors.add(base if n == 0 else f"{base}-{n}")
                seen[base] = n + 1
            for a in HTML_ANCHOR.findall(line):
                anchors.add(a)
            prev = line
        self._anchors = anchors
        return anchors


class Checker:
    def __init__(self, root, code_paths):
        self.root = os.path.realpath(root)
        self.code_paths = code_paths
        self.docs = {}
        self.broken = []
        self.checked = 0
        self.files = 0
        self.io_errors = 0

    def rel(self, path):
        return os.path.relpath(os.path.realpath(path), self.root).replace(os.sep, "/")

    def load(self, path):
        real = os.path.realpath(path)
        if real not in self.docs:
            with open(real, "r", encoding="utf-8", errors="replace") as f:
                self.docs[real] = Doc(f.read())
        return self.docs[real]

    def report(self, path, lineno, target, why):
        line = f"{self.rel(path)}:{lineno}: broken link {show(target)} ({why})"
        if line not in self.broken:  # a code span inside a link's text names it twice
            self.broken.append(line)

    def resolve(self, src, lineno, raw, base_dir, display):
        """Checks one relative target; `base_dir` is the directory it is relative to."""
        self.checked += 1
        target, _, fragment = raw.partition("#")
        target = urllib.parse.unquote(target.split("?", 1)[0])
        if target == "":
            dest = os.path.realpath(src)
        else:
            if target.startswith("/"):
                dest = os.path.join(self.root, target.lstrip("/"))
            else:
                dest = os.path.join(base_dir, target)
            dest = os.path.realpath(dest)
            if dest != self.root and not dest.startswith(self.root + os.sep):
                self.report(src, lineno, display, "outside the checked root")
                return
            if not os.path.exists(dest):
                self.report(src, lineno, display, "no such file or directory")
                return
        if fragment and dest.endswith(".md") and os.path.isfile(dest):
            try:
                anchors = self.load(dest).anchors()
            except OSError:
                self.io_errors += 1
                return
            if urllib.parse.unquote(fragment) not in anchors:
                self.report(src, lineno, display, "no such heading or anchor")

    def check_markdown(self, path):
        doc = self.load(path)
        base = os.path.dirname(os.path.realpath(path))
        for i, line in enumerate(doc.lines):
            if doc.in_fence[i]:
                continue
            outside = strip_code_spans(line)
            targets = [m.group(1) for m in INLINE_LINK.finditer(outside)]
            m = REF_DEF.match(outside)
            if m:
                targets.append(m.group(1))
            for t in targets:
                if t.startswith("<") and t.endswith(">"):
                    t = t[1:-1]
                if not t or SCHEME.match(t) or t.startswith("//"):
                    continue
                self.resolve(path, i + 1, t, base, t)
            if self.code_paths:
                self.check_code_spans(path, i + 1, line)

    def check_code_spans(self, path, lineno, line):
        for m in CODE_SPAN.finditer(line):
            text = m.group(2).strip()
            if DOC_PATH.match(text):
                self.resolve(path, lineno, text, self.root, text)

    def check_rust(self, path):
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
        for i, line in enumerate(lines):
            self.check_code_spans(path, i + 1, line)

    def check(self, path):
        self.files += 1
        try:
            if path.endswith(".md"):
                self.check_markdown(path)
            elif path.endswith(".rs") and self.code_paths:
                self.check_rust(path)
            else:
                self.files -= 1
        except OSError as e:
            self.io_errors += 1
            sys.stderr.write(f"check-links: cannot read {show(self.rel(path))}: {e.strerror}\n")


def expand(paths):
    out = []
    for p in paths:
        if os.path.isdir(p):
            for dirpath, dirnames, filenames in os.walk(p):
                dirnames[:] = sorted(
                    d for d in dirnames if not d.startswith(".") and d not in SKIP_DIRS
                )
                for n in sorted(filenames):
                    if n.endswith(".md"):
                        out.append(os.path.join(dirpath, n))
        else:
            out.append(p)
    return out


def read_list(spec):
    data = sys.stdin.buffer.read() if spec == "-" else open(spec, "rb").read()
    sep = b"\0" if b"\0" in data else b"\n"
    return [p.decode("utf-8", "surrogateescape") for p in data.split(sep) if p.strip()]


def run(root, code_paths, paths, out=sys.stdout, err=sys.stderr):
    checker = Checker(root, code_paths)
    full = [p if os.path.isabs(p) else os.path.join(root, p) for p in paths]
    for p in expand(full):
        checker.check(p)
    for line in checker.broken:
        out.write(line + "\n")
    err.write(
        f"check-links: {checker.files} files, {checker.checked} relative links checked, "
        f"{len(checker.broken)} broken, {checker.io_errors} I/O errors\n"
    )
    if checker.io_errors:
        return 2
    return 1 if checker.broken else 0


def self_test():
    """Builds a small tree with good and broken links and checks the verdicts."""
    import io

    files = {
        "README.md": (
            "# Title\n\nSee [guide](docs/GUIDE.md#second-part), [dir](docs/), "
            "[top](#title), [web](https://example.invalid/x), [mail](mailto:a@b.invalid).\n"
            "![img](docs/missing.png)\n"
            "```sh\n[not a link](docs/NOPE.md)\n```\n"
            "`[also not](docs/NOPE.md)` and [bad anchor](docs/GUIDE.md#nope)\n"
            "[ref]: docs/GUIDE.md#anchor-tag\n"
            "[up](../outside.md) and `docs/GUIDE.md#second-part` and `docs/GONE.md`\n"
        ),
        "docs/GUIDE.md": (
            "# Guide\n\n## Second part\n\n<a id=\"anchor-tag\"></a>\n\n"
            "## 6. What it proves — and what it does not\n\n"
            "Back to [README](../README.md#title) and [self](#6-what-it-proves--and-what-it-does-not).\n"
        ),
        "src/lib.rs": "//! See `docs/GUIDE.md` and `docs/MISSING.md` and `docs/adr/*.md`.\n",
    }
    with tempfile.TemporaryDirectory() as d:
        for rel, text in files.items():
            p = os.path.join(d, *rel.split("/"))
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                f.write(text)
        out, err = io.StringIO(), io.StringIO()
        rc = run(d, True, ["README.md", "docs", "src/lib.rs"], out, err)
        got = sorted(out.getvalue().splitlines())
        want = sorted(
            [
                "README.md:4: broken link docs/missing.png (no such file or directory)",
                "README.md:8: broken link docs/GUIDE.md#nope (no such heading or anchor)",
                "README.md:10: broken link ../outside.md (outside the checked root)",
                "README.md:10: broken link docs/GONE.md (no such file or directory)",
                "src/lib.rs:1: broken link docs/MISSING.md (no such file or directory)",
            ]
        )
        problems = []
        if rc != 1:
            problems.append(f"exit status {rc}, expected 1")
        if got != want:
            problems.append("unexpected findings:\n  " + "\n  ".join(got))
        out2, err2 = io.StringIO(), io.StringIO()
        rc2 = run(d, False, ["docs/GUIDE.md"], out2, err2)
        if rc2 != 0 or out2.getvalue():
            problems.append(f"a clean file reported problems (exit {rc2})")
        if problems:
            sys.stderr.write("check-links self-test FAILED:\n" + "\n".join(problems) + "\n")
            return 1
    sys.stderr.write("check-links self-test passed\n")
    return 0


def main(argv):
    ap = argparse.ArgumentParser(description="Check relative Markdown links and docs paths.")
    ap.add_argument("--root", default=".", help="base for root-relative paths and reports")
    ap.add_argument("--code-paths", action="store_true", help="also check `docs/...md` code spans")
    ap.add_argument("--files-from", help="read paths (NUL or newline separated; - for stdin)")
    ap.add_argument("--self-test", action="store_true", help="run the built-in test and exit")
    ap.add_argument("paths", nargs="*")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if not os.path.isdir(a.root):
        sys.stderr.write("check-links: --root is not a directory\n")
        return 2
    paths = list(a.paths)
    if a.files_from:
        try:
            paths += read_list(a.files_from)
        except OSError as e:
            sys.stderr.write(f"check-links: cannot read the file list: {e.strerror}\n")
            return 2
    if not paths:
        sys.stderr.write("check-links: no paths given\n")
        return 2
    return run(a.root, a.code_paths, paths)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
