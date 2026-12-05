#!/usr/bin/env python3
"""Build and inspect the Runfoil candidate archive. Standard library only.

This is the engine behind scripts/package.sh and scripts/smoke-archive.sh; run those
instead of calling it directly. Always run it with `python3 -I`.

Subcommands:

  build        pack the allowlisted files into a reproducible runfoil-VERSION-TARGET.tar.gz
               and write NAME.sha256 and receipt.json beside it (scripts/package.sh)
  inspect      list the members of an archive without extracting it and check them
               against the allowlist, the safety rules and the receipt
  verify-tree  check an extracted tree against the receipt (types, modes, digests)
  quickstart   extract the README quickstart region into a bash script
  std-components
               print, as JSON, the Rust standard library components (and the musl C
               runtime) that the toolchain links into every binary for --target
               (scripts/sbom.sh adds them to the SBOMs)
  run          run a command with a clean environment and a timeout

Exit status: 0 success; 1 refused or a check failed; 2 usage or environment error;
3 BLOCKED (missing permission to redistribute).
"""

import argparse
import datetime
import fnmatch
import gzip
import hashlib
import html
import io
import json
import os
import platform
import re
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zlib

PROG = "runfoil_archive"
# Default archive timestamp: 2026-12-04T00:00:00Z, the date of the first candidate.
DEFAULT_SOURCE_DATE_EPOCH = 1796342400
MAX_SOURCE_DATE_EPOCH = 8**11 - 1  # largest value a ustar mtime field holds
QUICKSTART_BEGIN = "<!-- quickstart:begin -->"
QUICKSTART_END = "<!-- quickstart:end -->"
QUICKSTART_FIRST = 'export PATH="$PWD/bin:$PATH"'
UNLICENSED_SUFFIX = "-local-unlicensed"
KINDS = ("binary", "required", "optional", "glob", "license", "generated", "thirdparty", "notice")
EXIT_REFUSED = 1
EXIT_USAGE = 2
EXIT_BLOCKED = 3
SAFE_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
LICENSE_FILE_PREFIXES = ("LICENSE", "LICENCE", "COPYING", "NOTICE", "UNLICENSE", "COPYRIGHT")
# Project license files that grant redistribution: exactly LICENSE, LICENCE or COPYING
# (optionally .md or .txt), or LICENSE-<ID> for an ID of the license that Cargo.toml
# declares (LICENSE-MIT, LICENSE-APACHE for "MIT OR Apache-2.0").
PROJECT_LICENSE_RE = re.compile(r"(?:LICEN[CS]E|COPYING)(?:\.(?:md|txt))?")
PROJECT_LICENSE_ID_RE = re.compile(r"LICEN[CS]E-([A-Za-z0-9][A-Za-z0-9.+-]*?)(?:\.(?:md|txt))?")
# License texts that the Runfoil maintainers supply for a third-party component that ships
# none: packaging/third-party-licenses/<name>-<version>/ (crates) or .../<name>/ (musl,
# libunwind). Every regular file in that directory is reproduced.
SUPPLIED_LICENSES_DIR = "packaging/third-party-licenses"
# Standard library crates of the toolchain that a release binary does not link: the test
# harness and its option parser, the proc-macro bridge and its helper, the profiler runtime
# (only with -Cprofile-generate) and the build-only sysroot crates.
STD_NOT_LINKED = frozenset(
    {
        "test",
        "getopts",
        "proc_macro",
        "rustc_literal_escaper",
        "profiler_builtins",
        "sysroot",
        "rustc_std_workspace_std",
    }
)
# License texts of the toolchain (share/doc/rust/licenses) reproduced with the standard
# library notice: the licenses its in-tree notice and compiler-builtins name.
STD_LICENSE_TEXTS = ("Apache-2.0.txt", "MIT.txt", "LLVM-exception.txt", "Unicode-3.0.txt", "BSD-2-Clause.txt")


class Fail(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code
        self.msg = msg


def log(msg):
    sys.stderr.write(f"{PROG}: {msg}\n")


def warn(msg):
    sys.stderr.write(f"{PROG}: warning: {msg}\n")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def mode_for(relpath, is_dir=False):
    """Normalized mode of an archive member (path relative to the archive root)."""
    if is_dir:
        return 0o755
    if relpath.startswith("bin/"):
        return 0o755
    if relpath.startswith("scripts/") and relpath.endswith((".sh", ".py")):
        return 0o755
    return 0o644


def check_relpath(p, where):
    if (
        not p
        or p.startswith("/")
        or "\\" in p
        or "\0" in p
        or any(seg in ("", ".", "..") for seg in p.split("/"))
    ):
        raise Fail(EXIT_USAGE, f"{where}: unsafe path {p!r}")
    return p


def segment_match(pattern, path):
    ps = pattern.split("/")
    xs = path.split("/")
    if len(ps) != len(xs):
        return False
    return all(fnmatch.fnmatchcase(x, p) for p, x in zip(ps, xs))


# --------------------------------------------------------------------------------------
# Allowlist


def parse_allowlist(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            lines = f.read().splitlines()
    except OSError as e:
        raise Fail(EXIT_USAGE, f"cannot read allowlist {path}: {e.strerror}")
    entries = []
    seen = set()
    for n, raw in enumerate(lines, 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        where = f"{os.path.basename(path)}:{n}"
        kind = parts[0]
        if kind not in KINDS or len(parts) < 2 or len(parts) > 3:
            raise Fail(EXIT_USAGE, f"{where}: expected KIND ARCHIVE-PATH [SOURCE]")
        apath = check_relpath(parts[1], where)
        if apath in seen:
            raise Fail(EXIT_USAGE, f"{where}: duplicate entry {apath}")
        seen.add(apath)
        source = parts[2] if len(parts) == 3 else None
        if kind in ("binary", "generated", "notice") and source is None:
            raise Fail(EXIT_USAGE, f"{where}: {kind} needs a SOURCE")
        if source is not None:
            check_relpath(source, where)
        entries.append({"kind": kind, "path": apath, "source": source, "where": where})
    return entries


def permitted_file(entries, relpath, unlicensed):
    for e in entries:
        k = e["kind"]
        if k in ("glob", "license"):
            if segment_match(e["path"], relpath):
                return True
        elif k == "notice":
            if unlicensed and relpath == e["path"]:
                return True
        elif relpath == e["path"]:
            return True
    return False


def permitted_dir(entries, relpath):
    segs = relpath.split("/")
    for e in entries:
        psegs = e["path"].split("/")
        if len(psegs) > len(segs) and all(
            fnmatch.fnmatchcase(s, p) for p, s in zip(psegs, segs)
        ):
            return True
    return False


# --------------------------------------------------------------------------------------
# Inputs


def read_regular(path, what):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise Fail(EXIT_USAGE, f"cannot stat {what}: {e.strerror}")
    if stat.S_ISLNK(st.st_mode):
        raise Fail(EXIT_REFUSED, f"{what} is a symbolic link; refusing to pack it")
    if not stat.S_ISREG(st.st_mode):
        raise Fail(EXIT_REFUSED, f"{what} is not a regular file")
    with open(path, "rb") as f:
        return f.read()


def repo_glob(repo, pattern):
    """Regular, non-dot files under repo matching a segment glob (sorted)."""
    segs = pattern.split("/")
    found = []

    def walk(base, rel, i):
        if i == len(segs):
            return
        try:
            names = sorted(os.listdir(base))
        except (FileNotFoundError, NotADirectoryError):
            return
        for name in names:
            if name.startswith("."):
                continue
            if not fnmatch.fnmatchcase(name, segs[i]):
                continue
            full = os.path.join(base, name)
            r = f"{rel}/{name}" if rel else name
            st = os.lstat(full)
            if i == len(segs) - 1:
                if stat.S_ISLNK(st.st_mode):
                    raise Fail(EXIT_REFUSED, f"{r} is a symbolic link; refusing to pack it")
                if stat.S_ISREG(st.st_mode):
                    found.append(r)
            elif stat.S_ISDIR(st.st_mode):
                walk(full, r, i + 1)

    walk(repo, "", 0)
    return found


def unmatched_in_dirs(repo, entries, packed):
    """Files in directories that globs pack from, but that no entry packs."""
    dirs = set()
    for e in entries:
        if e["kind"] == "glob":
            dirs.add(os.path.dirname(e["path"]))
    out = []
    for d in sorted(dirs):
        full = os.path.join(repo, d)
        try:
            names = sorted(os.listdir(full))
        except OSError:
            continue
        for name in names:
            r = f"{d}/{name}"
            if r not in packed and os.path.isfile(os.path.join(full, name)):
                out.append(r)
    return out


def parse_rustc_vv(text):
    info = {"text": text.strip()}
    lines = text.strip().splitlines()
    info["version_line"] = lines[0] if lines else ""
    for line in lines[1:]:
        k, _, v = line.partition(":")
        info[k.strip()] = v.strip()
    return info


def run_rustc_vv(repo):
    try:
        out = subprocess.run(
            ["rustc", "-vV"], cwd=repo, capture_output=True, text=True, timeout=120
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Fail(EXIT_USAGE, f"cannot run rustc -vV: {e}")
    if out.returncode != 0:
        raise Fail(EXIT_USAGE, f"rustc -vV exited {out.returncode}: {out.stderr.strip()}")
    return out.stdout


def read_workspace(repo):
    try:
        with open(os.path.join(repo, "Cargo.toml"), "rb") as f:
            data = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise Fail(EXIT_USAGE, f"cannot read Cargo.toml: {e}")
    pkg = data.get("workspace", {}).get("package", {})
    version = pkg.get("version")
    msrv = pkg.get("rust-version", "unrecorded")
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.+-]*", version):
        raise Fail(EXIT_USAGE, "Cargo.toml [workspace.package] version is missing or invalid")
    return version, msrv


def declared_license(repo):
    """The SPDX expression of Cargo.toml [workspace.package] license, or None."""
    try:
        with open(os.path.join(repo, "Cargo.toml"), "rb") as f:
            data = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise Fail(EXIT_USAGE, f"cannot read Cargo.toml: {e}")
    lic = data.get("workspace", {}).get("package", {}).get("license")
    return lic.strip() if isinstance(lic, str) and lic.strip() else None


def license_ids(expression):
    """License IDs named in an SPDX expression (operators and parentheses removed)."""
    words = re.split(r"[\s()/]+", expression or "")
    return [w for w in words if w and w.upper() not in ("AND", "OR", "WITH")]


def project_licenses(repo, candidates, declared):
    """Split the files the `license` entries match into accepted project license files and
    ignored ones. Returns (accepted, ignored): lists of (relpath, reason or None).

    A file is accepted only when its name is an exact license file name (LICENSE, LICENCE
    or COPYING, optionally .md or .txt) or LICENSE-<ID> for an ID of the declared license,
    and refused when such a file is empty or when Cargo.toml declares no license."""
    accepted, ignored = [], []
    ids = [i.lower() for i in license_ids(declared)]
    for rel in candidates:
        base = rel.rsplit("/", 1)[-1]
        if PROJECT_LICENSE_RE.fullmatch(base):
            pass
        else:
            m = PROJECT_LICENSE_ID_RE.fullmatch(base)
            lid = m.group(1).lower() if m else None
            if lid is None or not any(d == lid or d.startswith(lid + "-") for d in ids):
                ignored.append(
                    (
                        rel,
                        "not a license file name (LICENSE, LICENSE.md, LICENSE.txt, COPYING, or "
                        "LICENSE-<ID> for an ID of the license declared in Cargo.toml)",
                    )
                )
                continue
        data = read_regular(os.path.join(repo, rel), rel)
        if data is None or not data.strip():
            raise Fail(
                EXIT_REFUSED,
                f"{rel} is empty: a license file must contain the license text. Remove it to "
                "build a local verification archive with --local-unlicensed.",
            )
        accepted.append(rel)
    if accepted and declared is None:
        raise Fail(
            EXIT_REFUSED,
            f"the source tree has {', '.join(accepted)}, but Cargo.toml [workspace.package] "
            "declares no license (license = \"<SPDX expression>\"); declare the license the "
            "file grants so that the archive and the package metadata agree",
        )
    return accepted, ignored


def source_date_epoch():
    raw = os.environ.get("SOURCE_DATE_EPOCH", "")
    if raw == "":
        return DEFAULT_SOURCE_DATE_EPOCH, "default"
    if not re.fullmatch(r"[0-9]{1,12}", raw) or int(raw) > MAX_SOURCE_DATE_EPOCH:
        raise Fail(EXIT_USAGE, f"SOURCE_DATE_EPOCH must be decimal seconds <= {MAX_SOURCE_DATE_EPOCH}")
    return int(raw), "environment"


TRIPLE_ARCH = {
    "x86_64": ("elf", 0x3E, "macho", 0x01000007),
    "aarch64": ("elf", 0xB7, "macho", 0x0100000C),
    "arm64": ("elf", 0xB7, "macho", 0x0100000C),
    "i686": ("elf", 0x03, "macho", 0x00000007),
    "riscv64gc": ("elf", 0xF3, None, None),
}


def binary_identity(data):
    """(container, machine) of an executable: ('elf', e_machine), ('macho', cputype), ('pe', None)."""
    if data[:4] == b"\x7fELF" and len(data) >= 20:
        little = data[5] == 1
        machine = int.from_bytes(data[18:20], "little" if little else "big")
        return "elf", machine
    if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe") and len(data) >= 8:
        return "macho", int.from_bytes(data[4:8], "little")
    if data[:2] == b"MZ":
        return "pe", None
    return "unknown", None


def elf_interpreter(data):
    """True when an ELF executable has a PT_INTERP program header (it is dynamically linked
    and names a program interpreter such as /lib64/ld-linux-x86-64.so.2)."""
    if len(data) < 52 or data[4] not in (1, 2) or data[5] not in (1, 2):
        raise Fail(EXIT_REFUSED, "malformed ELF header")
    order = "little" if data[5] == 1 else "big"
    if data[4] == 2:
        if len(data) < 64:
            raise Fail(EXIT_REFUSED, "malformed ELF header")
        phoff = int.from_bytes(data[0x20:0x28], order)
        phentsize = int.from_bytes(data[0x36:0x38], order)
        phnum = int.from_bytes(data[0x38:0x3A], order)
    else:
        phoff = int.from_bytes(data[0x1C:0x20], order)
        phentsize = int.from_bytes(data[0x2A:0x2C], order)
        phnum = int.from_bytes(data[0x2C:0x2E], order)
    if phnum and (phentsize < 4 or phoff + phnum * phentsize > len(data)):
        raise Fail(EXIT_REFUSED, "malformed ELF program headers")
    for i in range(phnum):
        off = phoff + i * phentsize
        if int.from_bytes(data[off:off + 4], order) == 3:  # PT_INTERP
            return True
    return False


def check_binary_target(name, data, target):
    container, machine = binary_identity(data)
    arch = target.split("-", 1)[0]
    if "apple-darwin" in target:
        want_container = "macho"
    elif "windows" in target:
        want_container = "pe"
    else:
        want_container = "elf"
    if container != want_container:
        raise Fail(EXIT_REFUSED, f"{name} is a {container} executable, not one for {target}")
    spec = TRIPLE_ARCH.get(arch)
    if spec is None or container == "pe":
        warn(f"{name}: architecture of {target} not checked")
        return f"{container} (architecture not checked)"
    want = spec[1] if container == "elf" else spec[3]
    if want is None or machine != want:
        raise Fail(
            EXIT_REFUSED,
            f"{name} was built for machine type {machine:#x}, not for {target}",
        )
    if container == "elf" and "-musl" in target:
        try:
            dynamic = elf_interpreter(data)
        except Fail as e:
            raise Fail(EXIT_REFUSED, f"{name}: {e.msg}")
        if dynamic:
            raise Fail(
                EXIT_REFUSED,
                f"{name} names a program interpreter (it is dynamically linked), so it is not "
                f"a static {target} build",
            )
        return f"{container} {arch} static"
    return f"{container} {arch}"


# --------------------------------------------------------------------------------------
# Third-party license texts


def supplied_license_files(repo, key):
    """Regular files under packaging/third-party-licenses/KEY/ as [(name, bytes)], sorted."""
    d = os.path.join(repo, *SUPPLIED_LICENSES_DIR.split("/"), key)
    try:
        names = sorted(os.listdir(d))
    except (FileNotFoundError, NotADirectoryError):
        return []
    except OSError as e:
        raise Fail(EXIT_USAGE, f"cannot list {SUPPLIED_LICENSES_DIR}/{key}: {e.strerror}")
    out = []
    for name in names:
        if name.startswith("."):
            continue
        data = read_regular(os.path.join(d, name), f"{SUPPLIED_LICENSES_DIR}/{key}/{name}")
        if data is not None and data.strip():
            out.append((f"{name} (supplied in {SUPPLIED_LICENSES_DIR}/{key}/)", data))
    return out


def third_party(repo, target, roots=("runfoil", "runfoil-acceptance")):
    cmd = [
        "cargo", "metadata", "--format-version", "1", "--locked", "--offline",
        "--filter-platform", target,
    ]
    try:
        out = subprocess.run(cmd, cwd=repo, capture_output=True, timeout=600)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Fail(EXIT_USAGE, f"cannot run cargo metadata: {e}")
    if out.returncode != 0:
        err = out.stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or [""]
        raise Fail(EXIT_USAGE, f"cargo metadata --locked --offline failed: {err[0]}")
    meta = json.loads(out.stdout)
    pkgs = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}

    def closure(start):
        # Normal and build dependencies, transitively. The resolve graph of `cargo metadata`
        # unifies features across the workspace, so this can name a few crates more than a
        # build of one binary compiles (never fewer), and it includes build-time-only crates
        # such as procedural macros and build-script dependencies.
        seen = set()
        stack = [start]
        while stack:
            i = stack.pop()
            if i in seen:
                continue
            seen.add(i)
            for d in nodes[i]["deps"]:
                if any(k.get("kind") in (None, "build") for k in d["dep_kinds"]):
                    stack.append(d["pkg"])
        return seen

    by_root = {}
    for r in roots:
        ids = [i for i in meta["workspace_members"] if pkgs[i]["name"] == r]
        if len(ids) != 1:
            raise Fail(EXIT_USAGE, f"workspace does not contain the package {r}")
        by_root[r] = closure(ids[0])
    seen = set().union(*by_root.values())
    crates = sorted(
        (pkgs[i] for i in seen if pkgs[i].get("source")),
        key=lambda p: (p["name"], p["version"]),
    )
    sources = sorted({p["source"] for p in crates})
    entries = []
    for p in crates:
        d = os.path.dirname(p["manifest_path"])
        files = []
        for name in sorted(os.listdir(d)):
            full = os.path.join(d, name)
            if name.upper().startswith(LICENSE_FILE_PREFIXES) and os.path.isfile(full):
                with open(full, "rb") as f:
                    files.append((name, f.read()))
        if not files:
            files = supplied_license_files(repo, f"{p['name']}-{p['version']}")
        entries.append(
            {
                "name": p["name"],
                "version": p["version"],
                "license": p.get("license") or p.get("license_file") or "UNDECLARED",
                "source": "crates.io" if "crates.io-index" in p["source"] else p["source"],
                "files": files,
                "binaries": [f"bin/{r}" for r in roots if p["id"] in by_root[r]],
            }
        )
    return entries, sources


def html_to_text(fragment):
    """Plain text of an HTML fragment of the toolchain's COPYRIGHT-library.html."""
    s = re.sub(r"(?is)<(script|style)\b.*?</\1>", "", fragment)
    s = re.sub(r"(?i)<br\s*/?>|</(p|li|h[1-6]|div|tr|summary|pre)>", "\n", s)
    s = re.sub(r"<[^>]+>", "", s)
    s = html.unescape(s)
    lines = [line.rstrip() for line in s.splitlines()]
    out = []
    for line in lines:
        if line.strip() or (out and out[-1] != ""):
            out.append(line.strip())
    return "\n".join(out).strip() + "\n"


def parse_std_copyright(text):
    """(in-tree notice text, {"name-version": (license, [(file, bytes)])}) from the
    toolchain's share/doc/rust/COPYRIGHT-library.html."""
    m = re.search(r'(?s)<h2 id="in-tree-files">(.*?)<h2 id="out-of-tree-dependencies">', text)
    in_tree = html_to_text(m.group(1)) if m else ""
    blocks = {}
    for b in re.finditer(r"(?s)<h3>\W*\s*([^<\s]+)</h3>(.*?)(?=<h3>|<h2|\Z)", text):
        key, body = b.group(1), b.group(2)
        lm = re.search(r"(?s)<b>License:</b>\s*(.*?)</p>", body)
        lic = html.unescape(re.sub(r"<[^>]+>", "", lm.group(1))).strip() if lm else "UNDECLARED"
        files = []
        for n in re.finditer(r"(?s)<summary><code>(.*?)</code></summary>\s*<pre>(.*?)</pre>", body):
            data = html.unescape(n.group(2))
            if data.startswith("\n"):
                data = data[1:]
            files.append((html.unescape(n.group(1)).strip(), data.encode("utf-8")))
        blocks[key] = (lic, files)
    return in_tree, blocks


def rust_std(repo, target, rustc):
    """The standard library crates (and, for *-linux-musl, the C runtime) that the toolchain
    links statically into every binary for `target`, with their notices.

    Returns (info, entries): `info` describes the toolchain and holds the in-tree notice and
    the license texts; `entries` has one item per component in the shape of third_party()."""
    try:
        out = subprocess.run(
            ["rustc", "--print", "sysroot"], cwd=repo, capture_output=True, text=True, timeout=120
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Fail(EXIT_USAGE, f"cannot run rustc --print sysroot: {e}")
    if out.returncode != 0:
        raise Fail(EXIT_USAGE, "rustc --print sysroot failed")
    sysroot = out.stdout.strip()
    libdir = os.path.join(sysroot, "lib", "rustlib", target, "lib")
    if not os.path.isdir(libdir):
        raise Fail(
            EXIT_USAGE,
            f"the toolchain has no standard library for {target} (rustup target add {target})",
        )
    docdir = os.path.join(sysroot, "share", "doc", "rust")
    try:
        with open(os.path.join(docdir, "COPYRIGHT-library.html"), "r", encoding="utf-8") as f:
            in_tree, blocks = parse_std_copyright(f.read())
    except OSError:
        in_tree, blocks = "", {}
    texts = []
    for name in STD_LICENSE_TEXTS:
        try:
            with open(os.path.join(docdir, "licenses", name), "rb") as f:
                texts.append((name, f.read()))
        except OSError:
            pass
    release = rustc.get("release", "unrecorded")
    toolchain = rustc.get("version_line", "unrecorded")
    both = ["bin/runfoil", "bin/runfoil-acceptance"]
    entries = []
    for name in sorted(os.listdir(libdir)):
        m = re.fullmatch(r"lib(.+)-[0-9a-f]{16}\.rlib", name)
        if not m or m.group(1) in STD_NOT_LINKED:
            continue
        crate = m.group(1)
        dashed = crate.replace("_", "-")
        with open(os.path.join(libdir, name), "rb") as f:
            data = f.read()
        alts = b"|".join(re.escape(x.encode()) for x in sorted({crate, dashed}))
        vm = re.search(
            rb"/rust/deps/(?:" + alts + rb")-([0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.]+)?)/", data
        )
        dirs = {d.decode() for d in re.findall(rb"/rustc/[0-9a-f]{40}/library/([A-Za-z0-9_-]+)/", data)}
        if vm is None and (crate in dirs or dashed in dirs):
            entries.append(
                {
                    "name": crate,
                    "version": release,
                    "license": "Apache-2.0 OR MIT (Rust standard library, in-tree)",
                    "source": f"Rust toolchain {toolchain}, library/{dashed if dashed in dirs else crate}",
                    "files": [("covered by the Rust standard library notice above", b"")],
                    "binaries": both,
                    "std": True,
                }
            )
            continue
        version = vm.group(1).decode() if vm else None
        lic, files = "not recorded in the toolchain's notice", []
        if version is not None:
            for key in (f"{dashed}-{version}", f"{crate}-{version}"):
                if key in blocks:
                    lic, files = blocks[key]
                    break
        supply_key = f"{dashed}-{version}" if version is not None else dashed
        if not files:
            files = supplied_license_files(repo, supply_key)
        entries.append(
            {
                "supply_key": supply_key,
                "name": dashed,
                "version": version or "unrecorded (the toolchain's rlib names no version)",
                "license": lic,
                "source": f"crates.io, built into the Rust toolchain {toolchain}",
                "files": files,
                "binaries": both,
                "std": True,
            }
        )
    if "-linux-musl" in target:
        for key, what in (("musl", "musl libc (self-contained libc.a)"),
                          ("libunwind", "LLVM libunwind (self-contained libunwind.a)")):
            entries.append(
                {
                    "supply_key": key,
                    "name": what,
                    "version": f"as shipped with {toolchain}",
                    "license": "MIT" if key == "musl" else "Apache-2.0 WITH LLVM-exception",
                    "source": f"Rust toolchain {toolchain}, lib/rustlib/{target}/lib/self-contained",
                    "files": supplied_license_files(repo, key),
                    "binaries": both,
                    "std": True,
                }
            )
    info = {
        "toolchain": toolchain,
        "in_tree": in_tree,
        "license_texts": texts,
        "notice_found": bool(blocks) and bool(in_tree),
    }
    return info, entries


def per_binary(entries):
    """Number of third-party crates per shipped binary, in a stable order."""
    counts = {}
    for e in entries:
        for b in e["binaries"]:
            counts[b] = counts.get(b, 0) + 1
    return dict(sorted(counts.items()))


def render_third_party(entries, version, target, std_info=None, std_entries=()):
    rule = b"=" * 78 + b"\n"
    sub = b"-" * 78 + b"\n"
    out = io.BytesIO()
    std_entries = list(std_entries)
    missing = [e for e in entries if not e["files"]]
    std_missing = [e for e in std_entries if not e["files"]]
    counts = ", ".join(f"{n} in {b}" for b, n in per_binary(entries).items())
    head = (
        f"Third-party license notices for runfoil {version} ({target})\n\n"
        f"bin/runfoil and bin/runfoil-acceptance are built from the {len(entries)} "
        f"third-party crates in part 1\n({counts}): the normal and build dependencies of each "
        f"binary for {target},\nfrom Cargo.lock. Build-time-only crates (procedural macros, "
        "build-script dependencies)\nare included, so the list can name more crates than a "
        "binary links. Each section\nnames the binaries it applies to and reproduces the "
        "license files that the crate\nships in its published package, unchanged.\n"
    )
    if std_info is not None:
        head += (
            f"\nPart 2 covers the Rust standard library of the toolchain that built the binaries\n"
            f"({std_info['toolchain']}): {len(std_entries)} component(s) that the toolchain links "
            "statically into\nevery binary for this target (std, core, alloc, their runtime "
            "crates and the crates\nthe standard library vendors"
            + (", and the musl C runtime" if "-linux-musl" in target else "")
            + "). It reproduces the toolchain's own notice\n(share/doc/rust/COPYRIGHT-library.html) "
            "for them.\n"
        )
    marker = f" (supplied in {SUPPLIED_LICENSES_DIR}/"
    supplied = [e for e in entries + std_entries if any(marker in n for n, _ in e["files"])]
    if supplied:
        head += (
            f"\n{len(supplied)} component(s) ship no license text of their own (no license file in "
            "the\npublished package, no notice in the toolchain). The texts shown for them were "
            f"taken\nfrom their upstream sources and are marked \"supplied in {SUPPLIED_LICENSES_DIR}/\";"
            "\nthe README in that directory of the Runfoil source records where each came from:\n"
        )
        for e in supplied:
            head += f"  - {e['name']} {e['version']}, in {', '.join(e['binaries'])}\n"
    if missing or std_missing:
        head += (
            f"\n{len(missing) + len(std_missing)} component(s) have no license text here (no "
            "license file in the\npublished package, no notice in the toolchain); only the "
            "declared license expression\nis shown for them:\n"
        )
        for e in missing + std_missing:
            head += f"  - {e['name']} {e['version']} ({e['license']}), in {', '.join(e['binaries'])}\n"
    out.write(head.encode("utf-8"))

    def section(e):
        out.write(b"\n" + rule)
        out.write(
            f"{e['name']} {e['version']}\nlicense: {e['license']}\nsource: {e['source']}\n"
            f"used by: {', '.join(e['binaries'])}\n".encode("utf-8")
        )
        if not e["files"]:
            out.write(sub + b"(no license text available)\n")
        for name, data in e["files"]:
            if not data:
                out.write(sub + f"{name}\n".encode("utf-8"))
                continue
            out.write(sub + f"{name}:\n\n".encode("utf-8"))
            out.write(data)
            if not data.endswith(b"\n"):
                out.write(b"\n")

    out.write(b"\n" + rule + b"Part 1: third-party crates from crates.io\n")
    for e in entries:
        section(e)
    if std_info is not None:
        out.write(b"\n" + rule + b"Part 2: the Rust standard library (statically linked)\n" + rule)
        out.write(
            f"Toolchain: {std_info['toolchain']}\n\n".encode("utf-8")
            + (std_info["in_tree"] or "(the toolchain ships no COPYRIGHT-library.html)\n").encode("utf-8")
        )
        for name, data in std_info["license_texts"]:
            out.write(sub + f"{name} (share/doc/rust/licenses of the toolchain):\n\n".encode("utf-8"))
            out.write(data)
            if not data.endswith(b"\n"):
                out.write(b"\n")
        for e in std_entries:
            section(e)
    return out.getvalue(), missing + std_missing


# --------------------------------------------------------------------------------------
# build


def render_template(text, values):
    for k, v in values.items():
        text = text.replace(f"@{k}@", v)
    left = sorted(set(re.findall(r"@[A-Z][A-Z0-9_]*@", text)))
    if left:
        raise Fail(EXIT_USAGE, f"release notes template has unknown placeholders: {', '.join(left)}")
    return text


def license_counts(entries):
    counts = {}
    for e in entries:
        counts[e["license"]] = counts.get(e["license"], 0) + 1
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))


def host_can_run(target, host):
    if target != host:
        return False
    machine = platform.machine().lower()
    arch = target.split("-", 1)[0]
    aliases = {"arm64": "aarch64", "amd64": "x86_64"}
    return aliases.get(machine, machine) == aliases.get(arch, arch)


def crosscheck_version(binary_path, version, notes):
    try:
        out = subprocess.run(
            [binary_path, "version", "--format", "json"],
            capture_output=True,
            timeout=60,
            env={"PATH": SAFE_PATH, "LC_ALL": "C"},
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Fail(EXIT_REFUSED, f"bin/runfoil version --format json failed: {e}")
    if out.returncode != 0:
        raise Fail(EXIT_REFUSED, f"bin/runfoil version --format json exited {out.returncode}")
    try:
        doc = json.loads(out.stdout)
    except ValueError:
        raise Fail(EXIT_REFUSED, "bin/runfoil version --format json printed invalid JSON")
    problems = []
    got = doc.get("tool", {}).get("version")
    if got != version:
        problems.append(f"binary reports version {got!r}, Cargo.toml says {version!r}")
    for name in sorted(doc.get("formats", {})):
        if f"`{name}`" not in notes:
            problems.append(f"format {name} is not in the release notes")
    for key in ("export_schema", "normalization_profile", "redaction_profile", "fingerprint_algorithm"):
        v = doc.get(key)
        if v and f"`{v}`" not in notes:
            problems.append(f"{key} {v} is not in the release notes")
    rs = doc.get("ruleset_version")
    if rs is not None and f"| Rule set | version {rs} |" not in notes:
        problems.append(f"ruleset_version {rs} is not in the release notes")
    if problems:
        raise Fail(EXIT_REFUSED, "release notes do not match the binary: " + "; ".join(problems))
    return doc


def build_tar_gz(root, files, sde):
    """files: {relpath: (bytes, mode)}. Returns gzip bytes and the member list."""
    dirs = set()
    for rel in files:
        parts = rel.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            dirs.add("/".join(parts[:i]))
    names = sorted(set(files) | dirs)
    raw = io.BytesIO()
    members = [{"path": "", "type": "dir", "mode": "0755"}]
    with gzip.GzipFile(filename="", mode="wb", compresslevel=9, fileobj=raw, mtime=0) as gz:
        # ustar: no pax extended headers; names up to 255 bytes are split into the
        # prefix and name fields, longer ones are refused below.
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:

            def add(name, data, mode, is_dir):
                ti = tarfile.TarInfo(name)
                ti.mtime = sde
                ti.uid = ti.gid = 0
                ti.uname = ti.gname = ""
                ti.mode = mode
                try:
                    if is_dir:
                        ti.type = tarfile.DIRTYPE
                        ti.size = 0
                        tar.addfile(ti)
                    else:
                        ti.type = tarfile.REGTYPE
                        ti.size = len(data)
                        tar.addfile(ti, io.BytesIO(data))
                except ValueError as e:
                    raise Fail(EXIT_REFUSED, f"{name}: cannot be stored in a ustar archive: {e}")

            add(root, None, 0o755, True)
            for rel in names:
                if rel in dirs:
                    add(f"{root}/{rel}", None, 0o755, True)
                    members.append({"path": rel, "type": "dir", "mode": "0755"})
                else:
                    data, mode = files[rel]
                    add(f"{root}/{rel}", data, mode, False)
                    members.append(
                        {
                            "path": rel,
                            "type": "file",
                            "mode": f"{mode:04o}",
                            "bytes": len(data),
                            "sha256": sha256(data),
                        }
                    )
    return raw.getvalue(), members


def write_new(path, data):
    tmp = f"{path}.tmp-{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if os.path.exists(path):
            raise Fail(EXIT_USAGE, f"refusing to overwrite {path}")
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def git_blob_id(data, algorithm):
    return hashlib.new(algorithm, b"blob %d\0" % len(data) + data).hexdigest()


def verify_source_tree(repo, tree, packed):
    """Refuse unless the working tree is exactly the git tree `tree`.

    The receipt names `tree` as the tested source, while the packer reads the files (and
    cargo built the binaries) from the working tree. So: every packed repository file must
    be a blob of `tree` with the same bytes, no tracked file may differ from `tree`
    (`git diff TREE`), and no untracked, non-ignored file may exist. `packed` maps a
    repository-relative path to the bytes about to be packed."""
    env = dict(os.environ)
    env.update({"LC_ALL": "C", "GIT_OPTIONAL_LOCKS": "0", "GIT_PAGER": "cat"})

    def git(*args):
        try:
            p = subprocess.run(
                ["git", "-C", repo, *args], capture_output=True, timeout=600, env=env,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.TimeoutExpired) as e:
            raise Fail(EXIT_USAGE, f"--source-id needs git to check the working tree: {e}")
        return p

    top = git("rev-parse", "--show-toplevel")
    if top.returncode != 0:
        raise Fail(
            EXIT_USAGE,
            "--source-id names a git tree, but the source tree is not a git work tree; omit "
            "--source-id (the receipt then records the source as unrecorded)",
        )
    if os.path.realpath(os.fsdecode(top.stdout.strip())) != os.path.realpath(repo):
        raise Fail(EXIT_USAGE, "--source-id: the source tree is not the top of its git work tree")
    kind = git("cat-file", "-t", tree)
    if kind.returncode != 0 or kind.stdout.strip() != b"tree":
        raise Fail(EXIT_USAGE, f"--source-id {tree} is not a tree object of this repository")
    listing = git("ls-tree", "-r", "-z", "--full-tree", tree)
    if listing.returncode != 0:
        raise Fail(EXIT_USAGE, f"git ls-tree {tree} failed")
    blobs = {}
    for rec in listing.stdout.split(b"\0"):
        if not rec:
            continue
        meta, _, path = rec.partition(b"\t")
        parts = meta.split()
        if len(parts) == 3:
            blobs[os.fsdecode(path)] = tuple(x.decode("ascii", "replace") for x in parts)
    algorithm = "sha256" if len(tree) == 64 else "sha1"
    problems = {}
    for rel in sorted(packed):
        b = blobs.get(rel)
        if b is None:
            problems.setdefault(rel, "packed, but not in the tree")
        elif b[1] != "blob" or b[0] not in ("100644", "100755"):
            problems.setdefault(rel, "packed, but not a regular file in the tree")
        elif git_blob_id(packed[rel], algorithm) != b[2]:
            problems.setdefault(rel, "packed bytes differ from the tree")
    diff = git(
        "diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--ignore-submodules=none",
        "--name-only", "-z", tree, "--",
    )
    if diff.returncode != 0:
        raise Fail(EXIT_USAGE, f"git diff {tree} failed: cannot compare the working tree")
    for path in diff.stdout.split(b"\0"):
        if path:
            problems.setdefault(os.fsdecode(path), "working tree differs from the tree")
    others = git("ls-files", "--others", "--exclude-standard", "-z")
    if others.returncode != 0:
        raise Fail(EXIT_USAGE, "git ls-files --others failed: cannot list untracked files")
    for path in others.stdout.split(b"\0"):
        if path:
            problems.setdefault(os.fsdecode(path), "untracked file (not in the tree)")
    if problems:
        shown = [f"{ascii(p)[1:-1]}: {why}" for p, why in sorted(problems.items())[:20]]
        more = len(problems) - len(shown)
        raise Fail(
            EXIT_REFUSED,
            f"the working tree is not the tree {tree} that --source-id names, so the archive "
            "would not contain the recorded source:\n  " + "\n  ".join(shown)
            + (f"\n  ... and {more} more" if more > 0 else "")
            + "\nCommit (or stash) the changes and pass the new tree (git rev-parse 'HEAD^{tree}'), "
            "or omit --source-id to record the source as unrecorded.",
        )
    return (
        "the working tree equals the tree: no tracked file differs (git diff), no untracked "
        "file exists, and every packed repository file is a blob of the tree"
    )


def cmd_build(a):
    repo = os.path.abspath(a.repo)
    target_dir = os.path.abspath(a.target_dir)
    out_dir = os.path.abspath(a.out)
    entries = parse_allowlist(os.path.join(repo, "packaging", "archive-allowlist.txt"))
    sde, sde_origin = source_date_epoch()
    version, msrv = read_workspace(repo)
    rustc = parse_rustc_vv(run_rustc_vv(repo))
    host = rustc.get("host", "")
    target = a.target or host
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", target or ""):
        raise Fail(EXIT_USAGE, f"invalid target triple {target!r}")
    if a.source_id in (None, "", "unrecorded"):
        source_id = "unrecorded"
    elif re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", a.source_id):
        source_id = f"git-tree:{a.source_id}"
    else:
        raise Fail(EXIT_USAGE, "--source-id must be a git tree hash (40 or 64 lowercase hex digits)")

    # Permission to redistribute: only an exact, non-empty license file, with the license
    # declared in Cargo.toml, grants it. A LICENSE-TODO.md or an empty LICENSE does not.
    candidates = []
    for e in entries:
        if e["kind"] == "license":
            candidates.extend(m for m in repo_glob(repo, e["path"]) if m not in candidates)
    declared = declared_license(repo)
    licenses, ignored_licenses = project_licenses(repo, candidates, declared)
    for rel, why in ignored_licenses:
        warn(f"{rel} is ignored and not packed: {why}; it grants no permission to redistribute")
    unlicensed = not licenses
    if unlicensed and not a.local_unlicensed:
        sys.stderr.write(
            "BLOCKED: no license: the source tree has no accepted LICENSE file, so there is no "
            "permission to redistribute Runfoil.\nChoosing a license is a maintainer "
            "decision. To build an archive for local verification only, pass "
            "--local-unlicensed.\n"
        )
        return EXIT_BLOCKED
    if not unlicensed and a.local_unlicensed:
        raise Fail(
            EXIT_USAGE,
            f"--local-unlicensed given, but the source tree has {', '.join(licenses)}; drop the flag",
        )
    suffix = UNLICENSED_SUFFIX if unlicensed else ""
    root = f"runfoil-{version}-{target}{suffix}"
    archive_name = f"{root}.tar.gz"
    checksum_name = f"{archive_name}.sha256"
    receipt_name = "receipt.json"
    for name in (archive_name, checksum_name, receipt_name):
        if os.path.lexists(os.path.join(out_dir, name)):
            raise Fail(EXIT_USAGE, f"{os.path.join(a.out, name)} already exists; refusing to overwrite it")

    files = {}  # relpath -> (bytes, mode)
    origin = {}  # relpath -> where it came from (no absolute paths)
    missing_optional = []
    binaries = {}
    template = None
    thirdparty_path = None

    from_repo = {}  # repository-relative source path -> bytes packed from it

    def put(rel, data, how):
        if rel in files:
            raise Fail(EXIT_USAGE, f"{rel} would be packed twice")
        files[rel] = (data, mode_for(rel))
        origin[rel] = how
        if how.startswith("repo:"):
            from_repo[how[len("repo:"):]] = data

    for e in entries:
        k, rel, src = e["kind"], e["path"], e["source"]
        if k == "binary":
            cands = []
            if a.target:
                cands.append(os.path.join(target_dir, target, src))
            # TARGET-DIR/release holds a build for the host only: for another --target it
            # would be the wrong binary under the target's name.
            if not a.target or target == host:
                cands.append(os.path.join(target_dir, src))
            data = None
            for c in cands:
                data = read_regular(c, f"binary {rel}")
                if data is not None:
                    used = os.path.relpath(c, target_dir).replace(os.sep, "/")
                    break
            if data is None:
                if a.target and target != host:
                    where = (
                        f"TARGET-DIR/{target}/{src} (--target {target} is not the host "
                        f"{host}, so TARGET-DIR/{src} is not used)"
                    )
                else:
                    where = f"TARGET-DIR/{src}" + (f" or TARGET-DIR/{target}/{src}" if a.target else "")
                raise Fail(
                    EXIT_USAGE,
                    f"{rel}: no built binary at {where} (build it first: "
                    f"scripts/build-release.sh{' --target ' + target if a.target else ''})",
                )
            kind = check_binary_target(rel, data, target)
            put(rel, data, f"target-dir:{used}")
            binaries[rel] = {"sha256": sha256(data), "bytes": len(data), "source": f"target-dir:{used}", "format": kind}
        elif k in ("required", "optional"):
            data = read_regular(os.path.join(repo, rel), rel)
            if data is None:
                if k == "required":
                    raise Fail(EXIT_REFUSED, f"required file {rel} is missing")
                missing_optional.append(rel)
                continue
            put(rel, data, f"repo:{rel}")
        elif k in ("glob", "license"):
            if k == "license":
                matches = [m for m in licenses if segment_match(rel, m)]
            else:
                matches = repo_glob(repo, rel)
            if not matches and k == "glob":
                raise Fail(EXIT_REFUSED, f"{e['where']}: {rel} matches no file")
            for m in matches:
                put(m, read_regular(os.path.join(repo, m), m), f"repo:{m}")
        elif k == "notice":
            if unlicensed:
                data = read_regular(os.path.join(repo, src), src)
                if data is None:
                    raise Fail(EXIT_USAGE, f"notice source {src} is missing")
                put(rel, data, f"repo:{src}")
        elif k == "generated":
            data = read_regular(os.path.join(repo, src), src)
            if data is None:
                raise Fail(EXIT_USAGE, f"template {src} is missing")
            template = (rel, src, data.decode("utf-8"))
        elif k == "thirdparty":
            thirdparty_path = rel

    for rel in missing_optional:
        msg = f"optional file {rel} is missing and is not packed"
        if a.strict:
            raise Fail(EXIT_REFUSED, msg + " (--strict)")
        warn(msg)
    for rel in unmatched_in_dirs(repo, entries, files):
        warn(f"{rel} is in a packed directory but no allowlist entry packs it")

    # Third-party license texts: the crates.io closure and the Rust standard library.
    tp_entries, tp_sources = third_party(repo, target)
    for s in tp_sources:
        if s != "registry+https://github.com/rust-lang/crates.io-index":
            raise Fail(EXIT_REFUSED, f"dependency source is not crates.io: {s}")
    std_info, std_entries = rust_std(repo, target, rustc)
    tp_missing = []
    if thirdparty_path:
        data, tp_missing = render_third_party(tp_entries, version, target, std_info, std_entries)
        put(thirdparty_path, data, "generated:cargo-metadata+toolchain")
        for m in tp_missing:
            warn(
                f"third-party component {m['name']} {m['version']} has no license text "
                f"(in {', '.join(m['binaries'])}); supply it in "
                f"{SUPPLIED_LICENSES_DIR}/{m.get('supply_key') or m['name'] + '-' + m['version']}/"
            )
        if tp_missing and not unlicensed:
            raise Fail(
                EXIT_REFUSED,
                f"{len(tp_missing)} third-party component(s) have no license text, so a "
                "redistributable archive would ship without their notices: "
                + ", ".join(f"{m['name']} {m['version']}" for m in tp_missing)
                + f". Add each text under {SUPPLIED_LICENSES_DIR}/: "
                + ", ".join(sorted({(m.get('supply_key') or f"{m['name']}-{m['version']}") + "/" for m in tp_missing}))
                + ".",
            )

    # The receipt names the tested source: the packed bytes must be that source.
    source_check = "not checked: no --source-id"
    if source_id != "unrecorded":
        source_check = verify_source_tree(repo, a.source_id, from_repo)

    # Release notes.
    try:
        with open(os.path.join(repo, "Cargo.lock"), "rb") as f:
            cargo_lock = f.read()
    except OSError as e:
        raise Fail(EXIT_USAGE, f"cannot read Cargo.lock: {e.strerror}")
    if unlicensed:
        license_status = (
            "**Local verification archive: not redistributable.** The source tree contains no "
            "license, and choosing one is a maintainer decision that has not been made. No "
            "permission to redistribute this archive or anything in it has been granted (see "
            "`NOTICE.txt`). This is a release blocker: `scripts/package.sh` builds a "
            "redistributable archive only after a non-empty LICENSE file is added and the "
            "license is declared in Cargo.toml."
        )
    else:
        license_status = (
            "Runfoil is distributed under the terms in "
            + ", ".join(f"`{x}`" for x in licenses)
            + ". Third-party crates keep their own licenses (`THIRD_PARTY_LICENSES.txt`)."
        )
    counts = ", ".join(f"{lic} ({n})" for lic, n in license_counts(tp_entries))
    tp_per_binary = per_binary(tp_entries)
    tp_summary = (
        f"The binaries are built from {len(tp_entries)} third-party crates from crates.io "
        f"(normal and build dependencies of `runfoil` and `runfoil-acceptance` for `{target}`; "
        + ", ".join(f"{n} for `{b}`" for b, n in tp_per_binary.items())
        + "; build-time-only crates such as procedural macros are counted, so a binary can "
        f"link fewer). Declared licenses: {counts}. Both binaries also statically link the "
        f"Rust standard library of {std_info['toolchain']} ({len(std_entries)} components, "
        "including the crates it vendors); its notices are part 2 of `THIRD_PARTY_LICENSES.txt`."
    )
    if tp_missing:
        tp_summary += (
            f" {len(tp_missing)} components have no license text in the archive ("
            + ", ".join(
                f"`{m['name']} {m['version']}` in {', '.join(f'`{b}`' for b in m['binaries'])}"
                for m in tp_missing
            )
            + "); their license notices must be obtained from upstream before the archive is "
            "redistributed."
        )
    date = datetime.datetime.fromtimestamp(sde, datetime.timezone.utc).strftime("%Y-%m-%d")
    values = {
        "VERSION": version,
        "TARGET": target,
        "ARCHIVE_NAME": archive_name,
        "RELEASE_DATE": date,
        "SOURCE_DATE_EPOCH": str(sde),
        "SOURCE_ID": source_id,
        "RUSTC_VERSION": rustc.get("version_line", "unrecorded"),
        "RUSTC_HOST": host or "unrecorded",
        "LLVM_VERSION": rustc.get("LLVM version", "unrecorded"),
        "MSRV": str(msrv),
        "CARGO_LOCK_SHA256": sha256(cargo_lock),
        "LICENSE_STATUS": license_status,
        "THIRD_PARTY_SUMMARY": tp_summary,
    }
    if template is None:
        raise Fail(EXIT_USAGE, "allowlist has no generated release notes entry")
    notes = render_template(template[2], values)
    put(template[0], notes.encode("utf-8"), f"generated:{template[1]}")

    # Stage the exact bytes, scan them, and cross-check the binary when it runs here.
    stage = tempfile.mkdtemp(prefix="runfoil-package-")
    crosscheck = "skipped: binary does not run on this host"
    try:
        stage_root = os.path.join(stage, root)
        for rel, (data, mode) in files.items():
            p = os.path.join(stage_root, *rel.split("/"))
            os.makedirs(os.path.dirname(p), mode=0o755, exist_ok=True)
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            os.chmod(p, mode)
        scan_cmd = [
            sys.executable, "-I", os.path.join(repo, "scripts", "secret-scan.py"),
            "--root", stage_root,
            "--allowlist", os.path.join(repo, "packaging", "secret-scan-allowlist.txt"),
            "--forbid", repo, "--forbid", target_dir, "--forbid-env", "HOME",
            stage_root,
        ]
        scan = subprocess.run(scan_cmd, capture_output=True, text=True, timeout=600)
        if scan.returncode != 0:
            sys.stderr.write(scan.stdout)
            sys.stderr.write(scan.stderr)
            hint = ""
            if any(line.startswith("bin/") for line in scan.stdout.splitlines()):
                hint = (
                    " The binaries embed host paths: build them with scripts/build-release.sh,"
                    " which remaps the cargo home, source and toolchain directories."
                )
            raise Fail(EXIT_REFUSED, f"content scan of the staged archive failed.{hint}")
        if host_can_run(target, host):
            crosscheck_version(os.path.join(stage_root, "bin", "runfoil"), version, notes)
            crosscheck = "passed: runfoil version --format json matches the release notes"
        else:
            warn("bin/runfoil does not run on this host; release notes not cross-checked")
    finally:
        for dirpath, dirnames, filenames in os.walk(stage, topdown=False):
            for n in filenames:
                os.unlink(os.path.join(dirpath, n))
            for n in dirnames:
                os.rmdir(os.path.join(dirpath, n))
        os.rmdir(stage)

    archive, members = build_tar_gz(root, files, sde)
    digest = sha256(archive)

    def file_sha(rel):
        try:
            with open(os.path.join(repo, rel), "rb") as f:
                return sha256(f.read())
        except OSError:
            return None

    receipt = {
        "format": "runfoil-package-receipt",
        "format_version": 1,
        "archive": {
            "name": archive_name,
            "sha256": digest,
            "bytes": len(archive),
            "root": f"{root}/",
            "checksum_file": checksum_name,
        },
        "version": version,
        "target": target,
        "redistribution": {
            "permitted": not unlicensed,
            "license_files": licenses,
            "declared_license": declared,
            "ignored_license_like_files": [rel for rel, _ in ignored_licenses],
            "status": "licensed" if not unlicensed else "BLOCKED: no license; local verification only",
        },
        "source": {
            "identity": source_id,
            "identity_check": source_check,
            "cargo_lock_sha256": sha256(cargo_lock),
            "cargo_toml_sha256": file_sha("Cargo.toml"),
            "rust_toolchain_toml_sha256": file_sha("rust-toolchain.toml"),
        },
        "toolchain": {
            "rustc_vV": rustc["text"],
            "msrv": str(msrv),
        },
        "source_date_epoch": sde,
        "source_date_epoch_origin": sde_origin,
        "binaries": binaries,
        "release_notes_crosscheck": crosscheck,
        "missing_optional": missing_optional,
        "third_party": {
            "crates": len(tp_entries),
            "crates_per_binary": tp_per_binary,
            "rust_std": {
                "toolchain": std_info["toolchain"],
                "components": [f"{e['name']} {e['version']}" for e in std_entries],
                "notice": "share/doc/rust/COPYRIGHT-library.html of the toolchain"
                if std_info["notice_found"] else "not found in the toolchain",
            },
            "without_license_file": [f"{m['name']} {m['version']}" for m in tp_missing],
            "without_license_file_per_binary": {
                b: [f"{m['name']} {m['version']}" for m in tp_missing if b in m["binaries"]]
                for b in tp_per_binary
            },
        },
        "reproducibility": {
            "tar_format": "ustar (no pax extended headers)",
            "member_order": "sorted by path",
            "owner": "uid 0, gid 0, empty user and group names",
            "mtime": "SOURCE_DATE_EPOCH for every member",
            "gzip": "level 9, mtime 0, no file name",
            "python": platform.python_version(),
            "zlib": zlib.ZLIB_RUNTIME_VERSION,
        },
        "packaging_inputs": {
            p: file_sha(p)
            for p in (
                "scripts/package.sh",
                "packaging/runfoil_archive.py",
                "packaging/archive-allowlist.txt",
                "packaging/RELEASE_NOTES.md.in",
                "packaging/NOTICE-UNLICENSED.txt",
                "scripts/secret-scan.py",
                "packaging/secret-scan-allowlist.txt",
            )
        },
        "members": [
            dict(m, origin=origin.get(m["path"], "directory")) for m in members
        ],
    }
    os.makedirs(out_dir, exist_ok=True)
    write_new(os.path.join(out_dir, archive_name), archive)
    write_new(os.path.join(out_dir, checksum_name), f"{digest}  {archive_name}\n".encode("ascii"))
    write_new(
        os.path.join(out_dir, receipt_name),
        (json.dumps(receipt, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
    )
    print(f"archive:  {archive_name}")
    print(f"sha256:   {digest}")
    print(f"bytes:    {len(archive)}")
    print(f"members:  {sum(1 for m in members if m['type'] == 'file')} files, "
          f"{sum(1 for m in members if m['type'] == 'dir')} directories")
    print(f"checksum: {checksum_name}")
    print(f"receipt:  {receipt_name}")
    print(f"source:   {source_id}")
    print(f"SOURCE_DATE_EPOCH: {sde} ({sde_origin})")
    if unlicensed:
        print("status:   LOCAL VERIFICATION ONLY - no license, not redistributable (release blocker)")
    return 0


# --------------------------------------------------------------------------------------
# inspect


def cmd_inspect(a):
    entries = parse_allowlist(a.allowlist)
    receipt = load_receipt(a.receipt)
    try:
        with open(a.archive, "rb") as f:
            blob = f.read()
    except OSError as e:
        raise Fail(EXIT_USAGE, f"cannot read archive: {e.strerror}")
    problems = []
    name = os.path.basename(a.archive)
    ra = receipt.get("archive")
    if not isinstance(ra, dict):
        problems.append("receipt: archive is not an object")
        ra = {}
    if receipt.get("format") != "runfoil-package-receipt" or receipt.get("format_version") != 1:
        problems.append("receipt: unknown format or version")
    if ra.get("name") != name:
        problems.append(f"receipt names {ra.get('name')!r}, archive is {name!r}")
    if ra.get("sha256") != sha256(blob):
        problems.append("receipt sha256 does not match the archive bytes")
    if ra.get("bytes") != len(blob):
        problems.append("receipt byte count does not match the archive")
    if len(blob) < 10 or blob[:2] != b"\x1f\x8b":
        problems.append("not a gzip file (or shorter than a gzip header)")
    elif blob[3] & 0x08:
        problems.append("gzip header carries a file name")
    elif blob[4:8] != b"\0\0\0\0":
        problems.append("gzip header carries a modification time")
    unlicensed = name.endswith(f"{UNLICENSED_SUFFIX}.tar.gz")
    expected_root = name[: -len(".tar.gz")] if name.endswith(".tar.gz") else None
    if ra.get("root") != f"{expected_root}/":
        problems.append(f"receipt root {ra.get('root')!r} does not match the archive name")
    sde = receipt.get("source_date_epoch")
    if sde is not None and (not isinstance(sde, int) or isinstance(sde, bool)):
        problems.append("receipt: source_date_epoch is not an integer")
        sde = None

    try:
        tar = tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz")
        members = tar.getmembers()
    except (tarfile.TarError, OSError, EOFError) as e:
        problems.append(f"archive cannot be read: {e}")
        members = []
        tar = None

    seen = set()
    listing = []
    actual = {}
    for m in members:
        n = m.name
        rel = None
        bad = []
        if n.startswith("/") or (len(n) > 1 and n[1] == ":"):
            bad.append("absolute path")
        segs = n.rstrip("/").split("/")
        if any(s in ("", ".", "..") for s in segs) or "\\" in n or "\0" in n:
            bad.append("unsafe path segment")
        if segs[0] != expected_root:
            bad.append("outside the archive root directory")
        elif len(segs) > 1:
            rel = "/".join(segs[1:])
        if n in seen:
            bad.append("duplicate member")
        seen.add(n)
        if m.issym() or m.islnk():
            bad.append("link")
        elif not (m.isfile() or m.isdir()):
            bad.append("special file")
        if m.mode & (stat.S_ISUID | stat.S_ISGID):
            bad.append("setuid/setgid bit")
        if m.mode & stat.S_ISVTX:
            bad.append("sticky bit")
        if m.mode & 0o002:
            bad.append("world-writable")
        if m.mode & 0o020:
            bad.append("group-writable")
        if m.uid != 0 or m.gid != 0 or m.uname or m.gname:
            bad.append("owner not normalized")
        if sde is not None and m.mtime != sde:
            bad.append("mtime is not SOURCE_DATE_EPOCH")
        if m.pax_headers:
            bad.append("unexpected pax header")
        digest = ""
        if rel is not None and not bad:
            if m.isdir():
                want = 0o755
                if not permitted_dir(entries, rel):
                    bad.append("directory not in the allowlist")
            else:
                want = mode_for(rel)
                if not permitted_file(entries, rel, unlicensed):
                    bad.append("not in the allowlist")
            if (m.mode & 0o7777) != want:
                bad.append(f"mode {m.mode & 0o7777:04o}, expected {want:04o}")
            if m.isfile():
                data = tar.extractfile(m).read()
                digest = sha256(data)
                actual[rel] = {"type": "file", "mode": f"{m.mode & 0o7777:04o}", "bytes": len(data), "sha256": digest}
            else:
                actual[rel] = {"type": "dir", "mode": f"{m.mode & 0o7777:04o}"}
        elif rel is None and not bad and m.isdir():
            if (m.mode & 0o7777) != 0o755:
                bad.append("root directory mode is not 0755")
        kind = "d" if m.isdir() else "-" if m.isfile() else "l" if m.issym() else "h" if m.islnk() else "?"
        listing.append(
            f"{kind}{stat.filemode(m.mode)[1:]} {m.uid}/{m.gid} {m.size:>9} "
            f"{digest[:16] or '-':<16} {n}" + (f"   <-- {', '.join(bad)}" if bad else "")
        )
        for b in bad:
            problems.append(f"{n}: {b}")
    print(f"members of {name} ({len(members)}):")
    for line in listing:
        print(f"  {line}")

    # Required content.
    if members:
        for e in entries:
            k = e["kind"]
            if k in ("binary", "required", "generated", "thirdparty") and e["path"] not in actual:
                problems.append(f"missing {k} member {e['path']}")
            if k == "notice":
                if unlicensed and e["path"] not in actual:
                    problems.append(f"missing {e['path']} in a -local-unlicensed archive")
                if not unlicensed and e["path"] in actual:
                    problems.append(f"{e['path']} in an archive that claims a license")
            if k == "license":
                for r in actual:
                    if segment_match(e["path"], r) and not PROJECT_LICENSE_RE.fullmatch(r) \
                            and not PROJECT_LICENSE_ID_RE.fullmatch(r):
                        problems.append(f"{r} is packed as a license file but its name is not one")
        license_entries = [e for e in entries if e["kind"] == "license"]
        found = [r for r in actual for e in license_entries if segment_match(e["path"], r)]
        if not unlicensed and not found:
            problems.append("no LICENSE file in an archive without the -local-unlicensed suffix")
        if unlicensed and found:
            problems.append(f"license file(s) {', '.join(found)} in a -local-unlicensed archive")
        # Receipt member list.
        listed = {}
        rmembers = receipt.get("members")
        if not isinstance(rmembers, list):
            problems.append("receipt: members is not a list")
            rmembers = []
        for m in rmembers:
            p = m.get("path") if isinstance(m, dict) else None
            if not isinstance(p, str):
                if not (isinstance(m, dict) and p in (None, "")):
                    problems.append("receipt: a member entry has no valid path")
                continue
            if p:
                listed[p] = {k: m.get(k) for k in ("type", "mode", "bytes", "sha256") if k in m}
        for p in sorted(set(listed) | set(actual)):
            if p not in actual:
                problems.append(f"receipt lists {p}, the archive does not contain it")
            elif p not in listed:
                problems.append(f"{p} is not listed in the receipt")
            elif listed[p] != actual[p]:
                problems.append(f"{p} differs from the receipt")
    if problems:
        for p in problems:
            print(f"FAIL: {p}")
        return EXIT_REFUSED
    files = sum(1 for v in actual.values() if v["type"] == "file")
    print(f"ok: {files} files, {len(actual) - files + 1} directories; allowlist, safety and receipt checks passed")
    return 0


# --------------------------------------------------------------------------------------
# verify-tree


def load_receipt(path):
    """The receipt as a dict; a missing, unreadable or non-object receipt is refused."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            receipt = json.load(f)
    except (OSError, ValueError, RecursionError) as e:
        raise Fail(EXIT_REFUSED, f"cannot read receipt: {e}")
    if not isinstance(receipt, dict):
        raise Fail(EXIT_REFUSED, "receipt is not a JSON object")
    return receipt


def cmd_verify_tree(a):
    receipt = load_receipt(a.receipt)
    base = os.path.abspath(a.dir)
    ra = receipt.get("archive")
    root = ra.get("root") if isinstance(ra, dict) else None
    if not isinstance(root, str) or not re.fullmatch(r"[A-Za-z0-9_.+-]+/?", root) \
            or root.rstrip("/") in (".", ".."):
        raise Fail(EXIT_REFUSED, "receipt: archive.root is missing or not one directory name")
    root = root.rstrip("/")
    members = receipt.get("members")
    if not isinstance(members, list):
        raise Fail(EXIT_REFUSED, "receipt: members is not a list")
    expected = {"": {"type": "dir", "mode": "0755"}}
    for m in members:
        if not isinstance(m, dict) or not isinstance(m.get("path", ""), str):
            raise Fail(EXIT_REFUSED, "receipt: a member entry is not an object with a path")
        if m.get("path"):
            expected[m["path"]] = m
    problems = []
    try:
        top = sorted(os.listdir(base))
    except OSError as e:
        raise Fail(EXIT_USAGE, f"cannot list {a.dir}: {e.strerror}")
    if top != [root]:
        problems.append(f"extraction created {len(top)} top-level entries, expected only the root directory")
    found = {}
    listing = []
    rootdir = os.path.join(base, root)

    def record(full, rel):
        st = os.lstat(full)
        mode = stat.S_IMODE(st.st_mode)
        info = {"mode": f"{mode:04o}"}
        if stat.S_ISLNK(st.st_mode):
            info["type"] = "symlink"
        elif stat.S_ISDIR(st.st_mode):
            info["type"] = "dir"
        elif stat.S_ISREG(st.st_mode):
            info["type"] = "file"
            with open(full, "rb") as f:
                info["sha256"] = sha256(f.read())
            info["bytes"] = st.st_size
        else:
            info["type"] = "special"
        if st.st_uid != os.getuid():
            problems.append(f"{root}/{rel}: not owned by the extracting user")
        if mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX | 0o002):
            problems.append(f"{root}/{rel}: special or world-writable mode {mode:04o}")
        found[rel] = info
        size = st.st_size if info["type"] == "file" else 0
        listing.append((rel, f"{stat.filemode(st.st_mode)} {size:>9} {root}/{rel}".rstrip("/")))

    if not os.path.isdir(rootdir) or os.path.islink(rootdir):
        problems.append(f"{root}/ was not extracted as a directory")
    else:
        record(rootdir, "")
        for dirpath, dirnames, filenames in os.walk(rootdir):
            dirnames.sort()
            for name in sorted(dirnames + filenames):
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(full, rootdir).replace(os.sep, "/")
                record(full, rel)
    listing = [line for _, line in sorted(listing)]
    for line in listing:
        print(f"  {line}")
    for p in sorted(set(found) | set(expected)):
        if p not in found:
            problems.append(f"{p}: listed in the receipt but not extracted")
            continue
        if p not in expected:
            if not a.allow_extra:
                problems.append(f"{p}: extracted but not listed in the receipt")
            continue
        f, e = found[p], expected[p]
        if f["type"] != e.get("type"):
            problems.append(f"{p}: is a {f['type']}, receipt says {e['type']}")
        elif f["mode"] != e.get("mode"):
            problems.append(f"{p}: mode {f['mode']} on disk, receipt says {e['mode']}")
        elif f["type"] == "file" and (f["sha256"] != e.get("sha256") or f["bytes"] != e.get("bytes")):
            problems.append(f"{p}: content differs from the receipt")
    if problems:
        for p in problems:
            print(f"FAIL: {p}")
        return EXIT_REFUSED
    print(f"ok: extracted tree matches the receipt ({len(found)} entries, types, modes and SHA-256)")
    return 0


# --------------------------------------------------------------------------------------
# quickstart


FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})[ \t]*([^`\s]*)[^`]*$")


def extract_quickstart(text):
    lines = text.splitlines()
    begins = [i for i, line in enumerate(lines) if line.strip() == QUICKSTART_BEGIN]
    ends = [i for i, line in enumerate(lines) if line.strip() == QUICKSTART_END]
    if not begins and not ends:
        raise Fail(EXIT_REFUSED, f"README.md has no quickstart region ({QUICKSTART_BEGIN} ... {QUICKSTART_END})")
    if len(begins) != 1 or len(ends) != 1 or ends[0] < begins[0]:
        raise Fail(
            EXIT_REFUSED,
            f"README.md must contain exactly one {QUICKSTART_BEGIN} followed by one {QUICKSTART_END}",
        )
    blocks = []
    cur = None
    fence = None
    for i in range(begins[0] + 1, ends[0]):
        line = lines[i]
        if fence is None:
            m = FENCE_RE.match(line)
            if m:
                fence = m.group(1)
                cur = [] if m.group(2) == "sh" else None
            continue
        stripped = line.strip()
        if stripped.startswith(fence[0] * len(fence)) and set(stripped) <= {fence[0]}:
            if cur is not None:
                blocks.append((i, cur))
            fence = None
            cur = None
            continue
        if cur is not None:
            cur.append(line)
    if fence is not None:
        raise Fail(EXIT_REFUSED, "README.md quickstart region has an unterminated code fence")
    if not blocks:
        raise Fail(EXIT_REFUSED, "README.md quickstart region contains no ```sh code block")
    script = "\n".join("\n".join(b) for _, b in blocks) + "\n"
    first = next(
        (s.strip() for s in script.splitlines() if s.strip() and not s.strip().startswith("#")),
        "",
    )
    if first != QUICKSTART_FIRST:
        raise Fail(EXIT_REFUSED, f"the quickstart must start with: {QUICKSTART_FIRST}")
    return script, len(blocks)


def cmd_quickstart(a):
    try:
        with open(a.readme, "r", encoding="utf-8") as f:
            text = f.read()
    except OSError as e:
        raise Fail(EXIT_REFUSED, f"cannot read {a.readme}: {e.strerror}")
    script, n = extract_quickstart(text)
    fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(script)
    print(f"quickstart: {n} sh block(s), {len(script.splitlines())} lines:")
    for i, line in enumerate(script.splitlines(), 1):
        print(f"  {i:>3} | {line}")
    return 0


# --------------------------------------------------------------------------------------
# run


def cmd_std_components(a):
    repo = os.path.abspath(a.repo)
    rustc = parse_rustc_vv(run_rustc_vv(repo))
    target = a.target or rustc.get("host", "")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", target or ""):
        raise Fail(EXIT_USAGE, f"invalid target triple {target!r}")
    info, entries = rust_std(repo, target, rustc)
    out = {
        "toolchain": info["toolchain"],
        "target": target,
        "components": [
            {
                "name": e["name"],
                "version": e["version"],
                "license": e["license"],
                "source": e["source"],
                "license_text": "present" if e["files"] else "missing",
            }
            for e in entries
        ],
    }
    sys.stdout.write(json.dumps(out, indent=2, ensure_ascii=False) + "\n")
    return 0


def cmd_run(a):
    argv = a.argv[1:] if a.argv[:1] == ["--"] else list(a.argv)
    if not argv:
        raise Fail(EXIT_USAGE, "run: expected -- COMMAND [ARGS...]")
    env = {"PATH": SAFE_PATH, "HOME": a.home, "TMPDIR": a.tmpdir, "LC_ALL": "C", "LANG": "C"}
    for k in ("USER", "LOGNAME"):
        if k in os.environ:
            env[k] = os.environ[k]
    sys.stdout.flush()
    try:
        p = subprocess.Popen(argv, cwd=a.cwd, env=env, stdin=subprocess.DEVNULL, start_new_session=True)
    except OSError as e:
        print(f"cannot start {argv[0]}: {e.strerror}")
        return 127
    try:
        return p.wait(timeout=a.timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.wait()
        print(f"TIMEOUT: {argv[0]} did not finish within {a.timeout} s; process group killed")
        return 124


def main(argv):
    ap = argparse.ArgumentParser(prog=PROG, description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--repo", required=True)
    b.add_argument("--target-dir", required=True)
    b.add_argument("--out", required=True)
    b.add_argument("--target")
    b.add_argument("--source-id")
    b.add_argument("--local-unlicensed", action="store_true")
    b.add_argument("--strict", action="store_true")
    i = sub.add_parser("inspect")
    i.add_argument("--archive", required=True)
    i.add_argument("--receipt", required=True)
    i.add_argument("--allowlist", required=True)
    v = sub.add_parser("verify-tree")
    v.add_argument("--dir", required=True)
    v.add_argument("--receipt", required=True)
    v.add_argument("--allow-extra", action="store_true",
                   help="allow entries the receipt does not list (files created after extraction)")
    q = sub.add_parser("quickstart")
    q.add_argument("--readme", required=True)
    q.add_argument("--out", required=True)
    sc = sub.add_parser("std-components")
    sc.add_argument("--repo", required=True)
    sc.add_argument("--target")
    r = sub.add_parser("run")
    r.add_argument("--cwd", required=True)
    r.add_argument("--home", required=True)
    r.add_argument("--tmpdir", required=True)
    r.add_argument("--timeout", type=int, default=900)
    r.add_argument("argv", nargs=argparse.REMAINDER)
    a = ap.parse_args(argv)
    try:
        return {
            "build": cmd_build,
            "inspect": cmd_inspect,
            "verify-tree": cmd_verify_tree,
            "quickstart": cmd_quickstart,
            "std-components": cmd_std_components,
            "run": cmd_run,
        }[a.cmd](a)
    except Fail as e:
        log(e.msg)
        return e.code
    except (KeyError, TypeError, ValueError, AttributeError, IndexError, EOFError,
            RecursionError, tarfile.TarError, zlib.error) as e:
        if a.cmd not in ("inspect", "verify-tree"):
            raise
        # Malformed input that a check did not anticipate: fail closed with a classified
        # message instead of a traceback.
        print(f"FAIL: malformed archive or receipt ({type(e).__name__})")
        return EXIT_REFUSED


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
