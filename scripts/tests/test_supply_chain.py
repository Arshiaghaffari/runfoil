"""Regression tests for the packaging, scan, gate, export-check and research scripts.

Standard library only. Run from the repository root:

    python3 -I -B -m unittest discover -s scripts/tests -t scripts/tests -v

Every test works in private temporary directories and never writes into the repository.
Tests that need git, rustc or a POSIX shell skip (with the reason) when the tool is
missing.
"""

import importlib.util
import io
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def load(name, relpath):
    spec = importlib.util.spec_from_file_location(name, os.path.join(REPO, relpath))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


archive = load("runfoil_archive", "packaging/runfoil_archive.py")
scan = load("secret_scan", "scripts/secret-scan.py")
check_export = load("check_export", "scripts/check-export.py")
sbom_check = load("sbom_check", "packaging/sbom_check.py")


def run(argv, **kw):
    kw.setdefault("capture_output", True)
    kw.setdefault("text", True)
    kw.setdefault("timeout", 300)
    return subprocess.run(argv, **kw)


def write(path, data, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb" if isinstance(data, bytes) else "w") as f:
        f.write(data)
    if mode is not None:
        os.chmod(path, mode)


class TempDirTest(unittest.TestCase):
    def setUp(self):
        # Resolved, so that paths compare equal to what `pwd -P` and realpath report.
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="runfoil-script-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)


# --------------------------------------------------------------------------------------
# hunt-supply [0]: the receipt's git tree must be what is packed


@unittest.skipUnless(shutil.which("git"), "git is not installed")
class SourceTreeTest(TempDirTest):
    def git(self, *args):
        env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", HOME=self.tmp,
                   GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
        p = run(["git", "-C", self.repo, *args], env=env)
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout.strip()

    def setUp(self):
        super().setUp()
        self.repo = os.path.join(self.tmp, "repo with space")
        os.makedirs(self.repo)
        self.git("init", "-q")
        write(os.path.join(self.repo, "docs", "QUICKSTART.md"), "quickstart\n")
        write(os.path.join(self.repo, "docs", "adr", "0001-a.md"), "adr\n")
        self.git("add", "-A")
        self.tree = self.git("write-tree")

    def packed(self):
        out = {}
        for rel in ("docs/QUICKSTART.md", "docs/adr/0001-a.md"):
            with open(os.path.join(self.repo, rel), "rb") as f:
                out[rel] = f.read()
        return out

    def test_clean_tree_is_accepted(self):
        msg = archive.verify_source_tree(self.repo, self.tree, self.packed())
        self.assertIn("equals the tree", msg)

    def test_unstaged_edit_is_refused(self):
        with open(os.path.join(self.repo, "docs", "QUICKSTART.md"), "a") as f:
            f.write("UNSTAGED EDIT\n")
        # `git write-tree` still names the old tree: the index did not change.
        self.assertEqual(self.git("write-tree"), self.tree)
        with self.assertRaises(archive.Fail) as cm:
            archive.verify_source_tree(self.repo, self.tree, self.packed())
        self.assertEqual(cm.exception.code, archive.EXIT_REFUSED)
        self.assertIn("docs/QUICKSTART.md", cm.exception.msg)

    def test_untracked_glob_match_is_refused(self):
        write(os.path.join(self.repo, "docs", "adr", "0099-untracked.md"), "draft\n")
        packed = self.packed()
        packed["docs/adr/0099-untracked.md"] = b"draft\n"
        with self.assertRaises(archive.Fail) as cm:
            archive.verify_source_tree(self.repo, self.tree, packed)
        self.assertIn("0099-untracked.md", cm.exception.msg)

    def test_untracked_source_file_is_refused(self):
        # The binaries are built from the working tree, so any untracked file counts.
        write(os.path.join(self.repo, "crates", "x", "src", "lib.rs"), "pub fn x() {}\n")
        with self.assertRaises(archive.Fail) as cm:
            archive.verify_source_tree(self.repo, self.tree, self.packed())
        self.assertIn("crates/x/src/lib.rs", cm.exception.msg)

    def test_unknown_tree_is_a_usage_error(self):
        with self.assertRaises(archive.Fail) as cm:
            archive.verify_source_tree(self.repo, "0" * 40, self.packed())
        self.assertEqual(cm.exception.code, archive.EXIT_USAGE)


# --------------------------------------------------------------------------------------
# hunt-supply [1]: only an exact, non-empty, declared license grants redistribution


class LicenseTest(TempDirTest):
    def lic(self, files, declared):
        for name, text in files.items():
            write(os.path.join(self.tmp, name), text)
        return archive.project_licenses(self.tmp, sorted(files), declared)

    def test_license_todo_is_not_a_license(self):
        accepted, ignored = self.lic({"LICENSE-TODO.md": ""}, None)
        self.assertEqual(accepted, [])
        self.assertEqual([r for r, _ in ignored], ["LICENSE-TODO.md"])

    def test_license_todo_is_not_a_license_even_when_declared(self):
        accepted, ignored = self.lic({"LICENSE-TODO.md": "text"}, "MIT")
        self.assertEqual(accepted, [])

    def test_empty_license_is_refused(self):
        with self.assertRaises(archive.Fail) as cm:
            self.lic({"LICENSE": " \n"}, "MIT")
        self.assertEqual(cm.exception.code, archive.EXIT_REFUSED)

    def test_license_without_declaration_is_refused(self):
        with self.assertRaises(archive.Fail) as cm:
            self.lic({"LICENSE": "MIT License\n"}, None)
        self.assertIn("declares no license", cm.exception.msg)

    def test_declared_dual_license_files_are_accepted(self):
        accepted, ignored = self.lic(
            {"LICENSE-MIT": "MIT text\n", "LICENSE-APACHE": "Apache text\n"}, "MIT OR Apache-2.0"
        )
        self.assertEqual(accepted, ["LICENSE-APACHE", "LICENSE-MIT"])
        self.assertEqual(ignored, [])

    def test_undeclared_license_id_is_ignored(self):
        accepted, ignored = self.lic({"LICENSE-GPL": "text\n"}, "MIT")
        self.assertEqual(accepted, [])
        self.assertEqual(len(ignored), 1)

    def test_workflow_reads_licensed_from_the_receipt(self):
        with open(os.path.join(REPO, ".github", "workflows", "ci.yml"), encoding="utf-8") as f:
            ci = f.read()
        self.assertNotIn("compgen -G 'LICENSE*'", ci)
        self.assertIn('r["redistribution"]["permitted"] is True', ci)


# --------------------------------------------------------------------------------------
# hunt-supply [2]: the Rust standard library is in the notices and the SBOM

STD_HTML = """<html><body>
<h2 id="in-tree-files">In-tree files</h2>
<p>License: Apache-2.0 OR MIT</p><p>Copyright: The Rust Project Developers</p>
<h2 id="out-of-tree-dependencies">Out-of-tree dependencies</h2>
<h3>\U0001f4e6 gimli-0.34.0</h3>
<p><b>License:</b> MIT OR Apache-2.0</p>
<details><summary><code>LICENSE-MIT</code></summary>
<pre>
Copyright (c) synthetic &amp; test
</pre></details>
<h3>\U0001f4e6 hashbrown-0.17.1</h3>
<p><b>License:</b> MIT OR Apache-2.0</p>
</body></html>
"""


class RustStdTest(TempDirTest):
    def test_copyright_notice_is_parsed(self):
        in_tree, blocks = archive.parse_std_copyright(STD_HTML)
        self.assertIn("Apache-2.0 OR MIT", in_tree)
        self.assertEqual(blocks["gimli-0.34.0"][0], "MIT OR Apache-2.0")
        self.assertEqual(blocks["gimli-0.34.0"][1], [("LICENSE-MIT", b"Copyright (c) synthetic & test\n")])
        self.assertEqual(blocks["hashbrown-0.17.1"][1], [])

    def test_third_party_text_has_the_standard_library_part(self):
        info = {"toolchain": "rustc 9.9.9", "in_tree": "In-tree files\n",
                "license_texts": [("MIT.txt", b"MIT text\n")], "notice_found": True}
        std = [{"name": "std", "version": "9.9.9", "license": "Apache-2.0 OR MIT",
                "source": "toolchain", "files": [("covered", b"")],
                "binaries": ["bin/runfoil", "bin/runfoil-acceptance"]},
               {"name": "addr2line", "version": "0.27.1", "license": "x", "source": "toolchain",
                "files": [], "binaries": ["bin/runfoil", "bin/runfoil-acceptance"]}]
        text, missing = archive.render_third_party([], "0.1.0", "x86_64-unknown-linux-gnu", info, std)
        self.assertIn(b"Part 2: the Rust standard library", text)
        self.assertIn(b"addr2line 0.27.1", text)
        self.assertEqual([m["name"] for m in missing], ["addr2line"])
        self.assertNotIn(b"ship no license text of their own", text)

    def test_third_party_text_names_supplied_texts(self):
        repo = os.path.join(self.tmp, "repo")
        write(os.path.join(repo, "packaging", "third-party-licenses", "vsimd-0.8.0", "LICENSE"),
              "MIT License\n\nCopyright (c) synthetic\n")
        files = archive.supplied_license_files(repo, "vsimd-0.8.0")
        self.assertEqual([n for n, _ in files],
                         ["LICENSE (supplied in packaging/third-party-licenses/vsimd-0.8.0/)"])
        self.assertEqual(archive.supplied_license_files(repo, "absent-1.0.0"), [])
        crates = [{"name": "vsimd", "version": "0.8.0", "license": "MIT", "source": "crates.io",
                   "files": files, "binaries": ["bin/runfoil-acceptance"]},
                  {"name": "serde", "version": "1.0.0", "license": "MIT", "source": "crates.io",
                   "files": [("LICENSE-MIT", b"MIT text\n")], "binaries": ["bin/runfoil"]}]
        text, missing = archive.render_third_party(crates, "0.1.0", "x86_64-unknown-linux-gnu")
        self.assertEqual(missing, [])
        self.assertIn(b"1 component(s) ship no license text of their own", text)
        self.assertIn(b"  - vsimd 0.8.0, in bin/runfoil-acceptance\n", text)
        self.assertNotIn(b"  - serde 1.0.0", text)
        self.assertIn(b"Copyright (c) synthetic\n", text)

    def test_sbom_gets_the_toolchain_components(self):
        bom = {
            "bomFormat": "CycloneDX", "specVersion": "1.5",
            "metadata": {"component": {"name": "pkg", "bom-ref": "root"}},
            "components": [{"name": "dep", "version": "1.0.0", "bom-ref": "dep",
                            "purl": "pkg:cargo/dep@1.0.0", "licenses": [{"expression": "MIT"}]}],
            "dependencies": [{"ref": "root", "dependsOn": ["dep"]}],
        }
        meta = {
            "packages": [{"id": "r", "name": "pkg", "version": "0.1.0", "source": None},
                         {"id": "d", "name": "dep", "version": "1.0.0", "source": "registry"}],
            "workspace_members": ["r"],
            "resolve": {"nodes": [{"id": "r", "deps": [{"pkg": "d", "dep_kinds": [{"kind": None}]}]},
                                  {"id": "d", "deps": []}]},
        }
        std = {"toolchain": "rustc 9.9.9", "components": [
            {"name": "std", "version": "9.9.9", "license": "Apache-2.0 OR MIT", "source": "s",
             "license_text": "present"}]}
        paths = {}
        for k, v in (("bom", bom), ("meta", meta), ("std", std)):
            paths[k] = os.path.join(self.tmp, k + ".json")
            write(paths[k], json.dumps(v))
        out = os.path.join(self.tmp, "out.json")
        import contextlib
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            rc = sbom_check.main(["--sbom", paths["bom"], "--package", "pkg", "--metadata",
                                  paths["meta"], "--tmp-root", "/nonexistent-root", "--out", out,
                                  "--rust-std", paths["std"]])
        self.assertIn("1 Rust toolchain", printed.getvalue())
        self.assertEqual(rc, 0)
        with open(out) as f:
            got = json.load(f)
        refs = [c["bom-ref"] for c in got["components"]]
        self.assertIn("rust-toolchain:std@9.9.9", refs)
        root = [d for d in got["dependencies"] if d["ref"] == "root"][0]
        self.assertIn("rust-toolchain:std@9.9.9", root["dependsOn"])


# --------------------------------------------------------------------------------------
# hunt-supply [3]: the whole-tree source scan is clean


@unittest.skipUnless(shutil.which("git"), "git is not installed")
class SourceScanTest(unittest.TestCase):
    def test_tracked_files_scan_clean(self):
        files = run(["git", "-C", REPO, "ls-files", "-z"], text=False)
        if files.returncode != 0:
            self.skipTest("not a git checkout")
        p = run([sys.executable, "-I", "-B", os.path.join(REPO, "scripts", "secret-scan.py"),
                 "--root", REPO, "--allowlist",
                 os.path.join(REPO, "packaging", "secret-scan-allowlist.txt"), "--files-from", "-"],
                input=files.stdout.decode("utf-8", "surrogateescape"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)


# --------------------------------------------------------------------------------------
# hunt-supply [4]: the live gate does not wait for release-candidate


class WorkflowTest(unittest.TestCase):
    def test_live_gate_has_no_needs(self):
        with open(os.path.join(REPO, ".github", "workflows", "ci.yml"), encoding="utf-8") as f:
            ci = f.read()
        m = re.search(r"(?ms)^  live-gate:\n(.*?)(?=^  [a-z][a-z-]*:\n)", ci)
        self.assertIsNotNone(m)
        self.assertNotRegex(m.group(1), r"(?m)^    needs:")


# --------------------------------------------------------------------------------------
# hunt-supply [5] and hunt-claims [11]: lab and bench results


class ResearchTest(TempDirTest):
    def test_lab_sanitizer_reports_a_leftover_cli_path(self):
        lab = load("run_lab", "research/lab/run_lab.py")
        san = lab.Sanitizer()
        cli = "/opt/private-build-dir/bin/runfoil"
        san.add(cli, "<cli-dir>/runfoil")
        self.assertEqual(san.text("ran " + cli), "ran <cli-dir>/runfoil")
        self.assertEqual(san.leaks("still " + cli), ["<cli-dir>"])

    def test_lab_creates_a_missing_work_directory(self):
        work = os.path.join(self.tmp, "missing", "work")
        p = run([sys.executable, "-I", "-B", os.path.join(REPO, "research", "lab", "run_lab.py"),
                 "--cli", shutil.which("true") or "/usr/bin/true", "--out", os.path.join(self.tmp, "out"),
                 "--work", work, "--scenarios", "1"])
        self.assertNotIn("Traceback", p.stderr)
        self.assertEqual(p.returncode, 2, p.stderr)  # /usr/bin/true does not answer `version`
        self.assertTrue(os.path.isdir(work))

    def test_lab_refuses_a_work_path_that_is_a_file(self):
        work = os.path.join(self.tmp, "file")
        write(work, "x")
        p = run([sys.executable, "-I", "-B", os.path.join(REPO, "research", "lab", "run_lab.py"),
                 "--cli", shutil.which("true") or "/usr/bin/true", "--out", os.path.join(self.tmp, "out"),
                 "--work", work])
        self.assertEqual(p.returncode, 2)
        self.assertIn("--work is not a directory", p.stderr)

    def test_bench_privacy_check_flags_the_cli_path(self):
        bench = load("run_bench", "research/bench/run_bench.py")
        cli = os.path.join(self.tmp, "private", "runfoil")
        out = os.path.join(self.tmp, "summary.md")
        write(out, "| Binary | %s |\n" % cli)
        problems = bench.privacy_check([out], cli)
        self.assertTrue(any("binary under test" in p for p in problems), problems)


# --------------------------------------------------------------------------------------
# hunt-supply [6]: --target never packs the host build


class TargetTest(TempDirTest):
    @staticmethod
    def elf(ptype):
        ehdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
        ehdr += struct.pack("<HHIQQQIHHHHHH", 2, 0x3E, 1, 0x1000, 64, 0, 0, 64, 56, 1, 64, 0, 0)
        return ehdr + struct.pack("<IIQQQQQQ", ptype, 5, 0, 0, 0, 0, 0, 0x1000) + b"/lib64/ld.so\0"

    def test_dynamic_elf_is_not_a_musl_build(self):
        with self.assertRaises(archive.Fail) as cm:
            archive.check_binary_target("bin/runfoil", self.elf(3), "x86_64-unknown-linux-musl")
        self.assertIn("program interpreter", cm.exception.msg)
        self.assertEqual(
            archive.check_binary_target("bin/runfoil", self.elf(1), "x86_64-unknown-linux-musl"),
            "elf x86_64 static",
        )
        # A glibc target may be dynamic.
        self.assertEqual(
            archive.check_binary_target("bin/runfoil", self.elf(3), "x86_64-unknown-linux-gnu"),
            "elf x86_64",
        )

    @unittest.skipUnless(shutil.which("rustc"), "rustc is not installed")
    def test_cross_target_does_not_fall_back_to_the_host_build(self):
        repo = os.path.join(self.tmp, "repo")
        write(os.path.join(repo, "Cargo.toml"), '[workspace.package]\nversion = "0.1.0"\n')
        write(os.path.join(repo, "packaging", "archive-allowlist.txt"),
              "binary bin/runfoil release/runfoil\n")
        tdir = os.path.join(self.tmp, "target")
        write(os.path.join(tdir, "release", "runfoil"), self.elf(3), 0o755)
        host = archive.parse_rustc_vv(archive.run_rustc_vv(repo)).get("host", "")
        target = "x86_64-unknown-linux-musl" if not host.startswith("x86_64-unknown-linux-musl") \
            else "aarch64-unknown-linux-musl"
        args = argparse_namespace(repo=repo, target_dir=tdir, out=os.path.join(self.tmp, "out"),
                                  target=target, source_id=None, local_unlicensed=True, strict=False)
        with self.assertRaises(archive.Fail) as cm:
            archive.cmd_build(args)
        self.assertIn(f"TARGET-DIR/{target}/release/runfoil", cm.exception.msg)
        self.assertIn("is not used", cm.exception.msg)


def argparse_namespace(**kw):
    import argparse
    return argparse.Namespace(**kw)


# --------------------------------------------------------------------------------------
# hunt-supply [7] and [8]: build-release.sh target directory and host-path check


@unittest.skipUnless(shutil.which("bash"), "bash is not installed")
class BuildReleaseTest(TempDirTest):
    FAKE_CARGO = """#!/bin/sh
# Fake cargo for the test: writes two "binaries" into $CARGO_TARGET_DIR/release, resolving
# a relative directory against its own working directory as cargo does.
case $CARGO_TARGET_DIR in /*) d=$CARGO_TARGET_DIR ;; *) d=$(pwd)/$CARGO_TARGET_DIR ;; esac
mkdir -p "$d/release"
for b in runfoil runfoil-acceptance; do
    printf 'built by cargo /cargo/registry/src/index/x-1.0/src/lib.rs /rust/deps/y\\n' >"$d/release/$b"
    chmod 755 "$d/release/$b"
done
"""
    FAKE_RUSTC = """#!/bin/sh
[ "$1" = "--print" ] && [ "$2" = "sysroot" ] && { printf '%s\\n' "$FAKE_SYSROOT"; exit 0; }
exit 1
"""

    def setUp(self):
        super().setUp()
        self.bin = os.path.join(self.tmp, "bin")
        write(os.path.join(self.bin, "cargo"), self.FAKE_CARGO, 0o755)
        write(os.path.join(self.bin, "rustc"), self.FAKE_RUSTC, 0o755)
        self.sysroot = os.path.join(self.tmp, "sysroot")
        self.cargo_home = os.path.join(self.tmp, "cargo-home")
        os.makedirs(self.sysroot)
        os.makedirs(self.cargo_home)
        self.cwd = os.path.join(self.tmp, "cwd")
        os.makedirs(self.cwd)

    def build(self, home, target_dir):
        env = {
            "PATH": self.bin + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": home, "CARGO_HOME": self.cargo_home, "FAKE_SYSROOT": self.sysroot,
            "LC_ALL": "C",
        }
        return run(["bash", os.path.join(REPO, "scripts", "build-release.sh"), "--target-dir", target_dir],
                   cwd=self.cwd, env=env)

    def test_relative_target_dir_checks_what_cargo_built(self):
        decoy = os.path.join(self.cwd, "reltd", "release")
        write(os.path.join(decoy, "runfoil"), "#!/bin/sh\necho decoy\n", 0o755)
        write(os.path.join(decoy, "runfoil-acceptance"), "#!/bin/sh\necho decoy\n", 0o755)
        p = self.build(self.tmp, "reltd")
        self.assertEqual(p.returncode, 0, p.stderr)
        import hashlib
        with open(os.path.join(self.cwd, "reltd", "release", "runfoil"), "rb") as f:
            data = f.read()
        self.assertTrue(data.startswith(b"built by cargo"), "cargo did not build where the script checks")
        self.assertIn("runfoil sha256 " + hashlib.sha256(data).hexdigest(), p.stdout)

    def test_home_at_root_does_not_flag_clean_binaries(self):
        p = self.build("/", os.path.join(self.tmp, "t"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertNotIn("still contains", p.stderr)

    def test_real_host_path_is_still_flagged(self):
        fake = self.FAKE_CARGO.replace("/cargo/registry/src", self.cargo_home + "/registry/src")
        write(os.path.join(self.bin, "cargo"), fake, 0o755)
        p = self.build(self.tmp, os.path.join(self.tmp, "t"))
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("still contains a build-host path prefix", p.stderr)


class ForbidPathTest(TempDirTest):
    def scan(self, text, *forbid):
        write(os.path.join(self.tmp, "f.bin"), text)
        args = [sys.executable, "-I", "-B", os.path.join(REPO, "scripts", "secret-scan.py"),
                "--quiet", "--only", "forbidden-literal", "--root", self.tmp]
        for f in forbid:
            args += ["--forbid", f]
        return run(args + [os.path.join(self.tmp, "f.bin")])

    def test_short_checkout_prefix_matches_only_whole_paths(self):
        clean = b"\0/cargo/registry/src/index/a-1/src/lib.rs\0crates/runfoil-core/src/x.rs\0/srcx\0"
        self.assertEqual(self.scan(clean, "/src").returncode, 0)
        self.assertEqual(self.scan(clean + b"\0/src/crates/a.rs\0", "/src").returncode, 1)

    def test_root_prefix_is_skipped_with_a_note(self):
        p = self.scan(b"\0/cargo/x\0", "/")
        self.assertEqual(p.returncode, 0)
        self.assertIn("not checked", p.stderr)


# --------------------------------------------------------------------------------------
# hunt-supply [9] and retest:fs [3]: check-export.py


def export_lines(finding_ids, rule="RF-D002"):
    cap = "cap-0123456789abcdef"
    sha = "0" * 64
    head = {"schema": "runfoil-export/1", "record": "header", "capture_id": cap,
            "tool": {}, "evidence_sha256": sha, "evidence_bytes": 1, "input_sha256": sha,
            "input_bytes": 1, "source_kind": "x", "source_name": "x", "producer": {},
            "created_at": None, "timestamp_format": None,
            "verification": {"status": "verified", "overall": "pass", "integrity": "pass",
                             "structure": "pass"},
            "completeness": {}, "redaction": {}, "live": False, "event_count": 1,
            "process_count": 1, "limits": {}}
    proc = {"schema": "runfoil-export/1", "record": "process", "capture_id": cap,
            "process_id": "p1", "ref": cap + ":p1", "pid": 1, "generation": 0, "tasks": [],
            "parent": None, "executable": None, "role": "root", "first_event": None,
            "last_event": None, "exec_events": [], "exit": None}
    ev = {"schema": "runfoil-export/1", "record": "event", "capture_id": cap,
          "event_id": "e1", "ref": cap + ":e1", "seq": 1, "process_id": "p1", "task": 1,
          "source": [{"line": 1, "byte_start": 0, "byte_end": 1}], "timestamp": None,
          "time": None, "kind": "x", "family": "x", "name": "x", "outcome": None, "errno": None,
          "ret": None, "args": [], "duration_us": None, "parse": "ok", "confidence": "verified",
          "redacted": False, "notes": [], "op": None}
    out = [head, proc, ev]
    for i, fid in enumerate(finding_ids, 1):
        out.append({"schema": "runfoil-export/1", "record": "finding", "capture_id": cap,
                    "finding_id": fid, "rank": i, "rule_id": rule, "rule_version": 1,
                    "kind": "diagnosis", "severity": "high", "confidence": "verified",
                    "outcome": None, "errno": None, "title": "t", "statement": "s",
                    "target": None, "why_it_matters": "w", "root_cause": None,
                    "supporting_events": [cap + ":e1"], "supporting_events_total": 1,
                    "symptoms": [], "assumptions": [], "alternatives": [],
                    "missing_context": [], "next_steps": [], "coverage_limited": False})
    out.append({"schema": "runfoil-export/1", "record": "accounting", "capture_id": cap,
                "accounting": {}, "line_identity_holds": True, "warning_codes": [],
                "runtime_notes": [], "runtime_truncated": False})
    n = len(finding_ids)
    out.append({"schema": "runfoil-export/1", "record": "trailer", "capture_id": cap,
                "counts": {"header": 1, "process": 1, "event": 1, "finding": n, "accounting": 1},
                "records_total": len(out) + 1, "findings_total": n, "findings_not_exported": 0})
    return "".join(json.dumps(r) + "\n" for r in out)


class CheckExportTest(TempDirTest):
    def check(self, text, bulk=True):
        path = os.path.join(self.tmp, "e.jsonl")
        write(path, text)
        args = [sys.executable, "-I", "-B", os.path.join(REPO, "scripts", "check-export.py")]
        self.bulk = os.path.join(self.tmp, "b.ndjson")
        if bulk:
            args += ["--bulk", self.bulk]
        return run(args + [path])

    def test_valid_finding_ids_pass(self):
        p = self.check(export_lines(["RF-D002@e1", "RF-D002@capture", "RF-D002@e1#2"]))
        self.assertEqual(p.returncode, 0, p.stderr)
        with open(self.bulk) as f:
            ids = re.findall(r'"_id":"([^"]*finding[^"]*)"', f.read())
        self.assertEqual(len(set(ids)), 3)
        self.assertEqual(stat.S_IMODE(os.stat(self.bulk).st_mode), 0o600)

    def test_bad_finding_ids_are_rejected_without_a_bulk_body(self):
        for ids, rule in (([[1]], "RF-D002"), ([""], "RF-D002"), (["RF-D002@e1", "RF-D002@e1"], "RF-D002"),
                          (["RF-D003@e1"], "RF-D002"), (["RF-D002@e1"], {})):
            p = self.check(export_lines(ids, rule))
            self.assertEqual(p.returncode, 1, (ids, rule, p.stderr))
            self.assertFalse(os.path.lexists(self.bulk), (ids, rule))
            self.assertEqual([n for n in os.listdir(self.tmp) if "tmp" in n], [])

    def test_records_are_not_kept_in_memory(self):
        checker = check_export.Checker([])
        lines = export_lines(["RF-D002@e1"]).splitlines(keepends=True)
        for n, line in enumerate(lines, 1):
            checker.line(line.encode(), n)
        checker.finish(len(lines))
        self.assertFalse(hasattr(checker, "records"))

    def test_bulk_streams_records_in_order(self):
        seen = []
        checker = check_export.Checker([], seen.append)
        lines = export_lines(["RF-D002@e1"]).splitlines(keepends=True)
        for n, line in enumerate(lines, 1):
            checker.line(line.encode(), n)
        self.assertEqual([r["record"] for r in seen],
                         ["header", "process", "event", "finding", "accounting", "trailer"])

    def test_existing_bulk_output_is_never_overwritten(self):
        write(os.path.join(self.tmp, "b.ndjson"), "keep\n")
        p = self.check(export_lines(["RF-D002@e1"]))
        self.assertEqual(p.returncode, 2)
        with open(os.path.join(self.tmp, "b.ndjson")) as f:
            self.assertEqual(f.read(), "keep\n")


# --------------------------------------------------------------------------------------
# hunt-supply [10]: the live gate only touches its own sleepers


@unittest.skipUnless(shutil.which("sh"), "sh is not installed")
class LiveGateSleepersTest(TempDirTest):
    def functions(self):
        with open(os.path.join(REPO, "scripts", "live-gate.sh"), encoding="utf-8") as f:
            text = f.read()
        out = []
        for name in ("sleepers", "new_sleepers"):
            m = re.search(r"(?ms)^%s\(\) \{\n.*?^\}\n" % name, text)
            self.assertIsNotNone(m, name)
            out.append(m.group(0))
        self.assertIn('SLEEP_ARG="60.0$$$(date +%s)"', text)
        self.assertNotIn("'sleep 60", text)
        return "".join(out)

    def test_only_the_gate_sleepers_are_selected(self):
        proc = os.path.join(self.tmp, "proc")
        token = "60.01234"
        for pid, argv in (("101", ["sleep", "60"]), ("102", ["sleep", token]),
                          ("103", ["sh", "-c", "sleep " + token])):
            write(os.path.join(proc, pid, "cmdline"), ("\0".join(argv) + "\0").encode())
        script = self.functions().replace("/proc/", proc + "/")
        p = run(["sh", "-c", script + 'SLEEP_ARG=%s\nsleepers\nprintf "|"\nnew_sleepers "102 "\n' % token])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.split("|")[0].split(), ["102"])
        self.assertEqual(p.stdout.split("|")[1].split(), [])


# --------------------------------------------------------------------------------------
# hunt-supply [11]: malformed archives and receipts fail without a traceback


class MalformedInputTest(TempDirTest):
    def tool(self, *args):
        return run([sys.executable, "-I", "-B", os.path.join(REPO, "packaging", "runfoil_archive.py"),
                    *args])

    def test_truncated_archive_and_minimal_receipt(self):
        arc = os.path.join(self.tmp, "runfoil-0.1.0-x-local-unlicensed.tar.gz")
        write(arc, b"\x1f\x8b")
        receipt = os.path.join(self.tmp, "receipt.json")
        write(receipt, '{"format":"runfoil-package-receipt","format_version":1}')
        p = self.tool("inspect", "--archive", arc, "--receipt", receipt, "--allowlist",
                      os.path.join(REPO, "packaging", "archive-allowlist.txt"))
        self.assertEqual(p.returncode, 1)
        self.assertNotIn("Traceback", p.stderr)
        self.assertIn("not a gzip file", p.stdout)
        d = os.path.join(self.tmp, "x")
        os.makedirs(d)
        for body in ('{"format":"runfoil-package-receipt"}', "[1]", '{"archive":{"root":"../x"},"members":[]}',
                     '{"archive":{"root":"r"},"members":[1]}', "not json"):
            write(receipt, body)
            p = self.tool("verify-tree", "--dir", d, "--receipt", receipt)
            self.assertEqual(p.returncode, 1, body)
            self.assertNotIn("Traceback", p.stderr, body)


if __name__ == "__main__":
    unittest.main()
