//! Shared helpers: fixture loading, import through the real strace importer, synthetic
//! traces. Fixture names and markers live only in tests, never in product code.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use runfoil_compare::*;
use runfoil_core::EvidenceDocument;
use runfoil_core::digest::sha256_hex;
use runfoil_core::limits::AnalysisLimits;
use runfoil_runtime::{Runtime, reconstruct};
use runfoil_strace::{ImportOptions, import_bytes};

/// Dummy secret injected into the fixtures.
pub const DUMMY_SECRET: &str = "RUNFOIL_DUMMY_SECRET_7f3a9c";
pub const GOOD: &str = "notewell-good.strace";
pub const RENUMBERED: &str = "notewell-good-renumbered.strace";
pub const CHANGED: &str = "notewell-changed.strace";
/// Demo application name in the fixtures and its replacement for the renamed variant.
pub const DEMO_NAME: &str = "notewell";
pub const RENAMED: &str = "jotpad";

pub fn repo_path(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

pub fn schema_path(rel: &str) -> PathBuf {
    repo_path("schemas").join(rel)
}

pub fn fixture_text(name: &str) -> String {
    let p = repo_path("fixtures/acceptance").join(name);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// A loaded capture: document, runtime and the digest of its serialized bytes.
pub struct Loaded {
    pub doc: EvidenceDocument,
    pub rt: Runtime,
    pub sha: String,
}

impl Loaded {
    pub fn side(&self) -> Side<'_> {
        Side {
            doc: &self.doc,
            runtime: &self.rt,
        }
    }

    pub fn input(&self) -> BaselineInput<'_> {
        BaselineInput {
            doc: &self.doc,
            runtime: &self.rt,
            evidence_sha256: &self.sha,
            manifest: ManifestStatus::Verified,
        }
    }

    pub fn norm(&self, opts: &NormalizationOptions) -> Normalized {
        normalize(&self.doc, &self.rt, opts, &AnalysisLimits::default())
    }

    pub fn fp(&self, opts: &NormalizationOptions) -> Fingerprint {
        fingerprint(&self.doc, &self.rt, opts, &AnalysisLimits::default())
    }
}

pub fn load_text(text: &str) -> Loaded {
    let doc = import_bytes(text.as_bytes(), &ImportOptions::default());
    let rt = reconstruct(&doc, &AnalysisLimits::default());
    // Same bytes as the persisted evidence form (pretty JSON plus one trailing newline).
    let mut bytes = serde_json::to_vec_pretty(&doc).unwrap();
    bytes.push(b'\n');
    let sha = sha256_hex(&bytes);
    Loaded { doc, rt, sha }
}

pub fn load_fixture(name: &str) -> Loaded {
    load_text(&fixture_text(name))
}

/// The fixture with the demo application name replaced everywhere.
pub fn load_renamed(name: &str) -> Loaded {
    load_text(&fixture_text(name).replace(DEMO_NAME, RENAMED))
}

pub fn opts(keep_temp_paths: bool, count_multiplicity: bool) -> NormalizationOptions {
    NormalizationOptions {
        keep_temp_paths,
        count_multiplicity,
    }
}

pub fn default_opts() -> NormalizationOptions {
    NormalizationOptions::default()
}

pub fn limits() -> AnalysisLimits {
    AnalysisLimits::default()
}

/// Finds a behavior by kind, op and target.
pub fn find<'a>(
    n: &'a Normalized,
    kind: BehaviorKind,
    op: OpClass,
    target: &str,
) -> Option<&'a Behavior> {
    n.behaviors
        .iter()
        .find(|b| b.key.kind == kind && b.key.op == op && b.key.target == target)
}

/// Resolves a qualified event reference against `doc` and returns its first source line.
pub fn resolve_line(doc: &EvidenceDocument, qualified: &str) -> Option<u64> {
    let r = runfoil_core::ids::parse_reference(qualified);
    assert_eq!(
        r.capture,
        Some(doc.capture.capture_id.as_str()),
        "{qualified}"
    );
    doc.event(r.local).and_then(|e| e.first_line())
}

// ----- synthetic traces -------------------------------------------------------------------

/// Parameters of a small synthetic trace in strace `-f -ttt -T -y` syntax.
pub struct Synth {
    pub pid: u32,
    pub fd: u32,
    pub t0: u64,
    pub program: &'static str,
    pub config_ok: bool,
    pub children: u32,
    pub temp_dir: String,
    pub exit_code: i32,
    pub finish: bool,
}

impl Default for Synth {
    fn default() -> Self {
        Self {
            pid: 500,
            fd: 3,
            t0: 1_700_000_000,
            program: "/opt/sample/bin/sampled",
            config_ok: true,
            children: 1,
            temp_dir: "tmp.Qp7Zr2mW0b".to_string(),
            exit_code: 0,
            finish: true,
        }
    }
}

impl Synth {
    pub fn text(&self) -> String {
        let p = self.pid;
        let fd = self.fd;
        let mut t = self.t0 * 1_000_000;
        let mut ts = || {
            t += 137;
            format!("{}.{:06}", t / 1_000_000, t % 1_000_000)
        };
        let prog = self.program;
        let mut out = String::new();
        let mut line = |pid: u32, ts: String, body: &str| {
            out.push_str(&format!("{pid}  {ts} {body}\n"));
        };
        line(
            p,
            ts(),
            &format!(
                "execve(\"{prog}\", [\"sampled\", \"--once\"], 0x7ffd5e8a1b20 /* 3 vars */) = 0 <0.000100>"
            ),
        );
        line(
            p,
            ts(),
            "openat(AT_FDCWD, \"/opt/sample/lib/libsamp.so.1\", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory) <0.000010>",
        );
        line(
            p,
            ts(),
            &format!(
                "openat(AT_FDCWD, \"/usr/lib/libsamp.so.1\", O_RDONLY|O_CLOEXEC) = {fd}</usr/lib/libsamp.so.1> <0.000010>"
            ),
        );
        line(
            p,
            ts(),
            &format!("close({fd}</usr/lib/libsamp.so.1>) = 0 <0.000004>"),
        );
        if self.config_ok {
            line(
                p,
                ts(),
                &format!(
                    "openat(AT_FDCWD, \"/etc/sample/sample.conf\", O_RDONLY|O_CLOEXEC) = {fd}</etc/sample/sample.conf> <0.000020>"
                ),
            );
            line(
                p,
                ts(),
                &format!("close({fd}</etc/sample/sample.conf>) = 0 <0.000004>"),
            );
        } else {
            line(
                p,
                ts(),
                "openat(AT_FDCWD, \"/etc/sample/sample.conf\", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory) <0.000020>",
            );
        }
        let tmp = format!("/tmp/{}/out.txt", self.temp_dir);
        line(
            p,
            ts(),
            &format!(
                "openat(AT_FDCWD, \"{tmp}\", O_WRONLY|O_CREAT|O_EXCL, 0600) = {fd}<{tmp}> <0.000020>"
            ),
        );
        line(
            p,
            ts(),
            &format!("write({fd}<{tmp}>, \"ok\\n\", 3) = 3 <0.000010>"),
        );
        line(p, ts(), &format!("close({fd}<{tmp}>) = 0 <0.000004>"));
        line(
            p,
            ts(),
            &format!(
                "socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC, IPPROTO_TCP) = {fd}<TCP:[{}]> <0.000010>",
                9000 + p
            ),
        );
        line(
            p,
            ts(),
            &format!(
                "connect({fd}<TCP:[{}]>, {{sa_family=AF_INET, sin_port=htons(8125), sin_addr=inet_addr(\"127.0.0.1\")}}, 16) = 0 <0.000050>",
                9000 + p
            ),
        );
        line(
            p,
            ts(),
            &format!("close({fd}<TCP:[{}]>) = 0 <0.000004>", 9000 + p),
        );
        for i in 0..self.children {
            let c = p + 1 + i;
            line(
                p,
                ts(),
                &format!(
                    "clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f3c1a2b3a10) = {c} <0.000100>"
                ),
            );
            line(
                c,
                ts(),
                "execve(\"/usr/bin/gzip\", [\"gzip\", \"-k\", \"/var/lib/sample/a.db\"], 0x7ffd5e8a1b20 /* 3 vars */) = 0 <0.000200>",
            );
            line(c, ts(), "exit_group(0) = ?");
            line(c, ts(), "+++ exited with 0 +++");
            line(
                p,
                ts(),
                &format!(
                    "--- SIGCHLD {{si_signo=SIGCHLD, si_code=CLD_EXITED, si_pid={c}, si_uid=1000, si_status=0, si_utime=0, si_stime=0}} ---"
                ),
            );
        }
        if self.finish {
            line(p, ts(), &format!("exit_group({}) = ?", self.exit_code));
            line(p, ts(), &format!("+++ exited with {} +++", self.exit_code));
        }
        out
    }

    pub fn load(&self) -> Loaded {
        load_text(&self.text())
    }
}
