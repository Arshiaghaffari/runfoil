//! Shared helpers for the integration tests: build verified (or explicitly unverified)
//! evidence from strace text or from a document, run the real runtime/analysis/compare
//! crates, and assemble report contexts.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::path::PathBuf;

use runfoil_analysis::{Diagnosis, Graph, diagnose, graph};
use runfoil_compare::{
    Baseline, BaselineComparison, BaselineInput, Diff, Fingerprint, ManifestStatus,
    NormalizationOptions, Side,
};
use runfoil_core::EvidenceDocument;
use runfoil_core::digest::sha256_hex;
use runfoil_core::limits::AnalysisLimits;
use runfoil_evidence::{
    VerificationStatus, VerifyReport, build_manifest, serialize_evidence, serialize_manifest,
    verify_bytes,
};
use runfoil_report::{EvidenceInput, GraphSummary, ReportContext, ReportInput};
use runfoil_runtime::{Runtime, reconstruct};
use runfoil_strace::{ImportOptions, import_bytes};

/// Dummy privacy marker injected into fixtures.
pub const SECRET: &str = "RUNFOIL_DUMMY_SECRET_7f3a9c";

/// Name used to check that nothing depends on the demo application's name.
pub const RENAMED: &str = "quillpad";

/// Evidence file name used for manifests.
pub const EVIDENCE_NAME: &str = "evidence.json";

pub fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/acceptance")
}

pub fn fixture(name: &str) -> String {
    let p = fixture_dir().join(name);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

pub fn repo_path(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

/// Imports strace text with default options (reproducible: no creation time).
pub fn import(text: &str) -> EvidenceDocument {
    import_bytes(text.as_bytes(), &ImportOptions::default())
}

/// Evidence plus everything derived from it, owned.
pub struct Bundle {
    pub doc: EvidenceDocument,
    pub bytes: Vec<u8>,
    pub sha: String,
    pub verify: VerifyReport,
    pub status: VerificationStatus,
    pub runtime: Runtime,
    pub diagnosis: Diagnosis,
    pub graph: Graph,
    pub limits: AnalysisLimits,
}

impl Bundle {
    /// Verified evidence (with a manifest) from a document.
    pub fn verified(doc: EvidenceDocument) -> Self {
        Self::build(doc, true, AnalysisLimits::default())
    }

    /// Verified evidence with custom limits.
    pub fn verified_with(doc: EvidenceDocument, limits: AnalysisLimits) -> Self {
        Self::build(doc, true, limits)
    }

    /// Unverified evidence (no manifest, explicitly allowed).
    pub fn unverified(doc: EvidenceDocument) -> Self {
        Self::build(doc, false, AnalysisLimits::default())
    }

    /// Verified evidence imported from strace text.
    pub fn from_text(text: &str) -> Self {
        Self::verified(import(text))
    }

    fn build(doc: EvidenceDocument, with_manifest: bool, limits: AnalysisLimits) -> Self {
        let bytes = serialize_evidence(&doc);
        let sha = sha256_hex(&bytes);
        let manifest = serialize_manifest(&build_manifest(&bytes, &doc, EVIDENCE_NAME));
        let verify = if with_manifest {
            verify_bytes(
                &bytes,
                EVIDENCE_NAME,
                Some(&manifest),
                Some("evidence.json.manifest.json"),
            )
        } else {
            verify_bytes(&bytes, EVIDENCE_NAME, None, None)
        };
        if with_manifest {
            assert!(
                verify.is_pass(),
                "fixture evidence must verify: {:#?}",
                verify.errors
            );
        }
        let status = if with_manifest {
            VerificationStatus::Verified
        } else {
            VerificationStatus::Unverified
        };
        let runtime = reconstruct(&doc, &limits);
        let diagnosis = diagnose(&doc, &runtime, &limits);
        let graph = graph::build(&doc, &runtime, &limits);
        Self {
            doc,
            bytes,
            sha,
            verify,
            status,
            runtime,
            diagnosis,
            graph,
            limits,
        }
    }

    pub fn evidence(&self) -> EvidenceInput<'_> {
        EvidenceInput {
            doc: &self.doc,
            evidence_sha256: &self.sha,
            evidence_bytes: u64::try_from(self.bytes.len()).unwrap(),
            verify: &self.verify,
            status: self.status,
        }
    }

    pub fn input(&self) -> ReportInput<'_> {
        let mut i = ReportInput::new(self.evidence(), &self.runtime, &self.diagnosis);
        i.graph = Some(GraphSummary::from_graph(&self.graph));
        i.limits = self.limits.clone();
        i
    }

    pub fn ctx(&self) -> ReportContext<'_> {
        ReportContext::new(self.input()).unwrap()
    }

    pub fn fingerprint(&self) -> Fingerprint {
        runfoil_compare::fingerprint(
            &self.doc,
            &self.runtime,
            &NormalizationOptions::default(),
            &self.limits,
        )
    }

    pub fn side(&self) -> Side<'_> {
        Side {
            doc: &self.doc,
            runtime: &self.runtime,
        }
    }

    pub fn baseline_input(&self) -> BaselineInput<'_> {
        BaselineInput {
            doc: &self.doc,
            runtime: &self.runtime,
            evidence_sha256: &self.sha,
            manifest: ManifestStatus::Verified,
        }
    }
}

/// Semantic diff `left` → `right`.
pub fn diff(left: &Bundle, right: &Bundle) -> Diff {
    runfoil_compare::diff(
        left.side(),
        right.side(),
        &NormalizationOptions::default(),
        &AnalysisLimits::default(),
    )
}

/// Baseline from `sources`, compared with `observed`.
pub fn baseline_compare(sources: &[&Bundle], observed: &Bundle) -> (Baseline, BaselineComparison) {
    let inputs: Vec<BaselineInput<'_>> = sources.iter().map(|b| b.baseline_input()).collect();
    let opts = NormalizationOptions::default();
    let limits = AnalysisLimits::default();
    let baseline = runfoil_compare::create(&inputs, "known-good", &opts, None, &limits).unwrap();
    let cmp = runfoil_compare::compare(&baseline, &observed.doc, &observed.runtime, &opts, &limits)
        .unwrap();
    (baseline, cmp)
}

/// A full context for `observed` with diff (good → observed), baseline comparison and
/// fingerprint attached.
pub struct Full {
    pub good: Bundle,
    pub observed: Bundle,
    pub diff: Diff,
    pub comparison: BaselineComparison,
    pub fingerprint: Fingerprint,
}

impl Full {
    pub fn new(good_text: &str, observed_text: &str) -> Self {
        let good = Bundle::from_text(good_text);
        let observed = Bundle::from_text(observed_text);
        let diff = diff(&good, &observed);
        let (_, comparison) = baseline_compare(&[&good], &observed);
        let fingerprint = observed.fingerprint();
        Self {
            good,
            observed,
            diff,
            comparison,
            fingerprint,
        }
    }

    pub fn ctx(&self) -> ReportContext<'_> {
        let mut i = self.observed.input();
        i.diff = Some(&self.diff);
        i.baseline = Some(&self.comparison);
        i.fingerprint = Some(&self.fingerprint);
        ReportContext::new(i).unwrap()
    }
}

/// Every output of a context, concatenated with labels (for whole-output scans).
pub fn all_outputs(ctx: &ReportContext<'_>) -> Vec<(&'static str, String)> {
    let mut v = vec![
        ("text", runfoil_report::render_text(ctx)),
        ("markdown", runfoil_report::render_markdown(ctx)),
        ("html", runfoil_report::render_html(ctx)),
        ("report_json", runfoil_report::report_json(ctx)),
        ("export", runfoil_report::export_jsonl(ctx)),
    ];
    let ev = ctx.input().evidence;
    let summary = runfoil_report::inspect(&ev, None).unwrap();
    v.push((
        "inspect_text",
        runfoil_report::render_inspect_text(&summary),
    ));
    v.push(("inspect_json", runfoil_report::inspect_json(&summary)));
    for e in &ctx.doc().events {
        let one = runfoil_report::inspect(&ev, Some(&e.id)).unwrap();
        v.push((
            "inspect_event_text",
            runfoil_report::render_inspect_text(&one),
        ));
        v.push(("inspect_event_json", runfoil_report::inspect_json(&one)));
    }
    v
}

/// Removes Markdown backslash escapes (`\x` → `x` for ASCII punctuation).
pub fn md_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\'
            && let Some(&n) = chars.peek()
            && n.is_ascii_punctuation()
        {
            out.push(n);
            chars.next();
            continue;
        }
        out.push(c);
    }
    out
}

/// Parses every JSONL line into a JSON value (panics with the line number on failure).
pub fn jsonl(s: &str) -> Vec<serde_json::Value> {
    assert!(s.ends_with('\n'), "export must end with a newline");
    s.lines()
        .enumerate()
        .map(|(i, l)| {
            serde_json::from_str(l).unwrap_or_else(|e| panic!("line {}: {e}: {l}", i + 1))
        })
        .collect()
}
