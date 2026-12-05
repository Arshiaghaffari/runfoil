//! Report inputs and the validated report context.

use std::collections::BTreeMap;

use runfoil_analysis::{Diagnosis, Graph};
use runfoil_compare::{BaselineComparison, Diff, Fingerprint};
use runfoil_core::EvidenceDocument;
use runfoil_core::limits::AnalysisLimits;
use runfoil_evidence::{CheckStatus, LoadedEvidence, VerificationStatus, VerifyReport};
use runfoil_runtime::Runtime;
use serde::Serialize;

use crate::error::ReportError;
use crate::model::{Report, build_report};
use crate::util::to_u64;

/// Verified (or explicitly unverified) evidence as handed to presentation.
#[derive(Debug, Clone, Copy)]
pub struct EvidenceInput<'a> {
    /// The document parsed from exactly the bytes that were verified.
    pub doc: &'a EvidenceDocument,
    /// Lowercase hex SHA-256 of those evidence bytes.
    pub evidence_sha256: &'a str,
    /// Length of those evidence bytes.
    pub evidence_bytes: u64,
    /// Verification report of those bytes (`runfoil-verify/1`).
    pub verify: &'a VerifyReport,
    /// Verified, or explicitly allowed unverified (no manifest).
    pub status: VerificationStatus,
}

impl<'a> EvidenceInput<'a> {
    /// Borrows the parts of a [`LoadedEvidence`].
    pub fn from_loaded(loaded: &'a LoadedEvidence) -> Self {
        Self {
            doc: &loaded.doc,
            evidence_sha256: &loaded.sha256,
            evidence_bytes: loaded.bytes,
            verify: &loaded.report,
            status: loaded.status,
        }
    }

    /// Checks that the verification report describes these bytes and supports `status`.
    ///
    /// # Errors
    ///
    /// [`ReportError::VerificationFailed`] when integrity or structure failed;
    /// [`ReportError::VerificationMismatch`] or [`ReportError::CaptureMismatch`] when the
    /// report describes other bytes, another capture, or does not support the claimed
    /// status.
    pub fn validate(&self) -> Result<(), ReportError> {
        let v = self.verify;
        if v.structure.status != CheckStatus::Pass || v.integrity.status == CheckStatus::Fail {
            return Err(ReportError::VerificationFailed);
        }
        if v.evidence.sha256.as_deref() != Some(self.evidence_sha256) {
            return Err(ReportError::VerificationMismatch {
                detail: "the verified digest differs from the evidence digest",
            });
        }
        if v.evidence.bytes != Some(self.evidence_bytes) {
            return Err(ReportError::VerificationMismatch {
                detail: "the verified length differs from the evidence length",
            });
        }
        if v.capture_id.as_deref() != Some(self.doc.capture.capture_id.as_str()) {
            return Err(ReportError::CaptureMismatch {
                component: "verification report",
            });
        }
        match self.status {
            VerificationStatus::Verified => {
                if !v.is_pass() || v.integrity.status != CheckStatus::Pass {
                    return Err(ReportError::VerificationMismatch {
                        detail: "status verified requires passing integrity and structure",
                    });
                }
            }
            VerificationStatus::Unverified => {
                if v.manifest.present || v.integrity.status != CheckStatus::NotChecked {
                    return Err(ReportError::VerificationMismatch {
                        detail: "status unverified is only valid when no manifest exists",
                    });
                }
            }
        }
        Ok(())
    }
}

/// Size summary of a `runfoil-graph/1` document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GraphSummary {
    /// Capture the graph was derived from.
    pub capture_id: String,
    /// Number of nodes.
    pub nodes: u64,
    /// Number of edges.
    pub edges: u64,
    /// Nodes per kind (`process`, `file`, ...).
    pub nodes_by_kind: BTreeMap<String, u64>,
    /// Edges per kind (`opened`, `spawned`, ...).
    pub edges_by_kind: BTreeMap<String, u64>,
    /// Edges per relation (`direct`, `derived`, `correlated`, `unknown`).
    pub edges_by_relation: BTreeMap<String, u64>,
    /// True when a graph limit omitted nodes or edges.
    pub truncated: bool,
    /// Graph note codes.
    pub notes: Vec<String>,
}

impl GraphSummary {
    /// Summarizes `graph`.
    pub fn from_graph(graph: &Graph) -> Self {
        let mut nodes_by_kind = BTreeMap::new();
        for n in &graph.nodes {
            let e: &mut u64 = nodes_by_kind
                .entry(n.kind.as_str().to_string())
                .or_default();
            *e = e.saturating_add(1);
        }
        let mut edges_by_kind = BTreeMap::new();
        let mut edges_by_relation = BTreeMap::new();
        for e in &graph.edges {
            let k: &mut u64 = edges_by_kind
                .entry(e.kind.as_str().to_string())
                .or_default();
            *k = k.saturating_add(1);
            let r: &mut u64 = edges_by_relation
                .entry(crate::util::name(&e.relation))
                .or_default();
            *r = r.saturating_add(1);
        }
        Self {
            capture_id: graph.capture_id.clone(),
            nodes: to_u64(graph.nodes.len()),
            edges: to_u64(graph.edges.len()),
            nodes_by_kind,
            edges_by_kind,
            edges_by_relation,
            truncated: graph.truncated,
            notes: graph.notes.clone(),
        }
    }
}

/// Everything a report is built from.
#[derive(Debug, Clone)]
pub struct ReportInput<'a> {
    /// The evidence and its verification.
    pub evidence: EvidenceInput<'a>,
    /// `runfoil_runtime::reconstruct(doc, &limits)`.
    pub runtime: &'a Runtime,
    /// `runfoil_analysis::diagnose(doc, runtime, &limits)`.
    pub diagnosis: &'a Diagnosis,
    /// Optional graph summary ([`GraphSummary::from_graph`]).
    pub graph: Option<GraphSummary>,
    /// Optional comparison of this capture (the observed run) with a baseline.
    pub baseline: Option<&'a BaselineComparison>,
    /// Optional semantic diff in which this capture is the left or the right side.
    pub diff: Option<&'a Diff>,
    /// Optional fingerprint of this capture.
    pub fingerprint: Option<&'a Fingerprint>,
    /// Rendering bounds (`max_rendered_findings`, `max_refs_per_finding`).
    pub limits: AnalysisLimits,
}

impl<'a> ReportInput<'a> {
    /// Input with the mandatory parts and default limits; optional parts are `None`.
    pub fn new(
        evidence: EvidenceInput<'a>,
        runtime: &'a Runtime,
        diagnosis: &'a Diagnosis,
    ) -> Self {
        Self {
            evidence,
            runtime,
            diagnosis,
            graph: None,
            baseline: None,
            diff: None,
            fingerprint: None,
            limits: AnalysisLimits::default(),
        }
    }
}

/// A validated report input plus the report model built from it once.
///
/// All renderers take a `&ReportContext`, so every output describes the same content.
#[derive(Debug, Clone)]
pub struct ReportContext<'a> {
    input: ReportInput<'a>,
    report: Report,
}

impl<'a> ReportContext<'a> {
    /// Validates `input` and builds the report model.
    ///
    /// # Errors
    ///
    /// * [`ReportError::VerificationFailed`] / [`ReportError::VerificationMismatch`] — see
    ///   [`EvidenceInput::validate`];
    /// * [`ReportError::CaptureMismatch`] when the diagnosis, runtime, graph, diff, baseline
    ///   comparison or fingerprint was derived from another capture (a diff must have this
    ///   capture on one side; a baseline comparison must observe this capture). The runtime
    ///   check compares [`Runtime::capture_id`] with the document's capture ID exactly, and
    ///   also requires its process list and operations to fit this document.
    pub fn new(input: ReportInput<'a>) -> Result<Self, ReportError> {
        input.evidence.validate()?;
        let cap = input.evidence.doc.capture.capture_id.as_str();
        if input.diagnosis.capture_id != cap {
            return Err(ReportError::CaptureMismatch {
                component: "diagnosis",
            });
        }
        // The runtime state names the capture it was derived from. Capture IDs bind the raw
        // input digest, the parse limits and the redaction policy, so equal IDs mean equal
        // event numbering; a runtime of any other capture, even a structurally identical
        // one (same processes and event count), is refused here.
        if input.runtime.capture_id != cap {
            return Err(ReportError::CaptureMismatch {
                component: "runtime state",
            });
        }
        // Consistency with this document: one process entry per record, in order, and no
        // operation beyond the last event.
        let doc = input.evidence.doc;
        if input.runtime.processes.len() != doc.processes.len()
            || input
                .runtime
                .processes
                .iter()
                .zip(&doc.processes)
                .any(|(a, b)| a.id != b.id)
            || input
                .runtime
                .ops
                .last()
                .is_some_and(|op| op.event_index >= doc.events.len())
        {
            return Err(ReportError::CaptureMismatch {
                component: "runtime state",
            });
        }
        if input.graph.as_ref().is_some_and(|g| g.capture_id != cap) {
            return Err(ReportError::CaptureMismatch { component: "graph" });
        }
        if input
            .diff
            .is_some_and(|d| d.left.capture_id != cap && d.right.capture_id != cap)
        {
            return Err(ReportError::CaptureMismatch { component: "diff" });
        }
        if input.baseline.is_some_and(|b| b.observed.capture_id != cap) {
            return Err(ReportError::CaptureMismatch {
                component: "baseline comparison",
            });
        }
        if input.fingerprint.is_some_and(|f| f.capture_id != cap) {
            return Err(ReportError::CaptureMismatch {
                component: "fingerprint",
            });
        }
        let report = build_report(&input);
        Ok(Self { input, report })
    }

    /// The validated input.
    pub fn input(&self) -> &ReportInput<'a> {
        &self.input
    }

    /// The report model shared by every renderer.
    pub fn report(&self) -> &Report {
        &self.report
    }

    /// The evidence document.
    pub fn doc(&self) -> &'a EvidenceDocument {
        self.input.evidence.doc
    }
}
