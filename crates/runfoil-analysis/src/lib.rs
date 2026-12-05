//! Runfoil analysis: the process/resource graph, the rule catalog and the diagnosis engine.
//!
//! Everything here is derived on demand from an [`EvidenceDocument`] and the
//! [`Runtime`](runfoil_runtime::Runtime) reconstructed from it; nothing is persisted in the
//! evidence. Every derived statement cites event IDs of the document.
//!
//! * [`graph`] builds the `runfoil-graph/1` process and resource graph (JSON and Graphviz
//!   DOT, every DOT string escaped with [`runfoil_core::text::escape_dot`]).
//! * [`rules`] holds the static rule catalog (`runfoil-rules/1`): stable IDs, versions,
//!   prerequisites, outcome requirements, severity, default confidence, benign explanations,
//!   limitations and next steps. ATT&CK mappings are deliberately omitted (they cannot be
//!   verified offline).
//! * [`diagnosis`] evaluates the rules and produces the ranked `runfoil-diagnosis/1`
//!   document: findings with exact observations, outcomes, supporting event IDs,
//!   assumptions, alternatives, missing context, next steps and grouped symptoms. Root-cause
//!   language is used only where the evidence supports it (see `docs/DETECTION_ENGINE.md`).
//!
//! All output ordering is deterministic for identical input, and every collection is
//! bounded by [`AnalysisLimits`](runfoil_core::limits::AnalysisLimits).
//!
//! [`EvidenceDocument`]: runfoil_core::EvidenceDocument
#![forbid(unsafe_code)]

mod classify;
pub mod diagnosis;
pub mod graph;
pub mod rules;
mod util;

pub use diagnosis::{Diagnosis, Finding, diagnose};
pub use graph::Graph;
pub use rules::{RuleMeta, catalog};
