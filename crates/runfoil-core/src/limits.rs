//! Resource limits. Parse limits are persisted in evidence; analysis limits bound derived
//! structures and rendering and are reported where they truncate output.

use serde::{Deserialize, Serialize};

/// Hard ceiling on [`ParseLimits::max_elements`]: the most arguments per call and elements
/// per argument container (array, structure, function-like form, flag set) that evidence may
/// hold, whatever its own limits say. Equal to `runfoil_evidence::MAX_ARG_ELEMENTS`, which
/// `verify` enforces as a schema rule. Importers lower a larger `max_elements` to it
/// ([`ParseLimits::clamped`]).
pub const MAX_ARG_ELEMENTS: u32 = 65_536;

/// Hard ceiling on [`ParseLimits::max_string_bytes`]: the longest string, in bytes, that
/// evidence may hold anywhere in an event's arguments (including the hex text of a
/// non-UTF-8 `bytes` argument, which therefore keeps at most half as many bytes). Equal to
/// `runfoil_evidence::MAX_ARG_STRING_BYTES`, which `verify` enforces as a schema rule.
/// Importers lower a larger `max_string_bytes` to it ([`ParseLimits::clamped`]).
pub const MAX_ARG_STRING_BYTES: u32 = 1 << 20;

/// Limits enforced while parsing raw trace input. Persisted in the evidence document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParseLimits {
    /// Maximum raw input bytes consumed. Default 256 MiB.
    pub max_input_bytes: u64,
    /// Maximum bytes in one line; longer lines are dropped (counted). Default 64 KiB.
    pub max_line_bytes: u64,
    /// Maximum stored events. Default 2,000,000.
    pub max_events: u64,
    /// Maximum simultaneously outstanding unfinished calls. Default 65,536.
    pub max_pending_calls: u64,
    /// Maximum process instances. Default 65,536.
    pub max_processes: u64,
    /// Maximum nesting depth of arrays/structs/calls. Default 16.
    pub max_nesting: u32,
    /// Maximum arguments per call and elements per array/struct. Default 64.
    pub max_elements: u32,
    /// Maximum decoded bytes kept per string. Default 4096.
    pub max_string_bytes: u32,
    /// Maximum warnings retained (all are counted). Default 100.
    pub max_warnings: u32,
    /// Budget for the serialized evidence document in bytes. Parsing stops (stop reason
    /// `limit_max_evidence_bytes`) before the stored events would make the persisted
    /// evidence exceed it, so import never writes evidence that the analysis commands'
    /// read limit (1 GiB) refuses. Default 768 MiB.
    pub max_evidence_bytes: u64,
}

impl Default for ParseLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 256 * 1024 * 1024,
            max_line_bytes: 64 * 1024,
            max_events: 2_000_000,
            max_pending_calls: 65_536,
            max_processes: 65_536,
            max_nesting: 16,
            max_elements: 64,
            max_string_bytes: 4096,
            max_warnings: 100,
            max_evidence_bytes: 768 * 1024 * 1024,
        }
    }
}

impl ParseLimits {
    /// These limits with `max_elements` lowered to [`MAX_ARG_ELEMENTS`] and
    /// `max_string_bytes` lowered to [`MAX_ARG_STRING_BYTES`] when they exceed them; every
    /// other field is unchanged. The strace importer parses with, and records, the clamped
    /// limits, so evidence never declares argument bounds that the format itself rejects.
    pub fn clamped(&self) -> Self {
        Self {
            max_elements: self.max_elements.min(MAX_ARG_ELEMENTS),
            max_string_bytes: self.max_string_bytes.min(MAX_ARG_STRING_BYTES),
            ..self.clone()
        }
    }
}

/// Limits on derived structures and rendering. Not persisted in evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnalysisLimits {
    /// Maximum descriptors tracked per process instance. Default 65,536.
    pub max_fds_per_process: u64,
    /// Maximum unique graph nodes. Default 100,000.
    pub max_graph_nodes: u64,
    /// Maximum unique graph edges. Default 500,000.
    pub max_graph_edges: u64,
    /// Maximum findings/diagnoses rendered. Default 200.
    pub max_rendered_findings: u32,
    /// Maximum supporting event IDs listed per finding. Default 50.
    pub max_refs_per_finding: u32,
    /// Maximum normalized behaviors per capture. Default 200,000.
    pub max_behaviors: u64,
}

impl Default for AnalysisLimits {
    fn default() -> Self {
        Self {
            max_fds_per_process: 65_536,
            max_graph_nodes: 100_000,
            max_graph_edges: 500_000,
            max_rendered_findings: 200,
            max_refs_per_finding: 50,
            max_behaviors: 200_000,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamped_lowers_only_the_argument_bounds() {
        let d = ParseLimits::default();
        assert_eq!(d.clamped(), d);
        let at = ParseLimits {
            max_elements: MAX_ARG_ELEMENTS,
            max_string_bytes: MAX_ARG_STRING_BYTES,
            ..ParseLimits::default()
        };
        assert_eq!(at.clamped(), at);
        let over = ParseLimits {
            max_elements: u32::MAX,
            max_string_bytes: MAX_ARG_STRING_BYTES + 1,
            max_nesting: u32::MAX,
            max_line_bytes: u64::MAX,
            ..ParseLimits::default()
        };
        let c = over.clamped();
        assert_eq!(c.max_elements, MAX_ARG_ELEMENTS);
        assert_eq!(c.max_string_bytes, MAX_ARG_STRING_BYTES);
        assert_eq!(
            c,
            ParseLimits {
                max_elements: MAX_ARG_ELEMENTS,
                max_string_bytes: MAX_ARG_STRING_BYTES,
                ..over
            }
        );
        assert_eq!(MAX_ARG_ELEMENTS, 65_536);
        assert_eq!(MAX_ARG_STRING_BYTES, 1_048_576);
    }
}
