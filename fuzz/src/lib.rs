//! Shared configuration for the Runfoil fuzz targets (see `fuzz/README.md`).
//!
//! The targets use deliberately small limits so that every input stays fast and the
//! limit-handling paths (dropped lines, pending-call and process caps, the evidence budget,
//! descriptor and graph bounds, behavior caps) are reached often. The reference capture is
//! the synthetic `fixtures/acceptance/notewell-good.strace` fixture and the evidence file the
//! release CLI wrote for it (`fuzz/seeds/evidence_parse/notewell-good.json`).
#![forbid(unsafe_code)]

use std::sync::OnceLock;

use runfoil_compare::{
    Fingerprint, NormalizationOptions, Normalized, fingerprint_normalized, normalize,
};
use runfoil_core::limits::{AnalysisLimits, ParseLimits};
use runfoil_core::{Arg, EvidenceDocument};
use runfoil_runtime::{Runtime, reconstruct};
use runfoil_strace::{ImportOptions, import_bytes};

/// Evidence bytes written by `runfoil import strace` for the reference fixture.
pub const REFERENCE_EVIDENCE: &[u8] = include_bytes!("../seeds/evidence_parse/notewell-good.json");
/// The file name those bytes were written under (recorded in the reference manifest).
pub const REFERENCE_EVIDENCE_NAME: &str = "notewell-good.json";
/// The manifest the CLI wrote for [`REFERENCE_EVIDENCE`].
pub const REFERENCE_MANIFEST: &[u8] =
    include_bytes!("../seeds/manifest_parse/notewell-good.json.manifest.json");
/// The manifest's file name.
pub const REFERENCE_MANIFEST_NAME: &str = "notewell-good.json.manifest.json";
/// The reference strace fixture.
pub const REFERENCE_STRACE: &[u8] =
    include_bytes!("../../fixtures/acceptance/notewell-good.strace");
/// The reference fixture's file name (recorded as `capture.source.name`).
pub const REFERENCE_STRACE_NAME: &str = "notewell-good.strace";

/// Every combination of the two normalization options, in a fixed order.
pub const ALL_OPTIONS: [NormalizationOptions; 4] = [
    NormalizationOptions {
        keep_temp_paths: false,
        count_multiplicity: false,
    },
    NormalizationOptions {
        keep_temp_paths: false,
        count_multiplicity: true,
    },
    NormalizationOptions {
        keep_temp_paths: true,
        count_multiplicity: false,
    },
    NormalizationOptions {
        keep_temp_paths: true,
        count_multiplicity: true,
    },
];

/// Index of `opts` in [`ALL_OPTIONS`].
pub fn options_index(opts: &NormalizationOptions) -> usize {
    usize::from(opts.count_multiplicity) + 2 * usize::from(opts.keep_temp_paths)
}

/// Evidence budget of [`parse_limits`]: 1 MiB.
///
/// Small enough that a strace input within the fuzzing length bound (`-max_len=16384` for
/// `strace_import` and `pipeline`) can reach it: deeply nested, wide arguments amplify each
/// input byte into dozens of bytes of pretty JSON
/// (`seeds/strace_import/evidence-budget.strace` stops on it). Large enough that the
/// `max_events` limit of [`parse_limits`] (1024 events of at least about 660 bytes
/// each) is still reached first by small events, also within that length bound.
pub const FUZZ_MAX_EVIDENCE_BYTES: u64 = 1024 * 1024;

/// Small parser limits used by every target that imports strace text.
pub fn parse_limits() -> ParseLimits {
    ParseLimits {
        max_input_bytes: 64 * 1024,
        max_line_bytes: 4096,
        // At most 1024 so that `max_events` is reached before FUZZ_MAX_EVIDENCE_BYTES.
        max_events: 1024,
        max_pending_calls: 32,
        max_processes: 64,
        max_nesting: 8,
        max_elements: 32,
        max_string_bytes: 256,
        max_warnings: 16,
        max_evidence_bytes: FUZZ_MAX_EVIDENCE_BYTES,
    }
}

/// Small analysis limits used by every target that reconstructs or normalizes.
pub fn analysis_limits() -> AnalysisLimits {
    AnalysisLimits {
        max_fds_per_process: 64,
        max_graph_nodes: 256,
        max_graph_edges: 1024,
        max_rendered_findings: 32,
        max_refs_per_finding: 8,
        max_behaviors: 512,
    }
}

/// Import options with [`parse_limits`], default redaction and no clock.
pub fn import_options() -> ImportOptions {
    ImportOptions {
        limits: parse_limits(),
        ..ImportOptions::default()
    }
}

/// The reference capture, reconstructed and normalized once per process.
pub struct Reference {
    /// Imported reference document.
    pub doc: EvidenceDocument,
    /// Its runtime state.
    pub runtime: Runtime,
    /// Normalized with each entry of [`ALL_OPTIONS`].
    pub normalized: Vec<Normalized>,
    /// Fingerprints of `normalized`, same order.
    pub fingerprints: Vec<Fingerprint>,
}

/// The lazily built [`Reference`].
pub fn reference() -> &'static Reference {
    static REFERENCE: OnceLock<Reference> = OnceLock::new();
    REFERENCE.get_or_init(|| {
        let limits = analysis_limits();
        let doc = import_bytes(REFERENCE_STRACE, &import_options());
        let runtime = reconstruct(&doc, &limits);
        let normalized: Vec<Normalized> = ALL_OPTIONS
            .iter()
            .map(|o| normalize(&doc, &runtime, o, &limits))
            .collect();
        let fingerprints = normalized.iter().map(fingerprint_normalized).collect();
        Reference {
            doc,
            runtime,
            normalized,
            fingerprints,
        }
    })
}

/// The largest extents found in an argument list (see [`arg_extent`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ArgExtent {
    /// Most elements of any array: the argument list itself, `array` and `struct` members,
    /// `call` arguments and `flags` names.
    pub elements: usize,
    /// Most UTF-8 bytes of any string value.
    pub string_bytes: usize,
}

/// Measures `args` the way the evidence parser's argument ceilings
/// (`runfoil_evidence::MAX_ARG_ELEMENTS`, `MAX_ARG_STRING_BYTES`) count: elements of every
/// array and decoded bytes of every string in the subtree. Iterative, so any nesting depth
/// is safe.
pub fn arg_extent(args: &[Arg]) -> ArgExtent {
    fn string(s: &str, ext: &mut ArgExtent) {
        ext.string_bytes = ext.string_bytes.max(s.len());
    }
    let mut ext = ArgExtent {
        elements: args.len(),
        string_bytes: 0,
    };
    let mut stack: Vec<&Arg> = args.iter().collect();
    while let Some(a) = stack.pop() {
        match a {
            Arg::Int { .. } => {}
            Arg::Num { v }
            | Arg::Hex { v }
            | Arg::Str { v, .. }
            | Arg::Sym { v }
            | Arg::Expr { v } => string(v, &mut ext),
            Arg::Bytes { hex, .. } => string(hex, &mut ext),
            Arg::Flags { v } => {
                ext.elements = ext.elements.max(v.len());
                for s in v {
                    string(s, &mut ext);
                }
            }
            Arg::Fd { path, .. } => string(path, &mut ext),
            Arg::Array { v, .. } => {
                ext.elements = ext.elements.max(v.len());
                stack.extend(v.iter());
            }
            Arg::Struct { v, .. } => {
                ext.elements = ext.elements.max(v.len());
                for f in v {
                    if let Some(k) = &f.k {
                        string(k, &mut ext);
                    }
                    stack.push(&f.v);
                }
            }
            Arg::Call { name, args } => {
                string(name, &mut ext);
                ext.elements = ext.elements.max(args.len());
                stack.extend(args.iter());
            }
            Arg::InOut { before, after } => {
                stack.push(before);
                stack.push(after);
            }
            Arg::Omitted { note } => {
                if let Some(n) = note {
                    string(n, &mut ext);
                }
            }
            Arg::Redacted { reason, .. } => string(reason, &mut ext),
        }
    }
    ext
}

/// A reader that hands out the input in small chunks of varying size (1 to 13 bytes), so
/// the chunked import path crosses line and token boundaries everywhere.
pub struct ChunkedReader<'a> {
    data: &'a [u8],
    step: usize,
}

impl<'a> ChunkedReader<'a> {
    /// Wraps `data`.
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, step: 0 }
    }
}

impl std::io::Read for ChunkedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.step = self.step % 13 + 1;
        let n = self.step.min(buf.len()).min(self.data.len());
        let (head, tail) = self.data.split_at(n);
        buf[..n].copy_from_slice(head);
        self.data = tail;
        Ok(n)
    }
}

#[cfg(test)]
mod tests;
