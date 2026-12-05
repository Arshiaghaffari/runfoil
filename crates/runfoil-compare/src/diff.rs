//! Semantic diff (`runfoil-diff/1`) of two normalized captures.

use std::collections::{BTreeMap, BTreeSet};

use runfoil_core::Completeness;
use runfoil_core::ids::qualify;
use runfoil_core::limits::AnalysisLimits;
use runfoil_core::version::{DIFF_FORMAT, DIFF_FORMAT_VERSION, NORMALIZATION_PROFILE};
use runfoil_core::{EvidenceDocument, Outcome};
use runfoil_runtime::Runtime;
use serde::{Deserialize, Serialize};

use crate::behavior::{Behavior, BehaviorKind, CoverageNote, Normalized, OpClass, Variant};
use crate::codec::to_json_bytes;
use crate::error::CompareError;
use crate::normalize::normalize;
use crate::options::NormalizationOptions;

/// Field names of the matching key, in key order.
pub const MATCHING_KEY: [&str; 4] = ["kind", "actor", "op", "target"];

/// One input of a diff: an evidence document and the runtime state reconstructed from it.
#[derive(Debug, Clone, Copy)]
pub struct Side<'a> {
    /// Evidence document (callers load it with verification).
    pub doc: &'a EvidenceDocument,
    /// `runfoil_runtime::reconstruct(doc, limits)`.
    pub runtime: &'a Runtime,
}

/// Summary of one diff input.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffSide {
    /// Capture ID (reference qualifier; never a cross-capture identity).
    pub capture_id: String,
    /// Events in the document.
    pub event_count: u64,
    /// Completeness copied from the document.
    pub completeness: Completeness,
    /// True when absences on this side are coverage-limited.
    pub partial: bool,
    /// True when `max_behaviors` was reached on this side.
    pub truncated: bool,
    /// Distinct matching keys.
    pub behavior_count: u64,
    /// Coverage notes explaining `partial`.
    pub notes: Vec<CoverageNote>,
}

/// One outcome of a behavior on one side, with qualified event references.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VariantRef {
    /// Observation outcome.
    pub outcome: Outcome,
    /// Errno name, when recorded.
    pub errno: Option<String>,
    /// Number of operations (informational unless `count_multiplicity`).
    pub count: u64,
    /// Qualified event references `<capture_id>:e<N>` into that side's evidence.
    pub events: Vec<String>,
    /// Supporting events not listed because of the reference bound.
    pub events_omitted: u64,
}

impl VariantRef {
    /// Qualifies a normalized variant with its capture ID.
    pub fn from_variant(v: &Variant, capture_id: &str) -> Self {
        Self {
            outcome: v.outcome,
            errno: v.errno.clone(),
            count: v.count,
            events: v.events.iter().map(|e| qualify(capture_id, e)).collect(),
            events_omitted: v.events_omitted,
        }
    }
}

/// An added, removed or modified behavior.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    /// Behavior kind.
    pub kind: BehaviorKind,
    /// Actor role.
    pub actor: String,
    /// Operation class.
    pub op: OpClass,
    /// Normalized target.
    pub target: String,
    /// Outcomes on the left side; `None` when the key is absent there (added).
    pub left: Option<Vec<VariantRef>>,
    /// Outcomes on the right side; `None` when the key is absent there (removed).
    pub right: Option<Vec<VariantRef>>,
    /// Exec detail: redacted, bounded argv (right side when present, else left).
    pub argv: Option<Vec<String>>,
    /// True when the change may be explained by missing coverage on a partial side.
    pub coverage_limited: bool,
    /// Fixed explanation when `coverage_limited`.
    pub explanation: Option<String>,
}

/// Exit statuses per role on both sides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExitComparison {
    /// Normalized role.
    pub role: String,
    /// Statuses on the left side (empty when the role is absent).
    pub left: Vec<String>,
    /// Statuses on the right side (empty when the role is absent).
    pub right: Vec<String>,
    /// True when the two status sets differ.
    pub changed: bool,
}

/// Change counts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffSummary {
    /// Keys only on the right.
    pub added: u64,
    /// Keys only on the left.
    pub removed: u64,
    /// Keys on both sides with different outcomes/errnos (or counts when counting).
    pub modified: u64,
    /// Keys on both sides with identical outcomes/errnos (and counts when counting).
    pub unchanged: u64,
    /// Changes flagged `coverage_limited`.
    pub coverage_limited: u64,
}

/// A `runfoil-diff/1` document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diff {
    /// Always `runfoil-diff`.
    pub format: String,
    /// Always 1.
    pub format_version: u32,
    /// Normalization profile.
    pub profile: String,
    /// Normalization options used for both sides.
    pub options: NormalizationOptions,
    /// Matching key fields: `kind`, `actor`, `op`, `target`.
    pub matching_key: Vec<String>,
    /// Left input.
    pub left: DiffSide,
    /// Right input.
    pub right: DiffSide,
    /// Counts.
    pub summary: DiffSummary,
    /// Keys only on the right, sorted by key.
    pub added: Vec<Change>,
    /// Keys only on the left, sorted by key.
    pub removed: Vec<Change>,
    /// Keys on both sides that differ, sorted by key.
    pub modified: Vec<Change>,
    /// Exit statuses per role, sorted by role.
    pub exits: Vec<ExitComparison>,
}

impl Diff {
    /// True when anything was added, removed or modified (CLI exit code 1).
    pub fn has_differences(&self) -> bool {
        self.summary.added > 0 || self.summary.removed > 0 || self.summary.modified > 0
    }

    /// Hardened pretty JSON (terminal-dangerous characters as `\u` escapes) plus a trailing
    /// newline.
    pub fn to_json_bytes(&self) -> Vec<u8> {
        to_json_bytes(self)
    }
}

/// Fixed detail of a capture ID collision between the two sides of a diff.
const DIFF_COLLISION: &str = "both diff inputs carry this capture ID but record different events";

/// Normalizes both sides with `opts` and diffs them.
///
/// This entry point does not check the capture IDs. When both sides carry the same capture
/// ID but record different events, the same qualified reference `<capture_id>:e<N>` would
/// name different events on the two sides; use [`diff_checked`] for inputs that are not
/// known to be distinct captures.
pub fn diff(
    left: Side<'_>,
    right: Side<'_>,
    opts: &NormalizationOptions,
    limits: &AnalysisLimits,
) -> Diff {
    let l = normalize(left.doc, left.runtime, opts, limits);
    let r = normalize(right.doc, right.runtime, opts, limits);
    build(&l, &r)
}

/// [`diff`], refusing inputs whose event references would be ambiguous.
///
/// Two inputs may carry the same capture ID only when they record the same events (the
/// same capture, for example one evidence file diffed with itself or with a byte-identical
/// re-import); then every `<capture_id>:e<N>` names the same event on both sides.
///
/// # Errors
///
/// A capture ID collision ([`CompareError::Incompatible`] with class
/// `capture_id_collision`) when both documents carry the same capture ID but their event
/// sequences differ.
pub fn diff_checked(
    left: Side<'_>,
    right: Side<'_>,
    opts: &NormalizationOptions,
    limits: &AnalysisLimits,
) -> Result<Diff, CompareError> {
    let id = &left.doc.capture.capture_id;
    if *id == right.doc.capture.capture_id && left.doc.events != right.doc.events {
        return Err(CompareError::capture_id_collision(id, DIFF_COLLISION));
    }
    Ok(diff(left, right, opts, limits))
}

/// Diffs two already normalized captures.
///
/// # Errors
///
/// [`CompareError::UnknownProfile`] when either side was not produced by this profile;
/// [`CompareError::OptionsMismatch`] when the sides used different options; a capture ID
/// collision ([`CompareError::Incompatible`] with class `capture_id_collision`) when both
/// sides carry the same capture ID but are not identical. A normalized capture does not
/// keep its events, so sides that share a capture ID must be equal in full (normalize both
/// from the same evidence with the same options and limits).
pub fn diff_normalized(left: &Normalized, right: &Normalized) -> Result<Diff, CompareError> {
    for n in [left, right] {
        if n.profile != NORMALIZATION_PROFILE {
            return Err(CompareError::UnknownProfile {
                found: crate::error::clean(&n.profile),
            });
        }
    }
    if left.options != right.options {
        return Err(CompareError::OptionsMismatch {
            expected: left.options,
            found: right.options,
        });
    }
    if left.capture_id == right.capture_id && left != right {
        return Err(CompareError::capture_id_collision(
            &left.capture_id,
            DIFF_COLLISION,
        ));
    }
    Ok(build(left, right))
}

fn side(n: &Normalized) -> DiffSide {
    DiffSide {
        capture_id: n.capture_id.clone(),
        event_count: n.event_count,
        completeness: n.completeness.clone(),
        partial: n.partial,
        truncated: n.truncated,
        behavior_count: u64::try_from(n.behaviors.len()).unwrap_or(u64::MAX),
        notes: n.notes.clone(),
    }
}

fn refs(b: &Behavior, capture_id: &str) -> Vec<VariantRef> {
    b.variants
        .iter()
        .map(|v| VariantRef::from_variant(v, capture_id))
        .collect()
}

/// True when the two behaviors have the same outcomes (and counts when counting).
pub(crate) fn same_variants(l: &Behavior, r: &Behavior, counting: bool) -> bool {
    l.variants.len() == r.variants.len()
        && l.variants
            .iter()
            .zip(&r.variants)
            .all(|(a, b)| a.signature() == b.signature() && (!counting || a.count == b.count))
}

fn explanation(left_partial: bool, right_partial: bool) -> String {
    match (left_partial, right_partial) {
        (true, true) => "both captures are partial; the difference may come from missing \
                         coverage rather than from different behavior"
            .to_string(),
        (true, false) => "the left capture is partial; the behavior may have occurred there \
                          outside the recorded coverage"
            .to_string(),
        _ => "the right capture is partial; the behavior may have occurred there outside the \
              recorded coverage"
            .to_string(),
    }
}

/// True when a modified behavior differs in a way a partial side could explain: a variant
/// (or a higher count) present on one side is missing on a partial other side.
fn modified_coverage_limited(l: &Behavior, r: &Behavior, ln: &Normalized, rn: &Normalized) -> bool {
    let counting = ln.options.count_multiplicity;
    let lsig: BTreeMap<_, u64> = l
        .variants
        .iter()
        .map(|v| (v.signature(), v.count))
        .collect();
    let rsig: BTreeMap<_, u64> = r
        .variants
        .iter()
        .map(|v| (v.signature(), v.count))
        .collect();
    let left_has_more = lsig.iter().any(|(s, c)| match rsig.get(s) {
        None => true,
        Some(rc) => counting && c > rc,
    });
    let right_has_more = rsig.iter().any(|(s, c)| match lsig.get(s) {
        None => true,
        Some(lc) => counting && c > lc,
    });
    (left_has_more && rn.partial) || (right_has_more && ln.partial)
}

fn change(
    b: &Behavior,
    left: Option<&Behavior>,
    right: Option<&Behavior>,
    ln: &Normalized,
    rn: &Normalized,
    limited: bool,
) -> Change {
    Change {
        kind: b.key.kind,
        actor: b.key.actor.to_string(),
        op: b.key.op,
        target: b.key.target.clone(),
        left: left.map(|x| refs(x, &ln.capture_id)),
        right: right.map(|x| refs(x, &rn.capture_id)),
        argv: right
            .and_then(|x| x.argv.clone())
            .or_else(|| left.and_then(|x| x.argv.clone())),
        coverage_limited: limited,
        explanation: limited.then(|| explanation(ln.partial, rn.partial)),
    }
}

fn build(ln: &Normalized, rn: &Normalized) -> Diff {
    let counting = ln.options.count_multiplicity;
    let mut summary = DiffSummary::default();
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut modified = Vec::new();
    for l in &ln.behaviors {
        match rn.behavior(&l.key) {
            None => {
                // Removed: flagged whenever either side is partial.
                let limited = ln.partial || rn.partial;
                removed.push(change(l, Some(l), None, ln, rn, limited));
            }
            Some(r) if same_variants(l, r, counting) => {
                summary.unchanged = summary.unchanged.saturating_add(1);
            }
            Some(r) => {
                let limited = modified_coverage_limited(l, r, ln, rn);
                modified.push(change(l, Some(l), Some(r), ln, rn, limited));
            }
        }
    }
    for r in &rn.behaviors {
        if ln.behavior(&r.key).is_none() {
            // Added: the apparent absence is on the left side.
            added.push(change(r, None, Some(r), ln, rn, ln.partial));
        }
    }
    let count = |v: &[Change]| u64::try_from(v.len()).unwrap_or(u64::MAX);
    summary.added = count(&added);
    summary.removed = count(&removed);
    summary.modified = count(&modified);
    summary.coverage_limited = [&added, &removed, &modified]
        .iter()
        .flat_map(|v| v.iter())
        .filter(|c| c.coverage_limited)
        .count()
        .try_into()
        .unwrap_or(u64::MAX);
    Diff {
        format: DIFF_FORMAT.to_string(),
        format_version: DIFF_FORMAT_VERSION,
        profile: NORMALIZATION_PROFILE.to_string(),
        options: ln.options,
        matching_key: MATCHING_KEY.iter().map(|s| (*s).to_string()).collect(),
        left: side(ln),
        right: side(rn),
        summary,
        added,
        removed,
        modified,
        exits: exit_comparisons(ln, rn),
    }
}

fn exit_comparisons(ln: &Normalized, rn: &Normalized) -> Vec<ExitComparison> {
    let mut roles: BTreeMap<&str, (Vec<String>, Vec<String>)> = BTreeMap::new();
    for e in &ln.exits {
        roles.entry(e.role.as_str()).or_default().0 = e.statuses.clone();
    }
    for e in &rn.exits {
        roles.entry(e.role.as_str()).or_default().1 = e.statuses.clone();
    }
    roles
        .into_iter()
        .map(|(role, (left, right))| {
            let changed =
                left.iter().collect::<BTreeSet<_>>() != right.iter().collect::<BTreeSet<_>>();
            ExitComparison {
                role: role.to_string(),
                left,
                right,
                changed,
            }
        })
        .collect()
}
