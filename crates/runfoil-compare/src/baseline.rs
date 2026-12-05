//! Explicit baselines (`runfoil-baseline/1`): create, parse, inspect, compare.
//!
//! A baseline is created only from evidence the operator explicitly supplies, and it is
//! never updated implicitly: there is no merge or update function. Replacing a baseline
//! means creating a new one from a new, explicit set of inputs.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use runfoil_core::digest::{Sha256Stream, is_sha256_hex};
use runfoil_core::ids::is_capture_id;
use runfoil_core::io::{Overwrite, WriteError, write_file};
use runfoil_core::limits::AnalysisLimits;
use runfoil_core::text::sanitize_terminal;
use runfoil_core::version::{
    BASELINE_FORMAT, BASELINE_FORMAT_VERSION, NORMALIZATION_PROFILE, TOOL_NAME, TOOL_VERSION,
};
use runfoil_core::{Completeness, EvidenceDocument, Outcome, Producer};
use runfoil_runtime::Runtime;
use serde::{Deserialize, Serialize};

use crate::behavior::{
    Behavior, BehaviorKey, BehaviorKind, Normalized, OpClass, Role, RoleExits, outcome_str,
};
use crate::canonical::{LineSink, emit_sorted};
use crate::codec::{Header, NameCheck, gate, to_json_bytes, typed};
use crate::diff::{DiffSide, VariantRef};
use crate::error::{CompareError, DocumentKind, clean};
use crate::normalize::normalize;
use crate::notes;
use crate::options::NormalizationOptions;

/// Identifier of the content digest preimage (see `docs/BASELINES.md`).
pub const BASELINE_CONTENT_PREIMAGE: &str = "runfoil-baseline-content/1";
/// Identifier of the per-source events digest preimage ([`events_sha256`]).
pub const BASELINE_EVENTS_PREIMAGE: &str = "runfoil-baseline-events/1";
/// Format name of [`BaselineComparison`] (CLI machine output).
pub const BASELINE_COMPARISON_FORMAT: &str = "runfoil-baseline-comparison";
/// Format version of [`BaselineComparison`].
pub const BASELINE_COMPARISON_FORMAT_VERSION: u32 = 1;
/// Format name of [`BaselineInspection`] (CLI machine output).
pub const BASELINE_INSPECTION_FORMAT: &str = "runfoil-baseline-inspection";
/// Format version of [`BaselineInspection`].
pub const BASELINE_INSPECTION_FORMAT_VERSION: u32 = 1;
/// Maximum number of inputs (sources) of one baseline.
pub const MAX_BASELINE_SOURCES: usize = 256;
/// Maximum bytes of a baseline name.
pub const MAX_BASELINE_NAME_BYTES: usize = 128;
/// Maximum bytes of a creation timestamp.
pub const MAX_CREATED_AT_BYTES: usize = 64;
/// Default maximum size of a baseline file accepted by [`parse_baseline`].
pub const MAX_BASELINE_BYTES: usize = 64 * 1024 * 1024;

/// Recorded value of [`TrustStatement::operator_trust`].
pub const OPERATOR_TRUST_NOT_ESTABLISHED: &str = "not_established";
/// Fixed text of [`TrustStatement::integrity`].
pub const TRUST_INTEGRITY: &str = "content_sha256 is an unkeyed SHA-256 over the canonical \
behavior list (runfoil-baseline-content/1). It detects corruption and edits that did not \
recompute it. Anyone who can edit the file can recompute it, so it does not establish who \
wrote the baseline or that it was reviewed.";
/// Fixed text of [`TrustStatement::statement`].
pub const TRUST_STATEMENT: &str = "This baseline records what the supplied evidence showed. \
It makes no claim that the source runs were good, benign or uncompromised: a baseline built \
from a compromised or misconfigured run treats that behavior as expected. Trusting it is the \
operator's decision about the chosen inputs and needs independent review.";

/// Limits applied by [`parse_baseline_with`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaselineLimits {
    /// Maximum file size in bytes.
    pub max_bytes: usize,
    /// Maximum number of sources.
    pub max_sources: usize,
    /// Maximum number of behavior entries.
    pub max_behaviors: usize,
}

/// Array elements a baseline may contain per behavior entry: the entry itself plus at most
/// two derived summary elements (a dependency, destination or execution; or an `exits` role
/// and one of its statuses), rounded up.
pub const BASELINE_ELEMENTS_PER_BEHAVIOR: usize = 4;
/// Array elements a baseline may contain per source: the source, its completeness reasons,
/// its coverage limitation and that limitation's codes, rounded up generously.
pub const BASELINE_ELEMENTS_PER_SOURCE: usize = 128;

impl BaselineLimits {
    /// Maximum number of array elements, at any depth, in a baseline within these limits:
    /// `BASELINE_ELEMENTS_PER_BEHAVIOR * max_behaviors + BASELINE_ELEMENTS_PER_SOURCE *
    /// (max_sources + 1)` (saturating). Every list in a baseline is either per source or
    /// derived from the behavior entries, so a consistent baseline never exceeds it.
    pub fn max_elements(&self) -> usize {
        BASELINE_ELEMENTS_PER_BEHAVIOR
            .saturating_mul(self.max_behaviors)
            .saturating_add(
                BASELINE_ELEMENTS_PER_SOURCE.saturating_mul(self.max_sources.saturating_add(1)),
            )
    }
}

impl Default for BaselineLimits {
    fn default() -> Self {
        Self {
            max_bytes: MAX_BASELINE_BYTES,
            max_sources: MAX_BASELINE_SOURCES,
            max_behaviors: usize::try_from(AnalysisLimits::default().max_behaviors)
                .unwrap_or(usize::MAX),
        }
    }
}

/// Manifest verification status of an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManifestStatus {
    /// The evidence bytes were verified against their detached manifest.
    Verified,
    /// No manifest was checked. Rejected by [`create`].
    Unverified,
}

/// One explicitly chosen input of [`create`].
#[derive(Debug, Clone, Copy)]
pub struct BaselineInput<'a> {
    /// Evidence document parsed from the verified bytes.
    pub doc: &'a EvidenceDocument,
    /// Runtime state reconstructed from `doc`.
    pub runtime: &'a Runtime,
    /// Lowercase hex SHA-256 of the exact evidence bytes that were verified and parsed.
    pub evidence_sha256: &'a str,
    /// Manifest status of those bytes; must be [`ManifestStatus::Verified`].
    pub manifest: ManifestStatus,
}

/// Identity and integrity information of one baseline source.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineSource {
    /// Capture ID of the evidence (identifier only).
    pub capture_id: String,
    /// SHA-256 of the exact evidence file bytes.
    pub evidence_sha256: String,
    /// SHA-256 of the raw trace input (`capture.source.sha256`).
    pub input_sha256: String,
    /// Raw trace bytes covered by `input_sha256`.
    pub input_bytes: u64,
    /// Events in the evidence.
    pub event_count: u64,
    /// Always `verified` for baselines written by this build.
    pub manifest: ManifestStatus,
    /// Completeness of the evidence.
    pub completeness: Completeness,
    /// True when the source's absences are coverage-limited.
    pub partial: bool,
    /// Distinct behavior keys normalized from this source.
    pub behavior_count: u64,
    /// SHA-256 of the source's event sequence ([`events_sha256`], preimage
    /// [`BASELINE_EVENTS_PREIMAGE`]). A comparison uses it to refuse an observed run that
    /// carries this capture ID but records other events. Written by this build; absent in
    /// baselines written before it was introduced (such a source is then checked by input
    /// digest, input size and event count only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events_sha256: Option<String>,
}

/// One `(key, outcome, errno)` entry of a baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineBehavior {
    /// Behavior kind.
    pub kind: BehaviorKind,
    /// Actor role (shared with every entry of the same role).
    pub actor: Role,
    /// Operation class.
    pub op: OpClass,
    /// Normalized target.
    pub target: String,
    /// Observation outcome.
    pub outcome: Outcome,
    /// Errno name, when recorded.
    pub errno: Option<String>,
    /// Number of sources in which this entry was observed (1..=sources).
    pub seen_in: u64,
    /// With `count_multiplicity`: smallest count among the sources that observed it.
    pub count_min: Option<u64>,
    /// With `count_multiplicity`: largest count among the sources that observed it.
    pub count_max: Option<u64>,
}

impl BaselineBehavior {
    /// The matching key.
    pub fn key(&self) -> BehaviorKey {
        BehaviorKey {
            kind: self.kind,
            actor: self.actor.clone(),
            op: self.op,
            target: self.target.clone(),
        }
    }

    fn sort_key(
        &self,
    ) -> (
        BehaviorKind,
        &str,
        OpClass,
        &str,
        &'static str,
        Option<&str>,
    ) {
        (
            self.kind,
            self.actor.as_str(),
            self.op,
            &self.target,
            outcome_str(self.outcome),
            self.errno.as_deref(),
        )
    }
}

/// A program execution recorded in a baseline.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineExecution {
    /// Role that executed the program.
    pub actor: Role,
    /// Normalized program path.
    pub program: String,
}

/// A coverage limitation of a baseline source (or of the baseline itself).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageLimitation {
    /// Source capture ID, or `None` for a limitation of the baseline as a whole.
    pub capture_id: Option<String>,
    /// Sorted coverage codes (see [`crate::notes`]).
    pub codes: Vec<String>,
}

/// Fixed statement separating integrity from operator trust.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustStatement {
    /// What `content_sha256` does and does not establish ([`TRUST_INTEGRITY`]).
    pub integrity: String,
    /// Always [`OPERATOR_TRUST_NOT_ESTABLISHED`].
    pub operator_trust: String,
    /// No claim about the sources being good ([`TRUST_STATEMENT`]).
    pub statement: String,
}

impl TrustStatement {
    /// The fixed statement written by this build.
    pub fn fixed() -> Self {
        Self {
            integrity: TRUST_INTEGRITY.to_string(),
            operator_trust: OPERATOR_TRUST_NOT_ESTABLISHED.to_string(),
            statement: TRUST_STATEMENT.to_string(),
        }
    }
}

/// A `runfoil-baseline/1` document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    /// Always `runfoil-baseline`.
    pub format: String,
    /// Always 1.
    pub format_version: u32,
    /// Operator-chosen name.
    pub name: String,
    /// RFC 3339 creation time, or `None` for reproducible output.
    pub created_at: Option<String>,
    /// Tool that created the baseline.
    pub producer: Producer,
    /// Normalization profile.
    pub profile: String,
    /// Normalization options; comparisons must use the same options.
    pub options: NormalizationOptions,
    /// Sources, sorted by capture ID.
    pub sources: Vec<BaselineSource>,
    /// Behavior entries, sorted by `(kind, actor, op, target, outcome, errno)`, unique.
    pub behaviors: Vec<BaselineBehavior>,
    /// Library load targets (derived from `behaviors`).
    pub dependencies: Vec<String>,
    /// Network destinations of connect/send (derived from `behaviors`).
    pub destinations: Vec<String>,
    /// Executions (derived from `behaviors`).
    pub executions: Vec<BaselineExecution>,
    /// Exit statuses per role (derived from `behaviors`).
    pub exits: Vec<RoleExits>,
    /// Coverage limitations of the sources and of the baseline.
    pub coverage_limitations: Vec<CoverageLimitation>,
    /// Always [`BASELINE_CONTENT_PREIMAGE`].
    pub content_preimage: String,
    /// SHA-256 of the canonical behavior list.
    pub content_sha256: String,
    /// Integrity versus operator trust.
    pub trust: TrustStatement,
}

impl Baseline {
    /// Hardened pretty JSON (terminal-dangerous characters as `\u` escapes) plus a trailing
    /// newline.
    pub fn to_json_bytes(&self) -> Vec<u8> {
        to_json_bytes(self)
    }
}

/// Serializes `baseline` and writes it with the safe-output contract (0600, exclusive
/// unless `overwrite` is [`Overwrite::Replace`]).
///
/// # Errors
///
/// Any [`WriteError`] from [`runfoil_core::io::write_file`].
pub fn write_baseline(
    path: &Path,
    baseline: &Baseline,
    overwrite: Overwrite,
) -> Result<(), WriteError> {
    write_file(path, &baseline.to_json_bytes(), overwrite)
}

/// The canonical behavior list hashed into `content_sha256`: one line per entry,
/// `kind \t actor \t op \t target \t outcome \t errno \t seen_in [\t count_min \t count_max]
/// \n`, fields escaped like fingerprint fields, lines sorted bytewise and concatenated.
pub fn content_bytes(behaviors: &[BaselineBehavior]) -> Vec<u8> {
    let mut out = Vec::new();
    emit_content(behaviors, &mut out);
    out
}

/// SHA-256 of [`content_bytes`], streamed into the hash without building the lines.
pub fn content_sha256(behaviors: &[BaselineBehavior]) -> String {
    let mut stream = Sha256Stream::new();
    emit_content(behaviors, &mut stream);
    stream.finish().0
}

/// Streams the content lines of `behaviors` into `sink` (see [`content_bytes`]).
fn emit_content<S: LineSink>(behaviors: &[BaselineBehavior], sink: &mut S) {
    let numbers: Vec<[String; 3]> = behaviors
        .iter()
        .map(|b| {
            [
                b.seen_in.to_string(),
                b.count_min.map(|c| c.to_string()).unwrap_or_default(),
                b.count_max.map(|c| c.to_string()).unwrap_or_default(),
            ]
        })
        .collect();
    let rows: Vec<Vec<&str>> = behaviors
        .iter()
        .zip(&numbers)
        .map(|(b, [seen, min, max])| {
            let mut fields = Vec::with_capacity(9);
            fields.extend_from_slice(&[
                b.kind.as_str(),
                b.actor.as_str(),
                b.op.as_str(),
                b.target.as_str(),
                outcome_str(b.outcome),
                b.errno.as_deref().unwrap_or(""),
                seen.as_str(),
            ]);
            if b.count_min.is_some() && b.count_max.is_some() {
                fields.push(min.as_str());
                fields.push(max.as_str());
            }
            fields
        })
        .collect();
    emit_sorted(rows, sink);
}

fn validate_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() {
        return Err("the name is empty");
    }
    if name.len() > MAX_BASELINE_NAME_BYTES {
        return Err("the name is longer than 128 bytes");
    }
    if sanitize_terminal(name) != name {
        return Err("the name contains control or invisible formatting characters");
    }
    Ok(())
}

fn valid_created_at(ts: &str) -> bool {
    !ts.is_empty()
        && ts.len() <= MAX_CREATED_AT_BYTES
        && ts.starts_with(|c: char| c.is_ascii_digit())
        && ts
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'+' | b'-'))
}

#[derive(Default)]
struct EntryAcc {
    seen_in: u64,
    count_min: u64,
    count_max: u64,
}

/// Creates a baseline from explicitly supplied, verified inputs.
///
/// Every input is normalized with `opts`; behaviors are merged into `(key, outcome, errno)`
/// entries with the number of sources that observed each. The merged list is bounded by
/// `limits.max_behaviors` (overflow adds a `behavior_limit` coverage limitation). Sources
/// are sorted by capture ID, so the result does not depend on input order.
///
/// # Errors
///
/// `InvalidName`, `InvalidCreatedAt`, `NoInputs`, `LimitExceeded` (more than
/// [`MAX_BASELINE_SOURCES`] inputs, or a serialized baseline larger than
/// [`MAX_BASELINE_BYTES`], which no reader would accept), `UnverifiedInput`, `InvalidInput` (evidence digest is
/// not a SHA-256 hex digest, or the capture ID is malformed), `DuplicateSource` (the same
/// evidence bytes, or the same capture with identical events, supplied twice) and a capture
/// ID collision ([`CompareError::Incompatible`] with class `capture_id_collision`: two inputs
/// carry the same capture ID but record different events).
pub fn create(
    inputs: &[BaselineInput<'_>],
    name: &str,
    opts: &NormalizationOptions,
    created_at: Option<&str>,
    limits: &AnalysisLimits,
) -> Result<Baseline, CompareError> {
    create_bounded(inputs, name, opts, created_at, limits, MAX_BASELINE_BYTES)
}

/// [`create`] with the serialized size bound `max_bytes`.
fn create_bounded(
    inputs: &[BaselineInput<'_>],
    name: &str,
    opts: &NormalizationOptions,
    created_at: Option<&str>,
    limits: &AnalysisLimits,
    max_bytes: usize,
) -> Result<Baseline, CompareError> {
    validate_name(name).map_err(|detail| CompareError::InvalidName { detail })?;
    if created_at.is_some_and(|t| !valid_created_at(t)) {
        return Err(CompareError::InvalidCreatedAt);
    }
    if inputs.is_empty() {
        return Err(CompareError::NoInputs);
    }
    if inputs.len() > MAX_BASELINE_SOURCES {
        return Err(CompareError::LimitExceeded {
            what: "baseline inputs",
            max: MAX_BASELINE_SOURCES,
        });
    }
    let mut seen_captures: BTreeMap<&str, &EvidenceDocument> = BTreeMap::new();
    let mut seen_digests = BTreeSet::new();
    for (index, input) in inputs.iter().enumerate() {
        if input.manifest != ManifestStatus::Verified {
            return Err(CompareError::UnverifiedInput { index });
        }
        if !is_sha256_hex(input.evidence_sha256) {
            return Err(CompareError::InvalidInput {
                index,
                detail: "the evidence digest is not a lowercase hex SHA-256 digest",
            });
        }
        let capture_id = input.doc.capture.capture_id.as_str();
        if !is_capture_id(capture_id) {
            return Err(CompareError::InvalidInput {
                index,
                detail: "the evidence has a malformed capture ID",
            });
        }
        if let Some(first) = seen_captures.get(capture_id) {
            // The same capture twice is a duplicate; the same capture ID on different events
            // would make the sources' event references ambiguous.
            if first.events != input.doc.events {
                return Err(CompareError::capture_id_collision(
                    capture_id,
                    "two baseline inputs carry this capture ID but record different events",
                ));
            }
            return Err(CompareError::DuplicateSource { index });
        }
        seen_captures.insert(capture_id, input.doc);
        if !seen_digests.insert(input.evidence_sha256) {
            return Err(CompareError::DuplicateSource { index });
        }
    }

    let counting = opts.count_multiplicity;
    let max_entries = usize::try_from(limits.max_behaviors).unwrap_or(usize::MAX);
    let mut merged: BTreeMap<(BehaviorKey, &'static str, Option<String>), (Outcome, EntryAcc)> =
        BTreeMap::new();
    let mut truncated = false;
    let mut sources = Vec::with_capacity(inputs.len());
    let mut limitations = Vec::new();
    for input in inputs {
        let n = normalize(input.doc, input.runtime, opts, limits);
        for b in &n.behaviors {
            for v in &b.variants {
                let key = (b.key.clone(), outcome_str(v.outcome), v.errno.clone());
                if let Some((_, acc)) = merged.get_mut(&key) {
                    acc.seen_in = acc.seen_in.saturating_add(1);
                    acc.count_min = acc.count_min.min(v.count);
                    acc.count_max = acc.count_max.max(v.count);
                } else if merged.len() < max_entries {
                    merged.insert(
                        key,
                        (
                            v.outcome,
                            EntryAcc {
                                seen_in: 1,
                                count_min: v.count,
                                count_max: v.count,
                            },
                        ),
                    );
                } else {
                    truncated = true;
                }
            }
        }
        if n.partial {
            limitations.push(CoverageLimitation {
                capture_id: Some(n.capture_id.clone()),
                codes: n.notes.iter().map(|c| c.code.clone()).collect(),
            });
        }
        sources.push(source_of(input, &n));
    }
    if truncated {
        limitations.push(CoverageLimitation {
            capture_id: None,
            codes: vec![notes::BEHAVIOR_LIMIT.to_string()],
        });
    }
    sources.sort_by(|a, b| {
        (&a.capture_id, &a.evidence_sha256).cmp(&(&b.capture_id, &b.evidence_sha256))
    });
    limitations.sort();

    let behaviors: Vec<BaselineBehavior> = merged
        .into_iter()
        .map(|((key, _, errno), (outcome, acc))| BaselineBehavior {
            kind: key.kind,
            actor: key.actor,
            op: key.op,
            target: key.target,
            outcome,
            errno,
            seen_in: acc.seen_in,
            count_min: counting.then_some(acc.count_min),
            count_max: counting.then_some(acc.count_max),
        })
        .collect();
    let derived = Derived::from_behaviors(&behaviors);
    let baseline = Baseline {
        format: BASELINE_FORMAT.to_string(),
        format_version: BASELINE_FORMAT_VERSION,
        name: name.to_string(),
        created_at: created_at.map(str::to_string),
        producer: Producer {
            name: TOOL_NAME.to_string(),
            version: TOOL_VERSION.to_string(),
        },
        profile: NORMALIZATION_PROFILE.to_string(),
        options: *opts,
        sources,
        content_sha256: content_sha256(&behaviors),
        behaviors,
        dependencies: derived.dependencies,
        destinations: derived.destinations,
        executions: derived.executions,
        exits: derived.exits,
        coverage_limitations: limitations,
        content_preimage: BASELINE_CONTENT_PREIMAGE.to_string(),
        trust: TrustStatement::fixed(),
    };
    // Every reader refuses a baseline over MAX_BASELINE_BYTES, so one is never produced: the
    // exact bytes `write_baseline` would write are counted (streamed, not built) and the
    // creation is refused as soon as they pass the limit.
    if !fits_in(&baseline, max_bytes) {
        return Err(CompareError::LimitExceeded {
            what: BASELINE_SIZE_LIMIT,
            max: max_bytes,
        });
    }
    Ok(baseline)
}

/// What [`create`] reports as `LimitExceeded` when the serialized baseline would be larger
/// than [`MAX_BASELINE_BYTES`].
const BASELINE_SIZE_LIMIT: &str = "serialized baseline size in bytes";

/// True when the serialized form of `baseline` ([`Baseline::to_json_bytes`]) is at most
/// `max` bytes. Serialization streams into a counter that stops it at the limit.
fn fits_in(baseline: &Baseline, max: usize) -> bool {
    let limit = u64::try_from(max).unwrap_or(u64::MAX);
    runfoil_core::json::to_pretty_writer(
        runfoil_core::digest::DigestWriter::with_limit(std::io::sink(), limit),
        baseline,
    )
    .is_ok()
}

fn source_of(input: &BaselineInput<'_>, n: &Normalized) -> BaselineSource {
    let src = &input.doc.capture.source;
    BaselineSource {
        capture_id: n.capture_id.clone(),
        evidence_sha256: input.evidence_sha256.to_string(),
        input_sha256: src.sha256.clone(),
        input_bytes: src.bytes,
        event_count: n.event_count,
        manifest: input.manifest,
        completeness: n.completeness.clone(),
        partial: n.partial,
        behavior_count: u64::try_from(n.behaviors.len()).unwrap_or(u64::MAX),
        events_sha256: events_sha256(input.doc),
    }
}

/// Feeds written bytes into a SHA-256 stream.
struct HashWriter(Sha256Stream);

impl std::io::Write for HashWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// SHA-256 of a capture's event sequence (preimage [`BASELINE_EVENTS_PREIMAGE`]): the
/// preimage name and a line feed, then the compact JSON serialization of
/// `EvidenceDocument::events`. The serialization is streamed into the hash; nothing the size
/// of the events is allocated. Two documents with the same events have the same digest.
/// `None` only if serialization fails, which the evidence types never do.
pub fn events_sha256(doc: &EvidenceDocument) -> Option<String> {
    let mut stream = Sha256Stream::new();
    stream.update(BASELINE_EVENTS_PREIMAGE.as_bytes());
    stream.update(b"\n");
    let mut out = std::io::BufWriter::with_capacity(64 * 1024, HashWriter(stream));
    serde_json::to_writer(&mut out, &doc.events).ok()?;
    let HashWriter(stream) = out.into_inner().ok()?;
    Some(stream.finish().0)
}

/// Sections of a baseline that are derived from its behavior list.
struct Derived {
    dependencies: Vec<String>,
    destinations: Vec<String>,
    executions: Vec<BaselineExecution>,
    exits: Vec<RoleExits>,
}

impl Derived {
    fn from_behaviors(behaviors: &[BaselineBehavior]) -> Self {
        let mut dependencies = BTreeSet::new();
        let mut destinations = BTreeSet::new();
        let mut executions = BTreeSet::new();
        let mut exits: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
        for b in behaviors {
            match (b.kind, b.op) {
                (BehaviorKind::Library, OpClass::Load) => {
                    dependencies.insert(b.target.as_str());
                }
                (BehaviorKind::Network, OpClass::Connect | OpClass::Send) => {
                    destinations.insert(b.target.as_str());
                }
                (BehaviorKind::Exec, OpClass::Exec) => {
                    executions.insert(BaselineExecution {
                        actor: b.actor.clone(),
                        program: b.target.clone(),
                    });
                }
                (BehaviorKind::Process, OpClass::Exit) => {
                    exits
                        .entry(b.actor.as_str())
                        .or_default()
                        .insert(format!("exited {}", b.target));
                }
                (BehaviorKind::Process, OpClass::Killed) => {
                    exits
                        .entry(b.actor.as_str())
                        .or_default()
                        .insert(format!("killed {}", b.target));
                }
                _ => {}
            }
        }
        Self {
            dependencies: dependencies.into_iter().map(str::to_string).collect(),
            destinations: destinations.into_iter().map(str::to_string).collect(),
            executions: executions.into_iter().collect(),
            exits: exits
                .into_iter()
                .map(|(role, s)| RoleExits {
                    role: role.to_string(),
                    statuses: s.into_iter().collect(),
                })
                .collect(),
        }
    }
}

/// Parses a baseline with [`BaselineLimits::default`].
///
/// # Errors
///
/// See [`parse_baseline_with`].
pub fn parse_baseline(bytes: &[u8]) -> Result<Baseline, CompareError> {
    parse_baseline_with(bytes, &BaselineLimits::default())
}

/// Parses a baseline.
///
/// Checks, in order: size; then, in one streaming pass that builds nothing but a few header
/// values, JSON syntax and the `format`/`format_version` gate (`Malformed`,
/// `UnsupportedFormat`, `UnsupportedVersion`); the `profile` name (`UnknownProfile`);
/// collection limits (`LimitExceeded`: the number of sources, of behavior entries, and of
/// array elements anywhere in the document, see [`BaselineLimits::max_elements`]); then
/// typed deserialization with unknown and duplicate fields rejected (`SchemaViolation`,
/// whose detail names the error kind and position but never input text); value checks
/// (`SchemaViolation`). Content integrity is checked by [`inspect`] and [`compare`]
/// (`ContentMismatch`, `InconsistentContent`).
///
/// Because names and counts are checked before the typed deserialization, a padded or
/// oversized document is refused without building it.
///
/// # Errors
///
/// As listed above.
pub fn parse_baseline_with(
    bytes: &[u8],
    limits: &BaselineLimits,
) -> Result<Baseline, CompareError> {
    let what = DocumentKind::Baseline;
    let header = gate(
        bytes,
        what,
        BASELINE_FORMAT,
        BASELINE_FORMAT_VERSION,
        limits.max_bytes,
    )?;
    match Header::check_name(header.profile.as_ref(), NORMALIZATION_PROFILE) {
        NameCheck::Supported => {}
        NameCheck::Unsupported(found) => return Err(CompareError::UnknownProfile { found }),
        NameCheck::Missing => {
            return Err(CompareError::SchemaViolation {
                what,
                detail: "missing or non-string \"profile\"".into(),
            });
        }
    }
    let exceeds = |n: u64, max: usize| u64::try_from(max).is_ok_and(|max| n > max);
    if exceeds(header.sources, limits.max_sources) {
        return Err(CompareError::LimitExceeded {
            what: "baseline sources",
            max: limits.max_sources,
        });
    }
    if exceeds(header.behaviors, limits.max_behaviors) {
        return Err(CompareError::LimitExceeded {
            what: "baseline behaviors",
            max: limits.max_behaviors,
        });
    }
    if exceeds(header.elements, limits.max_elements()) {
        return Err(CompareError::LimitExceeded {
            what: "baseline array elements",
            max: limits.max_elements(),
        });
    }
    let b: Baseline = typed(bytes, what)?;
    // The typed document has exactly the arrays the header pass counted; checked again so the
    // limits hold even if the two passes ever disagreed.
    if b.sources.len() > limits.max_sources {
        return Err(CompareError::LimitExceeded {
            what: "baseline sources",
            max: limits.max_sources,
        });
    }
    if b.behaviors.len() > limits.max_behaviors {
        return Err(CompareError::LimitExceeded {
            what: "baseline behaviors",
            max: limits.max_behaviors,
        });
    }
    check_values(&b).map_err(|detail| CompareError::SchemaViolation {
        what,
        detail: detail.to_string(),
    })?;
    Ok(b)
}

fn check_values(b: &Baseline) -> Result<(), &'static str> {
    validate_name(&b.name)?;
    if b.created_at
        .as_deref()
        .is_some_and(|t| !valid_created_at(t))
    {
        return Err("created_at is not an RFC 3339 timestamp");
    }
    if b.content_preimage != BASELINE_CONTENT_PREIMAGE {
        return Err("unsupported content_preimage");
    }
    if !is_sha256_hex(&b.content_sha256) {
        return Err("content_sha256 is not a lowercase hex SHA-256 digest");
    }
    if b.trust != TrustStatement::fixed() {
        return Err("the trust statement differs from the fixed runfoil-baseline/1 statement");
    }
    if b.sources.is_empty() {
        return Err("a baseline needs at least one source");
    }
    for s in &b.sources {
        if s.manifest != ManifestStatus::Verified {
            return Err("a source is not verified");
        }
        if !is_capture_id(&s.capture_id) {
            return Err("a source has a malformed capture_id");
        }
        if !is_sha256_hex(&s.evidence_sha256)
            || !is_sha256_hex(&s.input_sha256)
            || s.events_sha256
                .as_deref()
                .is_some_and(|d| !is_sha256_hex(d))
        {
            return Err("a source digest is not a lowercase hex SHA-256 digest");
        }
    }
    // One source per capture: a capture ID names exactly one source, so a comparison can
    // tell whether the observed run is that source.
    if !b
        .sources
        .windows(2)
        .all(|w| matches!(w, [x, y] if x.capture_id < y.capture_id))
    {
        return Err("sources are not sorted by capture ID or repeat a capture ID");
    }
    Ok(())
}

/// Checks a baseline's content: the recomputed `content_sha256`, ordering and uniqueness of
/// entries, kind/operation pairs, `seen_in` and count ranges, and the derived sections.
///
/// # Errors
///
/// [`CompareError::ContentMismatch`] when the digest differs (checked first),
/// [`CompareError::InconsistentContent`] for any other inconsistency.
pub fn verify_content(b: &Baseline) -> Result<(), CompareError> {
    let computed = content_sha256(&b.behaviors);
    if computed != b.content_sha256 {
        return Err(CompareError::ContentMismatch {
            recorded: clean(&b.content_sha256),
            computed,
        });
    }
    let inconsistent = |detail| Err(CompareError::InconsistentContent { detail });
    if !b
        .behaviors
        .windows(2)
        .all(|w| matches!(w, [x, y] if x.sort_key() < y.sort_key()))
    {
        return inconsistent("behaviors are not sorted and unique");
    }
    let sources = u64::try_from(b.sources.len()).unwrap_or(u64::MAX);
    let counting = b.options.count_multiplicity;
    for e in &b.behaviors {
        if !e.op.belongs_to(e.kind) {
            return inconsistent("an operation class does not belong to its behavior kind");
        }
        if e.seen_in == 0 || e.seen_in > sources {
            return inconsistent("seen_in is outside 1..=number of sources");
        }
        match (counting, e.count_min, e.count_max) {
            (true, Some(min), Some(max)) if min >= 1 && min <= max => {}
            (false, None, None) => {}
            _ => return inconsistent("count ranges do not match count_multiplicity"),
        }
    }
    let d = Derived::from_behaviors(&b.behaviors);
    if d.dependencies != b.dependencies {
        return inconsistent("dependencies do not match the behaviors");
    }
    if d.destinations != b.destinations {
        return inconsistent("destinations do not match the behaviors");
    }
    if d.executions != b.executions {
        return inconsistent("executions do not match the behaviors");
    }
    if d.exits != b.exits {
        return inconsistent("exits do not match the behaviors");
    }
    Ok(())
}

/// Summary of a verified baseline (`runfoil baseline inspect`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineInspection {
    /// Always [`BASELINE_INSPECTION_FORMAT`].
    pub format: String,
    /// Always [`BASELINE_INSPECTION_FORMAT_VERSION`].
    pub format_version: u32,
    /// Baseline name.
    pub name: String,
    /// Creation time.
    pub created_at: Option<String>,
    /// Producer.
    pub producer: Producer,
    /// Normalization profile.
    pub profile: String,
    /// Normalization options.
    pub options: NormalizationOptions,
    /// Recorded content digest.
    pub content_sha256: String,
    /// True: the digest was recomputed and matched (an inspection is only produced then).
    pub content_verified: bool,
    /// Sources.
    pub sources: Vec<BaselineSource>,
    /// Number of behavior entries.
    pub behavior_count: u64,
    /// Behavior entries per kind.
    pub behaviors_by_kind: BTreeMap<String, u64>,
    /// Library dependencies.
    pub dependencies: Vec<String>,
    /// Network destinations.
    pub destinations: Vec<String>,
    /// Executions.
    pub executions: Vec<BaselineExecution>,
    /// Exit statuses per role.
    pub exits: Vec<RoleExits>,
    /// Coverage limitations.
    pub coverage_limitations: Vec<CoverageLimitation>,
    /// Integrity versus operator trust.
    pub trust: TrustStatement,
}

impl BaselineInspection {
    /// Hardened pretty JSON (terminal-dangerous characters as `\u` escapes) plus a trailing
    /// newline.
    pub fn to_json_bytes(&self) -> Vec<u8> {
        to_json_bytes(self)
    }
}

/// Verifies a baseline's content ([`verify_content`]) and summarizes it.
///
/// # Errors
///
/// As [`verify_content`].
pub fn inspect(b: &Baseline) -> Result<BaselineInspection, CompareError> {
    verify_content(b)?;
    let mut by_kind: BTreeMap<String, u64> = BTreeMap::new();
    for e in &b.behaviors {
        let n = by_kind.entry(e.kind.as_str().to_string()).or_default();
        *n = n.saturating_add(1);
    }
    Ok(BaselineInspection {
        format: BASELINE_INSPECTION_FORMAT.to_string(),
        format_version: BASELINE_INSPECTION_FORMAT_VERSION,
        name: b.name.clone(),
        created_at: b.created_at.clone(),
        producer: b.producer.clone(),
        profile: b.profile.clone(),
        options: b.options,
        content_sha256: b.content_sha256.clone(),
        content_verified: true,
        sources: b.sources.clone(),
        behavior_count: u64::try_from(b.behaviors.len()).unwrap_or(u64::MAX),
        behaviors_by_kind: by_kind,
        dependencies: b.dependencies.clone(),
        destinations: b.destinations.clone(),
        executions: b.executions.clone(),
        exits: b.exits.clone(),
        coverage_limitations: b.coverage_limitations.clone(),
        trust: b.trust.clone(),
    })
}

// ----- comparison -----------------------------------------------------------------------

/// Category of a baseline deviation. Serialized in snake_case; deviations are sorted by
/// category in declaration order, then by key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviationCategory {
    /// An `exec` key absent from the baseline.
    NewExecution,
    /// A network `connect`/`send` key absent from the baseline.
    NewDestination,
    /// A library `load` key absent from the baseline.
    NewDependency,
    /// A file modification key (write, create, truncate, delete, rename, link, mkdir,
    /// chmod, chown) absent from the baseline.
    NewModification,
    /// Any other key absent from the baseline.
    NewBehavior,
    /// A baseline key observed with an `(outcome, errno)` the baseline never recorded, e.g.
    /// `completed` → `failed ENOENT`.
    OutcomeChanged,
    /// With `count_multiplicity`: a count outside the baseline's recorded range.
    CountChanged,
    /// A baseline key not observed. `coverage_limited` when the observed run is partial.
    MissingBehavior,
}

impl DeviationCategory {
    /// Every category, in declaration (ranking) order.
    pub const ALL: [DeviationCategory; 8] = [
        DeviationCategory::NewExecution,
        DeviationCategory::NewDestination,
        DeviationCategory::NewDependency,
        DeviationCategory::NewModification,
        DeviationCategory::NewBehavior,
        DeviationCategory::OutcomeChanged,
        DeviationCategory::CountChanged,
        DeviationCategory::MissingBehavior,
    ];

    /// The serialized snake_case name.
    pub fn as_str(self) -> &'static str {
        match self {
            DeviationCategory::NewExecution => "new_execution",
            DeviationCategory::NewDestination => "new_destination",
            DeviationCategory::NewDependency => "new_dependency",
            DeviationCategory::NewModification => "new_modification",
            DeviationCategory::NewBehavior => "new_behavior",
            DeviationCategory::OutcomeChanged => "outcome_changed",
            DeviationCategory::CountChanged => "count_changed",
            DeviationCategory::MissingBehavior => "missing_behavior",
        }
    }

    /// Category of a key that is absent from the baseline.
    pub fn for_new(kind: BehaviorKind, op: OpClass) -> Self {
        match (kind, op) {
            (BehaviorKind::Exec, _) => DeviationCategory::NewExecution,
            (BehaviorKind::Network, OpClass::Connect | OpClass::Send) => {
                DeviationCategory::NewDestination
            }
            (BehaviorKind::Library, OpClass::Load) => DeviationCategory::NewDependency,
            (BehaviorKind::File, op) if op.is_modification() => DeviationCategory::NewModification,
            _ => DeviationCategory::NewBehavior,
        }
    }
}

/// One outcome recorded in a baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineVariant {
    /// Observation outcome.
    pub outcome: Outcome,
    /// Errno name, when recorded.
    pub errno: Option<String>,
    /// Sources that observed it.
    pub seen_in: u64,
    /// Smallest count (with `count_multiplicity`).
    pub count_min: Option<u64>,
    /// Largest count (with `count_multiplicity`).
    pub count_max: Option<u64>,
}

/// One deviation of an observed run from a baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Deviation {
    /// Category.
    pub category: DeviationCategory,
    /// Behavior kind.
    pub kind: BehaviorKind,
    /// Actor role.
    pub actor: String,
    /// Operation class.
    pub op: OpClass,
    /// Normalized target.
    pub target: String,
    /// Outcomes recorded in the baseline; `None` for a new key.
    pub baseline: Option<Vec<BaselineVariant>>,
    /// Observed outcomes with qualified event references; `None` for a missing key.
    pub observed: Option<Vec<VariantRef>>,
    /// Exec detail: redacted, bounded argv of the observed run.
    pub argv: Option<Vec<String>>,
    /// True when the deviation may be explained by missing coverage.
    pub coverage_limited: bool,
    /// Fixed explanation when `coverage_limited`.
    pub explanation: Option<String>,
}

/// Exit statuses of one role in the baseline and in the observed run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExitDeviation {
    /// Normalized role.
    pub role: String,
    /// Statuses recorded in the baseline.
    pub baseline: Vec<String>,
    /// Statuses observed (`not_observed` when a process had no termination record).
    pub observed: Vec<String>,
    /// Observed statuses absent from the baseline (excluding `not_observed`).
    pub new_statuses: Vec<String>,
}

/// Reference to the baseline used in a comparison.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineRef {
    /// Baseline name.
    pub name: String,
    /// Verified content digest.
    pub content_sha256: String,
    /// Number of sources.
    pub source_count: u64,
    /// True when the baseline has coverage limitations.
    pub coverage_limited: bool,
}

/// Deviation counts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComparisonSummary {
    /// Total deviations.
    pub deviations: u64,
    /// Deviations flagged `coverage_limited`.
    pub coverage_limited: u64,
    /// Deviations per category (every category listed, zero included).
    pub by_category: BTreeMap<String, u64>,
}

/// Result of comparing one observed run with a baseline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineComparison {
    /// Always [`BASELINE_COMPARISON_FORMAT`].
    pub format: String,
    /// Always [`BASELINE_COMPARISON_FORMAT_VERSION`].
    pub format_version: u32,
    /// Normalization profile.
    pub profile: String,
    /// Normalization options (equal to the baseline's).
    pub options: NormalizationOptions,
    /// The baseline.
    pub baseline: BaselineRef,
    /// The observed run.
    pub observed: DiffSide,
    /// Counts.
    pub summary: ComparisonSummary,
    /// Deviations sorted by category, then key.
    pub deviations: Vec<Deviation>,
    /// Exit statuses per role, sorted by role.
    pub exits: Vec<ExitDeviation>,
}

impl BaselineComparison {
    /// True when any deviation was found (CLI exit code 1).
    pub fn has_deviations(&self) -> bool {
        !self.deviations.is_empty()
    }

    /// Hardened pretty JSON (terminal-dangerous characters as `\u` escapes) plus a trailing
    /// newline.
    pub fn to_json_bytes(&self) -> Vec<u8> {
        to_json_bytes(self)
    }
}

/// Compares one observed run with a baseline.
///
/// # Errors
///
/// [`CompareError::UnknownProfile`] when the baseline uses another profile,
/// [`CompareError::OptionsMismatch`] when `opts` differ from the baseline's options, the
/// errors of [`verify_content`] (a tampered baseline is never used), and a capture ID
/// collision ([`CompareError::Incompatible`] with class `capture_id_collision`) when the
/// observed run carries the capture ID of a baseline source but its events (when the source
/// records [`BaselineSource::events_sha256`]), input digest, input size or event count differ
/// from what the baseline recorded for that source.
pub fn compare(
    baseline: &Baseline,
    doc: &EvidenceDocument,
    rt: &Runtime,
    opts: &NormalizationOptions,
    limits: &AnalysisLimits,
) -> Result<BaselineComparison, CompareError> {
    check_comparable(baseline, opts)?;
    let source = &doc.capture.source;
    check_capture_identity(
        baseline,
        &doc.capture.capture_id,
        Some((source.sha256.as_str(), source.bytes)),
        u64::try_from(doc.events.len()).unwrap_or(u64::MAX),
        Some(doc),
    )?;
    let observed = normalize(doc, rt, opts, limits);
    Ok(build_comparison(baseline, &observed))
}

/// Compares an already normalized run with a baseline. Same checks as [`compare`], except
/// that the capture ID check can only compare the event count (a normalized run records
/// neither its input digest nor its events).
///
/// # Errors
///
/// As [`compare`].
pub fn compare_normalized(
    baseline: &Baseline,
    observed: &Normalized,
) -> Result<BaselineComparison, CompareError> {
    if observed.profile != NORMALIZATION_PROFILE {
        return Err(CompareError::UnknownProfile {
            found: clean(&observed.profile),
        });
    }
    check_comparable(baseline, &observed.options)?;
    check_capture_identity(
        baseline,
        &observed.capture_id,
        None,
        observed.event_count,
        None,
    )?;
    Ok(build_comparison(baseline, observed))
}

/// Refuses an observed run that carries the capture ID of a baseline source without being
/// that source's evidence as the baseline recorded it: different events (when the source
/// records an events digest and `doc` is known), a different input digest or size (when
/// known) or a different event count. Event references in the comparison name only observed
/// events, but a capture ID must not stand for two different event sequences. The events
/// digest is computed only when a source carries the observed capture ID.
fn check_capture_identity(
    baseline: &Baseline,
    capture_id: &str,
    input: Option<(&str, u64)>,
    event_count: u64,
    doc: Option<&EvidenceDocument>,
) -> Result<(), CompareError> {
    let mut observed_events: Option<Option<String>> = None;
    for s in baseline
        .sources
        .iter()
        .filter(|s| s.capture_id == capture_id)
    {
        let same_input =
            input.is_none_or(|(sha256, bytes)| s.input_sha256 == sha256 && s.input_bytes == bytes);
        let same_events = match (s.events_sha256.as_deref(), doc) {
            (Some(recorded), Some(doc)) => {
                observed_events
                    .get_or_insert_with(|| events_sha256(doc))
                    .as_deref()
                    == Some(recorded)
            }
            _ => true,
        };
        if !same_input || !same_events || s.event_count != event_count {
            return Err(CompareError::capture_id_collision(
                capture_id,
                "the observed run carries the capture ID of a baseline source, but its events, \
                 input digest, input size or event count differ from what the baseline \
                 recorded for that source",
            ));
        }
    }
    Ok(())
}

fn check_comparable(baseline: &Baseline, opts: &NormalizationOptions) -> Result<(), CompareError> {
    if baseline.profile != NORMALIZATION_PROFILE {
        return Err(CompareError::UnknownProfile {
            found: clean(&baseline.profile),
        });
    }
    if baseline.options != *opts {
        return Err(CompareError::OptionsMismatch {
            expected: baseline.options,
            found: *opts,
        });
    }
    verify_content(baseline)
}

fn baseline_variant(e: &BaselineBehavior) -> BaselineVariant {
    BaselineVariant {
        outcome: e.outcome,
        errno: e.errno.clone(),
        seen_in: e.seen_in,
        count_min: e.count_min,
        count_max: e.count_max,
    }
}

const NEW_LIMITED: &str = "the baseline's sources are partial; this behavior may have occurred \
in them outside the recorded coverage";
const MISSING_LIMITED: &str = "the observed run is partial; this behavior may have occurred \
outside the recorded coverage";
const BOTH_LIMITED: &str = "the observed run and the baseline's sources are partial; the \
difference may come from missing coverage rather than from different behavior";

/// `(outcome, errno)` → baseline entry of one behavior key.
type KnownVariants<'b> = BTreeMap<(&'static str, Option<&'b str>), &'b BaselineBehavior>;

/// Why a deviation of a key the baseline knows (`outcome_changed`, `count_changed`) may be
/// explained by missing coverage, mirroring the diff rule for modified keys: a recorded
/// variant missing from the observed run (or, with counting, observed fewer times than the
/// baseline's minimum) while the observed run is partial; or an observed variant the baseline
/// never recorded (or, with counting, observed more times than its maximum) while the baseline
/// has coverage limitations. Returns the fixed explanation, or `None`.
fn known_key_limitation(
    known: &KnownVariants<'_>,
    ob: &Behavior,
    counting: bool,
    observed_partial: bool,
    baseline_limited: bool,
) -> Option<&'static str> {
    let observed: BTreeMap<(&str, Option<&str>), u64> = ob
        .variants
        .iter()
        .map(|v| (v.signature(), v.count))
        .collect();
    let baseline_has_more = known.iter().any(|(sig, e)| match observed.get(sig) {
        None => true,
        Some(count) => counting && e.count_min.is_some_and(|min| *count < min),
    });
    let observed_has_more = ob.variants.iter().any(|v| match known.get(&v.signature()) {
        None => true,
        Some(e) => counting && e.count_max.is_some_and(|max| v.count > max),
    });
    match (
        baseline_has_more && observed_partial,
        observed_has_more && baseline_limited,
    ) {
        (true, true) => Some(BOTH_LIMITED),
        (true, false) => Some(MISSING_LIMITED),
        (false, true) => Some(NEW_LIMITED),
        (false, false) => None,
    }
}

fn build_comparison(b: &Baseline, n: &Normalized) -> BaselineComparison {
    let counting = b.options.count_multiplicity;
    let baseline_limited = !b.coverage_limitations.is_empty();
    let mut grouped: BTreeMap<BehaviorKey, Vec<&BaselineBehavior>> = BTreeMap::new();
    for e in &b.behaviors {
        grouped.entry(e.key()).or_default().push(e);
    }
    let mut deviations = Vec::new();
    for ob in &n.behaviors {
        let observed = Some(
            ob.variants
                .iter()
                .map(|v| VariantRef::from_variant(v, &n.capture_id))
                .collect::<Vec<_>>(),
        );
        let base = grouped.get(&ob.key);
        let (category, explanation) = match base {
            None => (
                DeviationCategory::for_new(ob.key.kind, ob.key.op),
                baseline_limited.then_some(NEW_LIMITED),
            ),
            Some(entries) => {
                let known: KnownVariants<'_> = entries
                    .iter()
                    .map(|e| ((outcome_str(e.outcome), e.errno.as_deref()), *e))
                    .collect();
                let category = if ob
                    .variants
                    .iter()
                    .any(|v| !known.contains_key(&v.signature()))
                {
                    DeviationCategory::OutcomeChanged
                } else if counting
                    && ob.variants.iter().any(|v| {
                        known.get(&v.signature()).is_some_and(|e| {
                            e.count_min.is_some_and(|min| v.count < min)
                                || e.count_max.is_some_and(|max| v.count > max)
                        })
                    })
                {
                    DeviationCategory::CountChanged
                } else {
                    continue;
                };
                let why = known_key_limitation(&known, ob, counting, n.partial, baseline_limited);
                (category, why)
            }
        };
        deviations.push(Deviation {
            category,
            kind: ob.key.kind,
            actor: ob.key.actor.to_string(),
            op: ob.key.op,
            target: ob.key.target.clone(),
            baseline: base.map(|entries| entries.iter().map(|e| baseline_variant(e)).collect()),
            observed,
            argv: ob.argv.clone(),
            coverage_limited: explanation.is_some(),
            explanation: explanation.map(str::to_string),
        });
    }
    for (key, entries) in &grouped {
        if n.behavior(key).is_some() {
            continue;
        }
        deviations.push(Deviation {
            category: DeviationCategory::MissingBehavior,
            kind: key.kind,
            actor: key.actor.to_string(),
            op: key.op,
            target: key.target.clone(),
            baseline: Some(entries.iter().map(|e| baseline_variant(e)).collect()),
            observed: None,
            argv: None,
            coverage_limited: n.partial,
            explanation: n.partial.then(|| MISSING_LIMITED.to_string()),
        });
    }
    deviations.sort_by(|x, y| {
        (x.category, x.kind, &x.actor, x.op, &x.target)
            .cmp(&(y.category, y.kind, &y.actor, y.op, &y.target))
    });

    let mut by_category: BTreeMap<String, u64> = DeviationCategory::ALL
        .iter()
        .map(|c| (c.as_str().to_string(), 0))
        .collect();
    for d in &deviations {
        let c = by_category
            .entry(d.category.as_str().to_string())
            .or_default();
        *c = c.saturating_add(1);
    }
    let summary = ComparisonSummary {
        deviations: u64::try_from(deviations.len()).unwrap_or(u64::MAX),
        coverage_limited: u64::try_from(deviations.iter().filter(|d| d.coverage_limited).count())
            .unwrap_or(u64::MAX),
        by_category,
    };
    BaselineComparison {
        format: BASELINE_COMPARISON_FORMAT.to_string(),
        format_version: BASELINE_COMPARISON_FORMAT_VERSION,
        profile: NORMALIZATION_PROFILE.to_string(),
        options: b.options,
        baseline: BaselineRef {
            name: b.name.clone(),
            content_sha256: b.content_sha256.clone(),
            source_count: u64::try_from(b.sources.len()).unwrap_or(u64::MAX),
            coverage_limited: baseline_limited,
        },
        observed: DiffSide {
            capture_id: n.capture_id.clone(),
            event_count: n.event_count,
            completeness: n.completeness.clone(),
            partial: n.partial,
            truncated: n.truncated,
            behavior_count: u64::try_from(n.behaviors.len()).unwrap_or(u64::MAX),
            notes: n.notes.clone(),
        },
        summary,
        deviations,
        exits: exit_deviations(b, n),
    }
}

fn exit_deviations(b: &Baseline, n: &Normalized) -> Vec<ExitDeviation> {
    let mut roles: BTreeMap<&str, (Vec<String>, Vec<String>)> = BTreeMap::new();
    for e in &b.exits {
        roles.entry(e.role.as_str()).or_default().0 = e.statuses.clone();
    }
    for e in &n.exits {
        roles.entry(e.role.as_str()).or_default().1 = e.statuses.clone();
    }
    roles
        .into_iter()
        .map(|(role, (baseline, observed))| {
            let new_statuses = observed
                .iter()
                .filter(|s| s.as_str() != "not_observed" && !baseline.contains(s))
                .cloned()
                .collect();
            ExitDeviation {
                role: role.to_string(),
                baseline,
                observed,
                new_statuses,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn created_at_syntax() {
        assert!(valid_created_at("2026-12-04T00:00:00Z"));
        assert!(valid_created_at("2026-12-04T00:00:00.5+01:00"));
        assert!(!valid_created_at(""));
        assert!(!valid_created_at("yesterday"));
        assert!(!valid_created_at("2026-12-04 00:00"));
        assert!(!valid_created_at(&"1".repeat(MAX_CREATED_AT_BYTES + 1)));
        assert!(valid_created_at(&"1".repeat(MAX_CREATED_AT_BYTES)));
    }

    #[test]
    fn names() {
        assert!(validate_name("known good").is_ok());
        assert!(validate_name("").is_err());
        assert!(validate_name("a\nb").is_err());
        assert!(validate_name("a\u{202e}b").is_err());
        assert!(validate_name(&"n".repeat(MAX_BASELINE_NAME_BYTES)).is_ok());
        assert!(validate_name(&"n".repeat(MAX_BASELINE_NAME_BYTES + 1)).is_err());
    }

    #[test]
    fn categories() {
        use BehaviorKind as B;
        use DeviationCategory as D;
        use OpClass as C;
        assert_eq!(D::for_new(B::Exec, C::Exec), D::NewExecution);
        assert_eq!(D::for_new(B::Network, C::Connect), D::NewDestination);
        assert_eq!(D::for_new(B::Network, C::Bind), D::NewBehavior);
        assert_eq!(D::for_new(B::Library, C::Load), D::NewDependency);
        assert_eq!(D::for_new(B::Library, C::Probe), D::NewBehavior);
        assert_eq!(D::for_new(B::File, C::Write), D::NewModification);
        assert_eq!(D::for_new(B::File, C::OpenRead), D::NewBehavior);
        for c in D::ALL {
            assert_eq!(
                serde_json::to_string(&c).unwrap_or_default(),
                format!("\"{}\"", c.as_str())
            );
        }
    }

    /// A baseline is refused, before anything is written, when its serialized form would be
    /// larger than the readers accept; at exactly the limit it is created.
    #[test]
    fn create_refuses_a_baseline_larger_than_the_read_limit() {
        let text = "1 execve(\"/usr/bin/app\", [\"app\"], 0x7ffd /* 3 vars */) = 0\n\
                    1 openat(AT_FDCWD, \"/srv/a\", O_RDONLY) = 3\n\
                    1 exit_group(0) = ?\n1 +++ exited with 0 +++\n";
        let doc = runfoil_strace::import_bytes(
            text.as_bytes(),
            &runfoil_strace::ImportOptions::default(),
        );
        let limits = AnalysisLimits::default();
        let rt = runfoil_runtime::reconstruct(&doc, &limits);
        let digest = "0".repeat(64);
        let inputs = [BaselineInput {
            doc: &doc,
            runtime: &rt,
            evidence_sha256: &digest,
            manifest: ManifestStatus::Verified,
        }];
        let opts = NormalizationOptions::default();
        let made = |max| {
            create_bounded(
                &inputs,
                "b",
                &opts,
                Some("2026-12-04T00:00:00Z"),
                &limits,
                max,
            )
        };
        let size = made(usize::MAX).unwrap().to_json_bytes().len();
        assert_eq!(made(size).unwrap().to_json_bytes().len(), size);
        let refused = made(size - 1).unwrap_err();
        assert_eq!(
            refused,
            CompareError::LimitExceeded {
                what: BASELINE_SIZE_LIMIT,
                max: size - 1,
            }
        );
        assert_eq!(refused.class(), "limit_exceeded");
        // The public entry point uses the readers' limit.
        assert!(fits_in(&made(usize::MAX).unwrap(), MAX_BASELINE_BYTES));
    }

    #[test]
    fn content_lines_include_counts_only_when_present() {
        let mut e = BaselineBehavior {
            kind: BehaviorKind::File,
            actor: "/bin/a".into(),
            op: OpClass::OpenRead,
            target: "/etc/x\ty".into(),
            outcome: Outcome::Completed,
            errno: None,
            seen_in: 2,
            count_min: None,
            count_max: None,
        };
        assert_eq!(
            content_bytes(std::slice::from_ref(&e)),
            b"file\t/bin/a\topen_read\t/etc/x\\ty\tcompleted\t\t2\n".to_vec()
        );
        e.count_min = Some(1);
        e.count_max = Some(3);
        assert_eq!(
            content_bytes(&[e]),
            b"file\t/bin/a\topen_read\t/etc/x\\ty\tcompleted\t\t2\t1\t3\n".to_vec()
        );
        assert_eq!(content_bytes(&[]), Vec::<u8>::new());
    }
}
