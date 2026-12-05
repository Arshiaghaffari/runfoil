//! Findings and diagnosis (`runfoil-diagnosis/1`).
//!
//! [`diagnose`] evaluates every rule of the [catalog](crate::rules) against an evidence
//! document and its reconstructed runtime state and returns a ranked [`Diagnosis`].
//!
//! # Findings
//!
//! Each [`Finding`] states the exact observation and its outcome (`statement`, `outcome`,
//! `errno`), why it matters, the supporting event IDs, assumptions, plausible alternatives,
//! missing context and specific next steps. `confidence` is the confidence class of the
//! `statement` (a failed call on a directly recorded path is `verified`); `severity` is set
//! independently of it.
//!
//! A finding is a `diagnosis` (and carries a [`RootCause`]) only when the root-cause policy
//! allows it: a failure in a process that later terminated abnormally, with no later
//! successful alternative, selected as the primary candidate for that termination, and no
//! other process recorded as sending the signal that ended it. The root-cause statement is
//! never `verified`: it is `correlated` when the failure is the only strong candidate, the
//! process wrote to standard error after it (before any later exec), no failure that no rule
//! covers, no exec replacing the program and no abnormal termination of a child came between
//! them, the failing path carries no lexically resolved `..`, and the termination is not a
//! death by a signal that is a kernel fault, kernel-sent or unattributed; `hypothesis`
//! otherwise. Cascading
//! symptoms (stderr writes, the termination) are grouped under the root finding with their
//! own event IDs, and the termination is then not reported again as a separate
//! abnormal-termination finding.
//!
//! # Attribution
//!
//! A statement names the process with the image it was running at the cited event
//! (`p1 (pid 4310, /usr/bin/app)`); an image the trace does not establish (an exec of an
//! unknown image, an elided executable chain) is `image unknown`. Paths are shown with the
//! recorded argument when the runtime derived them from it or resolved it elsewhere
//! (`/etc/app.conf (recorded as /etc/app/../app.conf)`, `/etc/shadow (path argument
//! /tmp/d/../shadow)`). Records with the importer note `ambiguous_pid_reuse` (a reused task
//! ID printed between a clone's entry and its return of that ID) are unattributed: RF-D009
//! cites and names them, a finding about one describes the process as `pid 200 (p2 or p3,
//! image unknown: the record is ambiguous after PID reuse)`, an exec among them is part of
//! neither instance's image, and the new instance's findings are coverage-limited and never
//! RF-D007.
//!
//! # Ranking
//!
//! See [`RANKING_POLICY`]. At most `max_rendered_findings` findings are rendered and
//! `suppressed.count` counts the rest; RF-D009 (incomplete evidence) is always rendered when
//! it applies (it takes the last rendered slot when it would fall outside the cap). Each
//! finding lists at most `max_refs_per_finding` event IDs and `supporting_events_total`
//! counts all cited events.

mod behavior;
mod cause;
mod ctx;
mod failures;
mod lifecycle;
mod text;

use std::cmp::Reverse;
use std::collections::BTreeSet;

use runfoil_core::limits::AnalysisLimits;
use runfoil_core::version::{DIAGNOSIS_FORMAT, DIAGNOSIS_FORMAT_VERSION};
use runfoil_core::{
    CaptureCompleteness, Confidence, EvidenceDocument, Outcome, ParseCompleteness, ParseQuality,
    Severity,
};
use runfoil_runtime::Runtime;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::rules::{self, RULESET_VERSION};
use crate::util::Refs;
use ctx::Ctx;

/// Ranking policy recorded in every diagnosis.
pub const RANKING_POLICY: &str = "Findings are ordered by (1) category group: missing executable, configuration or dependency; then permission and resource failures; then failed child initialization; then connection failures; then abnormal termination; then evidence coverage; then behavioral observations; (2) severity, high first; (3) confidence of the statement, verified first (verified, derived, correlated, hypothesis, unknown); (4) sequence number of the anchor event, earliest first; (5) rule ID; (6) target text; (7) process instance. At most max_rendered_findings findings are rendered; the remainder is counted in suppressed. The incomplete-evidence finding (RF-D009) is always rendered when it applies: if it ranks outside the cap, it takes the last rendered slot.";

/// Reason recorded in [`Suppressed::reason`] when findings beyond `max_rendered_findings`
/// were not rendered.
pub const SUPPRESSED_RENDER_LIMIT: &str = "max_rendered_findings";
/// Reason recorded when the internal candidate bound was also reached.
pub const SUPPRESSED_CANDIDATE_LIMIT: &str = "max_rendered_findings,candidate_limit";

/// Hard bound on candidate findings collected before ranking (memory bound). Candidates
/// beyond it are counted as suppressed.
pub const MAX_CANDIDATES: usize = 1_000_000;

/// The `runfoil-diagnosis/1` document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diagnosis {
    /// Always `runfoil-diagnosis`.
    pub format: String,
    /// Always 1.
    pub format_version: u32,
    /// Capture the findings were derived from. Event IDs are meaningful only inside it.
    pub capture_id: String,
    /// [`RULESET_VERSION`] of the rules that produced the findings.
    pub ruleset_version: String,
    /// [`RANKING_POLICY`].
    pub ranking_policy: String,
    /// Completeness of the evidence, copied from the document.
    pub coverage: Coverage,
    /// Ranked findings (`rank` 1 first).
    pub findings: Vec<Finding>,
    /// Findings that were not rendered.
    pub suppressed: Suppressed,
}

/// Evidence coverage copied from `capture.completeness`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Coverage {
    /// Capture coverage.
    pub capture: CaptureCompleteness,
    /// Parser coverage.
    pub parse: ParseCompleteness,
    /// Machine-readable reason codes.
    pub reasons: Vec<String>,
}

/// Count of findings that were not rendered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Suppressed {
    /// Number of findings not rendered.
    pub count: u64,
    /// Why (`max_rendered_findings`, `max_rendered_findings,candidate_limit`); `None` when
    /// `count` is 0.
    pub reason: Option<String>,
}

/// One finding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    /// `<rule_id>@<first supporting event>` (`RF-D002@e11`): the anchor event, which is the
    /// earliest cited event for findings without a primary event, and which names the
    /// finding even when `max_refs_per_finding` lists no events. `<rule_id>@capture` for a
    /// capture-level finding that cites no event. Unique within a diagnosis (a `#<n>` suffix
    /// separates the rare collisions).
    pub id: String,
    /// Rule that produced the finding.
    pub rule_id: String,
    /// Version of that rule.
    pub rule_version: u32,
    /// `diagnosis` when a root cause is stated, else `observation`.
    pub kind: FindingKind,
    /// Short title. May contain untrusted text (paths).
    pub title: String,
    /// The exact observation and its outcome. May contain untrusted text.
    pub statement: String,
    /// What the finding is about: a path, endpoint, program name, process instance ID or the
    /// capture ID. Untrusted text.
    pub target: String,
    /// Outcome of the primary observation (`None` for capture-level findings).
    pub outcome: Option<Outcome>,
    /// Errno of the primary observation, when it failed.
    pub errno: Option<String>,
    /// Why the observation matters.
    pub why_it_matters: String,
    /// Severity, independent of confidence.
    pub severity: Severity,
    /// Confidence class of `statement`.
    pub confidence: Confidence,
    /// Root-cause statement, only for `diagnosis` findings.
    pub root_cause: Option<RootCause>,
    /// Supporting event IDs: the anchor event first, then the other cited events in event
    /// order (at most `max_refs_per_finding`).
    pub supporting_events: Vec<String>,
    /// Number of cited events, including those not listed.
    pub supporting_events_total: u64,
    /// Assumptions the statement relies on.
    pub assumptions: Vec<String>,
    /// Plausible alternative explanations, including benign ones.
    pub alternatives: Vec<String>,
    /// What the trace does not show that would settle the question.
    pub missing_context: Vec<String>,
    /// Specific verification or remediation steps.
    pub next_steps: Vec<String>,
    /// Cascading symptoms grouped under this finding, each with its own events.
    pub symptoms: Vec<Symptom>,
    /// True when incomplete evidence weakens the finding (see RF-D009).
    pub coverage_limited: bool,
    /// 1-based rank.
    pub rank: u32,
}

/// Finding kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    /// A verified or derived observation without a causal claim.
    Observation,
    /// An observation plus a root-cause statement.
    Diagnosis,
}

/// A root-cause statement. Its confidence is `correlated` or `hypothesis`, never
/// `verified`: system call traces do not record causality.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootCause {
    /// The causal statement.
    pub statement: String,
    /// Its confidence class.
    pub confidence: Confidence,
}

/// A cascading symptom grouped under a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Symptom {
    /// What was observed.
    pub statement: String,
    /// Events that show it (at most `max_refs_per_finding`).
    pub events: Vec<String>,
}

impl Diagnosis {
    /// The diagnosis as a JSON value (the `runfoil-diagnosis/1` document).
    pub fn to_json(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }
}

/// Evaluates every rule and returns the ranked diagnosis of `doc`.
///
/// Never fails and never panics on malformed documents. Output is deterministic for
/// identical input.
pub fn diagnose(doc: &EvidenceDocument, rt: &Runtime, limits: &AnalysisLimits) -> Diagnosis {
    let ctx = Ctx::new(doc, rt, limits);
    let mut set = MatchSet::new(MAX_CANDIDATES);
    failures::detect(&ctx, &mut set);
    let mut absorbed = failures::assign_roots(&ctx, &mut set);
    failures::finalize(&ctx, &mut set);
    lifecycle::detect(&ctx, &mut set, &mut absorbed);
    behavior::detect(&ctx, &mut set);

    let total = u64::try_from(set.matches.len())
        .unwrap_or(u64::MAX)
        .saturating_add(set.dropped);
    let mut order: Vec<usize> = (0..set.matches.len()).collect();
    order.sort_by(|&a, &b| match (set.matches.get(a), set.matches.get(b)) {
        (Some(x), Some(y)) => rank_key(&ctx, x).cmp(&rank_key(&ctx, y)),
        _ => a.cmp(&b),
    });
    let max = usize::try_from(limits.max_rendered_findings).unwrap_or(usize::MAX);
    let selected = select_rendered(&set.matches, &order, max);
    let mut findings = Vec::new();
    let mut ids = BTreeSet::new();
    for &i in &selected {
        let Some(m) = set.matches.get(i) else {
            continue;
        };
        let rank = u32::try_from(findings.len().saturating_add(1)).unwrap_or(u32::MAX);
        let mut f = render(&ctx, m, rank);
        if !ids.insert(f.id.clone()) {
            // `ids` holds one entry per earlier finding, so one of these
            // `findings.len() + 1` suffixes is free.
            let base = f.id.clone();
            for n in 2..=findings.len().saturating_add(2) {
                let candidate = format!("{base}#{n}");
                if ids.insert(candidate.clone()) {
                    f.id = candidate;
                    break;
                }
            }
        }
        findings.push(f);
    }
    let rendered = u64::try_from(findings.len()).unwrap_or(u64::MAX);
    let count = total.saturating_sub(rendered);
    let reason = if count == 0 {
        None
    } else if set.dropped > 0 {
        Some(SUPPRESSED_CANDIDATE_LIMIT.to_string())
    } else {
        Some(SUPPRESSED_RENDER_LIMIT.to_string())
    };
    let c = &doc.capture.completeness;
    Diagnosis {
        format: DIAGNOSIS_FORMAT.to_string(),
        format_version: DIAGNOSIS_FORMAT_VERSION,
        capture_id: doc.capture.capture_id.clone(),
        ruleset_version: RULESET_VERSION.to_string(),
        ranking_policy: RANKING_POLICY.to_string(),
        coverage: Coverage {
            capture: c.capture,
            parse: c.parse,
            reasons: c.reasons.clone(),
        },
        findings,
        suppressed: Suppressed { count, reason },
    }
}

/// The matches to render, in rank order: the first `max` of `order`, except that an RF-D009
/// match ranked outside them takes the last slot (when `max` is at least 1), so the finding
/// that says the evidence is incomplete is never suppressed.
fn select_rendered(matches: &[Match], order: &[usize], max: usize) -> Vec<usize> {
    let mut selected: Vec<usize> = order.iter().copied().take(max).collect();
    let coverage = order
        .iter()
        .skip(max)
        .copied()
        .find(|&i| matches.get(i).is_some_and(|m| m.rule == rules::RF_D009));
    if let Some(c) = coverage
        && selected.pop().is_some()
    {
        selected.push(c);
    }
    selected
}

// ----- internal match model ---------------------------------------------------------------

/// How strongly a failure qualifies as a root-cause candidate for a later abnormal
/// termination of the same process. Ordered: a tier is considered only when no candidate of
/// a higher tier exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Strength {
    /// Not a candidate.
    None,
    /// Weak, lowest tier: a well-known optional runtime lookup that fails on most hosts
    /// (considered only when no other candidate exists).
    Optional,
    /// Considered only when no strong candidate exists (failed probes, failures with a
    /// possible fallback).
    Weak,
    /// An unresolved failure of a required-looking operation.
    Strong,
}

/// Root-cause link of a primary candidate.
#[derive(Debug, Clone)]
pub(crate) struct RootLink {
    /// Event index of the termination record.
    pub(crate) term_event: usize,
    /// Completed stderr writes between the failure and the termination.
    pub(crate) writes: Refs,
    /// Confidence of the root-cause statement.
    pub(crate) confidence: Confidence,
    /// Other candidates for the same termination: (rule ID, anchor event index).
    pub(crate) others: Vec<(&'static str, usize)>,
    /// Number of other candidates, including those not listed.
    pub(crate) others_total: usize,
    /// Number of other candidates in the same strength tier as the primary one. Only these
    /// make the selection ambiguous; candidates of a lower tier are listed as alternatives.
    pub(crate) rivals: usize,
    /// Failed calls of the process strictly between the failure and the termination that no
    /// rule covers (see `failures::uncovered`).
    pub(crate) uncovered: Refs,
    /// The termination is a kernel-generated fault.
    pub(crate) fault: bool,
    /// The process was killed by a signal whose sender the trace does not show.
    pub(crate) unattributed: bool,
    /// The process was killed by a signal the kernel sent for a terminal, timer, resource
    /// limit or other kernel event (not a fault).
    pub(crate) kernel_sent: bool,
    /// The first completed exec of the process between the failure and the termination: the
    /// termination belongs to the program that replaced the failing one.
    pub(crate) exec_after: Option<usize>,
    /// Children of the process that terminated abnormally between the failure and the
    /// termination (see `Ctx::failed_children`).
    pub(crate) children: Vec<(usize, usize, Option<usize>)>,
    /// How the failing path was recorded when a `..` in it was resolved lexically
    /// (`recorded as /etc/app/../app.conf`): the missing name may be a directory on the way.
    pub(crate) dotdot: Option<String>,
    /// Tier of the pool the primary candidate was selected from.
    pub(crate) tier: Strength,
}

/// Rule-specific data needed to render a match.
#[derive(Debug, Clone)]
pub(crate) enum Detail {
    /// No extra data.
    None,
    /// RF-D001: whether every attempt used the same path.
    Exec { single_path: bool },
    /// RF-D002: whether every failure was a probe (stat/access/readlink).
    MissingFile {
        /// Only stat/access-style probes failed (no open).
        probe_only: bool,
        /// Distinct locations in the fallback chain (1 for a single path).
        locations: u32,
        /// Why the path is a well-known optional runtime lookup, when it is one.
        optional: Option<&'static str>,
        /// A later successful access of a related file name after the last failure: a
        /// possible fallback (event index).
        possible_fallback: Option<usize>,
    },
    /// RF-D003: the syscall and whether it was a probe.
    Permission { action: String, probe: bool },
    /// RF-D005: whether the outcome is unresolved, and whether SO_ERROR resolved it.
    Connection {
        unresolved: bool,
        resolved_later: bool,
        /// Why the endpoint is a well-known optional local service, when it is one.
        optional: Option<&'static str>,
        /// A later established connection to another address on the same port: an address
        /// fallback when both name this host, else only a possible fallback.
        fallback: Option<ctx::SamePort>,
    },
    /// RF-D007: parent process, spawn event and reason.
    ChildInit {
        parent: usize,
        spawn: Option<usize>,
        reason: ChildReason,
        after_exec_ops: usize,
    },
    /// RF-D009: reason codes, and the records that are ambiguous after PID reuse.
    Coverage {
        reasons: Vec<String>,
        ambiguous: Refs,
    },
    /// RF-B001: temporary directory.
    TempExec { dir: &'static str },
    /// RF-B002: category and the events of each access level.
    Sensitive(Box<SensitiveAccess>),
    /// RF-B003: confirmed modifications and write-capable opens.
    Config(Box<ConfigChange>),
    /// RF-B004: established creations and created-or-truncated opens.
    NewFile(Box<NewFile>),
    /// RF-B005: whether an ID 0 was set / capabilities changed.
    Credentials { to_root: bool, caps: bool },
    /// RF-B006: whether a file was mapped writable and executable.
    WxMemory { file_backed: bool },
}

/// Why a child failed to initialize (RF-D007).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChildReason {
    /// Every exec attempt failed.
    ExecFailed,
    /// Terminated without attempting an exec.
    BeforeExec,
    /// Terminated right after a successful exec (no work done).
    AfterExec,
}

/// RF-B002 access levels.
#[derive(Debug, Clone)]
pub(crate) struct SensitiveAccess {
    pub(crate) category: &'static str,
    pub(crate) probes: Refs,
    pub(crate) attempts: Refs,
    pub(crate) opens: Refs,
    pub(crate) reads: Refs,
    pub(crate) bytes_read: u64,
    /// Reads that were reflink clones, of unknown size (counted in `reads`, not in
    /// `bytes_read`).
    pub(crate) clones: u64,
    pub(crate) open_confidence: Confidence,
    pub(crate) read_confidence: Confidence,
    pub(crate) attempt_errno: Option<String>,
    pub(crate) attempt_outcome: Option<Outcome>,
    pub(crate) probe_outcome: Option<Outcome>,
    pub(crate) probe_errno: Option<String>,
}

/// RF-B003 evidence.
#[derive(Debug, Clone)]
pub(crate) struct ConfigChange {
    /// Every confirmed change, recorded or implied, in event order.
    pub(crate) confirmed: Refs,
    /// Confirmed truncations by an open with `O_TRUNC` (implied; also in `confirmed`).
    pub(crate) truncating_opens: Refs,
    /// Completed reflink clones into the file, of unknown size (implied; also in
    /// `confirmed`).
    pub(crate) clones: Refs,
    /// Write-capable opens that are no confirmed change.
    pub(crate) capable: Refs,
    /// Creating opens with `O_TRUNC` of a file not shown existing before: created or
    /// truncated, unknown which (also in `capable`).
    pub(crate) created_or_truncated: Refs,
    /// Kinds of the confirmed changes (`write`, `O_TRUNC truncation`, `reflink clone of
    /// unknown size`, …).
    pub(crate) kinds: BTreeSet<&'static str>,
    pub(crate) critical: bool,
    /// Weakest confidence of the recorded changes (writes, truncate calls, renames onto,
    /// unlinks, chmod, chown), if any.
    pub(crate) recorded_confidence: Option<Confidence>,
    /// Weakest confidence of the implied changes (truncating opens and clones; at most
    /// derived), if any.
    pub(crate) implied_confidence: Option<Confidence>,
    pub(crate) bytes_written: u64,
}

/// RF-B004 evidence.
#[derive(Debug, Clone)]
pub(crate) struct NewFile {
    pub(crate) established: Refs,
    pub(crate) hows: BTreeSet<&'static str>,
}

/// A candidate finding before ranking and rendering. Kept small: text is produced only for
/// the findings that are rendered.
#[derive(Debug, Clone)]
pub(crate) struct Match {
    pub(crate) rule: &'static str,
    pub(crate) severity: Severity,
    pub(crate) confidence: Confidence,
    pub(crate) process: Option<usize>,
    pub(crate) anchor: Option<usize>,
    pub(crate) events: Refs,
    pub(crate) extra: Refs,
    pub(crate) target: String,
    pub(crate) outcome: Option<Outcome>,
    pub(crate) errno: Option<String>,
    pub(crate) strength: Strength,
    pub(crate) root: Option<RootLink>,
    pub(crate) shadowed_by: Option<usize>,
    pub(crate) detail: Detail,
}

impl Match {
    pub(crate) fn new(
        rule: &'static str,
        ctx: &Ctx,
        process: Option<usize>,
        target: String,
    ) -> Self {
        Self {
            rule,
            severity: Severity::Info,
            confidence: Confidence::Verified,
            process,
            anchor: None,
            events: Refs::new(ctx.refs_cap),
            extra: Refs::new(ctx.refs_cap),
            target,
            outcome: None,
            errno: None,
            strength: Strength::None,
            root: None,
            shadowed_by: None,
            detail: Detail::None,
        }
    }

    /// Records a primary event (the first one becomes the anchor).
    pub(crate) fn push_event(&mut self, index: usize) {
        if self.anchor.is_none() {
            self.anchor = Some(index);
        }
        self.events.push(index);
    }

    /// Records derivation events (descriptor/cwd establishing events, resolvers) by ID.
    pub(crate) fn push_support(&mut self, ctx: &Ctx, ids: &[String]) {
        for id in ids {
            if let Some(i) = ctx.events.get(id) {
                self.extra.push(i);
            }
        }
    }
}

/// Candidate collection with a hard bound.
pub(crate) struct MatchSet {
    pub(crate) matches: Vec<Match>,
    pub(crate) dropped: u64,
    cap: usize,
}

impl MatchSet {
    fn new(cap: usize) -> Self {
        Self {
            matches: Vec::new(),
            dropped: 0,
            cap,
        }
    }

    /// Adds a candidate; `None` (and a dropped count) when the bound is reached. The
    /// incomplete-evidence finding (RF-D009, at most one per diagnosis) is always kept, so
    /// the bound never hides that the evidence is incomplete.
    pub(crate) fn add(&mut self, m: Match) -> Option<usize> {
        if self.matches.len() >= self.cap && m.rule != rules::RF_D009 {
            self.dropped = self.dropped.saturating_add(1);
            return None;
        }
        self.matches.push(m);
        Some(self.matches.len().saturating_sub(1))
    }

    pub(crate) fn get_mut(&mut self, i: usize) -> Option<&mut Match> {
        self.matches.get_mut(i)
    }
}

/// Text of a finding produced by a rule-specific renderer.
#[derive(Debug, Default)]
pub(crate) struct Draft {
    pub(crate) title: String,
    pub(crate) statement: String,
    pub(crate) why: Option<String>,
    pub(crate) root_cause: Option<RootCause>,
    pub(crate) assumptions: Vec<String>,
    pub(crate) alternatives: Vec<String>,
    pub(crate) missing_context: Vec<String>,
    pub(crate) next_steps: Vec<String>,
    pub(crate) symptoms: Vec<(String, Refs)>,
    /// Processes other than `Match::process` that the finding is about.
    pub(crate) involved: Vec<usize>,
    /// Events to cite before symptoms and derivations (e.g. the termination).
    pub(crate) key_events: Vec<usize>,
    /// Further events the text refers to (alternatives such as a possible fallback, a
    /// signal sender or a later uncovered failure), cited after the symptoms.
    pub(crate) cited: Vec<usize>,
}

type RankKey<'a> = (
    u8,
    Reverse<Severity>,
    Confidence,
    u64,
    &'a str,
    &'a str,
    usize,
);

fn rank_key<'a>(ctx: &Ctx, m: &'a Match) -> RankKey<'a> {
    let group = rules::spec(m.rule).map_or(u8::MAX, |s| s.category.rank_group());
    let seq = m
        .anchor
        .and_then(|i| ctx.doc.events.get(i))
        .map_or(u64::MAX, |e| e.seq);
    (
        group,
        Reverse(m.severity),
        m.confidence,
        seq,
        m.rule,
        m.target.as_str(),
        m.process.unwrap_or(usize::MAX),
    )
}

fn render(ctx: &Ctx, m: &Match, rank: u32) -> Finding {
    let draft = match m.rule.as_bytes().get(3) {
        Some(b'D') => match m.rule {
            rules::RF_D006 | rules::RF_D007 | rules::RF_D009 => lifecycle::draft(ctx, m),
            _ => failures::draft(ctx, m),
        },
        _ => behavior::draft(ctx, m),
    };
    let spec = rules::spec(m.rule);
    let cap = ctx.refs_cap;

    // Supporting events: anchor first, then by priority (key events, primary events,
    // symptoms, derivations) up to the cap, emitted in event order after the anchor.
    let mut cited_list = draft.cited.clone();
    cited_list.sort_unstable();
    cited_list.dedup();
    let cited = Refs::from_slice(cap, &cited_list);
    let mut groups: Vec<&Refs> = vec![&m.events];
    for (_, r) in &draft.symptoms {
        groups.push(r);
    }
    groups.push(&cited);
    groups.push(&m.extra);
    // A finding without a primary event (RF-D009) is anchored at its earliest cited event,
    // so its ID does not depend on the reference cap.
    let anchor = m
        .anchor
        .or_else(|| groups.iter().filter_map(|g| g.first()).min());
    let (supporting, total) = select_refs(ctx, anchor, &draft.key_events, &groups, cap);

    // `<rule>@<first supporting event>` (the anchor, also when every reference was capped
    // away); `capture` for capture-level findings that cite no event.
    let id = match anchor.and_then(|i| ctx.doc.events.get(i)) {
        Some(e) => format!("{}@{}", m.rule, e.id),
        None => format!("{}@capture", m.rule),
    };
    let coverage_limited = m.rule != rules::RF_D009 && {
        let mut procs: Vec<usize> = m.process.into_iter().collect();
        procs.extend(draft.involved.iter().copied());
        ctx.all_limited
            || procs.iter().any(|&p| ctx.proc_limited(p))
            || supporting_partial(ctx, &groups)
    };
    let mut alternatives = draft.alternatives;
    let mut next_steps = draft.next_steps;
    let mut missing = draft.missing_context;
    if let Some(s) = spec {
        push_unique(&mut alternatives, s.benign.iter().map(|b| b.to_string()));
        // A draft's own next step is the specific form of the catalog's first (generic) one,
        // so that generic step is not repeated next to it.
        let skip = usize::from(!next_steps.is_empty());
        push_unique(
            &mut next_steps,
            s.next_steps.iter().skip(skip).map(|b| b.to_string()),
        );
    }
    if coverage_limited {
        push_unique(
            &mut missing,
            std::iter::once(
                "The evidence is incomplete for this finding (see RF-D009); conclusions that rely on the absence of later events are weaker."
                    .to_string(),
            ),
        );
    }
    let symptoms = draft
        .symptoms
        .iter()
        .map(|(statement, refs)| Symptom {
            statement: statement.clone(),
            events: refs
                .list()
                .iter()
                .filter_map(|&i| ctx.doc.events.get(i).map(|e| e.id.clone()))
                .collect(),
        })
        .collect();
    let kind = if draft.root_cause.is_some() {
        FindingKind::Diagnosis
    } else {
        FindingKind::Observation
    };
    Finding {
        id,
        rule_id: m.rule.to_string(),
        rule_version: spec.map_or(1, |s| s.version),
        kind,
        title: draft.title,
        statement: draft.statement,
        target: m.target.clone(),
        outcome: m.outcome,
        errno: m.errno.clone(),
        why_it_matters: draft
            .why
            .unwrap_or_else(|| spec.map_or_else(String::new, |s| s.why.to_string())),
        severity: m.severity,
        confidence: m.confidence,
        root_cause: draft.root_cause,
        supporting_events: supporting,
        supporting_events_total: total,
        assumptions: draft.assumptions,
        alternatives,
        missing_context: missing,
        next_steps,
        symptoms,
        coverage_limited,
        rank,
    }
}

fn push_unique(list: &mut Vec<String>, items: impl IntoIterator<Item = String>) {
    for item in items {
        if !list.contains(&item) {
            list.push(item);
        }
    }
}

fn supporting_partial(ctx: &Ctx, groups: &[&Refs]) -> bool {
    groups.iter().any(|r| {
        r.list().iter().any(|&i| {
            ctx.doc
                .events
                .get(i)
                .is_some_and(|e| e.parse != ParseQuality::Complete)
        })
    })
}

/// Bound on the key events a draft may prioritize (drafts add at most one).
const MAX_KEY_EVENTS: usize = 8;

/// Selects at most `cap` events: the anchor, then the `key` events, then events from
/// `groups` in priority order. Returns the IDs (anchor first, the rest in event order) and the
/// total number of cited events: the distinct retained events plus every event a group
/// counted but did not retain. The anchor and the key events are always members of some
/// group, so they are counted there. The total is exact unless one event is cited in two
/// groups that both exceed the cap; it is then an upper bound.
fn select_refs(
    ctx: &Ctx,
    anchor: Option<usize>,
    key: &[usize],
    groups: &[&Refs],
    cap: usize,
) -> (Vec<String>, u64) {
    let mut all: BTreeSet<usize> = BTreeSet::new();
    let mut omitted: u64 = 0;
    for g in groups {
        all.extend(g.list().iter().copied());
        omitted = omitted.saturating_add(g.omitted());
    }
    let mut picked: BTreeSet<usize> = BTreeSet::new();
    let mut first: Option<usize> = None;
    if cap > 0
        && let Some(a) = anchor
    {
        picked.insert(a);
        first = Some(a);
    }
    let priority = key.iter().take(MAX_KEY_EVENTS);
    for &i in priority.chain(groups.iter().flat_map(|g| g.list().iter())) {
        if picked.len() >= cap {
            break;
        }
        picked.insert(i);
    }
    let total = u64::try_from(all.len())
        .unwrap_or(u64::MAX)
        .saturating_add(omitted)
        .max(u64::try_from(picked.len()).unwrap_or(u64::MAX));
    let mut out = Vec::with_capacity(picked.len());
    if let Some(a) = first
        && let Some(e) = ctx.doc.events.get(a)
    {
        out.push(e.id.clone());
    }
    for &i in &picked {
        if Some(i) == first {
            continue;
        }
        if let Some(e) = ctx.doc.events.get(i) {
            out.push(e.id.clone());
        }
    }
    (out, total)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bare(rule: &'static str) -> Match {
        Match {
            rule,
            severity: Severity::Info,
            confidence: Confidence::Verified,
            process: None,
            anchor: None,
            events: Refs::new(1),
            extra: Refs::new(1),
            target: String::new(),
            outcome: None,
            errno: None,
            strength: Strength::None,
            root: None,
            shadowed_by: None,
            detail: Detail::None,
        }
    }

    #[test]
    fn coverage_finding_is_kept_beyond_the_candidate_bound() {
        let mut set = MatchSet::new(2);
        assert!(set.add(bare(rules::RF_D002)).is_some());
        assert!(set.add(bare(rules::RF_B004)).is_some());
        assert!(set.add(bare(rules::RF_D006)).is_none());
        assert_eq!(set.add(bare(rules::RF_D009)), Some(2));
        assert_eq!(set.dropped, 1);
        // The coverage finding ranks last but still takes the last rendered slot.
        let order: Vec<usize> = (0..set.matches.len()).collect();
        assert_eq!(select_rendered(&set.matches, &order, 2), vec![0, 2]);
        assert_eq!(select_rendered(&set.matches, &order, 3), vec![0, 1, 2]);
        assert!(select_rendered(&set.matches, &order, 0).is_empty());
    }
}
