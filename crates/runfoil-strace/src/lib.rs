//! Runfoil strace import: turns strace text output into a redacted, versioned
//! [`EvidenceDocument`].
//!
//! The importer reads its input in chunks, hashes every consumed byte, enforces the
//! [`ParseLimits`] carried in [`ImportOptions`], and never fails on malformed input:
//! anything it cannot understand becomes accounting, bounded warnings and partial events.
//! Every event is redacted with [`runfoil_core::redact::Redactor`] before it is stored, and
//! its arguments are then bounded by the persisted limits again, so the stored evidence
//! always satisfies the limits it records.
//!
//! The field-level contract of the produced document is documented in
//! `docs/EVIDENCE_MODEL.md`; the module contract in `docs/engineering/CONTRACTS.md`.
#![forbid(unsafe_code)]

mod args;
mod budget;
mod builder;
mod codes;
mod families;
mod line;
mod reader;
mod safe_redact;
mod scan;

use std::fmt;
use std::io::{ErrorKind, Read};

use runfoil_core::ids;
use runfoil_core::limits::ParseLimits;
use runfoil_core::model::{
    Accounting, CaptureCompleteness, CaptureInfo, Completeness, EvidenceDocument, LiveCaptureInfo,
    ParseCompleteness, Producer, SourceInfo, SourceKind, StopReason, TimestampFormat, Warning,
};
use runfoil_core::redact::{RedactionPolicy, Redactor};
use runfoil_core::text::{sanitize_terminal, truncate_bytes};
use runfoil_core::version::{EVIDENCE_FORMAT, EVIDENCE_FORMAT_VERSION, TOOL_NAME, TOOL_VERSION};

pub use args::HARD_MAX_NESTING;
pub use families::syscall_family;

use builder::Builder;
use reader::{End, Importer};

/// Capture metadata fixed before the first line is read: the redacted source name and
/// live-capture details and the bounded creation time.
struct Meta {
    name: Option<String>,
    live: Option<LiveCaptureInfo>,
    created_at: Option<String>,
}

#[cfg(test)]
thread_local! {
    /// Evidence-size estimate of the last import on this thread, taken before open calls
    /// are finalized.
    static LAST_ESTIMATE: std::cell::Cell<u128> = const { std::cell::Cell::new(0) };
}

/// Read buffer size.
const CHUNK_BYTES: usize = 64 * 1024;
/// Consecutive `ErrorKind::Interrupted` reads tolerated before giving up.
const MAX_INTERRUPTED_RETRIES: u32 = 1024;
/// Maximum stored length of the source base name, in bytes.
const MAX_SOURCE_NAME_BYTES: usize = 255;

/// Options for one import.
#[derive(Debug, Clone, PartialEq)]
pub struct ImportOptions {
    /// Parser limits; persisted in the document. `max_elements` and `max_string_bytes` are
    /// first lowered to the format's argument ceilings
    /// ([`runfoil_core::limits::MAX_ARG_ELEMENTS`],
    /// [`runfoil_core::limits::MAX_ARG_STRING_BYTES`]; see [`ParseLimits::clamped`]), and
    /// the lowered values are the ones used and persisted.
    pub limits: ParseLimits,
    /// Redaction policy applied to every event before it is stored.
    pub redaction: RedactionPolicy,
    /// `StraceImport` for files, `LiveCapture` when called by the capture crate.
    pub source_kind: SourceKind,
    /// Name of the input. Only the base name is kept, after redaction and sanitizing.
    pub source_name: Option<String>,
    /// RFC 3339 creation time to record, or `None` for reproducible output.
    pub created_at: Option<String>,
    /// Live-capture details, set by the capture crate.
    pub live: Option<LiveCaptureInfo>,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            limits: ParseLimits::default(),
            redaction: RedactionPolicy::default(),
            source_kind: SourceKind::StraceImport,
            source_name: None,
            created_at: None,
            live: None,
        }
    }
}

/// Import failure. Malformed input is never an error; only an input from which nothing
/// could be read at all is.
#[derive(Debug)]
pub enum ImportError {
    /// The first read failed; no byte was consumed.
    Read(std::io::Error),
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ImportError::Read(e) => write!(f, "cannot read strace input: {e}"),
        }
    }
}

impl std::error::Error for ImportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ImportError::Read(e) => Some(e),
        }
    }
}

/// Imports strace text from `reader`.
///
/// `input_len` is the input size when known in advance (recorded as
/// `accounting.input_bytes`). Reading stops at `max_input_bytes`; a read error after some
/// input was consumed yields a partial document (`stop_reason = read_error`).
///
/// # Errors
///
/// [`ImportError::Read`] only when the very first read fails.
pub fn import_reader<R: Read>(
    reader: R,
    input_len: Option<u64>,
    opts: &ImportOptions,
) -> Result<EvidenceDocument, ImportError> {
    read_document(reader, input_len, &bounded(opts), &[])
}

/// Imports the spool of a live capture: [`import_reader`] for options whose
/// [`ImportOptions::live`] argument vector the caller cut short.
///
/// `argv_cut[i]` is true when element `i` of `opts.live.argv` was cut short (for example at
/// the capture's per-element byte bound); missing entries mean "not cut". The redactor
/// applies its tail rules for cut text to those elements
/// ([`runfoil_core::redact::Redactor::redact_argv_marked`]): a URL password or a known
/// token prefix that runs into the cut is removed. The flags are not persisted.
///
/// # Errors
///
/// [`ImportError::Read`] only when the very first read fails.
pub fn import_live_reader<R: Read>(
    reader: R,
    input_len: Option<u64>,
    opts: &ImportOptions,
    argv_cut: &[bool],
) -> Result<EvidenceDocument, ImportError> {
    read_document(reader, input_len, &bounded(opts), argv_cut)
}

/// `opts` with its limits clamped to the format's argument ceilings
/// ([`ParseLimits::clamped`]): the importer parses with, and records, these limits.
fn bounded(opts: &ImportOptions) -> ImportOptions {
    ImportOptions {
        limits: opts.limits.clamped(),
        ..opts.clone()
    }
}

fn read_document<R: Read>(
    mut reader: R,
    input_len: Option<u64>,
    opts: &ImportOptions,
    argv_cut: &[bool],
) -> Result<EvidenceDocument, ImportError> {
    let (mut imp, meta) = new_importer(opts, argv_cut);
    let max = opts.limits.max_input_bytes;
    let mut buf = vec![0u8; CHUNK_BYTES];
    let mut interrupts = 0u32;
    let end = loop {
        let consumed = imp.consumed();
        if consumed >= max {
            break if more_input(&mut reader, input_len, max) {
                End::InputLimit
            } else {
                End::Eof
            };
        }
        let want = usize::try_from(max - consumed)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let Some(window) = buf.get_mut(..want) else {
            break End::ReadError;
        };
        match reader.read(window) {
            Ok(0) => break End::Eof,
            Ok(n) => {
                interrupts = 0;
                let data = window.get(..n.min(want)).unwrap_or_default();
                if !imp.feed(data) {
                    break End::Stopped;
                }
            }
            Err(e)
                if e.kind() == ErrorKind::Interrupted && interrupts < MAX_INTERRUPTED_RETRIES =>
            {
                interrupts += 1;
            }
            Err(e) => {
                if consumed == 0 {
                    return Err(ImportError::Read(e));
                }
                break End::ReadError;
            }
        }
    };
    Ok(finish(imp, meta, end, input_len, opts))
}

/// Imports strace text from an in-memory buffer. Never fails.
pub fn import_bytes(bytes: &[u8], opts: &ImportOptions) -> EvidenceDocument {
    let opts = &bounded(opts);
    let (mut imp, meta) = new_importer(opts, &[]);
    let max = usize::try_from(opts.limits.max_input_bytes).unwrap_or(usize::MAX);
    let take = bytes.len().min(max);
    let head = bytes.get(..take).unwrap_or(bytes);
    let end = if !imp.feed(head) {
        End::Stopped
    } else if bytes.len() > take {
        End::InputLimit
    } else {
        End::Eof
    };
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    finish(imp, meta, end, Some(len), opts)
}

fn new_importer(opts: &ImportOptions, argv_cut: &[bool]) -> (Importer, Meta) {
    let mut redactor = Redactor::new(opts.redaction);
    let name = opts
        .source_name
        .as_deref()
        .and_then(|n| source_base_name(n, &mut redactor));
    let live = opts.live.clone().map(|mut l| {
        safe_redact::redact_argv(&mut redactor, &mut l.argv, argv_cut);
        l
    });
    let created_at = opts
        .created_at
        .as_deref()
        .map(|c| truncate_bytes(&sanitize_terminal(c), 64).to_string());
    let meta = Meta {
        name,
        live,
        created_at,
    };
    let fixed = fixed_allowance(opts, &meta, &redactor);
    let builder = Builder::new(opts.limits.clone(), redactor, fixed);
    (Importer::new(builder, opts.limits.max_line_bytes), meta)
}

/// Evidence-budget allowance for everything but the `processes` and `events` arrays: the
/// size of this import's document with every value that the input can still change at its
/// longest (see [`budget`]).
fn fixed_allowance(opts: &ImportOptions, meta: &Meta, redactor: &Redactor) -> u64 {
    let mut redaction = redactor.info();
    redaction.redacted_values = u64::MAX;
    let mut reasons: Vec<String> = codes::reason::ALL
        .iter()
        .map(|r| (*r).to_string())
        .collect();
    reasons.sort();
    reasons.dedup();
    let max = u64::MAX;
    let template = EvidenceDocument {
        format: EVIDENCE_FORMAT.to_string(),
        format_version: EVIDENCE_FORMAT_VERSION,
        capture: CaptureInfo {
            capture_id: "cap-0000000000000000".to_string(),
            source: SourceInfo {
                kind: opts.source_kind,
                name: meta.name.clone(),
                sha256: "0".repeat(64),
                bytes: max,
            },
            created_at: meta.created_at.clone(),
            producer: Producer {
                name: TOOL_NAME.to_string(),
                version: TOOL_VERSION.to_string(),
            },
            timestamp_format: TimestampFormat::TimeOfDayFraction,
            redaction,
            completeness: Completeness {
                capture: CaptureCompleteness::Complete,
                parse: ParseCompleteness::Complete,
                reasons,
            },
            live: meta.live.clone(),
        },
        accounting: Accounting {
            input_bytes: Some(max),
            bytes_read: max,
            input_lines: max,
            blank_lines: max,
            lines_parsed: max,
            tracer_message_lines: max,
            lines_malformed: max,
            lines_dropped: max,
            events_total: max,
            events_complete: max,
            events_partial: max,
            events_unknown_syscall: max,
            events_dropped: max,
            resumed_pairs: max,
            warnings_total: max,
            warnings_retained: max,
            truncated: false,
            stop_reason: StopReason::LimitMaxEvidenceBytes,
        },
        limits: opts.limits.clone(),
        warnings: Vec::new(),
        processes: Vec::new(),
        events: Vec::new(),
    };
    let longest_warnings: Vec<Warning> = codes::Warn::ALL
        .iter()
        .map(|w| Warning {
            code: w.code().to_string(),
            line: Some(max),
            message: w.message().to_string(),
        })
        .collect();
    budget::fixed_bytes(&template, &longest_warnings)
}

/// After `max` bytes were consumed: is there more input?
fn more_input<R: Read>(reader: &mut R, input_len: Option<u64>, max: u64) -> bool {
    if input_len.is_some_and(|l| l > max) {
        return true;
    }
    let mut probe = [0u8; 1];
    for _ in 0..MAX_INTERRUPTED_RETRIES {
        match reader.read(&mut probe) {
            Ok(0) => return false,
            Ok(_) => return true,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            // Cannot tell: the limit was reached, so report truncation conservatively.
            Err(_) => return true,
        }
    }
    true
}

/// Reduces a source name to a redacted, sanitized, bounded base name.
fn source_base_name(name: &str, redactor: &mut Redactor) -> Option<String> {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    if base.is_empty() {
        return None;
    }
    let redacted = safe_redact::redact_text(redactor, base).unwrap_or_else(|| base.to_string());
    let clean = sanitize_terminal(&redacted);
    let bounded = truncate_bytes(&clean, MAX_SOURCE_NAME_BYTES).to_string();
    (!bounded.is_empty()).then_some(bounded)
}

fn finish(
    imp: Importer,
    meta: Meta,
    end: End,
    input_len: Option<u64>,
    opts: &ImportOptions,
) -> EvidenceDocument {
    let (builder, sha256, bytes) = imp.finish(end);
    let Meta {
        name,
        live,
        created_at,
    } = meta;
    #[cfg(test)]
    LAST_ESTIMATE.with(|c| c.set(builder.estimate()));
    let built = builder.finish();
    let mut accounting = built.accounting;
    accounting.input_bytes = input_len;
    accounting.bytes_read = bytes;
    let mut redaction = built.redactor.info();
    redaction.redacted_values = redaction
        .redacted_values
        .saturating_add(built.extra_redactions);
    let capture_id = ids::derive_capture_id(&sha256, &opts.limits, &redaction)
        .unwrap_or_else(|| "cap-0000000000000000".to_string());
    EvidenceDocument {
        format: EVIDENCE_FORMAT.to_string(),
        format_version: EVIDENCE_FORMAT_VERSION,
        capture: CaptureInfo {
            capture_id,
            source: SourceInfo {
                kind: opts.source_kind,
                name,
                sha256,
                bytes,
            },
            created_at,
            producer: Producer {
                name: TOOL_NAME.to_string(),
                version: TOOL_VERSION.to_string(),
            },
            timestamp_format: built.timestamp_format,
            redaction,
            completeness: Completeness {
                capture: built.capture,
                parse: built.parse,
                reasons: built.reasons,
            },
            live,
        },
        accounting,
        limits: opts.limits.clone(),
        warnings: built.warnings,
        processes: built.processes,
        events: built.events,
    }
}

/// Stable warning codes this parser can emit, in a fixed order (for documentation and
/// consumers that want to enumerate them).
pub fn warning_codes() -> Vec<&'static str> {
    codes::Warn::ALL.iter().map(|w| w.code()).collect()
}

/// Fixed warning message for a warning code, or `None` for an unknown code.
pub fn warning_message(code: &str) -> Option<&'static str> {
    codes::Warn::ALL
        .iter()
        .find(|w| w.code() == code)
        .map(|w| w.message())
}

#[cfg(test)]
mod tests {
    use super::*;
    use runfoil_core::json::to_pretty_bytes;

    fn evidence_len(doc: &EvidenceDocument) -> u128 {
        to_pretty_bytes(doc).map_or(u128::MAX, |b| b.len() as u128)
    }

    /// Inputs that exercise every part of the document the budget accounts for.
    fn corpus() -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let dir = format!("{}/../../fixtures/acceptance", env!("CARGO_MANIFEST_DIR"));
        if let Ok(entries) = std::fs::read_dir(dir) {
            for e in entries.flatten() {
                let path = e.path();
                if path.extension().is_some_and(|x| x == "strace")
                    && let Ok(bytes) = std::fs::read(&path)
                {
                    out.push(bytes);
                }
            }
        }
        let mut s = String::new();
        for i in 0..40u32 {
            let t = 10 + i;
            s.push_str(&format!(
                "1 clone(child_stack=NULL, flags=CLONE_VM|CLONE_THREAD|CLONE_SIGHAND <unfinished ...>\n\
                 {t} execve(\"/tmp/\u{e9}\u{202e}{i}\", [\"x\"], 0x1 /* 1 var */ <unfinished ...>\n\
                 1 +++ superseded by execve in pid {t} +++\n\
                 1 <... execve resumed>) = 0\n\
                 {t} openat(AT_FDCWD, \"\\xff\\xfe{i}\", O_RDONLY) = 4294967295\n\
                 {t} frob_{i}(\"\u{2028}\") = ? <0.000001>\n\
                 {t} --- SIGSEGV {{si_signo=SIGSEGV, si_code=SEGV_MAPERR, si_addr=NULL}} ---\n\
                 {t} +++ killed by SIGSEGV (core dumped) +++\n\
                 1 <... clone resumed>) = {t}\n\
                 1 read(0,  <unfinished ...>\n"
            ));
        }
        out.push(s.into_bytes());
        out
    }

    #[test]
    fn budget_estimate_bounds_the_persisted_evidence() {
        let corpus = corpus();
        assert!(corpus.len() >= 2);
        for input in &corpus {
            for opts in [
                ImportOptions::default(),
                ImportOptions {
                    source_name: Some("/x/\u{202e}name".into()),
                    created_at: Some("2026-01-01T00:00:00Z".into()),
                    limits: ParseLimits {
                        max_warnings: 0,
                        ..ParseLimits::default()
                    },
                    ..ImportOptions::default()
                },
            ] {
                let doc = import_bytes(input, &opts);
                let estimate = LAST_ESTIMATE.with(std::cell::Cell::get);
                let len = evidence_len(&doc);
                assert!(len <= estimate, "{len} > {estimate}");
            }
        }
    }

    #[test]
    fn unterminated_fd_annotations_import_in_linear_time() {
        // Lines of about 60 KiB of unterminated `-y` annotations (just under
        // `max_line_bytes`), flat and nested in brackets, used to take quadratic time in the
        // argument scanners: about a billion visits each.
        let n = 30 * 1024;
        let shapes = [
            format!("100 open({}) = 0\n", "1<".repeat(n)),
            format!("100 open({}{}) = 0\n", "[".repeat(15), "1<]x".repeat(n / 2)),
            format!(
                "100 open({}{}{}) = 3\n",
                "[".repeat(15),
                "1<".repeat(n),
                "]x".repeat(15)
            ),
            format!("100 open(1<{}) = 3\n", "[1<]".repeat(n / 2)),
            format!(
                "100 open({}{}{}) = 3\n",
                "[".repeat(14),
                "[1<]".repeat(n / 2),
                "]x".repeat(14)
            ),
            format!("100 <... open resumed>{}) = 3\n", "[1<]".repeat(n / 2)),
        ];
        // A linear scan visits each byte a bounded number of times per pass, and the
        // parser re-scans a container's text once per enclosing level (here at most 15):
        // these shapes cost at most about 16 visits per byte per level. A quadratic scan
        // costs about `len / 4`, more than 15,000 per byte.
        for text in shapes {
            scan::ANGLE_VISITS.with(|c| c.set(0));
            let doc = import_bytes(text.as_bytes(), &ImportOptions::default());
            let visits = scan::ANGLE_VISITS.with(std::cell::Cell::get);
            assert_eq!(doc.events.len(), 1);
            assert!(
                visits <= 256 * text.len() as u64,
                "{visits} visits for {} bytes",
                text.len()
            );
        }
    }

    #[test]
    fn nested_thread_chain_resolves_in_linear_steps() {
        let n = 4000u32;
        let mut s = String::new();
        for k in (1..=n).rev() {
            s.push_str(&format!(
                "{} clone(child_stack=NULL, flags=CLONE_VM|CLONE_THREAD <unfinished ...>\n",
                1000 + k
            ));
        }
        s.push_str("1000 getpid() = 1000\n");
        for k in 1..=n {
            s.push_str(&format!(
                "{} <... clone resumed>) = {}\n",
                1000 + k,
                999 + k
            ));
        }
        builder::IDENTITY_STEPS.with(|c| c.set(0));
        let doc = import_bytes(s.as_bytes(), &ImportOptions::default());
        let steps = builder::IDENTITY_STEPS.with(std::cell::Cell::get);
        assert_eq!(doc.processes.len(), 1);
        assert_eq!(doc.processes[0].tasks.len(), n as usize + 1);
        assert!(
            steps <= 32 * u64::from(n + 1),
            "{steps} steps for {n} folds"
        );
    }
}
