//! `runfoil inspect`.
//!
//! `--source RAW_INPUT` resolves an event to its exact raw input line(s). The raw input must
//! be a regular file (a FIFO, socket, device or directory is refused without blocking). It
//! is streamed once: the first `capture.source.bytes` bytes are hashed and, in the same
//! pass, the bytes of the event's source spans are copied; then one more byte is probed. The
//! lines are printed only when the digest and length equal `capture.source.sha256` and
//! `capture.source.bytes` and, unless the evidence records that the import stopped early
//! (`accounting.truncated`), the file has no further bytes. So what is printed is exactly
//! what the evidence was derived from, and a file with appended bytes is refused. Text
//! output says whether the whole file or only its first `capture.source.bytes` bytes
//! matched; JSON output records the same in `source_match`.

use std::fmt::Write as _;
use std::io::{ErrorKind, Read};
use std::path::Path;

use runfoil_core::digest::Sha256Stream;
use runfoil_core::io::open_regular;
use runfoil_core::model::{EvidenceDocument, SourceSpan, StopReason};
use runfoil_core::text::{sanitize_terminal, truncate_chars};
use runfoil_report::{EvidenceInput, find_event, inspect, render_inspect_text};
use serde::Serialize;
use serde_json::Value;

use crate::cli::{InspectArgs, TextJson};
use crate::error::{CliError, EXIT_OK};
use crate::load::{load_evidence, unverified_banner};
use crate::output::{json_bytes, show_path, warn, word, write_stdout};

/// Read buffer size for `--source`.
const CHUNK_BYTES: usize = 64 * 1024;
/// Maximum bytes copied per source span.
pub const MAX_SPAN_BYTES: u64 = 1024 * 1024;
/// Maximum spans resolved per event.
pub const MAX_SPANS: usize = 16;
/// Consecutive interrupted reads tolerated.
const MAX_INTERRUPTS: u32 = 1024;

/// One raw input line of an event, as printed by `--source`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceLine {
    /// 1-based line number.
    pub line: u64,
    /// First byte of the line in the raw input.
    pub byte_start: u64,
    /// One past the last byte (line terminator excluded).
    pub byte_end: u64,
    /// The line, decoded as UTF-8 (invalid sequences replaced) and sanitized for terminals.
    pub text: String,
    /// True when the line was longer than [`MAX_SPAN_BYTES`] and was cut.
    pub truncated: bool,
}

/// How much of the raw input the evidence's digest covers.
///
/// In JSON output (`source_match`) it is `{"scope": "whole_file", "bytes": N}` or
/// `{"scope": "prefix", "bytes": N}`, where `N` is `capture.source.bytes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "scope", rename_all = "snake_case")]
pub enum SourceMatch {
    /// The whole file matches `capture.source.sha256` and `capture.source.bytes`.
    WholeFile {
        /// Bytes covered by the digest (`capture.source.bytes`): the whole file.
        bytes: u64,
    },
    /// The file is longer; its first `bytes` bytes match, and the evidence records that the
    /// import stopped early after reading exactly those bytes.
    Prefix {
        /// Bytes covered by the digest (`capture.source.bytes`).
        bytes: u64,
    },
}

/// Shows the summary or one event.
pub fn run(args: &InspectArgs) -> Result<u8, CliError> {
    let a = &args.input;
    let loaded = load_evidence(&a.evidence, a.manifest.as_deref(), a.allow_unverified)?;
    let input = EvidenceInput::from_loaded(&loaded);
    let inspection =
        inspect(&input, args.event.as_deref()).map_err(|e| CliError::from_report(&e))?;
    let source = match (&args.source, &args.event) {
        (Some(raw), Some(reference)) => {
            let ev = find_event(&loaded.doc, reference).map_err(|e| CliError::from_report(&e))?;
            warn("--source prints raw input lines as recorded; they are not redacted");
            let (lines, matched) = read_source_lines(raw, &loaded.doc, &ev.source)?;
            if let SourceMatch::Prefix { bytes } = matched {
                warn(&format!(
                    "{} is longer than the {bytes} bytes the evidence covers; the import \
                     stopped early ({}), so only its first {bytes} bytes were checked against \
                     capture.source.sha256",
                    show_path(raw),
                    word(&loaded.doc.accounting.stop_reason)
                ));
            }
            Some((lines, matched))
        }
        _ => None,
    };
    let live = (inspection.event.is_none())
        .then_some(loaded.doc.capture.live.as_ref())
        .flatten();
    let bytes = match args.format {
        TextJson::Json => {
            let mut v = serde_json::to_value(&inspection).map_err(|e| {
                CliError::operational("serialize_failed", format!("cannot serialize: {e}"))
            })?;
            if let Value::Object(map) = &mut v {
                if inspection.event.is_none() {
                    map.insert(
                        "live".to_string(),
                        serde_json::to_value(live).unwrap_or(Value::Null),
                    );
                }
                if let Some((lines, matched)) = &source {
                    map.insert(
                        "source_lines".to_string(),
                        serde_json::to_value(lines).unwrap_or(Value::Null),
                    );
                    map.insert(
                        "source_match".to_string(),
                        serde_json::to_value(matched).unwrap_or(Value::Null),
                    );
                }
            }
            json_bytes(&v)?
        }
        TextJson::Text => {
            let mut o = String::new();
            if loaded.status == runfoil_evidence::VerificationStatus::Unverified {
                o.push_str(&unverified_banner(&a.evidence));
            }
            o.push_str(&render_inspect_text(&inspection));
            if let Some(l) = live {
                o.push_str(&live_text(l));
            }
            if let Some((lines, matched)) = &source {
                let raw = show_path(args.source.as_deref().unwrap_or(Path::new("-")));
                let _ = match matched {
                    SourceMatch::WholeFile { .. } => {
                        writeln!(o, "raw input  {raw} (sha256 matches capture.source.sha256)")
                    }
                    SourceMatch::Prefix { bytes } => writeln!(
                        o,
                        "raw input  {raw} (its first {bytes} bytes match capture.source.sha256; \
                         the import read only {bytes} bytes)"
                    ),
                };
                for l in lines {
                    let _ = writeln!(
                        o,
                        "  line {}: {}{}",
                        l.line,
                        l.text,
                        if l.truncated { " (cut)" } else { "" }
                    );
                }
            }
            o.into_bytes()
        }
    };
    write_stdout(&bytes)?;
    Ok(EXIT_OK)
}

fn live_text(l: &runfoil_core::model::LiveCaptureInfo) -> String {
    let mut o = String::new();
    let child = match &l.child_exit {
        None => "no root process in the trace".to_string(),
        Some(c) => match c.kind {
            runfoil_core::model::ExitKind::Exited => format!(
                "exited with code {}",
                c.code.map(|v| v.to_string()).unwrap_or_else(|| "?".into())
            ),
            runfoil_core::model::ExitKind::Killed => format!(
                "killed by {}",
                sanitize_terminal(c.signal.as_deref().unwrap_or("?"))
            ),
            runfoil_core::model::ExitKind::Unknown => "exit status unknown".to_string(),
        },
    };
    let _ = writeln!(
        o,
        "\nlive capture\n  completion {}; traced program {}; wall time {} ms",
        word(&l.completion),
        child,
        l.wall_time_ms
    );
    let (argv, _) = truncate_chars(&l.argv.join(" "), 1024);
    let _ = writeln!(o, "  argv       {}", sanitize_terminal(&argv));
    let _ = writeln!(
        o,
        "  tracer     {} ({})",
        sanitize_terminal(l.tracer_version.as_deref().unwrap_or("-")),
        sanitize_terminal(&l.tracer_options.join(" "))
    );
    o
}

fn source_error(raw: &Path, what: &str) -> CliError {
    CliError::verification(
        "source_mismatch",
        format!(
            "{} does not match the evidence: {what}; supply the exact raw input the evidence \
             was imported from",
            show_path(raw)
        ),
    )
}

/// Streams `raw`, checks it against `capture.source` and returns the lines of `spans` and
/// how much of the file the digest covers.
///
/// # Errors
///
/// `unreadable_input` (exit 2) when the file cannot be read or is not a regular file;
/// `source_mismatch` (exit 3) when it is shorter than `capture.source.bytes`, when its
/// first `capture.source.bytes` bytes do not have the recorded digest, or when it has more
/// bytes although the evidence does not record that the import stopped early
/// (`accounting.truncated` false, or `stop_reason` `eof`).
pub fn read_source_lines(
    raw: &Path,
    doc: &EvidenceDocument,
    spans: &[SourceSpan],
) -> Result<(Vec<SourceLine>, SourceMatch), CliError> {
    let unreadable = |e: std::io::Error| {
        CliError::operational(
            "unreadable_input",
            format!("cannot read {}: {e}", show_path(raw)),
        )
    };
    let mut file = open_regular(raw).map_err(|e| CliError::from_read(&e))?;
    let expected_bytes = doc.capture.source.bytes;
    let spans: Vec<SourceSpan> = spans.iter().take(MAX_SPANS).copied().collect();
    let (digest, consumed, buffers) =
        hash_and_collect(&mut file, expected_bytes, &spans).map_err(unreadable)?;
    if consumed != expected_bytes {
        return Err(source_error(
            raw,
            &format!("it has {consumed} bytes, the evidence covers {expected_bytes}"),
        ));
    }
    let longer = has_more(&mut file).map_err(unreadable)?;
    // Only an import that stopped early read a prefix of its input. Verified evidence keeps
    // `truncated` and `stop_reason` in agreement; both must say so (`--allow-unverified`).
    let stopped_early = doc.accounting.truncated && doc.accounting.stop_reason != StopReason::Eof;
    if longer && !stopped_early {
        return Err(source_error(
            raw,
            &format!(
                "it has more than {expected_bytes} bytes, but the evidence records that the \
                 import read its whole input ({expected_bytes} bytes)"
            ),
        ));
    }
    if digest != doc.capture.source.sha256 {
        return Err(source_error(
            raw,
            "its SHA-256 differs from capture.source.sha256",
        ));
    }
    let matched = if longer {
        SourceMatch::Prefix {
            bytes: expected_bytes,
        }
    } else {
        SourceMatch::WholeFile {
            bytes: expected_bytes,
        }
    };
    let lines = spans
        .iter()
        .zip(buffers)
        .map(|(s, buf)| SourceLine {
            line: s.line,
            byte_start: s.byte_start,
            byte_end: s.byte_end,
            text: sanitize_terminal(&String::from_utf8_lossy(&buf)),
            truncated: s.byte_end.saturating_sub(s.byte_start) > MAX_SPAN_BYTES,
        })
        .collect();
    Ok((lines, matched))
}

/// True when `reader` has at least one more byte.
pub fn has_more<R: Read>(reader: &mut R) -> std::io::Result<bool> {
    let mut byte = [0u8; 1];
    let mut interrupts = 0u32;
    loop {
        match reader.read(&mut byte) {
            Ok(n) => return Ok(n > 0),
            Err(e) if e.kind() == ErrorKind::Interrupted && interrupts < MAX_INTERRUPTS => {
                interrupts += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Hashes the first `limit` bytes of `reader` and copies the bytes of each span (at most
/// [`MAX_SPAN_BYTES`] per span). Returns the digest, the bytes consumed and the buffers.
pub fn hash_and_collect<R: Read>(
    mut reader: R,
    limit: u64,
    spans: &[SourceSpan],
) -> std::io::Result<(String, u64, Vec<Vec<u8>>)> {
    let mut hasher = Sha256Stream::new();
    let mut buffers: Vec<Vec<u8>> = vec![Vec::new(); spans.len()];
    let mut buf = vec![0u8; CHUNK_BYTES];
    let mut pos: u64 = 0;
    let mut interrupts = 0u32;
    while pos < limit {
        let want = usize::try_from(limit - pos)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let Some(window) = buf.get_mut(..want) else {
            break;
        };
        let n = match reader.read(window) {
            Ok(0) => break,
            Ok(n) => n.min(want),
            Err(e) if e.kind() == ErrorKind::Interrupted && interrupts < MAX_INTERRUPTS => {
                interrupts += 1;
                continue;
            }
            Err(e) => return Err(e),
        };
        interrupts = 0;
        let chunk = window.get(..n).unwrap_or_default();
        hasher.update(chunk);
        let chunk_start = pos;
        let chunk_end = pos.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        for (span, out) in spans.iter().zip(buffers.iter_mut()) {
            let span_end = span
                .byte_end
                .min(span.byte_start.saturating_add(MAX_SPAN_BYTES));
            let from = span.byte_start.max(chunk_start);
            let to = span_end.min(chunk_end);
            if from < to {
                let a = usize::try_from(from - chunk_start).unwrap_or(usize::MAX);
                let b = usize::try_from(to - chunk_start).unwrap_or(usize::MAX);
                if let Some(part) = chunk.get(a..b) {
                    out.extend_from_slice(part);
                }
            }
        }
        pos = chunk_end;
    }
    let (digest, consumed) = hasher.finish();
    Ok((digest, consumed, buffers))
}

#[cfg(test)]
mod tests {
    use super::*;
    use runfoil_core::digest::sha256_hex;

    fn span(line: u64, a: u64, b: u64) -> SourceSpan {
        SourceSpan {
            line,
            byte_start: a,
            byte_end: b,
        }
    }

    #[test]
    fn collects_spans_across_chunk_boundaries() {
        let mut data = vec![b'x'; CHUNK_BYTES + 10];
        data.extend_from_slice(b"\nhello\n");
        let start = u64::try_from(CHUNK_BYTES).unwrap() - 3;
        let spans = [span(1, start, start + 6), span(2, 0, 2)];
        let (d, n, bufs) =
            hash_and_collect(&data[..], u64::try_from(data.len()).unwrap(), &spans).unwrap();
        assert_eq!(d, sha256_hex(&data));
        assert_eq!(n, u64::try_from(data.len()).unwrap());
        assert_eq!(bufs[0], b"xxxxxx");
        assert_eq!(bufs[1], b"xx");
    }

    #[test]
    fn stops_at_the_limit() {
        let data = b"abcdef";
        let (d, n, _) = hash_and_collect(&data[..], 3, &[]).unwrap();
        assert_eq!((d, n), (sha256_hex(b"abc"), 3));
        let (_, n, _) = hash_and_collect(&data[..], 100, &[]).unwrap();
        assert_eq!(n, 6);
    }

    #[test]
    fn spans_are_bounded() {
        let data = vec![b'a'; 3 * 1024 * 1024];
        let spans = [span(1, 0, 3 * 1024 * 1024)];
        let (_, _, bufs) =
            hash_and_collect(&data[..], u64::try_from(data.len()).unwrap(), &spans).unwrap();
        assert_eq!(bufs[0].len(), usize::try_from(MAX_SPAN_BYTES).unwrap());
    }

    #[test]
    fn probe_detects_remaining_bytes() {
        let data = b"abcdef";
        let mut r = &data[..];
        let (_, n, _) = hash_and_collect(&mut r, 3, &[]).unwrap();
        assert_eq!(n, 3);
        assert!(has_more(&mut r).unwrap());
        let mut r = &data[..];
        let (_, n, _) = hash_and_collect(&mut r, 6, &[]).unwrap();
        assert_eq!(n, 6);
        assert!(!has_more(&mut r).unwrap());
    }

    #[test]
    fn source_match_json_names_the_scope_and_the_bytes() {
        let v = serde_json::to_value(SourceMatch::WholeFile { bytes: 7 }).unwrap();
        assert_eq!(v, serde_json::json!({"scope": "whole_file", "bytes": 7}));
        let v = serde_json::to_value(SourceMatch::Prefix { bytes: 600 }).unwrap();
        assert_eq!(v, serde_json::json!({"scope": "prefix", "bytes": 600}));
    }

    #[test]
    fn a_prefix_match_needs_both_truncated_and_an_early_stop_reason() {
        let input = b"1 getpid() = 1\n1 exit_group(0) = ?\n1 +++ exited with 0 +++\n";
        let mut doc =
            runfoil_strace::import_bytes(input, &runfoil_strace::ImportOptions::default());
        let dir = tempfile::tempdir().unwrap();
        let raw = dir.path().join("raw.strace");
        let mut longer = input.to_vec();
        longer.extend_from_slice(b"1 appended line\n");
        std::fs::write(&raw, &longer).unwrap();
        let spans = [span(1, 0, 15)];
        for (truncated, stop, ok) in [
            (false, StopReason::Eof, false),
            (true, StopReason::Eof, false),
            (false, StopReason::LimitMaxEvents, false),
            (true, StopReason::LimitMaxEvents, true),
        ] {
            doc.accounting.truncated = truncated;
            doc.accounting.stop_reason = stop;
            let r = read_source_lines(&raw, &doc, &spans);
            match r {
                Ok((_, m)) => {
                    assert!(ok, "{truncated} {stop:?}");
                    assert!(matches!(m, SourceMatch::Prefix { .. }));
                }
                Err(e) => {
                    assert!(!ok, "{truncated} {stop:?}: {e:?}");
                    assert_eq!(e.class, "source_mismatch");
                }
            }
        }
    }

    #[test]
    fn out_of_range_spans_are_empty() {
        let (_, _, bufs) = hash_and_collect(&b"abc"[..], 3, &[span(9, 10, 20)]).unwrap();
        assert!(bufs[0].is_empty());
    }
}
