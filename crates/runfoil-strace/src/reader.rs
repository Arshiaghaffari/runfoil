//! Chunked line splitting with hashing and line-length enforcement.
//!
//! Bytes are hashed exactly when they are consumed: a line's bytes (including its `\n`)
//! are hashed before the line is processed, and nothing after the stop point is hashed.
//! A line longer than `max_line_bytes` is never buffered beyond `max_line_bytes + 1`
//! bytes; the rest is still hashed and counted.

use runfoil_core::digest::Sha256Stream;
use runfoil_core::model::{SourceSpan, StopReason};

use crate::builder::{Builder, Flow};
use crate::codes::Warn;

/// How consumption ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    /// End of input.
    Eof,
    /// `max_input_bytes` reached with more input available (or unknown).
    InputLimit,
    /// A read failed after some input was consumed.
    ReadError,
    /// The builder stopped processing (it recorded the reason itself).
    Stopped,
}

/// Line splitter feeding a [`Builder`].
pub(crate) struct Importer {
    builder: Builder,
    hasher: Sha256Stream,
    line_buf: Vec<u8>,
    /// Bytes of the current line seen so far, excluding `\n`.
    line_len: u64,
    line_start: u64,
    last_byte: Option<u8>,
    line_no: u64,
    cap: usize,
    max_line: u64,
    stopped: bool,
}

impl Importer {
    /// New importer around `builder`.
    pub(crate) fn new(builder: Builder, max_line_bytes: u64) -> Self {
        Self {
            builder,
            hasher: Sha256Stream::new(),
            line_buf: Vec::new(),
            line_len: 0,
            line_start: 0,
            last_byte: None,
            line_no: 0,
            cap: usize::try_from(max_line_bytes)
                .unwrap_or(usize::MAX)
                .saturating_add(1),
            max_line: max_line_bytes,
            stopped: false,
        }
    }

    /// Bytes consumed (and hashed) so far.
    pub(crate) fn consumed(&self) -> u64 {
        self.hasher.len()
    }

    /// Feeds a chunk. Returns `false` once processing has stopped.
    pub(crate) fn feed(&mut self, chunk: &[u8]) -> bool {
        if self.stopped {
            return false;
        }
        let mut rest = chunk;
        while !rest.is_empty() {
            match rest.iter().position(|b| *b == b'\n') {
                Some(off) => {
                    let (with_nl, tail) = rest.split_at(off.saturating_add(1).min(rest.len()));
                    let content = with_nl.get(..off).unwrap_or_default();
                    self.append(content);
                    self.hasher.update(with_nl);
                    rest = tail;
                    if self.end_line() == Flow::Stop {
                        self.stopped = true;
                        return false;
                    }
                }
                None => {
                    self.append(rest);
                    self.hasher.update(rest);
                    rest = &[];
                }
            }
        }
        true
    }

    fn append(&mut self, seg: &[u8]) {
        if seg.is_empty() {
            return;
        }
        self.line_len = self
            .line_len
            .saturating_add(u64::try_from(seg.len()).unwrap_or(u64::MAX));
        self.last_byte = seg.last().copied();
        let room = self.cap.saturating_sub(self.line_buf.len());
        let take = room.min(seg.len());
        if let Some(part) = seg.get(..take) {
            self.line_buf.extend_from_slice(part);
        }
    }

    fn reset_line(&mut self) {
        self.line_buf.clear();
        self.line_len = 0;
        self.last_byte = None;
        self.line_start = self.hasher.len();
    }

    /// Completes the current line and hands it to the builder.
    fn end_line(&mut self) -> Flow {
        self.line_no = self.line_no.saturating_add(1);
        let cr = u64::from(self.last_byte == Some(b'\r'));
        let content_len = self.line_len.saturating_sub(cr);
        let flow = if content_len > self.max_line {
            self.builder.dropped_line(self.line_no, Warn::LineTooLong);
            Flow::Continue
        } else {
            let n = usize::try_from(content_len).unwrap_or(usize::MAX);
            let span = SourceSpan {
                line: self.line_no,
                byte_start: self.line_start,
                byte_end: self.line_start.saturating_add(content_len),
            };
            let buf = std::mem::take(&mut self.line_buf);
            let content = buf.get(..n).unwrap_or(&buf);
            let flow = self.builder.line(content, span);
            self.line_buf = buf;
            flow
        };
        self.reset_line();
        flow
    }

    /// Ends consumption and returns the builder with the digest of the consumed bytes.
    pub(crate) fn finish(mut self, end: End) -> (Builder, String, u64) {
        let has_partial = self.line_len > 0;
        match end {
            End::Eof => {
                if has_partial && !self.stopped {
                    let _ = self.end_line();
                }
            }
            End::InputLimit | End::ReadError => {
                if has_partial {
                    self.line_no = self.line_no.saturating_add(1);
                    self.builder
                        .dropped_line(self.line_no, Warn::IncompleteLine);
                }
                self.builder.set_stop(if end == End::InputLimit {
                    StopReason::LimitMaxInputBytes
                } else {
                    StopReason::ReadError
                });
            }
            End::Stopped => {}
        }
        let (sha, bytes) = self.hasher.finish();
        (self.builder, sha, bytes)
    }
}
