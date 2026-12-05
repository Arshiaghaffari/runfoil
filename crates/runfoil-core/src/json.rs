//! Deterministic, hardened JSON for every document Runfoil persists or prints.
//!
//! `serde_json` escapes C0 controls inside string literals but writes DEL, C1 controls and
//! Unicode format characters (bidi overrides, zero-width characters, tag characters, ...)
//! as raw UTF-8. Hardening rewrites every character for which
//! [`crate::text::is_dangerous`] is true, other than the structural line feed, as a JSON
//! `\uXXXX` escape (a UTF-16 surrogate pair outside the Basic Multilingual Plane). Such
//! characters can only occur inside string literals in serialized JSON (they are not JSON
//! whitespace), so the result is valid JSON that decodes to exactly the same value, while
//! a terminal, pager or editor showing the file never receives them raw.
//!
//! Pretty output uses two-space indentation, `\n` line ends and exactly one trailing `\n`.
//!
//! [`to_pretty_bytes`] builds the whole document in memory. [`to_pretty_writer`] writes the
//! same bytes to any [`io::Write`] while serializing, through [`HardeningWriter`], so a large
//! document (the evidence file) is never held as text in memory.

use std::fmt::Write as _;
use std::io::{self, Write};

use serde::Serialize;

use crate::text::is_dangerous;

/// Rewrites every dangerous character other than `\n` in serialized JSON as `\uXXXX`.
///
/// Only meaningful for text produced by a JSON serializer: a raw `\n` must be structural.
pub fn harden(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c != '\n' && is_dangerous(c) {
            let mut buf = [0u16; 2];
            for unit in c.encode_utf16(&mut buf) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Number of extra bytes [`harden`] adds to `s` (each escaped character becomes six bytes
/// per UTF-16 unit instead of its UTF-8 length). Lets callers bound the persisted size
/// without building the hardened string.
pub fn hardening_overhead(s: &str) -> u64 {
    s.chars()
        .filter(|c| *c != '\n' && is_dangerous(*c))
        .map(|c| (6 * c.len_utf16() as u64).saturating_sub(c.len_utf8() as u64))
        .sum()
}

/// Pretty (two-space), hardened JSON of `v` with exactly one trailing `\n`.
pub fn to_pretty_bytes<T: Serialize + ?Sized>(v: &T) -> Result<Vec<u8>, serde_json::Error> {
    let s = serde_json::to_string_pretty(v)?;
    let mut out = harden(&s).into_bytes();
    out.push(b'\n');
    Ok(out)
}

/// Compact, hardened JSON of `v` without a trailing newline (one JSONL record).
pub fn to_compact_string<T: Serialize + ?Sized>(v: &T) -> Result<String, serde_json::Error> {
    Ok(harden(&serde_json::to_string(v)?))
}

/// Streaming form of [`to_pretty_bytes`]: serializes `v` into `writer` and returns the
/// writer. The bytes written are exactly the bytes [`to_pretty_bytes`] returns (two-space
/// pretty, hardened, one trailing `\n`), but no copy of the document text is built in
/// memory.
///
/// `writer` receives many small writes; wrap a file in a [`std::io::BufWriter`]. An I/O
/// error from `writer` is returned as a `serde_json` error for which
/// [`serde_json::Error::is_io`] is true (`std::io::Error::from` recovers the original); on
/// an error, `writer` may already have received part of the document.
pub fn to_pretty_writer<W: Write, T: Serialize + ?Sized>(
    writer: W,
    v: &T,
) -> Result<W, serde_json::Error> {
    let mut out = HardeningWriter::new(writer);
    serde_json::to_writer_pretty(&mut out, v)?;
    out.write_all(b"\n").map_err(serde_json::Error::io)?;
    out.finish().map_err(serde_json::Error::io)
}

/// Lowercase hex digits of a JSON `\uXXXX` escape.
const HEX: &[u8; 16] = b"0123456789abcdef";

/// The six bytes of the JSON escape `\uXXXX` (lowercase hex) for one UTF-16 code unit.
fn escape_unit(unit: u16) -> [u8; 6] {
    let digit = |shift: u16| {
        HEX.get(usize::from((unit >> shift) & 0xf))
            .copied()
            .unwrap_or(b'0')
    };
    [b'\\', b'u', digit(12), digit(8), digit(4), digit(0)]
}

/// Streaming form of [`harden`]: an [`io::Write`] adapter that receives serialized JSON text
/// and forwards it to the inner writer with every character for which
/// [`crate::text::is_dangerous`] is true, other than `\n`, written as a `\uXXXX` escape (a
/// surrogate pair outside the Basic Multilingual Plane). For any text, the concatenated
/// output equals [`harden`] of the concatenated input, however the input is split into
/// `write` calls.
///
/// * A UTF-8 sequence may be split across `write` calls: its first bytes (at most three) are
///   held until the rest arrives.
/// * Input that is not valid UTF-8 is refused with [`io::ErrorKind::InvalidData`] (a JSON
///   serializer never produces it, and raw bytes such as `0x9b` must not reach a terminal).
/// * Every `write` consumes its whole input or fails; runs of characters that need no
///   escape are passed on as one `write_all` each. The adapter does not buffer otherwise, so
///   wrap a file or socket in a [`std::io::BufWriter`].
/// * Call [`HardeningWriter::finish`] at the end. It refuses a sequence left incomplete and
///   returns the inner writer (not flushed: flush or `into_inner` a buffered writer).
#[derive(Debug)]
pub struct HardeningWriter<W: Write> {
    inner: W,
    /// Leading bytes of a UTF-8 sequence whose remaining bytes have not arrived yet.
    pending: [u8; 4],
    pending_len: usize,
}

impl<W: Write> HardeningWriter<W> {
    /// Wraps `inner`.
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            pending: [0; 4],
            pending_len: 0,
        }
    }

    /// The inner writer.
    pub fn get_ref(&self) -> &W {
        &self.inner
    }

    /// Ends the stream and returns the inner writer. Fails with
    /// [`io::ErrorKind::InvalidData`] when the input ended inside a UTF-8 sequence.
    pub fn finish(self) -> io::Result<W> {
        if self.pending_len != 0 {
            return Err(invalid_utf8("output ended inside a UTF-8 sequence"));
        }
        Ok(self.inner)
    }

    /// Writes `s` with every dangerous character other than `\n` escaped.
    fn emit(&mut self, s: &str) -> io::Result<()> {
        let bytes = s.as_bytes();
        let mut run_start = 0;
        let mut i = 0;
        while let Some(&b) = bytes.get(i) {
            // ASCII is dangerous exactly when it is a control (C0 or DEL).
            let (c, len) = if b < 0x80 {
                if (0x20..0x7f).contains(&b) || b == b'\n' {
                    i += 1;
                    continue;
                }
                (char::from(b), 1)
            } else {
                let Some(c) = s.get(i..).and_then(|t| t.chars().next()) else {
                    return Err(invalid_utf8("not at a character boundary"));
                };
                if !is_dangerous(c) {
                    i += c.len_utf8();
                    continue;
                }
                (c, c.len_utf8())
            };
            if let Some(run) = bytes.get(run_start..i)
                && !run.is_empty()
            {
                self.inner.write_all(run)?;
            }
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                self.inner.write_all(&escape_unit(*unit))?;
            }
            i += len;
            run_start = i;
        }
        if let Some(run) = bytes.get(run_start..)
            && !run.is_empty()
        {
            self.inner.write_all(run)?;
        }
        Ok(())
    }
}

/// Length of the UTF-8 sequence that starts with `lead` (1 for anything that is not a
/// multi-byte lead byte; the decoder rejects such sequences).
fn utf8_sequence_len(lead: u8) -> usize {
    match lead {
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf7 => 4,
        _ => 1,
    }
}

fn invalid_utf8(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("hardened JSON output is not valid UTF-8: {what}"),
    )
}

impl<W: Write> Write for HardeningWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut rest = buf;
        if self.pending_len != 0 {
            // Complete the sequence held from the previous call.
            let want = utf8_sequence_len(self.pending[0]);
            let take = want.saturating_sub(self.pending_len).min(rest.len());
            let (head, tail) = rest.split_at(take);
            let end = self.pending_len + take;
            match self.pending.get_mut(self.pending_len..end) {
                Some(slot) => slot.copy_from_slice(head),
                None => return Err(invalid_utf8("sequence too long")),
            }
            self.pending_len = end;
            rest = tail;
            if self.pending_len < want {
                return Ok(buf.len());
            }
            let held = self.pending;
            self.pending_len = 0;
            let seq = held.get(..want).unwrap_or_default();
            match std::str::from_utf8(seq) {
                Ok(s) => self.emit(s)?,
                Err(_) => return Err(invalid_utf8("invalid sequence")),
            }
        }
        match std::str::from_utf8(rest) {
            Ok(s) => self.emit(s)?,
            Err(e) => {
                let (valid, tail) = rest.split_at(e.valid_up_to());
                let valid =
                    std::str::from_utf8(valid).map_err(|_| invalid_utf8("invalid sequence"))?;
                self.emit(valid)?;
                // `error_len() == None`: the input ends inside a sequence that is valid so
                // far (at most three bytes); keep it for the next call.
                if e.error_len().is_some() {
                    return Err(invalid_utf8("invalid sequence"));
                }
                match self.pending.get_mut(..tail.len()) {
                    Some(slot) => slot.copy_from_slice(tail),
                    None => return Err(invalid_utf8("sequence too long")),
                }
                self.pending_len = tail.len();
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn hardened_json_round_trips_and_hides_dangerous_chars() {
        let raw = "a\u{1b}[2J\u{9b}31m\u{202e}b\u{7f}\u{feff}\u{2028}\u{AD}\u{E0041}\r\n\tz";
        for json in [
            to_compact_string(&raw).unwrap(),
            String::from_utf8(to_pretty_bytes(&vec![raw]).unwrap()).unwrap(),
        ] {
            assert!(
                json.chars().all(|c| c == '\n' || !is_dangerous(c)),
                "{json:?}"
            );
            let back: serde_json::Value = serde_json::from_str(&json).unwrap();
            let s = back.as_str().or_else(|| back[0].as_str()).unwrap();
            assert_eq!(s, raw);
        }
        assert!(
            to_compact_string(&"\u{E0041}")
                .unwrap()
                .contains("\\udb40\\udc41")
        );
    }

    #[test]
    fn pretty_output_shape_is_fixed() {
        let v = serde_json::json!({"a": [1, 2], "b": "x"});
        let out = String::from_utf8(to_pretty_bytes(&v).unwrap()).unwrap();
        assert_eq!(
            out,
            "{\n  \"a\": [\n    1,\n    2\n  ],\n  \"b\": \"x\"\n}\n"
        );
    }

    /// Feeds `text` to a [`HardeningWriter`] in pieces cut at `cuts` (byte offsets, which
    /// may fall inside a UTF-8 sequence) and returns what reached the inner writer.
    fn harden_in_pieces(text: &str, cuts: &[usize]) -> Vec<u8> {
        let bytes = text.as_bytes();
        let mut offsets: Vec<usize> = cuts.iter().map(|c| c % (bytes.len() + 1)).collect();
        offsets.push(0);
        offsets.push(bytes.len());
        offsets.sort_unstable();
        let mut w = HardeningWriter::new(Vec::new());
        for pair in offsets.windows(2) {
            let piece = &bytes[pair[0]..pair[1]];
            assert_eq!(w.write(piece).unwrap(), piece.len());
        }
        w.finish().unwrap()
    }

    #[test]
    fn streaming_hardening_handles_split_sequences() {
        let text = "a\u{e9}\u{1b}\u{202e}\u{1F600}\u{E0041}\u{7f}\u{9b}z\n";
        let expected = harden(text).into_bytes();
        // Every single cut position, including inside 2-, 3- and 4-byte sequences.
        for cut in 0..=text.len() {
            assert_eq!(harden_in_pieces(text, &[cut]), expected, "cut at {cut}");
        }
        // One byte per write.
        let all: Vec<usize> = (0..=text.len()).collect();
        assert_eq!(harden_in_pieces(text, &all), expected);
        let out = String::from_utf8(expected).unwrap();
        assert_eq!(
            out,
            "a\u{e9}\\u001b\\u202e\u{1F600}\\udb40\\udc41\\u007f\\u009bz\n"
        );
    }

    #[test]
    fn streaming_hardening_refuses_invalid_utf8() {
        // An invalid byte, an overlong form and a stray continuation byte.
        for bad in [
            &b"ok\xff"[..],
            &b"\xc0\xaf"[..],
            &b"\x80"[..],
            &b"\x9b[2J"[..],
        ] {
            let mut w = HardeningWriter::new(Vec::new());
            let err = w.write(bad).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{bad:?}");
        }
        // A sequence completed by a byte that is not a continuation byte.
        let mut w = HardeningWriter::new(Vec::new());
        w.write_all(b"\xe2").unwrap();
        assert_eq!(
            w.write(b"ab").unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        // Input that ends inside a sequence.
        let mut w = HardeningWriter::new(Vec::new());
        w.write_all("x\u{20ac}".as_bytes().get(..2).unwrap())
            .unwrap();
        assert_eq!(w.get_ref(), b"x");
        assert_eq!(w.finish().unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn pretty_writer_matches_pretty_bytes() {
        let raw = "a\u{1b}[2J\u{9b}31m\u{202e}b\u{7f}\u{feff}\u{2028}\u{AD}\u{E0041}\r\n\tz\"\\";
        let values = [
            serde_json::json!({"a": [1, 2], "b": "x"}),
            serde_json::json!([raw, {"k\u{202e}": raw}, null, true, -1.5]),
            serde_json::json!({}),
            serde_json::json!([]),
            serde_json::json!(raw),
        ];
        for v in &values {
            let streamed = to_pretty_writer(Vec::new(), v).unwrap();
            assert_eq!(streamed, to_pretty_bytes(v).unwrap(), "{v}");
        }
    }

    /// A writer that fails after `limit` bytes, to check that I/O errors surface as I/O.
    #[derive(Debug)]
    struct FailAfter {
        written: usize,
        limit: usize,
    }

    impl Write for FailAfter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.written + buf.len() > self.limit {
                return Err(io::Error::other("disk full"));
            }
            self.written += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn pretty_writer_reports_io_errors_as_io() {
        let v = serde_json::json!({"a": "x".repeat(100)});
        let full = to_pretty_bytes(&v).unwrap().len();
        for limit in [0, 1, 10, full - 1] {
            let err = to_pretty_writer(FailAfter { written: 0, limit }, &v).unwrap_err();
            assert!(err.is_io(), "{limit}: {err}");
            assert_eq!(io::Error::from(err).to_string(), "disk full");
        }
        let ok = to_pretty_writer(
            FailAfter {
                written: 0,
                limit: full,
            },
            &v,
        )
        .unwrap();
        assert_eq!(ok.written, full);
    }

    /// Characters that exercise every escaping rule: dangerous characters from each class
    /// (C0, DEL, C1, separators, bidi, zero-width, BOM, tag and other astral format
    /// characters), the structural newline, JSON's own escapes and ordinary multi-byte text.
    fn interesting_char() -> impl Strategy<Value = char> {
        prop_oneof![
            any::<char>(),
            proptest::sample::select(vec![
                '\0',
                '\u{1}',
                '\t',
                '\n',
                '\r',
                '\u{1b}',
                '\u{1f}',
                '\u{7f}',
                '\u{80}',
                '\u{9b}',
                '\u{9f}',
                '\u{AD}',
                '\u{61C}',
                '\u{200B}',
                '\u{200F}',
                '\u{2028}',
                '\u{2029}',
                '\u{202A}',
                '\u{202E}',
                '\u{2066}',
                '\u{FEFF}',
                '\u{FFF9}',
                '\u{110BD}',
                '\u{1D173}',
                '\u{E0001}',
                '\u{E0041}',
                '\u{E007F}',
                '"',
                '\\',
                '/',
                'a',
                ' ',
                '\u{e9}',
                '\u{20ac}',
                '\u{1F600}',
                '\u{10FFFF}',
            ]),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        /// The streaming writer produces exactly the bytes of `to_pretty_bytes`, for strings
        /// as values and as object keys, nested in arrays and objects.
        #[test]
        fn streaming_output_equals_pretty_bytes(
            strings in proptest::collection::vec(
                proptest::collection::vec(interesting_char(), 0..40)
                    .prop_map(|cs| cs.into_iter().collect::<String>()),
                0..6,
            ),
            n in any::<i64>(),
        ) {
            let mut map = serde_json::Map::new();
            for (i, s) in strings.iter().enumerate() {
                map.insert(format!("{s}{i}"), serde_json::json!([s, n, {"inner": s}]));
            }
            let value = serde_json::json!({"list": strings, "map": map, "n": n});
            let expected = to_pretty_bytes(&value).unwrap();
            let streamed = to_pretty_writer(Vec::new(), &value).unwrap();
            prop_assert_eq!(&streamed, &expected);
            let text = String::from_utf8(streamed).unwrap();
            prop_assert!(text.chars().all(|c| c == '\n' || !is_dangerous(c)));
            for s in &strings {
                prop_assert_eq!(to_pretty_writer(Vec::new(), s).unwrap(), to_pretty_bytes(s).unwrap());
            }
        }

        /// Hardening is independent of how the input is split into writes, including splits
        /// inside multi-byte UTF-8 sequences.
        #[test]
        fn streaming_hardening_is_split_invariant(
            chars in proptest::collection::vec(interesting_char(), 0..64),
            cuts in proptest::collection::vec(0usize..512, 0..8),
        ) {
            let text: String = chars.into_iter().collect();
            // `harden` expects serialized JSON, but its rule applies to any text.
            prop_assert_eq!(harden_in_pieces(&text, &cuts), harden(&text).into_bytes());
        }
    }

    #[test]
    fn overhead_matches_hardening() {
        for s in ["plain", "x\u{202e}y", "\u{E0041}\u{AD}\n", "\"\u{9b}\""] {
            let json = serde_json::to_string(&s).unwrap();
            assert_eq!(
                harden(&json).len() as u64,
                json.len() as u64 + hardening_overhead(&json),
                "{s:?}"
            );
        }
    }
}
