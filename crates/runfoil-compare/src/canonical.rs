//! Canonical text of normalized behaviors: the exact bytes hashed by the `runfoil-fp/1`
//! fingerprint algorithm.
//!
//! One line per `(kind, actor, op, target, outcome, errno)` combination:
//!
//! ```text
//! kind \t actor \t op \t target \t outcome \t errno \n
//! ```
//!
//! * Fields are UTF-8. Inside a field, a backslash is written as `\\`, a tab as `\t` and a
//!   newline as `\n` (backslash followed by `t`/`n`); nothing else is escaped.
//! * An absent errno is the empty string (the line then ends with `\t\n`). The actor of the
//!   traced root's launcher is the empty string as well.
//! * With `count_multiplicity`, each line carries a seventh field, the decimal count, before
//!   the newline. Without it the line has exactly six fields and multiplicity is ignored.
//! * Lines are unique and sorted by bytewise comparison of the complete line including its
//!   terminating newline; the preimage is their concatenation (empty for no behaviors).
//!
//! The digests never build the lines: rows of field references are sorted with a comparator
//! that orders them exactly as their escaped line bytes would sort ([`cmp_rows`]), and the
//! escaped bytes are then streamed into the hash. A role shared by many behaviors is read
//! once per comparison at most (shared text compares equal without being read), and no copy
//! of it is made per line.

use std::cmp::Ordering;

use runfoil_core::digest::Sha256Stream;

use crate::behavior::{Normalized, outcome_str};

/// Escapes one canonical field: `\` → `\\`, tab → `\t`, newline → `\n`.
pub fn escape_field(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    push_escaped(&mut out, s.as_bytes());
    String::from_utf8(out).unwrap_or_default()
}

/// Appends the escaped form of `bytes` to `out` (see [`escape_field`]). Only ASCII bytes are
/// escaped, so escaping a UTF-8 string byte by byte equals escaping it character by
/// character, and any split of the input escapes to the same concatenated output.
fn push_escaped(out: &mut Vec<u8>, bytes: &[u8]) {
    for &b in bytes {
        match b {
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\t' => out.extend_from_slice(b"\\t"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b => out.push(b),
        }
    }
}

/// Sink for canonical line bytes.
pub(crate) trait LineSink {
    /// Receives the next bytes of the preimage.
    fn put(&mut self, bytes: &[u8]);
}

impl LineSink for Vec<u8> {
    fn put(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

impl LineSink for Sha256Stream {
    fn put(&mut self, bytes: &[u8]) {
        self.update(bytes);
    }
}

/// Writes one line (escaped fields joined with tabs, then a newline) to `sink`, through a
/// small reusable buffer.
fn write_line<S: LineSink>(sink: &mut S, buf: &mut Vec<u8>, fields: &[&str]) {
    const FLUSH_AT: usize = 64 * 1024;
    for (i, f) in fields.iter().enumerate() {
        if i > 0 {
            buf.push(b'\t');
        }
        // Escape in bounded pieces so a long field never needs a buffer of its size.
        for piece in f.as_bytes().chunks(FLUSH_AT) {
            push_escaped(buf, piece);
            if buf.len() >= FLUSH_AT {
                sink.put(buf);
                buf.clear();
            }
        }
    }
    buf.push(b'\n');
    if buf.len() >= FLUSH_AT {
        sink.put(buf);
        buf.clear();
    }
}

/// Joins escaped fields with tabs and appends a newline.
fn line(fields: &[&str]) -> String {
    let mut out = Vec::new();
    let mut buf = Vec::new();
    write_line(&mut out, &mut buf, fields);
    out.extend_from_slice(&buf);
    String::from_utf8(out).unwrap_or_default()
}

/// Length of the common prefix of `a` and `b`.
fn common_prefix(a: &[u8], b: &[u8]) -> usize {
    let mut n = 0;
    for (x, y) in a.chunks(64).zip(b.chunks(64)) {
        if x == y {
            n += x.len();
        } else {
            return n + x.iter().zip(y).take_while(|(p, q)| p == q).count();
        }
    }
    n
}

/// First and second byte of the escaped form of a byte (`0` second byte: not escaped).
fn escaped(b: u8) -> (u8, u8) {
    match b {
        b'\\' => (b'\\', b'\\'),
        b'\t' => (b'\\', b't'),
        b'\n' => (b'\\', b'n'),
        b => (b, 0),
    }
}

/// Orders two fields as their escaped bytes followed by a field terminator (tab or newline)
/// would sort. Escaping is applied per byte and is prefix-preserving, so the escaped forms
/// agree up to the first differing raw byte; there the escaped bytes decide. When one field
/// is a prefix of the other, its terminator (tab or newline) meets the longer field's next
/// escaped byte, which is never a tab or newline: the shorter field sorts first unless that
/// byte is below the tab (`0x00`–`0x08`).
pub(crate) fn cmp_field(a: &str, b: &str) -> Ordering {
    if a.len() == b.len() && std::ptr::eq(a.as_ptr(), b.as_ptr()) {
        return Ordering::Equal;
    }
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let n = common_prefix(a, b);
    match (a.get(n), b.get(n)) {
        (None, None) => Ordering::Equal,
        (None, Some(&y)) => {
            if escaped(y).0 < b'\t' {
                Ordering::Greater
            } else {
                Ordering::Less
            }
        }
        (Some(&x), None) => {
            if escaped(x).0 < b'\t' {
                Ordering::Less
            } else {
                Ordering::Greater
            }
        }
        (Some(&x), Some(&y)) => escaped(x).cmp(&escaped(y)),
    }
}

/// Orders two rows of fields as their canonical lines (escaped fields joined with tabs, then
/// a newline) would sort bytewise. When one row is the other plus more fields, the longer
/// one sorts first: its tab follows the common fields where the shorter line has its newline.
pub(crate) fn cmp_rows(a: &[&str], b: &[&str]) -> Ordering {
    for (x, y) in a.iter().zip(b) {
        match cmp_field(x, y) {
            Ordering::Equal => {}
            o => return o,
        }
    }
    b.len().cmp(&a.len())
}

/// Sorts the rows as canonical lines, drops duplicates, and streams the lines to `sink`.
/// Returns the number of distinct lines.
pub(crate) fn emit_sorted<S: LineSink>(mut rows: Vec<Vec<&str>>, sink: &mut S) -> usize {
    rows.sort_unstable_by(|a, b| cmp_rows(a, b));
    rows.dedup_by(|a, b| cmp_rows(a, b) == Ordering::Equal);
    let mut buf = Vec::with_capacity(4096);
    for row in &rows {
        write_line(sink, &mut buf, row);
    }
    if !buf.is_empty() {
        sink.put(&buf);
    }
    rows.len()
}

/// Decimal text of the counts a row refers to, kept alive while the rows are sorted.
fn count_texts(n: &Normalized) -> Vec<Vec<String>> {
    if !n.options.count_multiplicity {
        return Vec::new();
    }
    n.behaviors
        .iter()
        .map(|b| b.variants.iter().map(|v| v.count.to_string()).collect())
        .collect()
}

/// The canonical rows of `n` (one per behavior variant, fields not yet escaped).
fn rows<'a>(n: &'a Normalized, counts: &'a [Vec<String>]) -> Vec<Vec<&'a str>> {
    let counting = n.options.count_multiplicity;
    let mut rows = Vec::with_capacity(n.line_count());
    for (i, b) in n.behaviors.iter().enumerate() {
        for (j, v) in b.variants.iter().enumerate() {
            let mut fields = Vec::with_capacity(7);
            fields.extend_from_slice(&[
                b.key.kind.as_str(),
                b.key.actor.as_str(),
                b.key.op.as_str(),
                b.key.target.as_str(),
                outcome_str(v.outcome),
                v.errno.as_deref().unwrap_or(""),
            ]);
            if counting {
                let count = counts
                    .get(i)
                    .and_then(|c| c.get(j))
                    .map_or("", String::as_str);
                fields.push(count);
            }
            rows.push(fields);
        }
    }
    rows
}

/// SHA-256 (lowercase hex) of the canonical bytes of `n` and the number of canonical lines,
/// computed without building the lines.
pub(crate) fn canonical_digest(n: &Normalized) -> (String, usize) {
    let counts = count_texts(n);
    let mut stream = Sha256Stream::new();
    let lines = emit_sorted(rows(n, &counts), &mut stream);
    (stream.finish().0, lines)
}

/// The sorted, unique canonical lines of `n` (each ending with `\n`).
pub fn canonical_lines(n: &Normalized) -> Vec<String> {
    let counts = count_texts(n);
    let mut rows = rows(n, &counts);
    rows.sort_unstable_by(|a, b| cmp_rows(a, b));
    rows.dedup_by(|a, b| cmp_rows(a, b) == Ordering::Equal);
    rows.iter().map(|r| line(r)).collect()
}

/// The exact fingerprint preimage of `n`: the concatenation of [`canonical_lines`].
pub fn canonical_bytes(n: &Normalized) -> Vec<u8> {
    let counts = count_texts(n);
    let mut out = Vec::new();
    emit_sorted(rows(n, &counts), &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping() {
        assert_eq!(escape_field("a\tb\nc\\d"), "a\\tb\\nc\\\\d");
        assert_eq!(escape_field("plain ü"), "plain ü");
        assert_eq!(escape_field("\r"), "\r");
        assert_eq!(line(&["a", "", "b\t"]), "a\t\tb\\t\n");
    }

    /// The comparator orders rows exactly as their escaped lines sort bytewise, for fields
    /// built from the bytes that matter (escaped bytes, bytes below and above the tab, a
    /// multi-byte character) and rows of different lengths.
    #[test]
    fn row_order_matches_line_bytes() {
        let alphabet = [
            "", "a", "\u{1}", "\t", "\n", "\\", "ab", "a\u{1}", "a\t", "a\\", "ü",
        ];
        let mut fields = Vec::new();
        for x in alphabet {
            for y in alphabet {
                fields.push(format!("{x}{y}"));
            }
        }
        let mut rows: Vec<Vec<&str>> = Vec::new();
        for f in &fields {
            for g in ["", "\u{1}", "z"] {
                rows.push(vec![f.as_str(), g]);
                rows.push(vec![f.as_str(), g, "1"]);
            }
        }
        for a in &rows {
            for b in &rows {
                let (la, lb) = (line(a), line(b));
                assert_eq!(
                    cmp_rows(a, b),
                    la.as_bytes().cmp(lb.as_bytes()),
                    "{a:?} {b:?}"
                );
            }
        }
    }

    #[test]
    fn emitted_lines_are_sorted_unique() {
        let rows = vec![
            vec!["b", "x"],
            vec!["a\t", "y"],
            vec!["a", "z"],
            vec!["b", "x"],
        ];
        let mut out = Vec::new();
        assert_eq!(emit_sorted(rows, &mut out), 3);
        let text = String::from_utf8(out).unwrap();
        let mut expected = [line(&["b", "x"]), line(&["a\t", "y"]), line(&["a", "z"])];
        expected.sort();
        assert_eq!(text, expected.concat());
    }
}
