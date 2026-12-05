//! Bounded parser for strace argument text into [`runfoil_core::model::Arg`].
//!
//! The parser is a recursive-descent parser whose recursion depth is bounded by the
//! effective nesting limit (`min(max_nesting, HARD_MAX_NESTING)`); content nested deeper is
//! skipped iteratively and replaced by `Omitted { note: "nesting_limit" }`. Every element
//! parse either consumes input or falls back to a linear scan that does, so parsing always
//! terminates. Any text the parser does not model becomes a bounded `Expr`.

use runfoil_core::digest::hex;
use runfoil_core::limits::ParseLimits;
use runfoil_core::model::{Arg, Field};
use runfoil_core::text::truncate_bytes;

use crate::scan::{
    element_end, find_close, ident_end, is_ident_char, is_ident_start, skip_angle, skip_comment,
    skip_spaces, trim,
};

/// Hard ceiling on container nesting, applied regardless of the configured
/// `max_nesting`.
///
/// It bounds parser recursion (stack safety) and keeps the persisted JSON within the
/// 128-level recursion limit of common JSON readers (including `serde_json`'s default):
/// one nesting level costs at most four JSON levels (struct object, field array, field
/// object, in/out wrapper), and the document envelope costs five.
pub const HARD_MAX_NESTING: u32 = 30;

/// Maximum bytes kept for a `/* ... */` comment note.
const COMMENT_NOTE_MAX: usize = 128;

/// Most bytes a non-UTF-8 string (`bytes` argument) keeps, whatever `max_string_bytes`
/// says: its hex text must stay within the format's string ceiling
/// ([`runfoil_core::limits::MAX_ARG_STRING_BYTES`], two hex digits per byte).
pub(crate) const MAX_BYTES_ARG_LEN: usize = runfoil_core::limits::MAX_ARG_STRING_BYTES as usize / 2;

/// Note recorded for content skipped because of the nesting limit.
pub(crate) const NOTE_NESTING_LIMIT: &str = "nesting_limit";
/// Note recorded for an unmodeled expression longer than the string limit.
pub(crate) const NOTE_EXPR_TOO_LONG: &str = "expr_too_long";

/// Effective limits for argument parsing.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ArgLimits {
    /// Maximum container depth (already capped at [`HARD_MAX_NESTING`]).
    pub max_nesting: u32,
    /// Maximum arguments per call and elements per array/struct.
    pub max_elements: usize,
    /// Maximum decoded bytes per string and maximum bytes per unmodeled expression.
    pub max_string_bytes: usize,
}

impl ArgLimits {
    /// Derives argument limits from the persisted parse limits.
    pub(crate) fn from_parse_limits(l: &ParseLimits) -> Self {
        Self {
            max_nesting: l.max_nesting.min(HARD_MAX_NESTING),
            max_elements: usize::try_from(l.max_elements).unwrap_or(usize::MAX),
            max_string_bytes: usize::try_from(l.max_string_bytes).unwrap_or(usize::MAX),
        }
    }
}

/// Limit-related observations made while parsing one argument list.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ArgNotes {
    /// Elements, nested content or long expressions were dropped by a limit.
    pub args_truncated: bool,
    /// At least one string was cut at `max_string_bytes`.
    pub string_truncated: bool,
}

/// Parses a top-level argument list (the text between `name(` and `)`).
///
/// A top-level `name=value` argument (as strace prints for `clone`) is stored as its value;
/// the label is not retained. Empty elements are skipped.
pub(crate) fn parse_args(text: &[u8], lim: &ArgLimits, notes: &mut ArgNotes) -> Vec<Arg> {
    let mut p = Parser {
        s: text,
        pos: 0,
        lim,
        notes,
    };
    let seq = p.seq(0, None, Ctx::Top);
    if seq.truncated {
        p.notes.args_truncated = true;
    }
    seq.items.into_iter().map(|(_, v)| v).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ctx {
    Top,
    Array,
    Struct,
    Call,
}

struct Seq {
    items: Vec<(Option<String>, Arg)>,
    truncated: bool,
}

enum Elem {
    Ellipsis,
    Value(Option<String>, Arg),
}

struct Parser<'a, 'n> {
    s: &'a [u8],
    pos: usize,
    lim: &'a ArgLimits,
    notes: &'n mut ArgNotes,
}

impl Parser<'_, '_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }

    fn starts_with(&self, lit: &[u8]) -> bool {
        self.s.get(self.pos..).is_some_and(|r| r.starts_with(lit))
    }

    fn skip_ws(&mut self) {
        self.pos = skip_spaces(self.s, self.pos);
    }

    /// True at the end of an element: end of input, `,` or a closing bracket.
    fn at_delim(&self) -> bool {
        matches!(self.peek(), None | Some(b',' | b')' | b']' | b'}'))
    }

    fn lossy(&self, from: usize, to: usize) -> String {
        let bytes = self.s.get(from..to).unwrap_or_default();
        String::from_utf8_lossy(bytes).into_owned()
    }

    /// Parses a comma-separated sequence until `close` (consumed) or the end of input.
    fn seq(&mut self, depth: u32, close: Option<u8>, ctx: Ctx) -> Seq {
        let mut items: Vec<(Option<String>, Arg)> = Vec::new();
        let mut truncated = false;
        loop {
            self.skip_ws();
            let Some(b) = self.peek() else {
                if close.is_some() {
                    // Unterminated container (the line was cut short).
                    truncated = true;
                }
                break;
            };
            if Some(b) == close {
                self.pos += 1;
                break;
            }
            if matches!(b, b')' | b']' | b'}') {
                if close.is_some() {
                    // Mismatched closer: end this container without consuming it.
                    truncated = true;
                    break;
                }
                // Stray closer at top level: keep the rest as one bounded expression.
                let start = self.pos;
                self.pos = self.s.len();
                let raw = self.lossy(start, self.s.len());
                let arg = self.bounded_expr(raw);
                self.push(&mut items, &mut truncated, None, arg);
                break;
            }
            if b == b',' {
                self.pos += 1;
                continue;
            }
            if items.len() >= self.lim.max_elements {
                // Over the element limit: skip the element without parsing it.
                truncated = true;
                self.notes.args_truncated = true;
                let end = element_end(self.s, self.pos);
                self.pos = end.max(self.pos + 1);
                continue;
            }
            match self.element(depth, ctx) {
                Elem::Ellipsis => match ctx {
                    Ctx::Top | Ctx::Call => self.push(
                        &mut items,
                        &mut truncated,
                        None,
                        Arg::Omitted { note: None },
                    ),
                    Ctx::Array | Ctx::Struct => truncated = true,
                },
                Elem::Value(key, arg) => {
                    let key = if ctx == Ctx::Struct { key } else { None };
                    self.push(&mut items, &mut truncated, key, arg);
                }
            }
            self.skip_ws();
            if self.peek() == Some(b',') {
                self.pos += 1;
            }
        }
        Seq { items, truncated }
    }

    fn push(
        &mut self,
        items: &mut Vec<(Option<String>, Arg)>,
        truncated: &mut bool,
        key: Option<String>,
        arg: Arg,
    ) {
        if items.len() < self.lim.max_elements {
            items.push((key, arg));
        } else {
            *truncated = true;
            self.notes.args_truncated = true;
        }
    }

    fn at_ellipsis(&self) -> bool {
        self.starts_with(b"...")
            && matches!(
                self.s.get(self.pos + 3),
                None | Some(b',' | b')' | b']' | b'}' | b' ' | b'\t')
            )
    }

    fn element(&mut self, depth: u32, ctx: Ctx) -> Elem {
        if self.at_ellipsis() {
            self.pos += 3;
            return Elem::Ellipsis;
        }
        let ie = ident_end(self.s, self.pos);
        if ie > self.pos
            && self.s.get(ie) == Some(&b'=')
            && !matches!(self.s.get(ie + 1), Some(b'=' | b'>'))
        {
            let key = self.lossy(self.pos, ie);
            let key = truncate_bytes(&key, self.lim.max_string_bytes.max(1)).to_string();
            self.pos = ie + 1;
            let v = self.value(depth, ctx);
            return Elem::Value(Some(key), v);
        }
        let v = self.value(depth, ctx);
        Elem::Value(None, v)
    }

    /// Parses one element value with fallback to a bounded expression.
    fn value(&mut self, depth: u32, ctx: Ctx) -> Arg {
        let start = self.pos;
        if self.starts_with(b"/*") {
            let note = self.comment();
            self.skip_ws();
            if self.at_delim() {
                return Arg::Omitted { note };
            }
            return self.expr_from(start);
        }
        if let Some(a) = self.primary(depth, ctx) {
            self.skip_ws();
            if self.at_delim() {
                return a;
            }
            if self.starts_with(b"=>") {
                self.pos += 2;
                self.skip_ws();
                if let Some(b) = self.primary(depth, ctx) {
                    self.skip_ws();
                    if self.at_delim() {
                        return Arg::InOut {
                            before: Box::new(a),
                            after: Box::new(b),
                        };
                    }
                }
                return self.expr_from(start);
            }
            if self.starts_with(b"/*") {
                let note = self.comment();
                self.skip_ws();
                if self.at_delim() {
                    let counts_elided = note
                        .as_deref()
                        .is_some_and(|n| n.as_bytes().first().is_some_and(u8::is_ascii_digit));
                    return match a {
                        // `0x7ffd... /* 12 vars */`: the pointed-to content was elided.
                        Arg::Hex { .. } if counts_elided => Arg::Omitted { note },
                        // `0x3001 /* ARCH_??? */`: a decoding hint; keep the value.
                        other => other,
                    };
                }
            }
        }
        self.expr_from(start)
    }

    /// Consumes a `/* ... */` comment and returns its bounded inner text.
    fn comment(&mut self) -> Option<String> {
        let start = self.pos;
        let end = skip_comment(self.s, start);
        self.pos = end;
        let inner_end = if self.s.get(..end).is_some_and(|b| b.ends_with(b"*/")) && end >= start + 4
        {
            end - 2
        } else {
            end
        };
        let inner = self.s.get(start + 2..inner_end).unwrap_or_default();
        let text = String::from_utf8_lossy(trim(inner)).into_owned();
        let text = truncate_bytes(&text, COMMENT_NOTE_MAX).to_string();
        (!text.is_empty()).then_some(text)
    }

    /// Re-scans from `start` to the element end and classifies the raw text as flags or
    /// an expression.
    fn expr_from(&mut self, start: usize) -> Arg {
        let end = element_end(self.s, start);
        self.pos = end.max(start);
        let raw = trim(self.s.get(start..end).unwrap_or_default());
        if let Some(flags) = flag_set(raw, self.lim, self.notes) {
            return flags;
        }
        let text = String::from_utf8_lossy(raw).into_owned();
        self.bounded_expr(text)
    }

    fn bounded_expr(&mut self, text: String) -> Arg {
        if text.len() > self.lim.max_string_bytes {
            self.notes.args_truncated = true;
            Arg::Omitted {
                note: Some(NOTE_EXPR_TOO_LONG.to_string()),
            }
        } else {
            Arg::Expr { v: text }
        }
    }

    fn primary(&mut self, depth: u32, ctx: Ctx) -> Option<Arg> {
        let b = self.peek()?;
        match b {
            b'"' => Some(self.string()),
            b'[' => Some(self.container(depth, b'[', b']', Ctx::Array)),
            b'{' => Some(self.container(depth, b'{', b'}', Ctx::Struct)),
            b'-' | b'0'..=b'9' => self.number(),
            b if is_ident_start(b) => Some(self.ident_or_call(depth, ctx)),
            _ => None,
        }
    }

    /// Skips a container that would exceed the nesting limit.
    fn skip_too_deep(&mut self, closer: u8) -> Arg {
        let end = find_close(self.s, self.pos + 1, closer).map_or(self.s.len(), |c| c + 1);
        self.pos = end;
        self.notes.args_truncated = true;
        Arg::Omitted {
            note: Some(NOTE_NESTING_LIMIT.to_string()),
        }
    }

    fn container(&mut self, depth: u32, _open: u8, closer: u8, ctx: Ctx) -> Arg {
        if depth >= self.lim.max_nesting {
            return self.skip_too_deep(closer);
        }
        self.pos += 1;
        let seq = self.seq(depth + 1, Some(closer), ctx);
        if ctx == Ctx::Struct {
            Arg::Struct {
                v: seq.items.into_iter().map(|(k, v)| Field { k, v }).collect(),
                truncated: seq.truncated,
            }
        } else {
            Arg::Array {
                v: seq.items.into_iter().map(|(_, v)| v).collect(),
                truncated: seq.truncated,
            }
        }
    }

    fn ident_or_call(&mut self, depth: u32, _ctx: Ctx) -> Arg {
        let start = self.pos;
        let end = ident_end(self.s, start);
        let name = self.lossy(start, end);
        if self.s.get(end) == Some(&b'(') {
            self.pos = end;
            if depth >= self.lim.max_nesting {
                return self.skip_too_deep(b')');
            }
            self.pos = end + 1;
            let seq = self.seq(depth + 1, Some(b')'), Ctx::Call);
            if seq.truncated {
                self.notes.args_truncated = true;
            }
            let name = truncate_bytes(&name, self.lim.max_string_bytes.max(1)).to_string();
            return Arg::Call {
                name,
                args: seq.items.into_iter().map(|(_, v)| v).collect(),
            };
        }
        self.pos = end;
        if name.len() > self.lim.max_string_bytes {
            self.notes.args_truncated = true;
            return Arg::Omitted {
                note: Some(NOTE_EXPR_TOO_LONG.to_string()),
            };
        }
        Arg::Sym { v: name }
    }

    fn number(&mut self) -> Option<Arg> {
        let start = self.pos;
        let mut i = start;
        let neg = self.s.get(i) == Some(&b'-');
        if neg {
            i += 1;
        }
        let rest = self.s.get(i..).unwrap_or_default();
        if !neg && (rest.starts_with(b"0x") || rest.starts_with(b"0X")) {
            let mut j = i + 2;
            while self.s.get(j).is_some_and(u8::is_ascii_hexdigit) {
                j += 1;
            }
            if j == i + 2 {
                return None;
            }
            self.pos = j;
            let text = self.lossy(start, j);
            if text.len() > self.lim.max_string_bytes {
                self.notes.args_truncated = true;
                return Some(Arg::Omitted {
                    note: Some(NOTE_EXPR_TOO_LONG.to_string()),
                });
            }
            return Some(Arg::Hex { v: text });
        }
        let mut j = i;
        while self.s.get(j).is_some_and(u8::is_ascii_digit) {
            j += 1;
        }
        if j == i {
            return None;
        }
        let text = self.lossy(start, j);
        if !neg
            && self.s.get(j) == Some(&b'<')
            && let Some(end) = skip_angle(self.s, j)
        {
            let v: i64 = text.parse().ok()?;
            let inner = self.s.get(j + 1..end.saturating_sub(1)).unwrap_or_default();
            let path = String::from_utf8_lossy(inner).into_owned();
            let kept = truncate_bytes(&path, self.lim.max_string_bytes).to_string();
            if kept.len() < path.len() {
                self.notes.args_truncated = true;
            }
            self.pos = end;
            return Some(Arg::Fd { v, path: kept });
        }
        self.pos = j;
        if text.len() > self.lim.max_string_bytes {
            self.notes.args_truncated = true;
            return Some(Arg::Omitted {
                note: Some(NOTE_EXPR_TOO_LONG.to_string()),
            });
        }
        let digits = if neg {
            text.get(1..).unwrap_or("")
        } else {
            &text
        };
        if digits.len() > 1 && digits.starts_with('0') {
            // Octal literal (`0644`) or an unusual zero-prefixed number: keep as text.
            return Some(Arg::Num { v: text });
        }
        Some(match text.parse::<i64>() {
            Ok(v) => Arg::Int { v },
            Err(_) => Arg::Num { v: text },
        })
    }

    /// Decodes a quoted string with strace escapes, keeping at most `max_string_bytes`.
    fn string(&mut self) -> Arg {
        let cap = self.lim.max_string_bytes;
        let mut out: Vec<u8> = Vec::new();
        let mut over = false;
        let mut i = self.pos + 1;
        let mut terminated = false;
        let mut push = |b: u8, out: &mut Vec<u8>| {
            if out.len() < cap {
                out.push(b);
            } else {
                over = true;
            }
        };
        while let Some(&b) = self.s.get(i) {
            match b {
                b'"' => {
                    i += 1;
                    terminated = true;
                    break;
                }
                b'\\' => {
                    let (decoded, used) = decode_escape(self.s, i + 1);
                    match decoded {
                        Escape::One(c) => push(c, &mut out),
                        Escape::Two(a, c) => {
                            push(a, &mut out);
                            push(c, &mut out);
                        }
                        Escape::None => push(b'\\', &mut out),
                    }
                    i += 1 + used;
                }
                other => {
                    push(other, &mut out);
                    i += 1;
                }
            }
        }
        let mut tracer_truncated = !terminated;
        if terminated && self.s.get(i..).is_some_and(|r| r.starts_with(b"...")) {
            tracer_truncated = true;
            i += 3;
        }
        self.pos = i;
        let (arg, cut) = bytes_to_arg(out, over || tracer_truncated);
        if over || cut {
            self.notes.string_truncated = true;
        }
        arg
    }
}

enum Escape {
    One(u8),
    Two(u8, u8),
    None,
}

/// Decodes the escape whose first byte (after the backslash) is at `j`.
/// Returns the decoded bytes and how many input bytes after the backslash were used.
fn decode_escape(s: &[u8], j: usize) -> (Escape, usize) {
    let Some(&c) = s.get(j) else {
        return (Escape::None, 0);
    };
    match c {
        b'n' => (Escape::One(b'\n'), 1),
        b't' => (Escape::One(b'\t'), 1),
        b'r' => (Escape::One(b'\r'), 1),
        b'v' => (Escape::One(0x0b), 1),
        b'f' => (Escape::One(0x0c), 1),
        b'a' => (Escape::One(0x07), 1),
        b'b' => (Escape::One(0x08), 1),
        b'\\' => (Escape::One(b'\\'), 1),
        b'"' => (Escape::One(b'"'), 1),
        b'\'' => (Escape::One(b'\''), 1),
        b'x' => {
            let mut v: u32 = 0;
            let mut used = 0usize;
            while used < 2 {
                match s
                    .get(j + 1 + used)
                    .and_then(|d| char::from(*d).to_digit(16))
                {
                    Some(d) => {
                        v = v * 16 + d;
                        used += 1;
                    }
                    None => break,
                }
            }
            if used == 0 {
                (Escape::Two(b'\\', b'x'), 1)
            } else {
                (Escape::One(u8::try_from(v).unwrap_or(u8::MAX)), 1 + used)
            }
        }
        b'0'..=b'7' => {
            let mut v: u32 = 0;
            let mut used = 0usize;
            while used < 3 {
                match s.get(j + used) {
                    Some(d @ b'0'..=b'7') => {
                        v = v * 8 + u32::from(d - b'0');
                        used += 1;
                    }
                    _ => break,
                }
            }
            match u8::try_from(v) {
                Ok(b) => (Escape::One(b), used),
                // `\777` does not fit in a byte: keep it literally.
                Err(_) => (Escape::Two(b'\\', c), 1),
            }
        }
        other => (Escape::Two(b'\\', other), 1),
    }
}

/// Converts decoded bytes into `Str` (valid UTF-8) or `Bytes` (hex).
///
/// A value that is not valid UTF-8 keeps at most [`MAX_BYTES_ARG_LEN`] bytes (cut and
/// marked `truncated`); the second result is true when this function cut it. A cut that
/// leaves only an incomplete character at the end drops that character and yields `Str`.
pub(crate) fn bytes_to_arg(mut out: Vec<u8>, mut truncated: bool) -> (Arg, bool) {
    let mut cut = false;
    loop {
        match std::str::from_utf8(&out) {
            Ok(_) => {
                let arg = Arg::Str {
                    v: String::from_utf8(out).unwrap_or_default(),
                    truncated,
                };
                return (arg, cut);
            }
            Err(e) if truncated && e.error_len().is_none() => {
                // Only an incomplete character at the cut point: drop it.
                out.truncate(e.valid_up_to());
                let arg = Arg::Str {
                    v: String::from_utf8(out).unwrap_or_default(),
                    truncated,
                };
                return (arg, cut);
            }
            Err(_) if out.len() > MAX_BYTES_ARG_LEN => {
                // Runs at most once: the second pass sees at most MAX_BYTES_ARG_LEN bytes.
                out.truncate(MAX_BYTES_ARG_LEN);
                truncated = true;
                cut = true;
            }
            Err(_) => {
                let arg = Arg::Bytes {
                    hex: hex(&out),
                    truncated,
                };
                return (arg, cut);
            }
        }
    }
}

/// Recognizes `A|B|0x10` flag sets: two or more `|`-separated identifiers or numbers.
///
/// The set keeps at most `max_elements` tokens (the rest are dropped and noted as
/// `args_truncated`). A token longer than `max_string_bytes` is never cut (a cut name
/// could read as another flag): the text is then not a flag set, and the caller keeps it
/// as a bounded expression, which a text that long always exceeds.
fn flag_set(raw: &[u8], lim: &ArgLimits, notes: &mut ArgNotes) -> Option<Arg> {
    if !raw.contains(&b'|') {
        return None;
    }
    let mut parts = Vec::new();
    let mut dropped = false;
    for part in raw.split(|b| *b == b'|') {
        let p = trim(part);
        if p.is_empty() || !is_flag_token(p) || p.len() > lim.max_string_bytes {
            return None;
        }
        if parts.len() < lim.max_elements {
            parts.push(String::from_utf8_lossy(p).into_owned());
        } else {
            dropped = true;
        }
    }
    if dropped {
        notes.args_truncated = true;
    }
    Some(Arg::Flags { v: parts })
}

fn is_flag_token(p: &[u8]) -> bool {
    match p.first() {
        Some(b) if is_ident_start(*b) => p.iter().all(|b| is_ident_char(*b)),
        Some(b'0'..=b'9') => {
            if let Some(h) = p.strip_prefix(b"0x").or_else(|| p.strip_prefix(b"0X")) {
                !h.is_empty() && h.iter().all(u8::is_ascii_hexdigit)
            } else {
                p.iter().all(u8::is_ascii_digit)
            }
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lim() -> ArgLimits {
        ArgLimits::from_parse_limits(&ParseLimits::default())
    }

    fn parse(s: &str) -> Vec<Arg> {
        let mut n = ArgNotes::default();
        parse_args(s.as_bytes(), &lim(), &mut n)
    }

    fn st(v: &str) -> Arg {
        Arg::Str {
            v: v.into(),
            truncated: false,
        }
    }

    #[test]
    fn scalars() {
        let a = parse(r#"3, -1, 0x1f, 0644, 0, NULL, "a\n\t\"\\", 99999999999999999999"#);
        assert_eq!(
            a,
            vec![
                Arg::Int { v: 3 },
                Arg::Int { v: -1 },
                Arg::Hex { v: "0x1f".into() },
                Arg::Num { v: "0644".into() },
                Arg::Int { v: 0 },
                Arg::Sym { v: "NULL".into() },
                st("a\n\t\"\\"),
                Arg::Num {
                    v: "99999999999999999999".into()
                },
            ]
        );
    }

    #[test]
    fn escapes() {
        let a = parse(r#""\x41\101\v\f\r\0", "\303\251", "\377""#);
        assert_eq!(a[0], st("AA\u{b}\u{c}\r\0"));
        assert_eq!(a[1], st("é"));
        assert_eq!(
            a[2],
            Arg::Bytes {
                hex: "ff".into(),
                truncated: false
            }
        );
    }

    #[test]
    fn tracer_truncated_string() {
        let a = parse(r#""abc"..., 3"#);
        assert_eq!(
            a[0],
            Arg::Str {
                v: "abc".into(),
                truncated: true
            }
        );
        assert_eq!(a[1], Arg::Int { v: 3 });
    }

    #[test]
    fn flags_fds_structs_calls() {
        let a = parse(
            r#"5<TCP:[1.2.3.4:5->6.7.8.9:10]>, O_RDONLY|O_CLOEXEC|0x10, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("127.0.0.1")}, makedev(0x1, 0x3)"#,
        );
        assert_eq!(
            a[0],
            Arg::Fd {
                v: 5,
                path: "TCP:[1.2.3.4:5->6.7.8.9:10]".into()
            }
        );
        assert_eq!(
            a[1],
            Arg::Flags {
                v: vec!["O_RDONLY".into(), "O_CLOEXEC".into(), "0x10".into()]
            }
        );
        match &a[2] {
            Arg::Struct { v, truncated } => {
                assert!(!truncated);
                assert_eq!(v.len(), 3);
                assert_eq!(v[1].k.as_deref(), Some("sin_port"));
                assert_eq!(
                    v[1].v,
                    Arg::Call {
                        name: "htons".into(),
                        args: vec![Arg::Int { v: 80 }]
                    }
                );
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            a[3],
            Arg::Call {
                name: "makedev".into(),
                args: vec![Arg::Hex { v: "0x1".into() }, Arg::Hex { v: "0x3".into() }]
            }
        );
    }

    #[test]
    fn omitted_inout_expr() {
        let a = parse(
            r#"0x7ffd /* 12 vars */, [1] => [2], [16 => 28], {st_mode=S_IFREG|0644, ...}, ..., [{WIFEXITED(s) && WEXITSTATUS(s) == 0}], 8192*1024"#,
        );
        assert_eq!(
            a[0],
            Arg::Omitted {
                note: Some("12 vars".into())
            }
        );
        assert_eq!(
            parse("0x3001 /* ARCH_??? */, 7 /* x */"),
            vec![Arg::Hex { v: "0x3001".into() }, Arg::Int { v: 7 }]
        );
        assert!(matches!(a[1], Arg::InOut { .. }));
        match &a[2] {
            Arg::Array { v, .. } => assert!(matches!(v[0], Arg::InOut { .. })),
            other => panic!("{other:?}"),
        }
        match &a[3] {
            Arg::Struct { v, truncated } => {
                assert!(truncated);
                assert_eq!(v.len(), 1);
                assert!(matches!(v[0].v, Arg::Flags { .. }));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(a[4], Arg::Omitted { note: None });
        match &a[5] {
            Arg::Array { v, .. } => match &v[0] {
                Arg::Struct { v, .. } => assert!(matches!(v[0].v, Arg::Expr { .. })),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }
        assert_eq!(
            a[6],
            Arg::Expr {
                v: "8192*1024".into()
            }
        );
    }

    #[test]
    fn named_top_level_args_keep_values() {
        let a = parse("child_stack=NULL, flags=CLONE_VM|CLONE_THREAD|SIGCHLD, child_tidptr=0x7f");
        assert_eq!(a.len(), 3);
        assert!(a[1].has_flag("CLONE_THREAD"));
    }

    #[test]
    fn garbage_never_panics() {
        for s in [
            "",
            ",",
            ",,,",
            ")",
            "]]]",
            "{{{",
            "\"",
            "\\",
            "0x",
            "-",
            "3<",
            "3</x",
            "/*",
            "a=",
            "=>",
            "[1] =>",
            "a(",
            "((((",
            "\"\\x",
            "\"\\7777\"",
            "x=>y",
            "--",
            "...",
            "....",
        ] {
            let _ = parse(s);
        }
    }

    #[test]
    fn nesting_limit_boundary() {
        let l = ArgLimits {
            max_nesting: 2,
            max_elements: 64,
            max_string_bytes: 4096,
        };
        let mut n = ArgNotes::default();
        let ok = parse_args(b"[[1]]", &l, &mut n);
        assert!(!n.args_truncated);
        assert_eq!(
            ok[0],
            Arg::Array {
                v: vec![Arg::Array {
                    v: vec![Arg::Int { v: 1 }],
                    truncated: false
                }],
                truncated: false
            }
        );
        let mut n = ArgNotes::default();
        let deep = parse_args(b"[[[1]]], 2", &l, &mut n);
        assert!(n.args_truncated);
        assert_eq!(deep.len(), 2);
        match &deep[0] {
            Arg::Array { v, .. } => match &v[0] {
                Arg::Array { v, .. } => assert_eq!(
                    v[0],
                    Arg::Omitted {
                        note: Some(NOTE_NESTING_LIMIT.into())
                    }
                ),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn hard_nesting_cap_is_stack_safe() {
        let l = ArgLimits::from_parse_limits(&ParseLimits {
            max_nesting: u32::MAX,
            ..ParseLimits::default()
        });
        assert_eq!(l.max_nesting, HARD_MAX_NESTING);
        let deep = "[".repeat(100_000);
        let mut n = ArgNotes::default();
        let _ = parse_args(deep.as_bytes(), &l, &mut n);
        assert!(n.args_truncated);
    }
}
