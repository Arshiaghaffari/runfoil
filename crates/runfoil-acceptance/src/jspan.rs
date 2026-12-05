//! A small, strict, order-preserving JSON parser that records the byte span of every value.
//!
//! The tampering helpers edit evidence files by splicing bytes at recorded spans instead of
//! re-serializing a parsed document. Everything outside an edited span keeps its exact
//! bytes, so a recomputed manifest describes exactly the preimage the harness wrote, no
//! matter how the producer formats its JSON.

use std::fmt::Write as _;

/// Maximum nesting depth accepted by [`parse`] (bounds the recursion).
const MAX_DEPTH: usize = 256;

/// One parsed JSON value and the byte range `start..end` it occupies in the input.
#[derive(Debug, Clone, PartialEq)]
pub struct Node {
    /// Offset of the value's first byte.
    pub start: usize,
    /// Offset one past the value's last byte.
    pub end: usize,
    /// The value.
    pub kind: Kind,
}

/// The kinds of JSON value. Numbers keep their exact lexeme; objects keep member order.
#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    /// `null`
    Null,
    /// `true` / `false`
    Bool(bool),
    /// A number, as written.
    Number(String),
    /// A decoded string.
    Str(String),
    /// An array.
    Array(Vec<Node>),
    /// An object, members in document order.
    Object(Vec<(String, Node)>),
}

impl Node {
    /// Member `key` of an object.
    pub fn get(&self, key: &str) -> Option<&Node> {
        match &self.kind {
            Kind::Object(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Elements of an array.
    pub fn elements(&self) -> Option<&[Node]> {
        match &self.kind {
            Kind::Array(items) => Some(items),
            _ => None,
        }
    }

    /// The decoded string, if this is a string.
    pub fn as_str(&self) -> Option<&str> {
        match &self.kind {
            Kind::Str(s) => Some(s),
            _ => None,
        }
    }

    /// The number as `u64`, if this is a non-negative integer literal.
    pub fn as_u64(&self) -> Option<u64> {
        match &self.kind {
            Kind::Number(n) => n.parse().ok(),
            _ => None,
        }
    }

    /// Resolve an RFC 6901 JSON pointer (`/processes/1/parent/event`).
    pub fn pointer(&self, pointer: &str) -> Option<&Node> {
        if pointer.is_empty() {
            return Some(self);
        }
        let rest = pointer.strip_prefix('/')?;
        let mut node = self;
        for raw in rest.split('/') {
            let token = raw.replace("~1", "/").replace("~0", "~");
            node = match &node.kind {
                Kind::Object(_) => node.get(&token)?,
                Kind::Array(items) => {
                    if token.len() > 1 && token.starts_with('0') {
                        return None;
                    }
                    items.get(token.parse::<usize>().ok()?)?
                }
                _ => return None,
            };
        }
        Some(node)
    }
}

/// Parse a complete JSON text. Leading and trailing whitespace is allowed; anything else
/// after the value is an error.
pub fn parse(bytes: &[u8]) -> Result<Node, String> {
    let mut p = Parser { b: bytes, i: 0 };
    p.ws();
    let node = p.value(0)?;
    p.ws();
    if p.i != bytes.len() {
        return Err(format!("trailing data at byte {}", p.i));
    }
    Ok(node)
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while let Some(c) = self.b.get(self.i) {
            if matches!(c, b' ' | b'\t' | b'\n' | b'\r') {
                self.i += 1;
            } else {
                break;
            }
        }
    }

    fn err<T>(&self, what: &str) -> Result<T, String> {
        Err(format!("{what} at byte {}", self.i))
    }

    fn value(&mut self, depth: usize) -> Result<Node, String> {
        if depth > MAX_DEPTH {
            return self.err("nesting too deep");
        }
        let start = self.i;
        let kind = match self.b.get(self.i) {
            None => return self.err("unexpected end of input"),
            Some(b'{') => self.object(depth)?,
            Some(b'[') => self.array(depth)?,
            Some(b'"') => Kind::Str(self.string()?),
            Some(b't') => self.literal(b"true", Kind::Bool(true))?,
            Some(b'f') => self.literal(b"false", Kind::Bool(false))?,
            Some(b'n') => self.literal(b"null", Kind::Null)?,
            Some(b'-' | b'0'..=b'9') => self.number()?,
            Some(_) => return self.err("unexpected character"),
        };
        Ok(Node {
            start,
            end: self.i,
            kind,
        })
    }

    fn literal(&mut self, word: &[u8], kind: Kind) -> Result<Kind, String> {
        if self.b.get(self.i..self.i + word.len()) == Some(word) {
            self.i += word.len();
            Ok(kind)
        } else {
            self.err("invalid literal")
        }
    }

    fn digits(&mut self) -> usize {
        let from = self.i;
        while matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        self.i - from
    }

    fn number(&mut self) -> Result<Kind, String> {
        let start = self.i;
        if self.b.get(self.i) == Some(&b'-') {
            self.i += 1;
        }
        match self.b.get(self.i) {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return self.err("invalid number"),
        }
        if self.b.get(self.i) == Some(&b'.') {
            self.i += 1;
            if self.digits() == 0 {
                return self.err("invalid fraction");
            }
        }
        if matches!(self.b.get(self.i), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.b.get(self.i), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if self.digits() == 0 {
                return self.err("invalid exponent");
            }
        }
        let text = std::str::from_utf8(&self.b[start..self.i]).map_err(|e| e.to_string())?;
        Ok(Kind::Number(text.to_string()))
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let Some(chunk) = self.b.get(self.i..self.i + 4) else {
            return self.err("truncated \\u escape");
        };
        let text = std::str::from_utf8(chunk).map_err(|e| e.to_string())?;
        let v =
            u32::from_str_radix(text, 16).map_err(|_| format!("bad \\u escape at {}", self.i))?;
        self.i += 4;
        Ok(v)
    }

    fn string(&mut self) -> Result<String, String> {
        // Opening quote.
        self.i += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let Some(&c) = self.b.get(self.i) else {
                return self.err("unterminated string");
            };
            match c {
                b'"' => {
                    self.i += 1;
                    break;
                }
                b'\\' => {
                    self.i += 1;
                    let Some(&e) = self.b.get(self.i) else {
                        return self.err("unterminated escape");
                    };
                    self.i += 1;
                    match e {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let code = if (0xd800..0xdc00).contains(&hi) {
                                if self.b.get(self.i..self.i + 2) != Some(b"\\u") {
                                    return self.err("unpaired surrogate");
                                }
                                self.i += 2;
                                let lo = self.hex4()?;
                                if !(0xdc00..0xe000).contains(&lo) {
                                    return self.err("invalid low surrogate");
                                }
                                0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00)
                            } else if (0xdc00..0xe000).contains(&hi) {
                                return self.err("unpaired low surrogate");
                            } else {
                                hi
                            };
                            let ch = char::from_u32(code)
                                .ok_or_else(|| format!("invalid code point at {}", self.i))?;
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return self.err("invalid escape"),
                    }
                }
                0x00..=0x1f => return self.err("raw control character in string"),
                _ => {
                    out.push(c);
                    self.i += 1;
                }
            }
        }
        String::from_utf8(out).map_err(|_| format!("invalid UTF-8 in string before {}", self.i))
    }

    fn array(&mut self, depth: usize) -> Result<Kind, String> {
        self.i += 1;
        let mut items = Vec::new();
        self.ws();
        if self.b.get(self.i) == Some(&b']') {
            self.i += 1;
            return Ok(Kind::Array(items));
        }
        loop {
            self.ws();
            items.push(self.value(depth + 1)?);
            self.ws();
            match self.b.get(self.i) {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(Kind::Array(items));
                }
                _ => return self.err("expected , or ] in array"),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Kind, String> {
        self.i += 1;
        let mut members = Vec::new();
        self.ws();
        if self.b.get(self.i) == Some(&b'}') {
            self.i += 1;
            return Ok(Kind::Object(members));
        }
        loop {
            self.ws();
            if self.b.get(self.i) != Some(&b'"') {
                return self.err("expected member name");
            }
            let key = self.string()?;
            self.ws();
            if self.b.get(self.i) != Some(&b':') {
                return self.err("expected :");
            }
            self.i += 1;
            self.ws();
            let value = self.value(depth + 1)?;
            members.push((key, value));
            self.ws();
            match self.b.get(self.i) {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(Kind::Object(members));
                }
                _ => return self.err("expected , or } in object"),
            }
        }
    }
}

/// Replace `start..end` of the input with `text`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edit {
    /// First byte replaced.
    pub start: usize,
    /// One past the last byte replaced.
    pub end: usize,
    /// Replacement bytes.
    pub text: Vec<u8>,
}

impl Edit {
    /// An edit that replaces the whole value `node` with `text`.
    pub fn replace(node: &Node, text: impl Into<Vec<u8>>) -> Edit {
        Edit {
            start: node.start,
            end: node.end,
            text: text.into(),
        }
    }
}

/// Apply non-overlapping edits to `bytes`.
pub fn apply(bytes: &[u8], mut edits: Vec<Edit>) -> Result<Vec<u8>, String> {
    edits.sort_by_key(|e| (e.start, e.end));
    let mut out = Vec::with_capacity(bytes.len());
    let mut pos = 0;
    for e in &edits {
        if e.start < pos || e.end < e.start || e.end > bytes.len() {
            return Err(format!(
                "overlapping or out-of-range edit {}..{}",
                e.start, e.end
            ));
        }
        out.extend_from_slice(&bytes[pos..e.start]);
        out.extend_from_slice(&e.text);
        pos = e.end;
    }
    out.extend_from_slice(&bytes[pos..]);
    Ok(out)
}

/// The edit that removes element `index` of `array` together with exactly one separator,
/// so the remaining text keeps the producer's layout.
pub fn remove_element(array: &Node, index: usize) -> Option<Edit> {
    let items = array.elements()?;
    let item = items.get(index)?;
    let edit = if items.len() == 1 {
        Edit {
            start: array.start + 1,
            end: array.end - 1,
            text: Vec::new(),
        }
    } else if index == 0 {
        Edit {
            start: item.start,
            end: items[1].start,
            text: Vec::new(),
        }
    } else {
        Edit {
            start: items[index - 1].end,
            end: item.end,
            text: Vec::new(),
        }
    };
    Some(edit)
}

/// Encode `s` as a JSON string literal (quotes included).
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_with_spans_and_order() {
        let text = br#"{ "b": [1, 2.5e3, -0], "a": {"x": "y\u00e9\n"}, "n": null, "t": true }"#;
        let root = parse(text).unwrap();
        let Kind::Object(members) = &root.kind else {
            panic!("not an object")
        };
        let keys: Vec<&str> = members.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["b", "a", "n", "t"]);
        let b = root.get("b").unwrap();
        assert_eq!(&text[b.start..b.end], b"[1, 2.5e3, -0]");
        let x = root.pointer("/a/x").unwrap();
        assert_eq!(x.as_str(), Some("y\u{e9}\n"));
        assert_eq!(&text[x.start..x.end], br#""y\u00e9\n""#);
        assert_eq!(
            root.pointer("/b/1").unwrap().kind,
            Kind::Number("2.5e3".into())
        );
        assert!(root.pointer("/b/01").is_none());
        assert!(root.pointer("/missing").is_none());
    }

    #[test]
    fn rejects_invalid_json() {
        for bad in [
            &b"{"[..],
            b"[1,]",
            b"{\"a\" 1}",
            b"01",
            b"\"\\x\"",
            b"\"\x01\"",
            b"[1] 2",
            b"\"\\ud800\"",
            b"tru",
        ] {
            assert!(parse(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
        let deep = "[".repeat(MAX_DEPTH + 2) + &"]".repeat(MAX_DEPTH + 2);
        assert!(parse(deep.as_bytes()).is_err());
    }

    #[test]
    fn surrogate_pairs_decode() {
        let root = parse(br#""\ud83d\ude00""#).unwrap();
        assert_eq!(root.as_str(), Some("\u{1f600}"));
    }

    #[test]
    fn remove_element_keeps_layout() {
        let text = b"{\n  \"a\": [\n    1,\n    2,\n    3\n  ]\n}\n";
        let root = parse(text).unwrap();
        let arr = root.get("a").unwrap();
        let mid = apply(text, vec![remove_element(arr, 1).unwrap()]).unwrap();
        assert_eq!(mid, b"{\n  \"a\": [\n    1,\n    3\n  ]\n}\n");
        let first = apply(text, vec![remove_element(arr, 0).unwrap()]).unwrap();
        assert_eq!(first, b"{\n  \"a\": [\n    2,\n    3\n  ]\n}\n");
        let last = apply(text, vec![remove_element(arr, 2).unwrap()]).unwrap();
        assert_eq!(last, b"{\n  \"a\": [\n    1,\n    2\n  ]\n}\n");
        let one = b"[\n  7\n]";
        let only = apply(one, vec![remove_element(&parse(one).unwrap(), 0).unwrap()]).unwrap();
        assert_eq!(only, b"[]");
        for out in [mid, first, last, only] {
            assert!(parse(&out).is_ok());
        }
    }

    #[test]
    fn apply_rejects_overlap_and_quote_escapes() {
        let edits = vec![
            Edit {
                start: 0,
                end: 3,
                text: vec![],
            },
            Edit {
                start: 2,
                end: 4,
                text: vec![],
            },
        ];
        assert!(apply(b"abcdef", edits).is_err());
        assert_eq!(quote("a\"b\\c\n\u{1}"), "\"a\\\"b\\\\c\\n\\u0001\"");
        let back = parse(quote("x\ty\u{7f}é").as_bytes()).unwrap();
        assert_eq!(back.as_str(), Some("x\ty\u{7f}é"));
    }
}
