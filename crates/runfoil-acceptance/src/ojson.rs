//! A minimal JSON writer that keeps object members in the order given, so the runner's
//! own report lists `format` first and each check as `id, item, status, description,
//! evidence`, as documented.

use crate::jspan::quote;

/// A JSON value with ordered object members.
#[derive(Debug, Clone)]
pub enum J {
    /// A string.
    Str(String),
    /// An unsigned integer.
    Num(u64),
    /// An array.
    Arr(Vec<J>),
    /// An object, members in output order.
    Obj(Vec<(&'static str, J)>),
}

impl J {
    /// A string value.
    pub fn s(v: impl Into<String>) -> J {
        J::Str(v.into())
    }
}

/// Pretty-print with two-space indentation and a trailing newline.
pub fn to_pretty(v: &J) -> String {
    let mut out = String::new();
    write(v, 0, &mut out);
    out.push('\n');
    out
}

fn indent(n: usize, out: &mut String) {
    for _ in 0..n {
        out.push_str("  ");
    }
}

fn write(v: &J, depth: usize, out: &mut String) {
    match v {
        J::Str(s) => out.push_str(&quote(s)),
        J::Num(n) => out.push_str(&n.to_string()),
        J::Arr(items) if items.is_empty() => out.push_str("[]"),
        J::Obj(members) if members.is_empty() => out.push_str("{}"),
        J::Arr(items) => {
            out.push_str("[\n");
            for (i, item) in items.iter().enumerate() {
                indent(depth + 1, out);
                write(item, depth + 1, out);
                out.push_str(if i + 1 < items.len() { ",\n" } else { "\n" });
            }
            indent(depth, out);
            out.push(']');
        }
        J::Obj(members) => {
            out.push_str("{\n");
            for (i, (k, item)) in members.iter().enumerate() {
                indent(depth + 1, out);
                out.push_str(&quote(k));
                out.push_str(": ");
                write(item, depth + 1, out);
                out.push_str(if i + 1 < members.len() { ",\n" } else { "\n" });
            }
            indent(depth, out);
            out.push('}');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_pretty_output_parses() {
        let v = J::Obj(vec![
            ("z", J::s("a\"b\n")),
            ("a", J::Num(7)),
            ("list", J::Arr(vec![J::Num(1), J::Obj(vec![])])),
            ("empty", J::Arr(vec![])),
        ]);
        let text = to_pretty(&v);
        assert_eq!(
            text,
            "{\n  \"z\": \"a\\\"b\\n\",\n  \"a\": 7,\n  \"list\": [\n    1,\n    {}\n  ],\n  \"empty\": []\n}\n"
        );
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["z"], "a\"b\n");
        assert_eq!(parsed["list"][0], 1);
    }
}
