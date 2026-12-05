//! Shared helpers: enum names, hardened JSON, bounded text, argument summaries, timestamps.

use runfoil_core::Arg;
use runfoil_core::text::{truncate_bytes, truncate_chars};
use serde::Serialize;

use crate::{MAX_ARGS_SUMMARY_DEPTH, MAX_FIELD_CHARS, MAX_LIST_ITEMS};

/// Serialized snake_case name of a unit enum value (`failed`, `strace_import`, ...).
///
/// Falls back to `unknown` for values that do not serialize to a string (never the case for
/// the enums this crate renders).
pub(crate) fn name<T: Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(serde_json::Value::String(s)) => s,
        _ => "unknown".to_string(),
    }
}

/// Compact, hardened JSON of `v` (no trailing newline): [`runfoil_core::json::to_compact_string`].
/// Serialization of this crate's record types cannot fail (string-keyed maps, no custom
/// serializers); an impossible failure yields an empty string, which consumers reject as an
/// invalid line.
pub(crate) fn json_compact<T: Serialize>(v: &T) -> String {
    runfoil_core::json::to_compact_string(v).unwrap_or_default()
}

/// Pretty, hardened JSON of `v` plus a trailing newline:
/// [`runfoil_core::json::to_pretty_bytes`]. An impossible serialization failure yields a
/// lone newline.
pub(crate) fn json_pretty<T: Serialize>(v: &T) -> String {
    match runfoil_core::json::to_pretty_bytes(v) {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(s) => s,
            // Unreachable: serde_json writes UTF-8 and hardening keeps it UTF-8.
            Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
        },
        Err(_) => "\n".to_string(),
    }
}

/// Cuts `s` to [`MAX_FIELD_CHARS`] characters (appending `…` when shortened).
pub(crate) fn bounded(s: &str) -> String {
    truncate_chars(s, MAX_FIELD_CHARS).0
}

/// Copies at most [`MAX_LIST_ITEMS`] items, each bounded. Returns the list and whether
/// anything was cut.
pub(crate) fn bounded_list(items: &[String]) -> (Vec<String>, bool) {
    let mut cut = items.len() > MAX_LIST_ITEMS;
    let out = items
        .iter()
        .take(MAX_LIST_ITEMS)
        .map(|s| {
            let (t, c) = truncate_chars(s, MAX_FIELD_CHARS);
            cut |= c;
            t
        })
        .collect();
    (out, cut)
}

/// `usize` → `u64` without a lossy cast.
pub(crate) fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// `u32` limit → `usize` without a lossy cast.
pub(crate) fn limit_usize(n: u32) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

/// True for identifiers that are safe to write verbatim in Markdown: non-empty, at most 128
/// bytes, only ASCII letters, digits, `-`, `:` and `@`, not starting with `-`. Capture IDs,
/// event and process IDs, qualified references, rule IDs and finding IDs have this shape;
/// anything else is escaped.
pub(crate) fn is_plain_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b':' | b'@'))
}

/// Compact, strace-like summary of an argument list, bounded to `max_chars` characters and
/// [`MAX_ARGS_SUMMARY_DEPTH`] levels of nesting. Returns the summary and whether it was cut.
///
/// The summary contains untrusted text (decoded strings, paths) and must be escaped by the
/// renderer that prints it.
pub fn args_summary(args: &[Arg], max_chars: usize) -> (String, bool) {
    let mut w = ArgWriter {
        out: String::new(),
        // Work in bytes against a byte budget generous enough for `max_chars` characters,
        // then cut to characters exactly.
        budget: max_chars.saturating_mul(4).saturating_add(4),
        cut: false,
    };
    w.list(args, 0);
    let (mut text, cut_chars) = truncate_chars(&w.out, max_chars);
    let cut = w.cut || cut_chars;
    if cut && !text.ends_with('…') {
        text.push('…');
    }
    (text, cut)
}

struct ArgWriter {
    out: String,
    budget: usize,
    cut: bool,
}

impl ArgWriter {
    fn full(&mut self) -> bool {
        if self.out.len() >= self.budget {
            self.cut = true;
        }
        self.cut
    }

    fn push(&mut self, s: &str) {
        if self.full() {
            return;
        }
        let room = self.budget.saturating_sub(self.out.len());
        let piece = truncate_bytes(s, room);
        if piece.len() < s.len() {
            self.cut = true;
        }
        self.out.push_str(piece);
    }

    fn list(&mut self, args: &[Arg], depth: usize) {
        for (i, a) in args.iter().enumerate() {
            if self.full() {
                return;
            }
            if i > 0 {
                self.push(", ");
            }
            self.arg(a, depth);
        }
    }

    fn arg(&mut self, a: &Arg, depth: usize) {
        if depth >= MAX_ARGS_SUMMARY_DEPTH {
            self.push("…");
            self.cut = true;
            return;
        }
        match a {
            Arg::Int { v } => self.push(&v.to_string()),
            Arg::Num { v } | Arg::Hex { v } | Arg::Sym { v } | Arg::Expr { v } => self.push(v),
            Arg::Str { v, truncated } => {
                self.push("\"");
                self.push(v);
                self.push("\"");
                if *truncated {
                    self.push("...");
                }
            }
            Arg::Bytes { hex, truncated } => {
                self.push("x\"");
                self.push(hex);
                self.push("\"");
                if *truncated {
                    self.push("...");
                }
            }
            Arg::Flags { v } => self.push(&v.join("|")),
            Arg::Fd { v, path } => {
                self.push(&v.to_string());
                self.push("<");
                self.push(path);
                self.push(">");
            }
            Arg::Array { v, truncated } => {
                self.push("[");
                self.list(v, depth.saturating_add(1));
                if *truncated {
                    self.push(if v.is_empty() { "..." } else { ", ..." });
                }
                self.push("]");
            }
            Arg::Struct { v, truncated } => {
                self.push("{");
                for (i, f) in v.iter().enumerate() {
                    if self.full() {
                        return;
                    }
                    if i > 0 {
                        self.push(", ");
                    }
                    if let Some(k) = &f.k {
                        self.push(k);
                        self.push("=");
                    }
                    self.arg(&f.v, depth.saturating_add(1));
                }
                if *truncated {
                    self.push(if v.is_empty() { "..." } else { ", ..." });
                }
                self.push("}");
            }
            Arg::Call { name, args } => {
                self.push(name);
                self.push("(");
                self.list(args, depth.saturating_add(1));
                self.push(")");
            }
            Arg::InOut { before, after } => {
                self.arg(before, depth.saturating_add(1));
                self.push(" => ");
                self.arg(after, depth.saturating_add(1));
            }
            Arg::Omitted { note } => match note {
                Some(n) => {
                    self.push("/* ");
                    self.push(n);
                    self.push(" */");
                }
                None => self.push("..."),
            },
            Arg::Redacted { reason, len } => {
                self.push("[REDACTED:");
                self.push(reason);
                if let Some(l) = len {
                    self.push(" len=");
                    self.push(&l.to_string());
                }
                self.push("]");
            }
        }
    }
}

/// Microseconds per day.
const MICROS_PER_DAY: i64 = 86_400_000_000;
/// 9999-12-31T23:59:59.999999Z in microseconds since the epoch.
const MAX_RFC3339_MICROS: i64 = 253_402_300_799_999_999;

/// Formats microseconds since the Unix epoch as RFC 3339 UTC with microsecond precision
/// (`2024-12-05T09:13:20.202000Z`). Returns `None` outside 1970-01-01 ..= 9999-12-31.
pub fn epoch_micros_to_rfc3339(micros: i64) -> Option<String> {
    if !(0..=MAX_RFC3339_MICROS).contains(&micros) {
        return None;
    }
    let days = micros.div_euclid(MICROS_PER_DAY);
    let rem = micros.rem_euclid(MICROS_PER_DAY);
    let (y, m, d) = civil_from_days(days);
    let secs = rem / 1_000_000;
    let frac = rem % 1_000_000;
    let (hh, mm, ss) = (secs / 3600, (secs / 60) % 60, secs % 60);
    Some(format!(
        "{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{frac:06}Z"
    ))
}

/// Days since 1970-01-01 → proleptic Gregorian (year, month, day). Valid for the range
/// accepted by [`epoch_micros_to_rfc3339`] (H. Hinnant's `civil_from_days`).
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use runfoil_core::{Field, Outcome};

    #[test]
    fn enum_names() {
        assert_eq!(name(&Outcome::Failed), "failed");
        assert_eq!(
            name(&runfoil_core::SourceKind::StraceImport),
            "strace_import"
        );
        assert_eq!(name(&"x"), "x");
        assert_eq!(name(&1u8), "unknown");
    }

    /// The private hardening this crate used before it switched to `runfoil_core::json`,
    /// kept here to prove the switch did not change a single output byte.
    fn previous_harden_json(s: &str) -> String {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(s.len());
        for c in s.chars() {
            if c != '\n' && runfoil_core::text::is_dangerous(c) {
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

    fn previous_json_compact<T: Serialize>(v: &T) -> String {
        previous_harden_json(&serde_json::to_string(v).unwrap_or_default())
    }

    fn previous_json_pretty<T: Serialize>(v: &T) -> String {
        let mut s = previous_harden_json(&serde_json::to_string_pretty(v).unwrap_or_default());
        s.push('\n');
        s
    }

    const HOSTILE: &str = "a\u{1b}[2J\u{9b}31m\u{202e}b\u{7f}\u{feff}\u{2028}\u{2029}\u{AD}\u{200B}\u{E0041}\u{110BD}\r\n\t\"\\z";

    #[test]
    fn json_helpers_are_byte_identical_to_the_previous_hardening() {
        let doc = serde_json::json!({
            "plain": "x",
            "hostile": HOSTILE,
            "list": [HOSTILE, "é", 1, null, true],
            "nested": {"k\u{202e}": [{"v": "\u{9b}"}]},
        });
        for v in [
            doc.clone(),
            serde_json::json!(HOSTILE),
            serde_json::json!([]),
            serde_json::json!({}),
        ] {
            assert_eq!(json_compact(&v), previous_json_compact(&v));
            assert_eq!(json_pretty(&v), previous_json_pretty(&v));
        }
        let pretty = json_pretty(&doc);
        assert!(pretty.ends_with("}\n") && !pretty.ends_with("\n\n"));
        assert!(!json_compact(&doc).contains('\n'));
    }

    #[test]
    fn hardened_json_keeps_values_and_hides_dangerous_chars() {
        for json in [json_compact(&HOSTILE), json_pretty(&vec![HOSTILE])] {
            for c in json.chars() {
                assert!(
                    c == '\n' || !runfoil_core::text::is_dangerous(c),
                    "{c:?} left raw"
                );
            }
            let back: serde_json::Value = serde_json::from_str(&json).unwrap();
            let s = back.as_str().or_else(|| back[0].as_str()).unwrap();
            assert_eq!(s, HOSTILE);
        }
        // Characters outside the Basic Multilingual Plane become a surrogate pair.
        assert!(json_compact(&"x\u{E0041}").contains("\\udb40\\udc41"));
        // Pretty output keeps structural newlines only.
        assert!(json_pretty(&vec![HOSTILE]).contains("[\n  "));
    }

    #[test]
    fn plain_idents() {
        assert!(is_plain_ident("cap-0123456789abcdef:e12"));
        assert!(is_plain_ident("RF-D002@e11"));
        assert!(!is_plain_ident("-e1"));
        assert!(!is_plain_ident("a_b"));
        assert!(!is_plain_ident("a b"));
        assert!(!is_plain_ident("[x](y)"));
        assert!(!is_plain_ident(""));
        assert!(!is_plain_ident(&"a".repeat(129)));
        assert!(is_plain_ident(&"a".repeat(128)));
    }

    #[test]
    fn bounded_lists() {
        let items: Vec<String> = (0..MAX_LIST_ITEMS + 1).map(|i| i.to_string()).collect();
        let (v, cut) = bounded_list(&items);
        assert_eq!(v.len(), MAX_LIST_ITEMS);
        assert!(cut);
        let (v, cut) = bounded_list(&items[..MAX_LIST_ITEMS]);
        assert_eq!(v.len(), MAX_LIST_ITEMS);
        assert!(!cut);
        let long = "x".repeat(MAX_FIELD_CHARS + 1);
        let (v, cut) = bounded_list(std::slice::from_ref(&long));
        assert!(cut);
        assert_eq!(v[0].chars().count(), MAX_FIELD_CHARS + 1); // includes the ellipsis
        assert!(v[0].ends_with('…'));
        assert_eq!(bounded(&"y".repeat(MAX_FIELD_CHARS)).len(), MAX_FIELD_CHARS);
    }

    #[test]
    fn args_render_like_strace() {
        let args = vec![
            Arg::Sym {
                v: "AT_FDCWD".into(),
            },
            Arg::Str {
                v: "/etc/x".into(),
                truncated: false,
            },
            Arg::Flags {
                v: vec!["O_RDONLY".into(), "O_CLOEXEC".into()],
            },
            Arg::Fd {
                v: 3,
                path: "/etc/hosts".into(),
            },
            Arg::Struct {
                v: vec![Field {
                    k: Some("st_size".into()),
                    v: Arg::Int { v: 7 },
                }],
                truncated: true,
            },
            Arg::Redacted {
                reason: "payload".into(),
                len: Some(12),
            },
            Arg::Array {
                v: vec![],
                truncated: true,
            },
            Arg::InOut {
                before: Box::new(Arg::Int { v: 1 }),
                after: Box::new(Arg::Int { v: 2 }),
            },
            Arg::Omitted {
                note: Some("12 vars".into()),
            },
            Arg::Call {
                name: "htons".into(),
                args: vec![Arg::Int { v: 80 }],
            },
            Arg::Bytes {
                hex: "ff00".into(),
                truncated: true,
            },
        ];
        let (s, cut) = args_summary(&args, 1000);
        assert!(!cut);
        assert_eq!(
            s,
            "AT_FDCWD, \"/etc/x\", O_RDONLY|O_CLOEXEC, 3</etc/hosts>, {st_size=7, ...}, \
             [REDACTED:payload len=12], [...], 1 => 2, /* 12 vars */, htons(80), x\"ff00\"..."
        );
    }

    #[test]
    fn args_summary_bounds() {
        let long = vec![Arg::Str {
            v: "z".repeat(10_000),
            truncated: false,
        }];
        let (s, cut) = args_summary(&long, 100);
        assert!(cut);
        assert_eq!(s.chars().count(), 101);
        let (_, cut) = args_summary(&long, 10_002);
        assert!(!cut);
        let (_, cut) = args_summary(&long, 10_001);
        assert!(cut);
        // Deep nesting is cut at the depth bound without recursion beyond it.
        let mut deep = Arg::Int { v: 0 };
        for _ in 0..(MAX_ARGS_SUMMARY_DEPTH * 4) {
            deep = Arg::Array {
                v: vec![deep],
                truncated: false,
            };
        }
        let (s, cut) = args_summary(std::slice::from_ref(&deep), 10_000);
        assert!(cut);
        assert!(s.contains('…'));
        // Many elements stop at the budget.
        let many: Vec<Arg> = (0..100_000).map(|v| Arg::Int { v }).collect();
        let (s, cut) = args_summary(&many, 50);
        assert!(cut);
        assert_eq!(s.chars().count(), 51);
    }

    #[test]
    fn rfc3339() {
        assert_eq!(
            epoch_micros_to_rfc3339(0).as_deref(),
            Some("1970-01-01T00:00:00.000000Z")
        );
        assert_eq!(
            epoch_micros_to_rfc3339(1_733_390_000_202_000).as_deref(),
            Some("2024-12-05T09:13:20.202000Z")
        );
        assert_eq!(
            epoch_micros_to_rfc3339(951_782_400_000_000).as_deref(),
            Some("2000-02-29T00:00:00.000000Z")
        );
        assert_eq!(
            epoch_micros_to_rfc3339(MAX_RFC3339_MICROS).as_deref(),
            Some("9999-12-31T23:59:59.999999Z")
        );
        assert_eq!(epoch_micros_to_rfc3339(MAX_RFC3339_MICROS + 1), None);
        assert_eq!(epoch_micros_to_rfc3339(-1), None);
        assert_eq!(epoch_micros_to_rfc3339(i64::MAX), None);
    }
}
