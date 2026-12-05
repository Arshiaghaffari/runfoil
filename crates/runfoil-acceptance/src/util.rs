//! Small helpers: digests, private files, text sanitizing and qualified-reference parsing.

use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write as _};
use std::path::Path;

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(Sha256::digest(bytes).as_slice())
}

/// Lowercase hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Create `path` exclusively with mode 0600 (owner only) and write `bytes`.
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// Largest fixture, label or schema file the runner reads (64 MiB).
pub const INPUT_LIMIT: u64 = 64 * 1024 * 1024;
/// Largest CLI binary the runner hashes (1 GiB).
pub const BINARY_LIMIT: u64 = 1024 * 1024 * 1024;

/// `O_NONBLOCK` where its value is known without the `libc` crate (the runner links no
/// system-binding crate): Linux on the architectures that use the generic value, and the
/// BSD-derived systems. Elsewhere it is 0 and only the type checks in [`read_regular`]
/// guard against FIFOs and devices.
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "loongarch64"
    )
))]
const O_NONBLOCK: i32 = 0o4000;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const O_NONBLOCK: i32 = 0x4;
#[cfg(all(
    unix,
    not(any(
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "arm",
                target_arch = "aarch64",
                target_arch = "riscv32",
                target_arch = "riscv64",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "s390x",
                target_arch = "loongarch64"
            )
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))
))]
const O_NONBLOCK: i32 = 0;

/// Read an input file (a fixture, a schema, the CLI binary) that must be a regular file of
/// at most `limit` bytes. A FIFO, socket, device or directory is refused instead of read:
/// the type is checked before the file is opened, the file is opened non-blocking (so a
/// FIFO swapped in after the check cannot block the open), and the opened file is checked
/// again. The read stops one byte past `limit`.
pub fn read_regular(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    use std::io::Read as _;
    let not_regular = || io::Error::new(io::ErrorKind::InvalidInput, "not a regular file");
    let before = fs::metadata(path)?;
    if !before.is_file() {
        return Err(not_regular());
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(O_NONBLOCK);
    }
    let file = opts.open(path)?;
    let after = file.metadata()?;
    if !after.is_file() {
        return Err(not_regular());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (before.dev(), before.ino()) != (after.dev(), after.ino()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the file changed while it was opened",
            ));
        }
    }
    if after.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("larger than {limit} bytes"),
        ));
    }
    let mut buf = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("larger than {limit} bytes"),
        ));
    }
    Ok(buf)
}

/// Short description of a [`read_regular`] error: the message for the refusals it makes
/// itself, the error kind otherwise (no OS text, which can embed paths).
pub fn read_error(e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => e.to_string(),
        k => k.to_string(),
    }
}

/// Create a directory with mode 0700.
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    let mut b = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(path)
}

/// Permission bits of a file (`None` on non-Unix platforms).
pub fn mode_of(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::symlink_metadata(path)
            .ok()
            .map(|m| m.permissions().mode() & 0o7777)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Make text safe for a single report line: control and non-ASCII characters become
/// escapes, private path prefixes are replaced by placeholders, and the result is bounded.
pub fn sanitize(text: &str, replacements: &[(String, &str)], max_chars: usize) -> String {
    let mut s = text.to_string();
    for (from, to) in replacements {
        if !from.is_empty() {
            s = s.replace(from.as_str(), to);
        }
    }
    let mut out = String::new();
    for (count, c) in s.chars().enumerate() {
        if count >= max_chars {
            out.push_str("...");
            break;
        }
        match c {
            ' '..='~' => out.push(c),
            '\n' | '\t' | '\r' => out.push(' '),
            c => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
        }
    }
    out
}

/// Characters Runfoil treats as dangerous in output: controls (Unicode Cc), line and
/// paragraph separators (Zl, Zp) and the Unicode format characters (Cf). This mirrors the
/// product's definition independently (the runner links no Runfoil crate), so a check
/// built on it does not trust the code under test.
pub fn is_dangerous(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00AD}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}' | '\u{2029}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}' | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
        )
}

/// A dangerous character as Runfoil's text renderers show it: `\u{XX}`.
fn visible_escape(out: &mut String, c: char) {
    let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
}

/// `value` as the Markdown report writes untrusted text: dangerous characters as visible
/// escapes, every ASCII punctuation character preceded by a backslash.
pub fn markdown_escaped(value: &str) -> String {
    let mut out = String::with_capacity(value.len() * 2);
    for c in value.chars() {
        if is_dangerous(c) {
            visible_escape(&mut out, c);
        } else if c.is_ascii_punctuation() {
            out.push('\\');
            out.push(c);
        } else {
            out.push(c);
        }
    }
    out
}

/// `value` as the HTML report writes untrusted text: `& < > " '` as entities, dangerous
/// characters as visible escapes.
pub fn html_escaped(value: &str) -> String {
    let mut out = String::with_capacity(value.len() * 2);
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if is_dangerous(c) => visible_escape(&mut out, c),
            c => out.push(c),
        }
    }
    out
}

/// `value` as hardened JSON writes it inside a string literal (without the quotes): the
/// standard JSON escapes, and every other dangerous character as `\uXXXX` (a surrogate
/// pair outside the Basic Multilingual Plane).
pub fn json_escaped(value: &str) -> String {
    let mut out = String::with_capacity(value.len() * 2);
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if is_dangerous(c) => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
            c => out.push(c),
        }
    }
    out
}

/// Remove Markdown backslash escapes in front of ASCII punctuation.
pub fn md_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\'
            && let Some(&n) = chars.peek()
            && n.is_ascii_punctuation()
        {
            out.push(n);
            chars.next();
            continue;
        }
        out.push(c);
    }
    out
}

/// A qualified event reference found in text: `cap-<16 hex>:e<N>`, with the line number
/// that follows it as ` (line N)`, when present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QualifiedRef {
    /// `cap-…`
    pub capture_id: String,
    /// `eN`
    pub event_id: String,
    /// The `(line N)` annotation, if any.
    pub line: Option<u64>,
}

/// Split `cap-…:eN` into its parts; `None` unless both parts have strict syntax.
pub fn split_qref(r: &str) -> Option<(&str, &str)> {
    let (cap, ev) = r.split_once(':')?;
    if !is_capture_id(cap) || !is_event_id(ev) {
        return None;
    }
    Some((cap, ev))
}

/// `cap-` followed by 16 lowercase hex digits.
pub fn is_capture_id(s: &str) -> bool {
    s.len() == 20
        && s.starts_with("cap-")
        && s[4..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `e` followed by a positive decimal number without leading zeros.
pub fn is_event_id(s: &str) -> bool {
    let Some(d) = s.strip_prefix('e') else {
        return false;
    };
    !d.is_empty() && !d.starts_with('0') && d.bytes().all(|b| b.is_ascii_digit())
}

/// Every qualified event reference in `text`, in order.
pub fn find_qrefs(text: &str) -> Vec<QualifiedRef> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(pos) = text[from..].find("cap-") {
        let start = from + pos;
        from = start + 4;
        let cap_end = start + 20;
        let Some(cap) = text.get(start..cap_end) else {
            continue;
        };
        if !is_capture_id(cap) || text.as_bytes().get(cap_end) != Some(&b':') {
            continue;
        }
        let rest = &text[cap_end + 1..];
        if !rest.starts_with('e') {
            continue;
        }
        let digits = rest[1..].bytes().take_while(u8::is_ascii_digit).count();
        let event_id = &rest[..1 + digits];
        if !is_event_id(event_id) {
            continue;
        }
        let after = &rest[1 + digits..];
        let line = after.strip_prefix(" (line ").and_then(|t| {
            let n: String = t.chars().take_while(char::is_ascii_digit).collect();
            if t[n.len()..].starts_with(')') {
                n.parse().ok()
            } else {
                None
            }
        });
        out.push(QualifiedRef {
            capture_id: cap.to_string(),
            event_id: event_id.to_string(),
            line,
        });
        from = cap_end + 1 + digits;
    }
    out
}

/// Replace every whole decimal token equal to a key of `map` by its value. A token is a
/// maximal run of digits not adjacent to a letter, digit, `.` or `_`, so timestamps,
/// addresses and longer numbers are never touched.
pub fn replace_number_tokens(text: &str, map: &[(String, String)]) -> (String, usize) {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut replaced = 0;
    let boundary = |c: Option<&u8>| match c {
        None => true,
        Some(c) => !(c.is_ascii_alphanumeric() || *c == b'.' || *c == b'_'),
    };
    while i < b.len() {
        if b[i].is_ascii_digit() && (i == 0 || boundary(b.get(i - 1))) {
            let len = b[i..].iter().take_while(|c| c.is_ascii_digit()).count();
            let token = &text[i..i + len];
            if boundary(b.get(i + len))
                && let Some((_, to)) = map.iter().find(|(from, _)| from == token)
            {
                out.push_str(to);
                replaced += 1;
            } else {
                out.push_str(token);
            }
            i += len;
            continue;
        }
        let ch_len = text[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&text[i..i + ch_len]);
        i += ch_len;
    }
    (out, replaced)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_and_hex() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(hex(&[0, 0xab, 0x10]), "00ab10");
    }

    #[test]
    fn sanitize_replaces_paths_and_controls() {
        let reps = vec![("/private/work".to_string(), "<work>")];
        let s = sanitize("at /private/work/x\n\u{1b}[31mé", &reps, 100);
        assert_eq!(s, "at <work>/x \\u{1b}[31m\\u{e9}");
        assert_eq!(sanitize("abcdef", &[], 3), "abc...");
    }

    #[test]
    fn escaped_forms_match_the_renderers() {
        let v = "RUNFOIL_DUMMY_SECRET_FIX_1&<x>\"'\\\u{202e}\n";
        assert_eq!(
            markdown_escaped(v),
            "RUNFOIL\\_DUMMY\\_SECRET\\_FIX\\_1\\&\\<x\\>\\\"\\'\\\\\\u{202e}\\u{a}"
        );
        assert_eq!(md_unescape(&markdown_escaped("a_b.c")), "a_b.c");
        assert_eq!(
            html_escaped(v),
            "RUNFOIL_DUMMY_SECRET_FIX_1&amp;&lt;x&gt;&quot;&#39;\\\\u{202e}\\u{a}"
        );
        assert_eq!(
            json_escaped(v),
            "RUNFOIL_DUMMY_SECRET_FIX_1&<x>\\\"'\\\\\\u202e\\n"
        );
        assert_eq!(json_escaped("\u{E0041}\u{9b}"), "\\udb40\\udc41\\u009b");
        // The JSON form is what serde_json plus hardening would write.
        let plain = "a\"b\\c\u{1}";
        let serde = serde_json::to_string(plain).unwrap();
        assert_eq!(format!("\"{}\"", json_escaped(plain)), serde);
        assert!(is_dangerous('\u{7f}') && is_dangerous('\u{9b}') && is_dangerous('\u{E0041}'));
        assert!(!is_dangerous('a') && !is_dangerous('\u{e9}') && !is_dangerous('\u{2013}'));
    }

    #[test]
    fn markdown_unescape() {
        assert_eq!(
            md_unescape(r"\/etc\/a\.conf \(x\) a\b"),
            r"/etc/a.conf (x) a\b"
        );
    }

    #[test]
    fn qualified_refs_with_lines() {
        let text = "x cap-947d6f661c695f12:e11 (line 11), cap-947d6f661c695f12:e22 \
                    cap-947D6f661c695f12:e1 cap-947d6f661c695f12:e0 cap-12:e1 cap-947d6f661c695f12:p1";
        let refs = find_qrefs(text);
        assert_eq!(
            refs,
            vec![
                QualifiedRef {
                    capture_id: "cap-947d6f661c695f12".into(),
                    event_id: "e11".into(),
                    line: Some(11)
                },
                QualifiedRef {
                    capture_id: "cap-947d6f661c695f12".into(),
                    event_id: "e22".into(),
                    line: None
                },
            ]
        );
        assert_eq!(
            split_qref("cap-947d6f661c695f12:e3"),
            Some(("cap-947d6f661c695f12", "e3"))
        );
        assert_eq!(split_qref("cap-947d6f661c695f12:p3"), None);
    }

    #[test]
    fn number_tokens_are_replaced_whole() {
        let map = vec![
            ("4310".to_string(), "4242".to_string()),
            ("4311".to_string(), "4243".to_string()),
        ];
        let line = "4310  1733390000.204310 wait4(4311, x) = 4311 si_pid=4311 0x7f4310 a4310 43100";
        let (out, n) = replace_number_tokens(line, &map);
        assert_eq!(
            out,
            "4242  1733390000.204310 wait4(4243, x) = 4243 si_pid=4243 0x7f4310 a4310 43100"
        );
        assert_eq!(n, 4);
    }
}
