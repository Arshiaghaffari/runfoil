//! Safe rendering of untrusted text.
//!
//! Every string that originates from a trace, a file name or a manifest is untrusted. These
//! helpers make sure it cannot inject terminal control sequences, Markdown structure, HTML,
//! or Graphviz syntax. Control characters, C1 controls, bidirectional overrides and other
//! invisible formatting characters are rendered as visible `\u{XX}` escapes.

/// True for characters that must never reach an output verbatim.
/// True for characters that must never reach an output verbatim: controls (Cc), line and
/// paragraph separators and every Unicode format character (Cf). [`sanitize_terminal`]
/// escapes exactly this set; JSON hardening in the report and CLI crates uses it too.
pub fn is_dangerous(c: char) -> bool {
    // Controls (Cc), line/paragraph separators (Zl, Zp) and every format character (Cf)
    // in Unicode 16: invisible or directional characters that can disguise text.
    c.is_control()
        || matches!(c,
            '\u{00AD}'                    // soft hyphen
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'                  // Arabic letter mark (bidi)
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{180E}'                  // Mongolian vowel separator
            | '\u{200B}'..='\u{200F}'    // zero-width and directional marks
            | '\u{2028}' | '\u{2029}'    // line/paragraph separators
            | '\u{202A}'..='\u{202E}'    // bidi embeddings/overrides
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'    // bidi isolates and deprecated format chars
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'    // interlinear annotation controls
            | '\u{110BD}' | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'  // tag characters
        )
}

fn push_escaped(out: &mut String, c: char) {
    use std::fmt::Write;
    let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
}

/// Makes a single-line string safe for a terminal: every control or invisible formatting
/// character (including newline, tab and ESC) becomes a visible `\u{XX}` escape.
pub fn sanitize_terminal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if is_dangerous(c) {
            push_escaped(&mut out, c);
        } else {
            out.push(c);
        }
    }
    out
}

/// Escapes untrusted text for inline use in Markdown (CommonMark/GFM): control characters
/// are made visible and every punctuation character with Markdown meaning is
/// backslash-escaped, so the text cannot open links, images, code spans, emphasis, HTML,
/// tables or headings.
pub fn escape_markdown(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if is_dangerous(c) {
            push_escaped(&mut out, c);
        } else if c.is_ascii_punctuation() {
            out.push('\\');
            out.push(c);
        } else {
            out.push(c);
        }
    }
    out
}

/// Escapes untrusted text for HTML element content and quoted attribute values.
pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if is_dangerous(c) => push_escaped(&mut out, c),
            c => out.push(c),
        }
    }
    out
}

/// Escapes untrusted text for a Graphviz DOT double-quoted string (`"..."`).
pub fn escape_dot(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            // `<` and `>` are harmless in quoted strings but escaped defensively in case a
            // label is ever switched to HTML-like syntax.
            '<' => out.push_str("\\<"),
            '>' => out.push_str("\\>"),
            '{' => out.push_str("\\{"),
            '}' => out.push_str("\\}"),
            '|' => out.push_str("\\|"),
            c if is_dangerous(c) => {
                // Keep DOT valid: render as a literal backslash sequence.
                use std::fmt::Write;
                let _ = write!(out, "\\\\u{{{:x}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

/// Truncates to at most `max_chars` characters, appending `…` when shortened.
/// Returns the text and whether it was truncated.
pub fn truncate_chars(s: &str, max_chars: usize) -> (String, bool) {
    match s.char_indices().nth(max_chars) {
        None => (s.to_string(), false),
        Some((idx, _)) => {
            let mut t = s[..idx].to_string();
            t.push('…');
            (t, true)
        }
    }
}

/// Truncates a string to at most `max_bytes` bytes on a character boundary.
pub fn truncate_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_controls_are_visible() {
        assert_eq!(sanitize_terminal("a\x1b[31mb\n"), "a\\u{1b}[31mb\\u{a}");
        assert_eq!(sanitize_terminal("x\u{202E}y"), "x\\u{202e}y");
        assert_eq!(sanitize_terminal("plain/path ü"), "plain/path ü");
        assert_eq!(sanitize_terminal("\u{9b}31m"), "\\u{9b}31m");
    }

    #[test]
    fn format_characters_are_visible() {
        for c in [
            '\u{AD}',
            '\u{61C}',
            '\u{180E}',
            '\u{FFF9}',
            '\u{FFFB}',
            '\u{E0041}',
            '\u{206A}',
        ] {
            let out = sanitize_terminal(&format!("a{c}b"));
            assert_eq!(out, format!("a\\u{{{:x}}}b", u32::from(c)));
        }
    }

    #[test]
    fn markdown_cannot_inject_structure() {
        let s = escape_markdown("[click](http://x) `code` <b>|# ```");
        assert!(!s.contains("](") || s.contains("\\]\\("));
        assert!(s.contains("\\[click\\]\\(http\\:\\/\\/x\\)"));
        assert!(s.contains("\\`code\\`"));
        assert!(s.contains("\\<b\\>"));
        assert!(!escape_markdown("a\nb").contains('\n'));
    }

    #[test]
    fn html_escaping() {
        assert_eq!(
            escape_html("<script>\"x\"&'y'</script>"),
            "&lt;script&gt;&quot;x&quot;&amp;&#39;y&#39;&lt;/script&gt;"
        );
    }

    #[test]
    fn dot_escaping() {
        assert_eq!(escape_dot("a\"b\\c"), "a\\\"b\\\\c");
        assert!(!escape_dot("x\ny").contains('\n'));
    }

    #[test]
    fn truncation() {
        assert_eq!(truncate_chars("héllo", 3), ("hél…".to_string(), true));
        assert_eq!(truncate_chars("hi", 3), ("hi".to_string(), false));
        assert_eq!(truncate_bytes("héllo", 2), "h");
    }
}
