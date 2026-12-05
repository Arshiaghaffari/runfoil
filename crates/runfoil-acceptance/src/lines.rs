//! Line and byte-span resolution against raw fixture bytes, computed independently of the
//! CLI under test.

/// One line of a raw input: 1-based number and byte range, terminator excluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineSpan {
    /// 1-based line number.
    pub line: u64,
    /// Offset of the line's first byte.
    pub start: usize,
    /// One past the line's last byte, excluding `\n` or `\r\n`.
    pub end: usize,
}

/// Split `bytes` into lines the way the evidence model counts them: `\n` ends a line, a
/// `\r` before it is not part of the line, a final line without a newline counts, and an
/// empty input has no lines.
pub fn line_spans(bytes: &[u8]) -> Vec<LineSpan> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut line = 1;
    while start < bytes.len() {
        let (end, next) = match bytes[start..].iter().position(|&b| b == b'\n') {
            Some(off) => {
                let nl = start + off;
                let end = if nl > start && bytes[nl - 1] == b'\r' {
                    nl - 1
                } else {
                    nl
                };
                (end, nl + 1)
            }
            None => (bytes.len(), bytes.len()),
        };
        out.push(LineSpan { line, start, end });
        line += 1;
        start = next;
    }
    out
}

/// The bytes of 1-based line `n`, if it exists.
pub fn line_bytes(bytes: &[u8], spans: &[LineSpan], n: u64) -> Option<Vec<u8>> {
    let idx = usize::try_from(n.checked_sub(1)?).ok()?;
    let s = spans.get(idx)?;
    Some(bytes[s.start..s.end].to_vec())
}

/// Compare a recorded span (`line`, `byte_start`, `byte_end`) with the raw input.
pub fn check_span(
    spans: &[LineSpan],
    line: u64,
    byte_start: u64,
    byte_end: u64,
) -> Result<(), String> {
    let idx = usize::try_from(line.checked_sub(1).ok_or("line 0 is not a valid line")?)
        .map_err(|e| e.to_string())?;
    let s = spans.get(idx).ok_or_else(|| {
        format!(
            "line {line} is beyond the {} lines of the input",
            spans.len()
        )
    })?;
    if s.start as u64 != byte_start || s.end as u64 != byte_end {
        return Err(format!(
            "line {line} recorded as bytes {byte_start}-{byte_end}, raw input has {}-{}",
            s.start, s.end
        ));
    }
    Ok(())
}

/// The task ID prefix of an strace line (`1234  …` or `[pid 1234] …`).
pub fn task_of_line(line: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(line).ok()?;
    let rest = text.strip_prefix("[pid ").unwrap_or(text).trim_start();
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }
    let after = &rest[digits.len()..];
    if after.starts_with(' ') || after.starts_with(']') {
        digits.parse().ok()
    } else {
        None
    }
}

/// Task IDs in order of first appearance.
pub fn tasks_in_order(bytes: &[u8]) -> Vec<u64> {
    let spans = line_spans(bytes);
    let mut out: Vec<u64> = Vec::new();
    for s in &spans {
        if let Some(t) = task_of_line(&bytes[s.start..s.end])
            && !out.contains(&t)
        {
            out.push(t);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spans_follow_the_evidence_model() {
        let text = b"ab\ncd\r\n\nlast";
        let s = line_spans(text);
        assert_eq!(
            s,
            vec![
                LineSpan {
                    line: 1,
                    start: 0,
                    end: 2
                },
                LineSpan {
                    line: 2,
                    start: 3,
                    end: 5
                },
                LineSpan {
                    line: 3,
                    start: 7,
                    end: 7
                },
                LineSpan {
                    line: 4,
                    start: 8,
                    end: 12
                },
            ]
        );
        assert_eq!(line_bytes(text, &s, 2).unwrap(), b"cd");
        assert_eq!(line_bytes(text, &s, 4).unwrap(), b"last");
        assert!(line_bytes(text, &s, 0).is_none());
        assert!(line_bytes(text, &s, 5).is_none());
        assert!(line_spans(b"").is_empty());
        assert_eq!(line_spans(b"x\n").len(), 1);
    }

    #[test]
    fn span_check_is_exact() {
        let s = line_spans(b"first\nsecond\n");
        assert!(check_span(&s, 2, 6, 12).is_ok());
        assert!(check_span(&s, 2, 6, 13).is_err());
        assert!(check_span(&s, 1, 6, 12).is_err());
        assert!(check_span(&s, 3, 13, 13).is_err());
        assert!(check_span(&s, 0, 0, 5).is_err());
    }

    #[test]
    fn task_prefixes() {
        assert_eq!(
            task_of_line(b"4242  1733300000.1 brk(NULL) = 0"),
            Some(4242)
        );
        assert_eq!(task_of_line(b"[pid 77] read(3, ...) = 1"), Some(77));
        assert_eq!(task_of_line(b"1733300000.100000 brk(NULL) = 0"), None);
        assert_eq!(task_of_line(b"brk(NULL) = 0"), None);
        assert_eq!(
            tasks_in_order(b"10 a\n11 b\n10 c\n12 d\n"),
            vec![10, 11, 12]
        );
    }
}
