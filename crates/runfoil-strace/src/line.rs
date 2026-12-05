//! Line-level strace grammar: task prefix, timestamp, record classification, return value,
//! errno, annotations and duration. Argument text is handed to [`crate::args`].

use runfoil_core::model::{ReturnValue, Timestamp, TimestampKind};
use runfoil_core::text::truncate_bytes;

use crate::scan::{find_close, ident_end, is_space, skip_angle_once, skip_spaces, trim};

/// Maximum length of a syscall name.
pub(crate) const MAX_NAME_BYTES: usize = 64;
/// Maximum length of a signal name.
const MAX_SIGNAL_BYTES: usize = 32;
/// Maximum length of a timestamp token.
const MAX_TIMESTAMP_BYTES: usize = 32;
/// Maximum length of a stored return token.
const MAX_RET_RAW_BYTES: usize = 64;
/// Maximum length of a stored errno name.
const MAX_ERRNO_BYTES: usize = 64;
/// Maximum length of a stored errno description.
const MAX_ERRNO_TEXT_BYTES: usize = 256;
/// Maximum length of a stored return annotation.
const MAX_ANNOTATION_BYTES: usize = 1024;

/// Epoch timestamps are at least this many seconds; smaller values are relative (`-r`).
const EPOCH_THRESHOLD_SECS: u64 = 100_000_000;

const UNFINISHED: &[u8] = b"<unfinished ...>";
const SUPERSEDED: &[u8] = b"+++ superseded by execve in pid ";
const DETACHED: &[u8] = b"<detached ...>";

/// `s[a..b]`, or an empty slice when out of range.
fn range(s: &[u8], a: usize, b: usize) -> &[u8] {
    s.get(a..b).unwrap_or_default()
}

/// `s[..b]`, or the whole slice when out of range.
fn head_to(s: &[u8], b: usize) -> &[u8] {
    s.get(..b).unwrap_or(s)
}

/// `s[a..]`, or an empty slice when out of range.
fn tail_from(s: &[u8], a: usize) -> &[u8] {
    s.get(a..).unwrap_or_default()
}

/// A classified input line.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ParsedLine<'a> {
    /// Task ID from the prefix, `0` without a prefix.
    pub task: u32,
    /// Timestamp, if one was recorded.
    pub timestamp: Option<Timestamp>,
    /// Record body.
    pub body: Body<'a>,
}

/// Record body of a line.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Body<'a> {
    /// Empty or whitespace only.
    Blank,
    /// A recognized tracer message (no event).
    Tracer,
    /// `+++ superseded by execve in pid OLD +++`: a non-leader thread `OLD` of this line's
    /// task (the thread-group leader) called `execve`, and the kernel gave it the leader's
    /// ID. A tracer message (no event).
    Superseded { old: u32 },
    /// Not recognized.
    Malformed,
    /// `name(args) = ret ...`; `tail` is `None` when the closing parenthesis is missing.
    Syscall {
        name: &'a str,
        args: &'a [u8],
        tail: Option<&'a [u8]>,
    },
    /// `name(args <unfinished ...>`.
    Unfinished { name: &'a str, args: &'a [u8] },
    /// `<... name resumed>args) = ret ...`; `tail` is `None` without a closing parenthesis.
    Resumed {
        name: &'a str,
        args: &'a [u8],
        tail: Option<&'a [u8]>,
    },
    /// `--- SIGX {...} ---` or `--- stopped by SIGX ---`.
    Signal {
        name: &'a str,
        info: Option<&'a [u8]>,
        stopped: bool,
    },
    /// `+++ exited with N +++`.
    Exited { code: i32 },
    /// `+++ killed by SIGX [(core dumped)] +++`.
    Killed { signal: &'a str, core_dumped: bool },
}

/// Parses one line (without its terminator).
pub(crate) fn parse_line(line: &[u8]) -> ParsedLine<'_> {
    let malformed = ParsedLine {
        task: 0,
        timestamp: None,
        body: Body::Malformed,
    };
    let s = trim(line);
    if s.is_empty() {
        return ParsedLine {
            task: 0,
            timestamp: None,
            body: Body::Blank,
        };
    }
    if is_tracer_text(s) {
        return ParsedLine {
            task: 0,
            timestamp: None,
            body: Body::Tracer,
        };
    }
    let Some((task, rest)) = parse_prefix(s) else {
        return malformed;
    };
    let rest = tail_from(s, rest);
    let (timestamp, body_start) = match rest.first() {
        Some(b) if b.is_ascii_digit() => {
            let end = rest.iter().position(|b| is_space(*b)).unwrap_or(rest.len());
            let Some(ts) = parse_timestamp(head_to(rest, end)) else {
                return malformed;
            };
            (Some(ts), skip_spaces(rest, end))
        }
        _ => (None, 0),
    };
    let body = tail_from(rest, body_start);
    ParsedLine {
        task,
        timestamp,
        body: classify(body),
    }
}

/// Returns `(task, index after the prefix and following spaces)`, or `None` when a prefix
/// is present but invalid.
fn parse_prefix(s: &[u8]) -> Option<(u32, usize)> {
    if let Some(r) = s.strip_prefix(b"[pid") {
        let i = skip_spaces(r, 0);
        let mut j = i;
        while r.get(j).is_some_and(u8::is_ascii_digit) {
            j += 1;
        }
        if j == i {
            return None;
        }
        let task = parse_u32(range(r, i, j))?;
        let k = skip_spaces(r, j);
        if r.get(k) != Some(&b']') {
            return None;
        }
        let after = 4 + k + 1;
        return Some((task, skip_spaces(s, after)));
    }
    let mut j = 0;
    while s.get(j).is_some_and(u8::is_ascii_digit) {
        j += 1;
    }
    if j > 0 && s.get(j).is_some_and(|b| is_space(*b)) {
        let task = parse_u32(head_to(s, j))?;
        return Some((task, skip_spaces(s, j)));
    }
    Some((0, 0))
}

fn parse_u32(d: &[u8]) -> Option<u32> {
    std::str::from_utf8(d).ok()?.parse().ok()
}

fn is_tracer_text(s: &[u8]) -> bool {
    s.starts_with(b"strace:")
        || s.starts_with(b"[ Process PID=")
        || (s.starts_with(b"Process ") && s.get(8).is_some_and(u8::is_ascii_digit))
}

fn classify(b: &[u8]) -> Body<'_> {
    if b.is_empty() {
        return Body::Malformed;
    }
    if let Some(r) = b.strip_prefix(SUPERSEDED) {
        return match r.strip_suffix(b" +++").and_then(|d| parse_u32(trim(d))) {
            Some(old) => Body::Superseded { old },
            None => Body::Tracer,
        };
    }
    if is_tracer_text(b) || b.starts_with(b"+++ superseded by execve") {
        return Body::Tracer;
    }
    if let Some(r) = b.strip_prefix(b"+++ ") {
        return classify_exit(r);
    }
    if let Some(r) = b.strip_prefix(b"--- ") {
        return classify_signal(r);
    }
    if let Some(r) = b.strip_prefix(b"<... ") {
        return classify_resumed(r);
    }
    let end = ident_end(b, 0);
    if end == 0 || end > MAX_NAME_BYTES || b.get(end) != Some(&b'(') {
        return Body::Malformed;
    }
    let Some(name) = ascii_str(head_to(b, end)) else {
        return Body::Malformed;
    };
    let after = tail_from(b, end + 1);
    let t = trim(after);
    for marker in [UNFINISHED, DETACHED] {
        if let Some(args) = t.strip_suffix(marker) {
            return Body::Unfinished { name, args };
        }
    }
    match find_close(after, 0, b')') {
        Some(c) => Body::Syscall {
            name,
            args: head_to(after, c),
            tail: Some(tail_from(after, c + 1)),
        },
        None => Body::Syscall {
            name,
            args: after,
            tail: None,
        },
    }
}

fn ascii_str(b: &[u8]) -> Option<&str> {
    std::str::from_utf8(b).ok()
}

fn classify_exit(r: &[u8]) -> Body<'_> {
    let Some(inner) = r.strip_suffix(b" +++") else {
        return Body::Malformed;
    };
    if let Some(code) = inner.strip_prefix(b"exited with ") {
        let code = trim(code);
        return match std::str::from_utf8(code).ok().and_then(|c| c.parse().ok()) {
            Some(code) => Body::Exited { code },
            None => Body::Malformed,
        };
    }
    if let Some(sig) = inner.strip_prefix(b"killed by ") {
        let (sig, core_dumped) = match sig.strip_suffix(b" (core dumped)") {
            Some(s) => (s, true),
            None => (sig, false),
        };
        let sig = trim(sig);
        let end = ident_end(sig, 0);
        if end == 0 || end != sig.len() || end > MAX_SIGNAL_BYTES {
            return Body::Malformed;
        }
        return match ascii_str(sig) {
            Some(signal) => Body::Killed {
                signal,
                core_dumped,
            },
            None => Body::Malformed,
        };
    }
    Body::Malformed
}

fn classify_signal(r: &[u8]) -> Body<'_> {
    let Some(inner) = r.strip_suffix(b" ---") else {
        return Body::Malformed;
    };
    let inner = trim(inner);
    let (inner, stopped) = match inner.strip_prefix(b"stopped by ") {
        Some(s) => (trim(s), true),
        None => (inner, false),
    };
    let end = ident_end(inner, 0);
    if end == 0 || end > MAX_SIGNAL_BYTES {
        return Body::Malformed;
    }
    let Some(name) = ascii_str(head_to(inner, end)) else {
        return Body::Malformed;
    };
    let rest = trim(tail_from(inner, end));
    if !rest.is_empty() && !is_space(inner.get(end).copied().unwrap_or(b' ')) {
        return Body::Malformed;
    }
    Body::Signal {
        name,
        info: (!rest.is_empty()).then_some(rest),
        stopped,
    }
}

fn classify_resumed(r: &[u8]) -> Body<'_> {
    let end = ident_end(r, 0);
    if end == 0 || end > MAX_NAME_BYTES {
        return Body::Malformed;
    }
    let Some(rest) = tail_from(r, end).strip_prefix(b" resumed>") else {
        return Body::Malformed;
    };
    let Some(name) = ascii_str(head_to(r, end)) else {
        return Body::Malformed;
    };
    match find_close(rest, 0, b')') {
        Some(c) => {
            let mut args = head_to(rest, c);
            if trim(args) == UNFINISHED {
                args = &[];
            }
            Body::Resumed {
                name,
                args,
                tail: Some(tail_from(rest, c + 1)),
            }
        }
        None => Body::Resumed {
            name,
            args: rest,
            tail: None,
        },
    }
}

/// Parses a timestamp token.
pub(crate) fn parse_timestamp(tok: &[u8]) -> Option<Timestamp> {
    if tok.is_empty()
        || tok.len() > MAX_TIMESTAMP_BYTES
        || !tok
            .iter()
            .all(|b| b.is_ascii_digit() || *b == b':' || *b == b'.')
    {
        return None;
    }
    let raw = std::str::from_utf8(tok).ok()?.to_string();
    if tok.contains(&b':') {
        let (clock, frac) = match raw.split_once('.') {
            Some((c, f)) => (c, Some(f)),
            None => (raw.as_str(), None),
        };
        let mut parts = clock.split(':');
        let h = parts.next()?;
        let m = parts.next()?;
        let s = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        let ok_len = |p: &str, lo: usize, hi: usize| p.len() >= lo && p.len() <= hi;
        if !ok_len(h, 1, 2) || !ok_len(m, 2, 2) || !ok_len(s, 2, 2) {
            return None;
        }
        let (h, m, s): (i64, i64, i64) = (h.parse().ok()?, m.parse().ok()?, s.parse().ok()?);
        if h > 23 || m > 59 || s > 60 {
            return None;
        }
        let frac_us = match frac {
            Some(f) => frac_to_micros(f)?,
            None => 0,
        };
        let micros = ((h * 60 + m) * 60 + s) * 1_000_000 + i64::from(frac_us);
        let kind = if frac.is_some() {
            TimestampKind::TimeOfDayFraction
        } else {
            TimestampKind::TimeOfDay
        };
        return Some(Timestamp {
            raw,
            kind,
            micros: Some(micros),
        });
    }
    let (int, frac) = raw.split_once('.')?;
    if int.is_empty() || frac.contains('.') {
        return None;
    }
    let frac_us = frac_to_micros(frac)?;
    let secs: Option<u64> = int.parse().ok();
    let kind = match secs {
        Some(v) if v < EPOCH_THRESHOLD_SECS => TimestampKind::Relative,
        _ => TimestampKind::Epoch,
    };
    let micros = secs
        .and_then(|v| i64::try_from(v).ok())
        .and_then(|v| v.checked_mul(1_000_000))
        .and_then(|v| v.checked_add(i64::from(frac_us)));
    Some(Timestamp { raw, kind, micros })
}

/// Converts 1–9 fraction digits to microseconds (extra precision is truncated).
fn frac_to_micros(f: &str) -> Option<u32> {
    if f.is_empty() || f.len() > 9 || !f.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut v: u32 = 0;
    for i in 0..6 {
        let d = f.as_bytes().get(i).map_or(0, |b| u32::from(b - b'0'));
        v = v * 10 + d;
    }
    Some(v)
}

/// Parses a duration token such as `0.000123` (inside `<...>`) into microseconds.
pub(crate) fn parse_duration(d: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(d).ok()?;
    let (int, frac) = s.split_once('.')?;
    if int.is_empty() || !int.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secs: u64 = int.parse().ok()?;
    let frac = u64::from(frac_to_micros(frac)?);
    secs.checked_mul(1_000_000)?.checked_add(frac)
}

/// Parsed text after the closing parenthesis.
#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct Tail {
    /// Return value, when an `=` was present.
    pub ret: Option<ReturnValue>,
    /// Duration from `<s.ffffff>`.
    pub duration_us: Option<u64>,
    /// The return section was present but not in a recognized form.
    pub malformed: bool,
    /// No return section at all.
    pub missing: bool,
}

/// Parses ` = RET [ERRNO] [(TEXT)] [ANNOTATION] [<DUR>]`.
pub(crate) fn parse_tail(tail: &[u8], max_path_bytes: usize) -> Tail {
    let mut out = Tail::default();
    let mut t = trim(tail);
    if t.last() == Some(&b'>')
        && let Some(lt) = t.iter().rposition(|b| *b == b'<')
        && let Some(d) = t.get(lt + 1..t.len() - 1).and_then(parse_duration)
    {
        out.duration_us = Some(d);
        t = trim(head_to(t, lt));
    }
    if t.is_empty() {
        out.missing = true;
        return out;
    }
    let Some(rest) = t.strip_prefix(b"=") else {
        out.malformed = true;
        return out;
    };
    let t = trim(rest);
    if t.is_empty() {
        out.missing = true;
        return out;
    }
    let (tok_end, value, fd_path, recognized) = ret_token(t, max_path_bytes);
    let raw_tok = t.get(..tok_end).unwrap_or_default();
    let raw_num_end = raw_tok
        .iter()
        .position(|b| *b == b'<')
        .unwrap_or(raw_tok.len());
    let raw = String::from_utf8_lossy(head_to(raw_tok, raw_num_end)).into_owned();
    let raw = truncate_bytes(&raw, MAX_RET_RAW_BYTES).to_string();
    let mut rest = trim(t.get(tok_end..).unwrap_or_default());
    let can_fail = raw == "?" || value.is_some_and(|v| v < 0);
    let mut errno = None;
    let mut errno_text = None;
    if can_fail && rest.first() == Some(&b'E') {
        let e = ident_end(rest, 0);
        let name = head_to(rest, e);
        if e <= MAX_ERRNO_BYTES
            && name
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
            && rest.get(e).is_none_or(|b| is_space(*b))
        {
            errno = Some(String::from_utf8_lossy(name).into_owned());
            rest = trim(tail_from(rest, e));
            if rest.first() == Some(&b'(')
                && let Some(c) = find_close(rest, 1, b')')
            {
                let text = String::from_utf8_lossy(range(rest, 1, c)).into_owned();
                errno_text = Some(truncate_bytes(&text, MAX_ERRNO_TEXT_BYTES).to_string());
                rest = trim(tail_from(rest, c + 1));
            }
        }
    }
    let annotation = (!rest.is_empty()).then(|| {
        let a = String::from_utf8_lossy(rest).into_owned();
        truncate_bytes(&a, MAX_ANNOTATION_BYTES).to_string()
    });
    out.malformed = !recognized;
    out.ret = Some(ReturnValue {
        raw,
        value,
        errno,
        errno_text,
        fd_path,
        annotation,
    });
    out
}

/// Recognizes the return token at the start of `t`.
/// Returns `(token end, numeric value, -y path, recognized)`.
fn ret_token(t: &[u8], max_path_bytes: usize) -> (usize, Option<i64>, Option<String>, bool) {
    let delim_ok = |i: usize| t.get(i).is_none_or(|b| is_space(*b));
    if t.first() == Some(&b'?') {
        return (1, None, None, delim_ok(1));
    }
    if t.starts_with(b"0x") || t.starts_with(b"0X") {
        let mut j = 2;
        while t.get(j).is_some_and(u8::is_ascii_hexdigit) {
            j += 1;
        }
        let value = std::str::from_utf8(range(t, 2, j))
            .ok()
            .and_then(|h| u64::from_str_radix(h, 16).ok())
            .and_then(|v| i64::try_from(v).ok());
        let ok = j > 2 && delim_ok(j);
        return if ok {
            (j, value, None, true)
        } else {
            (token_end(t), None, None, false)
        };
    }
    let mut j = usize::from(t.first() == Some(&b'-'));
    let digits_start = j;
    while t.get(j).is_some_and(u8::is_ascii_digit) {
        j += 1;
    }
    if j == digits_start {
        return (token_end(t), None, None, false);
    }
    let value = std::str::from_utf8(head_to(t, j))
        .ok()
        .and_then(|d| d.parse::<i64>().ok());
    if t.get(j) == Some(&b'<')
        && digits_start == 0
        && let Some(end) = skip_angle_once(t, j)
        && delim_ok(end)
    {
        let inner = range(t, j + 1, end.saturating_sub(1));
        let path = String::from_utf8_lossy(inner).into_owned();
        let path = truncate_bytes(&path, max_path_bytes).to_string();
        return (end, value, Some(path), true);
    }
    if delim_ok(j) {
        (j, value, None, true)
    } else {
        (token_end(t), None, None, false)
    }
}

fn token_end(t: &[u8]) -> usize {
    t.iter().position(|b| is_space(*b)).unwrap_or(t.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_and_timestamps() {
        let p = parse_line(b"4242  1733300000.100000 brk(NULL) = 0x55 <0.000008>");
        assert_eq!(p.task, 4242);
        let ts = p.timestamp.unwrap();
        assert_eq!(ts.kind, TimestampKind::Epoch);
        assert_eq!(ts.micros, Some(1_733_300_000_100_000));
        let p = parse_line(b"[pid  77] 10:00:01.5 close(3) = 0");
        assert_eq!(p.task, 77);
        let ts = p.timestamp.unwrap();
        assert_eq!(ts.kind, TimestampKind::TimeOfDayFraction);
        assert_eq!(ts.micros, Some(36_001_500_000));
        let p = parse_line(b"10:00:01 close(3) = 0");
        assert_eq!(p.task, 0);
        assert_eq!(p.timestamp.unwrap().kind, TimestampKind::TimeOfDay);
        let p = parse_line(b"     0.000123 close(3) = 0");
        assert_eq!(p.timestamp.unwrap().kind, TimestampKind::Relative);
        assert_eq!(parse_line(b"close(3) = 0").timestamp, None);
        assert_eq!(parse_line(b"[pid x] close(3) = 0").body, Body::Malformed);
        assert_eq!(
            parse_line(b"99999999999 close(3) = 0").body,
            Body::Malformed
        );
        assert_eq!(parse_line(b"10:99:00 close(3) = 0").body, Body::Malformed);
        assert_eq!(parse_line(b"1234").body, Body::Malformed);
    }

    #[test]
    fn bodies() {
        assert!(matches!(
            parse_line(b"1 wait4(2,  <unfinished ...>").body,
            Body::Unfinished { name: "wait4", .. }
        ));
        assert!(matches!(
            parse_line(b"1 <... wait4 resumed>[0], 0, NULL) = 2").body,
            Body::Resumed {
                name: "wait4",
                tail: Some(_),
                ..
            }
        ));
        assert_eq!(
            parse_line(b"1 +++ exited with 3 +++").body,
            Body::Exited { code: 3 }
        );
        assert_eq!(
            parse_line(b"1 +++ killed by SIGSEGV (core dumped) +++").body,
            Body::Killed {
                signal: "SIGSEGV",
                core_dumped: true
            }
        );
        assert!(matches!(
            parse_line(b"1 --- SIGCHLD {si_signo=SIGCHLD} ---").body,
            Body::Signal {
                name: "SIGCHLD",
                info: Some(_),
                stopped: false
            }
        ));
        assert!(matches!(
            parse_line(b"1 --- stopped by SIGSTOP ---").body,
            Body::Signal {
                name: "SIGSTOP",
                info: None,
                stopped: true
            }
        ));
        for t in [
            "strace: Process 5 attached",
            "Process 5 detached",
            "[ Process PID=5 runs in 32 bit mode. ]",
            "5 +++ superseded by execve in pid x +++",
            "5 +++ superseded by execve in pid 99999999999 +++",
        ] {
            assert_eq!(parse_line(t.as_bytes()).body, Body::Tracer, "{t}");
        }
        let s = parse_line(b"[pid 5] +++ superseded by execve in pid 6 +++");
        assert_eq!((s.task, s.body), (5, Body::Superseded { old: 6 }));
        assert_eq!(parse_line(b"   \t ").body, Body::Blank);
        assert_eq!(parse_line(b"hello world").body, Body::Malformed);
        assert_eq!(parse_line(b"+++ exited with x +++").body, Body::Malformed);
    }

    #[test]
    fn tails() {
        let t = parse_tail(b" = -1 ENOENT (No such file or directory) <0.000008>", 64);
        let r = t.ret.unwrap();
        assert_eq!(r.value, Some(-1));
        assert_eq!(r.errno.as_deref(), Some("ENOENT"));
        assert_eq!(r.errno_text.as_deref(), Some("No such file or directory"));
        assert_eq!(t.duration_us, Some(8));
        let t = parse_tail(b" = 3</etc/hosts> <0.000015>", 64);
        let r = t.ret.unwrap();
        assert_eq!((r.raw.as_str(), r.value), ("3", Some(3)));
        assert_eq!(r.fd_path.as_deref(), Some("/etc/hosts"));
        let t = parse_tail(b" = 5<TCP:[1.2.3.4:5->6.7.8.9:10]>", 64);
        assert_eq!(
            t.ret.unwrap().fd_path.as_deref(),
            Some("TCP:[1.2.3.4:5->6.7.8.9:10]")
        );
        // A returned descriptor's file name may contain an unmatched square bracket.
        let t = parse_tail(b" = 3</tmp/a]b>", 64);
        assert!(!t.malformed);
        assert_eq!(t.ret.unwrap().fd_path.as_deref(), Some("/tmp/a]b"));
        let t = parse_tail(
            b" = ? ERESTARTSYS (To be restarted if SA_RESTART is set)",
            64,
        );
        let r = t.ret.unwrap();
        assert_eq!(r.raw, "?");
        assert_eq!(r.errno.as_deref(), Some("ERESTARTSYS"));
        let t = parse_tail(b" = 0x8002 (flags O_RDWR|O_LARGEFILE)", 64);
        let r = t.ret.unwrap();
        assert_eq!(r.value, Some(0x8002));
        assert_eq!(r.annotation.as_deref(), Some("(flags O_RDWR|O_LARGEFILE)"));
        assert_eq!(
            parse_tail(b" = 0xffffffffffffffff", 64).ret.unwrap().value,
            None
        );
        assert!(parse_tail(b"", 64).missing);
        assert!(parse_tail(b" x", 64).malformed);
        assert!(parse_tail(b" = garbage", 64).malformed);
        assert!(!parse_tail(b" = ?", 64).malformed);
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration(b"0.000123"), Some(123));
        assert_eq!(parse_duration(b"1.5"), Some(1_500_000));
        assert_eq!(parse_duration(b"x"), None);
        assert_eq!(parse_duration(b"99999999999999999999.0"), None);
    }
}
