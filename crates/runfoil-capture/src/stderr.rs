//! Separation of tracer messages from the traced program's standard error.
//!
//! The tracer and the traced program share one standard-error pipe. A tracer message is
//! `strace: ` up to the end of its line, wherever it starts: at the beginning of a line, or
//! after a partial line of the program (a prompt or progress text without a newline), to
//! which the tracer's own line is then glued. Tracer messages are never forwarded; they are
//! counted, classified and kept in bounded, redacted, sanitized form. Every other byte is
//! forwarded unchanged to Runfoil's standard error as soon as it is known not to start a
//! tracer message, so prompts without a trailing newline still appear (only a trailing
//! `s`, `st`, … `strace:` waits for the next byte). A traced program can print text that
//! looks like a tracer message; that text is then withheld and kept like one, which only
//! affects failure classification, never the evidence.

use std::io::{self, Read, Write};
use std::process::ChildStderr;
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use runfoil_core::redact::{RedactionPolicy, Redactor};
use runfoil_core::text::{sanitize_terminal, truncate_bytes};

/// Prefix that marks a tracer message line.
pub(crate) const TRACER_PREFIX: &[u8] = b"strace: ";
/// Maximum tracer lines retained as diagnostics (all are counted).
pub const MAX_DIAGNOSTIC_LINES: usize = 32;
/// Maximum bytes per retained diagnostic line (after sanitizing).
pub const MAX_DIAGNOSTIC_LINE_BYTES: usize = 512;
/// Maximum bytes of one tracer line buffered for classification and redaction; the rest of
/// the line is discarded.
pub(crate) const MAX_TRACER_LINE_BYTES: usize = 4096;
/// Read chunk size of the stderr reader.
const READ_CHUNK_BYTES: usize = 8192;

/// Class of one tracer line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LineClass {
    /// The host denied ptrace.
    PtraceDenied,
    /// The tracer could not find or execute the program.
    LaunchFailed,
    /// Routine progress (`Process N attached/detached`): counted, not retained.
    Routine,
    /// Anything else.
    Other,
}

const LAUNCH_PREFIXES: &[&str] = &[
    "strace: Can't stat ",
    "strace: Cannot stat ",
    "strace: Cannot find executable",
    "strace: exec: ",
];
const PTRACE_MARKERS: &[&str] = &[
    "PTRACE_TRACEME",
    "PTRACE_SEIZE",
    "PTRACE_ATTACH",
    "PTRACE_INTERRUPT",
    "ptrace(",
    "strace: attach:",
];
const DENIAL_MARKERS: &[&str] = &["Operation not permitted", "Permission denied"];

/// Classifies one tracer line (including its `strace: ` prefix). Prefix-anchored launch
/// failures are checked first, so a program name that happens to contain a ptrace marker
/// cannot turn a launch failure into a ptrace denial.
pub(crate) fn classify(line: &str) -> LineClass {
    if LAUNCH_PREFIXES.iter().any(|p| line.starts_with(p)) {
        return LineClass::LaunchFailed;
    }
    if PTRACE_MARKERS.iter().any(|m| line.contains(m))
        && DENIAL_MARKERS.iter().any(|m| line.contains(m))
    {
        return LineClass::PtraceDenied;
    }
    if let Some(rest) = line.strip_prefix("strace: Process ") {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        let tail = rest.get(digits..).unwrap_or("");
        if digits > 0 && matches!(tail, " attached" | " detached" | " suspended" | " resumed") {
            return LineClass::Routine;
        }
    }
    LineClass::Other
}

/// Escapes every non-ASCII character as `\u{XX}`, so redaction only ever sees ASCII.
fn ascii_escape(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_ascii() {
            out.push(c);
        } else {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        }
    }
    out
}

/// Renders a tracer line for retention: lossy UTF-8, non-ASCII escaped, redacted, control
/// characters made visible, bounded.
pub(crate) fn render_line(raw: &[u8], redactor: &mut Redactor) -> String {
    let text = String::from_utf8_lossy(raw);
    let text = text.strip_suffix('\r').unwrap_or(&text);
    let ascii = ascii_escape(text);
    let redacted = redactor.redact_text(&ascii).unwrap_or(ascii);
    let clean = sanitize_terminal(&redacted);
    truncate_bytes(&clean, MAX_DIAGNOSTIC_LINE_BYTES).to_string()
}

/// Bounded tracer diagnostics collected from the stderr stream.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Diagnostics {
    /// Retained lines (non-routine), at most [`MAX_DIAGNOSTIC_LINES`].
    pub lines: Vec<String>,
    /// All tracer lines seen, including routine and dropped ones.
    pub total: u64,
    /// First ptrace-denial line, rendered.
    pub ptrace_denied: Option<String>,
    /// First launch-failure line, rendered.
    pub launch_failed: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineState {
    /// Fewer bytes than the prefix seen, all matching it (`buf` holds them), at the start
    /// of a line or after forwarded program bytes of the same line.
    Undecided,
    /// Program bytes: forward, watching for the tracer prefix, until newline.
    Child,
    /// A tracer message: buffer (bounded) until newline.
    Tracer,
}

/// Position of the first complete [`TRACER_PREFIX`] in `data`.
fn find_prefix(data: &[u8]) -> Option<usize> {
    data.windows(TRACER_PREFIX.len())
        .position(|w| w == TRACER_PREFIX)
}

/// Length of the longest proper prefix of [`TRACER_PREFIX`] that `data` ends with (`0` when
/// none). The prefix's first byte occurs in it only once, so at most one candidate fits.
fn trailing_partial_prefix(data: &[u8]) -> usize {
    let longest = TRACER_PREFIX.len().saturating_sub(1).min(data.len());
    (1..=longest)
        .rev()
        .find(|&n| data.get(data.len().saturating_sub(n)..) == TRACER_PREFIX.get(..n))
        .unwrap_or(0)
}

/// Incremental stderr splitter.
#[derive(Debug)]
pub(crate) struct Splitter {
    state: LineState,
    buf: Vec<u8>,
    redactor: Redactor,
    diag: Diagnostics,
}

impl Splitter {
    pub(crate) fn new(policy: RedactionPolicy) -> Self {
        Self {
            state: LineState::Undecided,
            buf: Vec::new(),
            redactor: Redactor::new(policy),
            diag: Diagnostics::default(),
        }
    }

    /// Diagnostics collected so far.
    pub(crate) fn diagnostics(&self) -> &Diagnostics {
        &self.diag
    }

    fn record(&mut self) {
        let raw = std::mem::take(&mut self.buf);
        self.diag.total = self.diag.total.saturating_add(1);
        let class = classify(&String::from_utf8_lossy(&raw));
        if class == LineClass::Routine {
            return;
        }
        let rendered = render_line(&raw, &mut self.redactor);
        match class {
            LineClass::PtraceDenied if self.diag.ptrace_denied.is_none() => {
                self.diag.ptrace_denied = Some(rendered.clone());
            }
            LineClass::LaunchFailed if self.diag.launch_failed.is_none() => {
                self.diag.launch_failed = Some(rendered.clone());
            }
            _ => {}
        }
        if self.diag.lines.len() < MAX_DIAGNOSTIC_LINES {
            self.diag.lines.push(rendered);
        }
    }

    /// Consumes a chunk of the stream, appending forwarded program bytes to `out`.
    ///
    /// The result does not depend on how the stream is cut into chunks.
    pub(crate) fn feed(&mut self, mut data: &[u8], out: &mut Vec<u8>) {
        while !data.is_empty() {
            match self.state {
                LineState::Undecided => {
                    let Some((&b, rest)) = data.split_first() else {
                        break;
                    };
                    if b == b'\n' {
                        // The held bytes end a program line.
                        data = rest;
                        out.append(&mut self.buf);
                        out.push(b'\n');
                        continue;
                    }
                    let n = self.buf.len();
                    if TRACER_PREFIX.get(n) == Some(&b) {
                        data = rest;
                        self.buf.push(b);
                        if self.buf.len() == TRACER_PREFIX.len() {
                            self.state = LineState::Tracer;
                        }
                    } else {
                        // The held bytes are program output. `b` is not consumed: it may
                        // itself start the prefix (no proper suffix of a held partial prefix
                        // can, because its first byte occurs in it only once).
                        out.append(&mut self.buf);
                        self.state = LineState::Child;
                    }
                }
                LineState::Child => {
                    let newline = data.iter().position(|&b| b == b'\n');
                    let line = data
                        .get(..newline.unwrap_or(data.len()))
                        .unwrap_or_default();
                    if let Some(p) = find_prefix(line) {
                        // A tracer message glued to a partial program line.
                        out.extend_from_slice(line.get(..p).unwrap_or_default());
                        self.buf.clear();
                        self.buf.extend_from_slice(TRACER_PREFIX);
                        data = data
                            .get(p.saturating_add(TRACER_PREFIX.len())..)
                            .unwrap_or_default();
                        self.state = LineState::Tracer;
                    } else if let Some(i) = newline {
                        let (line, rest) = data.split_at(i.saturating_add(1));
                        out.extend_from_slice(line);
                        data = rest;
                        self.state = LineState::Undecided;
                    } else {
                        // Hold a trailing partial prefix until the next byte decides it.
                        let held = trailing_partial_prefix(line);
                        let (forward, hold) = line.split_at(line.len().saturating_sub(held));
                        out.extend_from_slice(forward);
                        self.buf.clear();
                        self.buf.extend_from_slice(hold);
                        data = &[];
                        if held > 0 {
                            self.state = LineState::Undecided;
                        }
                    }
                }
                LineState::Tracer => {
                    let (segment, rest, ended) = match data.iter().position(|&b| b == b'\n') {
                        Some(i) => {
                            let (seg, rest) = data.split_at(i);
                            (seg, rest.get(1..).unwrap_or_default(), true)
                        }
                        None => (data, &[][..], false),
                    };
                    let room = MAX_TRACER_LINE_BYTES.saturating_sub(self.buf.len());
                    self.buf.extend_from_slice(
                        segment.get(..segment.len().min(room)).unwrap_or_default(),
                    );
                    data = rest;
                    if ended {
                        self.record();
                        self.state = LineState::Undecided;
                    }
                }
            }
        }
    }

    /// Ends the stream: a pending partial line is flushed or recorded.
    pub(crate) fn finish(&mut self, out: &mut Vec<u8>) {
        match self.state {
            LineState::Tracer => self.record(),
            LineState::Undecided | LineState::Child => out.append(&mut self.buf),
        }
        self.buf.clear();
        self.state = LineState::Undecided;
    }
}

fn lock(s: &Mutex<Splitter>) -> std::sync::MutexGuard<'_, Splitter> {
    s.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Snapshot of the diagnostics held by a shared splitter.
pub(crate) fn snapshot(shared: &Mutex<Splitter>) -> Diagnostics {
    lock(shared).diagnostics().clone()
}

/// Starts the reader thread. The returned receiver yields `()` once the stream reached
/// end-of-file (or failed) and the final partial line was processed.
pub(crate) fn spawn_reader(
    mut stderr: ChildStderr,
    shared: Arc<Mutex<Splitter>>,
    forward: bool,
) -> io::Result<Receiver<()>> {
    let (tx, rx) = mpsc::channel();
    thread::Builder::new()
        .name("runfoil-capture-stderr".to_string())
        .spawn(move || {
            let mut buf = vec![0u8; READ_CHUNK_BYTES];
            let mut out = Vec::with_capacity(READ_CHUNK_BYTES);
            loop {
                let n = match stderr.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                };
                lock(&shared).feed(buf.get(..n).unwrap_or_default(), &mut out);
                emit(&mut out, forward);
            }
            lock(&shared).finish(&mut out);
            emit(&mut out, forward);
            let _ = tx.send(());
        })?;
    Ok(rx)
}

/// Writes forwarded bytes to Runfoil's stderr (outside the splitter lock) and clears them.
fn emit(out: &mut Vec<u8>, forward: bool) {
    if forward && !out.is_empty() {
        let mut err = io::stderr().lock();
        let _ = err.write_all(out);
        let _ = err.flush();
    }
    out.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split(chunks: &[&[u8]]) -> (Vec<u8>, Diagnostics) {
        let mut s = Splitter::new(RedactionPolicy::default());
        let mut out = Vec::new();
        for c in chunks {
            s.feed(c, &mut out);
        }
        s.finish(&mut out);
        (out, s.diagnostics().clone())
    }

    #[test]
    fn separates_tracer_lines() {
        let (out, d) = split(&[b"hello\nstrace: exec: No such file or directory\nbye"]);
        assert_eq!(out, b"hello\nbye");
        assert_eq!(d.total, 1);
        assert_eq!(d.lines, ["strace: exec: No such file or directory"]);
        assert!(d.launch_failed.is_some());
        assert!(d.ptrace_denied.is_none());
    }

    #[test]
    fn byte_by_byte_feed_matches_whole_feed() {
        let input: &[u8] = b"str\nstrace:x\nstrace: a\n\nstrace\nstrace: b";
        let whole = split(&[input]);
        let pieces: Vec<&[u8]> = input.chunks(1).collect();
        assert_eq!(split(&pieces), whole);
        assert_eq!(whole.0, b"str\nstrace:x\n\nstrace\n");
        assert_eq!(whole.1.lines, ["strace: a", "strace: b"]);
    }

    #[test]
    fn partial_program_line_is_forwarded_before_newline() {
        let mut s = Splitter::new(RedactionPolicy::default());
        let mut out = Vec::new();
        s.feed(b"Password: ", &mut out);
        assert_eq!(out, b"Password: ");
        // Only a trailing partial tracer prefix waits for the next byte.
        out.clear();
        s.feed(b"3 files", &mut out);
        assert_eq!(out, b"3 file");
        s.feed(b".\n", &mut out);
        assert_eq!(out, b"3 files.\n");
    }

    /// hunt-cli F1: a tracer message that follows a partial program line (a prompt or
    /// progress text without a newline) is recognized, redacted, counted and not forwarded,
    /// however the stream is cut into reads.
    #[test]
    fn tracer_message_after_a_partial_program_line_is_not_forwarded() {
        let input: &[u8] =
            b"working... strace: some warning token=RUNFOIL_DUMMY_SECRET_F3_1\ndone\n";
        let whole = split(&[input]);
        assert_eq!(whole.0, b"working... done\n");
        assert_eq!(whole.1.total, 1);
        assert_eq!(whole.1.lines.len(), 1);
        assert!(whole.1.lines[0].starts_with("strace: some warning token="));
        assert!(!whole.1.lines[0].contains("RUNFOIL_DUMMY_SECRET_F3_1"));
        // The program's prompt arrives in its own read, the tracer line in the next one.
        let (prompt, rest) = input.split_at(11);
        assert_eq!(split(&[prompt, rest]), whole);
        let pieces: Vec<&[u8]> = input.chunks(1).collect();
        assert_eq!(split(&pieces), whole);
        let pieces: Vec<&[u8]> = input.chunks(3).collect();
        assert_eq!(split(&pieces), whole);
        // An overlapping near-miss before the real prefix.
        let (out, d) = split(&[b"ststrace: Process 9 attached\nx\n"]);
        assert_eq!(out, b"stx\n");
        assert_eq!(d.total, 1);
        assert!(d.lines.is_empty());
        // Near misses stay program output.
        let (out, d) = split(&[b"strace:x strac\nstrace\n"]);
        assert_eq!(out, b"strace:x strac\nstrace\n");
        assert_eq!(d.total, 0);
    }

    #[test]
    fn classification() {
        use LineClass::*;
        for (line, want) in [
            (
                "strace: test_ptrace_get_syscall_info: PTRACE_TRACEME: Operation not permitted",
                PtraceDenied,
            ),
            (
                "strace: attach: ptrace(PTRACE_SEIZE, 4242): Operation not permitted",
                PtraceDenied,
            ),
            (
                "strace: ptrace(PTRACE_TRACEME, ...): Permission denied",
                PtraceDenied,
            ),
            (
                "strace: Can't stat 'nope': No such file or directory",
                LaunchFailed,
            ),
            (
                "strace: Can't stat 'ptrace(PTRACE_SEIZE': Operation not permitted",
                LaunchFailed,
            ),
            ("strace: exec: Permission denied", LaunchFailed),
            ("strace: Process 1234 attached", Routine),
            ("strace: Process 1234 detached", Routine),
            ("strace: Process attached", Other),
            ("strace: Process 12x attached", Other),
            ("strace: PTRACE_SEIZE works", Other),
            ("strace: unrecognized option", Other),
            ("", Other),
        ] {
            assert_eq!(classify(line), want, "{line}");
        }
    }

    #[test]
    fn routine_lines_are_counted_not_retained() {
        let (_, d) = split(&[b"strace: Process 1 attached\nstrace: Process 2 detached\n"]);
        assert_eq!(d.total, 2);
        assert!(d.lines.is_empty());
    }

    #[test]
    fn retention_is_bounded() {
        let mut input = Vec::new();
        for i in 0..(MAX_DIAGNOSTIC_LINES + 5) {
            input.extend_from_slice(format!("strace: noise {i}\n").as_bytes());
        }
        input.extend_from_slice(b"strace: ");
        input.extend(std::iter::repeat_n(b'z', 100_000));
        input.push(b'\n');
        let (out, d) = split(&[&input]);
        assert!(out.is_empty());
        assert_eq!(d.lines.len(), MAX_DIAGNOSTIC_LINES);
        assert_eq!(d.total, (MAX_DIAGNOSTIC_LINES + 6) as u64);
        // Just below and at the retention bound.
        let mut input = Vec::new();
        for i in 0..(MAX_DIAGNOSTIC_LINES - 1) {
            input.extend_from_slice(format!("strace: n {i}\n").as_bytes());
        }
        let (_, d) = split(&[&input]);
        assert_eq!(d.lines.len(), MAX_DIAGNOSTIC_LINES - 1);
    }

    #[test]
    fn long_tracer_line_is_bounded() {
        let mut line = b"strace: ".to_vec();
        line.extend(std::iter::repeat_n(b'q', MAX_TRACER_LINE_BYTES * 3));
        line.push(b'\n');
        let (_, d) = split(&[&line]);
        assert_eq!(d.lines.len(), 1);
        assert_eq!(d.lines[0].len(), MAX_DIAGNOSTIC_LINE_BYTES);
    }

    #[test]
    fn decisive_line_survives_after_retention_is_full() {
        let mut input = Vec::new();
        for i in 0..(MAX_DIAGNOSTIC_LINES * 2) {
            input.extend_from_slice(format!("strace: noise {i}\n").as_bytes());
        }
        input.extend_from_slice(
            b"strace: attach: ptrace(PTRACE_SEIZE, 9): Operation not permitted\n",
        );
        let (_, d) = split(&[&input]);
        assert!(d.ptrace_denied.unwrap().contains("PTRACE_SEIZE"));
    }

    #[test]
    fn rendered_lines_are_redacted_and_sanitized() {
        let mut r = Redactor::new(RedactionPolicy::default());
        let line = render_line(
            b"strace: exec: password=RUNFOIL_DUMMY_SECRET_7f3a9c \x1b[31m caf\xc3\xa9 \xff\r",
            &mut r,
        );
        assert!(!line.contains("RUNFOIL_DUMMY_SECRET_7f3a9c"), "{line}");
        assert!(!line.contains('\x1b'));
        assert!(!line.ends_with('\r'));
        assert!(line.is_ascii(), "{line}");
        assert!(line.contains("caf\\u{e9}"), "{line}");
    }

    mod props {
        use super::*;
        use proptest::prelude::*;

        fn line_strategy() -> impl Strategy<Value = Vec<u8>> {
            prop_oneof![
                // Tracer lines, including decisive and routine ones.
                proptest::collection::vec(any::<u8>(), 0..64).prop_map(|mut tail| {
                    tail.retain(|b| *b != b'\n');
                    let mut l = TRACER_PREFIX.to_vec();
                    l.extend(tail);
                    l
                }),
                Just(b"strace: Process 77 attached".to_vec()),
                Just(b"strace: attach: ptrace(PTRACE_SEIZE, 1): Operation not permitted".to_vec()),
                // Program lines, including prefixes of the tracer prefix.
                proptest::collection::vec(any::<u8>(), 0..64).prop_map(|mut l| {
                    l.retain(|b| *b != b'\n');
                    l
                }),
                (0usize..TRACER_PREFIX.len()).prop_map(|n| TRACER_PREFIX[..n].to_vec()),
                // Partial program output with a tracer message glued to it.
                (
                    proptest::collection::vec(
                        prop_oneof![Just(b's'), Just(b't'), any::<u8>()],
                        0..16
                    ),
                    proptest::collection::vec(any::<u8>(), 0..32),
                )
                    .prop_map(|(mut head, mut tail)| {
                        head.retain(|b| *b != b'\n');
                        tail.retain(|b| *b != b'\n');
                        head.extend_from_slice(TRACER_PREFIX);
                        head.extend(tail);
                        head
                    }),
            ]
        }

        proptest! {
            #[test]
            fn splitter_invariants(
                lines in proptest::collection::vec(line_strategy(), 0..80),
                cuts in proptest::collection::vec(1usize..17, 0..64),
            ) {
                let mut input = Vec::new();
                let mut expected_out = Vec::new();
                let mut tracer_lines = 0u64;
                for l in &lines {
                    input.extend_from_slice(l);
                    input.push(b'\n');
                    match find_prefix(l) {
                        Some(p) => {
                            // Program bytes before the message are forwarded, the rest of
                            // the line is the tracer message.
                            tracer_lines += 1;
                            expected_out.extend_from_slice(&l[..p]);
                        }
                        None => {
                            expected_out.extend_from_slice(l);
                            expected_out.push(b'\n');
                        }
                    }
                }
                // Feed in arbitrary chunk sizes.
                let mut s = Splitter::new(RedactionPolicy::default());
                let mut out = Vec::new();
                let mut rest = input.as_slice();
                let mut i = 0usize;
                while !rest.is_empty() {
                    let n = cuts.get(i % cuts.len().max(1)).copied().unwrap_or(5).min(rest.len());
                    let (a, b) = rest.split_at(n);
                    s.feed(a, &mut out);
                    rest = b;
                    i += 1;
                }
                s.finish(&mut out);
                let d = s.diagnostics();
                prop_assert_eq!(out, expected_out);
                prop_assert_eq!(d.total, tracer_lines);
                prop_assert!(d.lines.len() <= MAX_DIAGNOSTIC_LINES);
                for l in &d.lines {
                    prop_assert!(l.len() <= MAX_DIAGNOSTIC_LINE_BYTES);
                    prop_assert!(l.is_ascii());
                    prop_assert!(!l.chars().any(char::is_control));
                }
            }

            #[test]
            fn classify_and_render_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..300)) {
                let text = String::from_utf8_lossy(&raw);
                let _ = classify(&text);
                let mut r = Redactor::new(RedactionPolicy::default());
                let line = render_line(&raw, &mut r);
                prop_assert!(line.len() <= MAX_DIAGNOSTIC_LINE_BYTES);
                prop_assert!(line.is_ascii());
            }
        }
    }
}
