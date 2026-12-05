//! Persisted-limit consistency: every imported document keeps each argument within the
//! limits it records, so `runfoil verify` passes for it (no `inconsistent_metadata`, no
//! `schema_violation`), whatever the limits, the redaction policy and the input.
//!
//! Redaction can lengthen values (`[REDACTED]`, `[USER]`), and the format has hard argument
//! ceilings, so this checks the importer's own corpora (acceptance fixtures, fuzz seeds, lab
//! scenarios) and crafted growth shapes under default, tiny and over-ceiling limits, with
//! and without `--redact-home`. [`common::check_invariants`] runs the real verifier.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{assert_verifies, check_invariants};
use runfoil_core::limits::{MAX_ARG_ELEMENTS, MAX_ARG_STRING_BYTES, ParseLimits};
use runfoil_core::model::{Arg, EvidenceDocument};
use runfoil_core::redact::RedactionPolicy;
use runfoil_strace::{ImportOptions, import_bytes, import_reader};

/// Strace text files of the repository's corpora: acceptance fixtures, fuzz seeds and lab
/// scenarios (whichever exist).
fn corpus_files() -> Vec<(String, Vec<u8>)> {
    let root = format!("{}/../..", env!("CARGO_MANIFEST_DIR"));
    let mut dirs = vec![
        format!("{root}/fixtures/acceptance"),
        format!("{root}/fuzz/seeds/strace_import"),
    ];
    if let Ok(entries) = std::fs::read_dir(format!("{root}/research/lab/scenarios")) {
        for e in entries.flatten() {
            dirs.push(e.path().to_string_lossy().into_owned());
        }
    }
    let mut out = Vec::new();
    for d in dirs {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.extension().is_some_and(|x| x == "strace")
                && let Ok(bytes) = std::fs::read(&p)
            {
                out.push((p.to_string_lossy().into_owned(), bytes));
            }
        }
    }
    out.sort();
    out
}

/// The evidence review's contradiction repro (`contra.strace`): 70 flags, a 4096-byte
/// string that redaction grows to 4105 bytes, a 5000-byte flag token, and a 4100-byte
/// descriptor path that `--redact-home` grows past 4096 bytes.
fn contra() -> String {
    let flags: Vec<String> = (0..70).map(|i| format!("F{i}")).collect();
    let pad = "a".repeat(4096 - "/tmp/".len() - "?password=x".len());
    let fd = format!("/home/ab/{}", "b".repeat(4100 - "/home/ab/".len()));
    format!(
        "100 openat(AT_FDCWD, \"/x\", {}) = 3\n\
         100 openat(AT_FDCWD, \"/tmp/{pad}?password=x\", O_RDONLY) = 3\n\
         100 read(3<{fd}>, \"x\", 1) = 1\n\
         100 openat(AT_FDCWD, \"/y\", O_RDONLY|{}) = 4\n\
         100 exit_group(0) = ?\n\
         100 +++ exited with 0 +++\n",
        flags.join("|"),
        "Q".repeat(5000)
    )
}

/// Short records whose values redaction lengthens, or that sit on every argument bound.
fn growth_shapes() -> String {
    concat!(
        "200 openat(AT_FDCWD, \"/srv/x?password=x\", O_RDONLY|O_CLOEXEC) = 3</srv/x>\n",
        "200 openat(AT_FDCWD, \"/home/ab/c\", O_RDONLY) = 4</home/ab/c>\n",
        "200 read(5</home/ab/d>, \"payload\", 7) = 7\n",
        "200 openat(AT_FDCWD, \"/home/ab/\\377\", O_RDONLY) = -1 ENOENT (No such file or directory)\n",
        "200 frob(a password=x b, {token=1, k=\"secret=x\"}, [A|B|C|D|E|F]) = 0\n",
        "200 execve(\"/bin/x\", [\"x\", \"--password=x\", \"--token=\\377\", \"-pX\"], [\"A=1\", \"B=\\377\"]) = 0\n",
        "200 ioctl(3, TIOCGWINSZ, {ws_row=AKIAABCDEFGHIJKLMNOP, ws_col=O_X|AKIAABCDEFGHIJKLMNOQ}) = 0\n",
        "200 connect(6, {sa_family=AF_UNIX, sun_path=\"/home/ab/s\"}, 12) = 0\n",
        "200 sendto(6, \"auth=x\", 6, MSG_NOSIGNAL, NULL, 0) = 6\n",
        "200 openat(7</home/ab>, \"x\", O_RDONLY) = 8</home/ab/x>\n",
        "200 <... read resumed>\"token=x\", 64) = 7\n",
        "200 write(1, \"x\"..., 64 <unfinished ...>\n",
        "200 <... write resumed>) = 64\n",
        "200 frob(0x1234567890abcdef, 0777, 99999999999999999999999, SOME_LONG_SYMBOL_NAME) = 0\n",
        "200 --- SIGSEGV {si_signo=SIGSEGV, si_code=SEGV_MAPERR, si_addr=0x0} ---\n",
        "200 +++ killed by SIGSEGV (core dumped) +++\n",
    )
    .to_string()
}

fn opts(limits: ParseLimits, home_paths: bool, payloads: bool) -> ImportOptions {
    ImportOptions {
        limits,
        redaction: RedactionPolicy {
            home_paths,
            payloads,
            ..RedactionPolicy::default()
        },
        ..ImportOptions::default()
    }
}

/// Imports through both entry points and checks every invariant, verification included.
fn import_checked(text: &[u8], o: &ImportOptions) -> EvidenceDocument {
    let doc = import_bytes(text, o);
    check_invariants(&doc);
    let from_reader = import_reader(text, Some(text.len() as u64), o).unwrap();
    assert_eq!(from_reader, doc);
    assert_eq!(
        doc.limits,
        o.limits.clamped(),
        "recorded limits are the clamped ones"
    );
    doc
}

/// Limit sets: the defaults, tiny limits, limits just around `[REDACTED]`, and limits over
/// the format's ceilings.
fn limit_sets() -> Vec<ParseLimits> {
    let d = ParseLimits::default();
    let mut v = vec![
        d.clone(),
        ParseLimits {
            max_elements: u32::MAX,
            max_string_bytes: u32::MAX,
            ..d.clone()
        },
        ParseLimits {
            max_line_bytes: 200,
            ..d.clone()
        },
    ];
    for (elements, strings, nesting) in [
        (0, 0, 0),
        (1, 0, 1),
        (1, 1, 2),
        (2, 3, 1),
        (3, 8, 2),
        (4, 10, 3),
        (5, 12, 16),
        (64, 16, 16),
    ] {
        v.push(ParseLimits {
            max_elements: elements,
            max_string_bytes: strings,
            max_nesting: nesting,
            ..d.clone()
        });
    }
    v
}

/// The reviewed repro: before the fix, import wrote evidence that verify rejected with
/// `inconsistent_metadata` (flags over `max_elements`, a string and a descriptor path over
/// `max_string_bytes`).
#[test]
fn contradiction_repro_verifies_with_and_without_redact_home() {
    let text = contra();
    for home in [false, true] {
        let doc = import_checked(text.as_bytes(), &opts(ParseLimits::default(), home, true));
        let max = 4096;
        // 70 flags: the first 64 are kept, the event notes the loss.
        match &doc.events[0].args[2] {
            Arg::Flags { v } => {
                assert_eq!(v.len(), 64);
                assert_eq!(v[63], "F63");
            }
            other => panic!("{other:?}"),
        }
        assert!(doc.events[0].notes.contains(&"args_truncated".to_string()));
        // The redacted string is cut back to the limit and marked truncated.
        match &doc.events[1].args[1] {
            Arg::Str { v, truncated } => {
                assert!(*truncated);
                assert_eq!(v.len(), max);
                assert!(!v.contains("password=x"));
            }
            other => panic!("{other:?}"),
        }
        assert!(
            doc.events[1]
                .notes
                .contains(&"string_truncated".to_string())
        );
        // The descriptor path is within the limit (and redacted under --redact-home).
        match &doc.events[2].args[0] {
            Arg::Fd { path, .. } => {
                assert!(path.len() <= max);
                assert_eq!(path.starts_with("/home/[USER]/"), home, "{}", &path[..16]);
            }
            other => panic!("{other:?}"),
        }
        // A 5000-byte flag token is not cut into another name: the text is omitted.
        assert_eq!(
            doc.events[3].args[2],
            Arg::Omitted {
                note: Some("expr_too_long".into())
            }
        );
        assert!(
            doc.warnings
                .iter()
                .any(|w| w.code == "string_truncated" && w.line == Some(2))
        );
        assert!(
            doc.capture
                .completeness
                .reasons
                .contains(&"args_truncated".to_string())
        );
    }
}

#[test]
fn every_corpus_input_verifies_under_every_limit_set_and_policy() {
    let mut inputs = corpus_files();
    assert!(
        inputs.len() >= 3,
        "corpus not found: {:?}",
        inputs.iter().map(|x| &x.0).collect::<Vec<_>>()
    );
    inputs.push(("contra".into(), contra().into_bytes()));
    inputs.push(("growth".into(), growth_shapes().into_bytes()));
    for (name, text) in &inputs {
        for limits in limit_sets() {
            for (home, payloads) in [(false, true), (true, true), (true, false)] {
                let o = opts(limits.clone(), home, payloads);
                let doc = import_bytes(text, &o);
                check_invariants(&doc);
                assert_eq!(doc.limits, limits.clamped(), "{name}");
            }
        }
    }
}

/// Every string bound from 0 to 40 bytes against shapes that redaction lengthens, so each
/// value is hit just below, at and just above its bound.
#[test]
fn growth_shapes_verify_at_every_small_string_bound() {
    let text = growth_shapes();
    for strings in 0..=40u32 {
        for elements in [1u32, 3, 64] {
            for home in [false, true] {
                let limits = ParseLimits {
                    max_string_bytes: strings,
                    max_elements: elements,
                    ..ParseLimits::default()
                };
                let _ = import_checked(text.as_bytes(), &opts(limits, home, true));
            }
        }
    }
}

/// Values exactly at the bound that redaction lengthens are cut back and marked; values
/// that stay within the bound are untouched.
#[test]
fn redaction_growth_is_cut_back_and_marked() {
    let limits = ParseLimits {
        max_string_bytes: 12,
        ..ParseLimits::default()
    };
    // "--password=x" is 12 bytes; redacted it is 21.
    let text = "1 execve(\"/bin/x\", [\"x\", \"--password=x\"], [\"A=1\"]) = 0\n\
                1 frob(a password=x) = 0\n\
                1 read(3</home/abc/x>, \"x\", 1) = 1\n";
    let doc = import_checked(text.as_bytes(), &opts(limits, true, true));
    let exec = &doc.events[0];
    match &exec.args[1] {
        Arg::Array { v, .. } => assert_eq!(
            v[1],
            Arg::Str {
                v: "--password=[".into(),
                truncated: true
            }
        ),
        other => panic!("{other:?}"),
    }
    match &exec.args[2] {
        // "A=1" → "A=[REDACTED]" (12 bytes): exactly at the bound, kept whole.
        Arg::Array { v, .. } => assert_eq!(
            v[0],
            Arg::Str {
                v: "A=[REDACTED]".into(),
                truncated: false
            }
        ),
        other => panic!("{other:?}"),
    }
    assert!(exec.notes.contains(&"string_truncated".to_string()));
    // An unmodeled expression that redaction lengthened past the bound is omitted.
    assert_eq!(
        doc.events[1].args[0],
        Arg::Omitted {
            note: Some("expr_too_long".into())
        }
    );
    assert!(doc.events[1].notes.contains(&"args_truncated".to_string()));
    // "/home/abc/x" (11 bytes) → "/home/[USER]/x" (14) cut back to 12 bytes.
    assert_eq!(
        doc.events[2].args[0],
        Arg::Fd {
            v: 3,
            path: "/home/[USER]".into()
        }
    );
    assert!(doc.events[2].notes.contains(&"args_truncated".to_string()));
    // Each added note also reports its warning once.
    let warned: Vec<(&str, Option<u64>)> = doc
        .warnings
        .iter()
        .map(|w| (w.code.as_str(), w.line))
        .collect();
    assert!(
        warned.contains(&("string_truncated", Some(1))),
        "{warned:?}"
    );
    assert!(warned.contains(&("args_truncated", Some(2))), "{warned:?}");
    assert!(warned.contains(&("args_truncated", Some(3))), "{warned:?}");
    assert_eq!(
        warned
            .iter()
            .filter(|w| **w == ("string_truncated", Some(1)))
            .count(),
        1
    );
}

/// Limits above the format's ceilings are lowered before parsing and recorded lowered, so
/// valid limits can never yield a `schema_violation`.
#[test]
fn limits_over_the_format_ceilings_are_clamped_and_recorded() {
    let limits = ParseLimits {
        max_elements: MAX_ARG_ELEMENTS + 1,
        max_string_bytes: MAX_ARG_STRING_BYTES + 1,
        ..ParseLimits::default()
    };
    let doc = import_checked(b"1 getpid() = 1\n", &opts(limits.clone(), false, true));
    assert_eq!(doc.limits.max_elements, MAX_ARG_ELEMENTS);
    assert_eq!(doc.limits.max_string_bytes, MAX_ARG_STRING_BYTES);
    assert_eq!(doc.limits.max_events, limits.max_events);
    // The capture ID binds the recorded (clamped) limits.
    let at = import_checked(b"1 getpid() = 1\n", &opts(limits.clamped(), false, true));
    assert_eq!(at.capture.capture_id, doc.capture.capture_id);
    // The ceilings are the verifier's.
    assert_eq!(
        MAX_ARG_ELEMENTS as usize,
        runfoil_evidence::MAX_ARG_ELEMENTS
    );
    assert_eq!(
        MAX_ARG_STRING_BYTES as usize,
        runfoil_evidence::MAX_ARG_STRING_BYTES
    );
    // So is the nesting ceiling the parser applies.
    assert_eq!(
        runfoil_strace::HARD_MAX_NESTING,
        runfoil_evidence::MAX_ARG_NESTING
    );
}

/// A non-UTF-8 string is stored as hex, two characters per byte; with `max_string_bytes`
/// at its ceiling it keeps at most half the ceiling in bytes, so its hex text stays within
/// the format's string ceiling.
#[test]
fn non_utf8_strings_keep_their_hex_within_the_string_ceiling() {
    let n = MAX_ARG_STRING_BYTES as usize / 2 + 1000;
    let mut line = b"1 write(1, \"".to_vec();
    line.extend(std::iter::repeat_n(0xffu8, n));
    line.extend_from_slice(b"\", 1) = 1\n");
    let limits = ParseLimits {
        max_line_bytes: 4 * 1024 * 1024,
        max_string_bytes: MAX_ARG_STRING_BYTES,
        ..ParseLimits::default()
    };
    let o = ImportOptions {
        redaction: RedactionPolicy {
            payloads: false,
            ..RedactionPolicy::default()
        },
        ..opts(limits, false, false)
    };
    let doc = import_bytes(&line, &o);
    assert_verifies(&doc);
    match &doc.events[0].args[1] {
        Arg::Bytes { hex, truncated } => {
            assert!(*truncated);
            assert_eq!(hex.len(), MAX_ARG_STRING_BYTES as usize);
        }
        other => panic!("{other:?}"),
    }
    assert!(
        doc.events[0]
            .notes
            .contains(&"string_truncated".to_string())
    );
}
