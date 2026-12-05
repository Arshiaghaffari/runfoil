//! Runs `scripts/check-export.py` (standard-library Python) on exports produced here: valid
//! exports pass, tampered ones fail, `--forbid` catches a planted string, `--bulk` writes a
//! well-formed `_bulk` body once and never overwrites.
//!
//! The test needs `python3` on PATH. Without it the test fails, unless
//! `RUNFOIL_SKIP_PYTHON_TESTS=1` is set, which prints that the check was skipped.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use common::*;
use runfoil_report::export_jsonl;
use serde_json::Value;

fn script() -> PathBuf {
    repo_path("scripts/check-export.py")
}

fn python_available() -> bool {
    match Command::new("python3").arg("--version").output() {
        Ok(o) if o.status.success() => true,
        _ => {
            if std::env::var("RUNFOIL_SKIP_PYTHON_TESTS").is_ok_and(|v| v == "1") {
                eprintln!("check_export: python3 not found; skipped (RUNFOIL_SKIP_PYTHON_TESTS=1)");
                false
            } else {
                panic!(
                    "python3 is required for this test (set RUNFOIL_SKIP_PYTHON_TESTS=1 to skip)"
                );
            }
        }
    }
}

fn run(args: &[&str], stdin: Option<&[u8]>) -> Output {
    let mut cmd = Command::new("python3");
    cmd.arg("-I").arg(script()).args(args);
    cmd.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    if let Some(input) = stdin {
        child.stdin.take().unwrap().write_all(input).unwrap();
    }
    child.wait_with_output().unwrap()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn write(dir: &Path, name: &str, content: &str) -> String {
    let p = dir.join(name);
    std::fs::write(&p, content).unwrap();
    p.to_str().unwrap().to_string()
}

fn exports() -> (String, String) {
    let full = Full::new(
        &fixture("notewell-good.strace"),
        &fixture("notewell-changed.strace"),
    );
    let verified = export_jsonl(&full.ctx());
    let unverified =
        export_jsonl(&Bundle::unverified(import(&fixture("notewell-changed.strace"))).ctx());
    (verified, unverified)
}

#[test]
fn valid_exports_pass() {
    if !python_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (verified, unverified) = exports();
    let p = write(dir.path(), "export.jsonl", &verified);
    let o = run(&["--forbid", SECRET, "--forbid", "DUMMY_SECRET", &p], None);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let out = String::from_utf8(o.stdout).unwrap();
    assert!(out.starts_with("ok: "), "{out}");
    assert!(out.contains("verification verified"), "{out}");

    let p = write(dir.path(), "unverified.jsonl", &unverified);
    let o = run(&["--quiet", &p], None);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(o.stdout.is_empty());

    let o = run(&["-"], Some(verified.as_bytes()));
    assert_eq!(code(&o), 0, "{}", stderr(&o));

    // The committed example passes too.
    let example = repo_path("schemas/examples/export.v1.example.jsonl");
    let o = run(&[example.to_str().unwrap()], None);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
}

#[test]
fn tampered_exports_fail() {
    if !python_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (export, _) = exports();
    let lines: Vec<&str> = export.lines().collect();
    let joined = |v: &[String]| v.iter().map(|l| format!("{l}\n")).collect::<String>();
    let owned: Vec<String> = lines.iter().map(|l| (*l).to_string()).collect();

    let mut cases: Vec<(&str, String)> = Vec::new();
    // An event removed: trailer counts no longer match.
    let mut v = owned.clone();
    let idx = v
        .iter()
        .position(|l| l.contains("\"record\":\"event\""))
        .unwrap();
    v.remove(idx + 1);
    cases.push(("event removed", joined(&v)));
    // Trailer dropped.
    cases.push(("trailer dropped", joined(&owned[..owned.len() - 1])));
    // Header not first.
    let mut v = owned.clone();
    v.swap(0, 1);
    cases.push(("header not first", joined(&v)));
    // No final newline.
    cases.push((
        "no final newline",
        export.trim_end_matches('\n').to_string(),
    ));
    // CR line ending.
    cases.push(("crlf", export.replace('\n', "\r\n")));
    // Duplicate key.
    let mut v = owned.clone();
    v[1] = v[1].replacen("{", "{\"pid\":1,", 1);
    cases.push(("duplicate key", joined(&v)));
    // Unknown field (e.g. a raw line).
    let mut v = owned.clone();
    let body = owned[idx].strip_suffix('}').unwrap();
    v[idx] = format!("{body},\"raw_line\":\"x\"}}");
    cases.push(("unknown field", joined(&v)));
    // Header claims verified while integrity was not checked.
    let mut v = owned.clone();
    v[0] = v[0].replace("\"integrity\":\"pass\"", "\"integrity\":\"not_checked\"");
    cases.push(("status contradiction", joined(&v)));
    // Wrong schema version.
    let mut v = owned.clone();
    v[2] = v[2].replace("runfoil-export/1", "runfoil-export/2");
    cases.push(("schema version", joined(&v)));
    // Not JSON.
    let mut v = owned.clone();
    v[3] = "{not json".to_string();
    cases.push(("not json", joined(&v)));
    // Empty input.
    cases.push(("empty", String::new()));

    for (what, content) in &cases {
        assert_ne!(
            content, &export,
            "{what}: the case must differ from the export"
        );
        let p = write(dir.path(), "bad.jsonl", content);
        let o = run(&[&p], None);
        assert_eq!(code(&o), 1, "{what}: {}", stderr(&o));
        assert!(stderr(&o).contains("invalid:"), "{what}");
    }

    // A planted string is found, raw or JSON-escaped, and never echoed back.
    let marker = "PLANTED_MARKER_91c2";
    let mut v = owned.clone();
    v[1] = v[1].replacen("\"role\":\"", &format!("\"role\":\"{marker}"), 1);
    let p = write(dir.path(), "planted.jsonl", &joined(&v));
    let o = run(&["--forbid", marker, &p], None);
    assert_eq!(code(&o), 1);
    assert!(!stderr(&o).contains(marker));
    let escaped = marker.replacen('P', "\\u0050", 1);
    let mut v = owned.clone();
    v[1] = v[1].replacen("\"role\":\"", &format!("\"role\":\"{escaped}"), 1);
    let p = write(dir.path(), "planted-escaped.jsonl", &joined(&v));
    let o = run(&["--forbid", marker, &p], None);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains("decoded value"));

    // Usage and I/O errors.
    let missing = dir.path().join("missing.jsonl");
    assert_eq!(code(&run(&[missing.to_str().unwrap()], None)), 2);
    let p = write(dir.path(), "ok.jsonl", &export);
    assert_eq!(code(&run(&["--index", "Upper", &p], None)), 2);
}

/// Runs the script on `content` written to `dir/name`.
fn check(dir: &Path, name: &str, content: &str, extra: &[&str]) -> Output {
    let p = write(dir, name, content);
    let mut args: Vec<&str> = extra.to_vec();
    args.push(&p);
    run(&args, None)
}

#[test]
fn malformed_records_are_invalid_never_a_traceback() {
    if !python_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (export, _) = exports();
    let owned: Vec<String> = export.lines().map(str::to_string).collect();
    let joined = |v: &[String]| v.iter().map(|l| format!("{l}\n")).collect::<String>();
    let header = owned[0].clone();
    let event_idx = owned
        .iter()
        .position(|l| l.contains("\"record\":\"event\""))
        .unwrap();

    let mut cases: Vec<(&str, String, usize)> = Vec::new();
    // Type confusion in the record type (a list, an object) on the first line.
    for (what, value) in [("record list", "[]"), ("record object", "{}")] {
        cases.push((
            what,
            format!(
                "{{\"schema\":\"runfoil-export/1\",\"record\":{value},\"capture_id\":\"cap-0000000000000000\"}}\n"
            ),
            1,
        ));
    }
    // A valid header, then a record whose type is an object.
    cases.push((
        "record object after a valid line",
        format!(
            "{header}\n{{\"schema\":\"runfoil-export/1\",\"record\":{{}},\"capture_id\":\"cap-0000000000000000\"}}\n"
        ),
        2,
    ));
    // The header's verification status as a list.
    let mut v = owned.clone();
    v[0] = v[0].replacen("\"status\":\"verified\"", "\"status\":[]", 1);
    assert_ne!(v[0], owned[0]);
    cases.push(("verification status list", joined(&v), 1));
    // An event's process_id as a list and as an object.
    for (what, value) in [("process_id list", "[]"), ("process_id object", "{}")] {
        let mut v = owned.clone();
        let line = &v[event_idx];
        let start = line.find("\"process_id\":\"").unwrap() + "\"process_id\":".len();
        let end = start + line[start + 1..].find('"').unwrap() + 2;
        v[event_idx] = format!("{}{value}{}", &line[..start], &line[end..]);
        cases.push((what, joined(&v), event_idx + 1));
    }
    // Nesting far beyond what the JSON decoder can recurse into, and nesting it can decode
    // but that exceeds the checker's own depth bound.
    cases.push((
        "100000-deep array",
        format!("{}{}\n", "[".repeat(100_000), "]".repeat(100_000)),
        1,
    ));
    let deep = format!("{}1{}", "[".repeat(200), "]".repeat(200));
    let mut v = owned.clone();
    v[0] = v[0].replacen("\"created_at\":null", &format!("\"created_at\":{deep}"), 1);
    assert_ne!(v[0], owned[0]);
    cases.push(("200-deep value", joined(&v), 1));

    for (what, content, line) in &cases {
        let o = check(dir.path(), "bad.jsonl", content, &[]);
        let err = stderr(&o);
        assert_eq!(code(&o), 1, "{what}: {err}");
        assert!(!err.contains("Traceback"), "{what}: {err}");
        assert!(err.contains(&format!("line {line}: ")), "{what}: {err}");
        assert!(err.contains("invalid:"), "{what}: {err}");
        // An invalid export never produces a bulk body.
        let bulk = dir.path().join("never.ndjson");
        let o = check(
            dir.path(),
            "bad2.jsonl",
            content,
            &["--bulk", bulk.to_str().unwrap()],
        );
        assert_eq!(code(&o), 1, "{what}");
        assert!(!bulk.exists(), "{what}");
    }
}

#[test]
fn forbid_matches_escaped_and_hex_encoded_forms() {
    if !python_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (export, _) = exports();
    let owned: Vec<String> = export.lines().map(str::to_string).collect();
    let joined = |v: &[String]| v.iter().map(|l| format!("{l}\n")).collect::<String>();
    let plant = |text: &str| {
        let mut v = owned.clone();
        let new = v[1].replacen("\"role\":\"", &format!("\"role\":\"{text}"), 1);
        assert_ne!(new, v[1]);
        v[1] = new;
        joined(&v)
    };

    // Markdown-escaped: `_` written as `\_` (a JSON string holds the backslash as `\\`).
    let marker = "RUNFOIL_DUMMY_SECRET_FIX_1";
    let md = plant(r"RUNFOIL\\_DUMMY\\_SECRET\\_FIX\\_1");
    assert!(!md.contains(marker));
    let o = check(dir.path(), "md.jsonl", &md, &["--forbid", marker]);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(
        stderr(&o).contains("Markdown-escaped form"),
        "{}",
        stderr(&o)
    );
    assert!(!stderr(&o).contains(marker));
    // The hit is the only problem: the process record still counts as exported, so the
    // events that name it are not reported as dangling too.
    assert!(
        stderr(&o).contains("invalid: 1 problem(s)"),
        "{}",
        stderr(&o)
    );
    assert!(!stderr(&o).contains("unexported"), "{}", stderr(&o));
    // Without --forbid the same export is valid: the hit is the forbidden form, nothing else.
    assert_eq!(code(&check(dir.path(), "md.jsonl", &md, &[])), 0);

    // HTML-escaped: `&` and `<` written as entities.
    let marker = "RUNFOIL_DUMMY_SECRET_FIX_2&x<y";
    let html = plant("RUNFOIL_DUMMY_SECRET_FIX_2&amp;x&lt;y");
    let o = check(dir.path(), "html.jsonl", &html, &["--forbid", marker]);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains("HTML-escaped form"), "{}", stderr(&o));
    assert!(!stderr(&o).contains("FIX_2"));

    // A value kept only as hex because its argv element is not UTF-8.
    let marker = "RUNFOIL_DUMMY_SECRET_FIX_3";
    let trace = format!(
        "900 execve(\"/usr/bin/tool\", [\"tool\", \"positional-{marker}\\377\"], 0x7ffd /* 1 vars */) = 0\n\
         900 exit_group(0) = ?\n900 +++ exited with 0 +++\n"
    );
    let hexed = export_jsonl(&Bundle::from_text(&trace).ctx());
    assert!(
        !hexed.contains(marker),
        "the marker must only be hex-encoded"
    );
    let marker_hex: String = marker.bytes().map(|b| format!("{b:02x}")).collect();
    assert!(hexed.contains(&marker_hex));
    let o = check(dir.path(), "hex.jsonl", &hexed, &["--forbid", marker]);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(
        stderr(&o).contains("hex-encoded bytes value"),
        "{}",
        stderr(&o)
    );
    assert!(!stderr(&o).contains(marker));
    assert!(!stderr(&o).contains(&marker_hex));
    assert_eq!(code(&check(dir.path(), "hex.jsonl", &hexed, &[])), 0);

    // Hex matching is byte-aligned: "~" is 7e, which occurs in "07e0" only across a byte
    // boundary, so it is not a hit.
    let trace = "901 execve(\"/usr/bin/tool\", [\"tool\", \"\\7\\340\\377\"], 0x7ffd /* 1 vars */) = 0\n\
                 901 exit_group(0) = ?\n901 +++ exited with 0 +++\n";
    let unaligned = export_jsonl(&Bundle::from_text(trace).ctx());
    assert!(unaligned.contains("07e0ff"), "{unaligned}");
    assert!(!unaligned.contains('~'));
    let o = check(dir.path(), "aligned.jsonl", &unaligned, &["--forbid", "~"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
}

#[test]
fn bulk_body_is_well_formed_and_never_overwritten() {
    if !python_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (export, _) = exports();
    let p = write(dir.path(), "export.jsonl", &export);
    let bulk = dir.path().join("export.bulk.ndjson");
    let b = bulk.to_str().unwrap();
    let o = run(&["--bulk", b, "--index", "runfoil-test", &p], None);
    assert_eq!(code(&o), 0, "{}", stderr(&o));

    let body = std::fs::read_to_string(&bulk).unwrap();
    let records = jsonl(&export);
    let lines: Vec<Value> = jsonl(&body);
    assert_eq!(lines.len(), records.len() * 2);
    let mut ids = std::collections::BTreeSet::new();
    for (pair, rec) in lines.chunks(2).zip(&records) {
        let action = &pair[0]["index"];
        assert_eq!(action["_index"], "runfoil-test");
        let id = action["_id"].as_str().unwrap();
        assert!(id.starts_with(rec["capture_id"].as_str().unwrap()));
        assert!(ids.insert(id.to_string()), "duplicate _id {id}");
        assert_eq!(&pair[1], rec);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&bulk).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Never overwrite.
    let o = run(&["--bulk", b, &p], None);
    assert_eq!(code(&o), 2, "{}", stderr(&o));
    assert_eq!(std::fs::read_to_string(&bulk).unwrap(), body);

    // An invalid export writes nothing.
    let bad = write(dir.path(), "bad.jsonl", &export[..export.len() - 1]);
    let bulk2 = dir.path().join("bad.bulk.ndjson");
    let o = run(&["--bulk", bulk2.to_str().unwrap(), &bad], None);
    assert_eq!(code(&o), 1);
    assert!(!bulk2.exists());
}

/// The inclusive code point ranges of the script's `DANGEROUS_RANGES` table, parsed from its
/// source: one `(0xLO, 0xHI),` tuple per line between `DANGEROUS_RANGES = (` and `)`.
fn script_dangerous_ranges() -> Vec<(u32, u32)> {
    let source = std::fs::read_to_string(script()).unwrap();
    let mut lines = source.lines();
    lines
        .by_ref()
        .find(|l| l.trim() == "DANGEROUS_RANGES = (")
        .expect("check-export.py defines DANGEROUS_RANGES = (");
    let hex = |s: &str| {
        let s = s.trim();
        let digits = s
            .strip_prefix("0x")
            .unwrap_or_else(|| panic!("not a 0x literal: {s:?}"));
        u32::from_str_radix(digits, 16).unwrap()
    };
    let mut ranges = Vec::new();
    for line in lines {
        let code = line.split('#').next().unwrap().trim();
        if code == ")" {
            return ranges;
        }
        let pair = code
            .strip_prefix('(')
            .and_then(|r| r.strip_suffix("),"))
            .unwrap_or_else(|| panic!("unexpected DANGEROUS_RANGES line: {line:?}"));
        let (lo, hi) = pair.split_once(',').unwrap();
        ranges.push((hex(lo), hex(hi)));
    }
    panic!("DANGEROUS_RANGES is not closed");
}

/// `runfoil_core::text::is_dangerous` as sorted inclusive ranges over every scalar value.
fn core_dangerous_ranges() -> Vec<(u32, u32)> {
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    for cp in 0..=0x10_FFFFu32 {
        let Some(c) = char::from_u32(cp) else {
            continue;
        };
        if !runfoil_core::text::is_dangerous(c) {
            continue;
        }
        match ranges.last_mut() {
            Some((_, hi)) if *hi + 1 == cp => *hi = cp,
            _ => ranges.push((cp, cp)),
        }
    }
    ranges
}

#[test]
fn dangerous_ranges_match_runfoil_core() {
    // The script's Markdown and HTML forms of a `--forbid` value escape exactly the
    // characters Runfoil's renderers escape. The script therefore carries the fixed table of
    // `is_dangerous` instead of asking Python's `unicodedata`, whose Unicode version is the
    // interpreter's. This keeps the two equal, range for range (needs no Python).
    let script_ranges = script_dangerous_ranges();
    assert!(
        script_ranges
            .windows(2)
            .all(|w| w[0].0 <= w[0].1 && w[0].1 + 1 < w[1].0),
        "DANGEROUS_RANGES must be sorted, disjoint and not adjacent: {script_ranges:x?}"
    );
    assert_eq!(
        script_ranges,
        core_dangerous_ranges(),
        "scripts/check-export.py DANGEROUS_RANGES differs from runfoil_core::text::is_dangerous"
    );
}

#[test]
fn script_is_dangerous_uses_the_table() {
    // The script's own `is_dangerous`, evaluated by Python over every code point, flags
    // exactly the characters `runfoil_core::text::is_dangerous` flags.
    if !python_available() {
        return;
    }
    let program = "import runpy, sys\n\
                   ns = runpy.run_path(sys.argv[1])\n\
                   f = ns['is_dangerous']\n\
                   print(' '.join('%x' % cp for cp in range(0x110000) \
                   if not 0xD800 <= cp <= 0xDFFF and f(chr(cp))))\n";
    let o = Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(program)
        .arg(script())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    let flagged: Vec<u32> = String::from_utf8(o.stdout)
        .unwrap()
        .split_whitespace()
        .map(|h| u32::from_str_radix(h, 16).unwrap())
        .collect();
    let expected: Vec<u32> = core_dangerous_ranges()
        .into_iter()
        .flat_map(|(lo, hi)| lo..=hi)
        .collect();
    assert_eq!(flagged, expected);
}
