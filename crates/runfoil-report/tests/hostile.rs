//! Hostile strings (terminal escapes, OSC 8 hyperlinks, carriage returns, bidi overrides,
//! Markdown links/images/code fences, HTML tags and attribute breakouts, table pipes,
//! heading injection) placed in every untrusted field reachable by the renderers are
//! neutralized in the text, Markdown and HTML outputs, and kept intact (but hardened) in the
//! JSON outputs.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use common::*;
use runfoil_core::{
    ChildExit, CompletionReason, EvidenceDocument, ExitKind, LiveCaptureInfo, Platform, SourceKind,
};
use runfoil_report::{ReportContext, ReportInput, render_html, render_markdown, render_text};

const HOSTILE: &[&str] = &[
    "\u{1b}[2J",
    "\u{1b}]8;;http://evil.invalid/\u{7}click\u{1b}]8;;\u{7}",
    "safe\roverwritten",
    "\u{202e}gnp.exe",
    "\u{2066}iso\u{2069}",
    "[x](javascript:alert(1))",
    "![img](http://evil.invalid/i.png)",
    "``code``",
    "```\nfenced\n```",
    "<script>alert(1)</script>",
    "a|b|c",
    "\" onmouseover=\"alert(1)",
    "' onfocus='alert(1)",
    "\n# injected heading\n",
    "\u{9b}31m",
    "<img src=x onerror=alert(1)>",
    "&lt;entity&gt;",
    "\u{7f}\u{200b}\u{feff}\u{2028}",
];

fn hostile_all() -> String {
    HOSTILE.join(" ")
}

/// A hostile string without `/` (allowed as an evidence source base name).
fn hostile_name() -> String {
    "\u{1b}[2J[x](javascript:alert(1))|<script>\"'\u{202e}\r.strace".to_string()
}

/// Quotes `s` the way strace prints a string argument.
fn strace_quote(s: &str) -> String {
    let mut out = String::from("\"");
    for b in s.bytes() {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(char::from(b)),
            _ => out.push_str(&format!("\\{b:03o}")),
        }
    }
    out.push('"');
    out
}

fn trace(exe: &str, conf: &str, exit: i32, failing: bool) -> String {
    let open = if failing {
        format!(
            "100  1700000000.000002 openat(AT_FDCWD, {}, O_RDONLY) = -1 ENOENT (No such file or directory) <0.000010>\n",
            strace_quote(conf)
        )
    } else {
        format!(
            "100  1700000000.000002 openat(AT_FDCWD, {}, O_RDONLY) = 3 <0.000010>\n",
            strace_quote(conf)
        )
    };
    format!(
        "100  1700000000.000001 execve({}, [{}], 0x1 /* 1 vars */) = 0 <0.000010>\n\
         {open}\
         100  1700000000.000003 write(2, \"err\", 3) = 3 <0.000004>\n\
         100  1700000000.000004 exit_group({exit}) = ?\n\
         100  1700000000.000005 +++ exited with {exit} +++\n",
        strace_quote(exe),
        strace_quote(&hostile_all()),
    )
}

fn hostile_exe() -> String {
    format!("/opt/{}/bin/tool", hostile_all())
}

fn hostile_conf() -> String {
    format!("/etc/{}.conf", hostile_all())
}

fn hostile_doc() -> EvidenceDocument {
    let mut doc = import(&trace(&hostile_exe(), &hostile_conf(), 78, true));
    doc.capture.source.name = Some(hostile_name());
    doc.capture.source.kind = SourceKind::LiveCapture;
    doc.capture.live = Some(LiveCaptureInfo {
        argv: vec![hostile_all(), hostile_all()],
        completion: CompletionReason::ChildExited,
        child_exit: Some(ChildExit {
            kind: ExitKind::Killed,
            code: None,
            signal: Some(hostile_all()),
            event: None,
        }),
        wall_time_ms: 5,
        timeout_ms: None,
        max_trace_bytes: 1024,
        tracer_version: Some(hostile_all()),
        tracer_options: vec![hostile_all()],
        platform: Platform {
            os: hostile_all(),
            arch: hostile_all(),
        },
    });
    doc
}

struct Hostile {
    good: Bundle,
    bad: Bundle,
    diff: runfoil_compare::Diff,
    cmp: runfoil_compare::BaselineComparison,
    fp: runfoil_compare::Fingerprint,
}

impl Hostile {
    fn new() -> Self {
        let good = Bundle::from_text(&trace(&hostile_exe(), &hostile_conf(), 0, false));
        let mut bad = Bundle::verified(hostile_doc());
        assert!(
            !bad.diagnosis.findings.is_empty(),
            "the hostile trace must produce findings"
        );
        // Every text field of every finding becomes hostile too.
        let h = hostile_all();
        for f in &mut bad.diagnosis.findings {
            f.title = format!("{} {}", f.title, h);
            f.statement = format!("{} {}", f.statement, h);
            f.target = h.clone();
            f.why_it_matters = h.clone();
            f.errno = Some(h.clone());
            f.assumptions.push(h.clone());
            f.alternatives.push(h.clone());
            f.missing_context.push(h.clone());
            f.next_steps.push(h.clone());
            f.supporting_events.push(h.clone());
            for s in &mut f.symptoms {
                s.statement = h.clone();
                s.events.push(h.clone());
            }
            if let Some(rc) = &mut f.root_cause {
                rc.statement = h.clone();
            }
        }
        bad.diagnosis.ranking_policy = h.clone();
        let mut diff = diff(&good, &bad);
        for c in diff
            .added
            .iter_mut()
            .chain(diff.removed.iter_mut())
            .chain(diff.modified.iter_mut())
        {
            c.actor = h.clone();
            c.explanation = Some(h.clone());
            c.argv = Some(vec![h.clone()]);
        }
        let (_, mut cmp) = baseline_compare(&[&good], &bad);
        cmp.baseline.name = h.clone();
        for d in &mut cmp.deviations {
            d.actor = h.clone();
            d.explanation = Some(h.clone());
        }
        let mut fp = bad.fingerprint();
        fp.algorithm = h.clone();
        Self {
            good,
            bad,
            diff,
            cmp,
            fp,
        }
    }

    fn ctx(&self) -> ReportContext<'_> {
        let mut i: ReportInput<'_> = self.bad.input();
        if let Some(g) = &mut i.graph {
            g.notes.push(hostile_all());
            g.edges_by_kind.insert(hostile_all(), 1);
            g.truncated = true;
        }
        i.diff = Some(&self.diff);
        i.baseline = Some(&self.cmp);
        i.fingerprint = Some(&self.fp);
        ReportContext::new(i).unwrap()
    }
}

fn dangerous(c: char) -> bool {
    (c.is_control() && c != '\n')
        || matches!(
            c,
            '\u{200B}'..='\u{200F}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

fn assert_no_dangerous(what: &str, s: &str) {
    for (i, c) in s.char_indices() {
        assert!(
            !dangerous(c),
            "{what}: raw {c:?} at byte {i}: {:?}",
            &s[i.saturating_sub(40)..(i + 10).min(s.len())]
        );
    }
}

#[test]
fn hostile_input_reaches_the_report() {
    let h = Hostile::new();
    let ctx = h.ctx();
    let json = runfoil_report::report_json(&ctx);
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    // The JSON keeps the data faithfully (escaped only by JSON itself).
    let text = v.to_string();
    let decoded: String = serde_json::from_value(v["environment"]["source_name"].clone()).unwrap();
    assert_eq!(decoded, hostile_name());
    assert!(text.contains("javascript:alert(1)"));
    assert_eq!(h.good.doc.capture.capture_id.len(), 20);
}

#[test]
fn terminal_text_is_neutralized() {
    let h = Hostile::new();
    let ctx = h.ctx();
    let out = render_text(&ctx);
    assert_no_dangerous("text", &out);
    assert!(!out.contains('\u{1b}'));
    assert!(!out.contains('\r'));
    assert!(!out.contains('\u{9b}'));
    assert!(!out.contains('\u{7}'));
    // The escapes are visible instead.
    assert!(out.contains("\\u{1b}[2J"));
    assert!(out.contains("\\u{202e}"));
    assert!(out.contains("\\u{d}"));
    // An injected newline never starts a new output line.
    assert!(!out.lines().any(|l| l.starts_with("# injected")));
    // Inspect views too.
    let ev = ctx.input().evidence;
    let summary = runfoil_report::inspect(&ev, None).unwrap();
    assert_no_dangerous("inspect", &runfoil_report::render_inspect_text(&summary));
    for e in &ctx.doc().events {
        let one = runfoil_report::inspect(&ev, Some(&e.id)).unwrap();
        let t = runfoil_report::render_inspect_text(&one);
        assert_no_dangerous("inspect event", &t);
        assert!(!t.contains('\u{1b}'));
    }
}

/// Positions of `|` not preceded by a backslash.
fn unescaped_pipes(line: &str) -> usize {
    let b = line.as_bytes();
    (0..b.len())
        .filter(|&i| b[i] == b'|' && (i == 0 || b[i - 1] != b'\\'))
        .count()
}

#[test]
fn markdown_is_neutralized() {
    let h = Hostile::new();
    let ctx = h.ctx();
    let md = render_markdown(&ctx);
    assert_no_dangerous("markdown", &md);
    for bad in [
        "](",
        "![",
        "```",
        "``",
        "javascript:",
        "://",
        "\n# injected",
    ] {
        assert!(!md.contains(bad), "markdown contains {bad:?}");
    }
    // No HTML: every `<` and `>` is backslash-escaped.
    let bytes = md.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'<' || b == b'>' || b == b'`' || b == b'[' || b == b'&' {
            assert!(
                i > 0 && bytes[i - 1] == b'\\',
                "unescaped {:?} at {i}: {:?}",
                char::from(b),
                String::from_utf8_lossy(&bytes[i.saturating_sub(30)..(i + 10).min(bytes.len())])
            );
        }
    }
    // Headings are only the report's own.
    for l in md.lines().filter(|l| l.starts_with('#')) {
        assert!(
            l.starts_with("# Runfoil") || l.starts_with("## ") || l.starts_with("### "),
            "unexpected heading {l:?}"
        );
    }
    // Every table keeps its column count: hostile `|` cannot add cells.
    let mut in_table = None;
    let mut tables = 0;
    for l in md.lines() {
        if l.starts_with('|') {
            let n = unescaped_pipes(l);
            match in_table {
                None => {
                    in_table = Some(n);
                    tables += 1;
                }
                Some(expected) => assert_eq!(n, expected, "table row {l:?}"),
            }
        } else {
            in_table = None;
        }
    }
    assert!(tables >= 6, "expected the report tables, found {tables}");
    // The escaped hostile text is still visible.
    let plain = md_unescape(&md);
    assert!(plain.contains("[x](javascript:alert(1))"));
    assert!(plain.contains("<script>alert(1)</script>"));
}

const ALLOWED_ATTRS: &[&str] = &[
    "lang",
    "charset",
    "name",
    "content",
    "http-equiv",
    "class",
    "id",
    "title",
    "html",
];

const ALLOWED_TAGS: &[&str] = &[
    "!DOCTYPE", "html", "head", "meta", "title", "style", "body", "main", "h1", "h2", "h3", "p",
    "span", "section", "table", "thead", "tbody", "tr", "th", "td", "article", "dl", "dt", "dd",
    "ul", "ol", "li", "strong", "footer",
];

#[test]
fn html_is_neutralized_static_and_offline() {
    let h = Hostile::new();
    let ctx = h.ctx();
    let html = render_html(&ctx);
    assert_no_dangerous("html", &html);
    assert!(html.starts_with("<!DOCTYPE html>"));
    // Untrusted `<` and quotes are entities, so every tag is the renderer's own.
    let mut rest = html.as_str();
    let mut tags = 0;
    while let Some(start) = rest.find('<') {
        let after = &rest[start + 1..];
        let end = after.find('>').expect("unterminated tag");
        let tag = &after[..end];
        let name = tag
            .trim_start_matches('/')
            .split(|c: char| c.is_whitespace())
            .next()
            .unwrap();
        assert!(ALLOWED_TAGS.contains(&name), "unexpected tag <{tag}>");
        assert_eq!(
            tag.matches('"').count() % 2,
            0,
            "unbalanced quotes in <{tag}>"
        );
        // Remove double-quoted attribute values (escaped text), then check the structure.
        let mut structure = String::new();
        let mut quoted = false;
        for c in tag.chars() {
            if c == '"' {
                quoted = !quoted;
            } else if !quoted {
                structure.push(c);
            }
        }
        for bad in ["http:", "https:", "//", "url(", "'"] {
            assert!(!structure.contains(bad), "{bad} in <{tag}>");
        }
        for attr in structure.split_whitespace().skip(1) {
            let attr_name = attr.split('=').next().unwrap();
            assert!(
                ALLOWED_ATTRS.contains(&attr_name),
                "attribute {attr_name:?} in <{tag}>"
            );
        }
        tags += 1;
        rest = &after[end + 1..];
    }
    assert!(tags > 50);
    let lower = html.to_ascii_lowercase();
    assert!(!lower.contains("<script"));
    assert!(!lower.contains("@import"));
    assert!(!lower.contains("url("));
    assert!(lower.contains("content-security-policy"));
    // Attribute breakout text is entity-encoded.
    assert!(html.contains("&quot; onmouseover=&quot;alert(1)"));
    assert!(html.contains("&#39; onfocus=&#39;alert(1)"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    // An `&` from the input cannot form an entity.
    assert!(html.contains("&amp;lt;entity&amp;gt;"));
}

#[test]
fn json_outputs_are_hardened_and_faithful() {
    let h = Hostile::new();
    let ctx = h.ctx();
    for (what, out) in all_outputs(&ctx) {
        if what.contains("json") || what == "export" {
            assert_no_dangerous(what, &out);
            if what == "export" {
                for v in jsonl(&out) {
                    assert!(v.is_object());
                }
            } else {
                let _: serde_json::Value = serde_json::from_str(&out).unwrap();
            }
        } else {
            assert_no_dangerous(what, &out);
        }
    }
    // The export keeps the decoded hostile path exactly (data, not presentation).
    let export = runfoil_report::export_jsonl(&ctx);
    let recs = jsonl(&export);
    let open = recs
        .iter()
        .find(|r| r["record"] == "event" && r["name"] == "openat")
        .unwrap();
    let doc_open = ctx
        .doc()
        .events
        .iter()
        .find(|e| e.name == "openat")
        .unwrap();
    let doc_path = doc_open.args[1].as_str().unwrap();
    assert!(doc_path.contains("<script>alert(1)</script>"));
    assert_eq!(
        open["args"][1]["v"],
        serde_json::Value::String(doc_path.to_string())
    );
    let op = ctx
        .input()
        .runtime
        .ops
        .iter()
        .find(|o| o.event == doc_open.id)
        .unwrap();
    assert_eq!(
        open["op"]["path"],
        serde_json::Value::String(op.path_str().unwrap().to_string())
    );
}

#[test]
fn hostile_event_reference_errors_are_sanitized() {
    let h = Hostile::new();
    let ctx = h.ctx();
    let ev = ctx.input().evidence;
    let err = runfoil_report::inspect(&ev, Some(&hostile_all())).unwrap_err();
    let msg = err.to_string();
    assert_no_dangerous("error", &msg);
    assert_eq!(err.class(), "invalid_event_reference");
}
