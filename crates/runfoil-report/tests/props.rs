//! Property tests: arbitrary untrusted text in finding fields and in the source name never
//! changes the structure of any output, never reaches it as a raw control or invisible
//! character, and survives JSON round trips unchanged.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use std::sync::OnceLock;

use common::*;
use proptest::prelude::*;
use runfoil_analysis::Diagnosis;
use runfoil_core::text::{escape_html, escape_markdown, sanitize_terminal};
use runfoil_report::{
    ReportContext, epoch_micros_to_rfc3339, export_jsonl, inspect, inspect_json, render_html,
    render_inspect_text, render_markdown, render_text, report_json,
};
use serde_json::Value;

/// Characters with a special meaning in at least one output format, plus controls and
/// invisible formatting characters.
const POOL: &[char] = &[
    '\n', '\r', '\t', '\0', '\u{1b}', '\u{7f}', '\u{85}', '\u{9b}', '\u{200b}', '\u{200e}',
    '\u{2028}', '\u{2029}', '\u{202e}', '\u{2066}', '\u{2069}', '\u{feff}', '<', '>', '&', '"',
    '\'', '`', '[', ']', '(', ')', '|', '#', '*', '_', '!', '\\', ':', '-', '=', '{', '}', ' ',
    'a', 'Z', '0', 'é', '中', '😀',
];

fn hostile() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![4 => prop::sample::select(POOL), 1 => any::<char>()],
        1..48,
    )
    .prop_map(|v| v.into_iter().collect())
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

fn base() -> &'static Bundle {
    static B: OnceLock<Bundle> = OnceLock::new();
    B.get_or_init(|| Bundle::from_text(&fixture("notewell-changed.strace")))
}

/// The evidence with `name` as source name, re-verified.
fn named(name: &str) -> Bundle {
    let mut doc = base().doc.clone();
    doc.capture.source.name = Some(name.to_string());
    Bundle::verified(doc)
}

fn with_payload(d: &Diagnosis, p: &str) -> Diagnosis {
    let mut d = d.clone();
    let f = &mut d.findings[0];
    f.title = p.to_string();
    f.statement = p.to_string();
    f.target = p.to_string();
    f.why_it_matters = p.to_string();
    f.alternatives[0] = p.to_string();
    f.next_steps[0] = p.to_string();
    f.symptoms[0].statement = p.to_string();
    if let Some(rc) = f.root_cause.as_mut() {
        rc.statement = p.to_string();
    }
    d
}

struct Outputs {
    text: String,
    md: String,
    html: String,
    json: String,
    export: String,
    inspect_text: String,
    inspect_json: String,
}

fn outputs(b: &Bundle, d: &Diagnosis) -> Outputs {
    let mut i = b.input();
    i.diagnosis = d;
    let ctx = ReportContext::new(i).unwrap();
    let summary = inspect(&ctx.input().evidence, None).unwrap();
    Outputs {
        text: render_text(&ctx),
        md: render_markdown(&ctx),
        html: render_html(&ctx),
        json: report_json(&ctx),
        export: export_jsonl(&ctx),
        inspect_text: render_inspect_text(&summary),
        inspect_json: inspect_json(&summary),
    }
}

impl Outputs {
    fn all(&self) -> [(&'static str, &str); 7] {
        [
            ("text", &self.text),
            ("markdown", &self.md),
            ("html", &self.html),
            ("json", &self.json),
            ("export", &self.export),
            ("inspect_text", &self.inspect_text),
            ("inspect_json", &self.inspect_json),
        ]
    }
}

/// Count of `|` not preceded by a backslash escape.
fn unescaped_pipes(s: &str) -> usize {
    let mut n = 0;
    let mut escaped = false;
    for c in s.chars() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '|' {
            n += 1;
        }
    }
    n
}

fn heading_lines(s: &str) -> Vec<&str> {
    s.lines().filter(|l| l.starts_with('#')).collect()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

    #[test]
    fn untrusted_text_cannot_change_structure(p in hostile(), n in hostile()) {
        let name: String = n.chars().filter(|c| *c != '/' && *c != '\0').collect();
        let name = if name.is_empty() { "x".to_string() } else { name };
        let neutral_bundle = named("x");
        let neutral = outputs(&neutral_bundle, &with_payload(&neutral_bundle.diagnosis, "x"));
        let b = named(&name);
        let out = outputs(&b, &with_payload(&b.diagnosis, &p));

        for ((kind, o), (_, n)) in out.all().iter().zip(neutral.all().iter()) {
            prop_assert!(!o.chars().any(dangerous), "{} carries a raw dangerous character", kind);
            prop_assert_eq!(o.lines().count(), n.lines().count(), "{} line count", kind);
        }
        // Markdown: same headings, same table cells, payload escaped where it is rendered.
        prop_assert_eq!(heading_lines(&out.md).len(), heading_lines(&neutral.md).len());
        prop_assert_eq!(unescaped_pipes(&out.md), unescaped_pipes(&neutral.md));
        let statement_line = format!("- **Statement:** {}\n", escape_markdown(&p));
        prop_assert!(out.md.contains(&statement_line));
        prop_assert!(!out.md.contains("]("));
        // HTML: same tags.
        prop_assert_eq!(out.html.matches('<').count(), neutral.html.matches('<').count());
        prop_assert_eq!(out.html.matches('>').count(), neutral.html.matches('>').count());
        prop_assert!(out.html.contains(&escape_html(&p)));
        // Terminal text: visible escapes.
        prop_assert!(out.text.contains(&sanitize_terminal(&p)));
        prop_assert!(out.inspect_text.contains(&sanitize_terminal(&name)));

        // JSON outputs decode to the original strings.
        let r: Value = serde_json::from_str(&out.json).unwrap();
        prop_assert_eq!(r["findings"]["items"][0]["statement"].as_str(), Some(p.as_str()));
        prop_assert_eq!(r["environment"]["source_name"].as_str(), Some(name.as_str()));
        let recs = jsonl(&out.export);
        prop_assert_eq!(recs[0]["source_name"].as_str(), Some(name.as_str()));
        let f = recs.iter().find(|r| r["record"] == "finding").unwrap();
        prop_assert_eq!(f["statement"].as_str(), Some(p.as_str()));
        prop_assert_eq!(f["target"].as_str(), Some(p.as_str()));
        let i: Value = serde_json::from_str(&out.inspect_json).unwrap();
        prop_assert_eq!(i["source_name"].as_str(), Some(name.as_str()));
        let prefix = "{\"schema\":\"runfoil-export/1\",\"record\":\"";
        prop_assert!(out.export.lines().all(|l| l.starts_with(prefix)), "export line prefix");
    }

    #[test]
    fn rfc3339_is_fixed_width_and_monotonic(
        a in 0i64..=253_402_300_799_999_999,
        b in 0i64..=253_402_300_799_999_999,
    ) {
        let (sa, sb) = (epoch_micros_to_rfc3339(a).unwrap(), epoch_micros_to_rfc3339(b).unwrap());
        prop_assert_eq!(sa.len(), 27);
        prop_assert!(sa.ends_with('Z'));
        prop_assert_eq!(a.cmp(&b), sa.cmp(&sb));
    }

    #[test]
    fn rfc3339_rejects_out_of_range(x in prop_oneof![i64::MIN..0i64, 253_402_300_800_000_000i64..=i64::MAX]) {
        prop_assert!(epoch_micros_to_rfc3339(x).is_none());
    }
}
