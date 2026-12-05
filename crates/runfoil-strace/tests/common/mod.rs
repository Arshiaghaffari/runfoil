//! Shared helpers for the integration tests.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use runfoil_core::ids;
use runfoil_core::limits::ParseLimits;
use runfoil_core::model::{Event, EvidenceDocument, Outcome, ParseQuality};
use runfoil_strace::{ImportOptions, import_bytes};

/// Dummy privacy marker used by every privacy test.
pub const SECRET: &str = "RUNFOIL_DUMMY_SECRET_7f3a9c";

/// Imports text with default options and checks structural invariants.
pub fn import(text: &str) -> EvidenceDocument {
    let doc = import_bytes(text.as_bytes(), &ImportOptions::default());
    check_invariants(&doc);
    doc
}

/// Imports text with custom limits and checks invariants.
pub fn import_with(text: &[u8], limits: ParseLimits) -> EvidenceDocument {
    let opts = ImportOptions {
        limits,
        ..ImportOptions::default()
    };
    let doc = import_bytes(text, &opts);
    check_invariants(&doc);
    doc
}

/// Path of an acceptance fixture.
pub fn fixture_path(name: &str) -> String {
    format!(
        "{}/../../fixtures/acceptance/{name}",
        env!("CARGO_MANIFEST_DIR")
    )
}

/// Reads an acceptance fixture.
pub fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(fixture_path(name)).expect("fixture readable")
}

/// The event whose source spans include `line`.
pub fn event_at_line(doc: &EvidenceDocument, line: u64) -> &Event {
    doc.events
        .iter()
        .find(|e| e.source.iter().any(|s| s.line == line))
        .unwrap_or_else(|| panic!("no event for line {line}"))
}

/// Single event of a one-line import.
pub fn only_event(text: &str) -> Event {
    let doc = import(text);
    assert_eq!(doc.events.len(), 1, "{text}");
    doc.events.into_iter().next().unwrap()
}

/// Checks every invariant the verifier relies on.
pub fn check_invariants(doc: &EvidenceDocument) {
    let a = &doc.accounting;
    assert_eq!(
        a.input_lines,
        a.blank_lines
            + a.lines_parsed
            + a.tracer_message_lines
            + a.lines_malformed
            + a.lines_dropped,
        "line accounting identity: {a:?}"
    );
    assert_eq!(a.events_total, doc.events.len() as u64);
    assert_eq!(
        a.events_complete + a.events_partial + a.events_unknown_syscall,
        a.events_total
    );
    let complete = doc
        .events
        .iter()
        .filter(|e| e.parse == ParseQuality::Complete)
        .count();
    let partial = doc
        .events
        .iter()
        .filter(|e| e.parse == ParseQuality::Partial)
        .count();
    assert_eq!(a.events_complete, complete as u64);
    assert_eq!(a.events_partial, partial as u64);
    assert_eq!(a.warnings_retained, doc.warnings.len() as u64);
    assert!(a.warnings_retained <= a.warnings_total);
    assert!(doc.warnings.len() as u64 <= u64::from(doc.limits.max_warnings));
    assert!(a.events_total <= doc.limits.max_events);
    assert_eq!(a.bytes_read, doc.capture.source.bytes);
    assert!(a.bytes_read <= doc.limits.max_input_bytes);
    assert!(ids::is_capture_id(&doc.capture.capture_id));
    assert_eq!(
        ids::derive_capture_id(
            &doc.capture.source.sha256,
            &doc.limits,
            &doc.capture.redaction
        )
        .as_deref(),
        Some(doc.capture.capture_id.as_str())
    );
    let reasons = &doc.capture.completeness.reasons;
    let mut sorted = reasons.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(&sorted, reasons, "reasons sorted and unique");
    for w in &doc.warnings {
        assert!(!w.code.is_empty());
        assert_eq!(
            runfoil_strace::warning_message(&w.code),
            Some(w.message.as_str()),
            "fixed warning message"
        );
    }

    let mut last_line = 0u64;
    let proc_ids: BTreeSet<&str> = doc.processes.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(proc_ids.len(), doc.processes.len(), "unique process ids");
    for (i, e) in doc.events.iter().enumerate() {
        assert_eq!(e.seq, i as u64 + 1);
        assert_eq!(e.id, ids::event_id(e.seq));
        assert!(!e.source.is_empty() && e.source.len() <= 2);
        let mut prev = 0;
        for s in &e.source {
            assert!(s.line > prev, "lines increase within an event");
            prev = s.line;
            assert!(s.byte_start <= s.byte_end);
            assert!(s.byte_end <= a.bytes_read);
        }
        // first spans are in source order
        assert!(e.source[0].line > last_line || i == 0);
        last_line = e.source[0].line;
        assert!(
            proc_ids.contains(e.process.as_str()),
            "event process exists"
        );
        if e.outcome == Outcome::Failed {
            assert!(e.errno().is_some(), "failed events carry errno");
        }
        let mut notes = e.notes.clone();
        notes.sort();
        notes.dedup();
        assert_eq!(notes.len(), e.notes.len());
    }
    let mut prev_first = 0u64;
    for (i, p) in doc.processes.iter().enumerate() {
        assert_eq!(p.id, ids::process_id(i as u64 + 1));
        let first = doc.event(&p.first_event).expect("first_event exists");
        assert!(
            first.seq > prev_first,
            "processes in order of first appearance"
        );
        prev_first = first.seq;
        assert_eq!(first.process, p.id);
        let last = doc.event(&p.last_event).expect("last_event exists");
        assert_eq!(last.process, p.id);
        assert!(last.seq >= first.seq);
        assert_eq!(p.tasks.first(), Some(&p.pid));
        for x in &p.exec_events {
            let ev = doc.event(x).expect("exec event exists");
            assert_eq!(ev.process, p.id);
        }
        if let Some(exit) = &p.exit {
            let ev = doc.event(&exit.event).expect("exit event exists");
            assert_eq!(ev.process, p.id);
        }
        if let Some(parent) = &p.parent.process {
            assert_ne!(parent, &p.id);
            assert!(proc_ids.contains(parent.as_str()));
            if let Some(pe) = &p.parent.event {
                let ev = doc.event(pe).expect("parent event exists");
                assert_eq!(&ev.process, parent);
            }
        } else {
            assert!(p.parent.event.is_none());
        }
    }
    // Serialization round-trips through the core model.
    let json = serde_json::to_string(doc).unwrap();
    let back: EvidenceDocument = serde_json::from_str(&json).unwrap();
    assert_eq!(&back, doc);
    assert_verifies(doc);
}

/// Requires `runfoil verify` to pass for the bundle the CLI would write for `doc`: the
/// version gate and argument ceilings, typed parsing, every structural relationship, the
/// derived capture ID and every argument within the document's own persisted limits.
pub fn assert_verifies(doc: &EvidenceDocument) {
    let evidence = runfoil_evidence::serialize_evidence(doc);
    let manifest = runfoil_evidence::build_manifest(&evidence, doc, "evidence.json");
    let manifest = runfoil_evidence::serialize_manifest(&manifest);
    let report = runfoil_evidence::verify_bytes(
        &evidence,
        "evidence.json",
        Some(&manifest),
        Some("evidence.json.manifest.json"),
    );
    assert!(
        report.is_pass(),
        "verify failed: {:?} (limits {:?})",
        report.errors,
        doc.limits
    );
}
