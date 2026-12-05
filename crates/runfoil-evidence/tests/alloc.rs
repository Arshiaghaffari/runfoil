//! Heap use of the evidence gate on hostile documents (RI-5): a document that the version
//! gate, the argument or list ceilings, or the persisted-limit checks reject is rejected
//! without building it in memory.
//!
//! This binary installs a counting global allocator, so it holds a single test: parallel
//! tests would share the counters.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use common::*;
use runfoil_core::model::Arg;
use runfoil_evidence::*;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn grew(bytes: usize) {
    let now = CURRENT.fetch_add(bytes, Ordering::Relaxed) + bytes;
    PEAK.fetch_max(now, Ordering::Relaxed);
}

fn shrank(bytes: usize) {
    CURRENT.fetch_sub(bytes, Ordering::Relaxed);
}

/// Forwards to the system allocator and keeps a running total of live bytes and its peak.
struct Counting;

// SAFETY: every method forwards to `System` with the caller's arguments unchanged, so the
// `GlobalAlloc` contract is the system allocator's; the counters are bookkeeping only and
// never influence what is returned.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller upholds `GlobalAlloc::alloc`'s contract for `layout`.
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            grew(layout.size());
        }
        p
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller upholds `GlobalAlloc::alloc_zeroed`'s contract for `layout`.
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() {
            grew(layout.size());
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` was returned by this allocator (that is, by `System`) for `layout`,
        // as the caller guarantees.
        unsafe { System.dealloc(ptr, layout) };
        shrank(layout.size());
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: `ptr` was returned by this allocator for `layout` and `new_size` is valid,
        // as the caller guarantees.
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            grew(new_size);
            shrank(layout.size());
        }
        p
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// Runs `f` and returns its result with the peak of live heap bytes above the level at the
/// start.
fn peak_during<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let start = CURRENT.load(Ordering::Relaxed);
    PEAK.store(start, Ordering::Relaxed);
    let out = f();
    (out, PEAK.load(Ordering::Relaxed).saturating_sub(start))
}

#[test]
fn hostile_documents_are_rejected_without_materializing_them() {
    // 1. `format_version` is a 10 MiB array of zeros: the gate must reject it as malformed
    //    without building a JSON value for the array (5 million elements).
    let mut bomb = Vec::with_capacity((10 << 20) + 64);
    bomb.extend_from_slice(b"{\"format\":\"runfoil-evidence\",\"format_version\":[0");
    while bomb.len() < 10 << 20 {
        bomb.extend_from_slice(b",0");
    }
    bomb.extend_from_slice(b"]}");
    let (r, peak) = peak_during(|| parse_evidence(&bomb));
    let e = r.unwrap_err();
    assert_eq!(e.class, ErrorClass::MalformedEvidence, "{e:?}");
    assert!(
        peak < bomb.len() / 16,
        "format_version bomb: {peak} heap bytes for {} input bytes",
        bomb.len()
    );

    // 2. A valid-looking document whose flag set has a million entries (past
    //    MAX_ARG_ELEMENTS): rejected as a schema violation before the typed parse would
    //    build a million strings.
    let mut doc = two_process_doc();
    doc.events[0].args = vec![Arg::Flags {
        v: vec!["A".into(); 1_000_000],
    }];
    let bytes = serde_json::to_vec(&doc).unwrap();
    drop(doc);
    let (r, peak) = peak_during(|| parse_evidence(&bytes));
    let e = r.unwrap_err();
    assert_eq!(e.class, ErrorClass::SchemaViolation, "{e:?}");
    assert_eq!(e.location.as_deref(), Some("/events/0/args"));
    assert!(
        peak < bytes.len() / 16,
        "flag set: {peak} heap bytes for {} input bytes",
        bytes.len()
    );

    // 3. The same check through the verifier (no manifest: integrity fails separately).
    let (r, peak) = peak_during(|| verify_bytes(&bytes, "e.json", None, None));
    assert!(r.has_class(ErrorClass::SchemaViolation), "{:#?}", r.errors);
    assert!(r.has_class(ErrorClass::MissingManifest), "{:#?}", r.errors);
    assert!(
        peak < bytes.len() / 4,
        "verify: {peak} heap bytes for {} input bytes",
        bytes.len()
    );

    // 4. Non-argument lists that the typed parse would build as one heap string per entry
    //    (each about ten times its JSON size): a million event notes, a million exec_events
    //    entries, a million completeness reasons. Each is rejected before the typed parse.
    type Edit = fn(&mut runfoil_core::model::EvidenceDocument);
    let cases: [(&str, Edit, ErrorClass, &str); 3] = [
        (
            "event notes",
            |d| d.events[0].notes = vec!["a".into(); 1_000_000],
            ErrorClass::SchemaViolation,
            "/events/0/notes",
        ),
        (
            "exec_events",
            |d| d.processes[0].exec_events = vec!["e1".into(); 1_000_000],
            ErrorClass::InconsistentMetadata,
            "/processes",
        ),
        (
            "completeness reasons",
            |d| d.capture.completeness.reasons = vec!["a".into(); 1_000_000],
            ErrorClass::SchemaViolation,
            "/capture/completeness/reasons",
        ),
    ];
    for (what, edit, class, location) in cases {
        let mut doc = two_process_doc();
        edit(&mut doc);
        let bytes = serde_json::to_vec(&doc).unwrap();
        drop(doc);
        let (r, peak) = peak_during(|| verify_bytes(&bytes, "e.json", None, None));
        let e = r
            .errors
            .iter()
            .find(|e| e.class == class)
            .unwrap_or_else(|| panic!("{what}: {:#?}", r.errors));
        assert_eq!(e.location.as_deref(), Some(location), "{what}");
        assert_eq!(
            r.structure.events, None,
            "{what}: the document was not built"
        );
        assert!(
            peak < bytes.len() / 4,
            "{what}: {peak} heap bytes for {} input bytes",
            bytes.len()
        );
    }

    // 5. Argument arrays within the hard ceiling but wider than the document's own
    //    limits.max_elements (every event a 65,536-entry flag set, max_elements 64): the
    //    persisted limit is checked before the typed parse builds a million strings.
    let mut doc = two_process_doc();
    assert_eq!(doc.limits.max_elements, 64);
    for ev in &mut doc.events {
        ev.args = vec![Arg::Flags {
            v: vec!["A".into(); MAX_ARG_ELEMENTS],
        }];
    }
    let bytes = serde_json::to_vec(&doc).unwrap();
    drop(doc);
    let (r, peak) = peak_during(|| verify_bytes(&bytes, "e.json", None, None));
    assert!(
        r.has_class(ErrorClass::InconsistentMetadata),
        "{:#?}",
        r.errors
    );
    assert_eq!(r.structure.events, None);
    assert!(
        peak < bytes.len() / 4,
        "wide flag sets: {peak} heap bytes for {} input bytes",
        bytes.len()
    );
}
