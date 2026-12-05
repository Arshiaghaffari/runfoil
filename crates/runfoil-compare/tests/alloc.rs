//! Heap use of the baseline and fingerprint gates on hostile documents (RI-5): a document
//! that the format gate, the name checks or the collection limits reject is rejected without
//! building it in memory. Heap use of normalization, fingerprints and baseline creation for
//! one process with a long executable chain and many distinct operations: the role is shared,
//! not copied per operation or per canonical line.
//!
//! This binary installs a counting global allocator, so it holds a single test: parallel
//! tests would share the counters.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use runfoil_compare::{
    BaselineInput, BaselineLimits, CompareError, DocumentKind, MAX_BASELINE_BYTES,
    MAX_FINGERPRINT_BYTES, ManifestStatus, NormalizationOptions, create, fingerprint_normalized,
    normalize, parse_baseline, parse_fingerprint,
};
use runfoil_core::limits::AnalysisLimits;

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

/// `head` followed by `,"<key>":[<item>,<item>,...]}` grown to about `size` bytes.
fn padded(head: &str, key: &str, item: &str, size: usize) -> Vec<u8> {
    let mut doc = Vec::with_capacity(size + 64);
    doc.extend_from_slice(head.as_bytes());
    doc.extend_from_slice(format!(",\"{key}\":[{item}").as_bytes());
    while doc.len() < size {
        doc.push(b',');
        doc.extend_from_slice(item.as_bytes());
    }
    doc.extend_from_slice(b"]}");
    doc
}

const BASELINE_HEAD: &str =
    r#"{"format":"runfoil-baseline","format_version":1,"profile":"runfoil-norm/1""#;

#[test]
fn heap_bounds() {
    hostile_documents_are_rejected_without_materializing_them();
    long_roles_are_shared_not_copied_per_operation();
}

/// RI-4 residual: one process executes 32 programs whose chain is about 4 KiB, then opens
/// `OPS` distinct paths. Each open is a distinct behavior whose actor is that chain. Copying
/// the role per behavior (and again per canonical line, twice) costs more than 4 KiB per
/// operation on top of the bookkeeping of a behavior (about 1.5 KiB); sharing it keeps the
/// total below 3 KiB per operation.
fn long_roles_are_shared_not_copied_per_operation() {
    const OPS: usize = 4000;
    let mut text = String::new();
    for k in 0..32 {
        text.push_str(&format!(
            "1 execve(\"/d{k:02}{}/prog\", [\"x\"], 0x7ffd /* 0 vars */) = 0\n",
            "x".repeat(119)
        ));
    }
    for i in 0..OPS {
        text.push_str(&format!(
            "1 openat(AT_FDCWD, \"/tmp/f{i}\", O_RDONLY) = -1 ENOENT (No such file or directory)\n"
        ));
    }
    let doc =
        runfoil_strace::import_bytes(text.as_bytes(), &runfoil_strace::ImportOptions::default());
    let limits = AnalysisLimits::default();
    let rt = runfoil_runtime::reconstruct(&doc, &limits);
    let opts = NormalizationOptions::default();
    let role_bytes = 32 * 128;

    let (n, peak) = peak_during(|| normalize(&doc, &rt, &opts, &limits));
    assert_eq!(n.behaviors.len(), OPS + 32);
    assert!(n.behaviors.iter().any(|b| b.key.actor.len() >= role_bytes));
    assert!(
        peak < OPS * 3 * 1024,
        "normalize: {peak} heap bytes for {OPS} operations"
    );

    let (fp, peak) = peak_during(|| fingerprint_normalized(&n));
    assert_eq!(fp.behavior_count, u64::try_from(OPS + 32).unwrap());
    assert!(
        peak < OPS * 3 * 1024,
        "fingerprint: {peak} heap bytes for {OPS} operations"
    );

    let digest = "0".repeat(64);
    let input = BaselineInput {
        doc: &doc,
        runtime: &rt,
        evidence_sha256: &digest,
        manifest: ManifestStatus::Verified,
    };
    let (b, peak) = peak_during(|| create(&[input], "b", &opts, None, &limits));
    let b = b.unwrap();
    assert_eq!(b.behaviors.len(), OPS + 32);
    assert!(
        peak < OPS * 3 * 1024,
        "baseline create: {peak} heap bytes for {OPS} operations"
    );
}

fn hostile_documents_are_rejected_without_materializing_them() {
    let ten_mib = 10 << 20;

    // 1. A baseline padded with five million array elements under an unknown key (the
    //    reviewer's shape, at 10 MiB instead of 64 MiB): refused by the counting pass. A JSON
    //    tree of it would take about 32 bytes per element, 16 times the input.
    let doc = padded(BASELINE_HEAD, "pad", "0", ten_mib);
    assert!(doc.len() < MAX_BASELINE_BYTES);
    let (r, peak) = peak_during(|| parse_baseline(&doc));
    assert_eq!(
        r.unwrap_err(),
        CompareError::LimitExceeded {
            what: "baseline array elements",
            max: BaselineLimits::default().max_elements(),
        }
    );
    assert!(
        peak < doc.len() / 16,
        "padded baseline: {peak} heap bytes for {} input bytes",
        doc.len()
    );

    // 2. The same padding with an unsupported profile name: refused as unknown_profile by the
    //    same pass, at the same cost.
    let head = r#"{"format":"runfoil-baseline","format_version":1,"profile":"x""#;
    let doc = padded(head, "pad", "0", ten_mib);
    let (r, peak) = peak_during(|| parse_baseline(&doc));
    assert_eq!(r.unwrap_err().class(), "unknown_profile");
    assert!(
        peak < doc.len() / 16,
        "unknown profile: {peak} heap bytes for {} input bytes",
        doc.len()
    );

    // 3. `format_version` is a 10 MiB array: refused as malformed without building it.
    let doc = padded(
        r#"{"format":"runfoil-baseline""#,
        "format_version",
        "0",
        ten_mib,
    );
    let (r, peak) = peak_during(|| parse_baseline(&doc));
    assert!(
        matches!(
            r,
            Err(CompareError::Malformed {
                what: DocumentKind::Baseline,
                ..
            })
        ),
        "{r:?}"
    );
    assert!(
        peak < doc.len() / 16,
        "format_version array: {peak} heap bytes for {} input bytes",
        doc.len()
    );

    // 4. More behavior entries than the limit, each the cheapest object that parses: refused
    //    on the count, before any entry is built.
    let doc = padded(BASELINE_HEAD, "behaviors", "{}", ten_mib);
    let (r, peak) = peak_during(|| parse_baseline(&doc));
    assert_eq!(r.unwrap_err().class(), "limit_exceeded");
    assert!(
        peak < doc.len() / 16,
        "behavior entries: {peak} heap bytes for {} input bytes",
        doc.len()
    );

    // 5. A fingerprint whose `format_version` is an array filling the 1 MiB size limit.
    let doc = padded(
        r#"{"format":"runfoil-fingerprint""#,
        "format_version",
        "0",
        MAX_FINGERPRINT_BYTES - 16,
    );
    assert!(doc.len() <= MAX_FINGERPRINT_BYTES);
    let (r, peak) = peak_during(|| parse_fingerprint(&doc));
    assert!(
        matches!(
            r,
            Err(CompareError::Malformed {
                what: DocumentKind::Fingerprint,
                ..
            })
        ),
        "{r:?}"
    );
    assert!(
        peak < doc.len() / 16,
        "fingerprint format_version array: {peak} heap bytes for {} input bytes",
        doc.len()
    );
}
