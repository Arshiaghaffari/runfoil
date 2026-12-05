//! Checks that the committed seeds, dictionaries and limits still match the current crates.
//!
//! Run from `fuzz/` with `cargo +nightly test --lib`. A failure here usually means the seeds
//! are stale: regenerate them with `fuzz/make-seeds.sh --cli <release runfoil>`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use runfoil_core::limits::ParseLimits;
use runfoil_core::model::StopReason;
use runfoil_evidence::{
    ErrorClass, MAX_ARG_ELEMENTS, MAX_ARG_STRING_BYTES, build_manifest, parse_evidence,
    serialize_evidence, serialize_manifest, try_build_manifest, verify_bytes,
};
use runfoil_strace::{ImportOptions, import_bytes};

use super::*;

/// Largest input the CI fuzz job lets libFuzzer generate for `strace_import` and `pipeline`.
const STRACE_MAX_LEN: usize = 16384;

fn fuzz_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn seed(target: &str, name: &str) -> Vec<u8> {
    read(&fuzz_dir().join("seeds").join(target).join(name))
}

fn files(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_file())
        .collect();
    out.sort();
    out
}

fn verifies(evidence: &[u8], name: &str, manifest: &[u8], manifest_name: &str) -> bool {
    let report = verify_bytes(evidence, name, Some(manifest), Some(manifest_name));
    if !report.is_pass() {
        eprintln!("{name}: {:?}", report.errors);
    }
    report.is_pass()
}

#[test]
fn parse_limits_set_a_small_evidence_budget() {
    let limits = parse_limits();
    assert_eq!(limits.max_evidence_bytes, FUZZ_MAX_EVIDENCE_BYTES);
    assert!(limits.max_evidence_bytes < ParseLimits::default().max_evidence_bytes);
    assert_eq!(import_options().limits, limits);
}

#[test]
fn budget_seed_stops_on_the_evidence_budget_within_the_fuzzing_length() {
    let input = seed("strace_import", "evidence-budget.strace");
    assert!(input.len() <= STRACE_MAX_LEN, "{} bytes", input.len());
    let opts = import_options();
    let doc = import_bytes(&input, &opts);
    assert_eq!(
        doc.accounting.stop_reason,
        StopReason::LimitMaxEvidenceBytes
    );
    assert!(doc.accounting.truncated);
    assert!(
        doc.capture
            .completeness
            .reasons
            .iter()
            .any(|r| r == "limit_max_evidence_bytes")
    );
    let bytes = serialize_evidence(&doc);
    let len = u64::try_from(bytes.len()).unwrap();
    assert!(len <= FUZZ_MAX_EVIDENCE_BYTES, "{len} bytes");
    // Most of the budget is used: the stop is not caused by the fixed allowance alone.
    assert!(len > FUZZ_MAX_EVIDENCE_BYTES / 2, "{len} bytes");
    let manifest = serialize_manifest(&build_manifest(&bytes, &doc, "e.json"));
    assert!(verifies(
        &bytes,
        "e.json",
        &manifest,
        "e.json.manifest.json"
    ));
}

#[test]
fn small_events_reach_max_events_before_the_evidence_budget_within_the_fuzzing_length() {
    let limits = parse_limits();
    let n = usize::try_from(limits.max_events).unwrap() + 8;
    let input = "getpid() = 1\n".repeat(n);
    assert!(input.len() <= STRACE_MAX_LEN, "{} bytes", input.len());
    let doc = import_bytes(input.as_bytes(), &import_options());
    assert_eq!(doc.accounting.stop_reason, StopReason::LimitMaxEvents);
    assert_eq!(doc.events.len(), n - 8);
    let len = u64::try_from(serialize_evidence(&doc).len()).unwrap();
    assert!(len <= FUZZ_MAX_EVIDENCE_BYTES, "{len} bytes");
}

#[test]
fn reference_evidence_is_what_the_current_importer_writes() {
    let parsed = parse_evidence(REFERENCE_EVIDENCE).unwrap();
    let opts = ImportOptions {
        source_name: Some(REFERENCE_STRACE_NAME.to_string()),
        created_at: parsed.capture.created_at.clone(),
        ..ImportOptions::default()
    };
    let doc = import_bytes(REFERENCE_STRACE, &opts);
    assert_eq!(
        doc.capture.capture_id, parsed.capture.capture_id,
        "stale reference capture ID: regenerate the seeds"
    );
    assert!(
        serialize_evidence(&doc) == REFERENCE_EVIDENCE,
        "stale reference evidence: regenerate the seeds"
    );
}

#[test]
fn reference_bundle_verifies() {
    assert!(verifies(
        REFERENCE_EVIDENCE,
        REFERENCE_EVIDENCE_NAME,
        REFERENCE_MANIFEST,
        REFERENCE_MANIFEST_NAME
    ));
}

#[test]
fn every_cli_written_seed_bundle_verifies() {
    let manifests = fuzz_dir().join("seeds/manifest_parse");
    let mut checked = 0;
    for path in files(&fuzz_dir().join("seeds/evidence_parse")) {
        let name = path.file_name().unwrap().to_str().unwrap().to_string();
        let manifest_name = format!("{name}.manifest.json");
        let manifest = manifests.join(&manifest_name);
        if !manifest.exists() {
            continue;
        }
        assert!(
            verifies(&read(&path), &name, &read(&manifest), &manifest_name),
            "{name} does not verify: regenerate the seeds"
        );
        checked += 1;
    }
    assert!(checked >= 7, "only {checked} bundles found");
}

#[test]
fn schema_example_seeds_are_the_current_schema_examples() {
    let examples = fuzz_dir().join("../schemas/examples");
    for (target, example) in [
        ("evidence_parse", "evidence.v1.example.json"),
        ("manifest_parse", "manifest.v1.example.json"),
        ("baseline_parse", "baseline.v1.example.json"),
        ("fingerprint_parse", "fingerprint.v1.example.json"),
    ] {
        assert!(
            seed(target, "schema-example.json") == read(&examples.join(example)),
            "seeds/{target}/schema-example.json differs from schemas/examples/{example}: \
             regenerate the seeds"
        );
    }
    assert!(verifies(
        &seed("evidence_parse", "schema-example.json"),
        "evidence.v1.example.json",
        &seed("manifest_parse", "schema-example.json"),
        "manifest.v1.example.json"
    ));
}

/// The words `make-seeds.sh` puts in a dictionary: every object key and every string value
/// matching `^[a-z][a-z0-9_.-]{0,39}$`.
fn dictionary_words(v: &serde_json::Value, out: &mut BTreeSet<String>) {
    let mut stack = vec![v];
    while let Some(v) = stack.pop() {
        match v {
            serde_json::Value::Object(m) => {
                for (k, x) in m {
                    out.insert(k.clone());
                    stack.push(x);
                }
            }
            serde_json::Value::Array(a) => stack.extend(a.iter()),
            serde_json::Value::String(s) => {
                let b = s.as_bytes();
                let token = matches!(b.first(), Some(c) if c.is_ascii_lowercase())
                    && b.len() <= 40
                    && b.iter().all(|c| {
                        c.is_ascii_lowercase()
                            || c.is_ascii_digit()
                            || matches!(c, b'_' | b'.' | b'-')
                    });
                if token {
                    out.insert(s.clone());
                }
            }
            _ => {}
        }
    }
}

#[test]
fn dictionaries_hold_exactly_the_words_of_the_current_seeds() {
    for target in [
        "evidence_parse",
        "manifest_parse",
        "baseline_parse",
        "fingerprint_parse",
    ] {
        let mut expected = BTreeSet::new();
        for path in files(&fuzz_dir().join("seeds").join(target)) {
            let v: serde_json::Value = serde_json::from_slice(&read(&path)).unwrap();
            dictionary_words(&v, &mut expected);
        }
        let dict = read(&fuzz_dir().join("dicts").join(format!("{target}.dict")));
        let dict = String::from_utf8(dict).unwrap();
        let mut actual = BTreeSet::new();
        for line in dict
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let entry: String = serde_json::from_str(line).unwrap();
            let word = entry
                .strip_prefix('"')
                .and_then(|w| w.strip_suffix('"'))
                .unwrap_or_else(|| panic!("{target}.dict: unexpected entry {line}"));
            actual.insert(word.to_string());
        }
        assert!(
            actual == expected,
            "dicts/{target}.dict is stale: missing {:?}, extra {:?}",
            expected.difference(&actual).take(8).collect::<Vec<_>>(),
            actual.difference(&expected).take(8).collect::<Vec<_>>()
        );
    }
}

/// `data` with the first occurrence of `from` replaced by `to`.
fn replace_first(data: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let at = data
        .windows(from.len())
        .position(|w| w == from)
        .unwrap_or_else(|| panic!("{:?} not found", String::from_utf8_lossy(from)));
    [&data[..at], to, &data[at + from.len()..]].concat()
}

/// A boundary seed and how to shorten it by one array element or one byte.
struct CeilingSeed {
    name: &'static str,
    from: &'static [u8],
    to: &'static [u8],
    /// True for the element ceiling, false for the string ceiling.
    elements: bool,
}

#[test]
fn argument_ceiling_seeds_are_one_past_the_ceilings() {
    let cases = [
        CeilingSeed {
            name: "arg-elements-65537.json",
            from: b"\"A\",",
            to: b"",
            elements: true,
        },
        CeilingSeed {
            name: "arg-string-1mib-plus-1.json",
            from: b"aa",
            to: b"a",
            elements: false,
        },
        CeilingSeed {
            name: "arg-string-utf8-1mib-plus-1.json",
            from: "\u{e9}a".as_bytes(),
            to: "\u{e9}".as_bytes(),
            elements: false,
        },
    ];
    for c in cases {
        let name = c.name;
        let past = seed("evidence_parse", name);
        let err = parse_evidence(&past).expect_err(name);
        assert_eq!(err.class, ErrorClass::SchemaViolation, "{name}: {err:?}");
        let location = err.location.as_deref().unwrap_or_default();
        assert!(
            location.starts_with("/events/") && location.ends_with("/args"),
            "{name}: {err:?}"
        );
        let report = verify_bytes(&past, "e.json", None, None);
        assert!(report.has_class(ErrorClass::SchemaViolation), "{name}");

        // One element or byte less passes the ceiling.
        let at = replace_first(&past, c.from, c.to);
        let doc = parse_evidence(&at).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let at_ceiling = doc.events.iter().any(|e| {
            let ext = arg_extent(&e.args);
            if c.elements {
                ext.elements == MAX_ARG_ELEMENTS
            } else {
                ext.string_bytes == MAX_ARG_STRING_BYTES
            }
        });
        assert!(
            at_ceiling,
            "{name}: shortened document is not at the ceiling"
        );
        assert!(try_build_manifest(&at, &doc, "e.json").is_ok(), "{name}");
    }
}

#[test]
fn arg_extent_counts_nested_arrays_and_utf8_bytes() {
    let args = vec![
        Arg::Int { v: 1 },
        Arg::Array {
            v: vec![
                Arg::Struct {
                    v: vec![runfoil_core::Field {
                        k: Some("k".repeat(5)),
                        v: Arg::Flags {
                            v: vec!["A".to_string(); 7],
                        },
                    }],
                    truncated: false,
                },
                Arg::Str {
                    v: "\u{e9}".repeat(3),
                    truncated: false,
                },
            ],
            truncated: false,
        },
    ];
    assert_eq!(
        arg_extent(&args),
        ArgExtent {
            elements: 7,
            string_bytes: 6
        }
    );
    assert_eq!(arg_extent(&[]), ArgExtent::default());
}
