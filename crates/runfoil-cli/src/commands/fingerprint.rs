//! `runfoil fingerprint`.

use std::fmt;
use std::fs;
use std::io::Read;
use std::path::Path;

use runfoil_compare::{
    CompareError, DocumentKind, Fingerprint, MAX_FINGERPRINT_BYTES, NormalizationOptions,
    compare_fingerprints, fingerprint, parse_fingerprint, render_fingerprint_text,
};
use runfoil_core::io::read_bounded;
use runfoil_core::limits::AnalysisLimits;
use runfoil_core::version::FINGERPRINT_FORMAT;
use serde::de::{self, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::cli::{FingerprintArgs, TextJson};
use crate::error::{CliError, CompareContext, EXIT_DIFFERENCES, EXIT_OK};
use crate::load::{analyze, unverified_banner};
use crate::output::{harden_json_bytes, json_bytes, write_stdout};

/// Format name of the `--compare` JSON output.
pub const COMPARISON_FORMAT: &str = "runfoil-fingerprint-comparison";
/// Format version of the `--compare` JSON output.
pub const COMPARISON_FORMAT_VERSION: u32 = 1;

/// `runfoil-fingerprint-comparison/1`: both fingerprints and the verdict.
#[derive(Debug, Serialize)]
pub struct ComparisonDocument<'a> {
    /// Always [`COMPARISON_FORMAT`].
    pub format: &'static str,
    /// Always [`COMPARISON_FORMAT_VERSION`].
    pub format_version: u32,
    /// True when the digests are equal.
    pub equal: bool,
    /// True when either side is partial.
    pub coverage_limited: bool,
    /// Fingerprint of EVIDENCE.
    pub left: &'a Fingerprint,
    /// Fingerprint of OTHER.
    pub right: &'a Fingerprint,
}

/// Computes a fingerprint, or compares two (exit 1 when they differ).
pub fn run(args: &FingerprintArgs) -> Result<u8, CliError> {
    let a = &args.input;
    let limits = AnalysisLimits::default();
    let opts = args.norm.options();
    let an = analyze(
        &a.evidence,
        a.manifest.as_deref(),
        a.allow_unverified,
        &limits,
    )?;
    let left = fingerprint(&an.loaded.doc, &an.runtime, &opts, &limits);
    let mut banner = String::new();
    if an.is_unverified() {
        banner.push_str(&unverified_banner(&a.evidence));
    }
    let Some(other) = &args.compare else {
        let bytes = match args.format {
            TextJson::Json => harden_json_bytes(&left.to_json_bytes()),
            TextJson::Text => format!("{banner}{}", render_fingerprint_text(&left)).into_bytes(),
        };
        write_stdout(&bytes)?;
        return Ok(EXIT_OK);
    };
    let (right, right_unverified) = other_fingerprint(
        other,
        args.compare_manifest.as_deref(),
        a.allow_unverified,
        &opts,
        &limits,
    )?;
    if right_unverified {
        banner.push_str(&unverified_banner(other));
    }
    let cmp = compare_fingerprints(&left, &right)
        .map_err(|e| CliError::from_compare(&e, CompareContext::Compare))?;
    let bytes = match args.format {
        TextJson::Json => json_bytes(&ComparisonDocument {
            format: COMPARISON_FORMAT,
            format_version: COMPARISON_FORMAT_VERSION,
            equal: cmp.equal,
            coverage_limited: cmp.coverage_limited,
            left: &left,
            right: &right,
        })?,
        TextJson::Text => format!(
            "{banner}left   {}right  {}result {}{}\n",
            render_fingerprint_text(&left),
            render_fingerprint_text(&right),
            if cmp.equal { "EQUAL" } else { "DIFFERENT" },
            if cmp.coverage_limited {
                " (coverage-limited: at least one side is partial)"
            } else {
                ""
            }
        )
        .into_bytes(),
    };
    write_stdout(&bytes)?;
    Ok(if cmp.equal { EXIT_OK } else { EXIT_DIFFERENCES })
}

/// The fingerprint of OTHER: a saved fingerprint document is parsed (and checked), any
/// other file is loaded as evidence with verification. Returns whether OTHER was
/// unverified evidence.
fn other_fingerprint(
    path: &Path,
    manifest: Option<&Path>,
    allow_unverified: bool,
    opts: &NormalizationOptions,
    limits: &AnalysisLimits,
) -> Result<(Fingerprint, bool), CliError> {
    if manifest.is_none() {
        match peek_fingerprint_document(path) {
            Peek::Document(bytes) => {
                let fp = parse_fingerprint(&bytes)
                    .map_err(|e| CliError::from_compare(&e, CompareContext::ParseDocument))?;
                return Ok((fp, false));
            }
            Peek::TooLarge(len) => {
                let e = CompareError::TooLarge {
                    what: DocumentKind::Fingerprint,
                    bytes: usize::try_from(len).unwrap_or(usize::MAX),
                    max: MAX_FINGERPRINT_BYTES,
                };
                return Err(CliError::from_compare(&e, CompareContext::ParseDocument));
            }
            Peek::Evidence => {}
        }
    }
    let an = analyze(path, manifest, allow_unverified, limits)?;
    let unverified = an.is_unverified();
    Ok((
        fingerprint(&an.loaded.doc, &an.runtime, opts, limits),
        unverified,
    ))
}

/// Whether a document is a JSON object whose top-level `format` member is the string
/// `runfoil-fingerprint`. Deserialized by [`HeadVisitor`], which examines only that member.
struct FingerprintHead(bool);

impl<'de> Deserialize<'de> for FingerprintHead {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_map(HeadVisitor)
    }
}

/// Visits the top-level object: the value of `format` goes to [`FormatVisitor`], every
/// other member is skipped with [`IgnoredAny`] (checked for JSON syntax, never built). A
/// repeated `format` member is an error, as it is for the fingerprint parser's typed pass.
struct HeadVisitor;

impl<'de> Visitor<'de> for HeadVisitor {
    type Value = FingerprintHead;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<FingerprintHead, A::Error> {
        let mut format = None;
        while let Some(key) = map.next_key::<HeadKey>()? {
            match key {
                HeadKey::Format if format.is_some() => {
                    return Err(de::Error::duplicate_field("format"));
                }
                HeadKey::Format => format = Some(map.next_value::<FormatIsFingerprint>()?.0),
                HeadKey::Other => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(FingerprintHead(format.unwrap_or(false)))
    }
}

/// A top-level member name: `format` or any other (compared without being copied).
enum HeadKey {
    Format,
    Other,
}

impl<'de> Deserialize<'de> for HeadKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct KeyVisitor;

        impl Visitor<'_> for KeyVisitor {
            type Value = HeadKey;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a member name")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<HeadKey, E> {
                Ok(if v == "format" {
                    HeadKey::Format
                } else {
                    HeadKey::Other
                })
            }
        }

        d.deserialize_identifier(KeyVisitor)
    }
}

/// The value of `format`: true when it is the string `runfoil-fingerprint`.
struct FormatIsFingerprint(bool);

impl<'de> Deserialize<'de> for FormatIsFingerprint {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(FormatVisitor).map(FormatIsFingerprint)
    }
}

/// Classifies the value of `format`. A string is compared without being copied; any other
/// value (an array, an object, a number...) is skipped element by element with
/// [`IgnoredAny`], so a hostile `format` never becomes a `serde_json::Value` tree in memory.
struct FormatVisitor;

impl<'de> Visitor<'de> for FormatVisitor {
    type Value = bool;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<bool, E> {
        Ok(v == FINGERPRINT_FORMAT)
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_unit<E: de::Error>(self) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<bool, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(false)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(false)
    }
}

/// True when `bytes` are a JSON object whose top-level `format` is the string
/// `runfoil-fingerprint`. Only that member is examined; the rest of the document is checked
/// for JSON syntax and skipped without building it, so the memory used does not depend on
/// the document's shape. Invalid JSON, a top level that is not an object and a repeated
/// `format` member give `false`.
fn is_fingerprint_document(bytes: &[u8]) -> bool {
    serde_json::from_slice::<FingerprintHead>(bytes).is_ok_and(|h| h.0)
}

/// What OTHER of `fingerprint --compare` is, by [`peek_fingerprint_document`].
#[derive(Debug)]
enum Peek {
    /// A saved fingerprint document (its bytes).
    Document(Vec<u8>),
    /// A regular file over [`MAX_FINGERPRINT_BYTES`] (its size) that starts the way a
    /// fingerprint document does ([`starts_like_a_fingerprint`]).
    TooLarge(u64),
    /// Anything else: read as evidence.
    Evidence,
}

/// How many leading bytes of an oversized file [`starts_like_a_fingerprint`] examines.
const HEAD_BYTES: u64 = 4096;

/// Classifies `path`: a small regular file whose top-level `format` is
/// `runfoil-fingerprint` ([`is_fingerprint_document`]) is a document; a larger regular file
/// whose first member is `"format": "runfoil-fingerprint"` is a document over the size
/// limit; anything else is evidence.
fn peek_fingerprint_document(path: &Path) -> Peek {
    let max = u64::try_from(MAX_FINGERPRINT_BYTES).unwrap_or(u64::MAX);
    let Ok(meta) = fs::metadata(path) else {
        return Peek::Evidence;
    };
    if !meta.is_file() {
        return Peek::Evidence;
    }
    if meta.len() > max {
        let mut head = Vec::new();
        let read = fs::File::open(path)
            .and_then(|f| f.take(HEAD_BYTES).read_to_end(&mut head))
            .is_ok();
        return if read && starts_like_a_fingerprint(&head) {
            Peek::TooLarge(meta.len())
        } else {
            Peek::Evidence
        };
    }
    match read_bounded(path, max) {
        Ok(bytes) if is_fingerprint_document(&bytes) => Peek::Document(bytes),
        _ => Peek::Evidence,
    }
}

/// Whether `head` starts with `{"format":"runfoil-fingerprint"` (JSON whitespace allowed
/// between the tokens), the first member as this build writes it. Evidence starts with
/// `"format":"runfoil-evidence"`, so an oversized evidence file is never taken for one.
fn starts_like_a_fingerprint(head: &[u8]) -> bool {
    fn ws(s: &[u8]) -> &[u8] {
        let n = s
            .iter()
            .take_while(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
            .count();
        s.get(n..).unwrap_or_default()
    }
    let tokens: [&[u8]; 4] = [b"{", b"\"format\"", b":", b"\"runfoil-fingerprint\""];
    let mut s = head;
    for t in tokens {
        match ws(s).strip_prefix(t) {
            Some(rest) => s = rest,
            None => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peek_rejects_other_documents() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x.json");
        fs::write(&p, br#"{"format":"runfoil-evidence","format_version":1}"#).unwrap();
        assert!(matches!(peek_fingerprint_document(&p), Peek::Evidence));
        fs::write(&p, br#"{"format":"runfoil-fingerprint"}"#).unwrap();
        assert!(matches!(peek_fingerprint_document(&p), Peek::Document(_)));
        fs::write(&p, b"not json").unwrap();
        assert!(matches!(peek_fingerprint_document(&p), Peek::Evidence));
        assert!(matches!(
            peek_fingerprint_document(&dir.path().join("missing")),
            Peek::Evidence
        ));
        assert!(matches!(
            peek_fingerprint_document(dir.path()),
            Peek::Evidence
        ));
    }

    #[test]
    fn an_oversized_fingerprint_document_is_too_large_not_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("big.json");
        let pad = " ".repeat(MAX_FINGERPRINT_BYTES);
        let max = u64::try_from(MAX_FINGERPRINT_BYTES).unwrap();
        for (head, fingerprint) in [
            (
                r#"{"format":"runfoil-fingerprint","format_version":1"#,
                true,
            ),
            ("\n { \"format\" :\t\"runfoil-fingerprint\" ,", true),
            (r#"{"format":"runfoil-evidence","format_version":1"#, false),
            (
                r#"{"format_version":1,"format":"runfoil-fingerprint""#,
                false,
            ),
            (r#"{"format":"runfoil-fingerprint-comparison""#, false),
            ("not json", false),
        ] {
            fs::write(&p, format!("{head}{pad}}}")).unwrap();
            match peek_fingerprint_document(&p) {
                Peek::TooLarge(len) => {
                    assert!(fingerprint, "{head}");
                    assert!(len > max, "{head}");
                }
                Peek::Evidence => assert!(!fingerprint, "{head}"),
                Peek::Document(_) => panic!("{head}: an oversized file is never parsed"),
            }
        }
        // `starts_like_a_fingerprint` needs the whole first member.
        assert!(!starts_like_a_fingerprint(br#"{"format":"runfoil-finger"#));
        assert!(!starts_like_a_fingerprint(b""));
    }

    #[test]
    fn only_a_string_format_names_a_fingerprint() {
        assert!(is_fingerprint_document(
            br#"{"x":[1,{"y":2}],"format":"runfoil-fingerprint","z":null}"#
        ));
        assert!(is_fingerprint_document(
            br#"{"format":"runfoil-\u0066ingerprint"}"#
        ));
        for doc in [
            &br#"{"format":"runfoil-fingerprint-comparison"}"#[..],
            br#"{"format":["runfoil-fingerprint"]}"#,
            br#"{"format":{"runfoil-fingerprint":1}}"#,
            br#"{"format":1}"#,
            br#"{"format":-1.5e3}"#,
            br#"{"format":true}"#,
            br#"{"format":null}"#,
            br#"{"other":"runfoil-fingerprint"}"#,
            br#"["runfoil-fingerprint"]"#,
            br#""runfoil-fingerprint""#,
            br#"{"format":"runfoil-fingerprint","format":"runfoil-fingerprint"}"#,
            br#"{"format":"runfoil-fingerprint"} trailing"#,
            br#"{"format":"runfoil-fingerprint","x":[1,}"#,
            b"",
        ] {
            assert!(
                !is_fingerprint_document(doc),
                "{}",
                String::from_utf8_lossy(doc)
            );
        }
    }

    /// A 1 MiB document whose `format` is one large array (and one deeply nested array) is
    /// skipped, not built, and is not taken for a fingerprint.
    #[test]
    fn a_large_non_string_format_is_skipped() {
        let max = MAX_FINGERPRINT_BYTES;
        let n = (max - 64) / 2;
        let doc = format!(
            "{{\"format\":[{}0],\"format_version\":1}}",
            "0,".repeat(n - 1)
        );
        assert!(doc.len() <= max, "{}", doc.len());
        assert!(!is_fingerprint_document(doc.as_bytes()));
        let deep = format!("{{\"format\":{}{}}}", "[".repeat(100), "]".repeat(100));
        assert!(!is_fingerprint_document(deep.as_bytes()));
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("big.json");
        fs::write(&p, &doc).unwrap();
        assert!(matches!(peek_fingerprint_document(&p), Peek::Evidence));
    }
}
