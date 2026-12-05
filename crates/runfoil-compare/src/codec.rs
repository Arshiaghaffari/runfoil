//! JSON serialization and the version gate shared by persisted compare documents.
//!
//! The gate reads a document in one streaming pass that builds nothing but a few short
//! header values: `format`, `format_version`, `profile`, `algorithm`, the element counts of
//! the top-level `sources` and `behaviors` arrays and the number of array elements in the
//! whole document. Every other value is skipped (but still syntax-checked). Callers check
//! names and counts against their limits before the typed deserialization builds anything,
//! so a padded or oversized document is refused at about the cost of reading it.

use std::fmt;

use runfoil_core::text::truncate_bytes;
use serde::Serialize;
use serde::de::{
    self, DeserializeOwned, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess,
    Visitor,
};

use crate::error::{CompareError, DocumentKind, clean};

/// Pretty-printed, hardened UTF-8 JSON ([`runfoil_core::json::to_pretty_bytes`]: two-space
/// indent, LF newlines, every terminal-dangerous character other than the structural line
/// feed written as a `\uXXXX` escape) followed by exactly one `\n`.
///
/// The compare documents contain no maps with non-string keys and no floats, so
/// serialization cannot fail; should it ever fail, an empty vector is returned (an empty
/// file never parses).
pub(crate) fn to_json_bytes<T: Serialize>(v: &T) -> Vec<u8> {
    runfoil_core::json::to_pretty_bytes(v).unwrap_or_default()
}

/// Longest string the gate keeps from a header field. A longer value cannot equal a
/// supported name; its first bytes are kept for the error message only.
const MAX_HEADER_TEXT_BYTES: usize = 256;

/// A header field as found in the document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Scalar {
    /// A string. At most [`MAX_HEADER_TEXT_BYTES`] are kept; `complete` is false when the
    /// value was longer.
    Str {
        /// The (possibly cut) text.
        text: String,
        /// False when the value was cut.
        complete: bool,
    },
    /// A non-negative integer.
    UInt(u64),
    /// Any other JSON value (negative or fractional number, boolean, null, array, object).
    Other,
}

/// Result of checking a name field (`profile`, `algorithm`) against the supported name.
pub(crate) enum NameCheck {
    /// The field is a string equal to the supported name.
    Supported,
    /// The field is a different string (sanitized, bounded for an error message).
    Unsupported(String),
    /// The field is missing or not a string.
    Missing,
}

/// What the gate learned about a document without building it.
#[derive(Debug, Default)]
pub(crate) struct Header {
    /// Top-level `format` (last occurrence).
    pub(crate) format: Option<Scalar>,
    /// Top-level `format_version` (last occurrence).
    pub(crate) format_version: Option<Scalar>,
    /// Top-level `profile` (last occurrence).
    pub(crate) profile: Option<Scalar>,
    /// Top-level `algorithm` (last occurrence).
    pub(crate) algorithm: Option<Scalar>,
    /// Elements of the top-level `sources` array (the largest when the key repeats).
    pub(crate) sources: u64,
    /// Elements of the top-level `behaviors` array (the largest when the key repeats).
    pub(crate) behaviors: u64,
    /// Array elements anywhere in the document.
    pub(crate) elements: u64,
}

impl Header {
    /// Checks a name field against the supported name.
    pub(crate) fn check_name(field: Option<&Scalar>, supported: &str) -> NameCheck {
        match field {
            Some(Scalar::Str { text, complete }) if *complete && text == supported => {
                NameCheck::Supported
            }
            Some(Scalar::Str { text, .. }) => NameCheck::Unsupported(clean(text)),
            _ => NameCheck::Missing,
        }
    }
}

/// Checks size, JSON syntax and the `format`/`format_version` gate before any typed
/// deserialization. Returns the header for further gate checks (names and counts).
pub(crate) fn gate(
    bytes: &[u8],
    what: DocumentKind,
    format: &str,
    version: u32,
    max_bytes: usize,
) -> Result<Header, CompareError> {
    if bytes.len() > max_bytes {
        return Err(CompareError::TooLarge {
            what,
            bytes: bytes.len(),
            max: max_bytes,
        });
    }
    let header = match read_header(bytes) {
        Ok(Some(h)) => h,
        Ok(None) => {
            return Err(CompareError::Malformed {
                what,
                detail: "top level is not an object".into(),
            });
        }
        Err(e) => {
            return Err(CompareError::Malformed {
                what,
                detail: format!(
                    "invalid JSON ({}, line {}, column {})",
                    e.classify_name(),
                    e.line(),
                    e.column()
                ),
            });
        }
    };
    match Header::check_name(header.format.as_ref(), format) {
        NameCheck::Supported => {}
        NameCheck::Unsupported(found) => {
            return Err(CompareError::UnsupportedFormat { what, found });
        }
        NameCheck::Missing => {
            return Err(CompareError::Malformed {
                what,
                detail: "missing or non-string \"format\"".into(),
            });
        }
    }
    let Some(Scalar::UInt(found_version)) = header.format_version else {
        return Err(CompareError::Malformed {
            what,
            detail: "missing or non-integer \"format_version\"".into(),
        });
    };
    if found_version != u64::from(version) {
        return Err(CompareError::UnsupportedVersion {
            what,
            found: found_version,
        });
    }
    Ok(header)
}

/// Typed deserialization (unknown and duplicate fields rejected) → schema violation. The
/// detail names the error kind and position only; it never contains input text.
pub(crate) fn typed<T: DeserializeOwned>(
    bytes: &[u8],
    what: DocumentKind,
) -> Result<T, CompareError> {
    serde_json::from_slice(bytes).map_err(|e| CompareError::SchemaViolation {
        what,
        detail: describe_serde_error(&e),
    })
}

/// Describes a serde_json error without echoing input text. serde_json messages quote
/// offending values and unknown keys, so only the error kind is kept (plus a field name of
/// the format itself for a missing or duplicate field) together with line and column.
pub(crate) fn describe_serde_error(e: &serde_json::Error) -> String {
    use serde_json::error::Category;
    let msg = e.to_string();
    // A field name quoted by serde_derive for missing/duplicate fields comes from the
    // format's own struct definitions; anything else is not shown.
    let schema_field = || -> Option<&str> {
        let start = msg.find('`')?;
        let rest = msg.get(start + 1..)?;
        let end = rest.find('`')?;
        let name = rest.get(..end)?;
        let ok = !name.is_empty()
            && name.len() <= 40
            && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
        ok.then_some(name)
    };
    let kind = match e.classify() {
        Category::Syntax | Category::Io => "not valid JSON".to_string(),
        Category::Eof => "unexpected end of input".to_string(),
        Category::Data => {
            if msg.starts_with("missing field") {
                match schema_field() {
                    Some(f) => format!("missing required field `{f}`"),
                    None => "missing a required field".to_string(),
                }
            } else if msg.starts_with("duplicate field") {
                match schema_field() {
                    Some(f) => format!("duplicate field `{f}`"),
                    None => "a duplicate field".to_string(),
                }
            } else if msg.starts_with("unknown field") {
                "a field that is not part of the format".to_string()
            } else if msg.starts_with("unknown variant") {
                "an unrecognized enumeration value".to_string()
            } else if msg.starts_with("invalid type") {
                "a value of the wrong JSON type".to_string()
            } else if msg.starts_with("invalid value") {
                "an out-of-range or invalid value".to_string()
            } else if msg.starts_with("invalid length") {
                "an array of the wrong length".to_string()
            } else {
                "a value that does not match the expected structure".to_string()
            }
        }
    };
    format!("{kind} (line {}, column {})", e.line(), e.column())
}

/// Reads the header in one streaming pass. `Ok(None)` when the top level is not an object.
fn read_header(bytes: &[u8]) -> Result<Option<Header>, serde_json::Error> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let header = (&mut de).deserialize_any(HeaderVisitor)?;
    de.end()?;
    Ok(header)
}

/// Top-level keys the gate looks at.
enum Key {
    Format,
    FormatVersion,
    Profile,
    Algorithm,
    Sources,
    Behaviors,
    Other,
}

impl<'de> de::Deserialize<'de> for Key {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct KeyVisitor;
        impl Visitor<'_> for KeyVisitor {
            type Value = Key;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object key")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Key, E> {
                Ok(match v {
                    "format" => Key::Format,
                    "format_version" => Key::FormatVersion,
                    "profile" => Key::Profile,
                    "algorithm" => Key::Algorithm,
                    "sources" => Key::Sources,
                    "behaviors" => Key::Behaviors,
                    _ => Key::Other,
                })
            }
        }
        d.deserialize_identifier(KeyVisitor)
    }
}

/// Visits the top-level value: an object yields a [`Header`]; anything else is skipped.
struct HeaderVisitor;

impl<'de> Visitor<'de> for HeaderVisitor {
    type Value = Option<Header>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        let mut elements = 0u64;
        Skip {
            elements: &mut elements,
        }
        .visit_seq(seq)?;
        Ok(None)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut h = Header::default();
        while let Some(key) = map.next_key::<Key>()? {
            let elements = &mut h.elements;
            match key {
                Key::Format => h.format = Some(map.next_value_seed(ScalarSeed { elements })?),
                Key::FormatVersion => {
                    h.format_version = Some(map.next_value_seed(ScalarSeed { elements })?);
                }
                Key::Profile => h.profile = Some(map.next_value_seed(ScalarSeed { elements })?),
                Key::Algorithm => {
                    h.algorithm = Some(map.next_value_seed(ScalarSeed { elements })?);
                }
                Key::Sources => {
                    let n = map.next_value_seed(Skip { elements })?;
                    h.sources = h.sources.max(n);
                }
                Key::Behaviors => {
                    let n = map.next_value_seed(Skip { elements })?;
                    h.behaviors = h.behaviors.max(n);
                }
                Key::Other => {
                    map.next_value_seed(Skip { elements })?;
                }
            }
        }
        Ok(Some(h))
    }
}

/// Skips one JSON value without building it, adding the array elements inside it (at any
/// depth) to `elements`. Its value is the number of direct elements when the skipped value
/// is an array, else 0. Nesting depth is bounded by serde_json's recursion limit.
struct Skip<'a> {
    elements: &'a mut u64,
}

impl<'de> DeserializeSeed<'de> for Skip<'_> {
    type Value = u64;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<u64, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Skip<'_> {
    type Value = u64;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<u64, E> {
        Ok(0)
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<u64, E> {
        Ok(0)
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<u64, E> {
        Ok(0)
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<u64, E> {
        Ok(0)
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<u64, E> {
        Ok(0)
    }
    fn visit_unit<E: de::Error>(self) -> Result<u64, E> {
        Ok(0)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<u64, A::Error> {
        let elements = self.elements;
        let mut direct = 0u64;
        while seq
            .next_element_seed(Skip {
                elements: &mut *elements,
            })?
            .is_some()
        {
            direct = direct.saturating_add(1);
            *elements = elements.saturating_add(1);
        }
        Ok(direct)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<u64, A::Error> {
        let elements = self.elements;
        while map.next_key::<IgnoredAny>()?.is_some() {
            map.next_value_seed(Skip {
                elements: &mut *elements,
            })?;
        }
        Ok(0)
    }
}

/// Reads a header field as a [`Scalar`]; arrays and objects are skipped (and counted).
struct ScalarSeed<'a> {
    elements: &'a mut u64,
}

impl<'de> DeserializeSeed<'de> for ScalarSeed<'_> {
    type Value = Scalar;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Scalar, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for ScalarSeed<'_> {
    type Value = Scalar;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Scalar, E> {
        Ok(Scalar::Other)
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Scalar, E> {
        Ok(u64::try_from(v).map_or(Scalar::Other, Scalar::UInt))
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Scalar, E> {
        Ok(Scalar::UInt(v))
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Scalar, E> {
        Ok(Scalar::Other)
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Scalar, E> {
        let text = truncate_bytes(v, MAX_HEADER_TEXT_BYTES);
        Ok(Scalar::Str {
            complete: text.len() == v.len(),
            text: text.to_string(),
        })
    }
    fn visit_unit<E: de::Error>(self) -> Result<Scalar, E> {
        Ok(Scalar::Other)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Scalar, A::Error> {
        Skip {
            elements: self.elements,
        }
        .visit_seq(seq)?;
        Ok(Scalar::Other)
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Scalar, A::Error> {
        Skip {
            elements: self.elements,
        }
        .visit_map(map)?;
        Ok(Scalar::Other)
    }
}

/// Short name of a serde_json error category (never contains input text).
trait ClassifyName {
    fn classify_name(&self) -> &'static str;
}

impl ClassifyName for serde_json::Error {
    fn classify_name(&self) -> &'static str {
        match self.classify() {
            serde_json::error::Category::Io => "read error",
            serde_json::error::Category::Syntax => "syntax error",
            serde_json::error::Category::Data => "data error",
            serde_json::error::Category::Eof => "unexpected end of input",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_order() {
        let ok = br#"{"format":"x","format_version":1}"#;
        assert!(gate(ok, DocumentKind::Baseline, "x", 1, 1024).is_ok());
        let e = gate(ok, DocumentKind::Baseline, "x", 1, 3).err();
        assert!(matches!(e, Some(CompareError::TooLarge { .. })));
        let e = gate(b"{", DocumentKind::Baseline, "x", 1, 1024).err();
        assert!(matches!(e, Some(CompareError::Malformed { .. })));
        let e = gate(b"[]", DocumentKind::Baseline, "x", 1, 1024).err();
        assert!(matches!(e, Some(CompareError::Malformed { .. })));
        let e = gate(
            br#"{"format_version":1}"#,
            DocumentKind::Baseline,
            "x",
            1,
            1024,
        )
        .err();
        assert!(matches!(e, Some(CompareError::Malformed { .. })));
        let e = gate(
            br#"{"format":"y","format_version":1}"#,
            DocumentKind::Baseline,
            "x",
            1,
            1024,
        )
        .err();
        assert!(matches!(e, Some(CompareError::UnsupportedFormat { .. })));
        let e = gate(
            br#"{"format":"x","format_version":"1"}"#,
            DocumentKind::Baseline,
            "x",
            1,
            1024,
        )
        .err();
        assert!(matches!(e, Some(CompareError::Malformed { .. })));
        let e = gate(
            br#"{"format":"x","format_version":2}"#,
            DocumentKind::Baseline,
            "x",
            1,
            1024,
        )
        .err();
        assert!(matches!(
            e,
            Some(CompareError::UnsupportedVersion { found: 2, .. })
        ));
    }

    #[test]
    fn gate_rejects_wrong_shapes_and_bad_syntax_anywhere() {
        let g = |b: &[u8]| gate(b, DocumentKind::Baseline, "x", 1, 1 << 20).map(|_| ());
        for bad in [
            &br#"{"format":"x","format_version":-1}"#[..],
            br#"{"format":"x","format_version":1.0}"#,
            br#"{"format":"x","format_version":[1]}"#,
            br#"{"format":"x","format_version":{"v":1}}"#,
            br#"{"format":["x"],"format_version":1}"#,
            br#"{"format":null,"format_version":1}"#,
        ] {
            assert!(
                matches!(g(bad), Err(CompareError::Malformed { .. })),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        // Syntax errors after the header, trailing data and excessive nesting are caught by
        // the same pass.
        for bad in [
            &br#"{"format":"x","format_version":1,"pad":[1,2,}"#[..],
            br#"{"format":"x","format_version":1} trailing"#,
        ] {
            assert!(matches!(g(bad), Err(CompareError::Malformed { .. })));
        }
        let deep = format!(
            r#"{{"format":"x","format_version":1,"pad":{}{}}}"#,
            "[".repeat(200),
            "]".repeat(200)
        );
        assert!(matches!(
            g(deep.as_bytes()),
            Err(CompareError::Malformed { .. })
        ));
        // Duplicate header keys: the last occurrence decides (typed parsing then rejects the
        // duplicate as a schema violation).
        assert!(g(br#"{"format":"y","format":"x","format_version":1}"#).is_ok());
    }

    #[test]
    fn header_counts_arrays_without_building_them() {
        let doc = br#"{"format":"x","format_version":1,"profile":"p",
            "sources":[{"a":[1,2]},{}],"behaviors":[1,2,3],"behaviors":[4],
            "pad":[[0,0],[0]]}"#;
        let h = gate(doc, DocumentKind::Baseline, "x", 1, 1 << 20).unwrap();
        assert_eq!(h.sources, 2);
        // The largest occurrence of a repeated key is kept.
        assert_eq!(h.behaviors, 3);
        // sources 2 + a 2 + behaviors 3 + 1 + pad 2 + 2 + 1.
        assert_eq!(h.elements, 13);
        assert!(matches!(
            Header::check_name(h.profile.as_ref(), "p"),
            NameCheck::Supported
        ));
        assert!(matches!(
            Header::check_name(h.algorithm.as_ref(), "p"),
            NameCheck::Missing
        ));
    }

    #[test]
    fn long_names_are_cut_and_never_match() {
        let long = "p".repeat(MAX_HEADER_TEXT_BYTES + 10);
        let doc = format!(r#"{{"format":"x","format_version":1,"profile":"{long}"}}"#);
        let h = gate(doc.as_bytes(), DocumentKind::Baseline, "x", 1, 1 << 20).unwrap();
        match Header::check_name(h.profile.as_ref(), &long) {
            NameCheck::Unsupported(found) => assert!(found.len() <= MAX_HEADER_TEXT_BYTES + 4),
            _ => panic!("a cut name must not match"),
        }
        match h.profile {
            Some(Scalar::Str { text, complete }) => {
                assert!(!complete);
                assert_eq!(text.len(), MAX_HEADER_TEXT_BYTES);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn schema_errors_never_echo_input_values() {
        #[derive(serde::Deserialize, Debug)]
        #[serde(deny_unknown_fields)]
        struct T {
            flag: bool,
            kind: Kind,
        }
        #[derive(serde::Deserialize, Debug)]
        #[serde(rename_all = "snake_case")]
        enum Kind {
            A,
        }
        let ok: T = typed(br#"{"flag":true,"kind":"a"}"#, DocumentKind::Baseline).unwrap();
        assert!(ok.flag && matches!(ok.kind, Kind::A));
        let marker = "MARKER_NOT_TO_ECHO_1";
        for (input, kind) in [
            (
                format!(r#"{{"flag":"{marker}\u001b[2J","kind":"a"}}"#),
                "wrong JSON type",
            ),
            (
                format!(r#"{{"flag":true,"kind":"{marker}"}}"#),
                "unrecognized enumeration value",
            ),
            (
                format!(r#"{{"flag":true,"kind":"a","{marker}":1}}"#),
                "not part of the format",
            ),
            (
                r#"{"kind":"a"}"#.to_string(),
                "missing required field `flag`",
            ),
            (
                r#"{"flag":true,"flag":false,"kind":"a"}"#.to_string(),
                "duplicate field `flag`",
            ),
        ] {
            let e = typed::<T>(input.as_bytes(), DocumentKind::Baseline).unwrap_err();
            let CompareError::SchemaViolation { detail, .. } = &e else {
                panic!("{e:?}");
            };
            assert!(detail.contains(kind), "{detail}");
            assert!(detail.contains("line 1, column"), "{detail}");
            assert!(!e.to_string().contains(marker), "{e}");
            assert!(!e.to_string().contains("\\u{1b}"), "{e}");
        }
    }

    #[test]
    fn json_bytes_end_with_one_newline_and_are_hardened() {
        let b = to_json_bytes(&serde_json::json!({"a": 1}));
        assert!(b.ends_with(b"}\n"));
        assert!(!b.ends_with(b"\n\n"));
        let raw = "/bin/\u{202e}gpj.exe\u{200b}\u{9b}\u{feff}\u{E0041}";
        let b = to_json_bytes(&serde_json::json!({ "target": raw }));
        let text = String::from_utf8(b.clone()).unwrap();
        assert!(
            text.chars()
                .all(|c| c == '\n' || !runfoil_core::text::is_dangerous(c)),
            "{text:?}"
        );
        let back: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(back["target"], raw);
    }
}
