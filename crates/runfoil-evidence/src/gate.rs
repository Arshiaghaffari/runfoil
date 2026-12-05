//! The version gate and the evidence shape scan: one streaming pass over the JSON that runs
//! before any typed deserialization and never materializes a value of unbounded size.
//!
//! * `format` and `format_version` are classified by a small visitor. A string longer than
//!   [`MAX_GATE_STRING_BYTES`], an array or an object in either field is skipped with
//!   serde's `IgnoredAny`, so a huge value costs no memory.
//! * In an evidence document, the fields whose typed form could be much larger than their
//!   JSON text are walked without building anything (every other field is skipped with
//!   `IgnoredAny`):
//!   - inside each event, the `args` subtree is checked against the format's hard ceilings
//!     ([`MAX_ARG_ELEMENTS`] elements per JSON array, [`MAX_ARG_STRING_BYTES`] decoded bytes
//!     per string), and `notes` against [`MAX_EVENT_NOTES`] entries of at most 64 bytes;
//!   - `capture.completeness.reasons` against [`MAX_COMPLETENESS_REASONS`] entries of at
//!     most 64 bytes, `capture.live.argv` against [`MAX_LIVE_ARGV_ELEMENTS`] and
//!     `capture.live.tracer_options` against [`MAX_LIVE_TRACER_OPTIONS`] entries;
//!   - `events`, `processes`, `warnings` and every process's `exec_events` are counted, the
//!     widest JSON array inside any event's `args` is measured, and the `limits` fields
//!     `max_events`, `max_processes`, `max_warnings` and `max_elements` are read. After the
//!     pass, a document holding more events, processes or warnings than its own limits,
//!     an argument array wider than its own `max_elements`, or more `exec_events` entries
//!     than events (each entry names a distinct exec record) is rejected as
//!     `inconsistent_metadata` (the same finding structural validation would report after
//!     the typed parse), so the typed parse never materializes such a document.
//!
//!   The first ceiling violation is recorded (argument ceilings first, then the other
//!   ceilings, then the persisted-limit checks) and the rest of the document is still
//!   scanned, so the version gate keeps its precedence: a document that fails the gate is
//!   reported as malformed or unsupported, not as a schema violation.
//!
//! JSON nesting is bounded by `serde_json`'s recursion limit (128), which applies to this
//! pass as well.

use std::fmt;

use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::error::Category;

use crate::error::{ErrorClass, VerifyError};

/// Hard ceiling on the elements of any JSON array inside an event's `args` (the argument
/// list itself, `array`/`struct` members, `call` arguments and `flags` names). Larger
/// arrays are rejected as `schema_violation` before typed deserialization, whatever the
/// document's own `limits.max_elements` says. The default `max_elements` is 64.
///
/// Defined from [`runfoil_core::limits::MAX_ARG_ELEMENTS`] (65,536), the ceiling to which
/// importers lower `max_elements` ([`runfoil_core::limits::ParseLimits::clamped`]), so the
/// writer and the verifier share one value.
pub const MAX_ARG_ELEMENTS: usize = runfoil_core::limits::MAX_ARG_ELEMENTS as usize;

/// Hard ceiling on the decoded UTF-8 length, in bytes, of any JSON string inside an event's
/// `args`. Longer strings are rejected as `schema_violation` before typed deserialization.
/// It is far above what an import can write with the default `limits.max_string_bytes`
/// (4096 decoded bytes, 8192 hex digits for a `bytes` argument).
///
/// Defined from [`runfoil_core::limits::MAX_ARG_STRING_BYTES`] (1 MiB), the ceiling to
/// which importers lower `max_string_bytes`
/// ([`runfoil_core::limits::ParseLimits::clamped`]), so the writer and the verifier share
/// one value.
pub const MAX_ARG_STRING_BYTES: usize = runfoil_core::limits::MAX_ARG_STRING_BYTES as usize;

/// Container nesting ceiling for arguments, equal to the strace parser's
/// `HARD_MAX_NESTING`: the effective nesting limit of a document is
/// `min(limits.max_nesting, MAX_ARG_NESTING)`.
pub const MAX_ARG_NESTING: u32 = 30;

/// Most notes an event may carry: the format defines
/// [`EVENT_NOTE_CODES`](crate::EVENT_NOTE_CODES)`.len()` note codes and an event lists each
/// at most once. More notes, or a note longer than 64 bytes, are rejected as
/// `schema_violation` before typed deserialization.
pub const MAX_EVENT_NOTES: usize = crate::structure::EVENT_NOTE_CODES.len();

/// Most entries `capture.completeness.reasons` may hold (the importer defines 18 reason
/// codes). More entries, or an entry longer than 64 bytes, are rejected as
/// `schema_violation` before typed deserialization.
pub const MAX_COMPLETENESS_REASONS: usize = 64;

/// Most entries `capture.live.argv` may hold (a live capture records at most 1,025: 1,024
/// elements and one marker counting the rest). More are rejected as `schema_violation`
/// before typed deserialization.
pub const MAX_LIVE_ARGV_ELEMENTS: usize = 4096;

/// Most entries `capture.live.tracer_options` may hold. More are rejected as
/// `schema_violation` before typed deserialization.
pub const MAX_LIVE_TRACER_OPTIONS: usize = 256;

/// Longest machine-readable code (`^[a-z][a-z0-9_]{0,63}$`).
const MAX_CODE_BYTES: usize = 64;

/// Longest `format` string the gate keeps for comparison; longer strings can never equal a
/// format name and are classified without being copied.
const MAX_GATE_STRING_BYTES: usize = 64;

/// Parameters of a version gate.
pub(crate) struct GateSpec {
    pub(crate) what: &'static str,
    pub(crate) format: &'static str,
    pub(crate) version: u64,
    pub(crate) malformed: ErrorClass,
    pub(crate) unsupported: ErrorClass,
    pub(crate) location_prefix: &'static str,
    /// Scan the evidence body against the ceilings and the persisted limits (evidence
    /// documents only).
    pub(crate) scan_args: bool,
}

/// Outcome of a version gate: the observed `format_version` (when it is a non-negative
/// integer), whether the document may proceed to typed deserialization, and the first
/// ceiling or persisted-limit violation found by the scan (only meaningful when the gate
/// passed).
pub(crate) struct GateOutcome {
    pub(crate) observed_version: Option<u64>,
    pub(crate) result: Result<(), VerifyError>,
    pub(crate) arg_violation: Option<VerifyError>,
}

/// A gate field's value, classified without materializing it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum GateValue {
    /// A string of at most [`MAX_GATE_STRING_BYTES`] bytes.
    Str(String),
    /// A longer string.
    LongStr,
    /// A non-negative integer that fits in `u64`.
    Unsigned(u64),
    /// A negative integer that fits in `i64`.
    Signed(i64),
    /// Anything else (null, boolean, float, array, object), skipped without being built.
    Other,
}

struct GateValueVisitor;

impl<'de> Visitor<'de> for GateValueVisitor {
    type Value = GateValue;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<GateValue, E> {
        Ok(GateValue::Other)
    }

    fn visit_i64<E>(self, v: i64) -> Result<GateValue, E> {
        Ok(match u64::try_from(v) {
            Ok(u) => GateValue::Unsigned(u),
            Err(_) => GateValue::Signed(v),
        })
    }

    fn visit_u64<E>(self, v: u64) -> Result<GateValue, E> {
        Ok(GateValue::Unsigned(v))
    }

    fn visit_f64<E>(self, _: f64) -> Result<GateValue, E> {
        Ok(GateValue::Other)
    }

    fn visit_str<E>(self, v: &str) -> Result<GateValue, E> {
        Ok(if v.len() <= MAX_GATE_STRING_BYTES {
            GateValue::Str(v.to_string())
        } else {
            GateValue::LongStr
        })
    }

    fn visit_unit<E>(self) -> Result<GateValue, E> {
        Ok(GateValue::Other)
    }

    fn visit_none<E>(self) -> Result<GateValue, E> {
        Ok(GateValue::Other)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<GateValue, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(GateValue::Other)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<GateValue, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(GateValue::Other)
    }
}

impl<'de> de::Deserialize<'de> for GateValue {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(GateValueVisitor)
    }
}

/// Top-level keys the gate distinguishes. Keys are compared without being copied.
enum Key {
    Format,
    FormatVersion,
    Events,
    Processes,
    Warnings,
    Capture,
    Limits,
    Other,
}

struct KeyVisitor;

impl Visitor<'_> for KeyVisitor {
    type Value = Key;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object key")
    }

    fn visit_str<E>(self, v: &str) -> Result<Key, E> {
        Ok(match v {
            "format" => Key::Format,
            "format_version" => Key::FormatVersion,
            "events" => Key::Events,
            "processes" => Key::Processes,
            "warnings" => Key::Warnings,
            "capture" => Key::Capture,
            "limits" => Key::Limits,
            _ => Key::Other,
        })
    }
}

impl<'de> de::Deserialize<'de> for Key {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_identifier(KeyVisitor)
    }
}

/// Which hard ceiling an argument subtree violated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArgViolation {
    Elements,
    StringBytes,
}

/// The `limits` fields the scan reads (each `None` unless it is a non-negative integer).
#[derive(Default, Clone, Copy)]
struct SeenLimits {
    max_events: Option<u64>,
    max_processes: Option<u64>,
    max_warnings: Option<u64>,
    max_elements: Option<u64>,
}

/// State shared by the scan visitors.
#[derive(Default)]
struct ScanState {
    /// First argument-ceiling violation (event index and kind).
    first: Option<(usize, ArgViolation)>,
    /// First violation of another ceiling (notes, reasons, live lists).
    list: Option<VerifyError>,
    /// Elements of `events`, `processes` and `warnings` (when they are arrays).
    events: u64,
    /// Whether `events` was an array (else the typed parse reports it, and the
    /// `exec_events` count is not compared with it).
    events_is_array: bool,
    processes: u64,
    warnings: u64,
    /// Entries of every process's `exec_events`, summed.
    exec_refs: u64,
    /// The widest JSON array inside any event's `args`: its length and event index.
    widest_args: Option<(u64, usize)>,
    /// The `limits` fields read, and how many `limits` keys the document has.
    limits: SeenLimits,
    limits_keys: u32,
}

impl ScanState {
    fn record(&mut self, event: usize, kind: ArgViolation) {
        if self.first.is_none() {
            self.first = Some((event, kind));
        }
    }

    fn record_list(&mut self, msg: String, location: String) {
        if self.list.is_none() {
            self.list = Some(VerifyError::at(ErrorClass::SchemaViolation, msg, location));
        }
    }

    fn widen(&mut self, event: usize, len: usize) {
        let len = u64::try_from(len).unwrap_or(u64::MAX);
        if self.widest_args.is_none_or(|(w, _)| len > w) {
            self.widest_args = Some((len, event));
        }
    }

    fn into_error(self) -> Option<VerifyError> {
        if let Some((event, kind)) = self.first {
            let msg = match kind {
                ArgViolation::Elements => {
                    format!(
                        "an argument list or container has more than {MAX_ARG_ELEMENTS} elements"
                    )
                }
                ArgViolation::StringBytes => {
                    format!("an argument string is longer than {MAX_ARG_STRING_BYTES} bytes")
                }
            };
            return Some(VerifyError::at(
                ErrorClass::SchemaViolation,
                msg,
                format!("/events/{event}/args"),
            ));
        }
        if self.list.is_some() {
            return self.list;
        }
        self.limit_violation()
    }

    /// The persisted-limit checks structural validation makes, made before the typed parse
    /// (only when the document has exactly one `limits` object).
    fn limit_violation(&self) -> Option<VerifyError> {
        let inconsistent = |msg: &str, loc: String| {
            Some(VerifyError::at(ErrorClass::InconsistentMetadata, msg, loc))
        };
        if self.limits_keys == 1 {
            let l = self.limits;
            if l.max_events.is_some_and(|m| self.events > m) {
                return inconsistent(
                    "the document holds more events than limits.max_events",
                    "/limits/max_events".into(),
                );
            }
            if l.max_processes.is_some_and(|m| self.processes > m) {
                return inconsistent(
                    "the document holds more processes than limits.max_processes",
                    "/limits/max_processes".into(),
                );
            }
            if l.max_warnings.is_some_and(|m| self.warnings > m) {
                return inconsistent(
                    "the document retains more warnings than limits.max_warnings",
                    "/limits/max_warnings".into(),
                );
            }
            if let (Some(m), Some((width, event))) = (l.max_elements, self.widest_args)
                && width > m
            {
                return inconsistent(
                    "an argument list or container holds more elements than limits.max_elements",
                    format!("/events/{event}/args"),
                );
            }
        }
        if self.events_is_array && self.exec_refs > self.events {
            return inconsistent(
                "the processes' exec_events list more entries than the document holds events \
                 (each entry names a distinct exec record)",
                "/processes".into(),
            );
        }
        None
    }
}

/// The top-level gate visitor. Returns the two gate fields; records argument violations in
/// `state` when `scan_args` is set.
struct TopVisitor<'s> {
    state: &'s mut ScanState,
    scan_args: bool,
}

type GateFields = (Option<GateValue>, Option<GateValue>);

impl<'de> Visitor<'de> for TopVisitor<'_> {
    type Value = GateFields;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<GateFields, A::Error> {
        let mut format = None;
        let mut version = None;
        while let Some(key) = map.next_key::<Key>()? {
            match key {
                Key::Format => {
                    if format.is_some() {
                        return Err(de::Error::duplicate_field("format"));
                    }
                    format = Some(map.next_value::<GateValue>()?);
                }
                Key::FormatVersion => {
                    if version.is_some() {
                        return Err(de::Error::duplicate_field("format_version"));
                    }
                    version = Some(map.next_value::<GateValue>()?);
                }
                Key::Events if self.scan_args => {
                    map.next_value_seed(EventsSeed {
                        state: &mut *self.state,
                    })?;
                }
                Key::Processes if self.scan_args => {
                    map.next_value_seed(ProcessesSeed {
                        state: &mut *self.state,
                    })?;
                }
                Key::Warnings if self.scan_args => {
                    let n = map.next_value_seed(ListSeed {
                        max_str: usize::MAX,
                    })?;
                    self.state.warnings = n.len;
                }
                Key::Capture if self.scan_args => {
                    map.next_value_seed(ObjectSeed(CaptureScan {
                        state: &mut *self.state,
                    }))?;
                }
                Key::Limits if self.scan_args => {
                    self.state.limits_keys = self.state.limits_keys.saturating_add(1);
                    map.next_value_seed(ObjectSeed(LimitsScan {
                        limits: &mut self.state.limits,
                    }))?;
                }
                Key::Events
                | Key::Processes
                | Key::Warnings
                | Key::Capture
                | Key::Limits
                | Key::Other => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok((format, version))
    }
}

impl<'de> DeserializeSeed<'de> for TopVisitor<'_> {
    type Value = GateFields;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<GateFields, D::Error> {
        d.deserialize_map(self)
    }
}

/// Implements the scalar `visit_*` methods of a scan visitor as "nothing to check" (the
/// visitor's default value).
macro_rules! ignore_scalars {
    () => {
        fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
            Ok(Default::default())
        }
        fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
            Ok(Default::default())
        }
        fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
            Ok(Default::default())
        }
        fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
            Ok(Default::default())
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(Default::default())
        }
        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(Default::default())
        }
    };
}

/// Recognizes object keys from a fixed list without copying them: the key's index in the
/// list, or `None`.
struct KeyIn(&'static [&'static str]);

impl<'de> DeserializeSeed<'de> for KeyIn {
    type Value = Option<usize>;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Option<usize>, D::Error> {
        d.deserialize_identifier(self)
    }
}

impl Visitor<'_> for KeyIn {
    type Value = Option<usize>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object key")
    }

    fn visit_str<E>(self, v: &str) -> Result<Option<usize>, E> {
        Ok(self.0.iter().position(|k| *k == v))
    }
}

/// The fields of an object that a scan looks at; every other field is skipped.
trait FieldScan {
    /// The field names handled by [`FieldScan::field`] (by index).
    const FIELDS: &'static [&'static str];

    /// Consumes the value of field `FIELDS[which]` from `map`.
    fn field<'de, A: MapAccess<'de>>(&mut self, which: usize, map: &mut A) -> Result<(), A::Error>;
}

/// An object scanned by `T`; a value that is not an object is skipped (left to the typed
/// parse).
struct ObjectSeed<T>(T);

impl<'de, T: FieldScan> DeserializeSeed<'de> for ObjectSeed<T> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de, T: FieldScan> Visitor<'de> for ObjectSeed<T> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object")
    }

    ignore_scalars!();

    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key_seed(KeyIn(T::FIELDS))? {
            match key {
                Some(which) => self.0.field(which, &mut map)?,
                None => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(())
    }
}

/// What [`ListSeed`] found: the number of elements and whether a string element was longer
/// than the bound.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct ListStats {
    len: u64,
    long_str: bool,
}

/// A JSON array whose elements are counted, and whose string elements are measured against
/// `max_str` bytes, without building anything. A value that is not an array counts as an
/// empty list (the typed parse reports it).
struct ListSeed {
    max_str: usize,
}

impl<'de> DeserializeSeed<'de> for ListSeed {
    type Value = ListStats;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<ListStats, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for ListSeed {
    type Value = ListStats;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array")
    }

    ignore_scalars!();

    fn visit_str<E>(self, _: &str) -> Result<ListStats, E> {
        Ok(ListStats::default())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<ListStats, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(ListStats::default())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<ListStats, A::Error> {
        let mut stats = ListStats::default();
        while let Some(long) = seq.next_element_seed(LongStr(self.max_str))? {
            stats.len = stats.len.saturating_add(1);
            stats.long_str |= long;
        }
        Ok(stats)
    }
}

/// Any JSON value: true when it is a string longer than the bound. Nothing is built.
struct LongStr(usize);

impl<'de> DeserializeSeed<'de> for LongStr {
    type Value = bool;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for LongStr {
    type Value = bool;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    ignore_scalars!();

    fn visit_str<E>(self, v: &str) -> Result<bool, E> {
        Ok(v.len() > self.0)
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

/// Any JSON value: `Some` for a non-negative integer that fits in `u64`, else `None`.
/// Nothing is built.
struct Uint;

impl<'de> DeserializeSeed<'de> for Uint {
    type Value = Option<u64>;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Option<u64>, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Uint {
    type Value = Option<u64>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<Option<u64>, E> {
        Ok(None)
    }

    fn visit_i64<E>(self, v: i64) -> Result<Option<u64>, E> {
        Ok(u64::try_from(v).ok())
    }

    fn visit_u64<E>(self, v: u64) -> Result<Option<u64>, E> {
        Ok(Some(v))
    }

    fn visit_f64<E>(self, _: f64) -> Result<Option<u64>, E> {
        Ok(None)
    }

    fn visit_unit<E>(self) -> Result<Option<u64>, E> {
        Ok(None)
    }

    fn visit_none<E>(self) -> Result<Option<u64>, E> {
        Ok(None)
    }

    fn visit_str<E>(self, _: &str) -> Result<Option<u64>, E> {
        Ok(None)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Option<u64>, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(None)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Option<u64>, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(None)
    }
}

/// `limits`: the fields checked before the typed parse.
struct LimitsScan<'s> {
    limits: &'s mut SeenLimits,
}

impl FieldScan for LimitsScan<'_> {
    const FIELDS: &'static [&'static str] = &[
        "max_events",
        "max_processes",
        "max_warnings",
        "max_elements",
    ];

    fn field<'de, A: MapAccess<'de>>(&mut self, which: usize, map: &mut A) -> Result<(), A::Error> {
        let v = map.next_value_seed(Uint)?;
        match which {
            0 => self.limits.max_events = v,
            1 => self.limits.max_processes = v,
            2 => self.limits.max_warnings = v,
            _ => self.limits.max_elements = v,
        }
        Ok(())
    }
}

/// `capture`: `completeness.reasons` and the `live` lists.
struct CaptureScan<'s> {
    state: &'s mut ScanState,
}

impl FieldScan for CaptureScan<'_> {
    const FIELDS: &'static [&'static str] = &["completeness", "live"];

    fn field<'de, A: MapAccess<'de>>(&mut self, which: usize, map: &mut A) -> Result<(), A::Error> {
        if which == 0 {
            map.next_value_seed(ObjectSeed(CompletenessScan {
                state: &mut *self.state,
            }))
        } else {
            map.next_value_seed(ObjectSeed(LiveScan {
                state: &mut *self.state,
            }))
        }
    }
}

/// `capture.completeness`: `reasons`.
struct CompletenessScan<'s> {
    state: &'s mut ScanState,
}

impl FieldScan for CompletenessScan<'_> {
    const FIELDS: &'static [&'static str] = &["reasons"];

    fn field<'de, A: MapAccess<'de>>(&mut self, _: usize, map: &mut A) -> Result<(), A::Error> {
        let n = map.next_value_seed(ListSeed {
            max_str: MAX_CODE_BYTES,
        })?;
        let loc = || "/capture/completeness/reasons".to_string();
        if n.len > len_u64(MAX_COMPLETENESS_REASONS) {
            self.state.record_list(
                format!("completeness reasons hold more than {MAX_COMPLETENESS_REASONS} entries"),
                loc(),
            );
        } else if n.long_str {
            self.state.record_list(
                format!(
                    "a completeness reason is longer than {MAX_CODE_BYTES} bytes, so it is not \
                     a code"
                ),
                loc(),
            );
        }
        Ok(())
    }
}

/// `capture.live`: `argv` and `tracer_options`.
struct LiveScan<'s> {
    state: &'s mut ScanState,
}

impl FieldScan for LiveScan<'_> {
    const FIELDS: &'static [&'static str] = &["argv", "tracer_options"];

    fn field<'de, A: MapAccess<'de>>(&mut self, which: usize, map: &mut A) -> Result<(), A::Error> {
        let n = map.next_value_seed(ListSeed {
            max_str: usize::MAX,
        })?;
        let (name, max) = if which == 0 {
            ("argv", MAX_LIVE_ARGV_ELEMENTS)
        } else {
            ("tracer_options", MAX_LIVE_TRACER_OPTIONS)
        };
        if n.len > len_u64(max) {
            self.state.record_list(
                format!("live {name} holds more than {max} elements"),
                format!("/capture/live/{name}"),
            );
        }
        Ok(())
    }
}

/// `processes`: counts the records and their `exec_events` entries.
struct ProcessesSeed<'s> {
    state: &'s mut ScanState,
}

impl<'de> DeserializeSeed<'de> for ProcessesSeed<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for ProcessesSeed<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array of process records")
    }

    ignore_scalars!();

    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let mut count = 0u64;
        while seq
            .next_element_seed(ObjectSeed(ProcessScan {
                state: &mut *self.state,
            }))?
            .is_some()
        {
            count = count.saturating_add(1);
        }
        self.state.processes = count;
        Ok(())
    }
}

/// One process record: `exec_events` is counted.
struct ProcessScan<'s> {
    state: &'s mut ScanState,
}

impl FieldScan for ProcessScan<'_> {
    const FIELDS: &'static [&'static str] = &["exec_events"];

    fn field<'de, A: MapAccess<'de>>(&mut self, _: usize, map: &mut A) -> Result<(), A::Error> {
        let n = map.next_value_seed(ListSeed {
            max_str: usize::MAX,
        })?;
        self.state.exec_refs = self.state.exec_refs.saturating_add(n.len);
        Ok(())
    }
}

fn len_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// `events`: walks each event that is an object; anything else is left to the typed parse.
struct EventsSeed<'s> {
    state: &'s mut ScanState,
}

impl<'de> DeserializeSeed<'de> for EventsSeed<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for EventsSeed<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array of events")
    }

    ignore_scalars!();

    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let mut index = 0usize;
        while seq
            .next_element_seed(EventSeed {
                state: &mut *self.state,
                index,
            })?
            .is_some()
        {
            index = index.saturating_add(1);
        }
        self.state.events = len_u64(index);
        self.state.events_is_array = true;
        Ok(())
    }
}

/// One event: its `args` value is walked and its `notes` counted and measured.
struct EventSeed<'s> {
    state: &'s mut ScanState,
    index: usize,
}

impl<'de> DeserializeSeed<'de> for EventSeed<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for EventSeed<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an event object")
    }

    ignore_scalars!();

    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key_seed(KeyIn(&["args", "notes"]))? {
            match key {
                Some(0) => map.next_value_seed(ArgNode {
                    state: &mut *self.state,
                    event: self.index,
                })?,
                Some(_) => {
                    let n = map.next_value_seed(ListSeed {
                        max_str: MAX_CODE_BYTES,
                    })?;
                    let loc = || format!("/events/{}/notes", self.index);
                    if n.len > len_u64(MAX_EVENT_NOTES) {
                        self.state.record_list(
                            format!(
                                "an event has more than {MAX_EVENT_NOTES} notes (the format \
                                 defines {MAX_EVENT_NOTES} note codes and an event lists each \
                                 at most once)"
                            ),
                            loc(),
                        );
                    } else if n.long_str {
                        self.state.record_list(
                            format!(
                                "an event note is longer than {MAX_CODE_BYTES} bytes, so it is \
                                 not a note code"
                            ),
                            loc(),
                        );
                    }
                }
                None => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(())
    }
}

/// Any JSON value inside an event's `args`: arrays are counted, strings measured, objects
/// walked; nothing is built.
struct ArgNode<'s> {
    state: &'s mut ScanState,
    event: usize,
}

impl<'de> DeserializeSeed<'de> for ArgNode<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for ArgNode<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an argument value")
    }

    ignore_scalars!();

    fn visit_str<E>(self, v: &str) -> Result<(), E> {
        if v.len() > MAX_ARG_STRING_BYTES {
            self.state.record(self.event, ArgViolation::StringBytes);
        }
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let mut n = 0usize;
        loop {
            if n < MAX_ARG_ELEMENTS {
                let node = ArgNode {
                    state: &mut *self.state,
                    event: self.event,
                };
                if seq.next_element_seed(node)?.is_none() {
                    break;
                }
            } else {
                if seq.next_element::<IgnoredAny>()?.is_none() {
                    break;
                }
                self.state.record(self.event, ArgViolation::Elements);
            }
            n = n.saturating_add(1);
        }
        self.state.widen(self.event, n);
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while map.next_key::<IgnoredAny>()?.is_some() {
            map.next_value_seed(ArgNode {
                state: &mut *self.state,
                event: self.event,
            })?;
        }
        Ok(())
    }
}

/// Runs the gate (and, for evidence, the argument scan) over `bytes`.
pub(crate) fn gate(bytes: &[u8], spec: &GateSpec) -> GateOutcome {
    let mut state = ScanState::default();
    let parsed = {
        let mut de = serde_json::Deserializer::from_slice(bytes);
        TopVisitor {
            state: &mut state,
            scan_args: spec.scan_args,
        }
        .deserialize(&mut de)
        .and_then(|fields| de.end().map(|()| fields))
    };
    let (format, version) = match parsed {
        Ok(f) => f,
        Err(e) => {
            let msg = match e.classify() {
                Category::Data => format!(
                    "{} is not a JSON object with unique format fields (line {}, column {})",
                    spec.what,
                    e.line(),
                    e.column()
                ),
                _ => format!(
                    "{} is not valid JSON (line {}, column {})",
                    spec.what,
                    e.line(),
                    e.column()
                ),
            };
            return GateOutcome {
                observed_version: None,
                result: Err(VerifyError::at(spec.malformed, msg, spec.location_prefix)),
                arg_violation: None,
            };
        }
    };
    let observed_version = match version {
        Some(GateValue::Unsigned(v)) => Some(v),
        _ => None,
    };
    GateOutcome {
        observed_version,
        result: check_gate_fields(format, version, spec),
        arg_violation: state.into_error(),
    }
}

fn check_gate_fields(
    format: Option<GateValue>,
    version: Option<GateValue>,
    spec: &GateSpec,
) -> Result<(), VerifyError> {
    let loc = |field: &str| format!("{}/{}", spec.location_prefix, field);
    let format_ok = match format {
        Some(GateValue::Str(s)) => s == spec.format,
        Some(GateValue::LongStr) => false,
        _ => {
            return Err(VerifyError::at(
                spec.malformed,
                format!("{} has no string `format` field", spec.what),
                loc("format"),
            ));
        }
    };
    let shown = match version {
        Some(GateValue::Unsigned(v)) => v.to_string(),
        Some(GateValue::Signed(v)) => v.to_string(),
        _ => {
            return Err(VerifyError::at(
                spec.malformed,
                format!("{} has no integer `format_version` field", spec.what),
                loc("format_version"),
            ));
        }
    };
    if !format_ok {
        return Err(VerifyError::at(
            spec.unsupported,
            format!(
                "{} format is not {} (this build reads only {}/{})",
                spec.what, spec.format, spec.format, spec.version
            ),
            loc("format"),
        ));
    }
    if version != Some(GateValue::Unsigned(spec.version)) {
        return Err(VerifyError::at(
            spec.unsupported,
            format!(
                "{} format_version {} is not supported (this build reads only {}/{})",
                spec.what, shown, spec.format, spec.version
            ),
            loc("format_version"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: GateSpec = GateSpec {
        what: "evidence",
        format: "runfoil-evidence",
        version: 1,
        malformed: ErrorClass::MalformedEvidence,
        unsupported: ErrorClass::UnsupportedEvidenceVersion,
        location_prefix: "",
        scan_args: true,
    };

    fn class(bytes: &str) -> Option<ErrorClass> {
        gate(bytes.as_bytes(), &SPEC).result.err().map(|e| e.class)
    }

    #[test]
    fn gate_values_are_classified_without_building_them() {
        assert_eq!(
            class(r#"{"format":"runfoil-evidence","format_version":1}"#),
            None
        );
        for v in ["[1]", "{\"a\":1}", "null", "true", "1.5", "\"1\""] {
            let doc = format!(r#"{{"format":"runfoil-evidence","format_version":{v}}}"#);
            assert_eq!(class(&doc), Some(ErrorClass::MalformedEvidence), "{v}");
            let doc = format!(r#"{{"format":{v},"format_version":1}}"#);
            let expected = if v == "\"1\"" {
                ErrorClass::UnsupportedEvidenceVersion
            } else {
                ErrorClass::MalformedEvidence
            };
            assert_eq!(class(&doc), Some(expected), "{v}");
        }
        let long = format!(
            r#"{{"format":"{}","format_version":1}}"#,
            "x".repeat(MAX_GATE_STRING_BYTES + 1)
        );
        assert_eq!(class(&long), Some(ErrorClass::UnsupportedEvidenceVersion));
        let g = gate(
            br#"{"format":"runfoil-evidence","format_version":-3}"#,
            &SPEC,
        );
        assert_eq!(g.observed_version, None);
        let msg = g.result.unwrap_err().message;
        assert!(msg.contains("format_version -3"), "{msg}");
    }

    #[test]
    fn top_level_must_be_an_object_with_unique_gate_keys() {
        for doc in [
            "[1,2]",
            "7",
            r#"{"format":"runfoil-evidence","format":"runfoil-evidence","format_version":1}"#,
            r#"{"format":"runfoil-evidence","format_version":1,"format_version":1}"#,
        ] {
            assert_eq!(class(doc), Some(ErrorClass::MalformedEvidence), "{doc}");
        }
    }

    #[test]
    fn argument_ceilings_are_the_core_limits() {
        // One source for writer and verifier: the importer clamps its limits to the
        // runfoil-core constants, and the gate rejects anything past these.
        assert_eq!(
            u32::try_from(MAX_ARG_ELEMENTS).ok(),
            Some(runfoil_core::limits::MAX_ARG_ELEMENTS)
        );
        assert_eq!(
            u32::try_from(MAX_ARG_STRING_BYTES).ok(),
            Some(runfoil_core::limits::MAX_ARG_STRING_BYTES)
        );
        assert_eq!(MAX_ARG_ELEMENTS, 65_536);
        assert_eq!(MAX_ARG_STRING_BYTES, 1_048_576);
    }

    #[test]
    fn argument_ceilings_are_recorded_but_do_not_override_the_gate() {
        let flags = format!(
            r#"{{"t":"flags","v":[{}]}}"#,
            vec!["\"a\""; MAX_ARG_ELEMENTS + 1].join(",")
        );
        let ok_flags = format!(
            r#"{{"t":"flags","v":[{}]}}"#,
            vec!["\"a\""; MAX_ARG_ELEMENTS].join(",")
        );
        let long = format!(
            r#"{{"t":"str","v":"{}","truncated":false}}"#,
            "y".repeat(MAX_ARG_STRING_BYTES + 1)
        );
        let doc = |args: &str, version: &str| {
            format!(
                r#"{{"events":[{{"id":"e1"}},{{"x":[1],"args":[{args}]}}],"format":"runfoil-evidence","format_version":{version}}}"#
            )
        };
        let g = gate(doc(&flags, "1").as_bytes(), &SPEC);
        assert!(g.result.is_ok());
        let e = g.arg_violation.unwrap();
        assert_eq!(e.class, ErrorClass::SchemaViolation);
        assert_eq!(e.location.as_deref(), Some("/events/1/args"));
        assert!(e.message.contains("65536 elements"), "{}", e.message);

        let g = gate(doc(&long, "1").as_bytes(), &SPEC);
        let e = g.arg_violation.unwrap();
        assert!(e.message.contains("1048576 bytes"), "{}", e.message);

        assert!(
            gate(doc(&ok_flags, "1").as_bytes(), &SPEC)
                .arg_violation
                .is_none()
        );
        // The same violation in an unsupported document is reported by the gate first.
        let g = gate(doc(&flags, "2").as_bytes(), &SPEC);
        assert_eq!(
            g.result.unwrap_err().class,
            ErrorClass::UnsupportedEvidenceVersion
        );
        // A manifest gate does not scan.
        let manifest_spec = GateSpec {
            scan_args: false,
            ..SPEC
        };
        assert!(
            gate(doc(&flags, "1").as_bytes(), &manifest_spec)
                .arg_violation
                .is_none()
        );
    }

    #[test]
    fn scan_tolerates_unexpected_shapes() {
        // Wrong types are left to the typed parse; the scan neither fails nor records.
        for events in [
            "7",
            "\"x\"",
            "{\"a\":[1]}",
            "[1,\"x\",[2],null]",
            "[{\"args\":5}]",
            "[{\"args\":{\"k\":[1,{\"t\":\"x\"}]}}]",
        ] {
            let doc =
                format!(r#"{{"format":"runfoil-evidence","format_version":1,"events":{events}}}"#);
            let g = gate(doc.as_bytes(), &SPEC);
            assert!(g.result.is_ok(), "{events}");
            assert!(g.arg_violation.is_none(), "{events}");
        }
    }
    fn scan(body: &str) -> Option<VerifyError> {
        let doc = format!(r#"{{"format":"runfoil-evidence","format_version":1,{body}}}"#);
        let g = gate(doc.as_bytes(), &SPEC);
        assert!(g.result.is_ok(), "{body}");
        g.arg_violation
    }

    fn list(item: &str, n: usize) -> String {
        format!("[{}]", vec![item; n].join(","))
    }

    #[test]
    fn non_argument_lists_have_hard_ceilings() {
        // Notes: at most one of each defined code, each at most 64 bytes.
        let notes = |n: usize| {
            format!(
                r#""events":[{{"id":"e1"}},{{"notes":{}}}]"#,
                list("\"a\"", n)
            )
        };
        assert!(scan(&notes(MAX_EVENT_NOTES)).is_none());
        let e = scan(&notes(MAX_EVENT_NOTES + 1)).unwrap();
        assert_eq!(e.class, ErrorClass::SchemaViolation);
        assert_eq!(e.location.as_deref(), Some("/events/1/notes"));
        let long = format!("\"{}\"", "a".repeat(MAX_CODE_BYTES + 1));
        let e = scan(&format!(r#""events":[{{"notes":[{long}]}}]"#)).unwrap();
        assert_eq!(e.location.as_deref(), Some("/events/0/notes"));
        assert!(e.message.contains("longer than 64 bytes"), "{}", e.message);

        // Completeness reasons and the live lists.
        let reasons = |n: usize| {
            format!(
                r#""capture":{{"completeness":{{"reasons":{}}}}}"#,
                list("\"r\"", n)
            )
        };
        assert!(scan(&reasons(MAX_COMPLETENESS_REASONS)).is_none());
        let e = scan(&reasons(MAX_COMPLETENESS_REASONS + 1)).unwrap();
        assert_eq!(e.class, ErrorClass::SchemaViolation);
        assert_eq!(e.location.as_deref(), Some("/capture/completeness/reasons"));
        for (field, max) in [
            ("argv", MAX_LIVE_ARGV_ELEMENTS),
            ("tracer_options", MAX_LIVE_TRACER_OPTIONS),
        ] {
            let live =
                |n: usize| format!(r#""capture":{{"live":{{"{field}":{}}}}}"#, list("\"x\"", n));
            assert!(scan(&live(max)).is_none(), "{field}");
            let e = scan(&live(max + 1)).unwrap();
            assert_eq!(e.class, ErrorClass::SchemaViolation, "{field}");
            let want = format!("/capture/live/{field}");
            assert_eq!(e.location.as_deref(), Some(want.as_str()));
        }
    }

    #[test]
    fn persisted_limits_are_checked_before_the_typed_parse() {
        let events = |n: usize| format!(r#""events":{}"#, list("{}", n));
        let limits = |field: &str, v: u64| format!(r#""limits":{{"{field}":{v}}}"#);
        let inconsistent = |body: String, loc: &str| {
            let e = scan(&body).unwrap();
            assert_eq!(e.class, ErrorClass::InconsistentMetadata, "{body}");
            assert_eq!(e.location.as_deref(), Some(loc), "{body}");
        };
        // Key order does not matter: limits after or before the collections.
        assert!(scan(&format!("{},{}", events(3), limits("max_events", 3))).is_none());
        inconsistent(
            format!("{},{}", events(4), limits("max_events", 3)),
            "/limits/max_events",
        );
        inconsistent(
            format!("{},{}", limits("max_events", 3), events(4)),
            "/limits/max_events",
        );
        inconsistent(
            format!(r#""processes":[{{}},{{}}],{}"#, limits("max_processes", 1)),
            "/limits/max_processes",
        );
        inconsistent(
            format!(r#""warnings":[{{}},{{}}],{}"#, limits("max_warnings", 1)),
            "/limits/max_warnings",
        );
        // The widest argument array of any event against max_elements.
        let args = r#""events":[{"args":[1]},{"args":[{"t":"flags","v":["A","B","C"]}]}]"#;
        assert!(scan(&format!("{args},{}", limits("max_elements", 3))).is_none());
        inconsistent(
            format!("{args},{}", limits("max_elements", 2)),
            "/events/1/args",
        );
        // Two limits objects (rejected by the typed parse) or a non-integer limit: no
        // early check.
        assert!(
            scan(&format!(
                "{},{},{}",
                events(4),
                limits("max_events", 3),
                limits("max_events", 3)
            ))
            .is_none()
        );
        assert!(scan(&format!(r#"{},"limits":{{"max_events":"3"}}"#, events(4))).is_none());
        // More exec_events entries than events, whatever the limits.
        let procs = r#""processes":[{"exec_events":["e1","e1"]},{"exec_events":["e1"]}]"#;
        assert!(scan(&format!("{procs},{}", events(3))).is_none());
        inconsistent(format!("{procs},{}", events(2)), "/processes");
        // Without an events array the typed parse reports the document instead.
        assert!(scan(procs).is_none());
        assert!(scan(&format!(r#"{procs},"events":7"#)).is_none());
        // A hard-ceiling violation is reported before the limit checks.
        let e = scan(&format!(
            r#""events":[{{"notes":{}}}],{}"#,
            list("\"a\"", MAX_EVENT_NOTES + 1),
            limits("max_events", 0)
        ))
        .unwrap();
        assert_eq!(e.class, ErrorClass::SchemaViolation);
    }
}
