//! Running upper bound of the persisted evidence size (`max_evidence_bytes`).
//!
//! The evidence file is `runfoil_core::json::to_pretty_bytes(&document)`: two-space pretty
//! JSON, hardened, with one trailing newline. Its size is the sum of
//!
//! * a fixed allowance for everything except the `processes` and `events` arrays, computed
//!   once from a template document whose variable values all have their longest possible
//!   form (every counter `u64::MAX`, the longest enum names, every completeness reason,
//!   `max_warnings` copies of the longest warning);
//! * for each stored event, its pretty serialization at the depth it has in the document
//!   (every line indented by four more spaces than a standalone serialization), the
//!   separator before it and its hardening overhead. The `process` field is empty while the
//!   importer runs; each event is charged `1 + digits(instances)` for its final `p<N>`;
//! * for each unfinished call, a reservation for its largest finalized form, replaced by
//!   the actual size once the call is paired or finalized;
//! * for each process instance, a record whose fields all have their longest form, plus one
//!   entry per further task, one entry per exec event and the executable path of every
//!   completed exec.
//!
//! Every term is an upper bound, so the estimate never falls below the bytes written.

use runfoil_core::json::hardening_overhead;
use runfoil_core::model::{
    Event, EvidenceDocument, ExitKind, ParentLink, ProcessExit, ProcessRecord, Relation, Warning,
};

/// Longest event or process ID: `e`/`p` followed by the 20 digits of `u64::MAX`.
const MAX_ID_DIGITS: usize = 20;
/// Longest signal name the line grammar accepts.
const MAX_SIGNAL_BYTES: usize = 32;
/// Bytes of one further entry in a process record's `tasks` array: eight spaces of
/// indentation, up to ten digits, and `,\n`.
pub(crate) const TASK_ENTRY_BYTES: u64 = 8 + 10 + 2;
/// Bytes of one further entry in a process record's `exec_events` array: eight spaces,
/// a quoted `e<seq>` (at most 23 bytes) and `,\n`.
pub(crate) const EXEC_ENTRY_BYTES: u64 = 8 + 2 + 1 + MAX_ID_DIGITS as u64 + 2;
/// The `[]` of an empty top-level array becomes `[` … `\n  ]` once it has elements.
const NONEMPTY_ARRAY_BYTES: u64 = 3;

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Decimal digits of `n` (at least one).
pub(crate) fn digits(n: u64) -> u64 {
    let mut d = 1;
    let mut v = n / 10;
    while v > 0 {
        d += 1;
        v /= 10;
    }
    d
}

/// Size of `text` once hardened: its length plus the hardening overhead.
fn hardened_len(text: &[u8]) -> u64 {
    let base = to_u64(text.len());
    if text.iter().all(|b| *b < 0x7f) {
        return base;
    }
    match std::str::from_utf8(text) {
        Ok(s) => base.saturating_add(hardening_overhead(s)),
        // Serializer output is always UTF-8; this bound covers any byte becoming `\uXXXX`.
        Err(_) => base.saturating_mul(6),
    }
}

/// Size of `v` as an element of a top-level array of the evidence document: its pretty
/// serialization with four more spaces on every line, the `,\n` separator and the
/// hardening overhead. `buf` is scratch space.
pub(crate) fn element_bytes<T: serde::Serialize + ?Sized>(v: &T, buf: &mut Vec<u8>) -> u64 {
    buf.clear();
    if serde_json::to_writer_pretty(&mut *buf, v).is_err() {
        // The model has no fallible serializers; refuse to store rather than underestimate.
        return u64::MAX;
    }
    let lines = to_u64(buf.iter().filter(|b| **b == b'\n').count()).saturating_add(1);
    hardened_len(buf)
        .saturating_add(lines.saturating_mul(4))
        .saturating_add(2)
}

/// Serialized size of an executable path in a process record (it replaces `null`).
pub(crate) fn string_bytes(s: &str, buf: &mut Vec<u8>) -> u64 {
    buf.clear();
    if serde_json::to_writer(&mut *buf, s).is_err() {
        return u64::MAX;
    }
    hardened_len(buf)
}

fn max_id(prefix: char) -> String {
    format!("{prefix}{}", u64::MAX)
}

/// Size of one process record whose fields all have their longest form, with one task and
/// one exec event and no executable.
pub(crate) fn process_record_bytes(buf: &mut Vec<u8>) -> u64 {
    let rec = ProcessRecord {
        id: max_id('p'),
        pid: u32::MAX,
        generation: u32::MAX,
        tasks: vec![u32::MAX],
        parent: ParentLink {
            process: Some(max_id('p')),
            relation: Relation::Correlated,
            event: Some(max_id('e')),
        },
        first_event: max_id('e'),
        last_event: max_id('e'),
        exec_events: vec![max_id('e')],
        executable: None,
        exit: Some(ProcessExit {
            kind: ExitKind::Unknown,
            code: Some(i32::MIN),
            signal: Some("S".repeat(MAX_SIGNAL_BYTES)),
            core_dumped: false,
            event: max_id('e'),
        }),
    };
    element_bytes(&rec, buf)
}

/// Fixed allowance for `template` (a document whose variable metadata already has its
/// longest form and whose `warnings`, `processes` and `events` are empty) plus
/// `max_warnings` copies of the longest warning.
pub(crate) fn fixed_bytes(template: &EvidenceDocument, longest_warnings: &[Warning]) -> u64 {
    let base = match runfoil_core::json::to_pretty_bytes(template) {
        Ok(b) => to_u64(b.len()),
        Err(_) => return u64::MAX,
    };
    let mut buf = Vec::new();
    let per_warning = longest_warnings
        .iter()
        .map(|w| element_bytes(w, &mut buf))
        .max()
        .unwrap_or(0);
    let warnings = per_warning.saturating_mul(u64::from(template.limits.max_warnings));
    base.saturating_add(warnings)
        .saturating_add(3 * NONEMPTY_ARRAY_BYTES)
}

/// Running estimate of the persisted evidence size.
pub(crate) struct Budget {
    limit: u64,
    fixed: u64,
    /// Stored event sizes, reservations of open calls, process records and their entries.
    content: u64,
    /// Stored events plus open calls; each is charged for its final `p<N>`.
    events: u64,
    /// Size of one process record with every field at its longest.
    pub(crate) process_record: u64,
    buf: Vec<u8>,
}

impl Budget {
    /// New budget of `limit` bytes with the given fixed allowance.
    pub(crate) fn new(limit: u64, fixed: u64) -> Self {
        let mut buf = Vec::new();
        let process_record = process_record_bytes(&mut buf);
        Self {
            limit,
            fixed,
            content: 0,
            events: 0,
            process_record,
            buf,
        }
    }

    /// Element size of `ev` (see [`element_bytes`]).
    pub(crate) fn event_bytes(&mut self, ev: &Event) -> u64 {
        element_bytes(ev, &mut self.buf)
    }

    /// Serialized size of an executable path.
    pub(crate) fn path_bytes(&mut self, s: &str) -> u64 {
        string_bytes(s, &mut self.buf)
    }

    fn projected(&self, add: u64, remove: u64, new_events: u64, instances: u64) -> u128 {
        let events = u128::from(self.events) + u128::from(new_events);
        let per_event = 1 + u128::from(digits(instances.max(1)));
        (u128::from(self.fixed) + u128::from(self.content) + u128::from(add))
            .saturating_sub(u128::from(remove))
            + events * per_event
    }

    /// Whether adding `add` bytes, releasing `remove` bytes and `new_events` events, with
    /// `instances` process instances in total, keeps the estimate within the limit.
    pub(crate) fn fits(&self, add: u64, remove: u64, new_events: u64, instances: u64) -> bool {
        self.projected(add, remove, new_events, instances) <= u128::from(self.limit)
    }

    /// Records a change already checked with [`Budget::fits`] (or one that cannot grow the
    /// estimate, such as a finalization within its reservation).
    pub(crate) fn apply(&mut self, add: u64, remove: u64, new_events: u64) {
        self.content = self.content.saturating_add(add).saturating_sub(remove);
        self.events = self.events.saturating_add(new_events);
    }

    /// Current estimate for `instances` process instances (tests and diagnostics).
    #[cfg(test)]
    pub(crate) fn estimate(&self, instances: u64) -> u128 {
        self.projected(0, 0, 0, instances)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn element_bytes_match_nested_serialization() {
        let ev = vec![
            serde_json::json!({"a": [1, 2], "b": "x\u{202e}y", "c": {"d": null}}),
            serde_json::json!({"e": "plain"}),
        ];
        let doc = serde_json::json!({ "events": ev });
        let full = runfoil_core::json::to_pretty_bytes(&doc).unwrap();
        let empty =
            runfoil_core::json::to_pretty_bytes(&serde_json::json!({ "events": [] })).unwrap();
        let mut buf = Vec::new();
        let parts: u64 = ev.iter().map(|e| element_bytes(e, &mut buf)).sum();
        // One separator is a single "\n" rather than ",\n".
        assert_eq!(
            full.len() as u64,
            empty.len() as u64 + NONEMPTY_ARRAY_BYTES + parts - 1
        );
    }

    #[test]
    fn digit_counts() {
        assert_eq!(digits(0), 1);
        assert_eq!(digits(9), 1);
        assert_eq!(digits(10), 2);
        assert_eq!(digits(u64::MAX), 20);
    }
}
