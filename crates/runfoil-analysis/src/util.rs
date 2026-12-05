//! Small shared helpers: event lookup by ID, confidence arithmetic, bounded reference lists.

use std::collections::BTreeMap;

use runfoil_core::{Confidence, Event, EvidenceDocument, ids};

/// Importer note on a record of a reused task ID that was printed after a clone-family call
/// started and before that call returned the same ID (identity rule 6 of the evidence
/// model): the older process instance, where the evidence attributes it, may have made it
/// before it ended, or the new child after it started. Analysis treats such records as
/// unattributed.
pub(crate) const AMBIGUOUS_PID_REUSE: &str = "ambiguous_pid_reuse";

/// True when `ev` carries the note [`AMBIGUOUS_PID_REUSE`].
pub(crate) fn is_ambiguous_record(ev: &Event) -> bool {
    ev.notes.iter().any(|n| n == AMBIGUOUS_PID_REUSE)
}

/// Executable-chain entry that the runtime uses for elided entries
/// (`runfoil_runtime::ProcInfo::exe_chain`).
pub(crate) const CHAIN_ELIDED: &str = "...";

/// Executable-chain entry for an image the trace does not establish.
pub(crate) const CHAIN_UNKNOWN: &str = "?";

/// The image of `chain` that precedes its last `own` entries (the image a process inherited
/// before its own `own` completed execs, or ran before its last `own` execs), when the chain
/// establishes it. `None` when the chain is shorter, when that entry is empty, unknown (`?`)
/// or elided (`...`), or when an elided marker lies among the last `own` entries: the
/// runtime's chain bounds (`[first, "...", newest…]`) and its global chain budget
/// (`["...", newest]`, `["..."]`) remove entries, so the position of the image is then not
/// known.
pub(crate) fn chain_image_before(chain: &[String], own: usize) -> Option<&str> {
    let at = chain.len().checked_sub(own)?.checked_sub(1)?;
    if chain
        .get(at.saturating_add(1)..)
        .is_some_and(|tail| tail.iter().any(|e| e == CHAIN_ELIDED))
    {
        return None;
    }
    chain
        .get(at)
        .map(String::as_str)
        .filter(|s| !s.is_empty() && *s != CHAIN_UNKNOWN && *s != CHAIN_ELIDED)
}

/// Event ID → index lookup. Uses arithmetic when the document follows the `e<seq>` layout
/// (the normal case) and a map otherwise, so lookups never degrade to linear scans.
pub(crate) struct EventIndex<'a> {
    doc: &'a EvidenceDocument,
    map: Option<BTreeMap<&'a str, usize>>,
}

impl<'a> EventIndex<'a> {
    /// Builds the index for `doc`.
    pub(crate) fn new(doc: &'a EvidenceDocument) -> Self {
        let regular = doc
            .events
            .iter()
            .enumerate()
            .all(|(i, e)| arithmetic_index(&e.id) == Some(i));
        let map = if regular {
            None
        } else {
            let mut m = BTreeMap::new();
            for (i, e) in doc.events.iter().enumerate() {
                m.entry(e.id.as_str()).or_insert(i);
            }
            Some(m)
        };
        Self { doc, map }
    }

    /// Index of event `id` in `doc.events`.
    pub(crate) fn get(&self, id: &str) -> Option<usize> {
        match &self.map {
            Some(m) => m.get(id).copied(),
            None => {
                arithmetic_index(id).filter(|&i| self.doc.events.get(i).is_some_and(|e| e.id == id))
            }
        }
    }
}

fn arithmetic_index(id: &str) -> Option<usize> {
    let seq = ids::parse_event_id(id)?;
    usize::try_from(seq).ok()?.checked_sub(1)
}

/// The weaker of two confidence classes (`Verified` is the strongest).
pub(crate) fn weaker(a: Confidence, b: Confidence) -> Confidence {
    a.max(b)
}

/// A bounded list of event indices in insertion (event) order, with the total count and the
/// smallest and largest index ever pushed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Refs {
    list: Vec<usize>,
    total: u64,
    first: Option<usize>,
    last: Option<usize>,
    cap: usize,
}

impl Refs {
    /// Empty list retaining at most `cap` indices.
    pub(crate) fn new(cap: usize) -> Self {
        Self {
            list: Vec::new(),
            total: 0,
            first: None,
            last: None,
            cap,
        }
    }

    /// List holding `indices` (subject to `cap`).
    pub(crate) fn from_slice(cap: usize, indices: &[usize]) -> Self {
        let mut r = Self::new(cap);
        for &i in indices {
            r.push(i);
        }
        r
    }

    /// Records `index`. Indices beyond the cap are counted but not retained. A repeat of a
    /// retained index, or of the largest index pushed so far, is ignored (pushes arrive in
    /// event order, so this keeps `total` a count of distinct events).
    pub(crate) fn push(&mut self, index: usize) {
        if self.list.contains(&index) || self.last == Some(index) {
            return;
        }
        if self.list.len() < self.cap {
            self.list.push(index);
        }
        self.total = self.total.saturating_add(1);
        self.first = Some(self.first.map_or(index, |f| f.min(index)));
        self.last = Some(self.last.map_or(index, |l| l.max(index)));
    }

    /// Retained indices.
    pub(crate) fn list(&self) -> &[usize] {
        &self.list
    }

    /// Number of indices pushed (retained or not).
    pub(crate) fn total(&self) -> u64 {
        self.total
    }

    /// Number of pushed indices that were not retained.
    pub(crate) fn omitted(&self) -> u64 {
        self.total
            .saturating_sub(u64::try_from(self.list.len()).unwrap_or(u64::MAX))
    }

    /// Smallest index pushed.
    pub(crate) fn first(&self) -> Option<usize> {
        self.first
    }

    /// Largest index pushed.
    pub(crate) fn last(&self) -> Option<usize> {
        self.last
    }

    /// True when nothing was pushed.
    pub(crate) fn is_empty(&self) -> bool {
        self.total == 0
    }
}

/// Converts a `u64` limit to `usize`, saturating.
pub(crate) fn cap_usize(v: u64) -> usize {
    usize::try_from(v).unwrap_or(usize::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refs_bounded_and_counted() {
        let mut r = Refs::new(2);
        for i in [3, 5, 9] {
            r.push(i);
        }
        assert_eq!(r.list(), &[3, 5]);
        assert_eq!(r.total(), 3);
        assert_eq!(r.omitted(), 1);
        assert_eq!(r.last(), Some(9));
        assert_eq!(r.first(), Some(3));
        let mut z = Refs::new(0);
        z.push(1);
        assert!(z.list().is_empty());
        assert_eq!(z.total(), 1);
        assert!(!z.is_empty());
    }

    #[test]
    fn refs_ignore_repeats() {
        let mut r = Refs::new(2);
        for i in [3, 3, 5, 3, 9, 9, 9] {
            r.push(i);
        }
        assert_eq!(r.list(), &[3, 5]);
        assert_eq!(r.total(), 3);
        assert_eq!(r.omitted(), 1);
        let mut z = Refs::new(0);
        z.push(4);
        z.push(4);
        assert_eq!(z.total(), 1);
    }

    fn chain(entries: &[&str]) -> Vec<String> {
        entries.iter().map(|e| (*e).to_string()).collect()
    }

    #[test]
    fn chain_image_before_respects_elision_markers() {
        let full = chain(&["/a", "/b", "/c"]);
        assert_eq!(chain_image_before(&full, 0), Some("/c"));
        assert_eq!(chain_image_before(&full, 1), Some("/b"));
        assert_eq!(chain_image_before(&full, 2), Some("/a"));
        assert_eq!(chain_image_before(&full, 3), None);
        // The runtime's global budget form: only the newest entry is known.
        let budget = chain(&["...", "/c"]);
        assert_eq!(chain_image_before(&budget, 0), Some("/c"));
        assert_eq!(chain_image_before(&budget, 1), None);
        assert_eq!(chain_image_before(&budget, 2), None);
        assert_eq!(chain_image_before(&chain(&["..."]), 0), None);
        // The per-chain bound keeps the first entry and the newest ones: an image before an
        // elided marker is not the one the process inherited.
        let bounded = chain(&["/a", "...", "/x", "/y"]);
        assert_eq!(chain_image_before(&bounded, 1), Some("/x"));
        assert_eq!(chain_image_before(&bounded, 2), None);
        assert_eq!(chain_image_before(&bounded, 3), None);
        assert_eq!(chain_image_before(&chain(&["/a", "?"]), 0), None);
        assert_eq!(chain_image_before(&chain(&["/a", ""]), 0), None);
    }

    #[test]
    fn confidence_order() {
        assert_eq!(
            weaker(Confidence::Verified, Confidence::Derived),
            Confidence::Derived
        );
        assert_eq!(
            weaker(Confidence::Unknown, Confidence::Verified),
            Confidence::Unknown
        );
    }
}
