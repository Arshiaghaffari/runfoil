//! Per-process reconstruction state: descriptor table, working directory, executable
//! chain and pending connects. Internal; strings are reference-counted so that copying a
//! table on spawn costs one pointer per entry.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use runfoil_core::Relation;

use crate::types::Endpoint;

/// Maximum entries in an executable chain.
pub(crate) const MAX_CHAIN_ENTRIES: usize = 32;
/// Maximum total bytes of a chain's entries (beyond this, middle entries are elided).
pub(crate) const MAX_CHAIN_BYTES: usize = 4096;
/// Byte budget, across all processes, for the executable chains and roles materialized as
/// owned strings in the output (each chain counts its entries plus its joined role). Inside
/// the engine children share their parent's chain; the output copies it per process, so
/// without this budget a long inherited chain costs O(processes × chain bytes).
pub(crate) const MAX_MATERIALIZED_CHAIN_BYTES: usize = 64 << 20;
/// Longest newest entry kept in a chain elided by [`MAX_MATERIALIZED_CHAIN_BYTES`]; a
/// longer one leaves the chain as the elision marker alone.
pub(crate) const MAX_ELIDED_ENTRY_BYTES: usize = 256;
/// Marker replacing elided chain entries.
pub(crate) const CHAIN_ELIDED: &str = "...";
/// Marker for an unknown executable image.
pub(crate) const UNKNOWN_IMAGE: &str = "?";

/// What a descriptor refers to.
#[derive(Debug, Clone)]
pub(crate) enum Target {
    /// A filesystem path.
    Path { path: Rc<str>, relation: Relation },
    /// A socket, with endpoints learned from bind/connect/accept.
    Socket(SocketInfo),
    /// A pipe end.
    Pipe,
    /// A process file descriptor (`pidfd_open`, `CLONE_PIDFD`, a `pid:N` annotation)
    /// referring to the process with this PID.
    Pidfd(i64),
    /// Another non-path object (eventfd, epoll, timerfd, ...).
    Anon,
}

/// Endpoints learned for a socket, each with the event that established it.
#[derive(Debug, Clone, Default)]
pub(crate) struct SocketInfo {
    pub local: Option<(Endpoint, Rc<str>)>,
    pub peer: Option<(Endpoint, Rc<str>)>,
}

/// One descriptor table entry.
#[derive(Debug, Clone)]
pub(crate) struct FdEntry {
    pub target: Target,
    /// `Some(true)`: close-on-exec; `Some(false)`: survives exec; `None`: unknown (treated as
    /// close-on-exec, so the descriptor becomes unknown after exec).
    pub cloexec: Option<bool>,
    /// Event that established the association (open, socket, pipe, ...).
    pub origin: Rc<str>,
    /// Latest dup-family event that copied the entry to this number.
    pub dup: Option<Rc<str>>,
}

impl FdEntry {
    /// New entry established by `origin`.
    pub fn new(target: Target, cloexec: Option<bool>, origin: &str) -> Self {
        Self {
            target,
            cloexec,
            origin: Rc::from(origin),
            dup: None,
        }
    }

    /// Establishing events for a derivation through this entry.
    pub fn via(&self) -> Vec<String> {
        let mut v = vec![self.origin.to_string()];
        if let Some(d) = &self.dup {
            v.push(d.to_string());
        }
        v
    }
}

/// Descriptor table of one process instance.
#[derive(Debug, Clone, Default)]
pub(crate) struct FdTable {
    entries: BTreeMap<i64, FdEntry>,
    /// Descriptors closed (or made unknown) by a successful exec: cloexec true or unknown.
    exec_closed: BTreeSet<i64>,
}

impl FdTable {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn get(&self, fd: i64) -> Option<&FdEntry> {
        self.entries.get(&fd)
    }

    pub fn get_mut(&mut self, fd: i64) -> Option<&mut FdEntry> {
        self.entries.get_mut(&fd)
    }

    /// Inserts or replaces `fd`. Refuses (returns false) when `fd` is negative, or when it is
    /// not already present and the table holds `max` entries.
    pub fn insert(&mut self, fd: i64, entry: FdEntry, max: usize) -> bool {
        if fd < 0 || (!self.entries.contains_key(&fd) && self.entries.len() >= max) {
            return false;
        }
        if entry.cloexec == Some(false) {
            self.exec_closed.remove(&fd);
        } else {
            self.exec_closed.insert(fd);
        }
        self.entries.insert(fd, entry);
        true
    }

    pub fn remove(&mut self, fd: i64) {
        self.entries.remove(&fd);
        self.exec_closed.remove(&fd);
    }

    /// Descriptors currently in `lo..=hi`.
    pub fn keys_in(&self, lo: i64, hi: i64) -> Vec<i64> {
        if lo > hi {
            return Vec::new();
        }
        self.entries.range(lo..=hi).map(|(k, _)| *k).collect()
    }

    pub fn set_cloexec(&mut self, fd: i64, cloexec: Option<bool>) {
        if let Some(e) = self.entries.get_mut(&fd) {
            e.cloexec = cloexec;
            if cloexec == Some(false) {
                self.exec_closed.remove(&fd);
            } else {
                self.exec_closed.insert(fd);
            }
        }
    }

    /// Applies a successful exec: removes close-on-exec and unknown-flag descriptors and
    /// returns their numbers. Cost is proportional to the removed entries.
    pub fn apply_exec(&mut self) -> Vec<i64> {
        let closed: Vec<i64> = std::mem::take(&mut self.exec_closed).into_iter().collect();
        for fd in &closed {
            self.entries.remove(fd);
        }
        closed
    }
}

/// Working directory (or any base directory) with its evidence.
#[derive(Debug, Clone)]
pub(crate) struct Located {
    /// Absolute path, or `.`/`./rel` relative to an unknown directory.
    pub path: Rc<str>,
    pub relation: Relation,
    /// Establishing event (chdir/fchdir), if any.
    pub via: Option<Rc<str>>,
}

impl Located {
    pub fn unknown() -> Self {
        Self {
            path: Rc::from("."),
            relation: Relation::Unknown,
            via: None,
        }
    }
}

/// Connects reported pending on one descriptor.
#[derive(Debug, Clone, Default)]
pub(crate) struct Pending {
    /// Indices into the op list.
    pub ops: Vec<usize>,
    /// First event after the connect that showed the descriptor writable or connected
    /// (`poll`/`select`/`epoll_wait` reporting it writable, or a completed transfer of data
    /// on it). Only with it does a later `SO_ERROR` of 0 establish completion: `SO_ERROR` is
    /// also 0 while the connection is still being set up.
    pub ready: Option<Rc<str>>,
}

/// `epoll` registrations recorded by `epoll_ctl`: which descriptor an event's user data
/// stands for. Bounded by the caller.
#[derive(Debug, Clone, Default)]
pub(crate) struct EpollMap {
    /// (epoll descriptor, user data) → watched descriptor.
    by_data: BTreeMap<(i64, i64), i64>,
    /// (watched descriptor, epoll descriptor) → user data.
    by_fd: BTreeMap<(i64, i64), i64>,
}

impl EpollMap {
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.by_data.len()
    }

    /// Registers `fd` on `epfd` with user data `data` (replacing earlier registrations of
    /// either). Refused (false) when this would add an entry beyond `max`.
    pub fn insert(&mut self, epfd: i64, fd: i64, data: i64, max: usize) -> bool {
        self.remove(epfd, fd);
        if let Some(old) = self.by_data.remove(&(epfd, data)) {
            self.by_fd.remove(&(old, epfd));
        }
        if self.by_data.len() >= max {
            return false;
        }
        self.by_data.insert((epfd, data), fd);
        self.by_fd.insert((fd, epfd), data);
        true
    }

    /// Removes the registration of `fd` on `epfd`.
    pub fn remove(&mut self, epfd: i64, fd: i64) {
        if let Some(data) = self.by_fd.remove(&(fd, epfd)) {
            self.by_data.remove(&(epfd, data));
        }
    }

    /// Watched descriptor registered on `epfd` with `data`.
    pub fn lookup(&self, epfd: i64, data: i64) -> Option<i64> {
        self.by_data.get(&(epfd, data)).copied()
    }

    /// Forgets every registration of `fd` and, when `fd` is an epoll descriptor, every
    /// registration on it. Cost proportional to what is removed.
    pub fn forget(&mut self, fd: i64) {
        self.forget_range(fd, fd);
    }

    /// [`Self::forget`] for every descriptor in `lo..=hi`.
    pub fn forget_range(&mut self, lo: i64, hi: i64) {
        if lo > hi {
            return;
        }
        let watched: Vec<(i64, i64)> = self
            .by_fd
            .range((lo, i64::MIN)..=(hi, i64::MAX))
            .map(|(k, _)| *k)
            .collect();
        for (w, epfd) in watched {
            self.remove(epfd, w);
        }
        let on_them: Vec<((i64, i64), i64)> = self
            .by_data
            .range((lo, i64::MIN)..=(hi, i64::MAX))
            .map(|(k, v)| (*k, *v))
            .collect();
        for ((epfd, data), w) in on_them {
            self.by_data.remove(&(epfd, data));
            self.by_fd.remove(&(w, epfd));
        }
    }
}

/// Reconstruction state of one process instance.
#[derive(Debug, Clone)]
pub(crate) struct ProcState {
    pub fds: FdTable,
    pub cwd: Located,
    pub chain: Vec<Rc<str>>,
    /// Connect operations reported pending, by descriptor.
    pub pending: BTreeMap<i64, Pending>,
    /// `epoll_ctl` registrations of this instance (not inherited: they only serve to
    /// resolve this instance's pending connects).
    pub epoll: EpollMap,
}

impl ProcState {
    /// Fresh state with an unknown cwd and the given initial chain.
    pub fn fresh(chain: Vec<Rc<str>>) -> Self {
        Self {
            fds: FdTable::default(),
            cwd: Located::unknown(),
            chain,
            pending: BTreeMap::new(),
            epoll: EpollMap::default(),
        }
    }

    /// State a child starts with: copies of the cwd and chain; `fds` supplied by the caller
    /// (a copy of the parent's table, or empty when the copy budget is exhausted).
    pub fn child_of(parent: &ProcState, fds: FdTable) -> Self {
        Self {
            fds,
            cwd: parent.cwd.clone(),
            chain: parent.chain.clone(),
            pending: BTreeMap::new(),
            epoll: EpollMap::default(),
        }
    }

    /// Forgets what this instance knew through descriptor number `fd` (closed, reused or
    /// dropped by exec): its pending connects and its `epoll` registrations.
    pub fn forget_fd(&mut self, fd: i64) {
        self.pending.remove(&fd);
        self.epoll.forget(fd);
    }

    /// Appends an executable to the chain, eliding middle entries to respect
    /// [`MAX_CHAIN_ENTRIES`] and [`MAX_CHAIN_BYTES`]. The root entry and the newest entry are
    /// always kept. Returns true when anything was elided.
    pub fn push_chain(&mut self, exe: &str) -> bool {
        self.chain.push(Rc::from(exe));
        trim_chain(&mut self.chain)
    }
}

/// Enforces the chain bounds in place; returns true when entries were elided.
pub(crate) fn trim_chain(chain: &mut Vec<Rc<str>>) -> bool {
    let mut elided = false;
    // Each iteration either replaces chain[1] by the marker (at most once) or removes one
    // entry, so the loop runs at most `chain.len() + 1` times.
    let max_iterations = chain.len().saturating_add(2);
    for _ in 0..max_iterations {
        let bytes: usize = chain.iter().map(|e| e.len()).sum();
        if chain.len() <= MAX_CHAIN_ENTRIES && bytes <= MAX_CHAIN_BYTES {
            break;
        }
        let len = chain.len();
        let marker_at_1 = chain.get(1).is_some_and(|e| &**e == CHAIN_ELIDED);
        if !marker_at_1 && len >= 3 {
            if let Some(slot) = chain.get_mut(1) {
                *slot = Rc::from(CHAIN_ELIDED);
                elided = true;
            }
        } else if marker_at_1 && len >= 4 {
            chain.remove(2);
            elided = true;
        } else {
            break;
        }
    }
    elided
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: &str, cloexec: Option<bool>) -> FdEntry {
        FdEntry::new(
            Target::Path {
                path: Rc::from(path),
                relation: Relation::Direct,
            },
            cloexec,
            "e1",
        )
    }

    #[test]
    fn table_limit_and_replace() {
        let mut t = FdTable::default();
        assert!(t.insert(3, entry("/a", Some(false)), 2));
        assert!(t.insert(4, entry("/b", Some(false)), 2));
        assert!(!t.insert(5, entry("/c", Some(false)), 2));
        assert!(
            t.insert(4, entry("/d", Some(false)), 2),
            "replacing at the limit is allowed"
        );
        assert!(!t.insert(-1, entry("/x", Some(false)), 10));
        assert_eq!(t.len(), 2);
    }

    #[test]
    fn exec_removes_cloexec_and_unknown() {
        let mut t = FdTable::default();
        t.insert(3, entry("/a", Some(true)), 10);
        t.insert(4, entry("/b", Some(false)), 10);
        t.insert(5, entry("/c", None), 10);
        t.set_cloexec(4, Some(true));
        t.set_cloexec(4, Some(false));
        let closed = t.apply_exec();
        assert_eq!(closed, vec![3, 5]);
        assert!(t.get(4).is_some());
        assert_eq!(t.apply_exec(), Vec::<i64>::new());
    }

    #[test]
    fn epoll_map_registrations_and_forget() {
        let mut m = EpollMap::default();
        assert!(m.insert(5, 6, 600, 10));
        assert!(m.insert(5, 7, 700, 10));
        assert!(m.insert(9, 6, 601, 10));
        assert_eq!(m.lookup(5, 600), Some(6));
        // Re-registering the data on another descriptor replaces the old mapping.
        assert!(m.insert(5, 8, 600, 10));
        assert_eq!(m.lookup(5, 600), Some(8));
        assert_eq!(m.len(), 3);
        // Closing a watched descriptor forgets it on every epoll instance.
        m.forget(6);
        assert_eq!(m.lookup(9, 601), None);
        // Closing an epoll descriptor forgets everything registered on it.
        m.forget(5);
        assert_eq!(m.len(), 0);
        // The bound refuses new entries but not replacements.
        assert!(m.insert(1, 2, 3, 1));
        assert!(!m.insert(1, 4, 5, 1));
        assert!(m.insert(1, 2, 6, 1));
        assert_eq!(m.lookup(1, 6), Some(2));
    }

    #[test]
    fn keys_in_range() {
        let mut t = FdTable::default();
        for fd in [1, 3, 5, 7] {
            t.insert(fd, entry("/a", Some(false)), 10);
        }
        assert_eq!(t.keys_in(3, 6), vec![3, 5]);
        assert!(t.keys_in(6, 3).is_empty());
    }

    #[test]
    fn chain_elision_keeps_root_and_newest() {
        let mut st = ProcState::fresh(vec![Rc::from("/root")]);
        for i in 0..100 {
            st.push_chain(&format!("/bin/p{i}"));
        }
        assert!(st.chain.len() <= MAX_CHAIN_ENTRIES);
        assert_eq!(&*st.chain[0], "/root");
        assert_eq!(&*st.chain[1], CHAIN_ELIDED);
        assert_eq!(&*st.chain[st.chain.len() - 1], "/bin/p99");
        assert_eq!(&*st.chain[st.chain.len() - 2], "/bin/p98");
    }

    #[test]
    fn chain_elision_by_bytes() {
        let long = "x".repeat(3000);
        let mut st = ProcState::fresh(vec![Rc::from("/root")]);
        assert!(!st.push_chain(&format!("/{long}a")));
        assert!(st.push_chain(&format!("/{long}b")));
        assert_eq!(st.chain.len(), 3);
        assert_eq!(&*st.chain[1], CHAIN_ELIDED);
        // Two entries over the byte bound cannot be elided further.
        let mut two = vec![Rc::from(long.as_str()), Rc::from(long.as_str())];
        assert!(!trim_chain(&mut two));
        assert_eq!(two.len(), 2);
    }

    #[test]
    fn chain_just_below_and_at_entry_limit() {
        let mut st = ProcState::fresh(Vec::new());
        for i in 0..MAX_CHAIN_ENTRIES {
            assert!(!st.push_chain(&format!("/b{i}")), "entry {i} fits");
        }
        assert_eq!(st.chain.len(), MAX_CHAIN_ENTRIES);
        assert!(st.push_chain("/over"));
        assert_eq!(st.chain.len(), MAX_CHAIN_ENTRIES);
    }
}
