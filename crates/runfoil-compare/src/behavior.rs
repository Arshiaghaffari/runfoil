//! Normalized behavior types shared by diff, fingerprint and baseline.

use std::cmp::Ordering;
use std::sync::Arc;

use runfoil_core::{Completeness, Outcome};
use serde::{Deserialize, Serialize};

use crate::options::NormalizationOptions;

/// Behavior kind: the first field of every matching key and canonical line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BehaviorKind {
    /// Program execution (`execve`/`execveat`).
    Exec,
    /// Process relationships and lifecycle: spawn, exit, killed, ptrace.
    Process,
    /// File and directory activity.
    File,
    /// Shared-library loads and unsatisfied loader probes.
    Library,
    /// Network destinations and local endpoints.
    Network,
    /// Signals received or sent.
    Signal,
    /// Credential changes.
    Credential,
    /// Writable-and-executable memory.
    Memory,
}

impl BehaviorKind {
    /// Every kind, in declaration order.
    pub const ALL: [BehaviorKind; 8] = [
        BehaviorKind::Exec,
        BehaviorKind::Process,
        BehaviorKind::File,
        BehaviorKind::Library,
        BehaviorKind::Network,
        BehaviorKind::Signal,
        BehaviorKind::Credential,
        BehaviorKind::Memory,
    ];

    /// The serialized snake_case name.
    pub fn as_str(self) -> &'static str {
        match self {
            BehaviorKind::Exec => "exec",
            BehaviorKind::Process => "process",
            BehaviorKind::File => "file",
            BehaviorKind::Library => "library",
            BehaviorKind::Network => "network",
            BehaviorKind::Signal => "signal",
            BehaviorKind::Credential => "credential",
            BehaviorKind::Memory => "memory",
        }
    }
}

impl Ord for BehaviorKind {
    /// Ordered by serialized name, so sorted output follows the canonical text.
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl PartialOrd for BehaviorKind {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl std::fmt::Display for BehaviorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Operation class: the third field of every matching key and canonical line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpClass {
    /// Program execution. Kind `exec`.
    Exec,
    /// Process creation; target = the child's role. Kind `process`.
    Spawn,
    /// Normal termination; target = exit code. Kind `process`.
    Exit,
    /// Termination by signal; target = signal name. Kind `process`.
    Killed,
    /// `ptrace` request. Kind `process`.
    Ptrace,
    /// Read-only open. Kind `file`.
    OpenRead,
    /// Open with a write-capable access mode (establishes neither a write nor a new file).
    /// Kind `file`.
    OpenWriteCapable,
    /// New file established (`O_CREAT|O_EXCL`, `mknod`). Kind `file`.
    CreateNew,
    /// Created or truncated, unknown which (`creat`, `O_CREAT` without `O_EXCL`). Kind
    /// `file`.
    CreateOrTruncate,
    /// Confirmed write (completed, positive byte count) or a write attempt that did not
    /// complete. Kind `file`.
    Write,
    /// `truncate`/`ftruncate`. Kind `file`.
    Truncate,
    /// `unlink`/`rmdir`. Kind `file`.
    Delete,
    /// `rename` family; target = `<from> -> <to>`. Kind `file`.
    Rename,
    /// `link`/`symlink` family; target = `<existing or symlink target> -> <new name>`. Kind
    /// `file`.
    Link,
    /// `mkdir`. Kind `file`.
    Mkdir,
    /// `chmod` family; target = `<path>` plus ` mode=<mode>` when recorded. Kind `file`.
    Chmod,
    /// `chown` family. Kind `file`.
    Chown,
    /// Existence/metadata probe (kind `file`), or an unsatisfied loader probe of a library
    /// path (kind `library`).
    Probe,
    /// Working-directory change. Kind `file`.
    Chdir,
    /// Shared-library load. Kind `library`.
    Load,
    /// Outgoing connection; target = destination. Kind `network`.
    Connect,
    /// Local bind; target = local endpoint (port 0 dropped). Kind `network`.
    Bind,
    /// Listening socket; target = local endpoint. Kind `network`.
    Listen,
    /// Accepted connection; target = listening endpoint. Kind `network`.
    Accept,
    /// Data sent; target = destination. Kind `network`.
    Send,
    /// Signal delivered to the actor; target = signal name. Kind `signal`.
    SignalReceived,
    /// Signal sent by the actor (destination PID dropped); target = signal. Kind `signal`.
    SignalSent,
    /// Credential change; target = `<syscall> <ids>`. Kind `credential`.
    SetCredentials,
    /// `mmap` with `PROT_WRITE|PROT_EXEC`. Kind `memory`.
    MapExecWritable,
    /// `mprotect` with `PROT_WRITE|PROT_EXEC`. Kind `memory`.
    ProtectExecWritable,
}

impl OpClass {
    /// Every class, in declaration order.
    pub const ALL: [OpClass; 30] = [
        OpClass::Exec,
        OpClass::Spawn,
        OpClass::Exit,
        OpClass::Killed,
        OpClass::Ptrace,
        OpClass::OpenRead,
        OpClass::OpenWriteCapable,
        OpClass::CreateNew,
        OpClass::CreateOrTruncate,
        OpClass::Write,
        OpClass::Truncate,
        OpClass::Delete,
        OpClass::Rename,
        OpClass::Link,
        OpClass::Mkdir,
        OpClass::Chmod,
        OpClass::Chown,
        OpClass::Probe,
        OpClass::Chdir,
        OpClass::Load,
        OpClass::Connect,
        OpClass::Bind,
        OpClass::Listen,
        OpClass::Accept,
        OpClass::Send,
        OpClass::SignalReceived,
        OpClass::SignalSent,
        OpClass::SetCredentials,
        OpClass::MapExecWritable,
        OpClass::ProtectExecWritable,
    ];

    /// The serialized snake_case name.
    pub fn as_str(self) -> &'static str {
        match self {
            OpClass::Exec => "exec",
            OpClass::Spawn => "spawn",
            OpClass::Exit => "exit",
            OpClass::Killed => "killed",
            OpClass::Ptrace => "ptrace",
            OpClass::OpenRead => "open_read",
            OpClass::OpenWriteCapable => "open_write_capable",
            OpClass::CreateNew => "create_new",
            OpClass::CreateOrTruncate => "create_or_truncate",
            OpClass::Write => "write",
            OpClass::Truncate => "truncate",
            OpClass::Delete => "delete",
            OpClass::Rename => "rename",
            OpClass::Link => "link",
            OpClass::Mkdir => "mkdir",
            OpClass::Chmod => "chmod",
            OpClass::Chown => "chown",
            OpClass::Probe => "probe",
            OpClass::Chdir => "chdir",
            OpClass::Load => "load",
            OpClass::Connect => "connect",
            OpClass::Bind => "bind",
            OpClass::Listen => "listen",
            OpClass::Accept => "accept",
            OpClass::Send => "send",
            OpClass::SignalReceived => "signal_received",
            OpClass::SignalSent => "signal_sent",
            OpClass::SetCredentials => "set_credentials",
            OpClass::MapExecWritable => "map_exec_writable",
            OpClass::ProtectExecWritable => "protect_exec_writable",
        }
    }

    /// True when `self` is a valid operation class for behavior kind `kind`.
    pub fn belongs_to(self, kind: BehaviorKind) -> bool {
        use BehaviorKind as B;
        use OpClass as C;
        match self {
            C::Exec => kind == B::Exec,
            C::Spawn | C::Exit | C::Killed | C::Ptrace => kind == B::Process,
            C::OpenRead
            | C::OpenWriteCapable
            | C::CreateNew
            | C::CreateOrTruncate
            | C::Write
            | C::Truncate
            | C::Delete
            | C::Rename
            | C::Link
            | C::Mkdir
            | C::Chmod
            | C::Chown
            | C::Chdir => kind == B::File,
            C::Probe => kind == B::File || kind == B::Library,
            C::Load => kind == B::Library,
            C::Connect | C::Bind | C::Listen | C::Accept | C::Send => kind == B::Network,
            C::SignalReceived | C::SignalSent => kind == B::Signal,
            C::SetCredentials => kind == B::Credential,
            C::MapExecWritable | C::ProtectExecWritable => kind == B::Memory,
        }
    }

    /// True for file classes that change file-system state (or attempt to): the
    /// "modification" category of baseline comparison.
    pub fn is_modification(self) -> bool {
        matches!(
            self,
            OpClass::CreateNew
                | OpClass::CreateOrTruncate
                | OpClass::Write
                | OpClass::Truncate
                | OpClass::Delete
                | OpClass::Rename
                | OpClass::Link
                | OpClass::Mkdir
                | OpClass::Chmod
                | OpClass::Chown
        )
    }
}

impl Ord for OpClass {
    /// Ordered by serialized name, so sorted output follows the canonical text.
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl PartialOrd for OpClass {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl std::fmt::Display for OpClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The serialized snake_case name of an observation outcome.
pub fn outcome_str(o: Outcome) -> &'static str {
    match o {
        Outcome::Attempted => "attempted",
        Outcome::Completed => "completed",
        Outcome::Failed => "failed",
        Outcome::Pending => "pending",
        Outcome::Unknown => "unknown",
    }
}

/// An actor role (an executable chain joined with `>`), shared rather than copied.
///
/// A role can be up to [`crate::MAX_TARGET_BYTES`] long, and one process can perform any
/// number of distinct operations. Normalization builds each role string once and every
/// behavior key that uses it holds a reference-counted handle to the same text, so memory
/// grows with the distinct roles, not with operations × role bytes. Equality, ordering and
/// hashing are those of the text (a shared handle compares equal without reading it);
/// serialized as a plain JSON string.
#[derive(Clone, Default)]
pub struct Role(Arc<str>);

impl Role {
    /// A role with the given text.
    pub fn new(text: &str) -> Self {
        Self(Arc::from(text))
    }

    /// The role text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// True when both handles share one allocation (then the texts are equal).
    pub fn shares_text_with(&self, other: &Role) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl From<String> for Role {
    fn from(s: String) -> Self {
        Self(Arc::from(s))
    }
}

impl From<&str> for Role {
    fn from(s: &str) -> Self {
        Self::new(s)
    }
}

impl std::ops::Deref for Role {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for Role {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl std::borrow::Borrow<str> for Role {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl PartialEq for Role {
    fn eq(&self, other: &Self) -> bool {
        self.shares_text_with(other) || self.0 == other.0
    }
}

impl Eq for Role {}

impl Ord for Role {
    fn cmp(&self, other: &Self) -> Ordering {
        if self.shares_text_with(other) {
            Ordering::Equal
        } else {
            self.0.cmp(&other.0)
        }
    }
}

impl PartialOrd for Role {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl std::hash::Hash for Role {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

impl PartialEq<str> for Role {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for Role {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<String> for Role {
    fn eq(&self, other: &String) -> bool {
        self.as_str() == other.as_str()
    }
}

impl PartialEq<Role> for str {
    fn eq(&self, other: &Role) -> bool {
        self == other.as_str()
    }
}

impl PartialEq<Role> for &str {
    fn eq(&self, other: &Role) -> bool {
        *self == other.as_str()
    }
}

impl PartialEq<Role> for String {
    fn eq(&self, other: &Role) -> bool {
        self.as_str() == other.as_str()
    }
}

impl std::fmt::Debug for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self.as_str(), f)
    }
}

impl std::fmt::Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Role {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Role {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(Role::from)
    }
}

/// Cross-capture matching key of a behavior: `(kind, actor, op, target)`.
///
/// No field ever contains a per-capture identifier (capture ID, process ID `p<N>`, event ID
/// `e<N>`, PID, TID, descriptor number or address).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BehaviorKey {
    /// Behavior kind.
    pub kind: BehaviorKind,
    /// Role of the acting process at the time of the operation: its executable chain
    /// (normalized paths joined with `>`). Empty for the launcher of the traced root (the
    /// root before its first successful exec); `?` marks an unknown image, and is also the
    /// actor of a record the importer marked `ambiguous_pid_reuse`. Shared between keys
    /// ([`Role`]).
    pub actor: Role,
    /// Operation class.
    pub op: OpClass,
    /// Normalized target (path, endpoint, child role, exit status, signal, ...).
    pub target: String,
}

/// One observed outcome of a behavior, with its multiplicity and supporting events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Variant {
    /// Observation outcome.
    pub outcome: Outcome,
    /// Errno name, when recorded.
    pub errno: Option<String>,
    /// Number of operations with this key and outcome (always counted; compared only with
    /// `count_multiplicity`).
    pub count: u64,
    /// Capture-scoped event IDs of the first operations, in event order (bounded by
    /// `AnalysisLimits::max_refs_per_finding`).
    pub events: Vec<String>,
    /// Supporting events not listed because of the bound.
    pub events_omitted: u64,
}

impl Variant {
    /// `(outcome, errno)` pair that identifies the variant within a behavior.
    pub fn signature(&self) -> (&'static str, Option<&str>) {
        (outcome_str(self.outcome), self.errno.as_deref())
    }
}

/// A normalized behavior: a matching key and every outcome observed for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Behavior {
    /// Matching key.
    pub key: BehaviorKey,
    /// Observed outcomes, sorted by `(outcome, errno)`, unique.
    pub variants: Vec<Variant>,
    /// For `exec` behaviors: the (already redacted, bounded) argument vector of the first
    /// observation. Detail only; never part of the key or the fingerprint.
    pub argv: Option<Vec<String>>,
}

/// Coverage note: a stable code plus a fixed explanatory sentence (never input text).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageNote {
    /// Stable snake_case code (see [`crate::notes`]).
    pub code: String,
    /// Fixed explanation.
    pub message: String,
}

/// Exit statuses observed for one role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleExits {
    /// Normalized role (executable chain).
    pub role: String,
    /// Sorted, unique statuses: `exited <code>`, `killed <signal>[ core_dumped]`,
    /// `unknown`, or `not_observed` (no termination record in the capture).
    pub statuses: Vec<String>,
}

/// Counters describing what normalization did with the runtime operations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NormalizationStats {
    /// Runtime operations examined.
    pub ops_total: u64,
    /// Operations that became (or were merged into) a behavior.
    pub ops_mapped: u64,
    /// Operations with no behavior in this profile (reads, receives, socket creation,
    /// descriptor plumbing, zero-byte writes, ...).
    pub ops_ignored: u64,
    /// Operations whose target could not be established (unknown descriptor, missing
    /// endpoint); not represented.
    pub ops_unresolved: u64,
    /// Failed library probes satisfied by a later successful load of the same file name in
    /// the same process; folded away.
    pub probes_folded: u64,
    /// Operations dropped because `max_behaviors` was reached.
    pub ops_dropped: u64,
    /// Values longer than the target bound, truncated: targets once per operation, actor
    /// roles once per distinct role (roles are built once and shared).
    pub targets_truncated: u64,
}

/// One capture normalized with the `runfoil-norm/1` profile.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Normalized {
    /// Always [`runfoil_core::version::NORMALIZATION_PROFILE`].
    pub profile: String,
    /// Options used.
    pub options: NormalizationOptions,
    /// Capture ID of the source document (metadata and reference qualifier only).
    pub capture_id: String,
    /// Events in the source document.
    pub event_count: u64,
    /// Completeness copied from the source document.
    pub completeness: Completeness,
    /// True when absences in this capture are coverage-limited: capture or parse coverage
    /// is not complete, the runtime or the behavior list was truncated, or nothing was
    /// observed.
    pub partial: bool,
    /// True when `max_behaviors` was reached.
    pub truncated: bool,
    /// Coverage notes explaining `partial`.
    pub notes: Vec<CoverageNote>,
    /// Behaviors sorted by key, unique keys.
    pub behaviors: Vec<Behavior>,
    /// Exit statuses per role, sorted by role.
    pub exits: Vec<RoleExits>,
    /// Normalization counters.
    pub stats: NormalizationStats,
}

impl Normalized {
    /// Looks up a behavior by key (binary search).
    pub fn behavior(&self, key: &BehaviorKey) -> Option<&Behavior> {
        self.behaviors
            .binary_search_by(|b| b.key.cmp(key))
            .ok()
            .and_then(|i| self.behaviors.get(i))
    }

    /// Number of `(key, outcome, errno)` combinations: the number of canonical lines.
    pub fn line_count(&self) -> usize {
        self.behaviors.iter().map(|b| b.variants.len()).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_match_serde() {
        for k in BehaviorKind::ALL {
            let json = serde_json::to_string(&k).unwrap_or_default();
            assert_eq!(json, format!("\"{}\"", k.as_str()));
        }
        for c in OpClass::ALL {
            let json = serde_json::to_string(&c).unwrap_or_default();
            assert_eq!(json, format!("\"{}\"", c.as_str()));
            assert!(
                BehaviorKind::ALL.iter().any(|k| c.belongs_to(*k)),
                "{c} has no kind"
            );
        }
    }

    #[test]
    fn ordering_follows_names() {
        assert!(BehaviorKind::Exec < BehaviorKind::File);
        assert!(BehaviorKind::Credential < BehaviorKind::Exec);
        assert!(OpClass::Accept < OpClass::Bind);
        assert!(OpClass::Write > OpClass::Truncate);
        let mut all = OpClass::ALL.to_vec();
        all.sort();
        let names: Vec<&str> = all.iter().map(|c| c.as_str()).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        assert_eq!(names, sorted);
    }

    #[test]
    fn outcome_names() {
        for (o, s) in [
            (Outcome::Attempted, "attempted"),
            (Outcome::Completed, "completed"),
            (Outcome::Failed, "failed"),
            (Outcome::Pending, "pending"),
            (Outcome::Unknown, "unknown"),
        ] {
            assert_eq!(outcome_str(o), s);
            assert_eq!(
                serde_json::to_string(&o).unwrap_or_default(),
                format!("\"{s}\"")
            );
        }
    }

    #[test]
    fn modification_classes() {
        assert!(OpClass::Write.is_modification());
        assert!(OpClass::Rename.is_modification());
        assert!(!OpClass::OpenWriteCapable.is_modification());
        assert!(!OpClass::Probe.is_modification());
    }
}
