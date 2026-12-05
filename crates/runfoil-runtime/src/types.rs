//! Public derived-state types: [`Runtime`], [`Op`], [`OpKind`], [`ResolvedPath`],
//! [`Endpoint`], [`ExecInfo`] and [`ProcInfo`].

use std::collections::BTreeMap;

use runfoil_core::{Outcome, ProcessExit, Relation};
use serde::{Deserialize, Serialize};

use crate::path::{file_name, is_library_path};

/// Derived runtime state of one capture, produced by [`crate::reconstruct`].
///
/// Everything here is derived from the evidence document; nothing is persisted in it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Runtime {
    /// Capture ID of the evidence document this state was derived from. Consumers use it
    /// to reject combining a runtime with another capture's document.
    pub capture_id: String,
    /// At most one operation per event, in event order (`event_index` strictly increasing).
    pub ops: Vec<Op>,
    /// One entry per process record of the document, in document order.
    pub processes: Vec<ProcInfo>,
    /// Sorted, unique, machine-readable note codes (see [`crate::notes`]). Never contains
    /// input text.
    pub notes: Vec<String>,
    /// True when an analysis limit made the derived state incomplete (descriptor table,
    /// descriptor copy budget, path length or executable chain limits).
    pub truncated: bool,
}

/// One semantic operation derived from exactly one event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Op {
    /// ID of the event this operation was derived from.
    pub event: String,
    /// Index of that event in `EvidenceDocument::events`.
    pub event_index: usize,
    /// Process instance (`p<N>`) that performed the operation.
    pub process: String,
    /// What the operation is.
    pub kind: OpKind,
    /// Observation outcome. Equal to the event's outcome, except for a `connect` that
    /// reported `pending` (`EINPROGRESS`, `EALREADY`) and was later resolved by
    /// `getsockopt(SO_ERROR)` (an error value; or 0 after the descriptor was reported
    /// writable or carried data) or shown established by a `connect` on the same descriptor
    /// that failed with `EISCONN` (a derivation; the resolver, and for `SO_ERROR` 0 the
    /// readiness event, are in `supporting`).
    pub outcome: Outcome,
    /// Errno name of a failed operation (for a connect resolved as failed: the `SO_ERROR`
    /// value; `None` for a connect resolved as completed).
    pub errno: Option<String>,
    /// Primary path: the path operated on, the source of a rename/link, the program of an
    /// exec, or the file behind the descriptor used. `None` when not established.
    pub path: Option<ResolvedPath>,
    /// Secondary path: the destination of a rename/link/symlink, or the source file of a
    /// transfer (`sendfile`, `sendfile64`, `copy_file_range`, `splice`, `tee`, and the
    /// reflink clone `ioctl`s `FICLONE`, `FICLONERANGE`, `BTRFS_IOC_CLONE`,
    /// `BTRFS_IOC_CLONE_RANGE`). A completed transfer with `path2` is a read of `bytes`
    /// bytes from that file by the process (of unknown size for a clone, whose `bytes` is
    /// `None`).
    pub path2: Option<ResolvedPath>,
    /// Network endpoint (connect/bind/sendto address, or the endpoint recorded for the socket
    /// descriptor used). Never taken from a `-y` socket annotation.
    pub endpoint: Option<Endpoint>,
    /// Descriptor the operation used, or for open/socket/accept the descriptor it returned.
    pub fd: Option<i64>,
    /// Bytes transferred (completed read/write/send/recv and transfer families: the return
    /// value).
    pub bytes: Option<i64>,
    /// Relevant flag names as recorded (open flags, clone flags, protections, signal name,
    /// mode literal, ...), in recorded order. See the crate documentation per kind.
    pub flags: Vec<String>,
    /// Child process instance created by a `Spawn`.
    pub child: Option<String>,
    /// Program and argument vector of an `Exec`.
    pub exec: Option<ExecInfo>,
    /// For a `pidfd_send_signal` `Signal`: the PID of the process its descriptor refers to,
    /// from a `pid:N` `-y` annotation on the argument, else from the descriptor table
    /// (`pidfd_open(N)`, or the child of a `clone`/`clone3` with `CLONE_PIDFD` that
    /// returned the descriptor), with the usual descriptor lifetime (close, reuse, exec).
    /// `None` when not established, and for every other op.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pidfd_target: Option<i64>,
    /// Other event IDs the derivation relied on (descriptor/cwd establishing events,
    /// socket connect/bind events, the `getsockopt(SO_ERROR)` or `EISCONN` connect that
    /// resolved a pending connect and the readiness event an `SO_ERROR` of 0 relied on, on
    /// such a resolver the connects it resolved and that readiness event, the pidfd
    /// establishing events of a `pidfd_send_signal`), in event order, unique, never the
    /// operation's own event.
    pub supporting: Vec<String>,
}

/// A path with the strength of the evidence that establishes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedPath {
    /// Lexically normalized path. Absolute when established; `./rel` (relative to an
    /// unknown directory) when the base directory is not known. When the evidence was
    /// imported with `--redact-home` (`capture.redaction.home_paths`), `/home/<user>` and
    /// `/Users/<user>` prefixes are `[USER]` here even when the user name came from a
    /// relative component.
    pub path: String,
    /// `direct` (absolute path argument whose normalization cancelled no `..`, or `-y`
    /// annotation on this event), `derived` (descriptor table lookup, cwd or dirfd join, or
    /// an absolute argument in which a `..` cancelled a component: a symbolic link can make
    /// the kernel resolve it elsewhere) or `unknown` (relative to an unknown directory).
    pub relation: Relation,
    /// Immediate establishing events of a derivation (the open that created the descriptor,
    /// the dup that copied it, the chdir that set the cwd). Empty for `direct`, and for a
    /// `derived` path whose only derivation is the lexical `..` step.
    pub via: Vec<String>,
    /// The path argument as recorded, when `path` is not simply its normalization: a `..`
    /// cancelled a component, or `path` is the kernel-resolved `-y` return annotation of an
    /// open and differs from what the argument resolves to. For display; `None` otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub literal: Option<String>,
}

/// A socket address.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    /// `inet`, `inet6`, `unix`, `netlink` or `other`.
    pub family: String,
    /// `inet`/`inet6`: the address text (`127.0.0.1`, `::1`). `unix`: the socket path, `@name`
    /// for the abstract namespace, `<unnamed>` when absent. `netlink`: `pid=N[,groups=G]`.
    /// `other`: the recorded family token (e.g. `AF_PACKET`).
    pub address: String,
    /// Port for `inet`/`inet6` when recorded.
    pub port: Option<u16>,
}

impl Endpoint {
    /// Stable key `family:address[:port]`; IPv6 addresses are bracketed
    /// (`inet6:[::1]:443`). Suitable for graph node IDs.
    pub fn key(&self) -> String {
        let address = if self.family == "inet6" {
            format!("[{}]", self.address)
        } else {
            self.address.clone()
        };
        match self.port {
            Some(port) => format!("{}:{}:{}", self.family, address, port),
            None => format!("{}:{}", self.family, address),
        }
    }
}

/// Program image and arguments of an exec.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecInfo {
    /// Resolved program path (same as the op's `path.path`).
    pub path: String,
    /// Argument vector as recorded (already redacted by the importer). Non-UTF-8 elements are
    /// rendered with `\xHH` escapes, elided elements as `...`.
    pub argv: Vec<String>,
}

/// Derived per-process information.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcInfo {
    /// Process instance ID (`p<N>`).
    pub id: String,
    /// Parent instance, when the document links one that exists.
    pub parent: Option<String>,
    /// Executables from the root of the observed ancestry to this process: inherited from
    /// the parent at spawn, one entry appended per successful exec. `?` marks an unknown
    /// image (unknown ancestry, no exec observed for a process attached mid-life, or an exec
    /// whose arguments are unreliable or name an unknown descriptor); `...` marks entries
    /// elided by the per-chain bound or by the global byte budget for materialized chains
    /// (then the chain is `...` plus, when short, the newest entry).
    pub exe_chain: Vec<String>,
    /// `exe_chain` joined with `>`. The cross-capture process identity used by compare.
    pub role: String,
    /// Termination copied from the process record.
    pub exit: Option<ProcessExit>,
    /// Child instances (records whose parent is this instance), in document order.
    pub children: Vec<String>,
}

/// Kind of a derived operation. The syscall → kind table is in the crate documentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpKind {
    /// Program execution (`execve`, `execveat`).
    Exec,
    /// Process creation (`clone`, `clone3`, `fork`, `vfork` without `CLONE_THREAD`).
    Spawn,
    /// Process termination record (`+++ exited with N +++`).
    Exit,
    /// Process termination by signal (`+++ killed by SIG +++`).
    Killed,
    /// Open for reading (no write access mode, no create).
    OpenRead,
    /// Open with a write-capable access mode. Establishes neither a write nor a new file.
    OpenWriteCapable,
    /// New file established: `O_CREAT|O_EXCL` success, `mknod`.
    CreateNew,
    /// `creat` or `O_CREAT` without `O_EXCL` success: created or truncated (unknown which).
    CreateOrTruncate,
    /// Read-family call (`bytes` = return value).
    Read,
    /// Write-family call, or a transfer to a known non-socket descriptor (`bytes` = return
    /// value). A write is established only with `outcome == completed` and `bytes > 0`.
    Write,
    /// Existence/metadata probe: stat/access/readlink families, failed library opens.
    Probe,
    /// `unlink`/`unlinkat`.
    Unlink,
    /// `rename` family (`path` → `path2`).
    Rename,
    /// `link`/`symlink` families (`path` = existing file or symlink target, `path2` = new
    /// name).
    Link,
    /// `mkdir`/`mkdirat`.
    Mkdir,
    /// `rmdir`, `unlinkat(AT_REMOVEDIR)`.
    Rmdir,
    /// `chmod` family.
    Chmod,
    /// `chown` family.
    Chown,
    /// `truncate`/`ftruncate`.
    Truncate,
    /// `chdir`/`fchdir`.
    Chdir,
    /// `socket`/`socketpair`.
    Socket,
    /// `connect`.
    Connect,
    /// `bind`.
    Bind,
    /// `listen`.
    Listen,
    /// `accept`/`accept4`.
    Accept,
    /// `send` family, or a transfer to a socket.
    Send,
    /// `recv` family.
    Recv,
    /// `getsockopt(SOL_SOCKET, SO_ERROR)`.
    SockOptResult,
    /// Library load: successful read-only open of a library path, or an `mmap` with
    /// `PROT_EXEC` or `MAP_DENYWRITE` of a descriptor resolved to a path.
    MapLibrary,
    /// `mmap` with `PROT_WRITE|PROT_EXEC`.
    MapExecWritable,
    /// `mprotect`/`pkey_mprotect` with `PROT_WRITE|PROT_EXEC`.
    ProtectExecWritable,
    /// Signal delivery record or signal-sending call.
    Signal,
    /// Credential change (`set*id`, `setgroups`, `capset`).
    SetCredentials,
    /// `ptrace`.
    Ptrace,
    /// Semantically meaningful but unclassified (thread creation, executable mapping of an
    /// unresolved descriptor, transfer to an unknown descriptor: `path2`/`bytes` still set).
    Other,
}

impl OpKind {
    /// Every kind, in declaration order.
    pub const ALL: [OpKind; 35] = [
        OpKind::Exec,
        OpKind::Spawn,
        OpKind::Exit,
        OpKind::Killed,
        OpKind::OpenRead,
        OpKind::OpenWriteCapable,
        OpKind::CreateNew,
        OpKind::CreateOrTruncate,
        OpKind::Read,
        OpKind::Write,
        OpKind::Probe,
        OpKind::Unlink,
        OpKind::Rename,
        OpKind::Link,
        OpKind::Mkdir,
        OpKind::Rmdir,
        OpKind::Chmod,
        OpKind::Chown,
        OpKind::Truncate,
        OpKind::Chdir,
        OpKind::Socket,
        OpKind::Connect,
        OpKind::Bind,
        OpKind::Listen,
        OpKind::Accept,
        OpKind::Send,
        OpKind::Recv,
        OpKind::SockOptResult,
        OpKind::MapLibrary,
        OpKind::MapExecWritable,
        OpKind::ProtectExecWritable,
        OpKind::Signal,
        OpKind::SetCredentials,
        OpKind::Ptrace,
        OpKind::Other,
    ];

    /// The snake_case name used in serialized output (`open_write_capable`, ...).
    pub fn as_str(self) -> &'static str {
        match self {
            OpKind::Exec => "exec",
            OpKind::Spawn => "spawn",
            OpKind::Exit => "exit",
            OpKind::Killed => "killed",
            OpKind::OpenRead => "open_read",
            OpKind::OpenWriteCapable => "open_write_capable",
            OpKind::CreateNew => "create_new",
            OpKind::CreateOrTruncate => "create_or_truncate",
            OpKind::Read => "read",
            OpKind::Write => "write",
            OpKind::Probe => "probe",
            OpKind::Unlink => "unlink",
            OpKind::Rename => "rename",
            OpKind::Link => "link",
            OpKind::Mkdir => "mkdir",
            OpKind::Rmdir => "rmdir",
            OpKind::Chmod => "chmod",
            OpKind::Chown => "chown",
            OpKind::Truncate => "truncate",
            OpKind::Chdir => "chdir",
            OpKind::Socket => "socket",
            OpKind::Connect => "connect",
            OpKind::Bind => "bind",
            OpKind::Listen => "listen",
            OpKind::Accept => "accept",
            OpKind::Send => "send",
            OpKind::Recv => "recv",
            OpKind::SockOptResult => "sock_opt_result",
            OpKind::MapLibrary => "map_library",
            OpKind::MapExecWritable => "map_exec_writable",
            OpKind::ProtectExecWritable => "protect_exec_writable",
            OpKind::Signal => "signal",
            OpKind::SetCredentials => "set_credentials",
            OpKind::Ptrace => "ptrace",
            OpKind::Other => "other",
        }
    }
}

impl std::fmt::Display for OpKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Op {
    /// True when the recorded outcome is `completed`.
    pub fn succeeded(&self) -> bool {
        self.outcome == Outcome::Completed
    }

    /// True for a failed `Probe` of a library path (`*.so`, `*.so.<digits>...`): a loader
    /// search step.
    pub fn is_library_probe(&self) -> bool {
        self.kind == OpKind::Probe
            && self.outcome == Outcome::Failed
            && self.path.as_ref().is_some_and(|p| is_library_path(&p.path))
    }

    /// True for a completed `MapLibrary` with a known path.
    pub fn is_library_load(&self) -> bool {
        self.kind == OpKind::MapLibrary && self.outcome == Outcome::Completed && self.path.is_some()
    }

    /// Path text of `path`, if any.
    pub fn path_str(&self) -> Option<&str> {
        self.path.as_ref().map(|p| p.path.as_str())
    }
}

impl Runtime {
    /// Looks up a process by instance ID.
    ///
    /// The runtime keeps the evidence's process records in document order, and in every
    /// document that passes structural verification they are numbered `p1`, `p2`, ... in
    /// that order (`runfoil-evidence` rejects another order or a gap), so `pN` is a direct
    /// index. Only for an unverified document whose records are out of order does this fall
    /// back to a linear search.
    pub fn process(&self, id: &str) -> Option<&ProcInfo> {
        if let Some(n) = runfoil_core::ids::parse_process_id(id)
            && let Some(idx) = usize::try_from(n).ok().and_then(|n| n.checked_sub(1))
            && let Some(p) = self.processes.get(idx)
            && p.id == id
        {
            return Some(p);
        }
        self.processes.iter().find(|p| p.id == id)
    }

    /// Operations of one process instance, in event order.
    pub fn ops_of<'a>(&'a self, process: &'a str) -> impl Iterator<Item = &'a Op> + 'a {
        self.ops.iter().filter(move |op| op.process == process)
    }

    /// The operation derived from the event at `event_index`, if any (binary search).
    pub fn op_at_event_index(&self, event_index: usize) -> Option<&Op> {
        self.ops
            .binary_search_by_key(&event_index, |op| op.event_index)
            .ok()
            .and_then(|i| self.ops.get(i))
    }

    /// For the library probe at `ops[index]` ([`Op::is_library_probe`]), the index of the
    /// first later successful library load ([`Op::is_library_load`]) in the same process
    /// under the same file name — a successful loader fallback. A load matches by the file
    /// name of its `path` or of its recorded path argument ([`ResolvedPath::literal`]): a
    /// soname opened through a symbolic link (`openat(…/libfoo.so.1) =
    /// 3</…/libfoo.so.1.4.2>`, where `path` is the kernel-resolved target) satisfies the
    /// earlier probes for `libfoo.so.1`. `None` when `ops[index]` is not a library probe or
    /// the probe was never satisfied. Linear scan; use [`Runtime::library_probe_fallbacks`]
    /// for all probes at once.
    pub fn probe_satisfied_by(&self, index: usize) -> Option<usize> {
        let probe = self.ops.get(index)?;
        if !probe.is_library_probe() {
            return None;
        }
        let name = file_name(probe.path_str()?);
        self.ops
            .iter()
            .enumerate()
            .skip(index.saturating_add(1))
            .find(|(_, op)| {
                op.process == probe.process
                    && op.is_library_load()
                    && load_names(op).any(|n| n == name)
            })
            .map(|(i, _)| i)
    }

    /// Every satisfied library probe: map from probe op index to the index of the first later
    /// successful load in the same process under the same file name (of the load's `path` or
    /// of its [`ResolvedPath::literal`], as in [`Runtime::probe_satisfied_by`]).
    /// O(n log n).
    pub fn library_probe_fallbacks(&self) -> BTreeMap<usize, usize> {
        let mut next_load: BTreeMap<(&str, &str), usize> = BTreeMap::new();
        let mut out = BTreeMap::new();
        for (i, op) in self.ops.iter().enumerate().rev() {
            if op.is_library_load() {
                for name in load_names(op) {
                    next_load.insert((op.process.as_str(), name), i);
                }
            } else if op.is_library_probe()
                && let Some(path) = op.path_str()
                && let Some(&j) = next_load.get(&(op.process.as_str(), file_name(path)))
            {
                out.insert(i, j);
            }
        }
        out
    }
}

/// File names under which the library load `op` satisfies a probe: the file name of its
/// `path`, and that of its recorded path argument ([`ResolvedPath::literal`]) when it is
/// another non-empty name (the argument named a symbolic link that the `-y` annotation
/// resolved).
fn load_names(op: &Op) -> impl Iterator<Item = &str> {
    let resolved = op.path.as_ref();
    let name = resolved.map(|p| file_name(&p.path));
    let literal = resolved
        .and_then(|p| p.literal.as_deref())
        .map(file_name)
        .filter(|l| !l.is_empty() && Some(*l) != name);
    name.into_iter().chain(literal)
}
