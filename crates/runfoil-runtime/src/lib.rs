//! Runfoil runtime: derived runtime state reconstructed from an evidence document.
//!
//! [`reconstruct`] walks the events once, in source order, and produces a [`Runtime`]:
//! one semantic [`Op`] per meaningful event (paths resolved, descriptors looked up,
//! endpoints decoded, pending connects resolved) and one [`ProcInfo`] per process instance
//! (parent, executable chain, role, exit, children). The graph, rules, diagnosis, diff,
//! fingerprint and baseline code all consume this layer.
//!
//! The pass is O(events) with bounded state, and building the output is O(processes)
//! (children lists need no membership search; a spawn event finds its child with one
//! lookup): descriptor tables are bounded by [`AnalysisLimits::max_fds_per_process`],
//! spawn-time table copies and bulk flag updates by a work budget, joined paths by a byte
//! bound, executable chains by entry/byte bounds, and the chains and roles copied into the
//! [`ProcInfo`]s by a global byte budget (see *Processes*). Hitting any bound sets
//! [`Runtime::truncated`] and records a code from [`notes`].
//!
//! # Syscall → [`OpKind`]
//!
//! Each event yields at most one op. Events not listed (e.g. `brk`, `wait4`, `exit_group`,
//! `poll`) yield none; `poll`, `select`, `epoll_wait` and `epoll_ctl` (and their variants)
//! still feed the readiness of pending connects (see *Connects*).
//!
//! | Event | Kind | Fields |
//! | --- | --- | --- |
//! | `execve`, `execveat` | `Exec` | `path`, `exec` (path, argv); `execveat` flags. `execveat(fd, "", …, AT_EMPTY_PATH)` (fexecve) names the file behind `fd` (no `path` when `fd` is unknown). An exec of `/proc/self/fd/N` (glibc's fexecve fallback; also `/proc/thread-self/fd/N`, `/dev/fd/N` and `/proc/<own PID or task>/fd/N`) names the file behind descriptor N when the table knows it as a path (`derived`, `literal` = the recorded text); otherwise the recorded text. A completed exec with the importer note `orphan_resume` (unreliable arguments) is an `Exec` with no `path`, `exec` or flags |
//! | `clone`, `clone3`, `fork`, `vfork` (a child instance exists) | `Spawn` | `child`, clone flags |
//! | `clone`/`clone3` with `CLONE_THREAD` and no child instance | `Other` | clone flags |
//! | `+++ exited with N +++` (process, not thread) | `Exit` | — |
//! | `+++ killed by SIG +++` | `Killed` | flags: signal, `core_dumped` |
//! | `open`, `openat`, `openat2`, `creat` | see below | `path`, `fd` (returned), open flags |
//! | `read`, `readv`, `pread64`, `preadv`, `preadv2` | `Read` | `fd`, `path`/`endpoint`, `bytes` |
//! | `write`, `writev`, `pwrite64`, `pwritev`, `pwritev2` | `Write` | `fd`, `path`/`endpoint`, `bytes` |
//! | `sendfile`, `sendfile64`, `copy_file_range`, `splice`, `tee` (transfers) | `Send` to a socket, `Write` to another known descriptor (path, pipe, other object), `Other` to an unknown descriptor | `fd`, `path`/`endpoint` = destination, `path2` = source file, `bytes`; see *Transfers* |
//! | `ioctl` reflink clones: `FICLONE`, `FICLONERANGE`, `BTRFS_IOC_CLONE`, `BTRFS_IOC_CLONE_RANGE` | as transfers | `fd`, `path` = destination, `path2` = source file, flags: request names, no `bytes`; see *Transfers* |
//! | `stat`, `lstat`, `fstat`, `newfstatat`, `fstatat64`, `statx`, `access`, `faccessat`, `faccessat2`, `readlink`, `readlinkat` | `Probe` | `path`, mode/flags |
//! | `unlink`, `unlinkat` | `Unlink` (`Rmdir` with `AT_REMOVEDIR`) | `path` |
//! | `rmdir` | `Rmdir` | `path` |
//! | `rename`, `renameat`, `renameat2` | `Rename` | `path` → `path2` |
//! | `link`, `linkat`, `symlink`, `symlinkat` | `Link` | `path` (existing/target) → `path2` (new name) |
//! | `mkdir`, `mkdirat` | `Mkdir` | `path`, mode |
//! | `mknod`, `mknodat` | `CreateNew` | `path`, mode |
//! | `chmod`, `fchmod`, `fchmodat`, `fchmodat2` | `Chmod` | `path`, mode |
//! | `chown`, `lchown`, `fchown`, `fchownat` (+`32` variants) | `Chown` | `path` |
//! | `truncate`, `ftruncate` (+`64` variants) | `Truncate` | `path` |
//! | `chdir`, `fchdir` | `Chdir` | `path` (new cwd) |
//! | `socket`, `socketpair` | `Socket` | `fd`, flags: domain, type, protocol |
//! | `connect` | `Connect` | `fd`, `endpoint` (from the sockaddr) |
//! | `bind` | `Bind` | `fd`, `endpoint` |
//! | `listen` | `Listen` | `fd`, `endpoint` (bound address) |
//! | `accept`, `accept4` | `Accept` | `fd` (returned), `endpoint` (listening address) |
//! | `send`, `sendto`, `sendmsg`, `sendmmsg` | `Send` | `endpoint` (address argument, else connected peer), `bytes` |
//! | `recv`, `recvfrom`, `recvmsg`, `recvmmsg` | `Recv` | as `Send` |
//! | `getsockopt(SOL_SOCKET, SO_ERROR)` | `SockOptResult` | flags: `SO_ERROR`, value |
//! | `mmap`, `mmap2` with `PROT_WRITE\|PROT_EXEC` | `MapExecWritable` | `path` when file-backed, prot+map flags |
//! | `mmap`, `mmap2` with `PROT_EXEC` or `MAP_DENYWRITE` of a resolved descriptor | `MapLibrary` | `path` |
//! | the same of an unresolved descriptor | `Other` | `fd` |
//! | `mprotect`, `pkey_mprotect` with `PROT_WRITE\|PROT_EXEC` | `ProtectExecWritable` | prot flags |
//! | `--- SIG ---` records, `kill`, `tkill`, `tgkill`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo`, `pidfd_send_signal` | `Signal` | flags: signal; `pidfd_send_signal` also `fd` and [`Op::pidfd_target`] |
//! | `setuid`, `setgid`, `setreuid`, `setregid`, `setresuid`, `setresgid`, `setfsuid`, `setfsgid`, `setgroups` (+`32`), `capset` | `SetCredentials` | flags: numeric ids |
//! | `ptrace` | `Ptrace` | flags: request |
//!
//! Open classification (flags are kept in `Op::flags`). For a completed open whose returned
//! descriptor carries a path-like `-y` annotation (`ret.fd_path`, the path the kernel
//! resolved, symbolic links and `..` included), `path` is that annotation with relation
//! `direct`, and the argument text is kept in [`ResolvedPath::literal`] when it resolves to
//! another path (`O_TMPFILE` opens keep the directory argument). Without an annotation,
//! `path` is the resolved argument (see *Paths*). Classification uses that `path`:
//!
//! * completed with `O_CREAT|O_EXCL` → `CreateNew` (a new file is established);
//! * completed `creat`, or `O_CREAT` without `O_EXCL` → `CreateOrTruncate` (unknown which);
//! * completed read-only open of a library path (`*.so`, `*.so.<digits>[.<digits>…]`) →
//!   `MapLibrary`;
//! * failed read-only, non-creating open of a library path → `Probe` (loader search);
//! * otherwise `OpenWriteCapable` for `O_WRONLY`/`O_RDWR`/`creat`, else `OpenRead`. A
//!   write-capable open is never a write: only a completed `Write` with `bytes > 0` is.
//!
//! # Descriptors
//!
//! Each process instance has its own table, filled by successful `open*`/`creat`,
//! `socket`/`socketpair`, `accept*`, `dup`/`dup2`/`dup3`, `fcntl(F_DUPFD*)`, `pipe`/`pipe2`,
//! descriptor-returning calls such as `eventfd2`/`memfd_create`, and any completed call whose
//! return carries a `-y` annotation. `close` and `close_range` remove entries; a new
//! descriptor with a reused number replaces the old entry. `O_CLOEXEC`/`FD_CLOEXEC`
//! (`fcntl(F_SETFD)`, `ioctl(FIOCLEX)`, `dup3`, `F_DUPFD_CLOEXEC`, `CLOSE_RANGE_CLOEXEC`)
//! entries are dropped at a successful exec, and so are entries whose close-on-exec flag
//! is not established (e.g. a socket first seen at `connect`). A spawned child starts with
//! a copy of its parent's table taken at the clone event (a table shared through
//! `CLONE_FILES` is approximated as a copy). A PID reused after exit is a new instance with
//! a fresh table. `pidfd_open(N)` and a `clone`/`clone3` with `CLONE_PIDFD` (the
//! descriptor stored through `parent_tid=[fd]` or `clone3`'s `pidfd`) register a pidfd for
//! PID N or the child (close-on-exec, as the kernel sets it); so does a `pid:N` annotation.
//! `pidfd_send_signal` reports the PID behind its descriptor as [`Op::pidfd_target`], so a
//! closed or reused descriptor never names an earlier process. A `-y` path annotation on the descriptor argument is `direct` evidence;
//! otherwise a table lookup is `derived` with `via` = the establishing event (and the dup
//! that copied it). The evidence keeps annotations as strace printed them, with C-style
//! escapes (`\303\251`, `\74` for `<`); the runtime decodes them as the importer decodes
//! string arguments (bytes that are not UTF-8 render as `\xHH`), so an annotation and an
//! argument naming the same file give the same path. An unknown descriptor stays unknown. A non-path annotation registers the
//! kind of object only: `pipe:[N]` a pipe, `socket:[N]`/`TCP:[…]`/`UDP:[…]`/`UNIX:[…]` (any
//! other `…:[…]`) a socket, `anon_inode:[…]` another object. Socket annotations are never
//! used as paths or endpoints; socket endpoints come from `connect`/`bind`/`accept`
//! addresses. A `CLOSE_RANGE_CLOEXEC` update the work budget cannot pay for forgets the
//! range instead (`fd_copy_limit`).
//!
//! # Paths
//!
//! Paths are normalized lexically ([`normalize_path`]); nothing touches a filesystem. An
//! absolute path argument is `direct`, unless normalization cancelled a `..` against a
//! preceding component (`/tmp/d/../shadow` → `/tmp/shadow`): the preceding component may be
//! a symbolic link, so the result is a lexical guess, `derived` with no `via`, and the
//! recorded text is kept in [`ResolvedPath::literal`] (a `..` at the root, as in
//! `/../etc`, cancels nothing and stays `direct`). A relative path is joined onto the cwd
//! (or the `*at` dirfd): `derived` when the base is known (with `literal` = the relative
//! argument when a `..` in it cancelled a component). The cwd is unknown until a successful
//! `chdir`/`fchdir`; with an unknown base the path is kept as `./rel` with relation
//! `unknown`. Children inherit the cwd.
//!
//! When the document was imported with `--redact-home` (`capture.redaction.home_paths`),
//! every path the runtime produces (joined, normalized or taken from an annotation, and so
//! every `path`, `path2`, exec path, cwd and executable-chain entry) also passes
//! [`runfoil_core::redact::redact_home_paths`]: a user name recorded only as a relative
//! component (`chdir("/home")` then `chdir("alice")`, `openat(3</Users>, "alice/x")`) or
//! moved under `/home/` by normalization becomes `[USER]`. A `literal` is omitted when that
//! redaction changed the produced path, since the recorded text could name the user, and
//! also when the produced path is not absolute (the argument is relative and its base is
//! unknown): then nothing shows whether a component is a user name (`alice/.aws/x` run from
//! `/home`), so an open whose `-y` annotation is known shows only the annotation. The
//! evidence itself keeps the relative components as recorded.
//!
//! An `AF_UNIX` socket path is a filesystem path too: a relative `sun_path` (in `connect`,
//! `bind`, `accept`, `sendto`/`recvfrom`, `sendmsg`/`recvmsg`) is joined onto the known cwd
//! and normalized, and under `--redact-home` the result gets the same rule; an absolute one
//! is kept as recorded unless normalizing it brings a user name next to `/home/` under
//! `--redact-home`. While the cwd is unknown a relative socket path is kept as recorded.
//! Abstract (`@name`) and unnamed addresses are not paths.
//!
//! # Transfers
//!
//! `sendfile`/`sendfile64` (out, in), `copy_file_range` and `splice` (in at 0, out at 2) and
//! `tee` (in at 0, out at 1) yield one op on the destination descriptor. `path2` is the
//! source file when the source descriptor resolves to a path (a `-y` annotation, `direct`;
//! else the table entry, `derived`, whose establishing events are in `supporting`), and
//! `bytes` is the return value of a completed call. A completed transfer with `path2` is
//! therefore a read of `bytes` bytes from `path2` by the process; consumers treat it like a
//! read through a resolved descriptor.
//!
//! A reflink clone, `ioctl(dst, FICLONE, src)` or `ioctl(dst, FICLONERANGE, {src_fd=src,
//! …})` (strace may print the request as `BTRFS_IOC_CLONE or FICLONE`; the btrfs
//! `BTRFS_IOC_CLONE_RANGE` is the same request), is a transfer from `src` to `dst` too: the
//! destination file shares the source's data without any read call. Its op has the same
//! kind, `fd`, `path` and `path2` as a transfer, the request names as flags, and no `bytes`
//! (the call returns 0; the range length, 0 meaning to the end, is not a byte count). A
//! completed clone with `path2` is therefore a read of the source file by the process, of
//! unknown size. `FIDEDUPERANGE` only shares ranges whose contents are already identical and
//! is not a transfer.
//!
//! # Connects
//!
//! A `connect` reported `pending` (`EINPROGRESS`, `EALREADY`) becomes `completed` or `failed`
//! only through a later resolver in the same process on the same descriptor, before that
//! descriptor is closed or reused (`close`, `close_range`, `dup2`/`dup3` onto it, a new
//! descriptor with that number, or a successful exec that drops it; see *Descriptors*):
//!
//! * a completed `getsockopt(fd, SOL_SOCKET, SO_ERROR, …)` reporting an `E…` error name or a
//!   non-zero number (failed, with that text as the errno, e.g. `ECONNREFUSED` or `111`), or
//!   reporting `0` after the descriptor was shown writable or connected (completed).
//!   `SO_ERROR` is also 0 while the connection is still being set up, so a 0 counts only
//!   after one of these, recorded after the connect on the same descriptor of the same
//!   process: a completed `poll`/`ppoll` whose returned `revents` include `POLLOUT` or
//!   `POLLWRNORM`; a completed `select`/`pselect6` whose returned `out` set contains the
//!   descriptor; a completed `epoll_wait`/`epoll_pwait`/`epoll_pwait2` returning `EPOLLOUT`
//!   (or `EPOLLWRNORM`) for user data that a recorded `epoll_ctl` of this process registered
//!   for the descriptor (registrations end with `EPOLL_CTL_DEL` and with the descriptor or
//!   the epoll descriptor); or a completed read, write, send or receive of at least one byte
//!   on it. That event is added to the resolved connect's `supporting` and the
//!   `getsockopt`'s. A 0 without it (a `poll` that timed out, or no wait at all) leaves the
//!   connect `pending`, and a later resolver can still resolve it;
//! * a `connect(fd, …)` that fails with `EISCONN` (the socket is connected: completed). That
//!   call's own op keeps its recorded outcome (`failed`, errno `EISCONN`).
//!
//! The resolution is a derivation: the resolver is added to the resolved connect's
//! `supporting`, and the resolved connects to the resolver's. Each pending connect is
//! resolved once, by the first resolver. Anything else (including `poll`/`select` alone, or
//! a later connect that completes or fails with another errno) leaves it `pending`. A
//! descriptor dropped by a successful exec and reused by a later call (an `accept4`
//! returning the same number) ends the pending connect: an `EISCONN` on the new socket does
//! not resolve it.
//!
//! # Processes
//!
//! `exe_chain` lists executables from the root of the observed ancestry: a child inherits
//! its parent's chain at spawn and each successful exec appends. A root whose first event
//! is an exec starts empty; any other process without a known, already-seen parent starts
//! with `?` (unknown image), so incomplete ancestry yields roles starting with `?`. A failed
//! exec leaves the chain unchanged. A successful exec whose image is not known appends `?`:
//! an exec with the importer note `orphan_resume` (for example the leader's resumed line of
//! an exec from a non-leader thread), or `execveat(fd, "", …, AT_EMPTY_PATH)` on an unknown
//! descriptor. Close-on-exec descriptors are dropped either way.
//!
//! Each chain is bounded (32 entries, 4096 bytes; middle entries become `...`). Inside the
//! engine children share their parent's chain; the output copies it into every
//! [`ProcInfo`] together with the joined `role`. Those copies share one budget of 64 MiB
//! (entry bytes plus role bytes) across all processes, in document order. A process whose
//! chain does not fit in what remains gets `["...", newest]` (or `["..."]` when the newest
//! entry is longer than 256 bytes), note [`notes::EXE_CHAIN_LIMIT`] and
//! [`Runtime::truncated`]. `children` lists each child ID once, from the first record with
//! that ID.
#![forbid(unsafe_code)]

mod args;
mod engine;
mod path;
mod sockaddr;
mod state;
mod types;

use runfoil_core::EvidenceDocument;
use runfoil_core::limits::AnalysisLimits;

pub use path::{file_name, is_library_path, normalize_path};
pub use types::{Endpoint, ExecInfo, Op, OpKind, ProcInfo, ResolvedPath, Runtime};

/// Machine-readable note codes that can appear in [`Runtime::notes`].
pub mod notes {
    /// A descriptor could not be tracked because the process table held
    /// `max_fds_per_process` entries; it is treated as unknown. Sets `truncated`.
    pub const FD_LIMIT: &str = "fd_limit";
    /// The work budget for copying descriptor tables on spawn (or bulk close-on-exec
    /// updates) was exhausted; the child starts with an unknown table. Sets `truncated`.
    pub const FD_COPY_LIMIT: &str = "fd_copy_limit";
    /// A joined path exceeded the path length bound; kept relative with relation unknown.
    /// Sets `truncated`.
    pub const PATH_LIMIT: &str = "path_limit";
    /// An executable chain exceeded its bounds (32 entries or 4096 bytes), or the global
    /// byte budget for chains and roles copied into the output was exhausted; entries were
    /// elided (`...`). Sets `truncated`.
    pub const EXE_CHAIN_LIMIT: &str = "exe_chain_limit";
    /// An event names a process instance that is not in the document; the event was
    /// skipped.
    pub const UNKNOWN_PROCESS_REFERENCE: &str = "unknown_process_reference";
    /// A parent link names a missing process or does not match the spawning event.
    pub const INCONSISTENT_PARENT_LINK: &str = "inconsistent_parent_link";
    /// An orphan resumed event was seen; its positional arguments were not interpreted (a
    /// completed exec among them is an exec of an unknown image, `?`).
    pub const ORPHAN_RESUME_ARGS_IGNORED: &str = "orphan_resume_args_ignored";
    /// Two process records share an ID; the first one is used.
    pub const DUPLICATE_PROCESS_ID: &str = "duplicate_process_id";

    /// Every note code, sorted.
    pub const ALL: [&str; 8] = [
        DUPLICATE_PROCESS_ID,
        EXE_CHAIN_LIMIT,
        FD_COPY_LIMIT,
        FD_LIMIT,
        INCONSISTENT_PARENT_LINK,
        ORPHAN_RESUME_ARGS_IGNORED,
        PATH_LIMIT,
        UNKNOWN_PROCESS_REFERENCE,
    ];
}

/// Reconstructs derived runtime state from `doc`.
///
/// Never fails and never panics on malformed documents: unexpected shapes yield fewer
/// derivations and, where relevant, a note. Output is deterministic for identical input.
pub fn reconstruct(doc: &EvidenceDocument, limits: &AnalysisLimits) -> Runtime {
    engine::run(doc, limits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn note_codes_sorted_unique() {
        let mut sorted = notes::ALL.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted, notes::ALL.to_vec());
    }

    #[test]
    fn op_kind_names_match_serde() {
        for kind in OpKind::ALL {
            let json = serde_json::to_string(&kind).unwrap();
            assert_eq!(json, format!("\"{}\"", kind.as_str()));
            assert_eq!(kind.to_string(), kind.as_str());
        }
    }
}
