//! Private spool for the tracer's raw output.
//!
//! The spool is a directory created with mode `0700`
//! (`runfoil_core::io::create_private_dir_at`) inside an absolute, canonical parent, holding
//! one file created empty with mode `0600` (`runfoil_core::io::write_file`) before the
//! tracer starts. Neither mode depends on the umask: both are set again when a umask removed
//! bits (even the owner's, which would otherwise leave a directory its owner cannot list or
//! clean up). The tracer opens that existing file for writing, so it keeps mode `0600`. The
//! raw bytes live only there; the directory is removed after import, and by [`SpoolDir`]'s
//! `Drop` on every error path.
//!
//! Right after creating the spool file, before the tracer starts, Runfoil opens it for
//! reading (`O_NOFOLLOW | O_NONBLOCK | O_NOCTTY`, close-on-exec, checked to be a regular
//! file) and keeps that descriptor. The size limit is measured and the import reads through
//! it, so both always see the file the tracer was given: a traced program that removes the
//! spool path or replaces it (for example with a FIFO, which would block an `open(2)` by
//! path forever) changes neither.
//!
//! The directory is named `runfoil-spool-<pid>-<counter>-<nanos>` (decimal process ID and
//! counter, hexadecimal sub-second nanoseconds). If Runfoil dies without running its
//! cleanup (for example `SIGKILL`), the directory stays behind; the next capture that uses
//! the same parent removes such *stale* spool directories, conservatively: see
//! [`SpoolDir::remove_stale_siblings`].

use std::fs;
use std::io::{self, Seek, SeekFrom};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use runfoil_core::io::{Overwrite, WriteError, create_private_dir_at, write_file};

use crate::group::process_exists;

/// Prefix of spool directory names.
pub const SPOOL_DIR_PREFIX: &str = "runfoil-spool-";
/// Name of the spool file inside the spool directory.
pub const SPOOL_FILE_NAME: &str = "trace.strace";

/// Infix used by spool directories created by earlier builds
/// (`runfoil-spool-tmp-<pid>-<counter>-<nanos>`), which are recognized as stale too.
const LEGACY_INFIX: &str = "tmp-";
/// Directory entries of the spool parent examined per capture when looking for stale spools.
const MAX_STALE_SCAN: usize = 100_000;
/// Stale spool directories removed per capture at most.
const MAX_STALE_REMOVALS: u64 = 64;

static SPOOL_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Result of a stale-spool sweep.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct StaleSweep {
    /// Stale spool directories removed.
    pub removed: u64,
    /// Stale spool directories that could not be removed.
    pub failed: u64,
}

/// The process ID embedded in a spool directory name, when `name` has exactly the form
/// `runfoil-spool-<pid>-<counter>-<hex>` or the legacy
/// `runfoil-spool-tmp-<pid>-<counter>-<hex>` (ASCII digits, non-empty fields, nothing else).
pub(crate) fn spool_dir_pid(name: &str) -> Option<u32> {
    let rest = name.strip_prefix(SPOOL_DIR_PREFIX)?;
    let rest = rest.strip_prefix(LEGACY_INFIX).unwrap_or(rest);
    let mut parts = rest.split('-');
    let pid = parts.next()?;
    let counter = parts.next()?;
    let nanos = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let decimal = |s: &str| !s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit());
    let hex = |s: &str| !s.is_empty() && s.len() <= 16 && s.bytes().all(|b| b.is_ascii_hexdigit());
    if !decimal(pid) || !decimal(counter) || !hex(nanos) {
        return None;
    }
    pid.parse().ok()
}

/// Creates a new directory `runfoil-spool-<pid>-<n>-<nanos>` with mode `0700` (whatever the
/// umask) in `parent`.
fn create_spool_dir(parent: &Path) -> io::Result<PathBuf> {
    for _ in 0..32 {
        let n = SPOOL_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let candidate = parent.join(format!(
            "{SPOOL_DIR_PREFIX}{}-{n}-{nanos:x}",
            std::process::id()
        ));
        match create_private_dir_at(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not create a unique spool directory",
    ))
}

/// True when `dir` holds nothing but (at most) one entry named [`SPOOL_FILE_NAME`] that is a
/// regular file or a FIFO (a traced program can replace the spool with one; removing it
/// never blocks).
fn holds_only_a_spool_file(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    let mut seen = 0usize;
    for entry in entries {
        let Ok(entry) = entry else {
            return false;
        };
        seen += 1;
        if seen > 1 || entry.file_name() != SPOOL_FILE_NAME {
            return false;
        }
        match fs::symlink_metadata(entry.path()) {
            Ok(m) if m.file_type().is_file() || m.file_type().is_fifo() => {}
            _ => return false,
        }
    }
    true
}

/// Removes stale spool directories in `parent`: entries whose name has the exact spool form
/// (see [`spool_dir_pid`]), that are real directories (not symbolic links) owned by `uid`
/// with no group or other permission bits, that hold nothing but a spool file, whose
/// embedded process ID is not `own_pid`, and for which `alive` reports that the process no
/// longer exists (`Some(false)`; an unknown answer keeps the directory). `keep` is never
/// touched.
pub(crate) fn remove_stale_in(
    parent: &Path,
    keep: &Path,
    uid: u32,
    own_pid: u32,
    alive: impl Fn(u32) -> Option<bool>,
) -> StaleSweep {
    let mut sweep = StaleSweep::default();
    let Ok(entries) = fs::read_dir(parent) else {
        return sweep;
    };
    for entry in entries.take(MAX_STALE_SCAN) {
        if sweep.removed.saturating_add(sweep.failed) >= MAX_STALE_REMOVALS {
            break;
        }
        let Ok(entry) = entry else {
            continue;
        };
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(spool_dir_pid) else {
            continue;
        };
        let path = entry.path();
        if pid == own_pid || path == keep {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
            continue;
        }
        if alive(pid) != Some(false) || !holds_only_a_spool_file(&path) {
            continue;
        }
        // `remove_dir_all` does not follow symbolic links inside the directory.
        match fs::remove_dir_all(&path) {
            Ok(()) => sweep.removed += 1,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => sweep.failed += 1,
        }
    }
    sweep
}

/// Owner of a spool directory; removes it when dropped.
#[derive(Debug)]
pub(crate) struct SpoolDir {
    dir: PathBuf,
    file: PathBuf,
    /// Read descriptor of the spool file, opened before the tracer starts.
    reader: Option<fs::File>,
    removed: bool,
}

fn write_error_to_io(e: WriteError) -> io::Error {
    match e {
        WriteError::Io(_, e) => e,
        WriteError::AlreadyExists(_) => {
            io::Error::new(io::ErrorKind::AlreadyExists, "spool file already exists")
        }
        WriteError::IsDirectory(_) | WriteError::InvalidPath(_) => {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid spool file path")
        }
    }
}

/// Opens the freshly created spool file for reading: without following a symbolic link,
/// without blocking and without acquiring a controlling terminal, refusing anything but a
/// regular file. `std` opens it close-on-exec, so the tracer does not inherit it.
fn open_spool_reader(path: &Path) -> io::Result<fs::File> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the spool is not a regular file",
        ));
    }
    Ok(file)
}

impl SpoolDir {
    /// Creates the spool directory and the empty spool file, and opens the spool file for
    /// reading (see the module documentation).
    ///
    /// The parent is canonicalized so the spool path handed to the tracer is absolute and
    /// starts with `/`. (A tracer output name starting with `|` or `!` would be interpreted
    /// as a command to pipe into; an absolute path never is.)
    pub(crate) fn create(parent: Option<&Path>) -> io::Result<Self> {
        let parent = match parent {
            Some(p) => p.to_path_buf(),
            None => std::env::temp_dir(),
        };
        let parent = fs::canonicalize(parent)?;
        if !parent.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "spool parent is not an absolute path",
            ));
        }
        let dir = create_spool_dir(&parent)?;
        let file = dir.join(SPOOL_FILE_NAME);
        // Construct the guard first: if creating the file fails, the directory is removed.
        let mut guard = Self {
            dir,
            file,
            reader: None,
            removed: false,
        };
        write_file(&guard.file, b"", Overwrite::Refuse).map_err(write_error_to_io)?;
        guard.reader = Some(open_spool_reader(&guard.file)?);
        Ok(guard)
    }

    /// Spool file path.
    pub(crate) fn file(&self) -> &Path {
        &self.file
    }

    /// Spool directory path.
    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    /// Current size of the spool file the tracer was given, measured on the descriptor kept
    /// since the spool was created (0 when it cannot be read). Removing or replacing the
    /// spool path does not change it.
    pub(crate) fn len(&self) -> u64 {
        self.reader
            .as_ref()
            .and_then(|f| f.metadata().ok())
            .map_or(0, |m| m.len())
    }

    /// A descriptor for importing the spool, positioned at its start: a duplicate of the
    /// descriptor opened when the spool was created, so the import reads exactly the file
    /// the tracer was given and never opens the spool path again. It cannot block, and a
    /// traced program that removed the spool path or replaced it (with a FIFO, a symbolic
    /// link, a directory or another file) has no effect on it.
    pub(crate) fn open_for_import(&self) -> io::Result<fs::File> {
        let Some(reader) = &self.reader else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the spool file was not opened",
            ));
        };
        let mut file = reader.try_clone()?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the spool is not a regular file",
            ));
        }
        file.seek(SeekFrom::Start(0))?;
        Ok(file)
    }

    /// Removes stale spool directories left next to this one by Runfoil processes that no
    /// longer exist (see [`remove_stale_in`]); the owner is taken from this spool directory,
    /// so only directories of the same user are considered.
    pub(crate) fn remove_stale_siblings(&self) -> StaleSweep {
        let (Some(parent), Ok(meta)) = (self.dir.parent(), fs::symlink_metadata(&self.dir)) else {
            return StaleSweep::default();
        };
        remove_stale_in(
            parent,
            &self.dir,
            meta.uid(),
            std::process::id(),
            process_exists,
        )
    }

    /// Removes the spool directory and everything in it. Idempotent.
    pub(crate) fn remove(&mut self) -> io::Result<()> {
        if self.removed {
            return Ok(());
        }
        self.removed = true;
        match fs::remove_dir_all(&self.dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            other => other,
        }
    }
}

impl Drop for SpoolDir {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn private_modes_and_removal() {
        let parent = tempfile::tempdir().unwrap();
        let mut s = SpoolDir::create(Some(parent.path())).unwrap();
        assert!(s.file().is_absolute());
        assert!(s.file().to_string_lossy().starts_with('/'));
        let dmode = fs::metadata(s.dir()).unwrap().permissions().mode() & 0o777;
        let fmode = fs::metadata(s.file()).unwrap().permissions().mode() & 0o777;
        assert_eq!((dmode, fmode), (0o700, 0o600));
        assert_eq!(s.len(), 0);
        s.remove().unwrap();
        s.remove().unwrap();
        assert!(!s.dir().exists());
        assert_eq!(fs::read_dir(parent.path()).unwrap().count(), 0);
    }

    fn read_import(s: &SpoolDir) -> Vec<u8> {
        use std::io::Read;
        let mut v = Vec::new();
        s.open_for_import().unwrap().read_to_end(&mut v).unwrap();
        v
    }

    /// A replaced spool path (symbolic link, directory, other file) never changes what is
    /// imported: the import reads the file the tracer was given.
    #[test]
    fn import_reads_the_original_spool_whatever_replaces_its_path() {
        let parent = tempfile::tempdir().unwrap();
        let s = SpoolDir::create(Some(parent.path())).unwrap();
        fs::write(s.file(), b"traced\n").unwrap();
        assert_eq!(read_import(&s), b"traced\n");
        // Reading twice starts at the beginning both times.
        assert_eq!(read_import(&s), b"traced\n");
        let other = parent.path().join("other");
        fs::write(&other, b"not the spool").unwrap();
        fs::remove_file(s.file()).unwrap();
        std::os::unix::fs::symlink(&other, s.file()).unwrap();
        assert_eq!(read_import(&s), b"traced\n");
        assert_eq!(s.len(), 7);
        fs::remove_file(s.file()).unwrap();
        fs::create_dir(s.file()).unwrap();
        assert_eq!(read_import(&s), b"traced\n");
        fs::remove_dir(s.file()).unwrap();
        fs::write(s.file(), b"forged by the traced program\n").unwrap();
        assert_eq!(read_import(&s), b"traced\n");
        assert_eq!(s.len(), 7);
    }

    /// hunt-fs F0: a traced program that replaces the spool with a FIFO cannot make the
    /// import block (an `open(2)` of a FIFO without a writer never returns), and removing
    /// the spool path does not hide its size from the output limit.
    #[test]
    fn fifo_at_the_spool_path_neither_blocks_nor_changes_the_import() {
        let parent = tempfile::tempdir().unwrap();
        let s = SpoolDir::create(Some(parent.path())).unwrap();
        // The tracer keeps writing to the inode it opened, as strace does.
        let mut tracer_fd = fs::OpenOptions::new().append(true).open(s.file()).unwrap();
        std::io::Write::write_all(&mut tracer_fd, b"before swap\n").unwrap();
        fs::remove_file(s.file()).unwrap();
        assert_eq!(
            s.len(),
            12,
            "the size is measured on the spool, not its path"
        );
        let status = std::process::Command::new("mkfifo")
            .arg(s.file())
            .status()
            .unwrap();
        assert!(status.success());
        std::io::Write::write_all(&mut tracer_fd, b"after swap\n").unwrap();
        drop(tracer_fd);
        let (tx, rx) = std::sync::mpsc::channel();
        let file = s.file().to_path_buf();
        let parent_path = parent.path().to_path_buf();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let _ = tx.send(read_import(&s));
            });
            let got = rx.recv_timeout(std::time::Duration::from_secs(10));
            if got.is_err() {
                // Unblock the stuck open so the test can end, then fail.
                let _ = fs::OpenOptions::new().write(true).open(&file);
            }
            assert_eq!(
                got.expect("the spool import blocked on a FIFO"),
                b"before swap\nafter swap\n"
            );
        });
        assert_eq!(s.len(), 23);
        drop(s);
        // The directory, FIFO included, is removed.
        assert_eq!(fs::read_dir(parent_path).unwrap().count(), 0);
    }

    #[test]
    fn drop_removes_directory() {
        let parent = tempfile::tempdir().unwrap();
        let dir = {
            let s = SpoolDir::create(Some(parent.path())).unwrap();
            fs::write(s.file(), b"data").unwrap();
            s.dir().to_path_buf()
        };
        assert!(!dir.exists());
    }

    #[test]
    fn spool_names_embed_the_pid_and_parse_strictly() {
        let parent = tempfile::tempdir().unwrap();
        let s = SpoolDir::create(Some(parent.path())).unwrap();
        let name = s.dir().file_name().unwrap().to_str().unwrap().to_string();
        assert_eq!(spool_dir_pid(&name), Some(std::process::id()), "{name}");
        assert_eq!(spool_dir_pid("runfoil-spool-123-0-1f"), Some(123));
        assert_eq!(spool_dir_pid("runfoil-spool-tmp-77-3-abc"), Some(77));
        for bad in [
            "runfoil-spool-",
            "runfoil-spool-123",
            "runfoil-spool-123-0",
            "runfoil-spool-123-0-",
            "runfoil-spool-123-0-1f-x",
            "runfoil-spool-12a-0-1f",
            "runfoil-spool-123-x-1f",
            "runfoil-spool-123-0-xyz",
            "runfoil-spool-+12-0-1f",
            "runfoil-spool-tmp-tmp-1-0-1",
            "xrunfoil-spool-123-0-1f",
            "runfoil-spool-99999999999999999999-0-1",
            "other-123-0-1f",
        ] {
            assert_eq!(spool_dir_pid(bad), None, "{bad}");
        }
    }

    /// Creates `<parent>/<name>` with mode `mode` and optional files.
    fn stale(parent: &Path, name: &str, mode: u32, files: &[&str]) -> PathBuf {
        let d = parent.join(name);
        fs::create_dir(&d).unwrap();
        for f in files {
            fs::write(d.join(f), b"raw RUNFOIL_DUMMY_SECRET_FIX_1\n").unwrap();
        }
        fs::set_permissions(&d, fs::Permissions::from_mode(mode)).unwrap();
        d
    }

    #[test]
    fn stale_sweep_is_conservative() {
        let parent = tempfile::tempdir().unwrap();
        let p = parent.path();
        let own = SpoolDir::create(Some(p)).unwrap();
        let uid = fs::symlink_metadata(own.dir()).unwrap().uid();
        let own_pid = std::process::id();
        let dead = |pid: u32| Some(pid != 4242 && pid != 4343);
        let alive = |pid: u32| match pid {
            4242 => Some(true),
            4343 => None,
            _ => Some(false),
        };
        let gone = stale(p, "runfoil-spool-1001-0-ab", 0o700, &[SPOOL_FILE_NAME]);
        let gone_empty = stale(p, "runfoil-spool-1002-5-1", 0o700, &[]);
        let gone_legacy = stale(p, "runfoil-spool-tmp-1003-0-ff", 0o700, &[SPOOL_FILE_NAME]);
        let live = stale(p, "runfoil-spool-4242-0-ab", 0o700, &[SPOOL_FILE_NAME]);
        let unknown = stale(p, "runfoil-spool-4343-0-ab", 0o700, &[SPOOL_FILE_NAME]);
        let extra = stale(
            p,
            "runfoil-spool-1004-0-ab",
            0o700,
            &[SPOOL_FILE_NAME, "other"],
        );
        let other_name = stale(p, "runfoil-spool-1005-0-ab", 0o700, &["notes.txt"]);
        let shared = stale(p, "runfoil-spool-1006-0-ab", 0o755, &[SPOOL_FILE_NAME]);
        let odd = stale(p, "runfoil-spool-1007-x-ab", 0o700, &[SPOOL_FILE_NAME]);
        let foreign = stale(p, "my-runfoil-spool-1008-0-ab", 0o700, &[SPOOL_FILE_NAME]);
        let mine = stale(p, &format!("runfoil-spool-{own_pid}-99-ab"), 0o700, &[]);
        let target = stale(p, "target", 0o700, &[SPOOL_FILE_NAME]);
        let link = p.join("runfoil-spool-1009-0-ab");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let file = p.join("runfoil-spool-1010-0-ab");
        fs::write(&file, b"x").unwrap();
        let nested = stale(p, "runfoil-spool-1011-0-ab", 0o700, &[]);
        fs::create_dir(nested.join(SPOOL_FILE_NAME)).unwrap();
        // A spool that a traced program replaced with a FIFO before Runfoil was killed.
        let fifo = stale(p, "runfoil-spool-1012-0-ab", 0o700, &[]);
        let made = std::process::Command::new("mkfifo")
            .arg(fifo.join(SPOOL_FILE_NAME))
            .status()
            .unwrap();
        assert!(made.success());

        // Another user's directories are never touched.
        let sweep = remove_stale_in(p, own.dir(), uid.wrapping_add(1), own_pid, dead);
        assert_eq!(sweep, StaleSweep::default());
        assert!(gone.exists() && gone_empty.exists() && gone_legacy.exists());

        let sweep = remove_stale_in(p, own.dir(), uid, own_pid, alive);
        assert_eq!(
            sweep,
            StaleSweep {
                removed: 4,
                failed: 0
            }
        );
        assert!(!gone.exists() && !gone_empty.exists() && !gone_legacy.exists());
        assert!(fs::symlink_metadata(&fifo).is_err());
        for kept in [
            &live,
            &unknown,
            &extra,
            &other_name,
            &shared,
            &odd,
            &foreign,
            &mine,
            &target,
            &file,
            &nested,
            &own.dir().to_path_buf(),
        ] {
            assert!(fs::symlink_metadata(kept).is_ok(), "{}", kept.display());
        }
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(target.join(SPOOL_FILE_NAME).exists());
        // A missing parent is not an error.
        let none = remove_stale_in(&p.join("missing"), own.dir(), uid, own_pid, dead);
        assert_eq!(none, StaleSweep::default());
    }

    #[test]
    fn sibling_sweep_uses_the_real_liveness_probe() {
        let parent = tempfile::tempdir().unwrap();
        let mut child = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let dead_pid = child.id();
        child.wait().unwrap();
        let gone = stale(
            parent.path(),
            &format!("runfoil-spool-{dead_pid}-0-ab"),
            0o700,
            &[SPOOL_FILE_NAME],
        );
        let s = SpoolDir::create(Some(parent.path())).unwrap();
        let sweep = s.remove_stale_siblings();
        assert_eq!(
            sweep,
            StaleSweep {
                removed: 1,
                failed: 0
            }
        );
        assert!(!gone.exists());
        assert!(s.dir().exists());
    }

    /// Environment variable that makes [`umask_child`] create spools, naming their parent.
    /// It is unset in normal test runs, where that test does nothing.
    const UMASK_CHILD_DIR: &str = "RUNFOIL_TEST_UMASK_CHILD_DIR";

    /// Child half of [`spool_modes_do_not_depend_on_the_umask`]: creates a spool, checks
    /// it and removes it, then creates a second one and leaves it behind as a Runfoil killed
    /// with `SIGKILL` would.
    #[test]
    fn umask_child() {
        let Some(parent) = std::env::var_os(UMASK_CHILD_DIR).map(PathBuf::from) else {
            return;
        };
        let mut s = SpoolDir::create(Some(&parent)).unwrap();
        let dmode = fs::metadata(s.dir()).unwrap().permissions().mode() & 0o777;
        let fmode = fs::metadata(s.file()).unwrap().permissions().mode() & 0o777;
        assert_eq!((dmode, fmode), (0o700, 0o600));
        fs::write(s.file(), b"traced\n").unwrap();
        assert_eq!(read_import(&s), b"traced\n");
        s.remove().unwrap();
        assert!(fs::symlink_metadata(s.dir()).is_err());
        let left = SpoolDir::create(Some(&parent)).unwrap();
        fs::write(left.file(), b"raw\n").unwrap();
        std::mem::forget(left);
        fs::write(parent.join("done"), b"").unwrap();
    }

    /// Critic finding: under a umask that removes owner bits (0400 gave `d-wx------`, 0700
    /// `d---------`) the spool failed with `spool_error` and its directory could neither be
    /// removed nor swept later. Spools now get modes 0700/0600 whatever the umask, are
    /// removed after use, and one left behind is swept by the next capture.
    #[test]
    fn spool_modes_do_not_depend_on_the_umask() {
        let exe = std::env::current_exe().unwrap();
        for umask in ["0400", "0700", "0777", "0177", "0077"] {
            let parent = tempfile::tempdir().unwrap();
            let out = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(r#"umask "$1" && exec "$2" "$3" --exact --test-threads=1 --nocapture"#)
                .arg("sh")
                .arg(umask)
                .arg(&exe)
                .arg("spool::tests::umask_child")
                .env(UMASK_CHILD_DIR, parent.path())
                .output()
                .unwrap();
            let output = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(out.status.success(), "umask {umask}: {output}");
            assert!(
                parent.path().join("done").exists(),
                "umask {umask}: {output}"
            );
            // Only the spool the child left behind remains, private and complete; the child
            // process no longer exists, so the next spool in this parent sweeps it.
            let mut left: Vec<PathBuf> = fs::read_dir(parent.path())
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| p.file_name().is_some_and(|n| n != "done"))
                .collect();
            assert_eq!(left.len(), 1, "umask {umask}: {left:?}");
            let stale = left.pop().unwrap();
            let mode = fs::symlink_metadata(&stale).unwrap().mode() & 0o777;
            assert_eq!(mode, 0o700, "umask {umask}");
            let raw = stale.join(SPOOL_FILE_NAME);
            assert_eq!(fs::metadata(&raw).unwrap().mode() & 0o777, 0o600);
            let s = SpoolDir::create(Some(parent.path())).unwrap();
            assert_eq!(
                s.remove_stale_siblings(),
                StaleSweep {
                    removed: 1,
                    failed: 0
                },
                "umask {umask}"
            );
            assert!(fs::symlink_metadata(&stale).is_err(), "umask {umask}");
        }
    }

    #[test]
    fn relative_parent_becomes_absolute_and_missing_parent_fails() {
        let parent = tempfile::tempdir().unwrap();
        assert!(SpoolDir::create(Some(&parent.path().join("missing"))).is_err());
        // A parent named like a pipe command is still turned into an absolute path.
        let odd = parent.path().join("|cmd");
        fs::create_dir(&odd).unwrap();
        let s = SpoolDir::create(Some(&odd)).unwrap();
        assert!(s.file().to_string_lossy().starts_with('/'));
    }
}
