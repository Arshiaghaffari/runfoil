//! Safe file input and output.
//!
//! Output contract (see `docs/CLI_REFERENCE.md#output-files`):
//!
//! * Files are created with mode `0600` (owner read/write) on Unix, whatever the umask: the
//!   mode given to `open(2)` is reduced by the umask (which can remove even the owner's
//!   bits), so when the new file's bits differ they are set again on its open descriptor
//!   (`fchmod`). Directories made by [`create_private_dir`] and [`create_private_dir_at`]
//!   get mode `0700` the same way. A file system that does not store Unix permissions
//!   (exFAT, FAT, some network shares) may refuse that; its modes come from the mount
//!   options, and the refusal is ignored when the owner can still read and write (and, for
//!   a directory, search) the new entry.
//! * Bytes are first written to a uniquely named temporary file in the destination
//!   directory, flushed with `fsync`, and only then published under the final name. The
//!   temporary name is `.<name>.tmp-<pid>-<counter>-<nanos>`; when that would not fit in a
//!   255-byte file name, or the file system refuses it as too long, `<name>` is cut to its
//!   first 32 bytes, so a destination name the file system accepts never fails because of
//!   the temporary name.
//! * [`Overwrite::Refuse`] (the default everywhere) publishes with a hard link, which fails
//!   atomically if *anything* already exists at the destination, including a symlink or a
//!   dangling symlink. Nothing is ever written through a symlink.
//! * On a file system without hard links (exFAT, FAT, some network shares: `link(2)` fails
//!   with `ENOTSUP`/`EOPNOTSUPP`, `EPERM`, `EMLINK` or `ENOSYS`), [`Overwrite::Refuse`]
//!   falls back to creating the destination with `O_CREAT | O_EXCL` (mode `0600`), writing
//!   the same bytes, `fsync`, and removing the temporary file. The fallback is still
//!   exclusive (it fails if anything, including a symlink, exists at the destination, and of
//!   two concurrent writers only one succeeds) but it is **not atomic**: until it finishes,
//!   or after an interruption, the destination can hold a prefix of the bytes. For evidence
//!   bundles that is still safe, because the manifest is written last and is the commit
//!   point: a partially written manifest does not parse, so verification fails closed, and
//!   evidence without a complete manifest is never presented as committed. On a write error
//!   the fallback removes the partial destination if it is still the file it created.
//! * [`Overwrite::Replace`] publishes with `rename`, which atomically replaces the directory
//!   entry (a symlink at the destination is replaced, not followed).
//! * An interrupted writer leaves at most a hidden `.<name>.tmp-*` file (with `<name>`
//!   possibly cut as above) and, only on the no-hard-link fallback, a partial file under the
//!   final name.
//! * Two concurrent writers with `Refuse` cannot both succeed.
//! * [`write_file`] writes a byte slice. [`stage_file`] lets the caller stream the content
//!   into the temporary file first (nothing is visible under the final name yet) and publish
//!   it later with [`StagedFile::publish`], following the same rules; a staged file that is
//!   dropped unpublished is removed.
//!
//! Input contract: [`read_bounded`] and [`open_regular`] only ever read regular files. They
//! refuse FIFOs, sockets, devices and directories with [`ReadError::NotAFile`] without
//! blocking: the path is checked first, then opened with `O_NONBLOCK | O_NOCTTY` (on Unix)
//! so that opening a FIFO without a writer or a terminal device cannot hang, and the opened
//! descriptor itself is checked again (no check-then-open race).

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Overwrite policy for output files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Overwrite {
    /// Fail if the destination exists (default).
    #[default]
    Refuse,
    /// Atomically replace the destination entry.
    Replace,
}

/// Output error with a stable class.
#[derive(Debug)]
pub enum WriteError {
    /// The destination exists and the policy is [`Overwrite::Refuse`].
    AlreadyExists(PathBuf),
    /// The destination is a directory.
    IsDirectory(PathBuf),
    /// The destination has no usable parent directory or file name.
    InvalidPath(PathBuf),
    /// Any other I/O failure.
    Io(PathBuf, io::Error),
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WriteError::AlreadyExists(p) => write!(
                f,
                "refusing to overwrite existing path {} (use --force to replace it)",
                crate::text::sanitize_terminal(&p.display().to_string())
            ),
            WriteError::IsDirectory(p) => write!(
                f,
                "output path {} is a directory",
                crate::text::sanitize_terminal(&p.display().to_string())
            ),
            WriteError::InvalidPath(p) => write!(
                f,
                "invalid output path {}",
                crate::text::sanitize_terminal(&p.display().to_string())
            ),
            WriteError::Io(p, e) => write!(
                f,
                "cannot write {}: {e}",
                crate::text::sanitize_terminal(&p.display().to_string())
            ),
        }
    }
}

impl std::error::Error for WriteError {}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Longest file name (in bytes) a temporary name may have before the short form is used.
/// 255 bytes is `NAME_MAX` on the common Linux and macOS file systems.
const MAX_TEMP_NAME_BYTES: usize = 255;
/// Bytes of the destination name kept in the short temporary name form.
const SHORT_TEMP_NAME_PREFIX_BYTES: usize = 32;

/// `<pid>-<counter>-<nanos>`: unique within this process, unpredictable across processes.
fn unique_suffix() -> String {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    format!("{}-{n}-{nanos:x}", std::process::id())
}

/// Hidden temporary name for `final_name`: `.<name>.tmp-<suffix>`, or with `<name>` cut to
/// its first [`SHORT_TEMP_NAME_PREFIX_BYTES`] bytes when `short` is set or the full form
/// would exceed [`MAX_TEMP_NAME_BYTES`].
fn temp_name(final_name: &str, short: bool) -> String {
    let suffix = unique_suffix();
    if !short {
        let full = format!(".{final_name}.tmp-{suffix}");
        if full.len() <= MAX_TEMP_NAME_BYTES {
            return full;
        }
    }
    let prefix = crate::text::truncate_bytes(final_name, SHORT_TEMP_NAME_PREFIX_BYTES);
    format!(".{prefix}.tmp-{suffix}")
}

/// True for "file name too long" (`ENAMETOOLONG`).
fn is_name_too_long(e: &io::Error) -> bool {
    #[cfg(unix)]
    {
        if e.raw_os_error() == Some(libc::ENAMETOOLONG) {
            return true;
        }
    }
    e.kind() == io::ErrorKind::InvalidFilename
}

/// Permission bits of every file this module creates.
#[cfg(unix)]
const PRIVATE_FILE_MODE: u32 = 0o600;
/// Permission bits of every directory this module creates.
#[cfg(unix)]
const PRIVATE_DIR_MODE: u32 = 0o700;

/// Identity of a file: its device and inode numbers on Unix. Elsewhere every regular file
/// has the same identity, so a check degrades to "is still a regular file".
///
/// Two files that exist at the same time never share an identity. A file created after the
/// identified one was deleted can reuse its inode number, though (Linux file systems do so
/// at once), and then has the same identity: a check by identity alone cannot tell such a
/// replacement from the original. Callers that must detect it compare content as well, or
/// keep the original open (an open file's inode is not freed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl FileIdentity {
    /// The identity of the file `meta` describes.
    pub fn of(meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                dev: meta.dev(),
                ino: meta.ino(),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = meta;
            Self {}
        }
    }

    /// The identity of the open file `file`.
    ///
    /// # Errors
    ///
    /// The error of `fstat(2)`.
    pub fn of_file(file: &File) -> io::Result<Self> {
        file.metadata().map(|m| Self::of(&m))
    }

    /// True when the directory entry `path` (not followed if it is a symbolic link) is a
    /// regular file with this identity.
    pub fn is_at(&self, path: &Path) -> bool {
        fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file() && Self::of(&m) == *self)
    }
}

/// Gives the just-created `file` the permission bits [`PRIVATE_FILE_MODE`] when the umask
/// changed them, on its open descriptor (`fchmod`, which never acts on another file). A
/// refusal is ignored when the owner can still read and write the file (a file system
/// without Unix permissions, whose modes come from the mount options).
#[cfg(unix)]
fn set_private_file_mode(file: &File) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let current = file.metadata()?.permissions().mode() & 0o777;
    if current == PRIVATE_FILE_MODE {
        return Ok(());
    }
    match file.set_permissions(fs::Permissions::from_mode(PRIVATE_FILE_MODE)) {
        Err(_) if current & 0o600 == 0o600 => Ok(()),
        other => other,
    }
}

fn open_private_new(path: &Path) -> io::Result<File> {
    open_private_new_rw(path, false)
}

/// Creates `path` exclusively with mode `0600` (whatever the umask; see the module
/// documentation), for writing and, when `read` is set, reading. If the mode cannot be set,
/// the new file is removed again and the error is returned.
fn open_private_new_rw(path: &Path, read: bool) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(read).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(PRIVATE_FILE_MODE);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        if let Err(e) = set_private_file_mode(&file) {
            remove_if_same_file(&file, path);
            return Err(e);
        }
    }
    Ok(file)
}

fn split_dest(path: &Path) -> Result<(PathBuf, String), WriteError> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or_else(|| WriteError::InvalidPath(path.to_path_buf()))?
        .to_string();
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    Ok((parent, name))
}

/// Creates the temporary file next to the destination, retrying on name collisions and
/// switching to the short name form if the file system reports the name as too long.
fn create_temp(parent: &Path, name: &str) -> io::Result<(PathBuf, File)> {
    let mut short = false;
    for _ in 0..16 {
        let tmp_path = parent.join(temp_name(name, short));
        // Readable too: the no-hard-link fallback copies the content back out of it.
        match open_private_new_rw(&tmp_path, true) {
            Ok(f) => return Ok((tmp_path, f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) if !short && is_name_too_long(&e) => short = true,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not create a temporary file",
    ))
}

thread_local! {
    /// Test seam: when set, the hard-link publication step on this thread reports that the
    /// file system does not support hard links, as exFAT does. Set through
    /// [`simulate_no_hard_links`] (or directly by this module's unit tests); always false in
    /// normal operation.
    static FORCE_LINK_UNSUPPORTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Test seam, not part of the supported API: until the returned guard is dropped,
/// publication with [`Overwrite::Refuse`] **on the calling thread** behaves as on a file
/// system without hard links (`link(2)` reports `ENOTSUP`, as on exFAT), so every exclusive
/// write takes the `O_CREAT | O_EXCL` fallback described in the module documentation.
///
/// It exists so that crates built on this module (the evidence bundle writer) can test
/// their behavior on that path through their public API. Dropping the guard restores the
/// previous setting. The guard cannot be sent to another thread.
#[doc(hidden)]
pub fn simulate_no_hard_links() -> NoHardLinksGuard {
    let previous = FORCE_LINK_UNSUPPORTED.with(|c| c.replace(true));
    NoHardLinksGuard {
        previous,
        _not_send: std::marker::PhantomData,
    }
}

/// Guard returned by [`simulate_no_hard_links`]; restores the previous setting on drop.
#[doc(hidden)]
#[derive(Debug)]
#[must_use = "the simulation ends when the guard is dropped"]
pub struct NoHardLinksGuard {
    previous: bool,
    /// The setting is per thread: keep the guard on the thread that created it.
    _not_send: std::marker::PhantomData<*const ()>,
}

impl Drop for NoHardLinksGuard {
    fn drop(&mut self) {
        let previous = self.previous;
        FORCE_LINK_UNSUPPORTED.with(|c| c.set(previous));
    }
}

/// Write stages for the test-only write-failure seam.
const STAGE_TEMP: u8 = 1;
const STAGE_FALLBACK: u8 = 2;

#[cfg(test)]
thread_local! {
    /// Test seam: stages (bit mask of `STAGE_*`) whose write on this thread writes half of
    /// the bytes and then fails, as a full disk or an I/O error would.
    static FORCE_WRITE_ERROR: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

/// Writes all of `bytes` to `file` (`stage` names the step for the test-only write-failure
/// seam).
fn write_stage(file: &mut File, bytes: &[u8], stage: u8) -> io::Result<()> {
    #[cfg(test)]
    {
        if FORCE_WRITE_ERROR.with(std::cell::Cell::get) & stage != 0 {
            file.write_all(bytes.get(..bytes.len() / 2).unwrap_or_default())?;
            return Err(io::Error::other("injected write failure"));
        }
    }
    #[cfg(not(test))]
    let _ = stage;
    file.write_all(bytes)
}

/// The error `link(2)` returns on a file system without hard links.
fn link_unsupported_error() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::ENOTSUP)
    }
    #[cfg(not(unix))]
    {
        io::Error::from(io::ErrorKind::Unsupported)
    }
}

/// Publishes `tmp` as `dest` with a hard link (fails if `dest` exists).
fn hard_link(tmp: &Path, dest: &Path) -> io::Result<()> {
    if FORCE_LINK_UNSUPPORTED.with(std::cell::Cell::get) {
        return Err(link_unsupported_error());
    }
    fs::hard_link(tmp, dest)
}

/// True when a failed `link(2)` means the file system cannot create hard links at all
/// (rather than "the destination exists" or an ordinary I/O failure). Linux returns `EPERM`
/// for file systems without hard links (vfat, exFAT); macOS returns `ENOTSUP`. `EMLINK` on
/// a fresh single-link temporary file means the same. `EXDEV` cannot occur: the temporary
/// file is in the destination directory.
fn link_unsupported(e: &io::Error) -> bool {
    #[cfg(unix)]
    {
        if let Some(code) = e.raw_os_error()
            && (code == libc::ENOTSUP
                || code == libc::EOPNOTSUPP
                || code == libc::EPERM
                || code == libc::EMLINK
                || code == libc::ENOSYS)
        {
            return true;
        }
    }
    e.kind() == io::ErrorKind::Unsupported
}

/// Removes `path` only if it is still the file `file` refers to (same device and inode),
/// so a failed writer never removes another writer's file.
fn remove_if_same_file(file: &File, path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let (Ok(ours), Ok(there)) = (file.metadata(), fs::symlink_metadata(path)) else {
            return;
        };
        if ours.dev() != there.dev() || ours.ino() != there.ino() {
            return;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = file;
    }
    let _ = fs::remove_file(path);
}

/// No-hard-link fallback for [`Overwrite::Refuse`]: creates `dest` exclusively
/// (`O_CREAT | O_EXCL`, which also refuses an existing symlink), copies the whole content of
/// `src` (the staged temporary file) into it and syncs it. Exclusive but not atomic; see the
/// module documentation. On a failure after the create, `dest` is removed if it is still
/// the file this call created. Returns the identity of the file created at `dest`.
fn publish_exclusive_copy(dest: &Path, src: &mut File) -> io::Result<FileIdentity> {
    let mut file = open_private_new(dest)?;
    match copy_synced(src, &mut file).and_then(|()| FileIdentity::of_file(&file)) {
        Ok(id) => Ok(id),
        Err(e) => {
            remove_if_same_file(&file, dest);
            Err(e)
        }
    }
}

/// Copies `src` from its start to `dst` and flushes `dst` to stable storage.
fn copy_synced(src: &mut File, dst: &mut File) -> io::Result<()> {
    src.seek(io::SeekFrom::Start(0))?;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        write_stage(dst, buf.get(..n).unwrap_or_default(), STAGE_FALLBACK)?;
    }
    dst.sync_all()
}

/// Refuses a destination that is a directory, or that exists under [`Overwrite::Refuse`]
/// (anything at all, including a symlink or a dangling symlink).
fn precheck_destination(path: &Path, overwrite: Overwrite) -> Result<(), WriteError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => Err(WriteError::IsDirectory(path.to_path_buf())),
        Ok(_) if overwrite == Overwrite::Refuse => {
            Err(WriteError::AlreadyExists(path.to_path_buf()))
        }
        _ => Ok(()),
    }
}

/// A file whose content has been written to a private temporary file next to its
/// destination and flushed to stable storage, but not yet published under the final name.
///
/// Created by [`stage_file`]; [`StagedFile::publish`] makes it visible. Until then nothing
/// exists under the final name, so work can still be abandoned without trace: dropping an
/// unpublished `StagedFile` removes the temporary file. An interrupted process can leave the
/// hidden temporary file behind (see the module documentation).
#[derive(Debug)]
pub struct StagedFile {
    dest: PathBuf,
    parent: PathBuf,
    tmp_path: PathBuf,
    /// The temporary file, open for reading and writing (the no-hard-link fallback copies
    /// from it). `None` once closed for a rename.
    file: Option<File>,
    overwrite: Overwrite,
    /// The temporary name no longer exists (renamed into place).
    renamed: bool,
}

impl StagedFile {
    /// The final path this file will be published under.
    pub fn destination(&self) -> &Path {
        &self.dest
    }

    /// Publishes the staged content under its final name with the [`Overwrite`] policy given
    /// to [`stage_file`]: a hard link for [`Overwrite::Refuse`] (fails if anything exists at
    /// the destination; on a file system without hard links, the exclusive, non-atomic
    /// copy fallback), an atomic `rename` for [`Overwrite::Replace`]. The temporary file is
    /// removed in every case. Errors are reported for the destination path:
    /// [`WriteError::AlreadyExists`] (Refuse and something is there),
    /// [`WriteError::IsDirectory`], or [`WriteError::Io`].
    ///
    /// Returns the identity of the file published under the final name (the staged file
    /// itself, or on the no-hard-link fallback the copy), taken from its open descriptor, so
    /// a caller can later tell its own file from one another writer put there.
    pub fn publish(mut self) -> Result<FileIdentity, WriteError> {
        let path = self.dest.clone();
        precheck_destination(&path, self.overwrite)?;
        // The identity of the staged file, which a hard link or a rename publishes.
        let staged = match self.file.as_ref().map(FileIdentity::of_file) {
            Some(Ok(id)) => id,
            Some(Err(e)) => return Err(WriteError::Io(path, e)),
            None => {
                return Err(WriteError::Io(
                    path,
                    io::Error::other("temporary file is not open"),
                ));
            }
        };
        let publish = match self.overwrite {
            Overwrite::Refuse => match hard_link(&self.tmp_path, &path) {
                Err(e) if link_unsupported(&e) => match self.file.as_mut() {
                    Some(file) => publish_exclusive_copy(&path, file),
                    None => Err(e),
                },
                other => other.map(|()| staged),
            },
            Overwrite::Replace => {
                // Close the temporary file first (some platforms refuse to rename an open
                // file); Replace never needs it again.
                drop(self.file.take());
                let renamed = fs::rename(&self.tmp_path, &path);
                self.renamed = renamed.is_ok();
                renamed.map(|()| staged)
            }
        };
        // After a successful rename the temporary name no longer exists; in every other case
        // (link, fallback copy, failure) dropping `self` removes it.
        let parent = std::mem::take(&mut self.parent);
        drop(self);
        match publish {
            Ok(id) => {
                sync_dir(&parent);
                Ok(id)
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                Err(WriteError::AlreadyExists(path))
            }
            Err(e) => Err(WriteError::Io(path, e)),
        }
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        drop(self.file.take());
        if !self.renamed {
            let _ = fs::remove_file(&self.tmp_path);
        }
    }
}

/// Stages a file for `path`: creates a private temporary file (mode `0600`) next to the
/// destination, lets `fill` write the content into it, flushes it to stable storage and
/// returns it unpublished together with `fill`'s result. Publish it with
/// [`StagedFile::publish`].
///
/// The destination is checked first (a directory is refused, and so is an existing path
/// under [`Overwrite::Refuse`]) and again when publishing. `fill` receives the temporary
/// file positioned at its start and must write everything (and flush any buffer it wraps
/// the file in) before returning. If `fill` fails, the temporary file is removed and its
/// error is returned as [`WriteError::Io`] for `path`; nothing appears under the final name.
pub fn stage_file<T>(
    path: &Path,
    overwrite: Overwrite,
    fill: impl FnOnce(&mut File) -> io::Result<T>,
) -> Result<(StagedFile, T), WriteError> {
    let (parent, name) = split_dest(path)?;
    precheck_destination(path, overwrite)?;
    let (tmp_path, file) =
        create_temp(&parent, &name).map_err(|e| WriteError::Io(path.to_path_buf(), e))?;
    let mut staged = StagedFile {
        dest: path.to_path_buf(),
        parent,
        tmp_path,
        file: Some(file),
        overwrite,
        renamed: false,
    };
    let filled = match staged.file.as_mut() {
        Some(file) => fill(file).and_then(|value| file.sync_all().map(|()| value)),
        None => Err(io::Error::other("temporary file is not open")),
    };
    // On an error, dropping `staged` removes the temporary file.
    let value = filled.map_err(|e| WriteError::Io(path.to_path_buf(), e))?;
    Ok((staged, value))
}

/// Writes `bytes` to `path` following the module's output contract: [`stage_file`] followed
/// by [`StagedFile::publish`].
pub fn write_file(path: &Path, bytes: &[u8], overwrite: Overwrite) -> Result<(), WriteError> {
    let (staged, ()) = stage_file(path, overwrite, |file| write_stage(file, bytes, STAGE_TEMP))?;
    staged.publish().map(|_| ())
}

/// Removes `path` if it exists as a regular file or symlink (never follows a symlink and
/// never removes a directory). Used to "uncommit" a bundle before replacing it.
pub fn remove_if_exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to remove a directory",
        )),
        Ok(_) => fs::remove_file(path).map(|()| true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn sync_dir(dir: &Path) {
    // Best effort: persist the directory entry. Not supported on every platform/filesystem.
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

/// Input error with a stable class.
#[derive(Debug)]
pub enum ReadError {
    /// The file could not be opened or read.
    Unreadable(PathBuf, io::Error),
    /// The file is larger than the permitted maximum.
    TooLarge {
        /// Offending path.
        path: PathBuf,
        /// Permitted maximum in bytes.
        max: u64,
    },
    /// The path is not a regular file (a directory, FIFO, socket or device, possibly behind
    /// a symlink).
    NotAFile(PathBuf),
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let show = |p: &Path| crate::text::sanitize_terminal(&p.display().to_string());
        match self {
            ReadError::Unreadable(p, e) => write!(f, "cannot read {}: {e}", show(p)),
            ReadError::TooLarge { path, max } => {
                write!(f, "{} exceeds the {max}-byte input limit", show(path))
            }
            ReadError::NotAFile(p) => write!(f, "{} is not a regular file", show(p)),
        }
    }
}

impl std::error::Error for ReadError {}

/// Opens `path` for reading without blocking: `O_NONBLOCK` (a FIFO without a writer, or a
/// terminal waiting for carrier, would otherwise block `open(2)` forever) and `O_NOCTTY`.
/// Neither flag changes how a regular file is read.
fn open_nonblocking(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    opts.open(path)
}

/// Opens a regular file for reading (following symlinks) and refuses anything else.
///
/// A path that is a directory, FIFO, socket or device (or a symlink to one) is refused with
/// [`ReadError::NotAFile`] before it is opened when possible, and in any case before any
/// byte is read: the open never blocks (see the module documentation), and the type is
/// checked again on the opened descriptor. Use this instead of `File::open` for every
/// input that must be a regular file and is read as a stream; [`read_bounded`] uses it.
pub fn open_regular(path: &Path) -> Result<File, ReadError> {
    // Cheap pre-check: never open a special file in the common, race-free case (opening
    // some devices has side effects). Lookup errors are left to `open`, which reports them.
    if let Ok(meta) = fs::metadata(path)
        && !meta.is_file()
    {
        return Err(ReadError::NotAFile(path.to_path_buf()));
    }
    let file = open_nonblocking(path).map_err(|e| ReadError::Unreadable(path.to_path_buf(), e))?;
    let meta = file
        .metadata()
        .map_err(|e| ReadError::Unreadable(path.to_path_buf(), e))?;
    if !meta.is_file() {
        return Err(ReadError::NotAFile(path.to_path_buf()));
    }
    Ok(file)
}

/// Reads a whole regular file, refusing files larger than `max` bytes. The bound is checked
/// before allocation and enforced again while reading (the file may grow). Special files are
/// refused without blocking, as in [`open_regular`].
pub fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>, ReadError> {
    let file = open_regular(path)?;
    let meta = file
        .metadata()
        .map_err(|e| ReadError::Unreadable(path.to_path_buf(), e))?;
    if meta.len() > max {
        return Err(ReadError::TooLarge {
            path: path.to_path_buf(),
            max,
        });
    }
    let cap = usize::try_from(meta.len()).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    file.take(max.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| ReadError::Unreadable(path.to_path_buf(), e))?;
    if buf.len() as u64 > max {
        return Err(ReadError::TooLarge {
            path: path.to_path_buf(),
            max,
        });
    }
    Ok(buf)
}

/// Creates a new private directory (mode `0700`, whatever the umask; see
/// [`create_private_dir_at`]) named `<prefix>tmp-<pid>-<counter>-<nanos>` inside `parent`.
pub fn create_private_dir(parent: &Path, prefix: &str) -> io::Result<PathBuf> {
    for _ in 0..32 {
        let candidate = parent.join(format!("{prefix}tmp-{}", unique_suffix()));
        match create_private_dir_at(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not create a unique private directory",
    ))
}

/// Creates the new directory `path` (its parent must exist; an existing entry fails with
/// [`io::ErrorKind::AlreadyExists`]) with mode `0700` on Unix, whatever the umask.
///
/// `mkdir(2)` reduces the mode by the umask, which can remove even the owner's bits (a
/// umask of `0400` makes `0300`, one of `0777` makes `0000`, and the owner can then neither
/// list nor remove what is inside). When the new directory's permission bits differ from
/// `0700`, they are set again (`chmod`, by path: a directory cannot be opened for that
/// without read permission). The entry is checked to be a real directory (not a symbolic
/// link) before, and to be the same directory with mode `0700` after; if not, the error is
/// returned and the directory is removed if it is still the one created and empty. A
/// refusal of the `chmod` itself is ignored when the owner can still read, write and search
/// the directory (a file system without Unix permissions).
pub fn create_private_dir_at(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(PRIVATE_DIR_MODE);
    }
    builder.create(path)?;
    #[cfg(unix)]
    {
        set_private_dir_mode(path)?;
    }
    Ok(())
}

/// Gives the directory just created at `path` the permission bits [`PRIVATE_DIR_MODE`]
/// when the umask changed them (see [`create_private_dir_at`]).
#[cfg(unix)]
fn set_private_dir_mode(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let created = fs::symlink_metadata(path)?;
    let same_dir = |m: &fs::Metadata| {
        m.file_type().is_dir() && FileIdentity::of(m) == FileIdentity::of(&created)
    };
    let replaced =
        || io::Error::other("the new private directory was replaced while its mode was being set");
    if !created.file_type().is_dir() {
        return Err(replaced());
    }
    let current = created.mode() & 0o777;
    if current == PRIVATE_DIR_MODE {
        return Ok(());
    }
    let result = match fs::set_permissions(path, fs::Permissions::from_mode(PRIVATE_DIR_MODE)) {
        Err(_) if current & 0o700 == 0o700 => Ok(()),
        Err(e) => Err(e),
        Ok(()) => match fs::symlink_metadata(path) {
            Ok(m) if same_dir(&m) && m.mode() & 0o777 == PRIVATE_DIR_MODE => Ok(()),
            Ok(_) => Err(replaced()),
            Err(e) => Err(e),
        },
    };
    if result.is_err() && fs::symlink_metadata(path).is_ok_and(|m| same_dir(&m)) {
        // Only an empty directory is removed, and only the one created here.
        let _ = fs::remove_dir(path);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    fn dir_names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// Runs `f` on its own thread with the hard-link step forced to report "unsupported".
    fn without_hard_links<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        std::thread::spawn(move || {
            FORCE_LINK_UNSUPPORTED.with(|c| c.set(true));
            f()
        })
        .join()
        .unwrap()
    }

    #[cfg(unix)]
    fn mkfifo(path: &Path) {
        let status = std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .unwrap();
        assert!(status.success());
    }

    /// Runs `f` on a thread and fails the test if it does not return within two seconds.
    fn within_2s<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(Duration::from_secs(2))
            .expect("call blocked for more than 2 s")
    }

    #[test]
    fn refuses_existing_and_replaces_on_request() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("out.json");
        write_file(&p, b"one", Overwrite::Refuse).unwrap();
        assert!(matches!(
            write_file(&p, b"two", Overwrite::Refuse),
            Err(WriteError::AlreadyExists(_))
        ));
        assert_eq!(fs::read(&p).unwrap(), b"one");
        write_file(&p, b"two", Overwrite::Replace).unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"two");
        // No temporary files left behind.
        assert_eq!(dir_names(dir.path()), vec!["out.json"]);
    }

    #[cfg(unix)]
    #[test]
    fn private_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x");
        write_file(&p, b"x", Overwrite::Refuse).unwrap();
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let d = create_private_dir(dir.path(), "spool-").unwrap();
        assert_eq!(
            fs::metadata(&d).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let name = d.file_name().unwrap().to_string_lossy().into_owned();
        let expected = format!("spool-tmp-{}-", std::process::id());
        assert!(name.starts_with(&expected), "{name}");
    }

    #[cfg(unix)]
    #[test]
    fn never_writes_through_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::write(&target, b"keep").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(matches!(
            write_file(&link, b"evil", Overwrite::Refuse),
            Err(WriteError::AlreadyExists(_))
        ));
        // Dangling symlink also blocks Refuse.
        let dangling = dir.path().join("dangling");
        std::os::unix::fs::symlink(dir.path().join("nowhere"), &dangling).unwrap();
        assert!(write_file(&dangling, b"x", Overwrite::Refuse).is_err());
        assert!(!dir.path().join("nowhere").exists());
        // Replace swaps the link itself; the target is untouched.
        write_file(&link, b"new", Overwrite::Replace).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"keep");
        assert!(
            !fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn directory_destination_rejected() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            write_file(dir.path(), b"x", Overwrite::Replace),
            Err(WriteError::IsDirectory(_)) | Err(WriteError::InvalidPath(_))
        ));
        let sub = dir.path().join("sub");
        fs::create_dir(&sub).unwrap();
        for overwrite in [Overwrite::Refuse, Overwrite::Replace] {
            let err = write_file(&sub, b"x", overwrite).unwrap_err();
            assert!(matches!(err, WriteError::IsDirectory(_)), "{err:?}");
            assert!(err.to_string().ends_with("sub is a directory"), "{err}");
        }
        assert_eq!(dir_names(dir.path()), vec!["sub"]);
    }

    #[test]
    fn invalid_destination_names_rejected() {
        for p in ["", "..", "/", "a/.."] {
            let err = write_file(Path::new(p), b"x", Overwrite::Replace).unwrap_err();
            assert!(matches!(err, WriteError::InvalidPath(_)), "{p:?}: {err:?}");
            assert!(err.to_string().starts_with("invalid output path"), "{err}");
        }
    }

    #[test]
    fn missing_parent_directory_fails_without_leftovers() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("no-such-dir").join("out.json");
        for overwrite in [Overwrite::Refuse, Overwrite::Replace] {
            let err = write_file(&p, b"x", overwrite).unwrap_err();
            match &err {
                WriteError::Io(path, e) => {
                    assert_eq!(path, &p);
                    assert_eq!(e.kind(), io::ErrorKind::NotFound);
                }
                other => panic!("unexpected {other:?}"),
            }
            assert!(err.to_string().starts_with("cannot write "), "{err}");
        }
        assert!(dir_names(dir.path()).is_empty());
    }

    #[test]
    fn write_error_display_sanitizes_paths() {
        let p = PathBuf::from("out\u{1b}[31m.json");
        for err in [
            WriteError::AlreadyExists(p.clone()),
            WriteError::IsDirectory(p.clone()),
            WriteError::InvalidPath(p.clone()),
            WriteError::Io(p.clone(), io::Error::other("boom")),
        ] {
            let text = err.to_string();
            assert!(!text.contains('\u{1b}'), "{text}");
            assert!(text.contains("out"), "{text}");
        }
        assert!(
            WriteError::AlreadyExists(PathBuf::from("a"))
                .to_string()
                .contains("use --force")
        );
        let read = [
            ReadError::Unreadable(p.clone(), io::Error::other("boom")),
            ReadError::TooLarge {
                path: p.clone(),
                max: 7,
            },
            ReadError::NotAFile(p),
        ];
        let texts: Vec<String> = read.iter().map(ToString::to_string).collect();
        assert!(texts.iter().all(|t| !t.contains('\u{1b}')), "{texts:?}");
        assert!(texts[0].starts_with("cannot read "), "{}", texts[0]);
        assert!(
            texts[1].ends_with("exceeds the 7-byte input limit"),
            "{}",
            texts[1]
        );
        assert!(texts[2].ends_with("is not a regular file"), "{}", texts[2]);
    }

    #[test]
    fn concurrent_refuse_writers_single_winner() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("race.json");
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let p = p.clone();
                std::thread::spawn(move || {
                    write_file(&p, format!("{i}").as_bytes(), Overwrite::Refuse).is_ok()
                })
            })
            .collect();
        let wins = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|w| *w)
            .count();
        assert_eq!(wins, 1);
    }

    #[test]
    fn temp_names_fit_and_keep_the_hidden_prefix() {
        let short = temp_name("ev.json", false);
        assert!(short.starts_with(".ev.json.tmp-"), "{short}");
        let long = "é".repeat(120); // 240 bytes
        let t = temp_name(&long, false);
        assert!(t.len() <= MAX_TEMP_NAME_BYTES, "{}", t.len());
        assert!(t.starts_with(&format!(".{}.tmp-", "é".repeat(16))), "{t}");
        let forced = temp_name("ev.json", true);
        assert!(forced.starts_with(".ev.json.tmp-"), "{forced}");
        let forced_long = temp_name(&"a".repeat(100), true);
        assert!(forced_long.starts_with(&format!(".{}.tmp-", "a".repeat(32))));
    }

    /// FS-5: a destination name the file system accepts must not fail because the
    /// temporary name is ~24 bytes longer (names of 233-255 bytes used to fail).
    #[test]
    fn long_destination_names_are_written() {
        let dir = tempfile::tempdir().unwrap();
        for len in [200usize, 232, 240, 250, 255] {
            let name = format!("{}.json", "a".repeat(len - 5));
            assert_eq!(name.len(), len);
            let p = dir.path().join(&name);
            write_file(&p, b"x", Overwrite::Refuse).unwrap();
            write_file(&p, b"y", Overwrite::Replace).unwrap();
            assert_eq!(fs::read(&p).unwrap(), b"y");
        }
        assert_eq!(dir_names(dir.path()).len(), 5);
        assert!(dir_names(dir.path()).iter().all(|n| !n.starts_with('.')));
    }

    /// A destination name longer than the file system allows fails with the precise OS
    /// error for the destination itself, and leaves no temporary file.
    #[cfg(unix)]
    #[test]
    fn overlong_destination_name_reports_name_too_long() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("b".repeat(300));
        for overwrite in [Overwrite::Refuse, Overwrite::Replace] {
            match write_file(&p, b"x", overwrite) {
                Err(WriteError::Io(path, e)) => {
                    assert_eq!(path, p);
                    assert!(is_name_too_long(&e), "{e:?}");
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        assert!(dir_names(dir.path()).is_empty());
    }

    /// FS-4: without hard links, `Refuse` still publishes, exclusively, with mode 0600 and
    /// without leftovers.
    #[test]
    fn refuse_falls_back_when_hard_links_are_unsupported() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let p = root.join("ev.json.manifest.json");
        let q = p.clone();
        let (first, second) = without_hard_links(move || {
            let first = write_file(&q, b"manifest", Overwrite::Refuse);
            let second = write_file(&q, b"other", Overwrite::Refuse);
            (first, second)
        });
        first.unwrap();
        assert!(matches!(second, Err(WriteError::AlreadyExists(_))));
        assert_eq!(fs::read(&p).unwrap(), b"manifest");
        assert_eq!(dir_names(&root), vec!["ev.json.manifest.json"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        // An empty file (the capture spool) works too.
        let e = root.join("trace.strace");
        let f = e.clone();
        without_hard_links(move || write_file(&f, b"", Overwrite::Refuse)).unwrap();
        assert_eq!(fs::read(&e).unwrap(), b"");
        // Replace does not use hard links and is unaffected.
        let r = p.clone();
        without_hard_links(move || write_file(&r, b"replaced", Overwrite::Replace)).unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"replaced");
        assert_eq!(
            dir_names(&root),
            vec!["ev.json.manifest.json", "trace.strace"]
        );
    }

    /// Runs `f` on its own thread with the given write stages failing half-way.
    fn with_write_error<T: Send + 'static>(
        stages: u8,
        link_unsupported: bool,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        std::thread::spawn(move || {
            FORCE_WRITE_ERROR.with(|c| c.set(stages));
            FORCE_LINK_UNSUPPORTED.with(|c| c.set(link_unsupported));
            f()
        })
        .join()
        .unwrap()
    }

    /// A failed write of the temporary file (disk full, I/O error) is reported for the
    /// destination and leaves neither the destination nor a temporary file.
    #[test]
    fn temp_write_failure_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("ev.json");
        for overwrite in [Overwrite::Refuse, Overwrite::Replace] {
            let q = p.clone();
            let err = with_write_error(STAGE_TEMP, false, move || {
                write_file(&q, b"0123456789", overwrite)
            })
            .unwrap_err();
            match &err {
                WriteError::Io(path, e) => {
                    assert_eq!(path, &p);
                    assert_eq!(e.to_string(), "injected write failure");
                }
                other => panic!("unexpected {other:?}"),
            }
            assert!(dir_names(dir.path()).is_empty());
        }
        // An existing destination survives a failed replacement.
        fs::write(&p, b"old").unwrap();
        let q = p.clone();
        with_write_error(STAGE_TEMP, false, move || {
            write_file(&q, b"new", Overwrite::Replace)
        })
        .unwrap_err();
        assert_eq!(fs::read(&p).unwrap(), b"old");
        assert_eq!(dir_names(dir.path()), vec!["ev.json"]);
    }

    /// FS-4: when the no-hard-link fallback fails while writing the destination, the
    /// partial destination it created is removed (nothing half-written is left under the
    /// final name) and the temporary file is removed too.
    #[test]
    fn fallback_write_failure_removes_the_partial_destination() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("ev.json.manifest.json");
        let q = p.clone();
        let err = with_write_error(STAGE_FALLBACK, true, move || {
            write_file(&q, b"{\"manifest\": true}", Overwrite::Refuse)
        })
        .unwrap_err();
        assert!(
            matches!(&err, WriteError::Io(path, e) if path == &p && e.to_string() == "injected write failure"),
            "{err:?}"
        );
        assert!(dir_names(dir.path()).is_empty());
        // Without the injected failure the same write succeeds.
        let q = p.clone();
        with_write_error(0, true, move || {
            write_file(&q, b"{\"manifest\": true}", Overwrite::Refuse)
        })
        .unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"{\"manifest\": true}");
    }

    /// A staged file is invisible until published, and an unpublished or failed stage
    /// leaves nothing behind.
    #[test]
    fn staged_files_are_invisible_until_published() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("ev.json");
        let (staged, n) = stage_file(&p, Overwrite::Refuse, |f| {
            f.write_all(b"streamed ")?;
            f.write_all(b"content")?;
            Ok(16)
        })
        .unwrap();
        assert_eq!(n, 16);
        assert_eq!(staged.destination(), p.as_path());
        assert!(!p.exists());
        let names = dir_names(dir.path());
        assert_eq!(names.len(), 1);
        assert!(names[0].starts_with(".ev.json.tmp-"), "{names:?}");
        staged.publish().unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"streamed content");
        assert_eq!(dir_names(dir.path()), vec!["ev.json"]);

        // Dropped without publishing: the temporary file is removed.
        let q = dir.path().join("other.json");
        let (staged, ()) = stage_file(&q, Overwrite::Replace, |f| f.write_all(b"x")).unwrap();
        drop(staged);
        assert_eq!(dir_names(dir.path()), vec!["ev.json"]);

        // `fill` fails: reported for the destination, nothing left.
        let err = stage_file(&q, Overwrite::Refuse, |f| {
            f.write_all(b"partial")?;
            Err::<(), _>(io::Error::other("too large"))
        })
        .unwrap_err();
        assert!(
            matches!(&err, WriteError::Io(path, e) if path == &q && e.to_string() == "too large"),
            "{err:?}"
        );
        assert_eq!(dir_names(dir.path()), vec!["ev.json"]);
    }

    /// The destination is checked before `fill` runs and again at publication.
    #[test]
    fn staged_destination_is_checked_twice() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("ev.json");
        fs::write(&p, b"theirs").unwrap();
        let mut called = false;
        let err = stage_file(&p, Overwrite::Refuse, |_| {
            called = true;
            Ok(())
        })
        .unwrap_err();
        assert!(matches!(err, WriteError::AlreadyExists(_)), "{err:?}");
        assert!(!called);
        let err = stage_file(dir.path(), Overwrite::Replace, |_| Ok(())).unwrap_err();
        assert!(
            matches!(err, WriteError::IsDirectory(_) | WriteError::InvalidPath(_)),
            "{err:?}"
        );

        // Something appears at the destination while the file is staged.
        let q = dir.path().join("late.json");
        let (staged, ()) = stage_file(&q, Overwrite::Refuse, |f| f.write_all(b"ours")).unwrap();
        fs::write(&q, b"theirs").unwrap();
        assert!(matches!(
            staged.publish(),
            Err(WriteError::AlreadyExists(_))
        ));
        assert_eq!(fs::read(&q).unwrap(), b"theirs");

        // A directory appears at a Replace destination: refused, nothing replaced.
        let r = dir.path().join("dir.json");
        let (staged, ()) = stage_file(&r, Overwrite::Replace, |f| f.write_all(b"ours")).unwrap();
        fs::create_dir(&r).unwrap();
        assert!(matches!(staged.publish(), Err(WriteError::IsDirectory(_))));
        assert!(r.is_dir());
        assert_eq!(
            dir_names(dir.path()),
            vec!["dir.json", "ev.json", "late.json"]
        );
    }

    /// The public seam forces the no-hard-link fallback on this thread only, and the
    /// fallback copies streamed content larger than its copy buffer exactly.
    #[test]
    fn public_seam_forces_the_copy_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("big.json");
        let content: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        {
            let _guard = simulate_no_hard_links();
            assert!(FORCE_LINK_UNSUPPORTED.with(std::cell::Cell::get));
            // Another thread is unaffected.
            let other = std::thread::spawn(|| FORCE_LINK_UNSUPPORTED.with(std::cell::Cell::get));
            assert!(!other.join().unwrap());
            let data = content.clone();
            let (staged, temp_id) = stage_file(&p, Overwrite::Refuse, move |f| {
                for chunk in data.chunks(7_000) {
                    f.write_all(chunk)?;
                }
                file_id(f)
            })
            .unwrap();
            staged.publish().unwrap();
            // A copy, not a hard link to the temporary file.
            #[cfg(unix)]
            assert_ne!(file_id(&File::open(&p).unwrap()).unwrap(), temp_id);
            #[cfg(not(unix))]
            let _ = temp_id;
            // Nested guards restore the outer setting.
            drop(simulate_no_hard_links());
            assert!(FORCE_LINK_UNSUPPORTED.with(std::cell::Cell::get));
        }
        assert!(!FORCE_LINK_UNSUPPORTED.with(std::cell::Cell::get));
        assert_eq!(fs::read(&p).unwrap(), content);
        assert_eq!(dir_names(dir.path()), vec!["big.json"]);
        // Without the seam, Refuse publishes the temporary file itself (a hard link).
        let q = dir.path().join("linked.json");
        let (staged, temp_id) = stage_file(&q, Overwrite::Refuse, |f| {
            f.write_all(b"x").and_then(|()| file_id(f))
        })
        .unwrap();
        staged.publish().unwrap();
        #[cfg(unix)]
        assert_eq!(file_id(&File::open(&q).unwrap()).unwrap(), temp_id);
        #[cfg(not(unix))]
        let _ = temp_id;
    }

    /// Device and inode of an open file (unit elsewhere).
    fn file_id(f: &File) -> io::Result<(u64, u64)> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let m = f.metadata()?;
            Ok((m.dev(), m.ino()))
        }
        #[cfg(not(unix))]
        {
            let _ = f;
            Ok((0, 0))
        }
    }

    #[test]
    fn destination_without_a_directory_part_uses_the_current_directory() {
        let (parent, name) = split_dest(Path::new("out.json")).unwrap();
        assert_eq!(parent, PathBuf::from("."));
        assert_eq!(name, "out.json");
        let (parent, name) = split_dest(Path::new("a/b.json")).unwrap();
        assert_eq!(parent, PathBuf::from("a"));
        assert_eq!(name, "b.json");
    }

    #[test]
    fn fallback_concurrent_writers_single_winner() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("race.json");
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let p = p.clone();
                std::thread::spawn(move || {
                    FORCE_LINK_UNSUPPORTED.with(|c| c.set(true));
                    write_file(&p, format!("writer {i}").as_bytes(), Overwrite::Refuse).is_ok()
                })
            })
            .collect();
        let wins = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|w| *w)
            .count();
        assert_eq!(wins, 1);
        assert!(fs::read_to_string(&p).unwrap().starts_with("writer "));
        assert_eq!(dir_names(dir.path()), vec!["race.json"]);
    }

    /// The fallback's own exclusive create refuses a symlink that appears at the
    /// destination after the pre-check (it never writes through it).
    #[cfg(unix)]
    #[test]
    fn fallback_refuses_symlinks_at_the_destination() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let mut src = open_private_new_rw(&dir.path().join("src"), true).unwrap();
        src.write_all(b"evil").unwrap();
        let err = publish_exclusive_copy(&link, &mut src).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert!(!target.exists());
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn link_error_classification() {
        assert!(link_unsupported(&io::Error::from(
            io::ErrorKind::Unsupported
        )));
        assert!(!link_unsupported(&io::Error::from(
            io::ErrorKind::AlreadyExists
        )));
        assert!(!link_unsupported(&io::Error::from(io::ErrorKind::NotFound)));
        #[cfg(unix)]
        {
            for code in [
                libc::ENOTSUP,
                libc::EOPNOTSUPP,
                libc::EPERM,
                libc::EMLINK,
                libc::ENOSYS,
            ] {
                assert!(link_unsupported(&io::Error::from_raw_os_error(code)));
            }
            for code in [libc::EEXIST, libc::EACCES, libc::ENOSPC, libc::EIO] {
                assert!(!link_unsupported(&io::Error::from_raw_os_error(code)));
            }
            assert!(is_name_too_long(&io::Error::from_raw_os_error(
                libc::ENAMETOOLONG
            )));
            assert!(!is_name_too_long(&io::Error::from_raw_os_error(
                libc::ENOENT
            )));
        }
    }

    #[cfg(unix)]
    #[test]
    fn remove_if_same_file_spares_a_replaced_entry() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x");
        let ours = open_private_new(&p).unwrap();
        // Another writer replaces the entry: it must survive.
        let other = dir.path().join("y");
        fs::write(&other, b"theirs").unwrap();
        fs::rename(&other, &p).unwrap();
        remove_if_same_file(&ours, &p);
        assert_eq!(fs::read(&p).unwrap(), b"theirs");
        // Our own entry is removed.
        let q = dir.path().join("z");
        let mine = open_private_new(&q).unwrap();
        remove_if_same_file(&mine, &q);
        assert!(!q.exists());
    }

    #[test]
    fn remove_if_exists_cases() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f");
        assert!(!remove_if_exists(&p).unwrap());
        fs::write(&p, b"x").unwrap();
        assert!(remove_if_exists(&p).unwrap());
        assert!(!p.exists());
        let err = remove_if_exists(dir.path()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        #[cfg(unix)]
        {
            // A lookup error other than "not found" (a file used as a directory) is an
            // error, not "nothing to remove".
            let file = dir.path().join("plain");
            fs::write(&file, b"x").unwrap();
            let err = remove_if_exists(&file.join("child")).unwrap_err();
            assert_eq!(err.raw_os_error(), Some(libc::ENOTDIR));
            assert!(file.exists());
            let target = dir.path().join("target");
            fs::write(&target, b"keep").unwrap();
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(remove_if_exists(&link).unwrap());
            assert_eq!(fs::read(&target).unwrap(), b"keep");
        }
    }

    #[test]
    fn create_private_dir_errors() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        let err = create_private_dir(&missing, "p-").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        let a = create_private_dir(dir.path(), "p-").unwrap();
        let b = create_private_dir(dir.path(), "p-").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn bounded_read() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("in");
        fs::write(&p, vec![b'a'; 100]).unwrap();
        assert_eq!(read_bounded(&p, 100).unwrap().len(), 100);
        assert!(matches!(
            read_bounded(&p, 99),
            Err(ReadError::TooLarge { .. })
        ));
        assert!(matches!(
            read_bounded(dir.path(), 10),
            Err(ReadError::NotAFile(_))
        ));
        match read_bounded(&dir.path().join("missing"), 10) {
            Err(ReadError::Unreadable(_, e)) => assert_eq!(e.kind(), io::ErrorKind::NotFound),
            other => panic!("unexpected {other:?}"),
        }
        fs::write(dir.path().join("empty"), b"").unwrap();
        assert!(
            read_bounded(&dir.path().join("empty"), 0)
                .unwrap()
                .is_empty()
        );
    }

    /// RI-6 / FS-1: a FIFO (no writer) at an input path is refused promptly instead of
    /// blocking `open(2)` forever; so is a symlink to one, and a character device.
    #[cfg(unix)]
    #[test]
    fn special_files_are_refused_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("ev.json.manifest.json");
        mkfifo(&fifo);
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&fifo, &link).unwrap();
        for p in [fifo.clone(), link, PathBuf::from("/dev/null")] {
            let q = p.clone();
            let r = within_2s(move || read_bounded(&q, 1024));
            assert!(matches!(r, Err(ReadError::NotAFile(_))), "{p:?}: {r:?}");
            let q = p.clone();
            let r = within_2s(move || open_regular(&q).map(|_| ()));
            assert!(matches!(r, Err(ReadError::NotAFile(_))), "{p:?}: {r:?}");
        }
    }

    /// The descriptor check also refuses a special file when the pre-check is bypassed
    /// (the path changed between the check and the open), and the open itself does not
    /// block on a FIFO.
    #[cfg(unix)]
    #[test]
    fn nonblocking_open_of_a_fifo_returns() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("f");
        mkfifo(&fifo);
        let q = fifo.clone();
        let f = within_2s(move || open_nonblocking(&q)).unwrap();
        assert!(!f.metadata().unwrap().is_file());
    }

    #[test]
    fn open_regular_reads_regular_files() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("raw.strace");
        fs::write(&p, b"line 1\nline 2\n").unwrap();
        let mut s = String::new();
        open_regular(&p).unwrap().read_to_string(&mut s).unwrap();
        assert_eq!(s, "line 1\nline 2\n");
        #[cfg(unix)]
        {
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&p, &link).unwrap();
            assert!(open_regular(&link).is_ok());
        }
        match open_regular(&dir.path().join("missing")) {
            Err(ReadError::Unreadable(path, e)) => {
                assert!(path.ends_with("missing"));
                assert_eq!(e.kind(), io::ErrorKind::NotFound);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    /// Environment variable that makes [`umask_child`] do its work, naming the directory to
    /// write in. It is unset in normal test runs, where that test does nothing.
    #[cfg(unix)]
    const UMASK_CHILD_DIR: &str = "RUNFOIL_TEST_UMASK_CHILD_DIR";

    /// Runs the test `name` of this test binary again in a child process whose umask
    /// `/bin/sh` sets to `umask` (so no `unsafe` is needed), with [`UMASK_CHILD_DIR`] set to
    /// `dir`, and asserts that it passed and really ran (it creates `dir/done` last).
    #[cfg(unix)]
    fn run_child_under_umask(name: &str, umask: &str, dir: &Path) {
        let exe = std::env::current_exe().unwrap();
        let out = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(r#"umask "$1" && exec "$2" "$3" --exact --test-threads=1 --nocapture"#)
            .arg("sh")
            .arg(umask)
            .arg(&exe)
            .arg(name)
            .env(UMASK_CHILD_DIR, dir)
            .output()
            .unwrap();
        let output = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "umask {umask}: {output}");
        assert!(
            fs::symlink_metadata(dir.join("done")).is_ok(),
            "umask {umask}: the child test did not run: {output}"
        );
    }

    /// Child half of [`modes_do_not_depend_on_the_umask`]: writes every kind of output in
    /// the directory named by [`UMASK_CHILD_DIR`] under the umask its parent chose.
    #[cfg(unix)]
    #[test]
    fn umask_child() {
        let Some(dir) = std::env::var_os(UMASK_CHILD_DIR).map(PathBuf::from) else {
            return;
        };
        write_file(&dir.join("refuse.json"), b"refuse", Overwrite::Refuse).unwrap();
        write_file(&dir.join("replace.json"), b"first", Overwrite::Refuse).unwrap();
        write_file(&dir.join("replace.json"), b"second", Overwrite::Replace).unwrap();
        let (staged, ()) = stage_file(&dir.join("staged.json"), Overwrite::Refuse, |f| {
            f.write_all(b"staged")
        })
        .unwrap();
        staged.publish().unwrap();
        let copy = dir.join("copy.json");
        without_hard_links(move || write_file(&copy, b"copy", Overwrite::Refuse)).unwrap();
        create_private_dir(&dir, "p-").unwrap();
        create_private_dir_at(&dir.join("private")).unwrap();
        fs::write(dir.join("done"), b"").unwrap();
    }

    /// Output files get mode 0600 and private directories mode 0700 whatever the umask,
    /// also one that removes the owner's own bits (a umask of 0777 used to create mode-0000
    /// files that the owner could not read back).
    #[cfg(unix)]
    #[test]
    fn modes_do_not_depend_on_the_umask() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777;
        for umask in ["0777", "0400", "0200", "0177", "0022"] {
            let root = tempfile::tempdir().unwrap();
            run_child_under_umask("io::tests::umask_child", umask, root.path());
            let names = dir_names(root.path());
            let private: Vec<&String> = names.iter().filter(|n| n.starts_with("p-tmp-")).collect();
            assert_eq!(private.len(), 1, "{umask}: {names:?}");
            for (name, content) in [
                ("refuse.json", &b"refuse"[..]),
                ("replace.json", b"second"),
                ("staged.json", b"staged"),
                ("copy.json", b"copy"),
            ] {
                let p = root.path().join(name);
                assert_eq!(mode(&p), 0o600, "{umask} {name}");
                assert_eq!(fs::read(&p).unwrap(), content, "{umask} {name}");
            }
            for dir in [root.path().join(private[0]), root.path().join("private")] {
                assert_eq!(mode(&dir), 0o700, "{umask} {}", dir.display());
                assert!(dir_names(&dir).is_empty());
            }
            // No temporary file was left behind.
            assert_eq!(names.len(), 7, "{umask}: {names:?}");
            assert!(
                names.iter().all(|n| !n.starts_with('.')),
                "{umask}: {names:?}"
            );
        }
    }

    /// `publish` returns the identity of the file it put under the final name: the staged
    /// file itself for a hard link or a rename, the copy on the no-hard-link fallback.
    #[test]
    fn publish_returns_the_identity_of_the_published_file() {
        let dir = tempfile::tempdir().unwrap();
        for overwrite in [Overwrite::Refuse, Overwrite::Replace] {
            let p = dir.path().join(format!("{overwrite:?}.json"));
            let (staged, temp) = stage_file(&p, overwrite, |f| {
                f.write_all(b"x").and_then(|()| file_id(f))
            })
            .unwrap();
            let id = staged.publish().unwrap();
            assert!(id.is_at(&p), "{overwrite:?}");
            assert_eq!(id, FileIdentity::of_file(&File::open(&p).unwrap()).unwrap());
            #[cfg(unix)]
            assert_eq!((id.dev, id.ino), temp, "{overwrite:?}");
            #[cfg(not(unix))]
            let _ = temp;
        }
        let q = dir.path().join("copy.json");
        let r = q.clone();
        let (id, temp) = without_hard_links(move || {
            let (staged, temp) = stage_file(&r, Overwrite::Refuse, |f| {
                f.write_all(b"x").and_then(|()| file_id(f))
            })
            .unwrap();
            (staged.publish().unwrap(), temp)
        });
        assert!(id.is_at(&q));
        #[cfg(unix)]
        assert_ne!((id.dev, id.ino), temp);
        #[cfg(not(unix))]
        let _ = temp;
        // Another file at the path, a symbolic link to the file, or nothing: not this one.
        #[cfg(unix)]
        {
            let link = dir.path().join("link.json");
            std::os::unix::fs::symlink(&q, &link).unwrap();
            assert!(!id.is_at(&link));
            // Keep the published file open so its inode stays allocated: a file created
            // after it was freed may reuse its number (Linux file systems do so at once),
            // which the identity cannot tell apart (see [`FileIdentity`]).
            let _pin = File::open(&q).unwrap();
            fs::remove_file(&q).unwrap();
            assert!(!id.is_at(&q));
            fs::write(&q, b"x").unwrap();
            assert!(!id.is_at(&q));
        }
    }

    #[test]
    fn create_private_dir_at_cases() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().join("d");
        create_private_dir_at(&d).unwrap();
        assert!(d.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&d).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        // An existing entry, also a symbolic link, is not reused.
        let err = create_private_dir_at(&d).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        #[cfg(unix)]
        {
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&d, &link).unwrap();
            let err = create_private_dir_at(&link).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        }
        let err = create_private_dir_at(&dir.path().join("missing").join("d")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    /// A file the process may not open is reported as unreadable (skipped when running
    /// with privileges that ignore file modes).
    #[cfg(unix)]
    #[test]
    fn unreadable_file_is_reported() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("locked");
        fs::write(&p, b"x").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o000)).unwrap();
        if File::open(&p).is_ok() {
            return; // privileged: permissions are not enforced
        }
        match read_bounded(&p, 10) {
            Err(ReadError::Unreadable(_, e)) => {
                assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
