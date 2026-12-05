//! Output channels.
//!
//! * Machine and report output goes to standard output, or to an `-o` file written with
//!   [`runfoil_core::io::write_file`] (mode 0600, exclusive unless `--force`). Nothing else
//!   is ever written to standard output.
//! * Human messages, warnings and errors go to standard error, each line prefixed with
//!   `runfoil: ` and passed through [`sanitize_terminal`].
//! * JSON is *hardened* with [`runfoil_core::json`]: control, bidirectional and invisible
//!   formatting characters that a JSON serializer would emit raw inside string literals are
//!   written as `\uXXXX` escapes, so the output is safe on a terminal and still decodes to
//!   the same value.

use std::fs;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use runfoil_core::io::{Overwrite, write_file};
use runfoil_core::text::sanitize_terminal;
use serde::Serialize;

use crate::error::CliError;

/// Prefix of every standard-error line.
pub const PREFIX: &str = "runfoil: ";

/// Overwrite policy from a `--force` flag.
pub fn overwrite(force: bool) -> Overwrite {
    if force {
        Overwrite::Replace
    } else {
        Overwrite::Refuse
    }
}

/// A path rendered for a terminal.
pub fn show_path(p: &Path) -> String {
    sanitize_terminal(&p.display().to_string())
}

/// Writes one `runfoil: `-prefixed, sanitized line to standard error. Failures to write to
/// standard error are ignored (there is nowhere else to report them).
pub fn stderr_line(msg: &str) {
    let mut err = io::stderr().lock();
    let _ = writeln!(err, "{PREFIX}{}", sanitize_terminal(msg));
}

/// Informational message on standard error.
pub fn info(msg: &str) {
    stderr_line(msg);
}

/// Warning on standard error.
pub fn warn(msg: &str) {
    stderr_line(&format!("warning: {msg}"));
}

/// Prints an error and its detail lines on standard error.
pub fn print_error(e: &CliError) {
    stderr_line(&e.to_string());
    for d in &e.details {
        stderr_line(&format!("  {d}"));
    }
}

/// Writes `bytes` to standard output. A closed pipe (the reader went away) is not an
/// error; any other failure is `stdout_failed` (exit code 2).
pub fn write_stdout(bytes: &[u8]) -> Result<(), CliError> {
    let mut out = io::stdout().lock();
    match out.write_all(bytes).and_then(|()| out.flush()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(CliError::operational(
            "stdout_failed",
            format!("cannot write to standard output: {e}"),
        )),
    }
}

/// Where a command's output goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    /// `-o` file, or `None` for standard output.
    pub path: Option<PathBuf>,
    /// `--force` given.
    pub force: bool,
}

impl Destination {
    /// Destination from the `-o` and `--force` arguments.
    pub fn new(path: Option<&Path>, force: bool) -> Self {
        Self {
            path: path.map(Path::to_path_buf),
            force,
        }
    }

    /// Checks an `-o` destination before any work is done ([`precheck_output`]), so that no
    /// work is done for an output that would be refused anyway. `inputs` are the files the
    /// command reads (evidence, manifests, baselines), which the output may not replace.
    /// The final write checks again atomically.
    pub fn precheck(&self, inputs: &[&Path]) -> Result<(), CliError> {
        match &self.path {
            Some(p) => precheck_output(p, self.force, inputs),
            None => Ok(()),
        }
    }

    /// Writes `bytes` to the destination.
    pub fn emit(&self, bytes: &[u8]) -> Result<(), CliError> {
        match &self.path {
            None => write_stdout(bytes),
            Some(p) => {
                write_file(p, bytes, overwrite(self.force))
                    .map_err(|e| CliError::from_write(&e))?;
                info(&format!("wrote {}", show_path(p)));
                Ok(())
            }
        }
    }
}

/// Refuses an existing path (including a symlink or dangling symlink) with class
/// `output_exists`.
///
/// Only "not found" means absent. Any other lookup error (permission denied on a directory
/// of the path, a name that is too long, a path component that is not a directory) is
/// reported as `invalid_output` with the OS error, because the write would fail later.
pub fn ensure_absent(path: &Path) -> Result<(), CliError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(CliError::operational(
            "output_exists",
            format!(
                "refusing to overwrite existing path {} (use --force to replace it)",
                show_path(path)
            ),
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(lookup_error(path, &e)),
    }
}

fn lookup_error(path: &Path, e: &io::Error) -> CliError {
    CliError::operational(
        "invalid_output",
        format!("cannot check output path {}: {e}", show_path(path)),
    )
}

/// The directory an output path is written into (`.` for a bare file name).
fn output_dir(path: &Path) -> PathBuf {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

static PROBE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Checks, before any work is done, that a file can be created in the directory of `path`:
/// the directory exists, is a directory (symbolic links to directories are followed), and
/// a probe file can be created in it exclusively with mode `0600`. The probe
/// (`.runfoil-probe-<pid>-<n>-<nanos>`) is removed right away.
///
/// # Errors
///
/// `invalid_output` (exit 2) naming the directory and the OS error.
pub fn ensure_writable_dir(path: &Path) -> Result<(), CliError> {
    let dir = output_dir(path);
    let refuse = |what: String| {
        CliError::operational(
            "invalid_output",
            format!(
                "cannot write {}: its directory {} {what}",
                show_path(path),
                show_path(&dir)
            ),
        )
    };
    match fs::metadata(&dir) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => return Err(refuse("is not a directory".to_string())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(refuse("does not exist".to_string()));
        }
        Err(e) => return Err(refuse(format!("cannot be checked ({e})"))),
    }
    let n = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let probe = dir.join(format!(
        ".runfoil-probe-{}-{n}-{nanos:x}",
        std::process::id()
    ));
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&probe)
    {
        Ok(file) => {
            drop(file);
            let _ = fs::remove_file(&probe);
            Ok(())
        }
        Err(e) => Err(refuse(format!("does not accept new files ({e})"))),
    }
}

/// Longest file name, in bytes, that the bundle destination check accepts: `NAME_MAX` of
/// the common Linux and macOS file systems.
pub const MAX_FILE_NAME_BYTES: usize = 255;

/// Refuses a path whose final component is longer than [`MAX_FILE_NAME_BYTES`] bytes, the
/// longest name the file system can create. The hidden temporary name the writer uses next
/// to it always fits: `runfoil_core::io::write_file` shortens it to a 32-byte prefix of the
/// final name when the full form would not fit.
///
/// # Errors
///
/// `invalid_output` (exit 2) naming the path and its length.
pub fn ensure_name_fits(path: &Path) -> Result<(), CliError> {
    let len = path.file_name().map_or(0, |n| n.as_encoded_bytes().len());
    if len > MAX_FILE_NAME_BYTES {
        return Err(CliError::operational(
            "invalid_output",
            format!(
                "cannot write {}: its file name is {len} bytes, longer than the \
                 {MAX_FILE_NAME_BYTES}-byte file name limit",
                show_path(path)
            ),
        ));
    }
    Ok(())
}

/// Refuses an output path that does not end in a usable file name, as the writer
/// (`runfoil_core::io::write_file`, `runfoil_evidence::write_bundle`) requires it: the last
/// component as written must be a file name, not empty (a trailing `/`), `.` or `..`, and
/// it must be valid UTF-8. (`Path::file_name` would read `x/` and `x/.` as `x`, while
/// creating `x/` fails only after the work is done.)
///
/// # Errors
///
/// `invalid_output` (exit 2) naming the path.
pub fn ensure_file_name(path: &Path) -> Result<(), CliError> {
    let bytes = path.as_os_str().as_bytes();
    let last = bytes.rsplit(|&b| b == b'/').next().unwrap_or_default();
    if last.is_empty() || last == b"." || last == b".." {
        return Err(CliError::operational(
            "invalid_output",
            format!(
                "cannot write {}: the path does not end in a file name",
                show_path(path)
            ),
        ));
    }
    if path.file_name().and_then(|n| n.to_str()).is_none() {
        return Err(CliError::operational(
            "invalid_output",
            format!(
                "cannot write {}: its file name is not valid UTF-8",
                show_path(path)
            ),
        ));
    }
    Ok(())
}

/// Device and inode of what a lookup of `path` names, following a final symbolic link
/// (`follow`) or not. `None` when the lookup fails.
fn file_id(path: &Path, follow: bool) -> Option<(u64, u64)> {
    let meta = if follow {
        fs::metadata(path)
    } else {
        fs::symlink_metadata(path)
    };
    meta.ok().map(|m| (m.dev(), m.ino()))
}

/// Refuses an output path whose existing directory entry is one of the command's `inputs`
/// (the same file: the input itself, a hard link to it, or the file an input symbolic link
/// points to), because replacing it would destroy what the command reads, for example the
/// evidence or the manifest a `report -o … --force` is derived from. A symbolic link at the
/// output path is replaced, never followed, so it never counts as the file it points to.
///
/// # Errors
///
/// `invalid_output` (exit 2) naming the output and the input.
pub fn ensure_not_an_input(output: &Path, inputs: &[&Path]) -> Result<(), CliError> {
    let Some(out_id) = file_id(output, false) else {
        return Ok(());
    };
    for input in inputs {
        if file_id(input, false) == Some(out_id) || file_id(input, true) == Some(out_id) {
            return Err(CliError::operational(
                "invalid_output",
                format!(
                    "output path {} is the input {}; refusing to replace a file the command \
                     reads (also with --force)",
                    show_path(output),
                    show_path(input)
                ),
            ));
        }
    }
    Ok(())
}

/// Checks one output path before any input is read or any program is run, also with
/// `--force`:
///
/// * the path ends in a UTF-8 file name ([`ensure_file_name`]) of at most
///   [`MAX_FILE_NAME_BYTES`] bytes ([`ensure_name_fits`]);
/// * its directory exists, is a directory and accepts new files ([`ensure_writable_dir`]);
/// * the path is not a directory, and looking it up does not fail other than with "not
///   found";
/// * without `--force`, the path does not exist (`output_exists`);
/// * with `--force`, it is not one of the command's `inputs` ([`ensure_not_an_input`]).
///
/// # Errors
///
/// `invalid_output` or `output_exists` (exit 2).
pub fn precheck_output(path: &Path, force: bool, inputs: &[&Path]) -> Result<(), CliError> {
    ensure_file_name(path)?;
    ensure_name_fits(path)?;
    ensure_writable_dir(path)?;
    check_entry(path, force)?;
    ensure_not_an_input(path, inputs)
}

/// The lookup part of the destination checks: a directory is refused, an existing entry is
/// refused without `--force`, and a lookup error other than "not found" is reported.
fn check_entry(path: &Path, force: bool) -> Result<(), CliError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => Err(CliError::operational(
            "invalid_output",
            format!("output path {} is a directory", show_path(path)),
        )),
        Ok(_) if !force => ensure_absent(path),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(lookup_error(path, &e)),
    }
}

/// Checks the destination of an evidence bundle (the evidence path and its manifest path)
/// before any input is read or any program is run, as [`precheck_output`] checks one file:
///
/// * the evidence path ends in a UTF-8 file name ([`ensure_file_name`]; the manifest name
///   is derived from it), and neither file name is longer than [`MAX_FILE_NAME_BYTES`]
///   bytes ([`ensure_name_fits`]; the manifest name adds `.manifest.json`, 14 bytes);
/// * the directory exists, is a directory and accepts new files ([`ensure_writable_dir`]);
/// * neither path is a directory, and looking them up does not fail other than with "not
///   found" (also with `--force`);
/// * without `--force`, neither path exists (`output_exists`);
/// * with `--force`, neither path is one of `inputs` ([`ensure_not_an_input`]).
///
/// # Errors
///
/// `invalid_output` or `output_exists` (exit 2).
pub fn precheck_bundle(
    evidence: &Path,
    manifest: &Path,
    force: bool,
    inputs: &[&Path],
) -> Result<(), CliError> {
    ensure_file_name(evidence)?;
    ensure_name_fits(evidence)?;
    ensure_name_fits(manifest)?;
    ensure_writable_dir(evidence)?;
    for p in [evidence, manifest] {
        check_entry(p, force)?;
    }
    for p in [evidence, manifest] {
        ensure_not_an_input(p, inputs)?;
    }
    Ok(())
}

/// Escapes dangerous characters in serialized JSON as `\uXXXX`
/// ([`runfoil_core::json::harden`]). Structural newlines of pretty-printed JSON are kept.
pub fn harden_json(s: &str) -> String {
    runfoil_core::json::harden(s)
}

/// Hardens JSON bytes produced by a library serializer (always UTF-8).
pub fn harden_json_bytes(bytes: &[u8]) -> Vec<u8> {
    harden_json(&String::from_utf8_lossy(bytes)).into_bytes()
}

/// Pretty (two-space), hardened JSON of `v` with one trailing newline
/// ([`runfoil_core::json::to_pretty_bytes`]).
pub fn json_bytes<T: Serialize + ?Sized>(v: &T) -> Result<Vec<u8>, CliError> {
    runfoil_core::json::to_pretty_bytes(v).map_err(|e| {
        CliError::operational("serialize_failed", format!("cannot serialize output: {e}"))
    })
}

/// The snake_case serialization of a unit enum value (`child_exited`, `partial`, ...).
pub fn word<T: Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(serde_json::Value::String(s)) => s,
        _ => "unknown".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use runfoil_core::text::is_dangerous;

    #[test]
    fn hardening_escapes_and_round_trips() {
        let raw = "a\u{1b}[2J\u{9b}31m\u{202e}b\u{7f}\u{feff}\u{2028}\r\n\tz";
        let json = serde_json::to_string_pretty(&vec![raw]).unwrap();
        let hard = harden_json(&json);
        assert!(!hard.chars().any(|c| c != '\n' && is_dangerous(c)));
        let back: Vec<String> = serde_json::from_str(&hard).unwrap();
        assert_eq!(back, vec![raw.to_string()]);
    }

    #[test]
    fn json_bytes_has_one_trailing_newline() {
        let b = json_bytes(&serde_json::json!({"a": 1})).unwrap();
        assert!(b.ends_with(b"}\n"));
        assert!(!b.ends_with(b"\n\n"));
    }

    #[test]
    fn overwrite_policy() {
        assert_eq!(overwrite(false), Overwrite::Refuse);
        assert_eq!(overwrite(true), Overwrite::Replace);
    }

    #[test]
    fn precheck_refuses_existing_unless_forced() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x");
        assert!(Destination::new(Some(&p), false).precheck(&[]).is_ok());
        fs::write(&p, b"1").unwrap();
        let e = Destination::new(Some(&p), false).precheck(&[]).unwrap_err();
        assert_eq!(e.class, "output_exists");
        assert!(Destination::new(Some(&p), true).precheck(&[]).is_ok());
        assert!(Destination::new(None, false).precheck(&[]).is_ok());
    }

    /// FS-5: only "not found" means absent; other lookup errors are reported.
    #[test]
    fn lookup_errors_other_than_not_found_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        // A path component that is a regular file.
        let file = dir.path().join("file");
        fs::write(&file, b"x").unwrap();
        let e = ensure_absent(&file.join("ev.json")).unwrap_err();
        assert_eq!((e.class, e.code), ("invalid_output", 2));
        // A name longer than any file system accepts.
        let long = dir.path().join("a".repeat(300));
        let e = ensure_absent(&long).unwrap_err();
        assert_eq!(e.class, "invalid_output");
        assert!(
            e.message.contains("cannot check output path"),
            "{}",
            e.message
        );
        // A missing directory is "not found": absent (the directory check reports it).
        assert!(ensure_absent(&dir.path().join("missing/ev.json")).is_ok());
    }

    /// fs-M1: the destination directory is checked before any work, also with --force.
    #[test]
    fn bundle_precheck_checks_the_directory_and_directories() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let m = |p: &Path| PathBuf::from(format!("{}.manifest.json", p.display()));
        for force in [false, true] {
            let ev = d.join("missing/ev.json");
            let e = precheck_bundle(&ev, &m(&ev), force, &[]).unwrap_err();
            assert_eq!(e.class, "invalid_output");
            assert!(e.message.contains("does not exist"), "{}", e.message);
            fs::write(d.join("plain"), b"x").unwrap();
            let ev = d.join("plain/ev.json");
            let e = precheck_bundle(&ev, &m(&ev), force, &[]).unwrap_err();
            assert_eq!(e.class, "invalid_output", "{}", e.message);
            fs::create_dir_all(d.join("outdir")).unwrap();
            let ev = d.join("outdir");
            let e = precheck_bundle(&ev, &m(&ev), force, &[]).unwrap_err();
            assert!(e.message.contains("is a directory"), "{}", e.message);
            let ev = d.join("ev.json");
            fs::create_dir_all(m(&ev)).unwrap();
            let e = precheck_bundle(&ev, &m(&ev), force, &[]).unwrap_err();
            assert!(e.message.contains("is a directory"), "{}", e.message);
            fs::remove_dir(m(&ev)).unwrap();
            assert!(precheck_bundle(&ev, &m(&ev), force, &[]).is_ok());
        }
        let ev = d.join("ev.json");
        fs::write(&ev, b"keep").unwrap();
        assert_eq!(
            precheck_bundle(&ev, &m(&ev), false, &[]).unwrap_err().class,
            "output_exists"
        );
        assert!(precheck_bundle(&ev, &m(&ev), true, &[]).is_ok());
        // The probe leaves nothing behind.
        let mut names: Vec<_> = fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, ["ev.json", "outdir", "plain"]);
        assert_eq!(output_dir(Path::new("ev-rel.json")), PathBuf::from("."));
        assert_eq!(output_dir(Path::new("a/ev.json")), PathBuf::from("a"));
    }

    /// FS-5: the evidence name and its manifest name must fit in a 255-byte file name, also
    /// with --force; a name the check accepts can be written (the temporary name is
    /// shortened by the writer).
    #[test]
    fn bundle_names_must_fit_the_file_name_limit() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let m = |p: &Path| PathBuf::from(format!("{}.manifest.json", p.display()));
        let longest = MAX_FILE_NAME_BYTES - ".manifest.json".len();
        for force in [false, true] {
            // The manifest name is one byte too long.
            let ev = d.join(format!("{}.json", "a".repeat(longest + 1 - 5)));
            let e = precheck_bundle(&ev, &m(&ev), force, &[]).unwrap_err();
            assert_eq!((e.class, e.code), ("invalid_output", 2));
            assert!(e.message.contains("256 bytes"), "{}", e.message);
            assert!(e.message.contains(".manifest.json"), "{}", e.message);
            // The evidence name itself is too long.
            let ev = d.join("b".repeat(MAX_FILE_NAME_BYTES + 1));
            let e = precheck_bundle(&ev, &m(&ev), force, &[]).unwrap_err();
            assert!(e.message.contains("256 bytes"), "{}", e.message);
            // Multi-byte characters count in bytes.
            let ev = d.join("\u{e9}".repeat(121));
            assert_eq!(ev.file_name().unwrap().len(), 242);
            assert!(precheck_bundle(&ev, &m(&ev), force, &[]).is_err());
        }
        // The longest accepted evidence name passes the check, and both files of the bundle
        // can then be written under their final names.
        let ev = d.join(format!("{}.json", "c".repeat(longest - 5)));
        assert_eq!(m(&ev).file_name().unwrap().len(), MAX_FILE_NAME_BYTES);
        precheck_bundle(&ev, &m(&ev), false, &[]).unwrap();
        write_file(&ev, b"{}", Overwrite::Refuse).unwrap();
        write_file(&m(&ev), b"{}", Overwrite::Refuse).unwrap();
        write_file(&m(&ev), b"{}", Overwrite::Replace).unwrap();
        assert_eq!(fs::read_dir(d).unwrap().count(), 2, "temporary files left");
        assert!(ensure_name_fits(Path::new("/")).is_ok());
    }

    /// FS-5 (d): a lookup that fails because a directory of the path cannot be searched is
    /// an error, not "absent".
    #[test]
    fn unsearchable_directory_is_not_absent() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let locked = dir.path().join("locked");
        fs::create_dir(&locked).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let ev = locked.join("ev.json");
        let searchable = fs::symlink_metadata(&ev)
            .map(|_| true)
            .unwrap_or_else(|e| e.kind() == io::ErrorKind::NotFound);
        if !searchable {
            let e = ensure_absent(&ev).unwrap_err();
            assert_eq!((e.class, e.code), ("invalid_output", 2));
            assert!(
                e.message.contains("cannot check output path"),
                "{}",
                e.message
            );
            let man = locked.join("ev.json.manifest.json");
            for force in [false, true] {
                let e = precheck_bundle(&ev, &man, force, &[]).unwrap_err();
                assert_eq!(e.class, "invalid_output", "{}", e.message);
            }
        }
        // Otherwise the test runs with privileges that ignore directory permissions.
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn read_only_directory_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let ro = dir.path().join("ro");
        fs::create_dir(&ro).unwrap();
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o500)).unwrap();
        let ev = ro.join("ev.json");
        let probe = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(ro.join("can-i"));
        if probe.is_ok() {
            // Running with privileges that ignore directory permissions: nothing to test.
            fs::set_permissions(&ro, fs::Permissions::from_mode(0o700)).unwrap();
            return;
        }
        let e = precheck_bundle(&ev, &ro.join("ev.json.manifest.json"), true, &[]).unwrap_err();
        assert_eq!(e.class, "invalid_output");
        assert!(
            e.message.contains("does not accept new files"),
            "{}",
            e.message
        );
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o700)).unwrap();
    }

    /// hunt-fs F1, retest:fs N0, hunt-cli F0: a destination the writer would refuse after
    /// the work (a trailing `/`, `/.` or `/..`, a non-UTF-8 name) is refused up front, also
    /// with `--force`, and nothing next to it is touched.
    #[test]
    fn destinations_must_end_in_a_utf8_file_name() {
        use std::ffi::OsStr;
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        fs::create_dir(d.join("sub")).unwrap();
        fs::write(d.join("x.manifest.json"), b"keep").unwrap();
        let m = |p: &Path| PathBuf::from(format!("{}.manifest.json", p.display()));
        let names: Vec<PathBuf> = vec![
            d.join("newdir/"),
            d.join("x/"),
            d.join("x/."),
            d.join("ev.json/."),
            d.join("ev.json/.."),
            d.join("sub/new/"),
            d.join("sub/."),
            PathBuf::from("/"),
            PathBuf::from("."),
            PathBuf::from(".."),
            d.join(OsStr::from_bytes(b"ev\xff.json")),
        ];
        for force in [false, true] {
            for p in &names {
                let e = precheck_bundle(p, &m(p), force, &[]).unwrap_err();
                assert_eq!((e.class, e.code), ("invalid_output", 2), "{p:?}");
                let e = precheck_output(p, force, &[]).unwrap_err();
                assert_eq!((e.class, e.code), ("invalid_output", 2), "{p:?}");
            }
            let e = precheck_output(&d.join("newdir/"), force, &[]).unwrap_err();
            assert!(
                e.message.contains("does not end in a file name"),
                "{}",
                e.message
            );
            let e = precheck_output(&d.join(OsStr::from_bytes(b"e\xff")), force, &[]).unwrap_err();
            assert!(e.message.contains("not valid UTF-8"), "{}", e.message);
        }
        assert_eq!(fs::read(d.join("x.manifest.json")).unwrap(), b"keep");
        // Ordinary names, including ones with `.` components before the name, pass.
        for p in [
            d.join("ev.json"),
            d.join("sub/../ev2.json"),
            d.join("./sub//ev3.json"),
        ] {
            precheck_bundle(&p, &m(&p), true, &[]).unwrap();
            precheck_output(&p, true, &[]).unwrap();
        }
    }

    /// hunt-cli F2: every `-o` destination gets the directory checks before any work.
    #[test]
    fn single_file_outputs_check_their_directory_and_type() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        for force in [false, true] {
            let e = Destination::new(Some(&d.join("nodir/r.md")), force)
                .precheck(&[])
                .unwrap_err();
            assert_eq!(e.class, "invalid_output");
            assert!(e.message.contains("does not exist"), "{}", e.message);
            fs::create_dir_all(d.join("adir")).unwrap();
            let e = Destination::new(Some(&d.join("adir")), force)
                .precheck(&[])
                .unwrap_err();
            assert!(e.message.contains("is a directory"), "{}", e.message);
        }
    }

    /// hunt-fs F3: `--force` never lets an output replace a file the command reads.
    #[test]
    fn an_output_may_not_replace_an_input() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let ev = d.join("ok.json");
        let man = d.join("ok.json.manifest.json");
        fs::write(&ev, b"{}").unwrap();
        fs::write(&man, b"{}").unwrap();
        let inputs = [ev.as_path(), man.as_path()];
        for out in [
            ev.clone(),
            man.clone(),
            d.join("./ok.json"),
            d.join("sub/../ok.json"),
        ] {
            fs::create_dir_all(d.join("sub")).unwrap();
            // Without --force the existing output is refused as existing, as before.
            let e = precheck_output(&out, false, &inputs).unwrap_err();
            assert_eq!(e.class, "output_exists", "{out:?}");
            let e = precheck_output(&out, true, &inputs).unwrap_err();
            assert_eq!((e.class, e.code), ("invalid_output", 2), "{out:?}");
            assert!(e.message.contains("is the input"), "{}", e.message);
            // Single spaces only (the message once held a run of 22 from a joined line).
            assert!(
                e.message.ends_with(
                    "; refusing to replace a file the command reads (also with --force)"
                ),
                "{}",
                e.message
            );
            assert!(!e.message.contains("  "), "{:?}", e.message);
        }
        // A hard link to an input is the same file.
        fs::hard_link(&ev, d.join("hard.json")).unwrap();
        assert!(precheck_output(&d.join("hard.json"), true, &inputs).is_err());
        // An input given through a symbolic link: its target is protected.
        let link = d.join("link.json");
        std::os::unix::fs::symlink(&ev, &link).unwrap();
        assert!(precheck_output(&ev, true, &[link.as_path()]).is_err());
        // A symbolic link at the output is replaced, not followed: allowed.
        assert!(precheck_output(&link, true, &inputs).is_ok());
        // Another file is fine, and so is an output that does not exist yet.
        fs::write(d.join("other.md"), b"x").unwrap();
        assert!(precheck_output(&d.join("other.md"), true, &inputs).is_ok());
        assert!(precheck_output(&d.join("new.md"), true, &inputs).is_ok());
        // Bundles: neither the evidence nor its manifest may be an input.
        let trace = d.join("in.strace");
        fs::write(&trace, b"").unwrap();
        let e = precheck_bundle(
            &trace,
            &d.join("in.strace.manifest.json"),
            true,
            &[trace.as_path()],
        )
        .unwrap_err();
        assert_eq!(e.class, "invalid_output");
        let e = precheck_bundle(&d.join("in"), &trace, true, &[trace.as_path()]).unwrap_err();
        assert_eq!(e.class, "invalid_output");
        assert_eq!(fs::read(&ev).unwrap(), b"{}");
    }

    #[cfg(unix)]
    #[test]
    fn dangling_symlink_counts_as_existing() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("l");
        std::os::unix::fs::symlink(dir.path().join("nowhere"), &link).unwrap();
        assert!(ensure_absent(&link).is_err());
    }

    proptest! {
        #[test]
        fn hardened_json_decodes_to_the_same_string(s in any::<String>()) {
            let json = serde_json::to_string(&s).unwrap();
            let hard = harden_json(&json);
            prop_assert!(!hard.chars().any(is_dangerous));
            let back: String = serde_json::from_str(&hard).unwrap();
            prop_assert_eq!(back, s);
        }
    }
}
