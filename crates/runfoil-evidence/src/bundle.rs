//! Bundle writer and its commit protocol.
//!
//! 0. Stage the evidence: serialize the document straight into a private temporary file
//!    next to the evidence path ([`runfoil_core::io::stage_file`]) through the streaming
//!    hardened JSON writer ([`runfoil_core::json::to_pretty_writer`]), hashing and counting
//!    the bytes as they are written. The document text is never held in memory. Evidence
//!    larger than [`DEFAULT_MAX_EVIDENCE_BYTES`] (the analysis read limit) is refused while
//!    it is being written ([`BundleError::TooLarge`]): the temporary file never holds more
//!    than the limit and is removed. Nothing under a final name has changed at this point.
//!    The manifest is built from the digest and length computed while writing.
//! 1. `Replace` only: remove an existing manifest (uncommit). `Refuse`: abort before writing
//!    anything if the evidence path *or* the manifest path exists (including a symlink or
//!    dangling symlink); this check runs before step 0.
//! 2. Publish the staged evidence file (`rename` for `Replace`, hard link for `Refuse`, see
//!    [`runfoil_core::io`]).
//! 3. Write the manifest via `runfoil_core::io::write_file` with exclusive creation. The
//!    manifest is the commit point: until it exists, `verify` reports `missing_manifest`.
//! 4. Check the commit: re-read the manifest and the evidence file through the bounded,
//!    regular-file-only reader. If the manifest is no longer this writer's (another file,
//!    identified by device and inode, is at its path, or none is), or the evidence on disk
//!    no longer has this writer's digest and length (another writer replaced it between
//!    steps 2 and 3), withdraw the manifest if it is still the file this writer created and
//!    report [`BundleError::ConcurrentWriter`]. If this writer's own file cannot be read
//!    back (a permission or I/O error), no other writer was observed: withdraw the manifest
//!    the same way and report [`BundleError::CommitUnchecked`].
//!
//!    Device and inode identify a file only among files that exist at the same time: a
//!    file another writer creates after deleting this writer's manifest can reuse its
//!    inode number (see [`FileIdentity`]). The byte comparison still detects such a
//!    replacement unless its bytes are identical.
//!
//! Because the evidence is fully written and synced before step 1, a failure while
//! serializing or writing it (including [`BundleError::TooLarge`]) leaves an existing
//! bundle committed and untouched, and the window between uncommit and publication is a
//! single `rename`.
//!
//! Exclusive creation of the manifest means that two writers racing on the same bundle
//! cannot both commit, and step 4 means that a writer reports success only when, after its
//! manifest was in place, the evidence on disk was exactly the bytes it committed. A mixed
//! pair left by racing `Replace` writers fails verification (digest mismatch) instead of
//! passing. There is no lock, so step 4 cannot cover what other `Replace` writers do after
//! it; see [`write_bundle`]. Steps 2 and 3 also work on file systems without hard links:
//! `runfoil_core::io` then creates the file with `O_CREAT | O_EXCL` and copies the bytes in
//! place; a manifest interrupted half-way does not parse, so the bundle stays uncommitted.

use std::fmt;
use std::fs;
use std::io::{self, BufWriter};
use std::path::{Path, PathBuf};

use runfoil_core::digest::{DigestWriter, Sha256Stream};
use runfoil_core::io::{
    FileIdentity, Overwrite, ReadError, StagedFile, WriteError, open_regular, remove_if_exists,
    stage_file,
};
use runfoil_core::model::EvidenceDocument;
use runfoil_core::text;

use crate::manifest::{
    Manifest, is_base_name, len_u64, manifest_for_digest, manifest_path_for, serialize_manifest,
};
use crate::verify::DEFAULT_MAX_EVIDENCE_BYTES;

/// Buffer between the streaming JSON encoder (many small writes) and the digesting,
/// size-limited file writer.
const STREAM_BUFFER_BYTES: usize = 1 << 20;

/// What [`write_bundle`] committed.
#[derive(Debug, Clone, PartialEq)]
pub struct BundleInfo {
    /// Evidence file path (as given).
    pub evidence_path: PathBuf,
    /// Manifest file path ([`manifest_path_for`] of the evidence path).
    pub manifest_path: PathBuf,
    /// SHA-256 of the evidence bytes written.
    pub sha256: String,
    /// Length of the evidence bytes written.
    pub bytes: u64,
    /// The manifest written.
    pub manifest: Manifest,
}

/// Bundle write failure.
#[derive(Debug)]
pub enum BundleError {
    /// The evidence path has no usable UTF-8 base name.
    InvalidPath(PathBuf),
    /// `Refuse`: the evidence or manifest path already exists. Nothing was written.
    AlreadyExists(PathBuf),
    /// The old manifest could not be removed (`Replace`). The new evidence was not
    /// published; the old bundle is unchanged.
    Uncommit(PathBuf, io::Error),
    /// Another writer changed the bundle while this one was writing it, so this writer did
    /// not commit. The path is the manifest when it was created, replaced or removed by
    /// someone else, or the evidence file when it was replaced by someone else (this
    /// writer's manifest is then withdrawn if it is still the file this writer created).
    ConcurrentWriter(PathBuf),
    /// The bundle was written, but this writer could not read its own files back to check
    /// the commit (step 4 of the commit protocol), for example because of a permission or
    /// I/O error, so it does not report a commit. No other writer was observed: the file at
    /// `path` is still the one this writer published.
    CommitUnchecked {
        /// The file that could not be read back: the manifest or the evidence.
        path: PathBuf,
        /// Why it could not be read.
        error: io::Error,
        /// The manifest this writer created.
        manifest: PathBuf,
        /// True when that manifest was removed again, so the bundle is not committed. False
        /// when removing it failed: the bundle may then still verify.
        withdrawn: bool,
    },
    /// Writing a file failed.
    Write(WriteError),
    /// The document could not be serialized (cannot happen for the evidence model).
    Serialize,
    /// The serialized evidence is larger than [`DEFAULT_MAX_EVIDENCE_BYTES`], the largest
    /// evidence `verify` and the analysis commands read. Detected while streaming the
    /// evidence to its temporary file, which never held more than `max` bytes and was
    /// removed; nothing under a final name was written or removed.
    TooLarge {
        /// A lower bound of the serialized length in bytes (always above `max`): writing
        /// stops at the first write past the limit, so the full length is not computed.
        bytes: u64,
        /// The limit in bytes.
        max: u64,
    },
}

impl BundleError {
    /// Recommended process exit code: always 2 (operational error / refused overwrite).
    pub fn exit_code(&self) -> i32 {
        2
    }

    /// Stable snake_case error class, matching the classes the CLI reports:
    /// `invalid_output`, `output_exists`, `write_failed`, `concurrent_writer`,
    /// `serialize_failed` or `evidence_too_large`.
    pub fn class(&self) -> &'static str {
        match self {
            BundleError::InvalidPath(_) => "invalid_output",
            BundleError::AlreadyExists(_) => "output_exists",
            BundleError::Uncommit(..) => "write_failed",
            BundleError::ConcurrentWriter(_) => "concurrent_writer",
            BundleError::CommitUnchecked { .. } => "write_failed",
            BundleError::Write(WriteError::AlreadyExists(_)) => "output_exists",
            BundleError::Write(WriteError::IsDirectory(_) | WriteError::InvalidPath(_)) => {
                "invalid_output"
            }
            BundleError::Write(WriteError::Io(..)) => "write_failed",
            BundleError::Serialize => "serialize_failed",
            BundleError::TooLarge { .. } => "evidence_too_large",
        }
    }
}

fn show(p: &Path) -> String {
    text::sanitize_terminal(&p.display().to_string())
}

impl fmt::Display for BundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BundleError::InvalidPath(p) => {
                write!(f, "evidence path {} has no usable file name", show(p))
            }
            BundleError::AlreadyExists(p) => write!(
                f,
                "refusing to overwrite existing path {} (use --force to replace the bundle)",
                show(p)
            ),
            BundleError::Uncommit(p, e) => {
                write!(f, "cannot remove the old manifest {}: {e}", show(p))
            }
            BundleError::ConcurrentWriter(p) => write!(
                f,
                "{} was changed by another writer while this bundle was being written; this \
                 bundle was not committed",
                show(p)
            ),
            BundleError::CommitUnchecked {
                path,
                error,
                manifest,
                withdrawn,
            } => {
                write!(
                    f,
                    "cannot read back {} to check the bundle just written: {error}; ",
                    show(path)
                )?;
                if *withdrawn {
                    f.write_str("its manifest was removed, so this bundle was not committed")
                } else {
                    write!(
                        f,
                        "removing its manifest {} failed too, so the bundle may still verify \
                         although this writer could not check it",
                        show(manifest)
                    )
                }
            }
            BundleError::Write(e) => write!(f, "{e}"),
            BundleError::Serialize => f.write_str("evidence document could not be serialized"),
            BundleError::TooLarge { bytes, max } => write!(
                f,
                "the evidence would be more than {max} bytes (at least {bytes} bytes), the \
                 limit that verify and the analysis commands read; nothing was written \
                 (import with lower limits, for example --max-evidence-bytes, --max-events or \
                 --max-input-bytes)"
            ),
        }
    }
}

impl std::error::Error for BundleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            BundleError::Uncommit(_, e) => Some(e),
            BundleError::CommitUnchecked { error, .. } => Some(error),
            BundleError::Write(e) => Some(e),
            _ => None,
        }
    }
}

/// Serializes `doc` and writes it as a committed bundle: `evidence_path` plus
/// [`manifest_path_for`]`(evidence_path)`, following the commit protocol in the module
/// documentation. Files are created with mode 0600, published atomically (see the
/// `runfoil_core::io` module documentation for file systems without hard links), and never
/// written through a symlink.
///
/// The evidence is streamed to a temporary file while it is serialized, so memory use does
/// not grow with the size of the evidence text. Evidence whose serialized form is larger
/// than [`DEFAULT_MAX_EVIDENCE_BYTES`] is refused with [`BundleError::TooLarge`] as soon as
/// the stream passes the limit, because no Runfoil command would read it back; the
/// temporary file is removed and nothing under a final name changes (with
/// [`Overwrite::Replace`], an existing bundle stays committed).
///
/// The document is not validated. A document that fails structural validation, or whose
/// manifest [`crate::parse_manifest`] would reject (a capture ID without capture-ID syntax,
/// unsorted or invalid completeness reason codes, or so many reason codes that the manifest
/// is larger than [`crate::MAX_MANIFEST_BYTES`]), is committed as given, and `verify` then
/// fails it. [`crate::try_build_manifest`] tells a caller in advance whether the manifest
/// would be accepted. Documents produced by the strace importer meet the manifest rules.
///
/// # Concurrent writers
///
/// There is no lock serializing writers of one bundle. The guarantees are:
///
/// * Of several concurrent [`Overwrite::Refuse`] writers of the same path, at most one
///   succeeds; the others write nothing under the final names.
/// * `Ok` means that, when this writer checked its commit (step 4), its manifest was in
///   place and the evidence file on disk had exactly the SHA-256 and length that manifest
///   records. Nothing after that check is covered.
/// * Residual window (`Replace`): another writer using [`Overwrite::Replace`] on the same
///   path can still change the bundle after this writer's check. If it removes the manifest
///   (step 1) after the check, this writer's bundle is uncommitted and becomes the other
///   writer's, or stays uncommitted (`missing_manifest`) if the other writer fails too. If
///   it removed the manifest before this writer committed and publishes its evidence
///   (step 2) after this writer's check, this writer's manifest is left next to the other
///   writer's evidence: the other writer fails with [`BundleError::ConcurrentWriter`]
///   (its exclusive manifest create finds this writer's manifest), this writer's `Ok` is
///   stale, and `verify` reports `hash_mismatch` (plus `length_mismatch` when the lengths
///   differ). Such a mixed pair never passes verification.
/// * Racing `Replace` writers can all fail with [`BundleError::ConcurrentWriter`], leaving
///   the bundle uncommitted (`missing_manifest`).
/// * [`BundleError::ConcurrentWriter`] is reported only for a change this writer observed:
///   another file (or none) at the manifest path, or evidence with other content. When this
///   writer's own manifest or evidence cannot be read back for the check (a permission or
///   I/O error), it reports [`BundleError::CommitUnchecked`] instead and withdraws its
///   manifest, so the bundle is not committed.
///
/// Closing the window would need a lock held from step 1 to the end of step 4, such as an
/// advisory `flock(2)` on a sibling lock file. That needs either `std::fs::File::lock`
/// (Rust 1.89, above this workspace's minimum supported Rust version, 1.88) or `unsafe`
/// code, which this crate forbids, so it is not implemented. Give each bundle path a single
/// writer.
pub fn write_bundle(
    evidence_path: &Path,
    doc: &EvidenceDocument,
    overwrite: Overwrite,
) -> Result<BundleInfo, BundleError> {
    write_bundle_limited(evidence_path, doc, overwrite, DEFAULT_MAX_EVIDENCE_BYTES)
}

/// [`write_bundle`] with an explicit evidence size limit (tests use a small one).
pub(crate) fn write_bundle_limited(
    evidence_path: &Path,
    doc: &EvidenceDocument,
    overwrite: Overwrite,
    max_evidence_bytes: u64,
) -> Result<BundleInfo, BundleError> {
    if overwrite == Overwrite::Refuse {
        // Cheap checks first, so that nothing is serialized for a refused write.
        evidence_name(evidence_path)?;
        refuse_if_exists(evidence_path)?;
        refuse_if_exists(&manifest_path_for(evidence_path))?;
    }
    let mut plan = Plan::new(evidence_path, doc, overwrite, max_evidence_bytes)?;
    if overwrite == Overwrite::Replace {
        plan.uncommit()?;
    }
    plan.write_evidence()?;
    plan.commit()?;
    Ok(plan.into_info())
}

/// The evidence file's base name, which the manifest records. The path must end in that
/// name literally: `Path::file_name` also reads `x/` and `x/.` as `x`, and such a path is
/// refused here, before staging and before an existing manifest is removed.
fn evidence_name(evidence_path: &Path) -> Result<&str, BundleError> {
    let invalid = || BundleError::InvalidPath(evidence_path.to_path_buf());
    let name = evidence_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| is_base_name(n))
        .ok_or_else(invalid)?;
    let raw = evidence_path.as_os_str().as_encoded_bytes();
    let last = raw.rsplit(|&b| b == b'/').next().unwrap_or_default();
    if last != name.as_bytes() {
        return Err(invalid());
    }
    Ok(name)
}

/// How staging the evidence failed, recorded by the streaming closure.
enum StageFailure {
    None,
    TooLarge(u64),
    Serialize,
}

/// Step 0: streams the hardened pretty JSON of `doc` into a temporary file next to
/// `evidence_path`, hashing and counting the bytes and refusing to write more than `max`.
/// Returns the staged (unpublished) file, its SHA-256 and its length.
fn stage_evidence(
    evidence_path: &Path,
    doc: &EvidenceDocument,
    overwrite: Overwrite,
    max: u64,
) -> Result<(StagedFile, String, u64), BundleError> {
    let mut failure = StageFailure::None;
    let staged = stage_file(evidence_path, overwrite, |file| {
        let mut digest = DigestWriter::with_limit(file, max);
        let streamed = runfoil_core::json::to_pretty_writer(
            BufWriter::with_capacity(STREAM_BUFFER_BYTES, &mut digest),
            doc,
        )
        .map_err(|e| {
            if !e.is_io() {
                failure = StageFailure::Serialize;
            }
            io::Error::from(e)
        })
        .and_then(|buffered| {
            buffered
                .into_inner()
                .map_err(|e| e.into_error())
                .map(|_| ())
        });
        if let Some(total) = digest.refused_total() {
            failure = StageFailure::TooLarge(total);
        }
        streamed?;
        let (_, sha, len) = digest.finish();
        Ok((sha, len))
    });
    match (staged, failure) {
        (Ok((file, (sha, len))), _) => Ok((file, sha, len)),
        (Err(_), StageFailure::TooLarge(bytes)) => Err(BundleError::TooLarge { bytes, max }),
        (Err(_), StageFailure::Serialize) => Err(BundleError::Serialize),
        (Err(WriteError::AlreadyExists(p)), StageFailure::None) => {
            Err(BundleError::AlreadyExists(p))
        }
        (Err(e), StageFailure::None) => Err(BundleError::Write(e)),
    }
}

/// What reading back a file this writer published found (step 4).
#[derive(Debug)]
enum ReadBack {
    /// The file is still this writer's, with this writer's content.
    Ours,
    /// Another writer changed it: another file, or none, is at the path, or the content
    /// differs.
    Changed,
    /// This writer's own file is still at the path but could not be read.
    Unreadable(io::Error),
}

/// A prepared bundle write. Steps are separate so that tests can simulate an interruption
/// between them.
pub(crate) struct Plan {
    evidence_path: PathBuf,
    manifest_path: PathBuf,
    /// The evidence, written to a temporary file and not yet published (step 0); `None`
    /// once published.
    staged: Option<StagedFile>,
    /// Identity of the evidence file this writer published (step 2).
    evidence_id: Option<FileIdentity>,
    sha256: String,
    bytes: u64,
    manifest_bytes: Vec<u8>,
    manifest: Manifest,
}

impl Plan {
    /// Step 0: stages the evidence (streamed, digested and size-checked) and builds the
    /// manifest. Nothing under a final name changes.
    pub(crate) fn new(
        evidence_path: &Path,
        doc: &EvidenceDocument,
        overwrite: Overwrite,
        max_evidence_bytes: u64,
    ) -> Result<Self, BundleError> {
        let name = evidence_name(evidence_path)?;
        let (staged, sha256, bytes) =
            stage_evidence(evidence_path, doc, overwrite, max_evidence_bytes)?;
        let manifest = manifest_for_digest(sha256.clone(), bytes, doc, name);
        let manifest_bytes = serialize_manifest(&manifest);
        if manifest_bytes.is_empty() {
            return Err(BundleError::Serialize);
        }
        Ok(Self {
            evidence_path: evidence_path.to_path_buf(),
            manifest_path: manifest_path_for(evidence_path),
            staged: Some(staged),
            evidence_id: None,
            sha256,
            bytes,
            manifest_bytes,
            manifest,
        })
    }

    /// Step 1 (`Replace`): remove an existing manifest so the old bundle is no longer
    /// committed. Never follows a symlink and never removes a directory.
    pub(crate) fn uncommit(&self) -> Result<(), BundleError> {
        remove_if_exists(&self.manifest_path)
            .map(|_| ())
            .map_err(|e| BundleError::Uncommit(self.manifest_path.clone(), e))
    }

    /// Step 2: publish the staged evidence file. Does nothing when it was already published.
    pub(crate) fn write_evidence(&mut self) -> Result<(), BundleError> {
        let Some(staged) = self.staged.take() else {
            return Ok(());
        };
        let id = staged.publish().map_err(|e| match e {
            WriteError::AlreadyExists(p) => BundleError::AlreadyExists(p),
            other => BundleError::Write(other),
        })?;
        self.evidence_id = Some(id);
        Ok(())
    }

    /// Steps 3 and 4: create the manifest exclusively (the commit point), then check that
    /// the committed pair is this writer's.
    pub(crate) fn commit(&self) -> Result<(), BundleError> {
        let manifest = self.publish_manifest()?;
        self.check_commit(manifest)
    }

    /// Step 3: creates the manifest exclusively and returns the identity of the file
    /// published. A manifest that is already there belongs to another writer.
    pub(crate) fn publish_manifest(&self) -> Result<FileIdentity, BundleError> {
        let bytes = &self.manifest_bytes;
        let (staged, ()) = stage_file(&self.manifest_path, Overwrite::Refuse, |file| {
            io::Write::write_all(file, bytes)
        })
        .map_err(manifest_write_error)?;
        staged.publish().map_err(manifest_write_error)
    }

    /// Step 4: checks that the manifest at its path is still the file `manifest` this
    /// writer published, holding its bytes, and that the evidence on disk has the digest and
    /// length that manifest records. A change by another writer is reported as
    /// [`BundleError::ConcurrentWriter`]; a file of this writer's that cannot be read back as
    /// [`BundleError::CommitUnchecked`]. Either way this writer's manifest is withdrawn if it
    /// is still the file it published.
    pub(crate) fn check_commit(&self, manifest: FileIdentity) -> Result<(), BundleError> {
        match self.read_back_manifest(manifest) {
            ReadBack::Ours => {}
            // Removed or replaced by another writer right after it was published.
            ReadBack::Changed => {
                return Err(BundleError::ConcurrentWriter(self.manifest_path.clone()));
            }
            ReadBack::Unreadable(error) => {
                return Err(self.unchecked(manifest, self.manifest_path.clone(), error));
            }
        }
        match self.read_back_evidence() {
            ReadBack::Ours => Ok(()),
            // Another writer replaced the evidence between steps 2 and 3: this manifest
            // describes bytes that are no longer there. Withdraw it, unless it has meanwhile
            // been replaced by someone else's.
            ReadBack::Changed => {
                self.withdraw(manifest);
                Err(BundleError::ConcurrentWriter(self.evidence_path.clone()))
            }
            ReadBack::Unreadable(error) => {
                Err(self.unchecked(manifest, self.evidence_path.clone(), error))
            }
        }
    }

    /// Removes the manifest if it is still the file `manifest` this writer published.
    /// Returns `Some(true)` when it was removed, `Some(false)` when removing it failed, and
    /// `None` when another file (or none) is at its path.
    fn withdraw(&self, manifest: FileIdentity) -> Option<bool> {
        manifest
            .is_at(&self.manifest_path)
            .then(|| fs::remove_file(&self.manifest_path).is_ok())
    }

    /// The error for a file of this writer's (`path`) that could not be read back: the
    /// manifest is withdrawn first. If it is no longer this writer's, another writer changed
    /// the bundle after all.
    fn unchecked(&self, manifest: FileIdentity, path: PathBuf, error: io::Error) -> BundleError {
        match self.withdraw(manifest) {
            None => BundleError::ConcurrentWriter(self.manifest_path.clone()),
            Some(withdrawn) => BundleError::CommitUnchecked {
                path,
                error,
                manifest: self.manifest_path.clone(),
                withdrawn,
            },
        }
    }

    /// Reads the manifest back through the bounded, regular-file-only reader: it is this
    /// writer's when the opened file is `manifest` (device and inode, checked on the
    /// descriptor), holds exactly this writer's manifest bytes, and is still the file at the
    /// path after reading.
    fn read_back_manifest(&self, manifest: FileIdentity) -> ReadBack {
        let file = match open_regular(&self.manifest_path) {
            Ok(file) => file,
            Err(ReadError::Unreadable(_, e)) if e.kind() != io::ErrorKind::NotFound => {
                return self.own_file_unreadable(manifest, e);
            }
            // Removed, or replaced by something that is not a regular file.
            Err(_) => return ReadBack::Changed,
        };
        match FileIdentity::of_file(&file) {
            Ok(id) if id == manifest => {}
            Ok(_) => return ReadBack::Changed,
            Err(e) => return self.own_file_unreadable(manifest, e),
        }
        let limit = len_u64(self.manifest_bytes.len()).saturating_add(1);
        let mut bytes = Vec::with_capacity(self.manifest_bytes.len());
        if let Err(e) = io::Read::read_to_end(&mut io::Read::take(file, limit), &mut bytes) {
            return self.own_file_unreadable(manifest, e);
        }
        if bytes == self.manifest_bytes && manifest.is_at(&self.manifest_path) {
            ReadBack::Ours
        } else {
            ReadBack::Changed
        }
    }

    /// [`ReadBack::Unreadable`] when the manifest at its path is still this writer's file
    /// `manifest`, else [`ReadBack::Changed`].
    fn own_file_unreadable(&self, manifest: FileIdentity, e: io::Error) -> ReadBack {
        if manifest.is_at(&self.manifest_path) {
            ReadBack::Unreadable(e)
        } else {
            ReadBack::Changed
        }
    }

    /// Reads the evidence back: it is this writer's when the evidence path is a regular file
    /// whose SHA-256 and length equal the bytes this writer committed (whoever wrote them).
    /// Streams the file (bounded by the expected length), so no copy of the evidence is held
    /// in memory. A read failure is [`ReadBack::Unreadable`] only while the file at the path
    /// is still the one this writer published (or, before step 2, when there is no record of
    /// it); otherwise another writer replaced it.
    fn read_back_evidence(&self) -> ReadBack {
        let unreadable = |e: io::Error| match self.evidence_id {
            Some(id) if !id.is_at(&self.evidence_path) => ReadBack::Changed,
            _ => ReadBack::Unreadable(e),
        };
        let file = match open_regular(&self.evidence_path) {
            Ok(file) => file,
            Err(ReadError::Unreadable(_, e)) if e.kind() != io::ErrorKind::NotFound => {
                return unreadable(e);
            }
            // Removed, or replaced by something that is not a regular file.
            Err(_) => return ReadBack::Changed,
        };
        let mut reader = io::Read::take(file, self.bytes.saturating_add(1));
        let mut hasher = Sha256Stream::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match io::Read::read(&mut reader, &mut buf) {
                Ok(0) => break,
                Ok(n) => match buf.get(..n) {
                    Some(chunk) => hasher.update(chunk),
                    None => return ReadBack::Changed,
                },
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return unreadable(e),
            }
        }
        let (sha, len) = hasher.finish();
        if len == self.bytes && sha == self.sha256 {
            ReadBack::Ours
        } else {
            ReadBack::Changed
        }
    }

    fn into_info(self) -> BundleInfo {
        BundleInfo {
            sha256: self.sha256,
            bytes: self.bytes,
            evidence_path: self.evidence_path,
            manifest_path: self.manifest_path,
            manifest: self.manifest,
        }
    }
}

/// The bundle error for a failed manifest write (step 3): an existing manifest belongs to
/// another writer.
fn manifest_write_error(e: WriteError) -> BundleError {
    match e {
        WriteError::AlreadyExists(p) => BundleError::ConcurrentWriter(p),
        other => BundleError::Write(other),
    }
}

fn refuse_if_exists(path: &Path) -> Result<(), BundleError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(BundleError::AlreadyExists(path.to_path_buf())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(BundleError::Write(WriteError::Io(path.to_path_buf(), e))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorClass;
    use crate::verify::verify_paths;
    use runfoil_core::digest;
    use runfoil_core::model::*;

    /// Minimal valid single-process document (the integration tests use a richer builder).
    fn doc(name: &str) -> EvidenceDocument {
        let line = format!("execve(\"/usr/bin/{name}\", [\"{name}\"], 0x0 /* 0 vars */) = 0");
        let len = line.len() as u64;
        let sha = digest::sha256_hex(line.as_bytes());
        let redaction = runfoil_core::redact::Redactor::new(Default::default()).info();
        EvidenceDocument {
            format: "runfoil-evidence".into(),
            format_version: 1,
            capture: CaptureInfo {
                capture_id: runfoil_core::ids::derive_capture_id(
                    &sha,
                    &Default::default(),
                    &redaction,
                )
                .unwrap(),
                source: SourceInfo {
                    kind: SourceKind::StraceImport,
                    name: Some("t.strace".into()),
                    sha256: sha,
                    bytes: len,
                },
                created_at: None,
                producer: Producer {
                    name: "runfoil".into(),
                    version: "0.1.0".into(),
                },
                timestamp_format: TimestampFormat::None,
                redaction,
                completeness: Completeness {
                    capture: CaptureCompleteness::Partial,
                    parse: ParseCompleteness::Complete,
                    reasons: vec!["process_without_exit".into()],
                },
                live: None,
            },
            accounting: Accounting {
                input_bytes: Some(len),
                bytes_read: len,
                input_lines: 1,
                lines_parsed: 1,
                events_total: 1,
                events_complete: 1,
                ..Default::default()
            },
            limits: Default::default(),
            warnings: vec![],
            processes: vec![ProcessRecord {
                id: "p1".into(),
                pid: 0,
                generation: 0,
                tasks: vec![0],
                parent: ParentLink {
                    process: None,
                    relation: Relation::Unknown,
                    event: None,
                },
                first_event: "e1".into(),
                last_event: "e1".into(),
                exec_events: vec!["e1".into()],
                executable: Some(format!("/usr/bin/{name}")),
                exit: None,
            }],
            events: vec![Event {
                id: "e1".into(),
                seq: 1,
                source: vec![SourceSpan {
                    line: 1,
                    byte_start: 0,
                    byte_end: len,
                }],
                task: 0,
                process: "p1".into(),
                timestamp: None,
                kind: EventKind::Syscall,
                family: Family::Process,
                name: "execve".into(),
                args: vec![Arg::Str {
                    v: format!("/usr/bin/{name}"),
                    truncated: false,
                }],
                ret: Some(ReturnValue {
                    raw: "0".into(),
                    value: Some(0),
                    errno: None,
                    errno_text: None,
                    fd_path: None,
                    annotation: None,
                }),
                outcome: Outcome::Completed,
                duration_us: None,
                parse: ParseQuality::Complete,
                confidence: Confidence::Verified,
                redacted: false,
                notes: vec![],
            }],
        }
    }

    #[test]
    fn unit_doc_is_valid() {
        assert!(crate::validate_structure(&doc("a")).is_empty());
    }

    #[test]
    fn interrupted_replace_is_never_committed() {
        let dir = tempfile::tempdir().unwrap();
        let ev = dir.path().join("ev.json");
        write_bundle(&ev, &doc("old"), Overwrite::Refuse).unwrap();
        assert!(verify_paths(&ev, None, DEFAULT_MAX_EVIDENCE_BYTES).is_pass());

        let mut plan = Plan::new(
            &ev,
            &doc("new"),
            Overwrite::Replace,
            DEFAULT_MAX_EVIDENCE_BYTES,
        )
        .unwrap();
        // Interrupted right after step 0: the new evidence is staged, the old bundle is
        // still committed and intact.
        assert!(verify_paths(&ev, None, DEFAULT_MAX_EVIDENCE_BYTES).is_pass());
        assert_eq!(
            crate::parse_evidence(&fs::read(&ev).unwrap()).unwrap(),
            doc("old")
        );
        // Interrupted right after step 1: old evidence, no manifest.
        plan.uncommit().unwrap();
        let r = verify_paths(&ev, None, DEFAULT_MAX_EVIDENCE_BYTES);
        assert!(!r.is_pass());
        assert!(r.has_class(ErrorClass::MissingManifest));

        // Interrupted right after step 2: new evidence, no manifest.
        plan.write_evidence().unwrap();
        let r = verify_paths(&ev, None, DEFAULT_MAX_EVIDENCE_BYTES);
        assert!(!r.is_pass());
        assert!(r.has_class(ErrorClass::MissingManifest));
        assert_eq!(r.exit_code(), 3);

        // Step 3 commits.
        plan.commit().unwrap();
        let r = verify_paths(&ev, None, DEFAULT_MAX_EVIDENCE_BYTES);
        assert!(r.is_pass(), "{r:?}");
        let loaded = crate::parse_evidence(&fs::read(&ev).unwrap()).unwrap();
        assert_eq!(loaded, doc("new"));
    }

    #[test]
    fn replace_into_a_directory_keeps_the_old_manifest() {
        // FS-5: a directory at the evidence path is refused while staging, before the old
        // manifest is removed, so nothing is uncommitted for a write that cannot succeed.
        let dir = tempfile::tempdir().unwrap();
        let ev = dir.path().join("ev.json");
        let manifest = manifest_path_for(&ev);
        fs::create_dir(&ev).unwrap();
        fs::write(ev.join("keep"), b"x").unwrap();
        fs::write(&manifest, b"{}").unwrap();
        let err = write_bundle(&ev, &doc("x"), Overwrite::Replace).unwrap_err();
        assert!(
            matches!(err, BundleError::Write(WriteError::IsDirectory(_))),
            "{err}"
        );
        assert_eq!(err.class(), "invalid_output");
        assert_eq!(fs::read(&manifest).unwrap(), b"{}");
        assert!(ev.join("keep").exists());
        assert_eq!(names(dir.path()), vec!["ev.json", "ev.json.manifest.json"]);
    }

    #[test]
    fn replace_removes_manifest_before_evidence_is_published() {
        // Make step 2 fail (a non-empty directory appears at the evidence path after
        // staging) and confirm that the old manifest is already gone, so the old pair is not
        // presented as committed next to a failed replacement.
        let dir = tempfile::tempdir().unwrap();
        let ev = dir.path().join("ev.json");
        write_bundle(&ev, &doc("old"), Overwrite::Refuse).unwrap();
        let mut plan = Plan::new(
            &ev,
            &doc("new"),
            Overwrite::Replace,
            DEFAULT_MAX_EVIDENCE_BYTES,
        )
        .unwrap();
        plan.uncommit().unwrap();
        fs::remove_file(&ev).unwrap();
        fs::create_dir(&ev).unwrap();
        fs::write(ev.join("keep"), b"x").unwrap();
        let err = plan.write_evidence().unwrap_err();
        assert!(matches!(err, BundleError::Write(_)), "{err}");
        assert!(!manifest_path_for(&ev).exists());
        assert!(ev.join("keep").exists());
        drop(plan);
        // The staged temporary file is gone too.
        assert_eq!(names(dir.path()), vec!["ev.json"]);
    }

    #[test]
    fn commit_refuses_a_concurrent_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let ev = dir.path().join("ev.json");
        let mut plan = Plan::new(
            &ev,
            &doc("a"),
            Overwrite::Refuse,
            DEFAULT_MAX_EVIDENCE_BYTES,
        )
        .unwrap();
        plan.write_evidence().unwrap();
        // Another writer commits first.
        fs::write(manifest_path_for(&ev), b"{}").unwrap();
        assert!(matches!(
            plan.commit(),
            Err(BundleError::ConcurrentWriter(_))
        ));
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn commit_detects_evidence_replaced_by_a_racing_writer() {
        // The FS-3 interleaving: both writers uncommit, both publish their evidence (B
        // last), then A commits. A's manifest would describe bytes that are not on disk.
        let dir = tempfile::tempdir().unwrap();
        let ev = dir.path().join("ev.json");
        write_bundle(&ev, &doc("old"), Overwrite::Refuse).unwrap();
        let mut a = Plan::new(
            &ev,
            &doc("a"),
            Overwrite::Replace,
            DEFAULT_MAX_EVIDENCE_BYTES,
        )
        .unwrap();
        let mut b = Plan::new(
            &ev,
            &doc("b"),
            Overwrite::Replace,
            DEFAULT_MAX_EVIDENCE_BYTES,
        )
        .unwrap();
        a.uncommit().unwrap();
        b.uncommit().unwrap();
        a.write_evidence().unwrap();
        b.write_evidence().unwrap();
        match a.commit() {
            Err(BundleError::ConcurrentWriter(p)) => assert_eq!(p, ev),
            other => panic!("A must not report a commit: {other:?}"),
        }
        // A withdrew its manifest: nothing is presented as committed.
        assert!(!manifest_path_for(&ev).exists());
        let r = verify_paths(&ev, None, DEFAULT_MAX_EVIDENCE_BYTES);
        assert!(r.has_class(ErrorClass::MissingManifest), "{r:?}");
        assert!(!r.is_pass());
        // B, whose evidence is on disk, then commits normally.
        b.commit().unwrap();
        let r = verify_paths(&ev, None, DEFAULT_MAX_EVIDENCE_BYTES);
        assert!(r.is_pass(), "{r:?}");
        let loaded = crate::parse_evidence(&fs::read(&ev).unwrap()).unwrap();
        assert_eq!(loaded, doc("b"));
        assert_eq!(names(dir.path()), vec!["ev.json", "ev.json.manifest.json"]);
    }

    #[test]
    fn commit_succeeds_when_a_racing_writer_wrote_identical_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let ev = dir.path().join("ev.json");
        let mut a = Plan::new(
            &ev,
            &doc("same"),
            Overwrite::Replace,
            DEFAULT_MAX_EVIDENCE_BYTES,
        )
        .unwrap();
        let mut b = Plan::new(
            &ev,
            &doc("same"),
            Overwrite::Replace,
            DEFAULT_MAX_EVIDENCE_BYTES,
        )
        .unwrap();
        a.write_evidence().unwrap();
        b.write_evidence().unwrap();
        a.commit().unwrap();
        assert!(matches!(b.commit(), Err(BundleError::ConcurrentWriter(_))));
        assert!(verify_paths(&ev, None, DEFAULT_MAX_EVIDENCE_BYTES).is_pass());
    }

    #[test]
    fn a_withdrawn_or_foreign_manifest_is_never_removed() {
        let dir = tempfile::tempdir().unwrap();
        let ev = dir.path().join("ev.json");
        let mut a = Plan::new(
            &ev,
            &doc("a"),
            Overwrite::Refuse,
            DEFAULT_MAX_EVIDENCE_BYTES,
        )
        .unwrap();
        a.write_evidence().unwrap();
        let id = a.publish_manifest().unwrap();
        assert!(matches!(a.read_back_manifest(id), ReadBack::Ours));
        a.check_commit(id).unwrap();
        assert!(id.is_at(&a.manifest_path));
        // Keep A's manifest open so its inode stays allocated and cannot be reused by the
        // replacements below (see `FileIdentity`).
        #[cfg(unix)]
        let _pin = fs::File::open(&a.manifest_path).unwrap();
        // Another writer replaces the manifest with its own file (new inode, other bytes).
        fs::remove_file(&a.manifest_path).unwrap();
        fs::write(&a.manifest_path, b"{}\n").unwrap();
        assert!(matches!(a.read_back_manifest(id), ReadBack::Changed));
        // Even with identical bytes, a different file is not A's.
        fs::remove_file(&a.manifest_path).unwrap();
        fs::write(&a.manifest_path, &a.manifest_bytes).unwrap();
        #[cfg(unix)]
        {
            assert!(!id.is_at(&a.manifest_path));
            assert!(matches!(a.read_back_manifest(id), ReadBack::Changed));
            assert!(a.withdraw(id).is_none());
            assert_eq!(fs::read(&a.manifest_path).unwrap(), a.manifest_bytes);
        }
        // A symlink to A's bytes is not A's manifest either.
        #[cfg(unix)]
        {
            let real = dir.path().join("real.json");
            fs::write(&real, &a.manifest_bytes).unwrap();
            fs::remove_file(&a.manifest_path).unwrap();
            std::os::unix::fs::symlink(&real, &a.manifest_path).unwrap();
            assert!(matches!(a.read_back_manifest(id), ReadBack::Changed));
            assert!(!id.is_at(&a.manifest_path));
        }
        // A foreign manifest present at commit time is left untouched.
        let dir = tempfile::tempdir().unwrap();
        let ev = dir.path().join("ev.json");
        let mut b = Plan::new(
            &ev,
            &doc("b"),
            Overwrite::Refuse,
            DEFAULT_MAX_EVIDENCE_BYTES,
        )
        .unwrap();
        b.write_evidence().unwrap();
        fs::write(manifest_path_for(&ev), b"foreign").unwrap();
        assert!(matches!(b.commit(), Err(BundleError::ConcurrentWriter(_))));
        assert_eq!(fs::read(manifest_path_for(&ev)).unwrap(), b"foreign");
    }

    #[test]
    fn evidence_check_requires_a_regular_file_with_the_same_digest_and_length() {
        let dir = tempfile::tempdir().unwrap();
        let ev = dir.path().join("ev.json");
        let mut a = Plan::new(
            &ev,
            &doc("a"),
            Overwrite::Refuse,
            DEFAULT_MAX_EVIDENCE_BYTES,
        )
        .unwrap();
        let ours = crate::serialize_evidence(&doc("a"));
        assert_eq!(
            (a.sha256.as_str(), a.bytes),
            (digest::sha256_hex(&ours).as_str(), len_u64(ours.len()))
        );
        let ours_on_disk = |a: &Plan| matches!(a.read_back_evidence(), ReadBack::Ours);
        assert!(!ours_on_disk(&a), "missing");
        a.write_evidence().unwrap();
        assert!(ours_on_disk(&a));
        assert_eq!(fs::read(&ev).unwrap(), ours);
        // Same length, one byte different.
        let mut other = ours.clone();
        if let Some(b) = other.get_mut(10) {
            *b ^= 1;
        }
        fs::write(&ev, &other).unwrap();
        assert!(!ours_on_disk(&a), "digest");
        // Our bytes plus a suffix, and a prefix of our bytes.
        let mut longer = ours.clone();
        longer.push(b' ');
        fs::write(&ev, &longer).unwrap();
        assert!(!ours_on_disk(&a), "longer");
        fs::write(&ev, &ours[..ours.len() - 1]).unwrap();
        assert!(!ours_on_disk(&a), "shorter");
        // A directory is not evidence.
        fs::remove_file(&ev).unwrap();
        fs::create_dir(&ev).unwrap();
        assert!(!ours_on_disk(&a), "directory");
    }

    #[test]
    fn oversized_evidence_is_refused_before_anything_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let ev = dir.path().join("big.json");
        let d = doc("big");
        let len = len_u64(crate::serialize_evidence(&d).len());
        for overwrite in [Overwrite::Refuse, Overwrite::Replace] {
            match write_bundle_limited(&ev, &d, overwrite, len - 1) {
                Err(e @ BundleError::TooLarge { .. }) => {
                    assert!(
                        matches!(e, BundleError::TooLarge { bytes, max } if bytes == len && max == len - 1)
                    );
                    assert_eq!(e.class(), "evidence_too_large");
                    assert_eq!(e.exit_code(), 2);
                    let msg = e.to_string();
                    assert!(msg.contains(&format!("{len} bytes")), "{msg}");
                    assert!(msg.contains("nothing was written"), "{msg}");
                }
                other => panic!("expected TooLarge, got {other:?}"),
            }
            assert!(names(dir.path()).is_empty(), "{overwrite:?}");
        }
        // Replace over an existing bundle: the old bundle is not uncommitted either.
        write_bundle(&ev, &doc("old"), Overwrite::Refuse).unwrap();
        assert!(write_bundle_limited(&ev, &d, Overwrite::Replace, len - 1).is_err());
        assert!(verify_paths(&ev, None, DEFAULT_MAX_EVIDENCE_BYTES).is_pass());
        // At the limit, the bundle is written.
        let dir = tempfile::tempdir().unwrap();
        let ev = dir.path().join("big.json");
        write_bundle_limited(&ev, &d, Overwrite::Refuse, len).unwrap();
        assert!(verify_paths(&ev, None, DEFAULT_MAX_EVIDENCE_BYTES).is_pass());
        // The public writer uses the analysis read limit.
        assert_eq!(DEFAULT_MAX_EVIDENCE_BYTES, 1 << 30);
    }

    /// A document whose evidence text is `bytes` long or more: several stream buffers, with
    /// dangerous and multi-byte characters falling on every buffer boundary.
    fn big_doc(bytes: usize) -> EvidenceDocument {
        let mut d = doc("big");
        let unit = "a\u{202e}\u{1b}[31m\u{E0041}\u{e9}\"\\\n\u{1F600}\u{7f}";
        d.events[0].args.push(Arg::Str {
            v: unit.repeat(bytes / unit.len() + 1),
            truncated: false,
        });
        d
    }

    /// The streamed evidence file is byte-for-byte `serialize_evidence`, and the digest and
    /// length computed while streaming are those of the file, with and without hard links.
    #[test]
    fn streamed_evidence_equals_serialized_evidence() {
        let d = big_doc(3 << 20);
        let expected = crate::serialize_evidence(&d);
        assert!(expected.len() > 3 * STREAM_BUFFER_BYTES);
        for no_hard_links in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let ev = dir.path().join("ev.json");
            let guard = no_hard_links.then(runfoil_core::io::simulate_no_hard_links);
            let info = write_bundle(&ev, &d, Overwrite::Refuse).unwrap();
            drop(guard);
            assert_eq!(fs::read(&ev).unwrap(), expected, "{no_hard_links}");
            assert_eq!(info.sha256, digest::sha256_hex(&expected));
            assert_eq!(info.bytes, len_u64(expected.len()));
            assert_eq!(
                info.manifest,
                crate::build_manifest(&expected, &d, "ev.json")
            );
            assert_eq!(
                fs::read(&info.manifest_path).unwrap(),
                serialize_manifest(&info.manifest)
            );
            assert_eq!(names(dir.path()), vec!["ev.json", "ev.json.manifest.json"]);
        }
    }

    /// The size limit is enforced while streaming: a document found to be too large part
    /// way through is refused, its temporary file is removed, and an existing bundle stays
    /// committed and unchanged.
    #[test]
    fn oversized_stream_is_refused_midway_and_cleaned_up() {
        let d = big_doc(3 << 20);
        let len = len_u64(crate::serialize_evidence(&d).len());
        let max: u64 = 2 << 20;
        let dir = tempfile::tempdir().unwrap();
        let ev = dir.path().join("ev.json");
        let old = write_bundle(&ev, &doc("old"), Overwrite::Refuse).unwrap();
        let old_bytes = (
            fs::read(&ev).unwrap(),
            fs::read(&old.manifest_path).unwrap(),
        );
        for (path, overwrite) in [
            (ev.clone(), Overwrite::Replace),
            (dir.path().join("new.json"), Overwrite::Refuse),
        ] {
            match write_bundle_limited(&path, &d, overwrite, max) {
                Err(BundleError::TooLarge { bytes, max: m }) => {
                    assert_eq!(m, max);
                    assert!(bytes > max && bytes <= len, "{bytes} vs {max}..{len}");
                }
                other => panic!("expected TooLarge, got {other:?}"),
            }
            assert_eq!(names(dir.path()), vec!["ev.json", "ev.json.manifest.json"]);
            assert_eq!(
                (
                    fs::read(&ev).unwrap(),
                    fs::read(&old.manifest_path).unwrap()
                ),
                old_bytes
            );
            assert!(verify_paths(&ev, None, DEFAULT_MAX_EVIDENCE_BYTES).is_pass());
        }
    }

    #[test]
    fn error_classes_are_stable() {
        let p = || PathBuf::from("x");
        let io = || io::Error::other("x");
        let cases = [
            (BundleError::InvalidPath(p()), "invalid_output"),
            (BundleError::AlreadyExists(p()), "output_exists"),
            (BundleError::Uncommit(p(), io()), "write_failed"),
            (BundleError::ConcurrentWriter(p()), "concurrent_writer"),
            (
                BundleError::CommitUnchecked {
                    path: p(),
                    error: io(),
                    manifest: p(),
                    withdrawn: true,
                },
                "write_failed",
            ),
            (
                BundleError::Write(WriteError::AlreadyExists(p())),
                "output_exists",
            ),
            (
                BundleError::Write(WriteError::IsDirectory(p())),
                "invalid_output",
            ),
            (
                BundleError::Write(WriteError::InvalidPath(p())),
                "invalid_output",
            ),
            (
                BundleError::Write(WriteError::Io(p(), io())),
                "write_failed",
            ),
            (BundleError::Serialize, "serialize_failed"),
            (
                BundleError::TooLarge { bytes: 2, max: 1 },
                "evidence_too_large",
            ),
        ];
        for (e, class) in cases {
            assert_eq!(e.class(), class, "{e}");
            assert_eq!(e.exit_code(), 2);
            assert!(!e.to_string().is_empty());
            let has_source = matches!(
                e,
                BundleError::Uncommit(..)
                    | BundleError::Write(_)
                    | BundleError::CommitUnchecked { .. }
            );
            assert_eq!(std::error::Error::source(&e).is_some(), has_source, "{e}");
        }
    }

    #[test]
    fn failure_paths_report_their_cause_and_write_nothing_more() {
        let dir = tempfile::tempdir().unwrap();
        // Replace cannot uncommit a directory at the manifest path.
        let ev = dir.path().join("ev.json");
        fs::create_dir(manifest_path_for(&ev)).unwrap();
        let e = write_bundle(&ev, &doc("a"), Overwrite::Replace).unwrap_err();
        assert!(matches!(e, BundleError::Uncommit(..)), "{e}");
        assert!(!ev.exists());
        // Refuse cannot look up a path below a regular file (ENOTDIR): reported, not
        // treated as absent.
        let file = dir.path().join("plain");
        fs::write(&file, b"x").unwrap();
        let below = file.join("ev.json");
        let e = write_bundle(&below, &doc("a"), Overwrite::Refuse).unwrap_err();
        assert!(matches!(e, BundleError::Write(_)), "{e}");
        assert_eq!(e.class(), "write_failed");
        // Evidence that appears between the precheck and step 2 is not overwritten.
        let ev2 = dir.path().join("ev2.json");
        let mut plan = Plan::new(
            &ev2,
            &doc("a"),
            Overwrite::Refuse,
            DEFAULT_MAX_EVIDENCE_BYTES,
        )
        .unwrap();
        fs::write(&ev2, b"theirs").unwrap();
        let e = plan.write_evidence().unwrap_err();
        assert!(matches!(e, BundleError::AlreadyExists(_)), "{e}");
        assert_eq!(fs::read(&ev2).unwrap(), b"theirs");
        assert_eq!(
            names(dir.path()),
            vec!["ev.json.manifest.json", "ev2.json", "plain"]
        );
        // A missing directory fails while staging, as Write, with nothing written.
        let missing = dir.path().join("no-such-dir").join("ev.json");
        for overwrite in [Overwrite::Refuse, Overwrite::Replace] {
            let e = write_bundle(&missing, &doc("a"), overwrite).unwrap_err();
            assert!(
                matches!(&e, BundleError::Write(WriteError::Io(p, _)) if p == &missing),
                "{e}"
            );
        }
        // The commit step reports write failures other than "exists" as Write.
        let ev3 = dir.path().join("ev3.json");
        let mut plan = Plan::new(
            &ev3,
            &doc("a"),
            Overwrite::Refuse,
            DEFAULT_MAX_EVIDENCE_BYTES,
        )
        .unwrap();
        plan.write_evidence().unwrap();
        fs::create_dir(manifest_path_for(&ev3)).unwrap();
        assert!(matches!(
            plan.commit(),
            Err(BundleError::Write(_) | BundleError::ConcurrentWriter(_))
        ));
    }

    /// Sets the permission bits of `path`; returns false when the process can still open a
    /// mode-0000 file for reading (privileges that ignore file modes), so the caller skips.
    #[cfg(unix)]
    fn lock(path: &Path) -> bool {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o000)).unwrap();
        fs::File::open(path).is_err()
    }

    /// Critic finding: an evidence file this writer cannot read back (here mode 0000) is
    /// not another writer. The error says what happened (`write_failed`), and the manifest
    /// is withdrawn, so "not committed" is true. (This used to report `concurrent_writer`.)
    #[cfg(unix)]
    #[test]
    fn unreadable_own_evidence_is_reported_as_such_and_not_committed() {
        let dir = tempfile::tempdir().unwrap();
        let ev = dir.path().join("ev.json");
        let mut plan = Plan::new(
            &ev,
            &doc("a"),
            Overwrite::Refuse,
            DEFAULT_MAX_EVIDENCE_BYTES,
        )
        .unwrap();
        plan.write_evidence().unwrap();
        if !lock(&ev) {
            return;
        }
        let err = plan.commit().unwrap_err();
        match &err {
            BundleError::CommitUnchecked {
                path,
                error,
                manifest,
                withdrawn,
            } => {
                assert_eq!(path, &ev);
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
                assert_eq!(manifest, &manifest_path_for(&ev));
                assert!(withdrawn);
            }
            other => panic!("expected CommitUnchecked, got {other:?}"),
        }
        assert_eq!(err.class(), "write_failed");
        assert_eq!(err.exit_code(), 2);
        let msg = err.to_string();
        assert!(msg.starts_with("cannot read back "), "{msg}");
        assert!(msg.ends_with("this bundle was not committed"), "{msg}");
        assert!(!msg.contains("another writer"), "{msg}");
        assert_eq!(names(dir.path()), vec!["ev.json"]);
        let r = verify_paths(&ev, None, DEFAULT_MAX_EVIDENCE_BYTES);
        assert!(!r.is_pass());
    }

    /// The same for the manifest itself: this writer's own manifest that cannot be read
    /// back is withdrawn and reported as `write_failed`.
    #[cfg(unix)]
    #[test]
    fn unreadable_own_manifest_is_reported_as_such_and_withdrawn() {
        let dir = tempfile::tempdir().unwrap();
        let ev = dir.path().join("ev.json");
        let mut plan = Plan::new(
            &ev,
            &doc("a"),
            Overwrite::Refuse,
            DEFAULT_MAX_EVIDENCE_BYTES,
        )
        .unwrap();
        plan.write_evidence().unwrap();
        let id = plan.publish_manifest().unwrap();
        assert!(id.is_at(&plan.manifest_path));
        if !lock(&plan.manifest_path) {
            return;
        }
        let err = plan.check_commit(id).unwrap_err();
        assert!(
            matches!(&err, BundleError::CommitUnchecked { path, withdrawn: true, .. } if path == &plan.manifest_path),
            "{err:?}"
        );
        assert_eq!(err.class(), "write_failed");
        assert_eq!(names(dir.path()), vec!["ev.json"]);
    }

    /// An unreadable file that is not this writer's own (another writer replaced it) is a
    /// concurrent writer, and a foreign manifest is never removed.
    #[cfg(unix)]
    #[test]
    fn unreadable_foreign_files_are_concurrent_writers() {
        let dir = tempfile::tempdir().unwrap();
        let ev = dir.path().join("ev.json");
        let mut plan = Plan::new(
            &ev,
            &doc("a"),
            Overwrite::Refuse,
            DEFAULT_MAX_EVIDENCE_BYTES,
        )
        .unwrap();
        plan.write_evidence().unwrap();
        let id = plan.publish_manifest().unwrap();
        // The manifest is replaced by another, unreadable file. The open handle keeps the
        // published inode allocated, so the replacement cannot reuse its number.
        let _pin = fs::File::open(&plan.manifest_path).unwrap();
        fs::remove_file(&plan.manifest_path).unwrap();
        fs::write(&plan.manifest_path, b"theirs").unwrap();
        if !lock(&plan.manifest_path) {
            return;
        }
        let err = plan.check_commit(id).unwrap_err();
        assert!(
            matches!(&err, BundleError::ConcurrentWriter(p) if p == &plan.manifest_path),
            "{err:?}"
        );
        assert!(fs::symlink_metadata(&plan.manifest_path).is_ok());

        // The evidence is replaced by another, unreadable file: this writer's own manifest
        // is withdrawn.
        let dir = tempfile::tempdir().unwrap();
        let ev = dir.path().join("ev.json");
        let mut plan = Plan::new(
            &ev,
            &doc("a"),
            Overwrite::Refuse,
            DEFAULT_MAX_EVIDENCE_BYTES,
        )
        .unwrap();
        plan.write_evidence().unwrap();
        let id = plan.publish_manifest().unwrap();
        let _pin = fs::File::open(&ev).unwrap();
        fs::remove_file(&ev).unwrap();
        fs::write(&ev, b"theirs").unwrap();
        assert!(lock(&ev));
        let err = plan.check_commit(id).unwrap_err();
        assert!(
            matches!(&err, BundleError::ConcurrentWriter(p) if p == &ev),
            "{err:?}"
        );
        assert_eq!(names(dir.path()), vec!["ev.json"]);
    }

    #[test]
    fn commit_unchecked_messages_say_whether_the_bundle_is_committed() {
        let e = |withdrawn| BundleError::CommitUnchecked {
            path: PathBuf::from("ev\u{1b}.json"),
            error: io::Error::from(io::ErrorKind::PermissionDenied),
            manifest: PathBuf::from("ev.json.manifest.json"),
            withdrawn,
        };
        let removed = e(true).to_string();
        assert!(!removed.contains('\u{1b}'), "{removed}");
        assert!(removed.contains("its manifest was removed"), "{removed}");
        assert!(
            removed.ends_with("this bundle was not committed"),
            "{removed}"
        );
        let kept = e(false).to_string();
        assert!(kept.contains("ev.json.manifest.json"), "{kept}");
        assert!(kept.contains("may still verify"), "{kept}");
        assert!(!kept.contains("not committed"), "{kept}");
    }

    /// Environment variable that makes [`umask_child`] write a bundle, naming the directory
    /// to write it in. It is unset in normal test runs, where that test does nothing.
    #[cfg(unix)]
    const UMASK_CHILD_DIR: &str = "RUNFOIL_TEST_UMASK_CHILD_DIR";

    /// Child half of [`bundles_commit_whatever_the_umask`].
    #[cfg(unix)]
    #[test]
    fn umask_child() {
        let Some(dir) = std::env::var_os(UMASK_CHILD_DIR).map(PathBuf::from) else {
            return;
        };
        let ev = dir.join("ev.json");
        write_bundle(&ev, &doc("old"), Overwrite::Refuse).unwrap();
        write_bundle(&ev, &doc("new"), Overwrite::Replace).unwrap();
        fs::write(dir.join("done"), b"").unwrap();
    }

    /// Critic finding: under a umask that removes the owner's read bit (0400, 0777) the
    /// writer used to create unreadable files, fail its own commit check with
    /// `concurrent_writer` and leave a bundle that verified once made readable. The bundle
    /// now commits, with mode 0600, whatever the umask.
    #[cfg(unix)]
    #[test]
    fn bundles_commit_whatever_the_umask() {
        use std::os::unix::fs::PermissionsExt;
        let exe = std::env::current_exe().unwrap();
        for umask in ["0400", "0777", "0077"] {
            let dir = tempfile::tempdir().unwrap();
            let out = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(r#"umask "$1" && exec "$2" "$3" --exact --test-threads=1 --nocapture"#)
                .arg("sh")
                .arg(umask)
                .arg(&exe)
                .arg("bundle::tests::umask_child")
                .env(UMASK_CHILD_DIR, dir.path())
                .output()
                .unwrap();
            let output = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(out.status.success(), "umask {umask}: {output}");
            assert_eq!(
                names(dir.path()),
                vec!["done", "ev.json", "ev.json.manifest.json"],
                "umask {umask}: {output}"
            );
            let ev = dir.path().join("ev.json");
            for p in [ev.clone(), manifest_path_for(&ev)] {
                let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "umask {umask}: {}", p.display());
            }
            let r = verify_paths(&ev, None, DEFAULT_MAX_EVIDENCE_BYTES);
            assert!(r.is_pass(), "umask {umask}: {r:?}");
            assert_eq!(
                crate::parse_evidence(&fs::read(&ev).unwrap()).unwrap(),
                doc("new")
            );
        }
    }

    #[test]
    fn invalid_paths() {
        assert!(matches!(
            write_bundle(Path::new("/"), &doc("a"), Overwrite::Refuse),
            Err(BundleError::InvalidPath(_))
        ));
        assert!(matches!(
            write_bundle(Path::new(".."), &doc("a"), Overwrite::Refuse),
            Err(BundleError::InvalidPath(_))
        ));
    }

    #[test]
    fn a_path_without_a_literal_file_name_never_uncommits_a_bundle() {
        // `Path::file_name` reads `x/` and `x/.` as `x`; the writer refuses them before it
        // removes any manifest, also when replacing.
        let dir = tempfile::tempdir().unwrap();
        let ev = dir.path().join("ev.json");
        write_bundle(&ev, &doc("old"), Overwrite::Refuse).unwrap();
        let manifest = fs::read(manifest_path_for(&ev)).unwrap();
        let evidence = fs::read(&ev).unwrap();
        let base = ev.as_os_str().to_str().unwrap();
        for suffix in ["/", "/.", "//", "/./"] {
            let odd = PathBuf::from(format!("{base}{suffix}"));
            for overwrite in [Overwrite::Refuse, Overwrite::Replace] {
                let r = write_bundle(&odd, &doc("new"), overwrite);
                assert!(
                    matches!(r, Err(BundleError::InvalidPath(_))),
                    "{suffix:?} {overwrite:?}: {r:?}"
                );
                assert_eq!(fs::read(manifest_path_for(&ev)).unwrap(), manifest);
                assert_eq!(fs::read(&ev).unwrap(), evidence);
                assert_eq!(names(dir.path()), vec!["ev.json", "ev.json.manifest.json"]);
            }
        }
        // A plain name is still written.
        write_bundle(&ev, &doc("new"), Overwrite::Replace).unwrap();
    }

    #[test]
    fn error_display_is_sanitized() {
        let e = BundleError::AlreadyExists(PathBuf::from("a\u{1b}[31m"));
        assert!(!e.to_string().contains('\u{1b}'));
        assert_eq!(e.exit_code(), 2);
    }
}
