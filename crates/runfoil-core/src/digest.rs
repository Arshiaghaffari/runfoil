//! SHA-256 helpers. Digests are always lowercase hex.

use sha2::{Digest, Sha256};

/// SHA-256 of `bytes` as lowercase hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Incremental SHA-256 that also counts bytes.
#[derive(Default)]
pub struct Sha256Stream {
    inner: Sha256,
    bytes: u64,
}

impl Sha256Stream {
    /// New empty stream.
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds bytes.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
        self.bytes = self.bytes.saturating_add(data.len() as u64);
    }

    /// Bytes fed so far.
    pub fn len(&self) -> u64 {
        self.bytes
    }

    /// True when no bytes were fed.
    pub fn is_empty(&self) -> bool {
        self.bytes == 0
    }

    /// Finishes and returns `(hex digest, byte count)`.
    pub fn finish(self) -> (String, u64) {
        (hex(&self.inner.finalize()), self.bytes)
    }
}

/// [`std::io::Write`] adapter that hashes (SHA-256) and counts every byte it passes to the
/// inner writer, and can refuse to pass more than a byte limit.
///
/// Only bytes the inner writer accepted are hashed and counted, so after a successful
/// stream [`DigestWriter::finish`] describes exactly what reached `inner`. With a limit, a
/// write that would take the total past it is refused before anything of it reaches
/// `inner`; from then on every write is refused ([`DigestWriter::limit_exceeded`]), so a
/// buffered writer above this one cannot push the rest through later (for example when it
/// is dropped).
#[derive(Debug)]
pub struct DigestWriter<W> {
    inner: W,
    hash: Sha256Stream,
    max: Option<u64>,
    /// Total the stream would have reached with the first refused write.
    refused_total: Option<u64>,
}

impl std::fmt::Debug for Sha256Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sha256Stream")
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

impl<W: std::io::Write> DigestWriter<W> {
    /// Hashes and counts everything written to `inner`, without a limit.
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            hash: Sha256Stream::new(),
            max: None,
            refused_total: None,
        }
    }

    /// Like [`DigestWriter::new`], but refuses any write that would take the total past `max`
    /// bytes (so at most `max` bytes ever reach `inner`).
    pub fn with_limit(inner: W, max: u64) -> Self {
        Self {
            max: Some(max),
            ..Self::new(inner)
        }
    }

    /// Bytes passed to the inner writer so far.
    pub fn len(&self) -> u64 {
        self.hash.len()
    }

    /// True when no byte has been passed to the inner writer.
    pub fn is_empty(&self) -> bool {
        self.hash.is_empty()
    }

    /// True once a write was refused because of the limit.
    pub fn limit_exceeded(&self) -> bool {
        self.refused_total.is_some()
    }

    /// When a write was refused: the total the stream would have reached with it. A lower
    /// bound of the full length, always above the limit.
    pub fn refused_total(&self) -> Option<u64> {
        self.refused_total
    }

    /// Returns the inner writer, the SHA-256 (lowercase hex) of the bytes passed to it, and
    /// their count.
    pub fn finish(self) -> (W, String, u64) {
        let (sha, len) = self.hash.finish();
        (self.inner, sha, len)
    }
}

impl<W: std::io::Write> std::io::Write for DigestWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Some(max) = self.max {
            let total = self.hash.len().saturating_add(buf.len() as u64);
            if self.refused_total.is_some() || total > max {
                let total = *self.refused_total.get_or_insert(total);
                return Err(std::io::Error::other(format!(
                    "output reached {total} bytes, more than the {max}-byte limit"
                )));
            }
        }
        let n = self.inner.write(buf)?;
        self.hash.update(buf.get(..n).unwrap_or(buf));
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Lowercase hex encoding.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

/// True when `s` is a 64-digit lowercase hex SHA-256 digest.
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let mut s = Sha256Stream::new();
        s.update(b"a");
        s.update(b"bc");
        assert_eq!(s.finish(), (sha256_hex(b"abc"), 3));
        assert!(is_sha256_hex(&sha256_hex(b"x")));
        assert!(!is_sha256_hex("ABC"));
    }

    #[test]
    fn digest_writer_hashes_counts_and_limits() {
        use std::io::Write;
        let mut w = DigestWriter::new(Vec::new());
        assert!(w.is_empty());
        w.write_all(b"a").unwrap();
        w.write_all(b"bc").unwrap();
        w.flush().unwrap();
        assert_eq!(w.len(), 3);
        assert!(!w.limit_exceeded());
        let (inner, sha, len) = w.finish();
        assert_eq!((inner, sha, len), (b"abc".to_vec(), sha256_hex(b"abc"), 3));

        // At the limit is fine; one byte past it is refused before reaching the inner
        // writer, and every later write is refused too.
        let mut w = DigestWriter::with_limit(Vec::new(), 4);
        w.write_all(b"abcd").unwrap();
        let err = w.write(b"ef").unwrap_err();
        assert!(
            err.to_string().contains("more than the 4-byte limit"),
            "{err}"
        );
        assert!(w.limit_exceeded());
        assert_eq!(w.refused_total(), Some(6));
        assert!(w.write(b"").is_err());
        assert_eq!(w.refused_total(), Some(6));
        let (inner, sha, len) = w.finish();
        assert_eq!(
            (inner, sha, len),
            (b"abcd".to_vec(), sha256_hex(b"abcd"), 4)
        );
    }

    #[test]
    fn digest_writer_counts_only_accepted_bytes() {
        use std::io::Write;
        /// Accepts at most two bytes per call.
        struct Short(Vec<u8>);
        impl Write for Short {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let n = buf.len().min(2);
                self.0.extend_from_slice(&buf[..n]);
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut w = DigestWriter::with_limit(Short(Vec::new()), 100);
        assert_eq!(w.write(b"hello").unwrap(), 2);
        w.write_all(b"llo").unwrap();
        let (inner, sha, len) = w.finish();
        assert_eq!(inner.0, b"hello");
        assert_eq!((sha, len), (sha256_hex(b"hello"), 5));
    }
}
