//! Capture-scoped identifiers and references.
//!
//! * Capture IDs: `cap-` + 16 lowercase hex digits, derived by [`derive_capture_id`] from
//!   the SHA-256 of the consumed raw input bytes together with the parse limits and the
//!   redaction policy (profile `runfoil-capture-id/1`). Event numbering depends on all three,
//!   so two documents with the same capture ID number the same events identically; two
//!   captures of different bytes, or of the same bytes under different options, get
//!   different IDs.
//! * Event IDs: `e<seq>` where `seq` is the 1-based source-order position.
//! * Process instance IDs: `p<N>` in order of first appearance.
//! * Qualified references: `<capture_id>:<local_id>`. A local ID is only meaningful inside
//!   its capture; it must never be used as a cross-capture identity.

/// Formats an event ID from a 1-based sequence number.
pub fn event_id(seq: u64) -> String {
    format!("e{seq}")
}

/// Formats a process instance ID from a 1-based ordinal.
pub fn process_id(n: u64) -> String {
    format!("p{n}")
}

/// Parses `e<seq>` into `seq`. Rejects leading zeros, signs and zero.
pub fn parse_event_id(id: &str) -> Option<u64> {
    parse_prefixed(id, 'e')
}

/// Parses `p<N>` into `N`. Rejects leading zeros, signs and zero.
pub fn parse_process_id(id: &str) -> Option<u64> {
    parse_prefixed(id, 'p')
}

fn parse_prefixed(id: &str, prefix: char) -> Option<u64> {
    let digits = id.strip_prefix(prefix)?;
    if digits.is_empty() || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok().filter(|n| *n > 0)
}

/// Capture-ID derivation profile recorded in the documentation and ADR 0001.
pub const CAPTURE_ID_PROFILE: &str = "runfoil-capture-id/1";

/// Derives the capture ID of an evidence document from the SHA-256 hex digest of the
/// consumed raw input, the persisted parse limits and the redaction policy.
///
/// The preimage is UTF-8 text, one `key=value` line per item, each terminated by `\n`:
/// `runfoil-capture-id/1`, `source_sha256=<hex>`, every [`ParseLimits`] field in declaration
/// order (`max_input_bytes=<n>` ... `max_evidence_bytes=<n>`), `redaction_profile=<p>`,
/// `payloads=<bool>`, `env_values=<bool>`, `home_paths=<bool>`. The ID is `cap-` followed by
/// the first 16 hex digits of the SHA-256 of that preimage. The redaction count is not part
/// of it. Returns `None` if `source_sha256` is not 64 lowercase hex digits.
///
/// [`ParseLimits`]: crate::limits::ParseLimits
pub fn derive_capture_id(
    source_sha256: &str,
    limits: &crate::limits::ParseLimits,
    redaction: &crate::model::RedactionInfo,
) -> Option<String> {
    if !crate::digest::is_sha256_hex(source_sha256) {
        return None;
    }
    let l = limits;
    let preimage = format!(
        "{CAPTURE_ID_PROFILE}\nsource_sha256={source_sha256}\n\
         max_input_bytes={}\nmax_line_bytes={}\nmax_events={}\nmax_pending_calls={}\n\
         max_processes={}\nmax_nesting={}\nmax_elements={}\nmax_string_bytes={}\n\
         max_warnings={}\nmax_evidence_bytes={}\n\
         redaction_profile={}\npayloads={}\nenv_values={}\nhome_paths={}\n",
        l.max_input_bytes,
        l.max_line_bytes,
        l.max_events,
        l.max_pending_calls,
        l.max_processes,
        l.max_nesting,
        l.max_elements,
        l.max_string_bytes,
        l.max_warnings,
        l.max_evidence_bytes,
        redaction.profile,
        redaction.payloads,
        redaction.env_values,
        redaction.home_paths,
    );
    let digest = crate::digest::sha256_hex(preimage.as_bytes());
    capture_id_from_digest(&digest)
}

/// Formats `cap-` + the first 16 hex digits of a SHA-256 hex digest. This is the last step
/// of [`derive_capture_id`]; on its own it does not produce a document's capture ID.
///
/// Returns `None` if `sha256_hex` is not at least 16 lowercase hex digits.
pub fn capture_id_from_digest(sha256_hex: &str) -> Option<String> {
    let prefix = sha256_hex.get(..16)?;
    if prefix
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Some(format!("cap-{prefix}"))
    } else {
        None
    }
}

/// True when `id` has the capture ID syntax.
pub fn is_capture_id(id: &str) -> bool {
    id.strip_prefix("cap-").is_some_and(|h| {
        h.len() == 16
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// A parsed reference: local (`e12`) or qualified (`cap-…:e12`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference<'a> {
    /// Capture ID, when qualified.
    pub capture: Option<&'a str>,
    /// Local ID inside the capture.
    pub local: &'a str,
}

/// Splits a reference into its optional capture part and local part.
pub fn parse_reference(r: &str) -> Reference<'_> {
    match r.split_once(':') {
        Some((cap, local)) => Reference {
            capture: Some(cap),
            local,
        },
        None => Reference {
            capture: None,
            local: r,
        },
    }
}

/// Formats a qualified reference.
pub fn qualify(capture_id: &str, local: &str) -> String {
    format!("{capture_id}:{local}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_ids_round_trip() {
        assert_eq!(parse_event_id(&event_id(42)), Some(42));
        assert_eq!(parse_event_id("e0"), None);
        assert_eq!(parse_event_id("e012"), None);
        assert_eq!(parse_event_id("e-1"), None);
        assert_eq!(parse_event_id("p1"), None);
        assert_eq!(parse_process_id("p7"), Some(7));
    }

    #[test]
    fn capture_ids() {
        let id = capture_id_from_digest("0123456789abcdef0123").unwrap();
        assert_eq!(id, "cap-0123456789abcdef");
        assert!(is_capture_id(&id));
        assert!(!is_capture_id("cap-0123456789ABCDEF"));
        assert_eq!(capture_id_from_digest("short"), None);
    }

    fn redaction(home_paths: bool) -> crate::model::RedactionInfo {
        crate::model::RedactionInfo {
            profile: "runfoil-redact/1".into(),
            payloads: true,
            env_values: true,
            home_paths,
            redacted_values: 0,
        }
    }

    #[test]
    fn derived_capture_ids_bind_input_limits_and_redaction() {
        let sha = crate::digest::sha256_hex(b"x");
        let limits = crate::limits::ParseLimits::default();
        let a = derive_capture_id(&sha, &limits, &redaction(false)).unwrap();
        assert!(is_capture_id(&a));
        // Deterministic, and the redaction count is not part of the identity.
        let mut counted = redaction(false);
        counted.redacted_values = 9;
        assert_eq!(
            derive_capture_id(&sha, &limits, &counted).as_deref(),
            Some(a.as_str())
        );
        // Different options or bytes give a different ID.
        let tighter = crate::limits::ParseLimits {
            max_line_bytes: 200,
            ..Default::default()
        };
        assert_ne!(
            derive_capture_id(&sha, &tighter, &redaction(false)).unwrap(),
            a
        );
        assert_ne!(
            derive_capture_id(&sha, &limits, &redaction(true)).unwrap(),
            a
        );
        let other = crate::digest::sha256_hex(b"y");
        assert_ne!(
            derive_capture_id(&other, &limits, &redaction(false)).unwrap(),
            a
        );
        // Not the bare input-digest prefix, and malformed digests are rejected.
        assert_ne!(Some(a), capture_id_from_digest(&sha));
        assert_eq!(derive_capture_id("abc", &limits, &redaction(false)), None);
        assert_eq!(
            derive_capture_id(&sha.to_uppercase(), &limits, &redaction(false)),
            None
        );
    }

    #[test]
    fn derived_capture_id_preimage_is_stable() {
        // Pins the documented preimage: changing it changes every capture ID.
        let sha = "0".repeat(64);
        let preimage = format!(
            "runfoil-capture-id/1\nsource_sha256={sha}\nmax_input_bytes=268435456\n\
             max_line_bytes=65536\nmax_events=2000000\nmax_pending_calls=65536\n\
             max_processes=65536\nmax_nesting=16\nmax_elements=64\nmax_string_bytes=4096\n\
             max_warnings=100\nmax_evidence_bytes=805306368\nredaction_profile=runfoil-redact/1\n\
             payloads=true\nenv_values=true\nhome_paths=false\n"
        );
        let expected =
            capture_id_from_digest(&crate::digest::sha256_hex(preimage.as_bytes())).unwrap();
        assert_eq!(
            derive_capture_id(
                &sha,
                &crate::limits::ParseLimits::default(),
                &redaction(false)
            ),
            Some(expected)
        );
    }

    #[test]
    fn references() {
        let r = parse_reference("cap-0123456789abcdef:e3");
        assert_eq!(r.capture, Some("cap-0123456789abcdef"));
        assert_eq!(r.local, "e3");
        assert_eq!(parse_reference("e3").capture, None);
        assert_eq!(qualify("cap-x", "e1"), "cap-x:e1");
    }
}
