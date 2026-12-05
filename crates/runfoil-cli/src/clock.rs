//! Creation timestamps (`created_at`) for evidence and baselines.
//!
//! When `SOURCE_DATE_EPOCH` is set (to a non-empty value) it is used instead of the clock,
//! so that two runs over the same input produce byte-identical files. The value must be a
//! decimal count of seconds since 1970-01-01T00:00:00Z, at most 253402300799
//! (9999-12-31T23:59:59Z). Timestamps are RFC 3339 UTC with second precision
//! (`2024-12-04T08:13:20Z`), formatted without external crates.

use std::time::{SystemTime, UNIX_EPOCH};

use runfoil_report::epoch_micros_to_rfc3339;

use crate::error::CliError;

/// Environment variable that fixes `created_at` for reproducible output.
pub const SOURCE_DATE_EPOCH: &str = "SOURCE_DATE_EPOCH";

/// Largest accepted `SOURCE_DATE_EPOCH` (9999-12-31T23:59:59Z).
pub const MAX_EPOCH_SECONDS: u64 = 253_402_300_799;

/// Maximum significant digits (after leading zeros) of a `SOURCE_DATE_EPOCH` value.
const MAX_EPOCH_DIGITS: usize = 12;

/// The creation timestamp to record: `SOURCE_DATE_EPOCH` when set, else the current time.
///
/// # Errors
///
/// `invalid_source_date_epoch` (exit code 2) when the variable is set but is not a valid
/// value; `clock_error` when the system clock is before 1970 or beyond the supported range.
pub fn created_at() -> Result<String, CliError> {
    match std::env::var_os(SOURCE_DATE_EPOCH) {
        Some(v) if !v.is_empty() => {
            let s = v.to_str().ok_or_else(invalid_epoch)?;
            let secs = parse_epoch(s).ok_or_else(invalid_epoch)?;
            format_epoch(secs).ok_or_else(invalid_epoch)
        }
        _ => {
            let secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .map_err(|_| clock_error())?;
            format_epoch(secs).ok_or_else(clock_error)
        }
    }
}

fn invalid_epoch() -> CliError {
    CliError::operational(
        "invalid_source_date_epoch",
        format!(
            "{SOURCE_DATE_EPOCH} must be a decimal number of seconds since the Unix epoch \
             between 0 and {MAX_EPOCH_SECONDS}"
        ),
    )
}

fn clock_error() -> CliError {
    CliError::operational(
        "clock_error",
        "the system clock is outside the supported range (1970..9999)",
    )
}

/// Parses a `SOURCE_DATE_EPOCH` value: one or more ASCII digits whose value is at most
/// [`MAX_EPOCH_SECONDS`]. Leading zeros are allowed in any number (`0001733300000` is
/// `1733300000`); the bound applies to the value, not to the length of the string.
pub fn parse_epoch(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let significant = s.trim_start_matches('0');
    if significant.is_empty() {
        return Some(0);
    }
    if significant.len() > MAX_EPOCH_DIGITS {
        return None;
    }
    significant
        .parse::<u64>()
        .ok()
        .filter(|n| *n <= MAX_EPOCH_SECONDS)
}

/// Formats whole seconds since the epoch as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_epoch(secs: u64) -> Option<String> {
    if secs > MAX_EPOCH_SECONDS {
        return None;
    }
    let micros = i64::try_from(secs).ok()?.checked_mul(1_000_000)?;
    let full = epoch_micros_to_rfc3339(micros)?;
    let base = full.strip_suffix(".000000Z")?;
    Some(format!("{base}Z"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn known_values() {
        assert_eq!(format_epoch(0).as_deref(), Some("1970-01-01T00:00:00Z"));
        assert_eq!(
            format_epoch(1_733_300_000).as_deref(),
            Some("2024-12-04T08:13:20Z")
        );
        assert_eq!(
            format_epoch(MAX_EPOCH_SECONDS).as_deref(),
            Some("9999-12-31T23:59:59Z")
        );
        assert_eq!(format_epoch(MAX_EPOCH_SECONDS + 1), None);
    }

    #[test]
    fn parse_boundaries() {
        assert_eq!(parse_epoch("0"), Some(0));
        assert_eq!(parse_epoch("253402300799"), Some(MAX_EPOCH_SECONDS));
        assert_eq!(parse_epoch("253402300800"), None);
        assert_eq!(parse_epoch("1234567890123"), None);
        // hunt-cli F7: leading zeros never count against the bound, only the value does.
        assert_eq!(parse_epoch("000000000001"), Some(1));
        assert_eq!(parse_epoch("0001733300000"), Some(1_733_300_000));
        assert_eq!(
            parse_epoch(&format!("{}253402300799", "0".repeat(40))),
            Some(MAX_EPOCH_SECONDS)
        );
        assert_eq!(
            parse_epoch(&format!("{}253402300800", "0".repeat(40))),
            None
        );
        assert_eq!(parse_epoch("0000"), Some(0));
        assert_eq!(parse_epoch("00"), Some(0));
        for bad in [
            "", "-1", "+1", "1.5", " 1", "1 ", "0x10", "١", "00 1", "0-1",
        ] {
            assert_eq!(parse_epoch(bad), None, "{bad:?}");
        }
    }

    proptest! {
        #[test]
        fn formatted_epochs_are_rfc3339_shaped(secs in 0u64..=MAX_EPOCH_SECONDS) {
            let s = format_epoch(secs).unwrap();
            prop_assert_eq!(s.len(), 20);
            prop_assert!(s.ends_with('Z'));
            prop_assert_eq!(&s[4..5], "-");
            prop_assert_eq!(&s[10..11], "T");
            prop_assert!(s.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'-' | b':' | b'T' | b'Z')));
        }

        #[test]
        fn formatting_is_monotonic(a in 0u64..MAX_EPOCH_SECONDS) {
            prop_assert!(format_epoch(a).unwrap() < format_epoch(a + 1).unwrap());
        }
    }
}
