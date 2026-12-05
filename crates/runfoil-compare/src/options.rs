//! Normalization options of the `runfoil-norm/1` profile.

use serde::{Deserialize, Serialize};

/// Configurable, lossy parts of the `runfoil-norm/1` normalization profile.
///
/// The options are recorded in every diff, fingerprint and baseline. Two normalized captures
/// are only comparable when they were produced with equal options; every comparison entry
/// point checks this and reports [`crate::CompareError::OptionsMismatch`] otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NormalizationOptions {
    /// Keep paths under temporary roots (`/tmp/`, `/var/tmp/`, `/dev/shm/`, `/run/user/N/`)
    /// verbatim. When `false` (the default) random-looking tokens in those paths are
    /// replaced by `<tmp>`.
    pub keep_temp_paths: bool,
    /// Treat how often a behavior occurred as significant. When `false` (the default) a
    /// behavior seen once and the same behavior seen ten times are equal.
    pub count_multiplicity: bool,
}

impl NormalizationOptions {
    /// Short human-readable rendering, e.g. `keep_temp_paths=false count_multiplicity=true`.
    pub fn describe(&self) -> String {
        format!(
            "keep_temp_paths={} count_multiplicity={}",
            self.keep_temp_paths, self.count_multiplicity
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_lossy_profile_defaults() {
        let o = NormalizationOptions::default();
        assert!(!o.keep_temp_paths);
        assert!(!o.count_multiplicity);
        assert_eq!(
            o.describe(),
            "keep_temp_paths=false count_multiplicity=false"
        );
    }

    #[test]
    fn serde_round_trip_and_unknown_fields() {
        let o = NormalizationOptions {
            keep_temp_paths: true,
            count_multiplicity: false,
        };
        let s = serde_json::to_string(&o).unwrap_or_default();
        assert_eq!(s, r#"{"keep_temp_paths":true,"count_multiplicity":false}"#);
        let back: NormalizationOptions = serde_json::from_str(&s).unwrap_or_default();
        assert_eq!(back, o);
        assert!(
            serde_json::from_str::<NormalizationOptions>(
                r#"{"keep_temp_paths":true,"count_multiplicity":false,"x":1}"#
            )
            .is_err()
        );
    }
}
