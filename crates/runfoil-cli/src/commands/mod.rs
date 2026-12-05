//! One module per command. Each `run` function maps its arguments to library calls, writes
//! the output and returns the process exit code (or a [`crate::error::CliError`]).

pub mod baseline;
pub mod capture;
pub mod completions;
pub mod diagnose;
pub mod diff;
pub mod doctor;
pub mod export;
pub mod fingerprint;
pub mod graph;
pub mod import;
pub mod inspect;
pub mod report;
pub mod rules;
pub mod verify;
pub mod version;

/// Maximum items per section in text renderings of diffs, comparisons and inspections.
pub const MAX_TEXT_ITEMS: usize = 200;
