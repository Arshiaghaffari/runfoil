//! Runfoil core: the persisted evidence model, identifiers, limits, digests, redaction,
//! safe text rendering and safe file output shared by every other crate.
//!
//! Contracts that several commands depend on live here so that parsing, verification,
//! analysis and presentation never disagree about what a field means.
#![forbid(unsafe_code)]

pub mod digest;
pub mod ids;
pub mod io;
pub mod json;
pub mod limits;
pub mod model;
pub mod redact;
pub mod text;
pub mod version;

pub use model::*;
