//! `runfoil diff`.
//!
//! The two captures are compared with [`runfoil_compare::diff_checked`]: two inputs that
//! carry the same capture ID but record different events are refused with
//! `error[capture_id_collision]` (exit 3), because the same qualified event reference
//! (`<capture_id>:e<N>`) would name different events on the two sides. The same capture
//! on both sides (for example one evidence file diffed with itself) is compared normally.

use runfoil_compare::{Side, diff_checked, render_diff_text};
use runfoil_core::limits::AnalysisLimits;

use crate::cli::{DiffArgs, TextJson};
use crate::commands::MAX_TEXT_ITEMS;
use crate::error::{CliError, CompareContext, EXIT_DIFFERENCES, EXIT_OK};
use crate::load::{analyze, unverified_banner};
use crate::output::{harden_json_bytes, write_stdout};

/// Diffs two captures. Exit 1 when anything was added, removed or modified; exit 3 with
/// `capture_id_collision` when both carry one capture ID but record different events.
pub fn run(args: &DiffArgs) -> Result<u8, CliError> {
    let limits = AnalysisLimits::default();
    let left = analyze(
        &args.left,
        args.left_manifest.as_deref(),
        args.allow_unverified,
        &limits,
    )?;
    let right = analyze(
        &args.right,
        args.right_manifest.as_deref(),
        args.allow_unverified,
        &limits,
    )?;
    let d = diff_checked(
        Side {
            doc: &left.loaded.doc,
            runtime: &left.runtime,
        },
        Side {
            doc: &right.loaded.doc,
            runtime: &right.runtime,
        },
        &args.norm.options(),
        &limits,
    )
    .map_err(|e| CliError::from_compare(&e, CompareContext::Compare))?;
    let bytes = match args.format {
        TextJson::Json => harden_json_bytes(&d.to_json_bytes()),
        TextJson::Text => {
            let mut o = String::new();
            if left.is_unverified() {
                o.push_str(&unverified_banner(&args.left));
            }
            if right.is_unverified() {
                o.push_str(&unverified_banner(&args.right));
            }
            o.push_str(&render_diff_text(&d, MAX_TEXT_ITEMS));
            o.into_bytes()
        }
    };
    write_stdout(&bytes)?;
    Ok(if d.has_differences() {
        EXIT_DIFFERENCES
    } else {
        EXIT_OK
    })
}
