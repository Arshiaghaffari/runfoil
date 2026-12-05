//! `runfoil rules`.

use std::fmt::Write as _;

use runfoil_analysis::rules::{RuleCatalog, catalog_document};
use runfoil_core::text::sanitize_terminal;

use crate::cli::{RulesArgs, TextJson};
use crate::error::{CliError, EXIT_OK};
use crate::output::{json_bytes, word, write_stdout};

/// Prints the rule catalog (`runfoil-rules/1`).
pub fn run(args: &RulesArgs) -> Result<u8, CliError> {
    let cat = catalog_document();
    let bytes = match args.format {
        TextJson::Json => json_bytes(&cat)?,
        TextJson::Text => render_text(&cat).into_bytes(),
    };
    write_stdout(&bytes)?;
    Ok(EXIT_OK)
}

/// Text rendering: one block per rule.
pub fn render_text(cat: &RuleCatalog) -> String {
    let t = |s: &str| sanitize_terminal(s);
    let mut o = String::new();
    let _ = writeln!(
        o,
        "Runfoil rules ({}/{}), ruleset {}: {} rules",
        t(&cat.format),
        cat.format_version,
        t(&cat.ruleset_version),
        cat.rules.len()
    );
    for r in &cat.rules {
        let _ = writeln!(
            o,
            "\n{} v{} [{} / {}] severity {}, confidence {}",
            t(&r.id),
            r.version,
            word(&r.kind),
            word(&r.category),
            word(&r.severity),
            word(&r.confidence)
        );
        let _ = writeln!(o, "  {}", t(&r.title));
        let _ = writeln!(o, "  prerequisites: {}", t(&r.prerequisites.join(", ")));
        let _ = writeln!(
            o,
            "  outcome requirements: {}",
            t(&r.outcome_requirements.join(", "))
        );
        for (label, items) in [
            ("benign explanations", &r.benign_explanations),
            ("limitations", &r.limitations),
            ("next steps", &r.next_steps),
        ] {
            if items.is_empty() {
                continue;
            }
            let _ = writeln!(o, "  {label}:");
            for i in items {
                let _ = writeln!(o, "    - {}", t(i));
            }
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_rule_is_listed() {
        let cat = catalog_document();
        let text = render_text(&cat);
        for r in &cat.rules {
            assert!(text.contains(&r.id), "{}", r.id);
        }
    }
}
