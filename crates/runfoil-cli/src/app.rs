//! Argument parsing, dispatch and error reporting.

use std::ffi::OsString;

use clap::Parser;
use clap::error::ErrorKind;

use crate::cli::{BaselineCommand, Cli, Command, ImportCommand};
use crate::commands;
use crate::error::{CliError, EXIT_OK, EXIT_OPERATIONAL};
use crate::output;

/// Parses `args`, runs the command and returns the process exit code. Errors are printed
/// on standard error as `runfoil: error[class]: message`.
pub fn run<I>(args: I) -> u8
where
    I: IntoIterator<Item = OsString>,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(e) => return report_parse_error(&e),
    };
    match dispatch(&cli.command) {
        Ok(code) => code,
        Err(e) => {
            output::print_error(&e);
            e.code
        }
    }
}

fn dispatch(command: &Command) -> Result<u8, CliError> {
    match command {
        Command::Capture(a) => commands::capture::run(a),
        Command::Import(ImportCommand::Strace(a)) => commands::import::run(a),
        Command::Inspect(a) => commands::inspect::run(a),
        Command::Verify(a) => commands::verify::run(a),
        Command::Diagnose(a) => commands::diagnose::run(a),
        Command::Report(a) => commands::report::run(a),
        Command::Export(a) => commands::export::run(a),
        Command::Graph(a) => commands::graph::run(a),
        Command::Diff(a) => commands::diff::run(a),
        Command::Fingerprint(a) => commands::fingerprint::run(a),
        Command::Baseline(BaselineCommand::Create(a)) => commands::baseline::create(a),
        Command::Baseline(BaselineCommand::Inspect(a)) => commands::baseline::inspect(a),
        Command::Baseline(BaselineCommand::Compare(a)) => commands::baseline::compare(a),
        Command::Rules(a) => commands::rules::run(a),
        Command::Doctor(a) => commands::doctor::run(a),
        Command::Version(a) => commands::version::run(a),
        Command::Completions(a) => commands::completions::run(a),
    }
}

/// Help and version requests go to standard output with exit code 0. Every other parse
/// failure is a usage error: printed on standard error with the class `usage` and exit
/// code 2.
fn report_parse_error(e: &clap::Error) -> u8 {
    match e.kind() {
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
            let text = e.render().to_string();
            match output::write_stdout(text.as_bytes()) {
                Ok(()) => EXIT_OK,
                Err(err) => {
                    output::print_error(&err);
                    err.code
                }
            }
        }
        _ => {
            let rendered = e.render().to_string();
            let (first, rest) = if e.kind() == ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand {
                ("a command is required", rendered.as_str())
            } else {
                let body = rendered.strip_prefix("error: ").unwrap_or(&rendered);
                match body.split_once('\n') {
                    Some((first, rest)) => (first, rest),
                    None => (body, ""),
                }
            };
            output::stderr_line(&format!("error[usage]: {first}"));
            let lines = rest.lines();
            for line in lines {
                if line.trim().is_empty() {
                    continue;
                }
                output::stderr_line(&format!("  {}", line.trim_end()));
            }
            EXIT_OPERATIONAL
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    #[test]
    fn usage_errors_exit_2() {
        assert_eq!(run(args(&["runfoil"])), EXIT_OPERATIONAL);
        assert_eq!(run(args(&["runfoil", "no-such-command"])), EXIT_OPERATIONAL);
        assert_eq!(run(args(&["runfoil", "verify"])), EXIT_OPERATIONAL);
        assert_eq!(
            run(args(&["runfoil", "rules", "--format", "yaml"])),
            EXIT_OPERATIONAL
        );
    }
}
