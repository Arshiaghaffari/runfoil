//! `runfoil completions`.

use clap::CommandFactory;
use clap_complete::{Shell as CompleteShell, generate};

use crate::cli::{Cli, CompletionsArgs, Shell};
use crate::error::{CliError, EXIT_OK};
use crate::output::write_stdout;

/// Prints a completion script for the requested shell.
pub fn run(args: &CompletionsArgs) -> Result<u8, CliError> {
    let shell = match args.shell {
        Shell::Bash => CompleteShell::Bash,
        Shell::Zsh => CompleteShell::Zsh,
        Shell::Fish => CompleteShell::Fish,
    };
    let mut buf = Vec::new();
    generate(shell, &mut Cli::command(), "runfoil", &mut buf);
    write_stdout(&buf)?;
    Ok(EXIT_OK)
}
