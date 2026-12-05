//! `runfoil`: evidence-first Linux runtime diagnostics and defensive investigation.
//!
//! The binary is a thin layer over the Runfoil libraries: it maps arguments to library
//! calls, writes outputs with the safe-output contract and maps errors to the exit codes in
//! `docs/CLI_REFERENCE.md`. Parsing, verification, analysis and rendering live in the
//! libraries.
#![forbid(unsafe_code)]

mod app;
mod cli;
mod clock;
mod commands;
mod error;
mod load;
mod output;

use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(app::run(std::env::args_os()))
}
