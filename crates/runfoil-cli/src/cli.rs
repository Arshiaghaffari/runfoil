//! Command-line grammar (clap derive). Parsing only: every command's behavior lives in
//! [`crate::commands`].
//!
//! Field doc comments are the `--help` text verbatim (docs/CLI_REFERENCE.md is checked
//! against it), so they contain literal `<tmp>` and `[USER]` that are not rustdoc markup.
#![allow(rustdoc::invalid_html_tags, rustdoc::broken_intra_doc_links)]

use std::ffi::OsString;
use std::path::PathBuf;

use clap::{Args, ColorChoice, Parser, Subcommand, ValueEnum};
use runfoil_compare::NormalizationOptions;

/// Upper bound accepted for `--max-input-bytes` and `--max-trace-bytes` (64 GiB).
pub const MAX_INPUT_BYTES_CAP: u64 = 64 * 1024 * 1024 * 1024;
/// Upper bound accepted for `--max-events` (100 million).
pub const MAX_EVENTS_CAP: u64 = 100_000_000;
/// Upper bound accepted for `--max-line-bytes` (16 MiB).
pub const MAX_LINE_BYTES_CAP: u64 = 16 * 1024 * 1024;
/// Upper bound accepted for `--timeout` (30 days, in seconds).
pub const MAX_TIMEOUT_SECS: u64 = 30 * 24 * 60 * 60;
/// Upper bound accepted for `--max-evidence-bytes`: the analysis read limit
/// ([`runfoil_evidence::DEFAULT_MAX_EVIDENCE_BYTES`], 1 GiB) minus a 1 MiB margin, so that
/// evidence written within the budget is always readable by the analysis commands.
pub const MAX_EVIDENCE_BYTES_CAP: u64 = runfoil_evidence::DEFAULT_MAX_EVIDENCE_BYTES - 1024 * 1024;

const EXIT_CODES_HELP: &str = "\
Exit codes:
  0  success; no differences; verification passed
  1  differences or baseline deviations found (diff, baseline compare, fingerprint --compare)
  2  usage or operational error (bad arguments, unreadable input, refused overwrite)
  3  verification failed, or analysis refused unverified/invalid evidence
  4  capture stopped early (timeout, output limit, interrupt) or tracer failed;
     partial evidence written
  5  tracer unavailable, ptrace denied, or launch failed; no evidence written
The traced program's own exit status is never Runfoil's exit code.";

/// Runfoil command line.
#[derive(Debug, Parser)]
#[command(
    name = "runfoil",
    version,
    about = "Evidence-first Linux runtime diagnostics and defensive investigation",
    long_about = "Evidence-first Linux runtime diagnostics and defensive investigation.\n\n\
                  Runfoil imports strace output (or captures it live) into versioned, redacted \
                  evidence with a detached SHA-256 manifest, verifies it, and derives runtime \
                  state, process/resource graphs, rule-based findings and diagnoses, semantic \
                  diffs, fingerprints, explicit baselines, reports and a native JSONL export.",
    after_help = EXIT_CODES_HELP,
    color = ColorChoice::Never,
    arg_required_else_help = true,
    max_term_width = 100
)]
pub struct Cli {
    /// Command to run.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run a program under strace and write redacted evidence plus its manifest
    Capture(CaptureArgs),
    /// Import existing trace output as evidence
    #[command(subcommand)]
    Import(ImportCommand),
    /// Show the capture summary, accounting and processes, or one event
    Inspect(InspectArgs),
    /// Verify evidence against its detached manifest (integrity, structure, completeness)
    Verify(VerifyArgs),
    /// Rank rule-based findings and diagnoses with their supporting events
    Diagnose(DiagnoseArgs),
    /// Write an investigation report (Markdown, text, static HTML or JSON)
    Report(ReportArgs),
    /// Write the native JSONL export (runfoil-export/1)
    Export(ExportArgs),
    /// Write the process/resource graph (JSON or Graphviz DOT)
    Graph(GraphArgs),
    /// Compare two captures behavior by behavior (exit 1 when they differ)
    Diff(DiffArgs),
    /// Compute a behavioral fingerprint, optionally comparing it with another
    Fingerprint(FingerprintArgs),
    /// Create, inspect and compare explicit baselines
    #[command(subcommand)]
    Baseline(BaselineCommand),
    /// List the rule catalog (runfoil-rules/1)
    Rules(RulesArgs),
    /// Report platform and live-capture readiness (never changes host settings)
    Doctor(DoctorArgs),
    /// Show the tool version and every format, profile and algorithm version
    Version(VersionArgs),
    /// Print a shell completion script
    Completions(CompletionsArgs),
}

/// `text` or `json` output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum TextJson {
    /// Human-readable text.
    #[default]
    Text,
    /// Machine-readable JSON.
    Json,
}

/// Report output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum ReportFormat {
    /// Markdown investigation report.
    #[default]
    Markdown,
    /// Terminal text.
    Text,
    /// Static HTML (no scripts, no remote assets).
    Html,
    /// Report JSON (runfoil-report/1).
    Json,
}

/// Export formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum ExportFormat {
    /// Native JSONL (runfoil-export/1).
    #[default]
    Jsonl,
}

/// Graph formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum GraphFormat {
    /// runfoil-graph/1 JSON.
    #[default]
    Json,
    /// Graphviz DOT.
    Dot,
}

/// Shells with completion support.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Shell {
    /// GNU Bash.
    Bash,
    /// Z shell.
    Zsh,
    /// fish.
    Fish,
}

/// Evidence input of an analysis command.
#[derive(Debug, Clone, Args)]
pub struct EvidenceArgs {
    /// Evidence file (runfoil-evidence/1)
    #[arg(value_name = "EVIDENCE")]
    pub evidence: PathBuf,
    /// Manifest to verify the evidence against [default: EVIDENCE.manifest.json]
    #[arg(long, value_name = "PATH")]
    pub manifest: Option<PathBuf>,
    /// Analyze evidence that has no manifest; it is labeled UNVERIFIED on standard error, in
    /// text, Markdown, HTML and DOT output, and in the verification fields of report,
    /// export and inspect JSON
    #[arg(long)]
    pub allow_unverified: bool,
}

/// Normalization options of the runfoil-norm/1 profile.
#[derive(Debug, Clone, Copy, Default, Args)]
pub struct NormArgs {
    /// Keep temporary paths verbatim (default: random-looking tokens become <tmp>)
    #[arg(long)]
    pub keep_temp_paths: bool,
    /// Treat how often a behavior occurred as significant (default: ignore multiplicity)
    #[arg(long)]
    pub count_multiplicity: bool,
}

impl NormArgs {
    /// The normalization options these flags select.
    pub fn options(&self) -> NormalizationOptions {
        NormalizationOptions {
            keep_temp_paths: self.keep_temp_paths,
            count_multiplicity: self.count_multiplicity,
        }
    }
}

/// `runfoil capture`.
#[derive(Debug, Args)]
#[command(
    after_help = "The program and its arguments follow `--` and are passed without a shell. \
                  Exit codes: 0 capture complete; 4 stopped early (timeout, output limit, \
                  interrupt) or tracer failed, partial evidence written; 5 tracer \
                  unavailable, ptrace denied or launch failed, no evidence written; 2 \
                  operational error. The traced program's exit status is reported on \
                  standard error and in capture.live.child_exit, never as Runfoil's exit code."
)]
pub struct CaptureArgs {
    /// Evidence file to write; the manifest is written next to it as EVIDENCE.manifest.json
    #[arg(short = 'o', long = "output", value_name = "EVIDENCE")]
    pub output: PathBuf,
    /// Stop the capture after SECS seconds of wall time (exit 4, partial evidence)
    #[arg(long, value_name = "SECS",
          value_parser = clap::value_parser!(u64).range(1..=MAX_TIMEOUT_SECS))]
    pub timeout: Option<u64>,
    /// Stop the capture once the raw trace exceeds N bytes [default: 268435456]
    #[arg(long, value_name = "N",
          value_parser = clap::value_parser!(u64).range(1..=MAX_INPUT_BYTES_CAP))]
    pub max_trace_bytes: Option<u64>,
    /// Stop storing events before the evidence would exceed N bytes; the evidence is then marked truncated [default: 805306368]
    #[arg(long, value_name = "N",
          value_parser = clap::value_parser!(u64).range(1..=MAX_EVIDENCE_BYTES_CAP))]
    pub max_evidence_bytes: Option<u64>,
    /// Tracer to use: a path, or a name searched in the absolute PATH entries [default: strace]
    #[arg(long, value_name = "PATH")]
    pub strace: Option<PathBuf>,
    /// Replace an existing evidence file and manifest
    #[arg(long)]
    pub force: bool,
    /// Also redact home-directory user names in paths (/home/<user>/ -> /home/[USER]/)
    #[arg(long)]
    pub redact_home: bool,
    /// Program to run and its arguments (after `--`)
    #[arg(last = true, required = true, num_args = 1.., value_name = "PROGRAM")]
    pub command: Vec<OsString>,
}

/// `runfoil import`.
#[derive(Debug, Subcommand)]
pub enum ImportCommand {
    /// Import strace text output (ideally `strace -f -ttt -T -y`) as evidence plus manifest
    Strace(ImportStraceArgs),
}

/// `runfoil import strace`.
#[derive(Debug, Args)]
pub struct ImportStraceArgs {
    /// strace text output to import
    #[arg(value_name = "INPUT")]
    pub input: PathBuf,
    /// Evidence file to write; the manifest is written next to it as EVIDENCE.manifest.json
    #[arg(short = 'o', long = "output", value_name = "EVIDENCE")]
    pub output: PathBuf,
    /// Replace an existing evidence file and manifest
    #[arg(long)]
    pub force: bool,
    /// Also redact home-directory user names in paths (/home/<user>/ -> /home/[USER]/)
    #[arg(long)]
    pub redact_home: bool,
    /// Read at most N input bytes; the evidence is then marked truncated [default: 268435456]
    #[arg(long, value_name = "N",
          value_parser = clap::value_parser!(u64).range(1..=MAX_INPUT_BYTES_CAP))]
    pub max_input_bytes: Option<u64>,
    /// Store at most N events; the evidence is then marked truncated [default: 2000000]
    #[arg(long, value_name = "N",
          value_parser = clap::value_parser!(u64).range(1..=MAX_EVENTS_CAP))]
    pub max_events: Option<u64>,
    /// Drop (and count) input lines longer than N bytes [default: 65536]
    #[arg(long, value_name = "N",
          value_parser = clap::value_parser!(u64).range(1..=MAX_LINE_BYTES_CAP))]
    pub max_line_bytes: Option<u64>,
    /// Stop storing events before the evidence would exceed N bytes; the evidence is then marked truncated [default: 805306368]
    #[arg(long, value_name = "N",
          value_parser = clap::value_parser!(u64).range(1..=MAX_EVIDENCE_BYTES_CAP))]
    pub max_evidence_bytes: Option<u64>,
}

/// `runfoil inspect`.
#[derive(Debug, Args)]
pub struct InspectArgs {
    /// Evidence input.
    #[command(flatten)]
    pub input: EvidenceArgs,
    /// Output format
    #[arg(long, value_enum, default_value_t = TextJson::Text)]
    pub format: TextJson,
    /// Show one event, by ID (eN) or qualified reference (CAPTURE_ID:eN)
    #[arg(long, value_name = "ID")]
    pub event: Option<String>,
    /// Raw trace the evidence was imported from: after its SHA-256 matches
    /// capture.source.sha256, print the event's exact source line(s) (requires --event)
    #[arg(long, value_name = "RAW_INPUT", requires = "event")]
    pub source: Option<PathBuf>,
}

/// `runfoil verify`.
#[derive(Debug, Args)]
#[command(after_help = "Exit codes: 0 pass; 3 verification failed; 2 an input could not be read.")]
pub struct VerifyArgs {
    /// Evidence file (runfoil-evidence/1)
    #[arg(value_name = "EVIDENCE")]
    pub evidence: PathBuf,
    /// Manifest to verify against [default: EVIDENCE.manifest.json]
    #[arg(long, value_name = "PATH")]
    pub manifest: Option<PathBuf>,
    /// Output format (json is runfoil-verify/1)
    #[arg(long, value_enum, default_value_t = TextJson::Text)]
    pub format: TextJson,
}

/// `runfoil diagnose`.
#[derive(Debug, Args)]
pub struct DiagnoseArgs {
    /// Evidence input.
    #[command(flatten)]
    pub input: EvidenceArgs,
    /// Output format (json is runfoil-diagnosis/1)
    #[arg(long, value_enum, default_value_t = TextJson::Text)]
    pub format: TextJson,
}

/// `-o FILE` and `--force` of commands that can write a file.
#[derive(Debug, Clone, Args)]
pub struct OutputArgs {
    /// Write to FILE instead of standard output
    #[arg(short = 'o', long = "output", value_name = "FILE")]
    pub output: Option<PathBuf>,
    /// Replace an existing output file
    #[arg(long, requires = "output")]
    pub force: bool,
}

/// `runfoil report`.
#[derive(Debug, Args)]
pub struct ReportArgs {
    /// Evidence input.
    #[command(flatten)]
    pub input: EvidenceArgs,
    /// Report format
    #[arg(long, value_enum, default_value_t = ReportFormat::Markdown)]
    pub format: ReportFormat,
    /// Baseline (runfoil-baseline/1) to compare this capture with in the report
    #[arg(long, value_name = "BASELINE")]
    pub baseline: Option<PathBuf>,
    /// Output file.
    #[command(flatten)]
    pub out: OutputArgs,
}

/// `runfoil export`.
#[derive(Debug, Args)]
pub struct ExportArgs {
    /// Evidence input.
    #[command(flatten)]
    pub input: EvidenceArgs,
    /// Export format
    #[arg(long, value_enum, default_value_t = ExportFormat::Jsonl)]
    pub format: ExportFormat,
    /// Output file.
    #[command(flatten)]
    pub out: OutputArgs,
}

/// `runfoil graph`.
#[derive(Debug, Args)]
pub struct GraphArgs {
    /// Evidence input.
    #[command(flatten)]
    pub input: EvidenceArgs,
    /// Graph format (json is runfoil-graph/1)
    #[arg(long, value_enum, default_value_t = GraphFormat::Json)]
    pub format: GraphFormat,
    /// Output file.
    #[command(flatten)]
    pub out: OutputArgs,
}

/// `runfoil diff`.
#[derive(Debug, Args)]
#[command(after_help = "Exit codes: 0 no differences; 1 differences found; 2 or 3 on errors.")]
pub struct DiffArgs {
    /// Left (reference) evidence file
    #[arg(value_name = "LEFT")]
    pub left: PathBuf,
    /// Right (compared) evidence file
    #[arg(value_name = "RIGHT")]
    pub right: PathBuf,
    /// Manifest of LEFT [default: LEFT.manifest.json]
    #[arg(long, value_name = "PATH")]
    pub left_manifest: Option<PathBuf>,
    /// Manifest of RIGHT [default: RIGHT.manifest.json]
    #[arg(long, value_name = "PATH")]
    pub right_manifest: Option<PathBuf>,
    /// Analyze evidence that has no manifest; it is labeled UNVERIFIED on standard error, in
    /// text, Markdown, HTML and DOT output, and in the verification fields of report,
    /// export and inspect JSON
    #[arg(long)]
    pub allow_unverified: bool,
    /// Output format (json is runfoil-diff/1)
    #[arg(long, value_enum, default_value_t = TextJson::Text)]
    pub format: TextJson,
    /// Normalization options.
    #[command(flatten)]
    pub norm: NormArgs,
}

/// `runfoil fingerprint`.
#[derive(Debug, Args)]
#[command(
    after_help = "OTHER is another evidence file or a saved fingerprint (runfoil-fingerprint/1). \
                  Exit codes: 0 fingerprint computed or equal; 1 --compare differs; 2 or 3 on \
                  errors."
)]
pub struct FingerprintArgs {
    /// Evidence input.
    #[command(flatten)]
    pub input: EvidenceArgs,
    /// Compare with OTHER: an evidence file or a fingerprint document
    #[arg(long, value_name = "OTHER")]
    pub compare: Option<PathBuf>,
    /// Manifest of OTHER when it is evidence [default: OTHER.manifest.json]
    #[arg(long, value_name = "PATH", requires = "compare")]
    pub compare_manifest: Option<PathBuf>,
    /// Output format (json is runfoil-fingerprint/1, or runfoil-fingerprint-comparison/1 with --compare)
    #[arg(long, value_enum, default_value_t = TextJson::Text)]
    pub format: TextJson,
    /// Normalization options.
    #[command(flatten)]
    pub norm: NormArgs,
}

/// `runfoil baseline`.
#[derive(Debug, Subcommand)]
pub enum BaselineCommand {
    /// Create a baseline from explicitly chosen, verified evidence files
    Create(BaselineCreateArgs),
    /// Check a baseline's content digest and summarize it
    Inspect(BaselineInspectArgs),
    /// Compare a capture with a baseline (exit 1 when deviations are found)
    Compare(BaselineCompareArgs),
}

/// `runfoil baseline create`.
#[derive(Debug, Args)]
#[command(
    after_help = "Every EVIDENCE must verify against its EVIDENCE.manifest.json: baselines \
                  accept only verified evidence. A baseline records what its sources showed; \
                  it is not proof that they were good."
)]
pub struct BaselineCreateArgs {
    /// Baseline file to write (runfoil-baseline/1)
    #[arg(short = 'o', long = "output", value_name = "BASELINE")]
    pub output: PathBuf,
    /// Known-good evidence files (at most 256)
    #[arg(value_name = "EVIDENCE", required = true, num_args = 1..)]
    pub evidence: Vec<PathBuf>,
    /// Baseline name (at most 128 bytes) [default: the output file stem, else "baseline"]
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,
    /// Replace an existing baseline file
    #[arg(long)]
    pub force: bool,
    /// Normalization options.
    #[command(flatten)]
    pub norm: NormArgs,
}

/// `runfoil baseline inspect`.
#[derive(Debug, Args)]
pub struct BaselineInspectArgs {
    /// Baseline file (runfoil-baseline/1)
    #[arg(value_name = "BASELINE")]
    pub baseline: PathBuf,
    /// Output format (json is runfoil-baseline-inspection/1)
    #[arg(long, value_enum, default_value_t = TextJson::Text)]
    pub format: TextJson,
}

/// `runfoil baseline compare`.
#[derive(Debug, Args)]
#[command(
    after_help = "The baseline's own normalization options are used. Exit codes: 0 no \
                  deviations; 1 deviations found; 2 or 3 on errors."
)]
pub struct BaselineCompareArgs {
    /// Baseline file (runfoil-baseline/1)
    #[arg(value_name = "BASELINE")]
    pub baseline: PathBuf,
    /// Evidence input.
    #[command(flatten)]
    pub input: EvidenceArgs,
    /// Output format (json is runfoil-baseline-comparison/1)
    #[arg(long, value_enum, default_value_t = TextJson::Text)]
    pub format: TextJson,
}

/// `runfoil rules`.
#[derive(Debug, Args)]
pub struct RulesArgs {
    /// Output format (json is runfoil-rules/1)
    #[arg(long, value_enum, default_value_t = TextJson::Text)]
    pub format: TextJson,
}

/// `runfoil doctor`.
#[derive(Debug, Args)]
#[command(
    after_help = "Doctor only reads host state (tracer version, Yama ptrace_scope, seccomp \
                  status) and never changes it. It exits 0 even when live capture is \
                  unsupported; the status is in its output."
)]
pub struct DoctorArgs {
    /// Output format (json is runfoil-doctor/1)
    #[arg(long, value_enum, default_value_t = TextJson::Text)]
    pub format: TextJson,
    /// Tracer to probe: a path, or a name searched in the absolute PATH entries [default: strace]
    #[arg(long, value_name = "PATH")]
    pub strace: Option<PathBuf>,
}

/// `runfoil version`.
#[derive(Debug, Args)]
pub struct VersionArgs {
    /// Output format (json is runfoil-version/1)
    #[arg(long, value_enum, default_value_t = TextJson::Text)]
    pub format: TextJson,
}

/// `runfoil completions`.
#[derive(Debug, Args)]
pub struct CompletionsArgs {
    /// Shell to generate the completion script for
    #[arg(value_enum, value_name = "SHELL")]
    pub shell: Shell,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn grammar_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn capture_requires_the_separator() {
        assert!(Cli::try_parse_from(["runfoil", "capture", "-o", "e.json", "/bin/true"]).is_err());
        let cli = Cli::try_parse_from(["runfoil", "capture", "-o", "e.json", "--", "/bin/x", "-v"])
            .unwrap();
        match cli.command {
            Command::Capture(a) => {
                assert_eq!(
                    a.command,
                    vec![OsString::from("/bin/x"), OsString::from("-v")]
                );
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn limit_ranges() {
        let ok = |v: &str| {
            Cli::try_parse_from([
                "runfoil",
                "import",
                "strace",
                "i",
                "-o",
                "o",
                "--max-line-bytes",
                v,
            ])
            .is_ok()
        };
        assert!(ok("1"));
        assert!(ok(&MAX_LINE_BYTES_CAP.to_string()));
        assert!(!ok("0"));
        assert!(!ok(&(MAX_LINE_BYTES_CAP + 1).to_string()));
        assert!(!ok("-1"));
    }

    #[test]
    fn evidence_budget_range() {
        let ok = |cmd: &[&str], v: &str| {
            let mut args = cmd.to_vec();
            args.extend(["--max-evidence-bytes", v]);
            Cli::try_parse_from(args).is_ok()
        };
        let import: &[&str] = &["runfoil", "import", "strace", "i", "-o", "o"];
        let capture_head: &[&str] = &["runfoil", "capture", "-o", "o"];
        for v in ["1", &MAX_EVIDENCE_BYTES_CAP.to_string()] {
            assert!(ok(import, v), "{v}");
        }
        for v in ["0", &(MAX_EVIDENCE_BYTES_CAP + 1).to_string(), "-1"] {
            assert!(!ok(import, v), "{v}");
        }
        let cli = Cli::try_parse_from(
            [
                capture_head,
                &["--max-evidence-bytes", "4096", "--", "/bin/x"],
            ]
            .concat(),
        )
        .unwrap();
        match cli.command {
            Command::Capture(a) => assert_eq!(a.max_evidence_bytes, Some(4096)),
            other => panic!("{other:?}"),
        }
        assert_eq!(MAX_EVIDENCE_BYTES_CAP, (1 << 30) - (1 << 20));
        // The documented default is the library default, which is below the cap.
        let default = runfoil_core::limits::ParseLimits::default().max_evidence_bytes;
        assert_eq!(default, 805_306_368);
        assert!(default <= MAX_EVIDENCE_BYTES_CAP);
    }

    #[test]
    fn source_requires_event() {
        assert!(Cli::try_parse_from(["runfoil", "inspect", "e.json", "--source", "raw"]).is_err());
        assert!(
            Cli::try_parse_from([
                "runfoil", "inspect", "e.json", "--source", "raw", "--event", "e1"
            ])
            .is_ok()
        );
    }

    #[test]
    fn norm_flags_map_to_options() {
        let n = NormArgs {
            keep_temp_paths: true,
            count_multiplicity: false,
        };
        assert!(n.options().keep_temp_paths);
        assert!(!n.options().count_multiplicity);
    }
}
