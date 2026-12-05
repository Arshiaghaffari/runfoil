//! `runfoil-acceptance`: an offline acceptance runner that drives a given `runfoil` binary
//! as a black box against the packaged acceptance fixtures.
//!
//! It links none of the Runfoil crates and reads nothing from the repository except the
//! `--fixtures` and `--schemas` directories, so it runs the same from a source checkout
//! and from an extracted release archive. See `docs/ACCEPTANCE.md`.
//!
//! Exit codes: 0 every check passed; 1 at least one check failed; 2 usage or environment
//! error (CLI binary missing or not executable, fixtures unreadable, work directory, or the
//! CLI binary changed during the run).

#![forbid(unsafe_code)]

mod checks;
mod cli;
mod harness;
mod jspan;
mod lines;
mod ojson;
mod scan;
mod schema;
mod tamper;
mod util;

use harness::{CHANGED, CheckResult, Ctx, GOOD, LABELS, RENUMBERED};
use ojson::J;
use serde_json::Value;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

const VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "\
Usage: runfoil-acceptance --cli PATH --fixtures DIR [--schemas DIR] [--work DIR] [--keep-work] [--format text|json]

Drives the runfoil binary at PATH as a black box against the acceptance fixtures in DIR
(labels.json, notewell-good.strace, notewell-changed.strace,
notewell-good-renumbered.strace) and reports one PASS/FAIL line per check.

Options:
  --cli PATH        runfoil binary under test (its path is canonicalized and its bytes hashed)
  --fixtures DIR    directory with the acceptance fixtures and labels.json
  --schemas DIR     validate every JSON output against DIR/<kind>.v1.schema.json
  --work DIR        create the private (0700) work directory inside DIR [default: the system temp dir]
  --keep-work       keep the work directory and print its path on standard error
  --format FORMAT   text (default) or json
  -h, --help        print this help
  -V, --version     print the version

Exit codes: 0 every check passed; 1 at least one check failed; 2 usage or environment error.
";

#[derive(Debug, Default)]
struct Args {
    cli: Option<PathBuf>,
    fixtures: Option<PathBuf>,
    schemas: Option<PathBuf>,
    work: Option<PathBuf>,
    keep_work: bool,
    json: bool,
}

enum Parsed {
    Run(Args),
    Help,
    Version,
}

fn parse_args(raw: Vec<OsString>) -> Result<Parsed, String> {
    let mut a = Args::default();
    let mut it = raw.into_iter();
    while let Some(arg) = it.next() {
        let text = arg.to_string_lossy().into_owned();
        let (flag, inline) = match text.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(OsString::from(v))),
            _ => (text.clone(), None),
        };
        let mut value = |name: &str| -> Result<OsString, String> {
            match inline.clone() {
                Some(v) => Ok(v),
                None => it.next().ok_or_else(|| format!("{name} needs a value")),
            }
        };
        match flag.as_str() {
            "-h" | "--help" => return Ok(Parsed::Help),
            "-V" | "--version" => return Ok(Parsed::Version),
            "--cli" => a.cli = Some(PathBuf::from(value("--cli")?)),
            "--fixtures" => a.fixtures = Some(PathBuf::from(value("--fixtures")?)),
            "--schemas" => a.schemas = Some(PathBuf::from(value("--schemas")?)),
            "--work" => a.work = Some(PathBuf::from(value("--work")?)),
            "--keep-work" if inline.is_none() => a.keep_work = true,
            "--format" => match value("--format")?.to_str() {
                Some("text") => a.json = false,
                Some("json") => a.json = true,
                _ => return Err("--format must be text or json".into()),
            },
            _ => return Err(format!("unexpected argument '{text}'")),
        }
    }
    if a.cli.is_none() || a.fixtures.is_none() {
        return Err("--cli and --fixtures are required".into());
    }
    Ok(Parsed::Run(a))
}

fn env_error(msg: &str) -> i32 {
    eprintln!("runfoil-acceptance: error: {msg}");
    2
}

fn main() {
    std::process::exit(real_main());
}

/// Everything that identifies the inputs of a run.
struct Inputs {
    cli_path: PathBuf,
    cli_sha256: String,
    cli_bytes: u64,
    fixtures: PathBuf,
    fixture_files: Vec<(String, String)>,
    labels: Value,
    schemas: Option<PathBuf>,
}

fn prepare(args: &Args) -> Result<Inputs, String> {
    let cli_arg = args.cli.as_deref().unwrap_or(Path::new(""));
    let cli_path = fs::canonicalize(cli_arg)
        .map_err(|e| format!("CLI binary {} not found: {}", cli_arg.display(), e.kind()))?;
    let meta =
        fs::metadata(&cli_path).map_err(|e| format!("cannot stat the CLI binary: {}", e.kind()))?;
    if !meta.is_file() {
        return Err(format!(
            "CLI binary {} is not a regular file",
            cli_path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return Err(format!(
                "CLI binary {} is not executable",
                cli_path.display()
            ));
        }
    }
    let cli_data = util::read_regular(&cli_path, util::BINARY_LIMIT)
        .map_err(|e| format!("cannot read the CLI binary: {}", util::read_error(&e)))?;
    let fx_arg = args.fixtures.as_deref().unwrap_or(Path::new(""));
    let fixtures = fs::canonicalize(fx_arg).map_err(|e| {
        format!(
            "fixtures directory {} not found: {}",
            fx_arg.display(),
            e.kind()
        )
    })?;
    if !fixtures.is_dir() {
        return Err(format!(
            "fixtures path {} is not a directory",
            fixtures.display()
        ));
    }
    let mut fixture_files = Vec::new();
    let mut names = [LABELS, GOOD, CHANGED, RENUMBERED];
    names.sort_unstable();
    let mut labels = Value::Null;
    for name in names {
        let bytes = util::read_regular(&fixtures.join(name), util::INPUT_LIMIT)
            .map_err(|e| format!("fixture {name} is unreadable: {}", util::read_error(&e)))?;
        if name == LABELS {
            labels = serde_json::from_slice(&bytes)
                .map_err(|e| format!("labels.json is not valid JSON: {e}"))?;
        }
        fixture_files.push((name.to_string(), util::sha256_hex(&bytes)));
    }
    let schemas = match &args.schemas {
        None => None,
        Some(dir) => {
            let d = fs::canonicalize(dir).map_err(|e| {
                format!(
                    "schemas directory {} not found: {}",
                    dir.display(),
                    e.kind()
                )
            })?;
            fs::read_dir(&d)
                .map_err(|e| format!("schemas directory is unreadable: {}", e.kind()))?;
            Some(d)
        }
    };
    Ok(Inputs {
        cli_sha256: util::sha256_hex(&cli_data),
        cli_bytes: cli_data.len() as u64,
        cli_path,
        fixtures,
        fixture_files,
        labels,
        schemas,
    })
}

fn real_main() -> i32 {
    let args = match parse_args(std::env::args_os().skip(1).collect()) {
        Ok(Parsed::Run(a)) => a,
        Ok(Parsed::Help) => {
            print!("{USAGE}");
            return 0;
        }
        Ok(Parsed::Version) => {
            println!("runfoil-acceptance {VERSION}");
            return 0;
        }
        Err(e) => {
            eprintln!("runfoil-acceptance: error[usage]: {e}");
            eprint!("{USAGE}");
            return 2;
        }
    };
    let inputs = match prepare(&args) {
        Ok(i) => i,
        Err(e) => return env_error(&e),
    };
    let parent = match &args.work {
        Some(p) => p.clone(),
        None => std::env::temp_dir(),
    };
    let parent = match fs::canonicalize(&parent) {
        Ok(p) => p,
        Err(e) => {
            return env_error(&format!(
                "work directory parent {} is unusable: {}",
                parent.display(),
                e.kind()
            ));
        }
    };
    let mut builder = tempfile::Builder::new();
    builder.prefix("runfoil-acceptance-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let tmp = match builder.tempdir_in(&parent) {
        Ok(t) => t,
        Err(e) => return env_error(&format!("cannot create the work directory: {}", e.kind())),
    };
    if let Some(mode) = util::mode_of(tmp.path())
        && mode != 0o700
    {
        return env_error(&format!("work directory has mode {mode:o}, expected 700"));
    }
    let root = tmp.path().to_path_buf();
    let cli = cli::Cli {
        path: inputs.cli_path.clone(),
        cwd: root.clone(),
    };
    let version_out = cli.run(&["version"]);
    let first_line = version_out
        .stdout_text()
        .lines()
        .find(|l| !l.trim().is_empty())
        .map(|l| l.trim().to_string());
    let cli_version = match (version_out.code, first_line) {
        (Some(0), Some(line)) => line,
        (Some(0), None) => "unavailable (`runfoil version` printed nothing)".to_string(),
        _ => format!("unavailable (`runfoil version`: {})", version_out.status()),
    };
    let mut ctx = match Ctx::new(
        cli,
        inputs.fixtures.clone(),
        root.clone(),
        inputs.labels.clone(),
    ) {
        Ok(c) => c,
        Err(e) => return env_error(&format!("cannot prepare the work directory: {}", e.kind())),
    };
    let cli_version = ctx.clean(&cli_version);
    ctx.run_all();
    let mut results = std::mem::take(&mut ctx.results);
    results.sort_by_key(|r| r.item);
    if let Some(dir) = &inputs.schemas {
        results.extend(schema::validate(dir, &ctx.docs, &ctx.replacements));
    }
    drop(ctx);

    let passed = results.iter().filter(|r| r.passed).count();
    let failed = results.len() - passed;
    if args.json {
        print!(
            "{}",
            render_json(&inputs, &cli_version, &results, passed, failed)
        );
    } else {
        print!(
            "{}",
            render_text(&inputs, &cli_version, &results, passed, failed)
        );
    }
    if args.keep_work {
        let kept = tmp.keep();
        eprintln!("runfoil-acceptance: kept work directory {}", kept.display());
    } else if let Err(e) = tmp.close() {
        eprintln!(
            "runfoil-acceptance: warning: could not remove the work directory: {}",
            e.kind()
        );
    }
    // The digest in the report must identify the binary that actually ran.
    let after =
        util::read_regular(&inputs.cli_path, util::BINARY_LIMIT).map(|b| util::sha256_hex(&b));
    if after.as_deref().ok() != Some(inputs.cli_sha256.as_str()) {
        return env_error(
            "the CLI binary changed or became unreadable during the run; the reported sha256 does not identify what ran",
        );
    }
    if failed == 0 { 0 } else { 1 }
}

fn render_text(
    inputs: &Inputs,
    cli_version: &str,
    results: &[CheckResult],
    passed: usize,
    failed: usize,
) -> String {
    let mut out = String::new();
    out.push_str(&format!("runfoil-acceptance {VERSION}\n"));
    out.push_str(&format!(
        "cli: {} sha256 {} bytes {}\n",
        inputs.cli_path.display(),
        inputs.cli_sha256,
        inputs.cli_bytes
    ));
    out.push_str(&format!("cli version: {cli_version}\n"));
    for r in results {
        match (&r.passed, &r.reason) {
            (true, _) => out.push_str(&format!("PASS {} {}\n", r.id, r.description)),
            (false, reason) => out.push_str(&format!(
                "FAIL {} {}: {}\n",
                r.id,
                r.description,
                reason.as_deref().unwrap_or("failed")
            )),
        }
    }
    out.push_str(&format!("summary: {passed} passed, {failed} failed\n"));
    out
}

fn render_json(
    inputs: &Inputs,
    cli_version: &str,
    results: &[CheckResult],
    passed: usize,
    failed: usize,
) -> String {
    let checks: Vec<J> = results
        .iter()
        .map(|r| {
            let evidence = if r.passed {
                r.evidence.clone()
            } else {
                format!("FAIL: {}", r.reason.as_deref().unwrap_or("failed"))
            };
            J::Obj(vec![
                ("id", J::s(r.id.clone())),
                ("item", J::Num(u64::from(r.item))),
                ("status", J::s(if r.passed { "PASS" } else { "FAIL" })),
                ("description", J::s(r.description.clone())),
                ("evidence", J::s(evidence)),
            ])
        })
        .collect();
    let fixtures: Vec<J> = inputs
        .fixture_files
        .iter()
        .map(|(f, h)| J::Obj(vec![("file", J::s(f.clone())), ("sha256", J::s(h.clone()))]))
        .collect();
    let doc = J::Obj(vec![
        ("format", J::s("runfoil-acceptance")),
        ("format_version", J::Num(1)),
        (
            "cli",
            J::Obj(vec![
                ("path", J::s(inputs.cli_path.display().to_string())),
                ("sha256", J::s(inputs.cli_sha256.clone())),
                ("bytes", J::Num(inputs.cli_bytes)),
                ("version", J::s(cli_version)),
            ]),
        ),
        ("fixtures", J::Arr(fixtures)),
        ("checks", J::Arr(checks)),
        (
            "summary",
            J::Obj(vec![
                ("passed", J::Num(passed as u64)),
                ("failed", J::Num(failed as u64)),
            ]),
        ),
    ]);
    ojson::to_pretty(&doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    #[test]
    fn argument_parsing() {
        let Parsed::Run(a) = parse_args(os(&[
            "--cli",
            "bin/runfoil",
            "--fixtures=fx",
            "--schemas",
            "s",
            "--keep-work",
            "--format",
            "json",
        ]))
        .unwrap() else {
            panic!("expected a run")
        };
        assert_eq!(a.cli.as_deref(), Some(Path::new("bin/runfoil")));
        assert_eq!(a.fixtures.as_deref(), Some(Path::new("fx")));
        assert_eq!(a.schemas.as_deref(), Some(Path::new("s")));
        assert!(a.keep_work && a.json);
        assert!(parse_args(os(&["--cli", "x"])).is_err());
        assert!(parse_args(os(&["--cli", "x", "--fixtures", "y", "--format", "xml"])).is_err());
        assert!(parse_args(os(&["--cli", "x", "--fixtures", "y", "--bogus"])).is_err());
        assert!(parse_args(os(&["--cli"])).is_err());
        assert!(matches!(parse_args(os(&["--help"])), Ok(Parsed::Help)));
    }

    #[test]
    fn text_rendering_follows_the_contract() {
        let inputs = Inputs {
            cli_path: PathBuf::from("/x/runfoil"),
            cli_sha256: "ab".repeat(32),
            cli_bytes: 10,
            fixtures: PathBuf::from("/fx"),
            fixture_files: vec![("labels.json".into(), "00".repeat(32))],
            labels: Value::Null,
            schemas: None,
        };
        let results = vec![
            CheckResult {
                id: "M1-A".into(),
                item: 1,
                passed: true,
                description: "does a".into(),
                evidence: "ev".into(),
                reason: None,
            },
            CheckResult {
                id: "M2-B".into(),
                item: 2,
                passed: false,
                description: "does b".into(),
                evidence: String::new(),
                reason: Some("broke".into()),
            },
        ];
        let text = render_text(&inputs, "runfoil 9", &results, 1, 1);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], format!("runfoil-acceptance {VERSION}"));
        assert_eq!(
            lines[1],
            format!("cli: /x/runfoil sha256 {} bytes 10", "ab".repeat(32))
        );
        assert_eq!(lines[2], "cli version: runfoil 9");
        assert_eq!(lines[3], "PASS M1-A does a");
        assert_eq!(lines[4], "FAIL M2-B does b: broke");
        assert_eq!(lines[5], "summary: 1 passed, 1 failed");
        let v: Value =
            serde_json::from_str(&render_json(&inputs, "runfoil 9", &results, 1, 1)).unwrap();
        assert_eq!(v["format"], "runfoil-acceptance");
        assert_eq!(v["format_version"], 1);
        assert_eq!(v["cli"]["bytes"], 10);
        assert_eq!(v["fixtures"][0]["file"], "labels.json");
        assert_eq!(v["checks"][1]["status"], "FAIL");
        assert_eq!(v["checks"][1]["item"], 2);
        assert_eq!(v["summary"]["failed"], 1);
        let raw = render_json(&inputs, "runfoil 9", &results, 1, 1);
        let order = [
            "\"id\"",
            "\"item\"",
            "\"status\"",
            "\"description\"",
            "\"evidence\"",
        ];
        let pos: Vec<usize> = order.iter().map(|k| raw.find(k).unwrap()).collect();
        assert!(pos.windows(2).all(|w| w[0] < w[1]), "{raw}");
        assert!(raw.starts_with(
            "{\n  \"format\": \"runfoil-acceptance\",\n  \"format_version\": 1,\n  \"cli\": {"
        ));
    }
}
