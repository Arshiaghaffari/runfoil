//! `runfoil doctor`.
//!
//! Reports platform, tracer and ptrace-policy readiness for live capture. It only reads
//! host state through [`runfoil_capture::probe_tracer`] and never changes it. The exit code
//! is 0 whatever the readiness; the status is part of the output.

use std::fmt::Write as _;

use runfoil_capture::{TracerProbe, probe_tracer};
use runfoil_core::text::sanitize_terminal;
use runfoil_core::version::{TOOL_NAME, TOOL_VERSION};
use serde::Serialize;

use crate::cli::{DoctorArgs, TextJson};
use crate::error::{CliError, EXIT_OK};
use crate::output::{json_bytes, write_stdout};

/// Format name of `runfoil doctor --format json`.
pub const DOCTOR_FORMAT: &str = "runfoil-doctor";
/// Format version of `runfoil doctor --format json`.
pub const DOCTOR_FORMAT_VERSION: u32 = 1;

/// Live-capture readiness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureStatus {
    /// Linux, and a usable tracer was found; nothing known blocks ptrace.
    Ready,
    /// A capture can run, but host policy may block it or limit cleanup.
    Degraded,
    /// Live capture cannot run here (not Linux, no usable tracer, or ptrace disabled).
    Unavailable,
}

/// Live-capture section of the doctor report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CaptureReadiness {
    /// Overall status.
    pub status: CaptureStatus,
    /// Fixed-template reasons for a status other than `ready`.
    pub reasons: Vec<String>,
}

/// `runfoil-doctor/1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorReport {
    /// Always [`DOCTOR_FORMAT`].
    pub format: &'static str,
    /// Always [`DOCTOR_FORMAT_VERSION`].
    pub format_version: u32,
    /// Tool name.
    pub tool: &'static str,
    /// Tool version.
    pub version: &'static str,
    /// Offline import, verification and analysis are supported on every platform.
    pub offline_analysis_supported: bool,
    /// Live-capture readiness.
    pub capture: CaptureReadiness,
    /// Tracer and host-policy probe (read-only).
    pub probe: TracerProbe,
    /// Always false: doctor never changes host settings.
    pub host_settings_changed: bool,
}

/// Derives the capture readiness from a probe.
pub fn readiness(p: &TracerProbe) -> CaptureReadiness {
    let mut blockers = Vec::new();
    let mut concerns = Vec::new();
    if p.os != "linux" {
        blockers.push("live capture with strace requires Linux".to_string());
    }
    if p.path.is_none() {
        blockers.push("no tracer was found".to_string());
    } else if !p.usable {
        blockers.push("the tracer is not usable".to_string());
    } else if !p.supports_kill_on_exit {
        concerns.push(
            "the tracer does not support --kill-on-exit; cleanup is limited to the capture's \
             process group"
                .to_string(),
        );
    }
    match p.yama_ptrace_scope {
        Some(3) => blockers.push("Yama ptrace_scope 3 disables ptrace".to_string()),
        Some(2) => concerns.push(
            "Yama ptrace_scope 2 requires CAP_SYS_PTRACE; unprivileged capture will fail"
                .to_string(),
        ),
        _ => {}
    }
    if p.seccomp_mode == Some(2) {
        concerns.push("a seccomp filter is active and may block ptrace".to_string());
    }
    let status = if !blockers.is_empty() {
        CaptureStatus::Unavailable
    } else if !concerns.is_empty() {
        CaptureStatus::Degraded
    } else {
        CaptureStatus::Ready
    };
    blockers.extend(concerns);
    CaptureReadiness {
        status,
        reasons: blockers,
    }
}

/// Probes and prints readiness. Always exit 0.
pub fn run(args: &DoctorArgs) -> Result<u8, CliError> {
    let probe = probe_tracer(args.strace.as_deref());
    let report = DoctorReport {
        format: DOCTOR_FORMAT,
        format_version: DOCTOR_FORMAT_VERSION,
        tool: TOOL_NAME,
        version: TOOL_VERSION,
        offline_analysis_supported: true,
        capture: readiness(&probe),
        probe,
        host_settings_changed: false,
    };
    let bytes = match args.format {
        TextJson::Json => json_bytes(&report)?,
        TextJson::Text => render_text(&report).into_bytes(),
    };
    write_stdout(&bytes)?;
    Ok(EXIT_OK)
}

fn status_word(s: CaptureStatus) -> &'static str {
    match s {
        CaptureStatus::Ready => "ready",
        CaptureStatus::Degraded => "degraded",
        CaptureStatus::Unavailable => "unavailable",
    }
}

/// Text rendering. Every probe string is sanitized.
pub fn render_text(r: &DoctorReport) -> String {
    let t = |s: &str| sanitize_terminal(s);
    let p = &r.probe;
    let mut o = String::new();
    let _ = writeln!(o, "{} {} doctor", r.tool, r.version);
    let _ = writeln!(o, "platform          {} {}", t(&p.os), t(&p.arch));
    let _ = writeln!(
        o,
        "offline analysis  supported (import, verify, inspect, diagnose, report, export, \
         graph, diff, fingerprint, baseline)"
    );
    let _ = writeln!(
        o,
        "live capture      {}",
        status_word(r.capture.status).to_uppercase()
    );
    for reason in &r.capture.reasons {
        let _ = writeln!(o, "                  - {}", t(reason));
    }
    let _ = writeln!(
        o,
        "tracer            {}",
        p.path
            .as_deref()
            .map(t)
            .unwrap_or_else(|| "not found".into())
    );
    let _ = writeln!(
        o,
        "tracer version    {}",
        p.version.as_deref().map(t).unwrap_or_else(|| "-".into())
    );
    let kill_on_exit = match (p.path.is_some(), p.supports_kill_on_exit) {
        (false, _) => "not checked",
        (true, true) => "supported",
        (true, false) => "not supported",
    };
    let _ = writeln!(
        o,
        "usable            {}; --kill-on-exit {kill_on_exit}",
        if p.usable { "yes" } else { "no" },
    );
    let _ = writeln!(
        o,
        "yama ptrace_scope {}",
        p.yama_ptrace_scope
            .map(|v| v.to_string())
            .unwrap_or_else(|| "not present or not readable".into())
    );
    let _ = writeln!(
        o,
        "seccomp mode      {}",
        p.seccomp_mode
            .map(|v| v.to_string())
            .unwrap_or_else(|| "not available".into())
    );
    if !p.notes.is_empty() {
        let _ = writeln!(o, "notes");
        for n in &p.notes {
            let _ = writeln!(o, "  - {}", t(n));
        }
    }
    let _ = writeln!(o, "host settings     not changed (doctor only reads them)");
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(os: &str, usable: bool, yama: Option<u8>) -> TracerProbe {
        TracerProbe {
            path: usable.then(|| "/usr/bin/strace".to_string()),
            version: None,
            supports_kill_on_exit: true,
            usable,
            yama_ptrace_scope: yama,
            seccomp_mode: None,
            os: os.to_string(),
            arch: "x86_64".to_string(),
            notes: Vec::new(),
        }
    }

    #[test]
    fn readiness_states() {
        assert_eq!(
            readiness(&probe("linux", true, Some(1))).status,
            CaptureStatus::Ready
        );
        assert_eq!(
            readiness(&probe("linux", true, Some(2))).status,
            CaptureStatus::Degraded
        );
        assert_eq!(
            readiness(&probe("linux", true, Some(3))).status,
            CaptureStatus::Unavailable
        );
        assert_eq!(
            readiness(&probe("linux", false, None)).status,
            CaptureStatus::Unavailable
        );
        let r = readiness(&probe("macos", true, None));
        assert_eq!(r.status, CaptureStatus::Unavailable);
        assert!(!r.reasons.is_empty());
    }
}
