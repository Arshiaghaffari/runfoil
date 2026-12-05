//! Positive, negative and incomplete-evidence cases for the diagnostic rules RF-D001..D009.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use common::*;
use runfoil_analysis::diagnosis::FindingKind;
use runfoil_core::{Accounting, Confidence, Outcome, Severity, StopReason};

const D001: &str = "RF-D001";
const D002: &str = "RF-D002";
const D003: &str = "RF-D003";
const D004: &str = "RF-D004";
const D005: &str = "RF-D005";
const D006: &str = "RF-D006";
const D007: &str = "RF-D007";
const D008: &str = "RF-D008";
const D009: &str = "RF-D009";

fn stderr(d: &mut Doc, p: &str, len: u64) -> String {
    d.call(
        p,
        "write",
        vec![fdp(2, "/dev/pts/1"), payload(len), i(len as i64)],
        R::Ok(len as i64),
    )
}

fn exit_group(d: &mut Doc, p: &str, code: i64) {
    d.call(p, "exit_group", vec![i(code)], R::Attempted);
}

// ----- RF-D001 ------------------------------------------------------------------------------

#[test]
fn d001_exhausted_path_search_is_a_root_cause() {
    let mut d = Doc::new();
    let p = d.root(10);
    let a = d.call(
        &p,
        "execve",
        execve_args("/usr/local/bin/tool", &["tool"]),
        R::Err("ENOENT"),
    );
    let b = d.call(
        &p,
        "execve",
        execve_args("/usr/bin/tool", &["tool"]),
        R::Err("ENOENT"),
    );
    let w = stderr(&mut d, &p, 30);
    exit_group(&mut d, &p, 127);
    let x = d.exit(&p, 127);
    let (_, diag) = d.diagnose();
    let f = one(&diag, D001);
    assert_eq!(f.kind, FindingKind::Diagnosis);
    assert_eq!(
        f.target, "tool",
        "different paths of one name group by file name"
    );
    assert_eq!(f.errno.as_deref(), Some("ENOENT"));
    assert_eq!(f.outcome, Some(Outcome::Failed));
    assert_eq!(f.confidence, Confidence::Verified);
    assert_eq!(f.severity, Severity::High);
    let rc = f.root_cause.as_ref().unwrap();
    assert_eq!(rc.confidence, Confidence::Correlated);
    for e in [&a, &b, &w, &x] {
        assert!(
            f.supporting_events.contains(e),
            "{e} missing in {:?}",
            f.supporting_events
        );
    }
    assert_eq!(f.id, format!("RF-D001@{a}"));
    assert!(f.symptoms.iter().any(|s| s.events == vec![w.clone()]));
    assert!(
        f.symptoms
            .iter()
            .any(|s| s.events == vec![x.clone()] && s.statement.contains("127"))
    );
    assert!(
        of(&diag, D006).is_empty(),
        "termination grouped under the root finding"
    );
}

#[test]
fn d001_successful_fallback_is_a_negative_control() {
    let mut d = Doc::new();
    let p = d.root(10);
    d.call(
        &p,
        "execve",
        execve_args("/usr/local/bin/tool", &["tool"]),
        R::Err("ENOENT"),
    );
    d.call(
        &p,
        "execve",
        execve_args("/usr/bin/tool", &["tool"]),
        R::Ok(0),
    );
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    assert!(of(&diag, D001).is_empty(), "{:#?}", diag.findings);
    assert!(diag.findings.is_empty());
}

#[test]
fn d001_failure_without_abnormal_exit_is_an_observation_and_prefers_eacces() {
    let mut d = Doc::new();
    let p = start(&mut d, 10, "/usr/bin/sh");
    d.call(
        &p,
        "execve",
        execve_args("/opt/a/helper", &["helper"]),
        R::Err("ENOENT"),
    );
    d.call(
        &p,
        "execve",
        execve_args("/opt/b/helper", &["helper"]),
        R::Err("EACCES"),
    );
    d.call(
        &p,
        "execve",
        execve_args("/opt/c/helper", &["helper"]),
        R::Err("ENOENT"),
    );
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    let f = one(&diag, D001);
    assert_eq!(f.kind, FindingKind::Observation);
    assert!(f.root_cause.is_none());
    assert_eq!(f.severity, Severity::Medium);
    assert_eq!(
        f.errno.as_deref(),
        Some("EACCES"),
        "execvp reports EACCES if any attempt had it"
    );
    assert!(
        of(&diag, D003).is_empty(),
        "exec permission failures belong to RF-D001"
    );
}

#[test]
fn d001_incomplete_evidence_no_root_cause() {
    let mut d = Doc::new();
    let p = d.root(10);
    d.call(
        &p,
        "execve",
        execve_args("/usr/bin/missing", &["missing"]),
        R::Err("ENOENT"),
    );
    stderr(&mut d, &p, 10);
    // No exit record: the capture ends here.
    let (_, diag) = d.diagnose();
    let f = one(&diag, D001);
    assert!(f.root_cause.is_none());
    assert!(f.coverage_limited);
    assert!(f.missing_context.iter().any(|m| m.contains("not observed")));
    one(&diag, D009);
}

// ----- RF-D002 ------------------------------------------------------------------------------

#[test]
fn d002_missing_config_root_cause_correlated() {
    let mut d = Doc::new();
    let p = start(&mut d, 20, "/opt/app/bin/app");
    let open = d.call(
        &p,
        "openat",
        openat_args("/etc/app/app.conf", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    let w = stderr(&mut d, &p, 40);
    let x = d.exit(&p, 1);
    let (_, diag) = d.diagnose();
    let f = one(&diag, D002);
    assert_eq!(f.kind, FindingKind::Diagnosis);
    assert_eq!(
        f.confidence,
        Confidence::Verified,
        "the failed open itself is verified"
    );
    assert_eq!(
        f.root_cause.as_ref().unwrap().confidence,
        Confidence::Correlated
    );
    assert_eq!(f.severity, Severity::High);
    assert_eq!(
        f.supporting_events,
        vec![open.clone(), w.clone(), x.clone()]
    );
    assert_eq!(f.rank, 1);
    assert!(f.title.contains("configuration"));
    assert!(of(&diag, D006).is_empty());
}

#[test]
fn d002_without_stderr_write_is_hypothesis() {
    let mut d = Doc::new();
    let p = start(&mut d, 20, "/opt/app/bin/app");
    d.call(
        &p,
        "openat",
        openat_args("/etc/app/app.conf", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    d.exit(&p, 1);
    let (_, diag) = d.diagnose();
    let f = one(&diag, D002);
    assert_eq!(
        f.root_cause.as_ref().unwrap().confidence,
        Confidence::Hypothesis
    );
    assert!(
        f.root_cause
            .as_ref()
            .unwrap()
            .statement
            .contains("hypothesis")
    );
}

#[test]
fn d002_several_candidates_primary_is_latest_and_others_are_listed() {
    let mut d = Doc::new();
    let p = start(&mut d, 20, "/opt/app/bin/app");
    let first = d.call(
        &p,
        "openat",
        openat_args("/etc/app/extra.conf", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    let second = d.call(
        &p,
        "openat",
        openat_args("/etc/app/main.conf", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    stderr(&mut d, &p, 40);
    d.exit(&p, 1);
    let (_, diag) = d.diagnose();
    let fs = of(&diag, D002);
    assert_eq!(fs.len(), 2);
    let primary = fs.iter().find(|f| f.root_cause.is_some()).unwrap();
    assert_eq!(primary.supporting_events[0], second);
    assert_eq!(
        primary.root_cause.as_ref().unwrap().confidence,
        Confidence::Hypothesis
    );
    assert!(primary.alternatives.iter().any(|a| a.contains(&first)));
    let other = fs.iter().find(|f| f.root_cause.is_none()).unwrap();
    assert_eq!(other.supporting_events[0], first);
    assert_eq!(other.severity, Severity::Medium);
    assert!(
        other
            .missing_context
            .iter()
            .any(|m| m.contains("primary root-cause candidate"))
    );
}

#[test]
fn d002_search_path_of_alternatives_is_one_finding_about_the_first_location() {
    let mut d = Doc::new();
    let p = start(&mut d, 20, "/opt/app/bin/app");
    let a = d.call(
        &p,
        "openat",
        openat_args("/etc/app/app.conf", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    let b = d.call(
        &p,
        "openat",
        openat_args("/usr/share/app/app.conf.default", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    let c = d.call(
        &p,
        "openat",
        openat_args("/usr/share/app/app.conf.default", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    // A related probe stays separate (probes are not search-path steps), and an unrelated
    // name is a separate candidate.
    let w = stderr(&mut d, &p, 50);
    let x = d.exit(&p, 78);
    let (_, diag) = d.diagnose();
    let f = one(&diag, D002);
    assert_eq!(f.target, "/etc/app/app.conf");
    assert_eq!(f.supporting_events, vec![a, b, c, w, x]);
    assert_eq!(f.supporting_events_total, 5);
    assert!(
        f.statement.contains("1 other location(s)"),
        "{}",
        f.statement
    );
    let rc = f.root_cause.as_ref().unwrap();
    assert_eq!(
        rc.confidence,
        Confidence::Correlated,
        "one candidate, then stderr and exit"
    );
    assert!(
        f.symptoms
            .iter()
            .any(|s| s.statement.contains("configuration error")),
        "{:?}",
        f.symptoms
    );
}

#[test]
fn d002_related_name_is_a_possible_fallback_and_loader_probes_are_negative_controls() {
    let mut d = Doc::new();
    let p = start(&mut d, 20, "/opt/app/bin/app");
    d.call(
        &p,
        "access",
        vec![s("/etc/ld.so.preload"), fl(&["R_OK"])],
        R::Err("ENOENT"),
    );
    d.call(
        &p,
        "openat",
        openat_args(
            "/usr/lib/app/glibc-hwcaps/x86-64-v3/libz.so.1",
            &["O_RDONLY"],
        ),
        R::Err("ENOENT"),
    );
    d.call(
        &p,
        "newfstatat",
        stat_args("/usr/lib/app/glibc-hwcaps/x86-64-v3"),
        R::Err("ENOENT"),
    );
    let conf = d.call(
        &p,
        "openat",
        openat_args("/etc/app/app.conf", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    let conf_default = d.call(
        &p,
        "openat",
        openat_args("/usr/share/app/app.conf.default", &["O_RDONLY"]),
        R::OkFd(3, "/usr/share/app/app.conf.default"),
    );
    // An optional local override followed by the base file.
    let local = d.call(
        &p,
        "openat",
        openat_args("/etc/app/app.ini.local", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    let ini = d.call(
        &p,
        "openat",
        openat_args("/etc/app/app.ini", &["O_RDONLY"]),
        R::OkFd(4, "/etc/app/app.ini"),
    );
    // Same stem, different extension: not related at all.
    let log = d.call(
        &p,
        "openat",
        openat_args("/var/log/app.log", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    d.call(
        &p,
        "openat",
        openat_args("/var/log/app.txt", &["O_RDONLY"]),
        R::OkFd(5, "/var/log/app.txt"),
    );
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    let fs = of(&diag, D002);
    assert_eq!(fs.len(), 3, "{fs:#?}");
    // A related name found later is only a possible fallback: the finding is kept as an
    // info observation that cites the fallback event.
    for (failed, fallback) in [(&conf, &conf_default), (&local, &ini)] {
        let f = fs
            .iter()
            .find(|f| f.supporting_events[0] == *failed)
            .unwrap();
        assert_eq!(f.severity, Severity::Info);
        assert_eq!(f.kind, FindingKind::Observation);
        assert_eq!(f.supporting_events, vec![failed.clone(), fallback.clone()]);
        assert!(
            f.statement.contains("may be a fallback") && f.statement.contains(fallback.as_str()),
            "{}",
            f.statement
        );
        assert!(
            !f.statement.contains("No later successful"),
            "{}",
            f.statement
        );
        assert!(f.alternatives.iter().any(|a| a.contains(fallback.as_str())));
    }
    let unrelated = fs.iter().find(|f| f.supporting_events[0] == log).unwrap();
    assert_eq!(unrelated.supporting_events, vec![log.clone()]);
    assert_eq!(unrelated.severity, Severity::Low);
    assert!(unrelated.statement.contains("No later successful"));
}

#[test]
fn directories_stem_names_and_own_image_are_not_fallbacks() {
    let mut d = Doc::new();
    let p = start(&mut d, 4310, "/usr/local/bin/notewell");
    // The program reads its own image (same file name as the missing file below).
    d.call(
        &p,
        "openat",
        openat_args("/usr/local/bin/notewell", &["O_RDONLY", "O_CLOEXEC"]),
        R::OkFd(3, "/usr/local/bin/notewell"),
    );
    let missing = d.call(
        &p,
        "openat",
        openat_args("/etc/notewell/notewell.conf", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    let own = d.call(
        &p,
        "openat",
        openat_args("/usr/lib/notewell/notewell", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    // The directory named after the stem, by stat and by an O_DIRECTORY open.
    d.call(
        &p,
        "newfstatat",
        vec![
            cwd(),
            s("/etc/notewell"),
            st(vec![("st_mode", fl(&["S_IFDIR", "0755"]))]),
            i(0),
        ],
        R::Ok(0),
    );
    d.call(
        &p,
        "openat",
        openat_args("/var/lib/notewell.conf", &["O_RDONLY", "O_DIRECTORY"]),
        R::OkFd(4, "/var/lib/notewell.conf"),
    );
    d.call(
        &p,
        "openat",
        openat_args("/usr/local/bin/notewell", &["O_RDONLY"]),
        R::OkFd(5, "/usr/local/bin/notewell"),
    );
    let w = stderr(&mut d, &p, 77);
    let x = d.exit(&p, 78);
    let (_, diag) = d.diagnose();
    let f = diag
        .findings
        .iter()
        .find(|f| f.rule_id == D002 && f.supporting_events[0] == missing)
        .unwrap_or_else(|| panic!("{:#?}", diag.findings));
    assert!(
        f.statement.contains("No later successful"),
        "{}",
        f.statement
    );
    let o = diag
        .findings
        .iter()
        .find(|f| f.rule_id == D002 && f.supporting_events[0] == own)
        .unwrap_or_else(|| panic!("the own image is no fallback: {:#?}", diag.findings));
    assert!(o.supporting_events.contains(&own));
    // Two strong candidates: the later one is primary (hypothesis), the config is listed.
    let primary = diag
        .findings
        .iter()
        .find(|f| f.root_cause.is_some())
        .unwrap();
    assert_eq!(primary.supporting_events[0], own);
    assert!(primary.supporting_events.contains(&w) && primary.supporting_events.contains(&x));
}

#[test]
fn d002_fallback_and_ordinary_reads_are_negative_controls() {
    let mut d = Doc::new();
    let p = start(&mut d, 20, "/opt/app/bin/app");
    d.call(
        &p,
        "openat",
        openat_args("/etc/app/app.conf", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    d.call(
        &p,
        "openat",
        openat_args("/usr/share/app/app.conf", &["O_RDONLY"]),
        R::OkFd(3, "/usr/share/app/app.conf"),
    );
    d.call(
        &p,
        "openat",
        openat_args("/etc/hosts", &["O_RDONLY"]),
        R::OkFd(4, "/etc/hosts"),
    );
    // EACCES is not "missing" (RF-D003 owns it); EEXIST is not reported at all.
    d.call(
        &p,
        "openat",
        openat_args("/srv/x", &["O_RDONLY"]),
        R::Err("EACCES"),
    );
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    assert!(of(&diag, D002).is_empty(), "{:#?}", diag.findings);
    one(&diag, D003);
}

#[test]
fn d002_optional_probe_with_normal_exit_is_info_observation() {
    let mut d = Doc::new();
    let p = start(&mut d, 20, "/opt/app/bin/app");
    let probe = d.call(
        &p,
        "newfstatat",
        stat_args("/home/u/.app.local.conf"),
        R::Err("ENOENT"),
    );
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    let f = one(&diag, D002);
    assert_eq!(f.kind, FindingKind::Observation);
    assert_eq!(f.severity, Severity::Info);
    assert_eq!(f.supporting_events, vec![probe]);
    assert!(
        f.missing_context
            .iter()
            .any(|m| m.contains("not treated as a root cause"))
    );
}

#[test]
fn d002_probe_only_failure_before_abnormal_exit_is_a_weak_hypothesis() {
    let mut d = Doc::new();
    let p = start(&mut d, 20, "/usr/bin/ls");
    d.call(
        &p,
        "newfstatat",
        stat_args("/nonexistent"),
        R::Err("ENOENT"),
    );
    stderr(&mut d, &p, 20);
    d.exit(&p, 2);
    let (_, diag) = d.diagnose();
    let f = one(&diag, D002);
    let rc = f.root_cause.as_ref().unwrap();
    assert_eq!(
        rc.confidence,
        Confidence::Hypothesis,
        "probes never yield a correlated root cause"
    );
}

#[test]
fn d002_enotdir_counts_and_relative_unknown_cwd_is_flagged() {
    let mut d = Doc::new();
    let p = d.root(20);
    // First event is not an exec and no chdir: the working directory is unknown.
    d.call(
        &p,
        "openat",
        openat_args("conf/app.ini", &["O_RDONLY"]),
        R::Err("ENOTDIR"),
    );
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    let f = one(&diag, D002);
    assert_eq!(f.errno.as_deref(), Some("ENOTDIR"));
    assert!(f.target.starts_with("./"), "{}", f.target);
    assert!(
        f.missing_context
            .iter()
            .any(|m| m.contains("working directory"))
    );
}

#[test]
fn d002_incomplete_evidence_is_observation_only() {
    let mut d = Doc::new();
    let p = start(&mut d, 20, "/opt/app/bin/app");
    d.call(
        &p,
        "openat",
        openat_args("/etc/app/app.conf", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    stderr(&mut d, &p, 40);
    let (_, diag) = d.diagnose();
    let f = one(&diag, D002);
    assert!(
        f.root_cause.is_none(),
        "no termination observed: no root cause"
    );
    assert!(f.coverage_limited);
    assert_eq!(f.severity, Severity::Low);
}

// ----- RF-D003 ------------------------------------------------------------------------------

#[test]
fn d003_permission_denied_root_and_details() {
    let mut d = Doc::new();
    let p = start(&mut d, 30, "/opt/app/bin/app");
    let open = d.call(
        &p,
        "openat",
        openat_args("/var/lib/app/state.db", &["O_RDWR"]),
        R::Err("EACCES"),
    );
    d.exit(&p, 1);
    let (_, diag) = d.diagnose();
    let f = one(&diag, D003);
    assert_eq!(f.supporting_events[0], open);
    assert_eq!(f.errno.as_deref(), Some("EACCES"));
    assert_eq!(f.target, "/var/lib/app/state.db");
    assert!(f.title.contains("openat"));
    assert_eq!(
        f.root_cause.as_ref().unwrap().confidence,
        Confidence::Hypothesis
    );
    assert_eq!(f.severity, Severity::High);
}

#[test]
fn d003_read_only_retry_and_probe_levels() {
    let mut d = Doc::new();
    let p = start(&mut d, 30, "/opt/app/bin/app");
    d.call(
        &p,
        "openat",
        openat_args("/var/lib/app/state.db", &["O_RDWR"]),
        R::Err("EACCES"),
    );
    d.call(
        &p,
        "openat",
        openat_args("/var/lib/app/state.db", &["O_RDONLY"]),
        R::OkFd(3, "/var/lib/app/state.db"),
    );
    d.call(
        &p,
        "faccessat",
        vec![cwd(), s("/root/secret"), fl(&["W_OK"])],
        R::Err("EACCES"),
    );
    let kill = d.call(&p, "kill", vec![i(1), sym("SIGTERM")], R::Err("EPERM"));
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    let fs = of(&diag, D003);
    assert_eq!(fs.len(), 2, "{fs:#?}");
    let probe = fs.iter().find(|f| f.target == "/root/secret").unwrap();
    assert_eq!(probe.severity, Severity::Low);
    let k = fs.iter().find(|f| f.supporting_events[0] == kill).unwrap();
    assert_eq!(k.target, "pid 1");
    assert_eq!(k.errno.as_deref(), Some("EPERM"));
    assert_eq!(k.severity, Severity::Medium);
}

#[test]
fn d003_incomplete_unfinished_call_is_not_a_denial() {
    let mut d = Doc::new();
    let p = start(&mut d, 30, "/opt/app/bin/app");
    let open = d.call(
        &p,
        "openat",
        openat_args("/var/lib/app/state.db", &["O_RDWR"]),
        R::Attempted,
    );
    d.partial_last("unfinished_at_eof");
    let (_, diag) = d.diagnose();
    assert!(of(&diag, D003).is_empty());
    let cov = one(&diag, D009);
    // The partial event is also the last event of the process without an exit record.
    assert_eq!(cov.supporting_events, vec![open.clone()]);
    assert_eq!(cov.id, format!("RF-D009@{open}"));
    assert!(cov.statement.contains("partial"), "{}", cov.statement);
}

// ----- RF-D004 ------------------------------------------------------------------------------

#[test]
fn d004_exhausted_loader_search_before_exit_127() {
    let mut d = Doc::new();
    let p = start(&mut d, 40, "/opt/app/bin/app");
    let a = d.call(
        &p,
        "openat",
        openat_args("/opt/app/lib/libfoo.so.1", &["O_RDONLY", "O_CLOEXEC"]),
        R::Err("ENOENT"),
    );
    let b = d.call(
        &p,
        "openat",
        openat_args("/usr/lib/libfoo.so.1", &["O_RDONLY", "O_CLOEXEC"]),
        R::Err("ENOENT"),
    );
    stderr(&mut d, &p, 60);
    d.exit(&p, 127);
    let (_, diag) = d.diagnose();
    let f = one(&diag, D004);
    assert_eq!(f.target, "libfoo.so.1");
    assert!(f.supporting_events.contains(&a) && f.supporting_events.contains(&b));
    assert_eq!(
        f.root_cause.as_ref().unwrap().confidence,
        Confidence::Correlated
    );
    assert!(
        of(&diag, D002).is_empty(),
        "library probes are not missing-file findings"
    );
}

#[test]
fn d004_satisfied_search_is_a_negative_control() {
    let mut d = Doc::new();
    let p = start(&mut d, 40, "/opt/app/bin/app");
    d.call(
        &p,
        "openat",
        openat_args("/opt/app/lib/libfoo.so.1", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    d.call(
        &p,
        "openat",
        openat_args("/usr/lib/libfoo.so.1", &["O_RDONLY"]),
        R::OkFd(3, "/usr/lib/libfoo.so.1"),
    );
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    assert!(of(&diag, D004).is_empty());
    assert!(diag.findings.is_empty(), "{:#?}", diag.findings);
}

#[test]
fn fallbacks_opened_through_a_symlink_match_by_the_argument_name() {
    // The loader opens `libfoo.so.1`, a symbolic link: the `-y` annotation names the target
    // `libfoo.so.1.4.2`. The search is still satisfied (lab scenario 04, fallback run).
    let mut d = Doc::new();
    let p = start(&mut d, 40, "/opt/app/bin/app");
    for dir in ["/opt/app/lib", "/usr/lib/app"] {
        d.call(
            &p,
            "openat",
            openat_args(&format!("{dir}/libfoo.so.1"), &["O_RDONLY", "O_CLOEXEC"]),
            R::Err("ENOENT"),
        );
    }
    d.call(
        &p,
        "openat",
        openat_args(
            "/usr/lib/x86_64-linux-gnu/libfoo.so.1",
            &["O_RDONLY", "O_CLOEXEC"],
        ),
        R::OkFd(3, "/usr/lib/x86_64-linux-gnu/libfoo.so.1.4.2"),
    );
    // A configuration search path whose second location is a symbolic link as well.
    d.call(
        &p,
        "openat",
        openat_args("/etc/app/app.conf", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    d.call(
        &p,
        "openat",
        openat_args("/usr/share/app/app.conf", &["O_RDONLY"]),
        R::OkFd(4, "/usr/share/app/defaults/app-default.conf"),
    );
    stderr(&mut d, &p, 10);
    d.exit(&p, 1);
    let (_, diag) = d.diagnose();
    assert!(of(&diag, D004).is_empty(), "{:#?}", of(&diag, D004));
    assert!(of(&diag, D002).is_empty(), "{:#?}", of(&diag, D002));
    assert!(diag.findings.iter().all(|f| f.root_cause.is_none()));
}

#[test]
fn d004_optional_plugin_and_incomplete() {
    let mut d = Doc::new();
    let p = start(&mut d, 40, "/opt/app/bin/app");
    d.call(
        &p,
        "openat",
        openat_args("/usr/lib/plugins/libextra.so", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    let (_, diag) = d.diagnose();
    let f = one(&diag, D004);
    assert_eq!(f.severity, Severity::Low);
    assert!(f.root_cause.is_none());
    assert!(f.coverage_limited);
}

// ----- RF-D005 ------------------------------------------------------------------------------

fn tcp_socket(d: &mut Doc, p: &str, fd: i64) {
    d.call(
        p,
        "socket",
        vec![
            sym("AF_INET"),
            fl(&["SOCK_STREAM", "SOCK_NONBLOCK"]),
            sym("IPPROTO_TCP"),
        ],
        R::Ok(fd),
    );
}

fn so_error(fd: i64, v: runfoil_core::Arg) -> Vec<runfoil_core::Arg> {
    vec![
        i(fd),
        sym("SOL_SOCKET"),
        sym("SO_ERROR"),
        arr(vec![v]),
        arr(vec![i(4)]),
    ]
}

#[test]
fn d005_refused_connection_root_cause() {
    let mut d = Doc::new();
    let p = start(&mut d, 50, "/opt/app/bin/client");
    tcp_socket(&mut d, &p, 3);
    let c = d.call(
        &p,
        "connect",
        vec![i(3), sin("127.0.0.1", 5432), i(16)],
        R::Err("ECONNREFUSED"),
    );
    stderr(&mut d, &p, 30);
    d.exit(&p, 1);
    let (_, diag) = d.diagnose();
    let f = one(&diag, D005);
    assert_eq!(f.target, "inet:127.0.0.1:5432");
    assert_eq!(f.outcome, Some(Outcome::Failed));
    assert_eq!(f.errno.as_deref(), Some("ECONNREFUSED"));
    assert_eq!(f.supporting_events[0], c);
    assert_eq!(
        f.root_cause.as_ref().unwrap().confidence,
        Confidence::Correlated
    );
}

#[test]
fn d005_unresolved_pending_connect_is_unknown_never_success_or_failure() {
    let mut d = Doc::new();
    let p = start(&mut d, 50, "/opt/app/bin/client");
    tcp_socket(&mut d, &p, 3);
    d.call(
        &p,
        "connect",
        vec![i(3), sin("10.0.0.1", 443), i(16)],
        R::Pending("EINPROGRESS"),
    );
    d.call(&p, "poll", vec![], R::Ok(1));
    d.exit(&p, 1);
    let (_, diag) = d.diagnose();
    let f = one(&diag, D005);
    assert_eq!(f.outcome, Some(Outcome::Unknown));
    assert_eq!(f.confidence, Confidence::Unknown);
    assert_eq!(f.errno, None);
    assert!(
        f.root_cause.is_none(),
        "unknown outcomes are never root causes"
    );
    assert!(f.statement.contains("unknown"));
    assert!(f.title.contains("unknown"));
    // The termination is then reported on its own.
    one(&diag, D006);
}

#[test]
fn d005_pending_resolved_by_so_error_is_derived_failure() {
    let mut d = Doc::new();
    let p = start(&mut d, 50, "/opt/app/bin/client");
    tcp_socket(&mut d, &p, 3);
    let c = d.call(
        &p,
        "connect",
        vec![i(3), sin("10.0.0.1", 443), i(16)],
        R::Pending("EINPROGRESS"),
    );
    let g = d.call(&p, "getsockopt", so_error(3, sym("ECONNREFUSED")), R::Ok(0));
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    let f = one(&diag, D005);
    assert_eq!(f.outcome, Some(Outcome::Failed));
    assert_eq!(f.errno.as_deref(), Some("ECONNREFUSED"));
    assert_eq!(f.confidence, Confidence::Derived);
    assert!(f.supporting_events.contains(&c) && f.supporting_events.contains(&g));
    assert_eq!(f.severity, Severity::Low, "process exited normally");
}

#[test]
fn d005_retry_success_and_completed_connect_are_negative_controls() {
    let mut d = Doc::new();
    let p = start(&mut d, 50, "/opt/app/bin/client");
    tcp_socket(&mut d, &p, 3);
    d.call(
        &p,
        "connect",
        vec![i(3), sin("127.0.0.1", 8080), i(16)],
        R::Err("ECONNREFUSED"),
    );
    tcp_socket(&mut d, &p, 4);
    d.call(
        &p,
        "connect",
        vec![i(4), sin("127.0.0.1", 8080), i(16)],
        R::Ok(0),
    );
    d.call(
        &p,
        "connect",
        vec![i(5), sun("/run/app.sock"), i(110)],
        R::Ok(0),
    );
    tcp_socket(&mut d, &p, 6);
    let pending = d.call(
        &p,
        "connect",
        vec![i(6), sin("127.0.0.1", 9090), i(16)],
        R::Pending("EINPROGRESS"),
    );
    // SO_ERROR 0 resolves the connect only after the descriptor was shown connected (here by
    // a write on it); see runfoil-runtime, *Connects*.
    d.call(&p, "write", write_args(6, 1), R::Ok(1));
    d.call(&p, "getsockopt", so_error(6, i(0)), R::Ok(0));
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    assert!(
        of(&diag, D005).is_empty(),
        "{:#?} ({pending} resolved to success)",
        diag.findings
    );
}

#[test]
fn d005_incomplete_unfinished_connect_is_unknown_and_coverage_limited() {
    let mut d = Doc::new();
    let p = start(&mut d, 50, "/opt/app/bin/client");
    tcp_socket(&mut d, &p, 3);
    d.call(
        &p,
        "connect",
        vec![i(3), sin("127.0.0.1", 7000), i(16)],
        R::Attempted,
    );
    d.partial_last("unfinished_at_eof");
    let (_, diag) = d.diagnose();
    let f = one(&diag, D005);
    assert_eq!(f.outcome, Some(Outcome::Unknown));
    assert!(f.coverage_limited);
}

// ----- RF-D006 ------------------------------------------------------------------------------

#[test]
fn d006_abnormal_terminations() {
    let mut d = Doc::new();
    let p = start(&mut d, 60, "/opt/app/bin/app");
    let c1 = d.call(&p, "clone", clone_args(&["SIGCHLD"]), R::Ok(61));
    let k = d.child(61, &p, &c1);
    d.call(&k, "write", write_args(1, 5), R::Ok(5));
    let sig = d.signal(&k, "SIGSEGV");
    let killed = d.killed(&k, "SIGSEGV");
    let c2 = d.call(&p, "clone", clone_args(&["SIGCHLD"]), R::Ok(62));
    let w = d.child(62, &p, &c2);
    d.call(&w, "write", write_args(1, 5), R::Ok(5));
    d.exit(&w, 3);
    let root_exit = d.exit(&p, 4);
    let (_, diag) = d.diagnose();
    let fs = of(&diag, D006);
    assert_eq!(fs.len(), 3, "{fs:#?}");
    let crash = fs.iter().find(|f| f.target == k).unwrap();
    assert_eq!(crash.severity, Severity::High);
    assert_eq!(
        crash.supporting_events.len(),
        2,
        "{:?}",
        crash.supporting_events
    );
    assert_eq!(crash.supporting_events[0], killed);
    assert!(crash.supporting_events.contains(&sig));
    assert!(crash.statement.contains("SIGSEGV"));
    let child = fs.iter().find(|f| f.target == w).unwrap();
    assert_eq!(
        child.severity,
        Severity::Medium,
        "child that did work and exited non-zero"
    );
    let root = fs.iter().find(|f| f.target == p).unwrap();
    assert_eq!(root.severity, Severity::High);
    assert_eq!(root.supporting_events, vec![root_exit]);
    assert!(
        of(&diag, D007).is_empty(),
        "both children did work before failing"
    );
}

#[test]
fn d006_normal_exit_and_missing_exit_are_not_reported() {
    let mut d = Doc::new();
    let p = start(&mut d, 60, "/opt/app/bin/app");
    d.exit(&p, 0);
    let q = start(&mut d, 70, "/opt/app/bin/daemon");
    d.call(&q, "read", read_args(0, 10), R::Ok(10));
    let (_, diag) = d.diagnose();
    assert!(of(&diag, D006).is_empty());
    let cov = one(&diag, D009);
    assert!(cov.statement.contains("without an exit record"));
}

// ----- RF-D007 ------------------------------------------------------------------------------

#[test]
fn d007_child_exec_failure() {
    let mut d = Doc::new();
    let p = start(&mut d, 80, "/opt/app/bin/app");
    let clone = d.call(&p, "clone", clone_args(&["SIGCHLD"]), R::Ok(81));
    let c = d.child(81, &p, &clone);
    let ex = d.call(
        &c,
        "execve",
        execve_args("/usr/bin/helper", &["helper"]),
        R::Err("ENOENT"),
    );
    stderr(&mut d, &c, 20);
    let x = d.exit(&c, 127);
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    let f = one(&diag, D007);
    assert_eq!(f.target, c);
    assert_eq!(
        f.supporting_events[0], clone,
        "anchored at the spawning event"
    );
    assert!(f.supporting_events.contains(&ex) && f.supporting_events.contains(&x));
    assert_eq!(f.confidence, Confidence::Verified);
    assert!(f.statement.contains("never started a new program"));
    // The child's exec failure is the root cause of its exit; no separate D006.
    let root = one(&diag, D001);
    assert!(root.root_cause.is_some());
    assert!(of(&diag, D006).is_empty());
    // Ranking: missing executable first, then child initialization.
    assert!(root.rank < f.rank);
}

#[test]
fn d007_before_and_right_after_exec() {
    let mut d = Doc::new();
    let p = start(&mut d, 80, "/opt/app/bin/app");
    let c1 = d.call(&p, "clone", clone_args(&["SIGCHLD"]), R::Ok(81));
    let a = d.child(81, &p, &c1);
    d.exit(&a, 1);
    let c2 = d.call(&p, "clone", clone_args(&["SIGCHLD"]), R::Ok(82));
    let b = d.child(82, &p, &c2);
    d.call(
        &b,
        "execve",
        execve_args("/usr/bin/tool", &["tool"]),
        R::Ok(0),
    );
    d.call(
        &b,
        "openat",
        openat_args("/etc/ld.so.cache", &["O_RDONLY", "O_CLOEXEC"]),
        R::OkFd(3, "/etc/ld.so.cache"),
    );
    d.call(
        &b,
        "openat",
        openat_args("/usr/lib/libz.so.1", &["O_RDONLY", "O_CLOEXEC"]),
        R::OkFd(3, "/usr/lib/libz.so.1"),
    );
    stderr(&mut d, &b, 12);
    d.exit(&b, 2);
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    let fs = of(&diag, D007);
    assert_eq!(fs.len(), 2);
    let before = fs.iter().find(|f| f.target == a).unwrap();
    assert!(before.statement.contains("without executing a program"));
    assert_eq!(before.confidence, Confidence::Verified);
    let after = fs.iter().find(|f| f.target == b).unwrap();
    assert_eq!(
        after.confidence,
        Confidence::Derived,
        "classification is derived"
    );
    assert!(after.statement.contains("derived classification"));
    assert!(
        of(&diag, D006).is_empty(),
        "child terminations grouped under RF-D007"
    );
}

#[test]
fn d007_negative_and_incomplete() {
    let mut d = Doc::new();
    let p = start(&mut d, 80, "/opt/app/bin/app");
    // Normal child.
    let c1 = d.call(&p, "clone", clone_args(&["SIGCHLD"]), R::Ok(81));
    let a = d.child(81, &p, &c1);
    d.call(
        &a,
        "execve",
        execve_args("/usr/bin/true", &["true"]),
        R::Ok(0),
    );
    d.exit(&a, 0);
    // Child that never exits within the capture.
    let c2 = d.call(&p, "clone", clone_args(&["SIGCHLD"]), R::Ok(82));
    let b = d.child(82, &p, &c2);
    d.call(
        &b,
        "execve",
        execve_args("/usr/bin/nope", &["nope"]),
        R::Err("ENOENT"),
    );
    // Orphan with unknown parent that fails before exec.
    let o = d.root(90);
    d.call(&o, "write", write_args(2, 3), R::Ok(3));
    d.exit(&o, 1);
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    assert!(of(&diag, D007).is_empty(), "{:#?}", of(&diag, D007));
    let f = one(&diag, D001);
    assert!(f.coverage_limited);
    one(&diag, D006); // the orphan's abnormal exit
}

// ----- RF-D008 ------------------------------------------------------------------------------

#[test]
fn d008_resource_exhaustion() {
    let mut d = Doc::new();
    let p = start(&mut d, 100, "/opt/app/bin/app");
    let a = d.call(
        &p,
        "openat",
        openat_args("/var/log/app.log", &["O_WRONLY", "O_APPEND"]),
        R::Err("EMFILE"),
    );
    d.call(
        &p,
        "openat",
        openat_args("/var/log/app.log", &["O_WRONLY", "O_APPEND"]),
        R::Err("EMFILE"),
    );
    let f2 = d.call(&p, "clone", clone_args(&["SIGCHLD"]), R::Err("EAGAIN"));
    d.call(
        &p,
        "mmap",
        vec![
            null(),
            i(4096),
            fl(&["PROT_READ"]),
            fl(&["MAP_PRIVATE", "MAP_ANONYMOUS"]),
            i(-1),
            i(0),
        ],
        R::Err("ENOMEM"),
    );
    // Not resource exhaustion: EAGAIN on read; an unfinished mmap.
    d.call(&p, "read", read_args(0, 10), R::Err("EAGAIN"));
    d.call(
        &p,
        "mmap",
        vec![
            null(),
            i(4096),
            fl(&["PROT_READ"]),
            fl(&["MAP_PRIVATE", "MAP_ANONYMOUS"]),
            i(-1),
            i(0),
        ],
        R::Attempted,
    );
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    let fs = of(&diag, D008);
    assert_eq!(fs.len(), 3, "{fs:#?}");
    let emfile = fs.iter().find(|f| f.supporting_events[0] == a).unwrap();
    assert_eq!(emfile.supporting_events_total, 2);
    assert_eq!(emfile.errno.as_deref(), Some("EMFILE"));
    assert_eq!(emfile.severity, Severity::High);
    let fork = fs.iter().find(|f| f.supporting_events[0] == f2).unwrap();
    assert_eq!(fork.errno.as_deref(), Some("EAGAIN"));
    assert!(fs.iter().any(|f| f.errno.as_deref() == Some("ENOMEM")));
}

// ----- RF-D009 ------------------------------------------------------------------------------

#[test]
fn d009_complete_capture_has_no_coverage_finding() {
    let mut d = Doc::new();
    let p = start(&mut d, 110, "/opt/app/bin/app");
    d.exit(&p, 0);
    let (_, diag) = d.diagnose();
    assert!(of(&diag, D009).is_empty());
}

#[test]
fn d009_truncated_input_limits_every_finding() {
    let mut d = Doc::new();
    let p = start(&mut d, 110, "/opt/app/bin/app");
    d.call(
        &p,
        "openat",
        openat_args("/etc/app/app.conf", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    d.exit(&p, 1);
    d.accounting = Some(Accounting {
        truncated: true,
        stop_reason: StopReason::LimitMaxInputBytes,
        ..Accounting::default()
    });
    let (_, diag) = d.diagnose();
    let cov = one(&diag, D009);
    assert_eq!(cov.severity, Severity::Medium);
    assert!(!cov.coverage_limited);
    assert!(cov.statement.contains("stopped before the end"));
    for f in diag.findings.iter().filter(|f| f.rule_id != D009) {
        assert!(f.coverage_limited, "{} must be coverage-limited", f.id);
        assert!(f.missing_context.iter().any(|m| m.contains("RF-D009")));
    }
}

#[test]
fn d009_no_events_capture_level_id() {
    let d = Doc::new();
    let mut doc = d.build();
    doc.capture.completeness.capture = runfoil_core::CaptureCompleteness::Unknown;
    doc.capture.completeness.reasons = vec!["no_events".into()];
    let limits = runfoil_core::limits::AnalysisLimits::default();
    let rt = runfoil_runtime::reconstruct(&doc, &limits);
    let diag = runfoil_analysis::diagnose(&doc, &rt, &limits);
    assert_diagnosis_valid(&doc, &diag, &limits);
    let f = one(&diag, D009);
    assert_eq!(f.id, "RF-D009@capture");
    assert_eq!(f.outcome, None);
    assert!(f.supporting_events.is_empty());
    assert_eq!(f.severity, Severity::Low);
    assert!(f.statement.contains("no_events"));
}

// ----- root-cause policy: signal senders, uncovered failures, faults ----------------------

#[test]
fn root_cause_not_stated_when_killed_by_a_traced_sender() {
    let mut d = Doc::new();
    let sup = start(&mut d, 950, "/usr/bin/supervisor");
    let clone = d.call(&sup, "clone", clone_args(&["SIGCHLD"]), R::Ok(951));
    let w = d.child(951, &sup, &clone);
    d.call(
        &w,
        "execve",
        execve_args("/usr/bin/worker", &["worker"]),
        R::Ok(0),
    );
    let missing = d.call(
        &w,
        "openat",
        openat_args("/etc/worker/override.conf", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    stderr(&mut d, &w, 15);
    d.call(
        &w,
        "openat",
        openat_args("/var/lib/worker/data", &["O_RDONLY"]),
        R::OkFd(3, "/var/lib/worker/data"),
    );
    d.call(&w, "read", read_args(3, 4), R::Ok(4));
    d.call(&w, "nanosleep", vec![], R::Attempted);
    let kill = d.call(&sup, "kill", vec![i(951), sym("SIGKILL")], R::Ok(0));
    let killed = d.killed(&w, "SIGKILL");
    d.exit(&sup, 0);
    let (_, diag) = d.diagnose();
    let f = one(&diag, D002);
    assert!(
        f.root_cause.is_none(),
        "another process ended the worker: {:#?}",
        f.root_cause
    );
    assert_eq!(f.kind, FindingKind::Observation);
    assert_eq!(f.supporting_events[0], missing);
    assert!(f.supporting_events.contains(&kill));
    assert!(
        f.missing_context
            .iter()
            .any(|m| m.contains("sent the signal with kill") && m.contains(&kill)),
        "{:#?}",
        f.missing_context
    );
    let t = one(&diag, D006);
    assert_eq!(t.target, w);
    assert_eq!(t.supporting_events[0], killed);
    assert!(t.supporting_events.contains(&kill));
    assert_eq!(t.confidence, Confidence::Derived);
    assert!(
        t.statement.contains("Another process sent this signal")
            && t.statement.contains("/usr/bin/supervisor")
            && t.statement.contains(&kill),
        "{}",
        t.statement
    );
    assert!(t.next_steps[0].contains("Check why p1 stopped p2"));
    assert!(of(&diag, D007).is_empty());
    // A child its parent kills right after its exec did no work, but it did not fail to
    // initialize either.
    let mut d = Doc::new();
    let sup = start(&mut d, 950, "/usr/bin/supervisor");
    let clone = d.call(&sup, "clone", clone_args(&["SIGCHLD"]), R::Ok(951));
    let h = d.child(951, &sup, &clone);
    d.call(
        &h,
        "execve",
        execve_args("/usr/bin/helper", &["helper"]),
        R::Ok(0),
    );
    let kill = d.call(&sup, "kill", vec![i(951), sym("SIGTERM")], R::Ok(0));
    d.signal_info(&h, "SIGTERM", "SI_USER", Some(950));
    d.killed(&h, "SIGTERM");
    d.exit(&sup, 0);
    let (_, diag) = d.diagnose();
    assert!(
        of(&diag, D007).is_empty(),
        "a child killed by its parent is not a failed initialization: {:#?}",
        of(&diag, D007)
    );
    let t = one(&diag, D006);
    assert!(t.supporting_events.contains(&kill));
}

#[test]
fn delivery_record_sender_blocks_the_root_cause() {
    let mut d = Doc::new();
    let p = start(&mut d, 20, "/opt/app/bin/app");
    d.call(
        &p,
        "openat",
        openat_args("/etc/app/app.conf", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    stderr(&mut d, &p, 40);
    let delivery = d.signal_info(&p, "SIGTERM", "SI_USER", Some(4242));
    d.killed(&p, "SIGTERM");
    let (_, diag) = d.diagnose();
    assert!(one(&diag, D002).root_cause.is_none());
    let t = one(&diag, D006);
    assert!(
        t.statement.contains("names pid 4242 as the sender") && t.statement.contains(&delivery),
        "{}",
        t.statement
    );
    // A signal a process sends to itself (abort, raise) is the process ending itself.
    let mut d = Doc::new();
    let p = start(&mut d, 20, "/opt/app/bin/app");
    d.call(
        &p,
        "openat",
        openat_args("/etc/app/app.conf", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    stderr(&mut d, &p, 40);
    d.call(&p, "tgkill", vec![i(20), i(20), sym("SIGABRT")], R::Ok(0));
    d.signal_info(&p, "SIGABRT", "SI_TKILL", Some(20));
    d.killed(&p, "SIGABRT");
    let (_, diag) = d.diagnose();
    let f = one(&diag, D002);
    assert_eq!(
        f.root_cause.as_ref().unwrap().confidence,
        Confidence::Correlated
    );
}

#[test]
fn later_unrelated_failure_downgrades_root_cause_and_is_an_alternative() {
    let mut d = Doc::new();
    let p = start(&mut d, 1500, "/usr/sbin/srvd");
    d.call(
        &p,
        "openat",
        openat_args("/etc/srvd/local.conf", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    d.call(
        &p,
        "openat",
        openat_args("/etc/srvd/srvd.yaml", &["O_RDONLY"]),
        R::OkFd(3, "/etc/srvd/srvd.yaml"),
    );
    d.call(&p, "read", read_args(3, 11), R::Ok(11));
    stderr(&mut d, &p, 15);
    d.call(
        &p,
        "socket",
        vec![sym("AF_INET"), fl(&["SOCK_STREAM"]), sym("IPPROTO_TCP")],
        R::Ok(4),
    );
    // Routine failures between the candidate and the termination do not count.
    d.call(
        &p,
        "ioctl",
        vec![i(1), sym("TCGETS"), hex("0x7ffc")],
        R::Err("ENOTTY"),
    );
    d.call(
        &p,
        "lseek",
        vec![i(0), i(0), sym("SEEK_CUR")],
        R::Err("ESPIPE"),
    );
    let bind = d.call(
        &p,
        "bind",
        vec![i(4), sin("0.0.0.0", 8080), i(16)],
        R::Err("EADDRINUSE"),
    );
    stderr(&mut d, &p, 35);
    d.exit(&p, 1);
    let (_, diag) = d.diagnose();
    let f = one(&diag, D002);
    let rc = f.root_cause.as_ref().unwrap();
    assert_eq!(rc.confidence, Confidence::Hypothesis, "{}", rc.statement);
    assert!(
        rc.statement.contains("no rule explains") && rc.statement.contains(&bind),
        "{}",
        rc.statement
    );
    assert!(
        f.alternatives
            .iter()
            .any(|a| a.contains("no rule covers") && a.contains("EADDRINUSE")),
        "{:#?}",
        f.alternatives
    );
    assert!(f.supporting_events.contains(&bind));
}

#[test]
fn kernel_fault_caps_root_cause_at_hypothesis() {
    let mut d = Doc::new();
    let p = start(&mut d, 900, "/usr/bin/crashy");
    d.call(
        &p,
        "clone",
        clone_args(&["CLONE_VM", "CLONE_THREAD", "CLONE_SIGHAND"]),
        R::Ok(901),
    );
    d.thread(&p, 901);
    d.call(
        &p,
        "openat",
        openat_args("/etc/crashy.conf", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    stderr(&mut d, &p, 5);
    let fault = d.signal_info(&p, "SIGSEGV", "SEGV_MAPERR", None);
    d.killed(&p, "SIGSEGV");
    let (_, diag) = d.diagnose();
    let f = one(&diag, D002);
    let rc = f.root_cause.as_ref().unwrap();
    assert_eq!(rc.confidence, Confidence::Hypothesis, "{}", rc.statement);
    assert!(rc.statement.contains("fault"), "{}", rc.statement);
    assert!(
        f.alternatives
            .iter()
            .any(|a| a.contains("SEGV_MAPERR") && a.contains("fault")),
        "{:#?}",
        f.alternatives
    );
    assert!(f.supporting_events.contains(&fault));
    // SIGKILL from a sender the trace does not show (no delivery record, no traced call).
    let mut d = Doc::new();
    let p = start(&mut d, 900, "/usr/bin/worker");
    d.call(
        &p,
        "openat",
        openat_args("/etc/worker.conf", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    stderr(&mut d, &p, 5);
    d.killed(&p, "SIGKILL");
    let (_, diag) = d.diagnose();
    let f = one(&diag, D002);
    let rc = f.root_cause.as_ref().unwrap();
    assert_eq!(rc.confidence, Confidence::Hypothesis, "{}", rc.statement);
    assert!(
        rc.statement.contains("does not show who sent the signal"),
        "{}",
        rc.statement
    );
}

// ----- RF-D002 / RF-D005: optional lookups, EISCONN and address fallback --------------------

#[test]
fn gettext_catalogs_are_optional_and_never_strong_candidates() {
    let mut d = Doc::new();
    let p = start(&mut d, 880, "/usr/bin/ls");
    d.call(
        &p,
        "openat",
        openat_args("/usr/lib/locale/locale-archive", &["O_RDONLY", "O_CLOEXEC"]),
        R::OkFd(3, "/usr/lib/locale/locale-archive"),
    );
    let probe = d.call(
        &p,
        "statx",
        vec![
            cwd(),
            s("/nonexistent"),
            fl(&["AT_STATX_SYNC_AS_STAT"]),
            fl(&["STATX_MODE"]),
            hex("0x7ffd"),
        ],
        R::Err("ENOENT"),
    );
    let mut catalogs = Vec::new();
    for loc in ["en_US.UTF-8", "en_US", "en"] {
        catalogs.push(d.call(
            &p,
            "openat",
            openat_args(
                &format!("/usr/share/locale/{loc}/LC_MESSAGES/coreutils.mo"),
                &["O_RDONLY"],
            ),
            R::Err("ENOENT"),
        ));
    }
    stderr(&mut d, &p, 28);
    d.exit(&p, 2);
    let (_, diag) = d.diagnose();
    let fs = of(&diag, D002);
    assert_eq!(fs.len(), 2, "{fs:#?}");
    let mo = fs.iter().find(|f| f.target.ends_with(".mo")).unwrap();
    assert!(
        mo.root_cause.is_none(),
        "an optional catalog is not the cause"
    );
    assert_eq!(mo.severity, Severity::Info);
    assert_eq!(mo.supporting_events[0], catalogs[0]);
    assert!(mo.title.starts_with("Optional runtime file not found"));
    assert!(
        mo.why_it_matters.contains("gettext"),
        "{}",
        mo.why_it_matters
    );
    assert!(
        !mo.next_steps
            .iter()
            .any(|s| s.contains("should exist on this host")),
        "{:#?}",
        mo.next_steps
    );
    // The failed probe of the argument outranks the optional lookups as a candidate.
    let arg = fs.iter().find(|f| f.target == "/nonexistent").unwrap();
    assert_eq!(arg.supporting_events[0], probe);
    let rc = arg.root_cause.as_ref().unwrap();
    assert_eq!(rc.confidence, Confidence::Hypothesis);
    // The hypothesis is explained by the probe; the optional lookups of a lower tier are not
    // a reason, but they stay visible as an alternative.
    assert!(rc.statement.contains("is a probe"), "{}", rc.statement);
    assert!(
        !rc.statement.contains("other unresolved failure"),
        "{}",
        rc.statement
    );
    assert!(
        arg.alternatives.iter().any(|a| a.contains("coreutils.mo")),
        "{:#?}",
        arg.alternatives
    );
}

#[test]
fn well_known_optional_probes_are_weak_candidates() {
    // nscd: the only candidate, so a hypothesis of low severity.
    let mut d = Doc::new();
    let p = start(&mut d, 870, "/usr/bin/id");
    d.call(
        &p,
        "socket",
        vec![
            sym("AF_UNIX"),
            fl(&["SOCK_STREAM", "SOCK_CLOEXEC", "SOCK_NONBLOCK"]),
            i(0),
        ],
        R::Ok(3),
    );
    d.call(
        &p,
        "connect",
        vec![i(3), sun("/var/run/nscd/socket"), i(110)],
        R::Err("ENOENT"),
    );
    d.call(&p, "close", vec![i(3)], R::Ok(0));
    stderr(&mut d, &p, 31);
    d.exit(&p, 1);
    let (_, diag) = d.diagnose();
    let f = one(&diag, D005);
    let rc = f.root_cause.as_ref().unwrap();
    assert_eq!(rc.confidence, Confidence::Hypothesis);
    assert!(
        rc.statement.contains("name-service cache"),
        "{}",
        rc.statement
    );
    assert_eq!(f.severity, Severity::Low);
    // pyvenv.cfg next to a real failure: the real failure is the candidate.
    let mut d = Doc::new();
    let p = start(&mut d, 890, "/usr/bin/python3");
    for path in ["/usr/bin/pyvenv.cfg", "/usr/pyvenv.cfg"] {
        d.call(
            &p,
            "openat",
            openat_args(path, &["O_RDONLY"]),
            R::Err("ENOENT"),
        );
    }
    let real = d.call(
        &p,
        "openat",
        openat_args("/srv/job/settings.toml", &["O_RDONLY"]),
        R::Err("ENOENT"),
    );
    stderr(&mut d, &p, 10);
    d.exit(&p, 1);
    let (_, diag) = d.diagnose();
    let fs = of(&diag, D002);
    let venv = fs
        .iter()
        .find(|f| f.target == "/usr/bin/pyvenv.cfg")
        .unwrap();
    assert!(venv.root_cause.is_none());
    assert_eq!(venv.severity, Severity::Info);
    assert!(venv.why_it_matters.contains("virtual-environment"));
    let primary = fs.iter().find(|f| f.root_cause.is_some()).unwrap();
    assert_eq!(primary.supporting_events[0], real);
    assert_eq!(
        primary.root_cause.as_ref().unwrap().confidence,
        Confidence::Correlated,
        "optional lookups do not compete with a strong candidate"
    );
}

#[test]
fn eisconn_is_not_a_connection_failure() {
    let mut d = Doc::new();
    let p = start(&mut d, 700, "/opt/app/bin/client");
    tcp_socket(&mut d, &p, 6);
    d.call(
        &p,
        "connect",
        vec![i(6), sin("127.0.0.1", 6666), i(16)],
        R::Pending("EINPROGRESS"),
    );
    d.call(
        &p,
        "connect",
        vec![i(6), sin("127.0.0.1", 6666), i(16)],
        R::Err("EISCONN"),
    );
    // A pending connect followed by EISCONN on a descriptor that was closed and reused in
    // between stays unresolved.
    tcp_socket(&mut d, &p, 7);
    let reused = d.call(
        &p,
        "connect",
        vec![i(7), sin("127.0.0.1", 7777), i(16)],
        R::Pending("EINPROGRESS"),
    );
    d.call(&p, "close", vec![i(7)], R::Ok(0));
    tcp_socket(&mut d, &p, 7);
    d.call(
        &p,
        "connect",
        vec![i(7), sin("127.0.0.1", 7778), i(16)],
        R::Ok(0),
    );
    d.call(
        &p,
        "connect",
        vec![i(7), sin("127.0.0.1", 7778), i(16)],
        R::Err("EISCONN"),
    );
    stderr(&mut d, &p, 10);
    d.exit(&p, 1);
    let (_, diag) = d.diagnose();
    let fs = of(&diag, D005);
    assert_eq!(fs.len(), 1, "{fs:#?}");
    assert_eq!(fs[0].supporting_events[0], reused);
    assert_eq!(fs[0].outcome, Some(Outcome::Unknown));
    assert!(
        diag.findings
            .iter()
            .all(|f| f.errno.as_deref() != Some("EISCONN")),
        "{:#?}",
        diag.findings
    );
}

#[test]
fn address_fallback_is_a_successful_alternative() {
    let mut d = Doc::new();
    let p = start(&mut d, 860, "/usr/bin/curl");
    d.call(
        &p,
        "socket",
        vec![sym("AF_INET6"), fl(&["SOCK_STREAM"]), sym("IPPROTO_TCP")],
        R::Ok(3),
    );
    let refused = d.call(
        &p,
        "connect",
        vec![i(3), sin6("::1", 8080), i(28)],
        R::Err("ECONNREFUSED"),
    );
    d.call(&p, "close", vec![i(3)], R::Ok(0));
    tcp_socket(&mut d, &p, 3);
    let ok = d.call(
        &p,
        "connect",
        vec![i(3), sin("127.0.0.1", 8080), i(16)],
        R::Ok(0),
    );
    stderr(&mut d, &p, 49);
    let x = d.exit(&p, 22);
    let (_, diag) = d.diagnose();
    let f = one(&diag, D005);
    assert_eq!(f.supporting_events[0], refused);
    assert!(f.supporting_events.contains(&ok));
    assert!(f.root_cause.is_none(), "the first address is not blamed");
    assert_eq!(f.severity, Severity::Info);
    assert!(
        f.statement.contains("succeeded") && f.statement.contains("inet:127.0.0.1:8080"),
        "{}",
        f.statement
    );
    assert!(
        !f.statement.contains("No later successful"),
        "{}",
        f.statement
    );
    let t = one(&diag, D006);
    assert_eq!(t.supporting_events[0], x);
}

// ----- RF-D007: reads of input are work -----------------------------------------------------

#[test]
fn d007_child_that_reads_its_input_did_work() {
    let mut d = Doc::new();
    let sh = start(&mut d, 900, "/usr/bin/sh");
    let clone = d.call(&sh, "clone", clone_args(&["SIGCHLD"]), R::Ok(901));
    let g = d.child(901, &sh, &clone);
    d.call(
        &g,
        "execve",
        execve_args("/usr/bin/grep", &["grep", "-q", "x", "/etc/passwd"]),
        R::Ok(0),
    );
    d.call(
        &g,
        "openat",
        openat_args("/etc/passwd", &["O_RDONLY"]),
        R::OkFd(3, "/etc/passwd"),
    );
    d.call(&g, "read", read_args(3, 26), R::Ok(26));
    d.call(&g, "read", read_args(3, 0), R::Ok(0));
    d.call(&g, "close", vec![i(3)], R::Ok(0));
    let x = d.exit(&g, 1);
    d.call(&sh, "write", write_args(1, 5), R::Ok(5));
    d.exit(&sh, 0);
    let (_, diag) = d.diagnose();
    assert!(of(&diag, D007).is_empty(), "{:#?}", of(&diag, D007));
    let t = one(&diag, D006);
    assert_eq!(t.supporting_events[0], x);
    // Reading only loading data (locale, /proc) is still no work.
    let mut d = Doc::new();
    let sh = start(&mut d, 900, "/usr/bin/sh");
    let clone = d.call(&sh, "clone", clone_args(&["SIGCHLD"]), R::Ok(901));
    let g = d.child(901, &sh, &clone);
    d.call(
        &g,
        "execve",
        execve_args("/usr/bin/tool", &["tool"]),
        R::Ok(0),
    );
    d.call(
        &g,
        "openat",
        openat_args("/proc/self/maps", &["O_RDONLY"]),
        R::OkFd(3, "/proc/self/maps"),
    );
    d.call(&g, "read", read_args(3, 100), R::Ok(100));
    d.exit(&g, 1);
    d.exit(&sh, 0);
    let (_, diag) = d.diagnose();
    let f = one(&diag, D007);
    assert!(f.statement.contains("derived classification"));
    assert!(
        f.why_it_matters.starts_with("A helper process")
            && f.why_it_matters
                .contains("if the parent depends on its result"),
        "{}",
        f.why_it_matters
    );
    // An in-kernel transfer of an input file to a descriptor the capture never established
    // (no destination path) is a read of that file, so it is work as well.
    let mut d = Doc::new();
    let sh = start(&mut d, 900, "/usr/bin/sh");
    let clone = d.call(&sh, "clone", clone_args(&["SIGCHLD"]), R::Ok(901));
    let g = d.child(901, &sh, &clone);
    d.call(
        &g,
        "execve",
        execve_args("/usr/bin/copier", &["copier"]),
        R::Ok(0),
    );
    d.call(
        &g,
        "openat",
        openat_args("/srv/input.dat", &["O_RDONLY"]),
        R::OkFd(3, "/srv/input.dat"),
    );
    d.call(
        &g,
        "splice",
        vec![i(3), null(), i(9), null(), i(4096), i(0)],
        R::Ok(512),
    );
    d.exit(&g, 1);
    d.exit(&sh, 0);
    let (_, diag) = d.diagnose();
    assert!(of(&diag, D007).is_empty(), "{:#?}", of(&diag, D007));
    assert_eq!(of(&diag, D006).len(), 1);
}

// ----- RF-D009 rendering --------------------------------------------------------------------

#[test]
fn d009_is_rendered_even_when_it_ranks_beyond_the_cap() {
    let mut d = Doc::new();
    let p = start(&mut d, 20, "/opt/app/bin/app");
    for n in 0..4 {
        d.call(
            &p,
            "openat",
            openat_args(&format!("/etc/app/missing{n}.conf"), &["O_RDONLY"]),
            R::Err("ENOENT"),
        );
    }
    d.call(&p, "read", read_args(0, 10), R::Attempted);
    d.partial_last("unfinished_at_eof");
    let limits = runfoil_core::limits::AnalysisLimits {
        max_rendered_findings: 2,
        ..Default::default()
    };
    let (_, diag) = d.diagnose_with(&limits);
    assert_eq!(diag.findings.len(), 2);
    assert_eq!(diag.findings[0].rule_id, D002);
    assert_eq!(diag.findings[1].rule_id, D009, "{:#?}", diag.findings);
    assert_eq!(diag.findings[1].rank, 2);
    assert_eq!(diag.suppressed.count, 3);
    assert!(diag.ranking_policy.contains("always rendered"));
    assert!(
        !diag
            .ranking_policy
            .contains("Severity and confidence are independent")
    );
}
