//! `import strace` and `verify` through the compiled binary: the acceptance fixtures,
//! tampering, unsupported versions, reproducibility, overwrite refusal and limits.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

mod common;

use std::fs;

use common::*;
use serde_json::Value;

#[test]
fn imports_all_three_fixtures_and_verifies_them() {
    let w = Work::new();
    for (fx, events, procs, exit) in [
        (GOOD, 32, 2, 0),
        (RENUMBERED, 32, 2, 0),
        (CHANGED, 24, 2, 78),
    ] {
        let name = format!("{fx}.json");
        let ev = w.import_fixture(fx, &name);
        let manifest = w.path(&format!("{name}.manifest.json"));
        assert!(manifest.exists());
        let doc = w.read_json(&name);
        assert_schema("evidence.v1.schema.json", &doc);
        assert_schema(
            "manifest.v1.schema.json",
            &w.read_json(&format!("{name}.manifest.json")),
        );
        assert_eq!(doc["format"], "runfoil-evidence");
        assert_eq!(doc["format_version"], 1);
        assert_eq!(doc["capture"]["source"]["name"], fx);
        assert_eq!(doc["capture"]["source"]["kind"], "strace_import");
        assert_eq!(doc["capture"]["completeness"]["capture"], "complete");
        assert_eq!(doc["capture"]["completeness"]["parse"], "complete");
        assert_eq!(doc["accounting"]["events_total"], events);
        assert_eq!(doc["processes"].as_array().unwrap().len(), procs);
        assert_eq!(doc["processes"][0]["exit"]["code"], exit);
        assert!(doc["capture"]["live"].is_null());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [&ev, &manifest] {
                assert_eq!(fs::metadata(p).unwrap().permissions().mode() & 0o777, 0o600);
            }
        }
        // Text verify.
        let o = w.run(&["verify", ev.to_str().unwrap()]);
        o.expect(0);
        assert_no_ansi(&o.stdout);
        assert!(o.text().starts_with("verify       PASS"));
        assert!(o.text().contains("provenance   not_established"));
        assert_stderr_prefixed(&o.stderr);
        // JSON verify.
        let o = w.run(&["verify", ev.to_str().unwrap(), "--format", "json"]);
        o.expect(0);
        let v = o.json();
        assert_schema("verify.v1.schema.json", &v);
        assert_eq!(v["status"], "pass");
        assert_eq!(v["integrity"]["status"], "pass");
        assert_eq!(v["structure"]["status"], "pass");
        assert_eq!(v["provenance"]["status"], "not_established");
        assert_eq!(v["errors"].as_array().unwrap().len(), 0);
    }
}

#[test]
fn hand_labelled_observations_resolve_to_events() {
    let w = Work::new();
    w.import_fixture(GOOD, "good.json");
    w.import_fixture(CHANGED, "changed.json");
    let good = w.read_json("good.json");
    let changed = w.read_json("changed.json");
    let by_line = |doc: &Value, line: u64| -> Value {
        doc["events"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["source"][0]["line"] == line)
            .cloned()
            .unwrap_or_else(|| panic!("no event at line {line}"))
    };
    let e = by_line(&changed, 11);
    assert_eq!(
        (e["name"].as_str(), e["outcome"].as_str()),
        (Some("openat"), Some("failed"))
    );
    assert_eq!(e["ret"]["errno"], "ENOENT");
    let e = by_line(&good, 23);
    assert_eq!(e["name"], "wait4");
    let lines: Vec<u64> = e["source"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["line"].as_u64().unwrap())
        .collect();
    assert_eq!(lines, [23, 29]);
    let e = by_line(&good, 25);
    assert_eq!(e["outcome"], "completed");
    // Identical PIDs in separate captures stay separate process identities.
    assert_eq!(good["processes"][0]["id"], "p1");
    assert_eq!(changed["processes"][0]["id"], "p1");
    assert_ne!(
        good["capture"]["capture_id"],
        changed["capture"]["capture_id"]
    );
}

#[test]
fn tampered_byte_fails_verification_with_hash_mismatch() {
    let w = Work::new();
    let ev = w.import_fixture(GOOD, "e.json");
    let mut bytes = fs::read(&ev).unwrap();
    let text = String::from_utf8(bytes.clone()).unwrap();
    // Change one byte inside a string value; the JSON stays valid.
    let pos = text.find("\"brk\"").unwrap() + 3;
    bytes[pos] = b'l';
    fs::write(&ev, &bytes).unwrap();
    assert!(serde_json::from_slice::<Value>(&bytes).is_ok());

    let o = w.run(&["verify", "e.json"]);
    o.expect(3).expect_class("hash_mismatch");
    assert!(o.text().starts_with("verify       FAIL"));
    assert_stderr_prefixed(&o.stderr);
    let o = w.run(&["verify", "e.json", "--format", "json"]);
    o.expect(3);
    let v = o.json();
    assert_schema("verify.v1.schema.json", &v);
    assert_eq!(v["status"], "fail");
    assert_eq!(v["integrity"]["status"], "fail");
    assert!(
        v["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["class"] == "hash_mismatch")
    );
    // Analysis refuses the tampered bytes, even with --allow-unverified.
    for cmd in [
        &["diagnose", "e.json"][..],
        &["diagnose", "e.json", "--allow-unverified"],
        &["report", "e.json"],
        &["export", "e.json"],
        &["graph", "e.json"],
        &["inspect", "e.json"],
        &["fingerprint", "e.json"],
    ] {
        let o = w.run(cmd);
        o.expect(3).expect_class("hash_mismatch");
        assert!(o.stdout.is_empty(), "{cmd:?}");
    }
}

#[test]
fn missing_malformed_and_unsupported_manifests() {
    let w = Work::new();
    let ev = w.import_fixture(GOOD, "e.json");
    let manifest = w.path("e.json.manifest.json");
    let original = fs::read(&manifest).unwrap();

    // Malformed manifest.
    fs::write(&manifest, b"{ not json").unwrap();
    w.run(&["verify", "e.json"])
        .expect(3)
        .expect_class("malformed_manifest");
    w.run(&["diagnose", "e.json"])
        .expect(3)
        .expect_class("malformed_manifest");

    // Unsupported manifest version.
    let mut m: Value = serde_json::from_slice(&original).unwrap();
    m["format_version"] = Value::from(2);
    fs::write(&manifest, serde_json::to_vec(&m).unwrap()).unwrap();
    w.run(&["verify", "e.json"])
        .expect(3)
        .expect_class("unsupported_manifest_version");

    // Missing manifest: verification fails (exit 3) with a report on stdout.
    fs::remove_file(&manifest).unwrap();
    let o = w.run(&["verify", "e.json", "--format", "json"]);
    o.expect(3).expect_class("missing_manifest");
    assert_eq!(o.json()["manifest"]["present"], false);
    // Analysis without a manifest is refused unless explicitly allowed.
    w.run(&["diagnose", "e.json"])
        .expect(3)
        .expect_class("missing_manifest");

    // A manifest elsewhere, given explicitly.
    fs::create_dir(w.path("m")).unwrap();
    let elsewhere = w.path("m/e.json.manifest.json");
    fs::write(&elsewhere, &original).unwrap();
    let el = elsewhere.to_str().unwrap();
    w.run(&["verify", ev.to_str().unwrap(), "--manifest", el])
        .expect(0);
    w.run(&["diagnose", "e.json", "--manifest", el]).expect(0);
    // A manifest that does not exist at the given path.
    w.run(&["verify", "e.json", "--manifest", "nowhere.json"])
        .expect(3)
        .expect_class("missing_manifest");
}

#[test]
fn unknown_future_evidence_version_is_unsupported() {
    let w = Work::new();
    let ev = w.import_fixture(GOOD, "e.json");
    edit_evidence(&ev, |v| v["format_version"] = Value::from(2));
    // The digests were recomputed: only the version is wrong.
    let o = w.run(&["verify", "e.json", "--format", "json"]);
    o.expect(3).expect_class("unsupported_evidence_version");
    let v = o.json();
    assert_eq!(v["integrity"]["status"], "pass");
    assert_eq!(v["evidence"]["format_version"], 2);
    for cmd in [
        "diagnose",
        "report",
        "export",
        "graph",
        "inspect",
        "fingerprint",
    ] {
        let o = w.run(&[cmd, "e.json"]);
        o.expect(3).expect_class("unsupported_evidence_version");
        assert!(o.stdout.is_empty(), "{cmd}");
    }
}

#[test]
fn dangling_reference_is_rejected_by_the_structural_validator() {
    let w = Work::new();
    let ev = w.import_fixture(GOOD, "e.json");
    edit_evidence(&ev, |v| v["events"][4]["process"] = Value::from("p99"));
    let o = w.run(&["verify", "e.json", "--format", "json"]);
    o.expect(3).expect_class("dangling_reference");
    let v = o.json();
    assert_eq!(v["integrity"]["status"], "pass");
    assert_eq!(v["structure"]["status"], "fail");
    w.run(&["diagnose", "e.json"])
        .expect(3)
        .expect_class("dangling_reference");
}

#[test]
fn removed_referenced_event_fails_verification() {
    let w = Work::new();
    let ev = w.import_fixture(GOOD, "e.json");
    // Remove the child's exit record, which its process record references.
    edit_evidence(&ev, |v| {
        let events = v["events"].as_array_mut().unwrap();
        let idx = events.iter().position(|e| e["id"] == "e28").unwrap();
        events.remove(idx);
    });
    let o = w.run(&["verify", "e.json", "--format", "json"]);
    o.expect(3);
    assert_eq!(o.json()["structure"]["status"], "fail");
}

#[test]
fn source_date_epoch_makes_imports_byte_identical() {
    let a = Work::new();
    let b = Work::new();
    let ea = a.import_fixture(GOOD, "evidence.json");
    let eb = b.import_fixture(GOOD, "evidence.json");
    assert_eq!(fs::read(&ea).unwrap(), fs::read(&eb).unwrap());
    assert_eq!(
        a.read("evidence.json.manifest.json"),
        b.read("evidence.json.manifest.json")
    );
    assert_eq!(
        a.read_json("evidence.json")["capture"]["created_at"],
        "2024-12-04T08:13:20Z"
    );
    // Without SOURCE_DATE_EPOCH the current time is recorded, RFC 3339 UTC.
    let o = a.run_env(
        &[
            "import",
            "strace",
            fixture(GOOD).to_str().unwrap(),
            "-o",
            "now.json",
        ],
        &[("SOURCE_DATE_EPOCH", None)],
    );
    o.expect(0);
    let created = a.read_json("now.json")["capture"]["created_at"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(created.len(), 20, "{created}");
    assert!(created.ends_with('Z') && created.as_bytes()[10] == b'T');
    assert!(created.as_str() > "2024-12-04T08:13:20Z");
}

#[test]
fn invalid_source_date_epoch_is_a_usage_error() {
    let w = Work::new();
    for bad in ["yesterday", "-1", "253402300800", "1.5"] {
        let o = w.run_env(
            &[
                "import",
                "strace",
                fixture(GOOD).to_str().unwrap(),
                "-o",
                "e.json",
            ],
            &[("SOURCE_DATE_EPOCH", Some(bad))],
        );
        o.expect_operational()
            .expect_class("invalid_source_date_epoch");
    }
    assert!(w.entries().is_empty());
    // The largest accepted value.
    let o = w.run_env(
        &[
            "import",
            "strace",
            fixture(GOOD).to_str().unwrap(),
            "-o",
            "e.json",
        ],
        &[("SOURCE_DATE_EPOCH", Some("253402300799"))],
    );
    o.expect(0);
    assert_eq!(
        w.read_json("e.json")["capture"]["created_at"],
        "9999-12-31T23:59:59Z"
    );
}

#[test]
fn overwrite_is_refused_unless_forced() {
    let w = Work::new();
    let ev = w.import_fixture(GOOD, "e.json");
    let before = fs::read(&ev).unwrap();
    let manifest_before = w.read("e.json.manifest.json");
    let changed = fixture(CHANGED);
    let o = w.run(&[
        "import",
        "strace",
        changed.to_str().unwrap(),
        "-o",
        "e.json",
    ]);
    o.expect_operational().expect_class("output_exists");
    assert_eq!(fs::read(&ev).unwrap(), before);
    assert_eq!(w.read("e.json.manifest.json"), manifest_before);

    // An existing manifest alone also blocks the bundle.
    fs::remove_file(&ev).unwrap();
    let o = w.run(&[
        "import",
        "strace",
        changed.to_str().unwrap(),
        "-o",
        "e.json",
    ]);
    o.expect_operational().expect_class("output_exists");
    assert!(!ev.exists());

    // --force replaces both files and the result verifies.
    let o = w.run(&[
        "import",
        "strace",
        changed.to_str().unwrap(),
        "-o",
        "e.json",
        "--force",
    ]);
    o.expect(0);
    assert_ne!(fs::read(&ev).unwrap(), before);
    w.run(&["verify", "e.json"]).expect(0);
    assert_eq!(w.read_json("e.json")["capture"]["source"]["name"], CHANGED);
}

#[cfg(unix)]
#[test]
fn symlinked_output_is_refused_and_never_followed() {
    let w = Work::new();
    let target = w.write("target", b"keep");
    std::os::unix::fs::symlink(&target, w.path("e.json")).unwrap();
    let o = w.run(&[
        "import",
        "strace",
        fixture(GOOD).to_str().unwrap(),
        "-o",
        "e.json",
    ]);
    o.expect_operational().expect_class("output_exists");
    assert_eq!(fs::read(&target).unwrap(), b"keep");
    std::os::unix::fs::symlink(w.path("nowhere"), w.path("d.json")).unwrap();
    let o = w.run(&[
        "import",
        "strace",
        fixture(GOOD).to_str().unwrap(),
        "-o",
        "d.json",
    ]);
    o.expect_operational().expect_class("output_exists");
    assert!(!w.path("nowhere").exists());
}

#[test]
fn documented_quick_forms_work() {
    let w = Work::new();
    w.import_fixture(CHANGED, "evidence.json");
    let o = w.run(&["verify", "evidence.json"]);
    o.expect(0);
    let o = w.run(&["report", "evidence.json", "--format", "markdown"]);
    o.expect(0);
    let md = o.text();
    assert!(md.starts_with("# Runfoil investigation report"), "{md}");
    assert!(md.contains("VERIFIED"));
    assert_no_ansi(&o.stdout);
}

fn import_with(w: &Work, out: &str, extra: &[&str]) -> Value {
    let raw = fixture(GOOD);
    let mut args = vec!["import", "strace", raw.to_str().unwrap(), "-o", out];
    args.extend_from_slice(extra);
    w.run(&args).expect(0);
    w.run(&["verify", out]).expect(0);
    w.read_json(out)
}

#[test]
fn max_events_boundary() {
    let w = Work::new();
    let full = import_with(&w, "full.json", &[]);
    let n = full["accounting"]["events_total"].as_u64().unwrap();
    let at = import_with(&w, "at.json", &["--max-events", &n.to_string()]);
    assert_eq!(at["accounting"]["truncated"], false);
    assert_eq!(at["accounting"]["events_total"], n);
    let below = import_with(&w, "below.json", &["--max-events", &(n - 1).to_string()]);
    assert_eq!(below["accounting"]["truncated"], true);
    assert_eq!(below["accounting"]["stop_reason"], "limit_max_events");
    assert_eq!(below["accounting"]["events_total"], n - 1);
    assert_eq!(below["capture"]["completeness"]["capture"], "partial");
    assert_eq!(below["limits"]["max_events"], n - 1);
}

#[test]
fn max_input_bytes_boundary() {
    let w = Work::new();
    let len = fs::metadata(fixture(GOOD)).unwrap().len();
    let at = import_with(&w, "at.json", &["--max-input-bytes", &len.to_string()]);
    assert_eq!(at["accounting"]["truncated"], false);
    assert_eq!(at["accounting"]["bytes_read"], len);
    let below = import_with(
        &w,
        "below.json",
        &["--max-input-bytes", &(len - 1).to_string()],
    );
    assert_eq!(below["accounting"]["truncated"], true);
    assert_eq!(below["accounting"]["stop_reason"], "limit_max_input_bytes");
    assert_eq!(below["accounting"]["bytes_read"], len - 1);
    assert_eq!(below["capture"]["source"]["bytes"], len - 1);
}

#[test]
fn max_line_bytes_boundary() {
    let w = Work::new();
    let longest = fixture_text(GOOD).lines().map(str::len).max().unwrap() as u64;
    let at = import_with(&w, "at.json", &["--max-line-bytes", &longest.to_string()]);
    assert_eq!(at["accounting"]["lines_dropped"], 0);
    let below = import_with(
        &w,
        "below.json",
        &["--max-line-bytes", &(longest - 1).to_string()],
    );
    assert!(below["accounting"]["lines_dropped"].as_u64().unwrap() >= 1);
    assert_eq!(below["capture"]["completeness"]["parse"], "partial");
}

#[test]
fn cli_limit_caps_are_enforced() {
    let w = Work::new();
    let raw = fixture(GOOD);
    let raw = raw.to_str().unwrap();
    let caps = [
        ("--max-line-bytes", 16u64 * 1024 * 1024),
        ("--max-events", 100_000_000),
        ("--max-input-bytes", 64u64 * 1024 * 1024 * 1024),
    ];
    for (flag, cap) in caps {
        for bad in [
            "0".to_string(),
            (cap + 1).to_string(),
            "-5".into(),
            "x".into(),
        ] {
            let o = w.run(&["import", "strace", raw, "-o", "e.json", flag, &bad]);
            o.expect_operational().expect_class("usage");
        }
        let o = w.run(&[
            "import",
            "strace",
            raw,
            "-o",
            "e.json",
            flag,
            &cap.to_string(),
            "--force",
        ]);
        o.expect(0);
    }
}

#[test]
fn redact_home_replaces_user_names() {
    let w = Work::new();
    w.import_fixture(GOOD, "plain.json");
    let raw = fixture(GOOD);
    w.run(&[
        "import",
        "strace",
        raw.to_str().unwrap(),
        "-o",
        "home.json",
        "--redact-home",
    ])
    .expect(0);
    let plain = String::from_utf8(w.read("plain.json")).unwrap();
    let home = String::from_utf8(w.read("home.json")).unwrap();
    assert!(plain.contains("/home/alice/"));
    assert!(!home.contains("/home/alice/"));
    assert!(home.contains("/home/[USER]/"));
    assert_eq!(
        w.read_json("home.json")["capture"]["redaction"]["home_paths"],
        true
    );
}

#[test]
fn malformed_and_empty_inputs_import_with_accounting() {
    let w = Work::new();
    let ev = w.import_text("this is not strace\n\u{1b}[2J garbage (((\n", "bad.json");
    let doc = w.read_json("bad.json");
    assert_eq!(doc["capture"]["completeness"]["parse"], "partial");
    assert_eq!(doc["accounting"]["lines_malformed"], 2);
    w.run(&["verify", ev.to_str().unwrap()]).expect(0);
    let o = w.run(&["inspect", "bad.json"]);
    o.expect(0);
    assert_no_ansi(&o.stdout);
    let ev = w.import_text("", "empty.json");
    assert_eq!(w.read_json("empty.json")["accounting"]["events_total"], 0);
    w.run(&["verify", ev.to_str().unwrap()]).expect(0);
}

#[test]
fn import_summary_is_on_stderr_only() {
    let w = Work::new();
    let o = w.run(&[
        "import",
        "strace",
        fixture(GOOD).to_str().unwrap(),
        "-o",
        "e.json",
    ]);
    o.expect(0);
    assert!(o.stdout.is_empty());
    assert!(o.stderr.contains("32 events"));
    assert!(o.stderr.contains("wrote evidence"));
    assert_stderr_prefixed(&o.stderr);
    assert!(!o.stderr.contains(SECRET));
}

#[test]
fn renamed_variant_imports_and_verifies() {
    let w = Work::new();
    let ev = w.import_text(&renamed_text(CHANGED), "renamed.json");
    w.run(&["verify", ev.to_str().unwrap()]).expect(0);
    let text = String::from_utf8(w.read("renamed.json")).unwrap();
    assert!(!text.contains(APP));
    assert!(text.contains(RENAMED_APP));
}

/// RP-10: import messages name the input by its redacted base name (the name the evidence
/// records), never by the full path, also when the input cannot be read.
#[test]
fn import_messages_show_the_redacted_base_name() {
    let w = Work::new();
    let dir = w.path("dir_token=RUNFOIL_DUMMY_SECRET_FIX_31");
    fs::create_dir(&dir).unwrap();
    let raw = dir.join("token=RUNFOIL_DUMMY_SECRET_FIX_30.strace");
    fs::write(&raw, fixture_text(GOOD)).unwrap();
    let o = w.run(&["import", "strace", raw.to_str().unwrap(), "-o", "e.json"]);
    o.expect(0);
    assert!(
        !o.stderr.contains("RUNFOIL_DUMMY_SECRET_FIX"),
        "{}",
        o.stderr
    );
    let name = w.read_json("e.json")["capture"]["source"]["name"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        o.stderr.contains(&format!("runfoil: imported {name}: ")),
        "{}",
        o.stderr
    );
    let missing = dir.join("token=RUNFOIL_DUMMY_SECRET_FIX_32.strace");
    let o = w.run(&[
        "import",
        "strace",
        missing.to_str().unwrap(),
        "-o",
        "m.json",
    ]);
    o.expect_operational().expect_class("unreadable_input");
    assert!(
        !o.stderr.contains("RUNFOIL_DUMMY_SECRET_FIX"),
        "{}",
        o.stderr
    );
}

/// fs-M1 and FS-5 for import: the destination is checked before the input is read, also
/// with --force, and a directory destination never loses an existing manifest.
#[test]
fn import_destination_is_checked_before_reading() {
    let w = Work::new();
    let raw = fixture(GOOD);
    fs::create_dir(w.path("outdir")).unwrap();
    w.write("outdir.manifest.json", b"keep");
    w.write("plain", b"x");
    for (out, force) in [
        ("missing/e.json", false),
        ("missing/e.json", true),
        ("outdir", true),
        ("plain/e.json", false),
    ] {
        let mut args = vec!["import", "strace", raw.to_str().unwrap(), "-o", out];
        if force {
            args.push("--force");
        }
        w.run(&args)
            .expect_operational()
            .expect_class("invalid_output");
    }
    assert_eq!(w.read("outdir.manifest.json"), b"keep");
}

/// The evidence budget: a small --max-evidence-bytes stops the import with
/// limit_max_evidence_bytes, says so on standard error, and the evidence stays within the
/// budget and verifies.
#[test]
fn max_evidence_bytes_stops_the_import_with_a_clear_warning() {
    let w = Work::new();
    let raw = fixture(GOOD);
    let o = w.run(&[
        "import",
        "strace",
        raw.to_str().unwrap(),
        "-o",
        "e.json",
        "--max-evidence-bytes",
        "16384",
    ]);
    o.expect(0);
    assert!(
        o.stderr
            .contains("warning: input processing stopped early (limit_max_evidence_bytes)"),
        "{}",
        o.stderr
    );
    assert!(o.stderr.contains("16384-byte budget"), "{}", o.stderr);
    let doc = w.read_json("e.json");
    assert_eq!(doc["accounting"]["stop_reason"], "limit_max_evidence_bytes");
    assert_eq!(doc["accounting"]["truncated"], true);
    assert_eq!(doc["limits"]["max_evidence_bytes"], 16384);
    assert!(w.read("e.json").len() <= 16384);
    w.run(&["verify", "e.json"]).expect(0);
    w.run(&[
        "import",
        "strace",
        raw.to_str().unwrap(),
        "-o",
        "z.json",
        "--max-evidence-bytes",
        "1073741824",
    ])
    .expect_operational()
    .expect_class("usage");
}

/// RI-6: a manifest that exists but is not a regular file (a FIFO or a directory) is an
/// input that cannot be read. Every command that verifies evidence reports it the way
/// `verify` does, promptly (no blocking open): exit 2, `error[unreadable_input]`, nothing on
/// standard output and no output file. `--allow-unverified` does not change this: it only
/// permits an absent manifest.
#[cfg(unix)]
#[test]
fn unreadable_manifest_is_the_same_operational_error_for_every_command() {
    use std::process::Command;
    let w = Work::new();
    w.import_fixture(GOOD, "good.json");
    w.run(&["baseline", "create", "-o", "base.json", "good.json"])
        .expect(0);
    for (dir, make) in [("fifo", "mkfifo"), ("dir", "mkdir")] {
        fs::create_dir(w.path(dir)).unwrap();
        fs::copy(w.path("good.json"), w.path(&format!("{dir}/good.json"))).unwrap();
        let special = format!("{dir}/good.json.manifest.json");
        let status = Command::new(make).arg(w.path(&special)).status().unwrap();
        assert!(status.success(), "{make}");
        let ev = format!("{dir}/good.json");
        let commands: Vec<Vec<&str>> = vec![
            vec!["verify", &ev],
            vec!["verify", &ev, "--format", "json"],
            vec!["verify", "good.json", "--manifest", &special],
            vec!["inspect", &ev],
            vec!["diagnose", &ev],
            vec!["diagnose", &ev, "--allow-unverified"],
            vec!["diagnose", "good.json", "--manifest", &special],
            vec!["graph", &ev, "-o", "out.json"],
            vec!["report", &ev, "-o", "out.md"],
            vec!["export", &ev],
            vec!["diff", &ev, "good.json"],
            vec!["diff", "good.json", &ev, "--format", "json"],
            vec![
                "diff",
                "good.json",
                "good.json",
                "--right-manifest",
                &special,
            ],
            vec!["fingerprint", &ev],
            vec!["fingerprint", "good.json", "--compare", &ev],
            vec![
                "fingerprint",
                "good.json",
                "--compare",
                "good.json",
                "--compare-manifest",
                &special,
            ],
            vec!["baseline", "create", "-o", "b.json", &ev],
            vec!["baseline", "compare", "base.json", &ev],
            // A baseline document that is not a regular file is the same kind of error.
            vec!["baseline", "inspect", &special],
            vec!["report", "good.json", "--baseline", &special],
        ];
        for args in commands {
            let o = w.run_bounded(&args, 20);
            assert_eq!(o.code, 2, "{args:?}: {}", o.stderr);
            o.expect_operational().expect_class("unreadable_input");
            assert!(
                o.stderr.contains("not a regular file"),
                "{args:?}: {}",
                o.stderr
            );
            for out in ["out.json", "out.md", "b.json"] {
                assert!(!w.path(out).exists(), "{args:?} wrote {out}");
            }
        }
    }
    // A manifest that was read but does not match stays a verification failure (exit 3).
    fs::write(w.path("good.json.manifest.json"), b"{ not json").unwrap();
    for cmd in ["verify", "diagnose"] {
        w.run(&[cmd, "good.json"])
            .expect(3)
            .expect_class("malformed_manifest");
    }
}

/// FS-5: a destination name the file system accepts can be written although the hidden
/// temporary name would not fit in 255 bytes in its full form; an evidence name whose
/// manifest name would exceed 255 bytes is refused before the input is read, also with
/// --force.
#[test]
fn long_output_names() {
    let w = Work::new();
    w.import_fixture(GOOD, "good.json");
    let name = format!("{}.md", "r".repeat(240));
    let o = w.run(&["report", "good.json", "-o", &name]);
    o.expect(0);
    assert!(w.path(&name).is_file());
    // The longest evidence name whose manifest name still fits.
    let raw = fixture(GOOD);
    let raw = raw.to_str().unwrap();
    let ok = format!("{}.json", "e".repeat(255 - ".manifest.json".len() - 5));
    w.run(&["import", "strace", raw, "-o", &ok]).expect(0);
    w.run(&["verify", &ok]).expect(0);
    let too_long = format!("{}.json", "f".repeat(255 - ".manifest.json".len() - 4));
    for force in [false, true] {
        let mut args = vec!["import", "strace", raw, "-o", too_long.as_str()];
        if force {
            args.push("--force");
        }
        let o = w.run(&args);
        o.expect_operational().expect_class("invalid_output");
        assert!(o.stderr.contains("256 bytes"), "{}", o.stderr);
        assert!(
            o.stderr.contains("255-byte file name limit"),
            "{}",
            o.stderr
        );
    }
    assert!(!w.path(&too_long).exists());
    // Nothing else (no temporary file) was left behind.
    let mut expected = vec![
        "good.json".to_string(),
        "good.json.manifest.json".to_string(),
        name,
        format!("{ok}.manifest.json"),
        ok,
    ];
    expected.sort();
    assert_eq!(w.entries(), expected);
}
