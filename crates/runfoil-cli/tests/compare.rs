//! diff, fingerprint and baseline commands through the compiled binary.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

mod common;

use std::fs;

use common::*;
use serde_json::Value;

/// A working directory with the three fixtures imported as good/renum/changed.json.
fn setup() -> Work {
    let w = Work::new();
    w.import_fixture(GOOD, "good.json");
    w.import_fixture(RENUMBERED, "renum.json");
    w.import_fixture(CHANGED, "changed.json");
    w
}

/// The same, built from the renamed variants.
fn setup_renamed() -> Work {
    let w = Work::new();
    w.import_text(&renamed_text(GOOD), "good.json");
    w.import_text(&renamed_text(RENUMBERED), "renum.json");
    w.import_text(&renamed_text(CHANGED), "changed.json");
    w
}

fn find<'a>(list: &'a Value, key: &str, target: &str) -> &'a Value {
    list.as_array()
        .unwrap()
        .iter()
        .find(|e| e[key] == target)
        .unwrap_or_else(|| panic!("no entry with {key}={target} in {list}"))
}

fn check_diff(w: &Work, app: &str) {
    let o = w.run(&["diff", "good.json", "changed.json", "--format", "json"]);
    o.expect(1);
    let d = o.json();
    assert_schema("diff.v1.schema.json", &d);
    assert_eq!(d["format"], "runfoil-diff");
    let added = find(&d["added"], "target", "/usr/bin/logger");
    assert_eq!(added["kind"], "exec");
    assert_eq!(added["right"][0]["outcome"], "completed");
    let conf = format!("/etc/{app}/{app}.conf");
    let m = find(&d["modified"], "target", &conf);
    assert_eq!(m["left"][0]["outcome"], "completed");
    assert_eq!(m["right"][0]["outcome"], "failed");
    assert_eq!(m["right"][0]["errno"], "ENOENT");
    assert_eq!(d["summary"]["modified"], 1);
    let root = format!("/usr/local/bin/{app}");
    let exit = find(&d["exits"], "role", &root);
    assert_eq!(exit["left"][0], "exited 0");
    assert_eq!(exit["right"][0], "exited 78");

    let o = w.run(&["diff", "good.json", "changed.json"]);
    o.expect(1);
    assert_no_ansi(&o.stdout);
    assert!(o.text().contains("+ exec exec /usr/bin/logger"));
    assert!(o.text().contains(&format!("~ file open_read {conf}")));

    // Same behavior with different PIDs, times and descriptors: no differences.
    let o = w.run(&["diff", "good.json", "renum.json", "--format", "json"]);
    o.expect(0);
    let d = o.json();
    assert_schema("diff.v1.schema.json", &d);
    for k in ["added", "removed", "modified"] {
        assert_eq!(d["summary"][k], 0, "{k}");
    }
    w.run(&["diff", "good.json", "renum.json"]).expect(0);
    // Diffing a capture against itself.
    w.run(&["diff", "changed.json", "changed.json"]).expect(0);
}

#[test]
fn diff_exit_codes_and_entries() {
    check_diff(&setup(), APP);
}

#[test]
fn diff_renamed_variant() {
    check_diff(&setup_renamed(), RENAMED_APP);
}

/// RI-M2: a committed copy of good.json whose events differ (one opened path) while its
/// capture metadata, and so its capture ID, is unchanged. It verifies.
fn colliding_copy(w: &Work, name: &str) {
    fs::copy(w.path("good.json"), w.path(name)).unwrap();
    let mut m = w.read_json("good.json.manifest.json");
    m["evidence"]["file"] = Value::from(name);
    fs::write(
        w.path(&format!("{name}.manifest.json")),
        serde_json::to_vec_pretty(&m).unwrap(),
    )
    .unwrap();
    let conf = Value::from(format!("/etc/{APP}/{APP}.conf"));
    edit_evidence(&w.path(name), |d| {
        let ev = d["events"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|e| {
                e["name"] == "openat"
                    && e["args"].as_array().unwrap().iter().any(|a| a["v"] == conf)
            })
            .expect("no open of the configuration file");
        for a in ev["args"].as_array_mut().unwrap() {
            if a["v"] == conf {
                a["v"] = Value::from("/etc/other.conf");
            }
        }
        if ev["ret"]["fd_path"] == conf {
            ev["ret"]["fd_path"] = Value::from("/etc/other.conf");
        }
    });
}

/// RI-M2: two inputs that carry the same capture ID but record different events are refused
/// with capture_id_collision (exit 3) by diff, baseline create, baseline compare and
/// report --baseline, because `<capture_id>:e<N>` would name different events on the two
/// sides. The same capture on both sides is still compared.
#[test]
fn capture_id_collisions_are_refused() {
    let w = setup();
    colliding_copy(&w, "collide.json");
    w.run(&["verify", "collide.json"]).expect(0);
    let id = w.read_json("good.json")["capture"]["capture_id"].clone();
    assert_eq!(w.read_json("collide.json")["capture"]["capture_id"], id);
    assert_ne!(
        w.read_json("collide.json")["events"],
        w.read_json("good.json")["events"]
    );
    for args in [
        &["diff", "good.json", "collide.json"][..],
        &["diff", "good.json", "collide.json", "--format", "json"],
        &["diff", "collide.json", "good.json", "--keep-temp-paths"],
    ] {
        let o = w.run(args);
        o.expect(3).expect_class("capture_id_collision");
        assert!(o.stdout.is_empty(), "{args:?}");
        assert!(o.stderr.contains(id.as_str().unwrap()), "{}", o.stderr);
    }
    // The same capture on both sides, or a byte-identical copy, is not a collision.
    w.run(&["diff", "good.json", "good.json"]).expect(0);
    fs::copy(w.path("good.json"), w.path("same.json")).unwrap();
    let mut m = w.read_json("good.json.manifest.json");
    m["evidence"]["file"] = Value::from("same.json");
    fs::write(
        w.path("same.json.manifest.json"),
        serde_json::to_vec_pretty(&m).unwrap(),
    )
    .unwrap();
    w.run(&["diff", "good.json", "same.json", "--format", "json"])
        .expect(0);
    // Baselines use the checked entry points too.
    let o = w.run(&[
        "baseline",
        "create",
        "-o",
        "b.json",
        "good.json",
        "collide.json",
    ]);
    o.expect(3).expect_class("capture_id_collision");
    assert!(!w.path("b.json").exists());
    w.run(&["baseline", "create", "-o", "b.json", "good.json"])
        .expect(0);
    for args in [
        &["baseline", "compare", "b.json", "collide.json"][..],
        &["report", "collide.json", "--baseline", "b.json"],
    ] {
        let o = w.run(args);
        o.expect(3).expect_class("capture_id_collision");
        assert!(o.stdout.is_empty(), "{args:?}");
    }
    w.run(&["baseline", "compare", "b.json", "good.json"])
        .expect(0);
    w.run(&["report", "good.json", "--baseline", "b.json"])
        .expect(0);
}

#[test]
fn diff_options_and_manifests() {
    let w = setup();
    for flag in ["--keep-temp-paths", "--count-multiplicity"] {
        let o = w.run(&["diff", "good.json", "renum.json", flag, "--format", "json"]);
        o.expect(0);
        let d = o.json();
        let key = flag.trim_start_matches("--").replace('-', "_");
        assert_eq!(d["options"][key.as_str()], true);
    }
    // Explicit manifests per side.
    fs::create_dir(w.path("m")).unwrap();
    fs::rename(w.path("good.json.manifest.json"), w.path("m/l.json")).unwrap();
    let o = w.run(&["diff", "good.json", "changed.json"]);
    o.expect(3).expect_class("missing_manifest");
    assert!(o.stdout.is_empty());
    let o = w.run(&[
        "diff",
        "good.json",
        "changed.json",
        "--left-manifest",
        "m/l.json",
    ]);
    o.expect(1);
    // The wrong manifest for a side fails verification.
    let o = w.run(&[
        "diff",
        "good.json",
        "changed.json",
        "--left-manifest",
        "changed.json.manifest.json",
    ]);
    o.expect(3);
    assert!(o.stdout.is_empty());
    // Unverified analysis is explicit and labelled.
    let o = w.run(&["diff", "good.json", "changed.json", "--allow-unverified"]);
    o.expect(1);
    assert!(o.text().contains("UNVERIFIED"));
    assert!(o.stderr.contains("UNVERIFIED"));
}

#[test]
fn fingerprints_equal_for_equivalent_runs() {
    let w = setup();
    let fp = |f: &str| {
        let o = w.run(&["fingerprint", f, "--format", "json"]);
        o.expect(0);
        let v = o.json();
        assert_schema("fingerprint.v1.schema.json", &v);
        v
    };
    let g = fp("good.json");
    let r = fp("renum.json");
    let c = fp("changed.json");
    assert_eq!(g["fingerprint"], r["fingerprint"]);
    assert_ne!(g["fingerprint"], c["fingerprint"]);
    assert_eq!(g["fingerprint"].as_str().unwrap().len(), 64);
    assert_ne!(g["capture_id"], r["capture_id"]);

    let o = w.run(&["fingerprint", "good.json"]);
    o.expect(0);
    assert!(o.text().starts_with("runfoil-fp/1 "));
    assert!(o.text().contains(g["fingerprint"].as_str().unwrap()));

    // --compare against evidence.
    let o = w.run(&["fingerprint", "good.json", "--compare", "renum.json"]);
    o.expect(0);
    assert!(o.text().contains("result EQUAL"));
    let o = w.run(&[
        "fingerprint",
        "good.json",
        "--compare",
        "changed.json",
        "--format",
        "json",
    ]);
    o.expect(1);
    let cmp = o.json();
    assert_eq!(cmp["format"], "runfoil-fingerprint-comparison");
    assert_eq!(cmp["format_version"], 1);
    assert_eq!(cmp["equal"], false);
    assert_schema("fingerprint.v1.schema.json", &cmp["left"]);
    assert_schema("fingerprint.v1.schema.json", &cmp["right"]);
    let o = w.run(&["fingerprint", "good.json", "--compare", "changed.json"]);
    o.expect(1);
    assert!(o.text().contains("result DIFFERENT"));

    // --compare against a saved fingerprint document.
    fs::write(w.path("fp.json"), serde_json::to_vec_pretty(&g).unwrap()).unwrap();
    let o = w.run(&["fingerprint", "renum.json", "--compare", "fp.json"]);
    o.expect(0);
    let o = w.run(&["fingerprint", "changed.json", "--compare", "fp.json"]);
    o.expect(1);
    // A saved document with other normalization options cannot be compared.
    let o = w.run(&[
        "fingerprint",
        "good.json",
        "--keep-temp-paths",
        "--format",
        "json",
    ]);
    o.expect(0);
    fs::write(w.path("fpk.json"), &o.stdout).unwrap();
    let o = w.run(&["fingerprint", "renum.json", "--compare", "fpk.json"]);
    o.expect_operational().expect_class("options_mismatch");
    let o = w.run(&[
        "fingerprint",
        "renum.json",
        "--keep-temp-paths",
        "--compare",
        "fpk.json",
    ]);
    o.expect(0);
    // An explicit manifest for the other side.
    let o = w.run(&[
        "fingerprint",
        "good.json",
        "--compare",
        "renum.json",
        "--compare-manifest",
        "renum.json.manifest.json",
    ]);
    o.expect(0);
    // A tampered fingerprint document is invalid.
    let mut bad = g.clone();
    bad["fingerprint"] = Value::from("zz");
    fs::write(w.path("bad.json"), serde_json::to_vec(&bad).unwrap()).unwrap();
    let o = w.run(&["fingerprint", "good.json", "--compare", "bad.json"]);
    o.expect(3);
    assert!(o.stdout.is_empty());
    // A saved document over the 1 MiB limit is too large, not evidence (whose errors would be
    // missing_manifest or unsupported_evidence_version, exit 3).
    let o = w.run(&["fingerprint", "good.json", "--format", "json"]);
    o.expect(0);
    let mut big = o.stdout.trim_ascii_end().to_vec();
    // Pretty-printed, with `format` as its first member.
    assert!(big.starts_with(b"{\n  \"format\": \"runfoil-fingerprint\""));
    assert_eq!(big.pop(), Some(b'}'));
    big.resize(1_048_577 - 1, b' ');
    big.push(b'}');
    assert_eq!(big.len(), 1_048_577);
    fs::write(w.path("big.fp.json"), &big).unwrap();
    let o = w.run(&["fingerprint", "good.json", "--compare", "big.fp.json"]);
    o.expect_operational().expect_class("too_large");
    assert!(o.stdout.is_empty());
}

/// Peak resident memory, in bytes, of one run of the binary in `w`, measured by
/// `/usr/bin/time` (`-l` on macOS, `-v` with GNU time on Linux), with the run's exit code.
/// `None` when that tool is not available.
fn peak_rss(w: &Work, args: &[&str]) -> Option<(u64, i32)> {
    use std::process::Command;
    let (flag, unit, marker) = if cfg!(target_os = "macos") {
        ("-l", 1, "maximum resident set size")
    } else if cfg!(target_os = "linux") {
        ("-v", 1024, "Maximum resident set size (kbytes):")
    } else {
        return None;
    };
    let out = Command::new("/usr/bin/time")
        .arg(flag)
        .arg(bin())
        .args(args)
        .current_dir(w.dir.path())
        .env("SOURCE_DATE_EPOCH", EPOCH)
        .output()
        .ok()?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    let value = stderr.lines().find_map(|line| {
        let line = line.trim();
        let number = line
            .strip_suffix(marker)
            .or_else(|| line.strip_prefix(marker))?;
        number.trim().parse::<u64>().ok()
    })?;
    Some((value * unit, out.status.code().unwrap_or(-1)))
}

/// The `fingerprint --compare OTHER` peek reads only OTHER's top-level `format`: a 1 MiB
/// document whose `format` is one large array costs about as much memory as one of the
/// same size whose array is in another member. Before the fix the array was built as a
/// `serde_json::Value` tree (about 16 times its size). Skipped when `/usr/bin/time` is not
/// available.
#[test]
fn fingerprint_peek_does_not_build_a_large_format_value() {
    let w = Work::new();
    w.import_fixture(GOOD, "good.json");
    let elements = (1024 * 1024 - 64) / 2;
    let array = format!("[{}0]", "0,".repeat(elements - 1));
    w.write(
        "array-format.json",
        format!("{{\"format\":{array},\"pad\":\"x\"}}"),
    );
    w.write(
        "array-pad.json",
        format!("{{\"format\":\"x\",\"pad\":{array}}}"),
    );
    let measure = |other: &str| {
        let mut best = None;
        for _ in 0..2 {
            let (rss, code) = peak_rss(&w, &["fingerprint", "good.json", "--compare", other])?;
            // Neither document is a fingerprint; as evidence it has no manifest.
            assert_eq!(code, 3, "{other}");
            best = Some(best.map_or(rss, |b: u64| b.min(rss)));
        }
        best
    };
    let (Some(control), Some(hostile)) = (measure("array-pad.json"), measure("array-format.json"))
    else {
        eprintln!("skipped: /usr/bin/time is not available");
        return;
    };
    let limit = control + 8 * 1024 * 1024;
    assert!(
        hostile <= limit,
        "peak RSS {hostile} with the array in `format`, {control} with it in another member"
    );
}

#[test]
fn fingerprints_of_renamed_variant() {
    let w = setup_renamed();
    w.run(&["fingerprint", "good.json", "--compare", "renum.json"])
        .expect(0);
    w.run(&["fingerprint", "good.json", "--compare", "changed.json"])
        .expect(1);
    // The demo name is part of the behavior, so renaming changes the fingerprint.
    let o = Work::new();
    o.import_fixture(GOOD, "good.json");
    let a = o
        .run(&["fingerprint", "good.json", "--format", "json"])
        .json();
    let b = w
        .run(&["fingerprint", "good.json", "--format", "json"])
        .json();
    assert_ne!(a["fingerprint"], b["fingerprint"]);
}

fn check_baseline(w: &Work, app: &str) {
    let o = w.run(&[
        "baseline",
        "create",
        "-o",
        "base.json",
        "good.json",
        "renum.json",
    ]);
    o.expect(0);
    assert!(o.stdout.is_empty());
    assert!(o.stderr.contains("wrote baseline"));
    assert_stderr_prefixed(&o.stderr);
    let b = w.read_json("base.json");
    assert_schema("baseline.v1.schema.json", &b);
    assert_eq!(b["format"], "runfoil-baseline");
    assert_eq!(b["name"], "base");
    assert_eq!(b["created_at"], "2024-12-04T08:13:20Z");
    assert_eq!(b["sources"].as_array().unwrap().len(), 2);
    for s in b["sources"].as_array().unwrap() {
        assert_eq!(s["manifest"], "verified");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(w.path("base.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let o = w.run(&["baseline", "inspect", "base.json", "--format", "json"]);
    o.expect(0);
    let i = o.json();
    assert_eq!(i["content_verified"], true);
    assert_eq!(i["name"], "base");
    let o = w.run(&["baseline", "inspect", "base.json"]);
    o.expect(0);
    assert!(o.text().starts_with("baseline base"));
    assert!(o.text().contains("(verified)"));

    // Equivalent run: no deviations.
    let o = w.run(&[
        "baseline",
        "compare",
        "base.json",
        "renum.json",
        "--format",
        "json",
    ]);
    o.expect(0);
    assert_eq!(o.json()["summary"]["deviations"], 0);
    w.run(&["baseline", "compare", "base.json", "good.json"])
        .expect(0);

    // Changed run: deviations with categories.
    let o = w.run(&[
        "baseline",
        "compare",
        "base.json",
        "changed.json",
        "--format",
        "json",
    ]);
    o.expect(1);
    let c = o.json();
    let devs = &c["deviations"];
    let exec = find(devs, "target", "/usr/bin/logger");
    assert_eq!(exec["category"], "new_execution");
    let conf = format!("/etc/{app}/{app}.conf");
    let changed = find(devs, "target", &conf);
    assert_eq!(changed["category"], "outcome_changed");
    assert_eq!(changed["observed"][0]["errno"], "ENOENT");
    assert_eq!(c["summary"]["by_category"]["new_execution"], 1);
    let o = w.run(&["baseline", "compare", "base.json", "changed.json"]);
    o.expect(1);
    assert_no_ansi(&o.stdout);
    assert!(o.text().contains("/usr/bin/logger"));
}

#[test]
fn baseline_create_inspect_compare() {
    check_baseline(&setup(), APP);
}

#[test]
fn baseline_renamed_variant() {
    check_baseline(&setup_renamed(), RENAMED_APP);
}

#[test]
fn baseline_names_options_and_overwrite() {
    let w = setup();
    let o = w.run(&[
        "baseline",
        "create",
        "-o",
        "b.json",
        "good.json",
        "--name",
        "nightly",
        "--keep-temp-paths",
    ]);
    o.expect(0);
    let b = w.read_json("b.json");
    assert_eq!(b["name"], "nightly");
    assert_eq!(b["options"]["keep_temp_paths"], true);
    // Comparison uses the baseline's own options.
    w.run(&["baseline", "compare", "b.json", "renum.json"])
        .expect(0);
    // Overwrite contract.
    let before = w.read("b.json");
    w.run(&["baseline", "create", "-o", "b.json", "changed.json"])
        .expect_operational()
        .expect_class("output_exists");
    assert_eq!(w.read("b.json"), before);
    w.run(&[
        "baseline",
        "create",
        "-o",
        "b.json",
        "changed.json",
        "--force",
    ])
    .expect(0);
    assert_ne!(w.read("b.json"), before);
    // Invalid names are rejected before anything is written.
    let o = w.run(&[
        "baseline",
        "create",
        "-o",
        "n.json",
        "good.json",
        "--name",
        "",
    ]);
    o.expect_operational();
    let long = "x".repeat(129);
    let o = w.run(&[
        "baseline",
        "create",
        "-o",
        "n.json",
        "good.json",
        "--name",
        &long,
    ]);
    o.expect_operational();
    assert!(!w.path("n.json").exists());
    let ok = "x".repeat(128);
    w.run(&[
        "baseline",
        "create",
        "-o",
        "n.json",
        "good.json",
        "--name",
        &ok,
    ])
    .expect(0);
}

#[test]
fn baseline_rejects_bad_inputs() {
    let w = setup();
    // The same evidence twice.
    let o = w.run(&[
        "baseline",
        "create",
        "-o",
        "b.json",
        "good.json",
        "good.json",
    ]);
    o.expect_operational().expect_class("duplicate_source");
    assert!(!w.path("b.json").exists());
    // Evidence without a manifest cannot become a baseline source.
    fs::copy(w.path("good.json"), w.path("copy.json")).unwrap();
    let o = w.run(&["baseline", "create", "-o", "b.json", "copy.json"]);
    o.expect(3).expect_class("missing_manifest");
    assert!(!w.path("b.json").exists());
    // More sources than allowed: refused before any input is read.
    let many: Vec<String> = (0..257).map(|i| format!("missing-{i}.json")).collect();
    let mut args = vec!["baseline", "create", "-o", "b.json"];
    args.extend(many.iter().map(String::as_str));
    let o = w.run(&args);
    o.expect_operational().expect_class("limit_exceeded");
    assert!(!w.path("b.json").exists());
}

#[test]
fn tampered_or_unsupported_baselines_are_invalid() {
    let w = setup();
    w.run(&["baseline", "create", "-o", "b.json", "good.json"])
        .expect(0);
    let mut b = w.read_json("b.json");
    b["behaviors"][0]["target"] = Value::from("/tmp/elsewhere");
    fs::write(w.path("t.json"), serde_json::to_vec_pretty(&b).unwrap()).unwrap();
    for args in [
        &["baseline", "inspect", "t.json"][..],
        &["baseline", "compare", "t.json", "changed.json"],
        &["report", "changed.json", "--baseline", "t.json"],
    ] {
        let o = w.run(args);
        o.expect(3).expect_class("content_mismatch");
        assert!(o.stdout.is_empty());
    }
    let mut b = w.read_json("b.json");
    b["format_version"] = Value::from(2);
    fs::write(w.path("v.json"), serde_json::to_vec_pretty(&b).unwrap()).unwrap();
    w.run(&["baseline", "inspect", "v.json"])
        .expect(3)
        .expect_class("unsupported_version");
    w.write("junk.json", b"not json");
    let o = w.run(&["baseline", "inspect", "junk.json"]);
    o.expect(3);
    assert!(o.stdout.is_empty());
    // Comparing requires verified evidence unless explicitly allowed.
    fs::copy(w.path("changed.json"), w.path("u.json")).unwrap();
    w.run(&["baseline", "compare", "b.json", "u.json"])
        .expect(3)
        .expect_class("missing_manifest");
    let o = w.run(&[
        "baseline",
        "compare",
        "b.json",
        "u.json",
        "--allow-unverified",
    ]);
    o.expect(1);
    assert!(o.text().contains("UNVERIFIED"));
}

#[test]
fn comparison_outputs_are_reproducible() {
    let a = setup();
    let b = setup();
    for w in [&a, &b] {
        w.run(&[
            "baseline",
            "create",
            "-o",
            "base.json",
            "good.json",
            "renum.json",
        ])
        .expect(0);
    }
    assert_eq!(a.read("base.json"), b.read("base.json"));
    let cases: &[&[&str]] = &[
        &["diff", "good.json", "changed.json", "--format", "json"],
        &["diff", "good.json", "changed.json"],
        &[
            "fingerprint",
            "good.json",
            "--compare",
            "changed.json",
            "--format",
            "json",
        ],
        &[
            "baseline",
            "compare",
            "base.json",
            "changed.json",
            "--format",
            "json",
        ],
        &["baseline", "inspect", "base.json", "--format", "json"],
    ];
    for args in cases {
        let x = a.run(args);
        let y = b.run(args);
        assert_eq!(x.code, y.code);
        assert_eq!(x.stdout, y.stdout, "{args:?}");
    }
}
