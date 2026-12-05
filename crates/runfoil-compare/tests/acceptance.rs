//! Acceptance scenarios on the hand-written synthetic fixtures: equivalent runs produce no
//! differences and identical fingerprints; the changed run shows the added execution and
//! the failed configuration open; baselines agree with the diff; a renamed variant behaves
//! identically (nothing is hardcoded); the dummy secret never leaks.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use runfoil_compare::*;
use runfoil_core::Outcome;

/// Expected names for the original fixtures or the renamed variant.
struct Names {
    app: String,
    conf: String,
}

impl Names {
    fn for_name(name: &str) -> Self {
        Self {
            app: format!("/usr/local/bin/{name}"),
            conf: format!("/etc/{name}/{name}.conf"),
        }
    }
}

fn assert_equivalent(good: &Loaded, renumbered: &Loaded) {
    assert_ne!(
        good.doc.capture.capture_id,
        renumbered.doc.capture.capture_id
    );
    for o in [
        opts(false, false),
        opts(true, false),
        opts(false, true),
        opts(true, true),
    ] {
        let d = diff(good.side(), renumbered.side(), &o, &limits());
        assert_eq!(d.summary.added, 0, "{o:?}: {:#?}", d.added);
        assert_eq!(d.summary.removed, 0, "{o:?}: {:#?}", d.removed);
        assert_eq!(d.summary.modified, 0, "{o:?}: {:#?}", d.modified);
        assert!(d.summary.unchanged > 10);
        assert!(!d.has_differences());
        assert!(d.exits.iter().all(|e| !e.changed));
        let a = good.fp(&o);
        let b = renumbered.fp(&o);
        assert_eq!(a.fingerprint, b.fingerprint, "{o:?}");
        assert!(!a.partial);
        assert!(compare_fingerprints(&a, &b).unwrap().equal);
        assert_eq!(
            canonical_bytes(&good.norm(&o)),
            canonical_bytes(&renumbered.norm(&o))
        );
    }
}

fn assert_changed(good: &Loaded, changed: &Loaded, names: &Names) {
    let d = diff(good.side(), changed.side(), &default_opts(), &limits());
    assert!(d.has_differences());
    assert!(!d.left.partial && !d.right.partial);

    // Added: exec of /usr/bin/logger by the application, referencing changed line 15.
    let logger = d
        .added
        .iter()
        .find(|c| c.kind == BehaviorKind::Exec && c.target == "/usr/bin/logger")
        .expect("added logger exec");
    assert_eq!(logger.op, OpClass::Exec);
    assert_eq!(logger.actor, names.app);
    assert!(logger.left.is_none());
    assert!(!logger.coverage_limited);
    let right = logger.right.as_ref().unwrap();
    assert_eq!(right.len(), 1);
    assert_eq!(right[0].outcome, Outcome::Completed);
    let first = &right[0].events[0];
    assert!(first.starts_with(&format!("{}:", changed.doc.capture.capture_id)));
    assert_eq!(resolve_line(&changed.doc, first), Some(15));
    assert_eq!(logger.argv.as_ref().unwrap()[0], "logger");

    // Modified: configuration open completed -> failed ENOENT, both sides referenced.
    let conf = d
        .modified
        .iter()
        .find(|c| c.kind == BehaviorKind::File && c.target == names.conf)
        .expect("modified configuration open");
    assert_eq!(conf.op, OpClass::OpenRead);
    assert_eq!(conf.actor, names.app);
    let l = conf.left.as_ref().unwrap();
    let r = conf.right.as_ref().unwrap();
    assert_eq!((l.len(), r.len()), (1, 1));
    assert_eq!(
        (l[0].outcome, l[0].errno.as_deref()),
        (Outcome::Completed, None)
    );
    assert_eq!(
        (r[0].outcome, r[0].errno.as_deref()),
        (Outcome::Failed, Some("ENOENT"))
    );
    assert_eq!(resolve_line(&good.doc, &l[0].events[0]), Some(11));
    assert_eq!(resolve_line(&changed.doc, &r[0].events[0]), Some(11));
    assert!(!conf.coverage_limited);

    // Removed: the gzip execution; the optional probe (negative control) is unchanged.
    assert!(
        d.removed
            .iter()
            .any(|c| c.kind == BehaviorKind::Exec && c.target == "/usr/bin/gzip")
    );
    for c in d.added.iter().chain(&d.removed).chain(&d.modified) {
        assert!(c.op != OpClass::Probe, "probe changed: {c:#?}");
    }

    // Exit status of the application role changed 0 -> 78.
    let exit = d.exits.iter().find(|e| e.role == names.app).unwrap();
    assert_eq!(exit.left, vec!["exited 0"]);
    assert_eq!(exit.right, vec!["exited 78"]);
    assert!(exit.changed);

    // Summary agrees with the lists.
    assert_eq!(d.summary.added, d.added.len() as u64);
    assert_eq!(d.summary.removed, d.removed.len() as u64);
    assert_eq!(d.summary.modified, d.modified.len() as u64);
    assert_eq!(d.summary.modified, 1);

    // Different outcome -> different fingerprint.
    assert_ne!(
        good.fp(&default_opts()).fingerprint,
        changed.fp(&default_opts()).fingerprint
    );
    assert!(
        !compare_fingerprints(&good.fp(&default_opts()), &changed.fp(&default_opts()))
            .unwrap()
            .equal
    );
}

fn assert_baseline(good: &Loaded, renumbered: &Loaded, changed: &Loaded, names: &Names) {
    let b = create(
        &[good.input()],
        "known good",
        &default_opts(),
        None,
        &limits(),
    )
    .unwrap();
    let parsed = parse_baseline(&b.to_json_bytes()).unwrap();
    assert_eq!(parsed, b);
    let ins = inspect(&parsed).unwrap();
    assert!(ins.content_verified);
    assert_eq!(ins.sources.len(), 1);
    assert_eq!(ins.sources[0].capture_id, good.doc.capture.capture_id);
    assert_eq!(ins.sources[0].evidence_sha256, good.sha);
    assert_eq!(ins.sources[0].input_sha256, good.doc.capture.source.sha256);
    assert!(ins.executions.iter().any(|e| e.program == "/usr/bin/gzip"));
    assert!(
        ins.destinations
            .contains(&"inet:127.0.0.1:7070".to_string())
    );
    // Dependencies are the files the runtime established for the library loads (the open and
    // the mmap of libc), taken verbatim, sorted and unique. The fixture opens `/lib/...` and
    // its `-y` annotations name the kernel-resolved file `/usr/lib/...`; the runtime keeps the
    // annotation (direct evidence), so both loads name the same file.
    let mapped: std::collections::BTreeSet<String> = good
        .rt
        .ops
        .iter()
        .filter(|o| o.kind == runfoil_runtime::OpKind::MapLibrary)
        .filter_map(|o| o.path.as_ref().map(|p| p.path.clone()))
        .collect();
    assert_eq!(
        mapped.iter().map(String::as_str).collect::<Vec<_>>(),
        ["/usr/lib/x86_64-linux-gnu/libc.so.6"]
    );
    assert_eq!(ins.dependencies, mapped.into_iter().collect::<Vec<_>>());
    assert_eq!(ins.trust.operator_trust, "not_established");

    // Equivalent run: no deviations.
    let same = compare(
        &parsed,
        &renumbered.doc,
        &renumbered.rt,
        &default_opts(),
        &limits(),
    )
    .unwrap();
    assert!(!same.has_deviations(), "{:#?}", same.deviations);
    assert_eq!(same.summary.deviations, 0);
    assert!(same.exits.iter().all(|e| e.new_statuses.is_empty()));

    // Changed run: new execution and outcome change.
    let c = compare(
        &parsed,
        &changed.doc,
        &changed.rt,
        &default_opts(),
        &limits(),
    )
    .unwrap();
    assert!(c.has_deviations());
    let exec = c
        .deviations
        .iter()
        .find(|d| d.category == DeviationCategory::NewExecution)
        .expect("new execution");
    assert_eq!(exec.target, "/usr/bin/logger");
    assert_eq!(exec.actor, names.app);
    assert!(exec.baseline.is_none());
    let ev = &exec.observed.as_ref().unwrap()[0].events[0];
    assert_eq!(resolve_line(&changed.doc, ev), Some(15));
    let failed = c
        .deviations
        .iter()
        .find(|d| d.category == DeviationCategory::OutcomeChanged && d.target == names.conf)
        .expect("outcome change");
    let base = failed.baseline.as_ref().unwrap();
    assert_eq!(base[0].outcome, Outcome::Completed);
    let obs = failed.observed.as_ref().unwrap();
    assert_eq!(obs[0].outcome, Outcome::Failed);
    assert_eq!(obs[0].errno.as_deref(), Some("ENOENT"));
    assert!(c.deviations.iter().any(|d| {
        d.category == DeviationCategory::NewDestination && d.target == "unix:/dev/log"
    }));
    assert!(c.deviations.iter().any(|d| {
        d.category == DeviationCategory::MissingBehavior
            && d.kind == BehaviorKind::Exec
            && d.target == "/usr/bin/gzip"
            && !d.coverage_limited
    }));
    let exit = c.exits.iter().find(|e| e.role == names.app).unwrap();
    assert_eq!(exit.new_statuses, vec!["exited 78"]);
    assert_eq!(
        c.summary.by_category["new_execution"]
            + c.summary.by_category["outcome_changed"]
            + c.summary.by_category["new_destination"]
            + c.summary.by_category["new_dependency"]
            + c.summary.by_category["new_modification"]
            + c.summary.by_category["new_behavior"]
            + c.summary.by_category["count_changed"]
            + c.summary.by_category["missing_behavior"],
        c.summary.deviations
    );
}

#[test]
fn good_and_renumbered_are_equivalent() {
    assert_equivalent(&load_fixture(GOOD), &load_fixture(RENUMBERED));
}

#[test]
fn good_and_changed_differ_as_labelled() {
    assert_changed(
        &load_fixture(GOOD),
        &load_fixture(CHANGED),
        &Names::for_name(DEMO_NAME),
    );
}

#[test]
fn baseline_from_good_flags_changed_and_accepts_renumbered() {
    assert_baseline(
        &load_fixture(GOOD),
        &load_fixture(RENUMBERED),
        &load_fixture(CHANGED),
        &Names::for_name(DEMO_NAME),
    );
}

#[test]
fn renamed_variant_behaves_identically() {
    let good = load_renamed(GOOD);
    let renumbered = load_renamed(RENUMBERED);
    let changed = load_renamed(CHANGED);
    assert!(
        !good
            .doc
            .events
            .iter()
            .any(|e| format!("{e:?}").contains(DEMO_NAME))
    );
    let names = Names::for_name(RENAMED);
    assert_equivalent(&good, &renumbered);
    assert_changed(&good, &changed, &names);
    assert_baseline(&good, &renumbered, &changed, &names);

    // Same shape as the original: identical counts per change list and category.
    let orig = diff(
        load_fixture(GOOD).side(),
        load_fixture(CHANGED).side(),
        &default_opts(),
        &limits(),
    );
    let ren = diff(good.side(), changed.side(), &default_opts(), &limits());
    assert_eq!(orig.summary, ren.summary);
    let strip = |d: &Diff| -> Vec<(BehaviorKind, OpClass)> {
        d.added
            .iter()
            .chain(&d.removed)
            .chain(&d.modified)
            .map(|c| (c.kind, c.op))
            .collect()
    };
    let mut a = strip(&orig);
    let mut b = strip(&ren);
    a.sort();
    b.sort();
    assert_eq!(a, b);
    // The fingerprint differs from the original only because names differ.
    assert_ne!(
        load_fixture(GOOD).fp(&default_opts()).fingerprint,
        good.fp(&default_opts()).fingerprint
    );
    let canon = String::from_utf8(canonical_bytes(&good.norm(&default_opts()))).unwrap();
    let orig_canon =
        String::from_utf8(canonical_bytes(&load_fixture(GOOD).norm(&default_opts()))).unwrap();
    let mut x: Vec<&str> = orig_canon.lines().collect();
    let replaced = orig_canon.replace(DEMO_NAME, RENAMED);
    let mut y: Vec<&str> = replaced.lines().collect();
    let mut z: Vec<&str> = canon.lines().collect();
    x.sort();
    y.sort();
    z.sort();
    assert_eq!(y, z);
    assert_eq!(x.len(), z.len());
}

#[test]
fn roles_are_actors_and_execs_belong_to_their_caller() {
    let good = load_fixture(GOOD);
    let n = good.norm(&default_opts());
    let app = "/usr/local/bin/notewell";
    let child = "/usr/local/bin/notewell>/usr/bin/gzip";
    let root_exec = find(&n, BehaviorKind::Exec, OpClass::Exec, app).unwrap();
    assert_eq!(
        root_exec.key.actor, "",
        "the root exec is performed by the launcher"
    );
    let gzip = find(&n, BehaviorKind::Exec, OpClass::Exec, "/usr/bin/gzip").unwrap();
    assert_eq!(gzip.key.actor, app);
    let spawn = find(&n, BehaviorKind::Process, OpClass::Spawn, child).unwrap();
    assert_eq!(spawn.key.actor, app);
    let created = find(
        &n,
        BehaviorKind::File,
        OpClass::CreateNew,
        "/var/lib/notewell/daily.db.gz",
    )
    .unwrap();
    assert_eq!(created.key.actor, child);
    let write = find(
        &n,
        BehaviorKind::File,
        OpClass::Write,
        "/var/lib/notewell/daily.db",
    )
    .unwrap();
    assert_eq!(write.variants[0].outcome, Outcome::Completed);
    let tty = find(&n, BehaviorKind::File, OpClass::Write, "/dev/pts/<pty>").unwrap();
    assert_eq!(tty.key.actor, app);
    assert!(
        find(
            &n,
            BehaviorKind::Network,
            OpClass::Connect,
            "inet:127.0.0.1:7070"
        )
        .is_some()
    );
    assert!(
        find(
            &n,
            BehaviorKind::Network,
            OpClass::Send,
            "inet:127.0.0.1:7070"
        )
        .is_some()
    );
    assert!(find(&n, BehaviorKind::Signal, OpClass::SignalReceived, "SIGCHLD").is_some());
    assert!(find(&n, BehaviorKind::Process, OpClass::Exit, "0").is_some());
    let probe = find(
        &n,
        BehaviorKind::File,
        OpClass::Probe,
        "/home/alice/.notewell.local.conf",
    )
    .unwrap();
    assert_eq!(probe.variants[0].errno.as_deref(), Some("ENOENT"));
    // No per-capture identifier appears in any key.
    for b in &n.behaviors {
        for field in [b.key.actor.as_str(), b.key.target.as_str()] {
            assert!(!field.contains(&n.capture_id));
            assert!(
                !field.contains("4242") && !field.contains("4243"),
                "{field}"
            );
        }
    }
    assert_eq!(n.exits.len(), 2);
    assert!(!n.partial);
    assert!(n.notes.is_empty());
}

#[test]
fn outputs_never_contain_the_dummy_secret() {
    let good = load_fixture(GOOD);
    let changed = load_fixture(CHANGED);
    let d = diff(good.side(), changed.side(), &default_opts(), &limits());
    let b = create(&[good.input()], "good", &default_opts(), None, &limits()).unwrap();
    let c = compare(&b, &changed.doc, &changed.rt, &default_opts(), &limits()).unwrap();
    let ins = inspect(&b).unwrap();
    let fp = good.fp(&default_opts());
    let outputs: Vec<Vec<u8>> = vec![
        d.to_json_bytes(),
        b.to_json_bytes(),
        c.to_json_bytes(),
        ins.to_json_bytes(),
        fp.to_json_bytes(),
        canonical_bytes(&good.norm(&default_opts())),
        serde_json::to_vec(&good.norm(&default_opts())).unwrap(),
        render_diff_text(&d, 1000).into_bytes(),
        render_comparison_text(&c, 1000).into_bytes(),
        render_inspection_text(&ins, 1000).into_bytes(),
        render_fingerprint_text(&fp).into_bytes(),
    ];
    for (i, o) in outputs.iter().enumerate() {
        let text = String::from_utf8_lossy(o);
        assert!(
            !text.contains(DUMMY_SECRET),
            "output {i} leaks the dummy secret"
        );
        assert!(!text.is_empty());
    }
    // The (redacted) argv detail is kept, without the secret.
    let n = good.norm(&default_opts());
    let root = find(
        &n,
        BehaviorKind::Exec,
        OpClass::Exec,
        "/usr/local/bin/notewell",
    )
    .unwrap();
    let argv = root.argv.as_ref().unwrap();
    assert!(argv.iter().any(|a| a.starts_with("--password=")));
    assert!(argv.iter().all(|a| !a.contains(DUMMY_SECRET)));
}
