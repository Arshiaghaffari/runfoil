//! Property tests: invariance under per-capture renumbering and reordering, escaping, path
//! normalization idempotence, diff symmetry.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use proptest::prelude::*;
use runfoil_compare::*;

fn unescape(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn renumbered_runs_normalize_identically(
        pid in 2u32..60_000,
        fd in 3u32..1000,
        t0 in 1_000_000_000u64..2_000_000_000,
        temp in "[a-z][0-9][A-Z][a-z][0-9][A-Z][a-zA-Z0-9]{4}",
    ) {
        let reference = Synth::default().load();
        let variant = Synth {
            pid,
            fd,
            t0,
            temp_dir: format!("tmp.{temp}"),
            ..Synth::default()
        }
        .load();
        let o = default_opts();
        prop_assert_eq!(
            canonical_bytes(&reference.norm(&o)),
            canonical_bytes(&variant.norm(&o))
        );
        prop_assert_eq!(reference.fp(&o).fingerprint, variant.fp(&o).fingerprint);
        let d = diff(reference.side(), variant.side(), &o, &limits());
        prop_assert!(!d.has_differences());
    }

    #[test]
    fn ordering_of_independent_operations_is_ignored(
        ops in proptest::collection::btree_set(("[a-z]{1,8}", any::<bool>()), 1..12),
        seed in any::<u64>(),
    ) {
        let ops: Vec<(String, bool)> = ops.into_iter().collect();
        let render = |order: &[usize]| {
            let mut text = String::from(
                "100  1.000001 execve(\"/usr/bin/o\", [\"o\"], 0x1 /* 1 var */) = 0\n",
            );
            for (i, &k) in order.iter().enumerate() {
                let (name, ok) = &ops[k];
                let ret = if *ok {
                    format!("3</srv/{name}>")
                } else {
                    "-1 ENOENT (No such file or directory)".to_string()
                };
                text.push_str(&format!(
                    "100  2.{:06} openat(AT_FDCWD, \"/srv/{name}\", O_RDONLY) = {ret}\n",
                    i + 1
                ));
            }
            text.push_str("100  3.000000 exit_group(0) = ?\n100  3.000001 +++ exited with 0 +++\n");
            text
        };
        let forward: Vec<usize> = (0..ops.len()).collect();
        let mut shuffled = forward.clone();
        // Deterministic Fisher-Yates from the seed.
        let mut state = seed | 1;
        for i in (1..shuffled.len()).rev() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let j = (state % (i as u64 + 1)) as usize;
            shuffled.swap(i, j);
        }
        let a = load_text(&render(&forward));
        let b = load_text(&render(&shuffled));
        for o in [opts(false, false), opts(false, true)] {
            let fa = a.fp(&o);
            prop_assert!(!fa.partial, "{:?}", fa.notes);
            // exec + one canonical line per distinct (name, outcome) pair + exit: a failed
            // and a successful open of the same path are two variants, hence two lines.
            // `ops` is a set of pairs, so its length is the number of distinct pairs.
            prop_assert_eq!(fa.behavior_count, ops.len() as u64 + 2);
            prop_assert_eq!(fa.fingerprint, b.fp(&o).fingerprint);
        }
    }

    #[test]
    fn escaped_fields_round_trip_and_never_split_lines(s in "\\PC*|[\\t\\n\\\\a-z]{0,20}") {
        let e = escape_field(&s);
        prop_assert!(!e.contains('\t'));
        prop_assert!(!e.contains('\n'));
        prop_assert_eq!(unescape(&e), s);
    }

    #[test]
    fn path_normalization_is_idempotent(
        root in prop::sample::select(vec!["/tmp", "/var/tmp", "/dev/shm", "/run/user/1000", "/etc", "/proc", "/dev/pts"]),
        comps in proptest::collection::vec("[a-zA-Z0-9._-]{1,12}", 0..5),
        keep in any::<bool>(),
    ) {
        let path = std::iter::once(root.to_string()).chain(comps).collect::<Vec<_>>().join("/");
        let o = opts(keep, false);
        let once = normalize_path(&path, &o);
        prop_assert_eq!(normalize_path(&once, &o), once.clone());
        prop_assert_eq!(once.matches('/').count(), path.matches('/').count());
        if keep && !path.starts_with("/proc") && !path.starts_with("/dev") {
            prop_assert_eq!(once, path);
        }
    }

    #[test]
    fn random_tokens_are_alphanumeric(t in "[ -~]{0,16}") {
        if is_random_token(&t) {
            prop_assert!(t.bytes().all(|b| b.is_ascii_alphanumeric()));
            prop_assert!(t.len() >= 3);
        }
    }
}

#[test]
fn diff_is_antisymmetric_and_reflexive() {
    let good = load_fixture(GOOD);
    let changed = load_fixture(CHANGED);
    for o in [opts(false, false), opts(true, true)] {
        let lr = diff(good.side(), changed.side(), &o, &limits());
        let rl = diff(changed.side(), good.side(), &o, &limits());
        assert_eq!(lr.summary.added, rl.summary.removed);
        assert_eq!(lr.summary.removed, rl.summary.added);
        assert_eq!(lr.summary.modified, rl.summary.modified);
        assert_eq!(lr.summary.unchanged, rl.summary.unchanged);
        let same = diff(good.side(), good.side(), &o, &limits());
        assert!(!same.has_differences());
        assert_eq!(same.summary.unchanged, good.norm(&o).behaviors.len() as u64);
        // Through the normalized entry point as well.
        let n = good.norm(&o);
        assert_eq!(diff_normalized(&n, &n).unwrap(), same);
    }
    let a = good.norm(&opts(false, false));
    let b = good.norm(&opts(false, true));
    assert_eq!(
        diff_normalized(&a, &b).unwrap_err().class(),
        "options_mismatch"
    );
    let mut c = a.clone();
    c.profile = "runfoil-norm/0".into();
    assert_eq!(
        diff_normalized(&c, &a).unwrap_err().class(),
        "unknown_profile"
    );
}
