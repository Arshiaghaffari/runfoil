//! Path normalization of the `runfoil-norm/1` profile.
//!
//! Paths arrive lexically normalized from the runtime layer. This module removes the parts
//! that differ between equivalent runs:
//!
//! * **Always** (kernel-assigned numbers, like PIDs and descriptors):
//!   `/proc/<digits>` → `/proc/<pid>`, `/proc/<x>/task/<digits>` → `/proc/<x>/task/<tid>`,
//!   `/proc/<x>/fd/<digits>` and `/proc/<x>/fdinfo/<digits>` → `<fd>`,
//!   `/dev/fd/<digits>` → `/dev/fd/<fd>`, `/dev/pts/<digits>` → `/dev/pts/<pty>`.
//! * **Unless `keep_temp_paths`**: under a temporary root (`/tmp/`, `/var/tmp/`,
//!   `/dev/shm/`, `/run/user/<uid>/`), every random-looking token of every later path
//!   component is replaced by `<tmp>` (see [`is_random_token`]).

use crate::options::NormalizationOptions;

/// Replacement for a random-looking token under a temporary root.
pub const TMP_PLACEHOLDER: &str = "<tmp>";
/// Replacement for a PID component of a `/proc` path.
pub const PID_PLACEHOLDER: &str = "<pid>";
/// Replacement for a TID component of a `/proc/<x>/task` path.
pub const TID_PLACEHOLDER: &str = "<tid>";
/// Replacement for a descriptor number in `/proc/<x>/fd`, `/proc/<x>/fdinfo`, `/dev/fd`.
pub const FD_PLACEHOLDER: &str = "<fd>";
/// Replacement for a pseudo-terminal number in `/dev/pts`.
pub const PTY_PLACEHOLDER: &str = "<pty>";

/// Minimum length of a mixed-class token considered random-looking.
const MIN_MIXED_TOKEN: usize = 6;
/// Minimum number of character-class transitions in a mixed-class random-looking token.
const MIN_TRANSITIONS: usize = 3;
/// Minimum length of an all-digit token considered volatile.
const MIN_DIGIT_TOKEN: usize = 3;

fn all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Character class used by [`is_random_token`].
fn class(b: u8) -> u8 {
    if b.is_ascii_digit() {
        0
    } else if b.is_ascii_lowercase() {
        1
    } else {
        2
    }
}

/// True when an ASCII-alphanumeric token looks machine-generated:
///
/// * it consists only of digits and has at least 3 of them (PIDs, counters, timestamps), or
/// * it has at least 6 characters and at least 3 transitions between the character classes
///   digit / lowercase / uppercase between adjacent characters (`k3Jd9a`, `a1b2c3`,
///   `Qp7Zr2mW0b`).
///
/// Ordinary words (`cache`, `python3`, `X11`) are kept. This is a documented heuristic:
/// lowercase-only random names are not detected, and CamelCase words of 6+ letters with 3
/// case changes are replaced. Use `keep_temp_paths` to disable it.
pub fn is_random_token(token: &str) -> bool {
    let bytes = token.as_bytes();
    if !bytes.iter().all(u8::is_ascii_alphanumeric) || bytes.is_empty() {
        return false;
    }
    if bytes.iter().all(u8::is_ascii_digit) {
        return bytes.len() >= MIN_DIGIT_TOKEN;
    }
    if bytes.len() < MIN_MIXED_TOKEN {
        return false;
    }
    let transitions = bytes
        .windows(2)
        .filter(|w| match w {
            [a, b] => class(*a) != class(*b),
            _ => false,
        })
        .count();
    transitions >= MIN_TRANSITIONS
}

/// Replaces every random-looking token (maximal run of ASCII alphanumerics) of one path
/// component by [`TMP_PLACEHOLDER`]. Other characters are kept.
fn scrub_component(comp: &str) -> String {
    let mut out = String::with_capacity(comp.len());
    let mut run_start: Option<usize> = None;
    let flush = |out: &mut String, start: usize, end: usize| {
        let token = comp.get(start..end).unwrap_or("");
        if is_random_token(token) {
            out.push_str(TMP_PLACEHOLDER);
        } else {
            out.push_str(token);
        }
    };
    for (i, c) in comp.char_indices() {
        if c.is_ascii_alphanumeric() {
            if run_start.is_none() {
                run_start = Some(i);
            }
        } else {
            if let Some(start) = run_start.take() {
                flush(&mut out, start, i);
            }
            out.push(c);
        }
    }
    if let Some(start) = run_start {
        flush(&mut out, start, comp.len());
    }
    out
}

/// Number of leading components (including the empty one before the first `/`) that form a
/// temporary root, if `comps` starts with one.
fn temp_root_len(comps: &[&str]) -> Option<usize> {
    match comps {
        ["", "tmp", _, ..] => Some(2),
        ["", "var", "tmp", _, ..] | ["", "dev", "shm", _, ..] => Some(3),
        ["", "run", "user", uid, _, ..] if all_digits(uid) => Some(4),
        _ => None,
    }
}

/// Component of `comps` at `i`, or `""`.
fn comp(comps: &[String], i: usize) -> &str {
    comps.get(i).map(String::as_str).unwrap_or("")
}

/// Replaces kernel-assigned numbers in `/proc`, `/dev/fd` and `/dev/pts` paths.
fn scrub_volatile(comps: &mut [String]) {
    // Decide first (immutable view), then replace.
    let mut replace: Vec<(usize, &'static str)> = Vec::new();
    match (comp(comps, 1), comp(comps, 2)) {
        ("proc", base) if !base.is_empty() => {
            if all_digits(base) {
                replace.push((2, PID_PLACEHOLDER));
            }
            let mut i = 3;
            if comp(comps, 3) == "task" && all_digits(comp(comps, 4)) {
                replace.push((4, TID_PLACEHOLDER));
                i = 5;
            }
            let dir = comp(comps, i);
            let next = i.saturating_add(1);
            if (dir == "fd" || dir == "fdinfo") && all_digits(comp(comps, next)) {
                replace.push((next, FD_PLACEHOLDER));
            }
        }
        ("dev", "fd") if all_digits(comp(comps, 3)) => replace.push((3, FD_PLACEHOLDER)),
        ("dev", "pts") if all_digits(comp(comps, 3)) => replace.push((3, PTY_PLACEHOLDER)),
        _ => {}
    }
    for (i, placeholder) in replace {
        if let Some(c) = comps.get_mut(i) {
            *c = placeholder.to_string();
        }
    }
}

/// Normalizes a path for use in a behavior key. Relative paths (`./rel`, relation unknown)
/// and placeholders (`?`) are returned unchanged.
pub fn normalize_path(path: &str, opts: &NormalizationOptions) -> String {
    if !path.starts_with('/') {
        return path.to_string();
    }
    let raw: Vec<&str> = path.split('/').collect();
    let temp_root = if opts.keep_temp_paths {
        None
    } else {
        temp_root_len(&raw)
    };
    let mut comps: Vec<String> = raw
        .iter()
        .enumerate()
        .map(|(i, c)| match temp_root {
            Some(root) if i >= root => scrub_component(c),
            _ => (*c).to_string(),
        })
        .collect();
    scrub_volatile(&mut comps);
    comps.join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEFAULT: NormalizationOptions = NormalizationOptions {
        keep_temp_paths: false,
        count_multiplicity: false,
    };
    const KEEP: NormalizationOptions = NormalizationOptions {
        keep_temp_paths: true,
        count_multiplicity: false,
    };

    #[test]
    fn random_tokens() {
        for t in [
            "k3Jd9a",
            "a1b2c3d4",
            "Qp7Zr2mW0b",
            "KjdUeoAbQz",
            "4242",
            "123",
        ] {
            assert!(is_random_token(t), "{t}");
        }
        for t in [
            "cache", "python3", "X11", "unix", "12", "abc12", "systemd", "", "a-b",
        ] {
            assert!(!is_random_token(t), "{t}");
        }
        // Boundaries: 5 vs 6 characters, 2 vs 3 transitions.
        assert!(!is_random_token("a1b2c"));
        assert!(is_random_token("a1b2cd"));
        assert!(!is_random_token("abc123"));
        assert!(is_random_token("ab1c23"));
    }

    #[test]
    fn temp_roots() {
        assert_eq!(
            normalize_path("/tmp/tmp.Qp7Zr2mW0b/out.txt", &DEFAULT),
            "/tmp/tmp.<tmp>/out.txt"
        );
        assert_eq!(
            normalize_path("/tmp/app-4242.lock", &DEFAULT),
            "/tmp/app-<tmp>.lock"
        );
        assert_eq!(
            normalize_path("/var/tmp/k3Jd9a/x", &DEFAULT),
            "/var/tmp/<tmp>/x"
        );
        assert_eq!(
            normalize_path("/dev/shm/sem.a1b2c3", &DEFAULT),
            "/dev/shm/sem.<tmp>"
        );
        assert_eq!(
            normalize_path("/run/user/1000/app/a1b2c3d4.sock", &DEFAULT),
            "/run/user/1000/app/<tmp>.sock"
        );
        assert_eq!(
            normalize_path("/tmp/.X11-unix/X0", &DEFAULT),
            "/tmp/.X11-unix/X0"
        );
        // Not a temporary root: kept verbatim.
        assert_eq!(
            normalize_path("/etc/a1b2c3d4.conf", &DEFAULT),
            "/etc/a1b2c3d4.conf"
        );
        assert_eq!(normalize_path("/tmpx/a1b2c3d4", &DEFAULT), "/tmpx/a1b2c3d4");
        assert_eq!(
            normalize_path("/run/user/x/a1b2c3d4", &DEFAULT),
            "/run/user/x/a1b2c3d4"
        );
        // The root directory itself is not scrubbed.
        assert_eq!(normalize_path("/tmp", &DEFAULT), "/tmp");
        assert_eq!(normalize_path("/run/user/1000", &DEFAULT), "/run/user/1000");
        // keep_temp_paths disables it.
        assert_eq!(
            normalize_path("/tmp/tmp.Qp7Zr2mW0b/out.txt", &KEEP),
            "/tmp/tmp.Qp7Zr2mW0b/out.txt"
        );
    }

    #[test]
    fn volatile_numbers_always_dropped() {
        for opts in [DEFAULT, KEEP] {
            assert_eq!(
                normalize_path("/proc/4242/status", &opts),
                "/proc/<pid>/status"
            );
            assert_eq!(
                normalize_path("/proc/4242/task/4243/stat", &opts),
                "/proc/<pid>/task/<tid>/stat"
            );
            assert_eq!(
                normalize_path("/proc/self/fd/7", &opts),
                "/proc/self/fd/<fd>"
            );
            assert_eq!(
                normalize_path("/proc/1/fdinfo/12", &opts),
                "/proc/<pid>/fdinfo/<fd>"
            );
            assert_eq!(normalize_path("/dev/fd/3", &opts), "/dev/fd/<fd>");
            assert_eq!(normalize_path("/dev/pts/12", &opts), "/dev/pts/<pty>");
            assert_eq!(normalize_path("/dev/pts/ptmx", &opts), "/dev/pts/ptmx");
            assert_eq!(normalize_path("/proc/self/maps", &opts), "/proc/self/maps");
            assert_eq!(normalize_path("/proc", &opts), "/proc");
            assert_eq!(
                normalize_path("/proc/sys/kernel", &opts),
                "/proc/sys/kernel"
            );
        }
    }

    #[test]
    fn relative_and_placeholders_unchanged() {
        assert_eq!(
            normalize_path("./conf/a1b2c3d4", &DEFAULT),
            "./conf/a1b2c3d4"
        );
        assert_eq!(normalize_path("?", &DEFAULT), "?");
        assert_eq!(normalize_path("", &DEFAULT), "");
        assert_eq!(normalize_path("/", &DEFAULT), "/");
    }

    #[test]
    fn non_ascii_is_a_separator() {
        assert_eq!(normalize_path("/tmp/ü-a1b2c3d4", &DEFAULT), "/tmp/ü-<tmp>");
    }

    #[test]
    fn idempotent() {
        for p in [
            "/tmp/tmp.Qp7Zr2mW0b/out.txt",
            "/proc/4242/task/4243/fd/3",
            "/run/user/1000/a1b2c3d4",
            "/dev/pts/3",
        ] {
            let once = normalize_path(p, &DEFAULT);
            assert_eq!(normalize_path(&once, &DEFAULT), once);
        }
    }
}
