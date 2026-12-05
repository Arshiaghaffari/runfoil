//! `--redact-home` for recorded path arguments that import redaction could not see: a
//! relative argument (`../alice/x` under the cwd `/home/bob`, `alice` under `/home`, or the
//! relative `sun_path` of an `AF_UNIX` socket address) names a home user only once the runtime
//! has joined and normalized it. (An absolute argument is already read lexically by import
//! redaction: `/home/bob/../carol` is recorded as `/home/[USER]/../[USER]`.) The runtime
//! redacts the paths it produces
//! (`runfoil_runtime` crate documentation, Paths); this module finds the matching components
//! of the recorded argument, for outputs that show recorded arguments next to them.

use runfoil_core::redact::redact_home_paths;

/// The `--redact-home` user-name replacement (`runfoil_core::redact`).
pub(crate) const HOME_USER: &str = "[USER]";

/// `arg` (a recorded path argument) with the components that name a redacted home user in
/// `produced` (the path the runtime resolved and redacted for it) replaced as the runtime's
/// redaction replaced them; `None` when nothing is to be replaced.
///
/// The runtime resolves `arg` by joining it onto a base directory and normalizing it
/// lexically, so the components of `arg` that survive normalization are the last ones of
/// the resolved path, after the base's. The replacement applies only when that alignment is
/// confirmed: the `--redact-home` rule applied to the base part of `produced` followed by the
/// surviving components of `arg` gives exactly `produced`. The components it changed are the
/// ones that named the user; every other component, including `.`/`..` and components that a
/// `..` cancelled, is kept as recorded.
pub(crate) fn hide_home_users(arg: &str, produced: &str) -> Option<String> {
    // Byte ranges of the components of `arg` that survive lexical normalization, in order.
    let mut surviving: Vec<(usize, usize)> = Vec::new();
    let mut pos = 0usize;
    for c in arg.split('/') {
        let range = (pos, pos + c.len());
        pos = range.1 + 1;
        match c {
            "" | "." => {}
            // Cancels the previous surviving component; a leading `..` climbs out of the
            // base, which the runtime already accounted for in `produced`.
            ".." => {
                surviving.pop();
            }
            _ => surviving.push(range),
        }
    }
    // An absolute path, or the runtime's `./rel` form for a base that is not known.
    let (prefix, rest) = match produced.strip_prefix('/') {
        Some(r) => ("/", r),
        None => ("./", produced.strip_prefix("./")?),
    };
    let produced_comps: Vec<&str> = rest.split('/').filter(|c| !c.is_empty()).collect();
    let k = surviving.len();
    if k == 0 || k > produced_comps.len() {
        return None;
    }
    let base = produced_comps.len() - k;
    let mut unredacted = String::with_capacity(produced.len() + arg.len());
    unredacted.push_str(prefix);
    let comps = produced_comps[..base]
        .iter()
        .copied()
        .chain(surviving.iter().map(|&(s, e)| &arg[s..e]));
    for (i, c) in comps.enumerate() {
        if i > 0 {
            unredacted.push('/');
        }
        unredacted.push_str(c);
    }
    let redacted = redact_home_paths(&unredacted)?;
    if redacted != produced {
        return None;
    }
    let mut out = String::with_capacity(arg.len());
    let mut last = 0usize;
    for (j, &(s, e)) in surviving.iter().enumerate() {
        let new = produced_comps.get(base + j)?;
        if arg.get(s..e)? != *new {
            out.push_str(arg.get(last..s)?);
            out.push_str(new);
            last = e;
        }
    }
    if last == 0 {
        return None;
    }
    out.push_str(arg.get(last..)?);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hide(arg: &str, produced: &str) -> Option<String> {
        hide_home_users(arg, produced)
    }

    #[test]
    fn replaces_the_user_component_the_join_moved_under_home() {
        // cwd /home/bob (already redacted) + ../alice/x.
        assert_eq!(
            hide("../alice/x", "/home/[USER]/x").as_deref(),
            Some("../[USER]/x")
        );
        // cwd /home + alice; dirfd /Users + alice/x.
        assert_eq!(hide("alice", "/home/[USER]").as_deref(), Some("[USER]"));
        assert_eq!(
            hide("alice/x", "/Users/[USER]/x").as_deref(),
            Some("[USER]/x")
        );
        // cwd / + home/alice/x: the user name follows a `home` of the argument itself.
        assert_eq!(
            hide("home/alice/x", "/home/[USER]/x").as_deref(),
            Some("home/[USER]/x")
        );
        // An absolute argument whose `..` moved a component under /home/.
        assert_eq!(
            hide("/home/[USER]/../carol/x", "/home/[USER]/x").as_deref(),
            Some("/home/[USER]/../[USER]/x")
        );
        // Relative to an unknown directory (`./` form of the runtime).
        assert_eq!(
            hide("home/alice/x", "./home/[USER]/x").as_deref(),
            Some("home/[USER]/x")
        );
        // Recorded `.` components and duplicate slashes are kept.
        assert_eq!(
            hide("./../alice//x/.", "/home/[USER]/x").as_deref(),
            Some("./../[USER]//x/.")
        );
    }

    #[test]
    fn replaces_only_the_component_in_the_user_position() {
        // A file named like the user keeps its name.
        assert_eq!(
            hide("../x/x", "/home/[USER]/x").as_deref(),
            Some("../[USER]/x")
        );
        // A component that `..` cancelled is not part of the resolved path: kept.
        assert_eq!(
            hide("../tmp/../alice/x", "/home/[USER]/x").as_deref(),
            Some("../tmp/../[USER]/x")
        );
        // The redaction stops at whitespace, and so does the replacement.
        assert_eq!(
            hide("../al ice/x", "/home/[USER] ice/x").as_deref(),
            Some("../[USER] ice/x")
        );
    }

    #[test]
    fn leaves_arguments_that_do_not_name_a_user() {
        // The user name came from the base, not from the argument.
        assert_eq!(
            hide(".config/app.conf", "/home/[USER]/.config/app.conf"),
            None
        );
        assert_eq!(hide("docs/../notes.txt", "/home/[USER]/notes.txt"), None);
        // Already redacted at import.
        assert_eq!(hide("/home/[USER]/x", "/home/[USER]/x"), None);
        // No surviving component, or more components than the resolved path.
        assert_eq!(hide("..", "/home/[USER]"), None);
        assert_eq!(hide("a/b/c", "/home/[USER]"), None);
        // Not aligned: the resolved path is not this argument's join (a symbolic link, or
        // another argument of the event), so nothing is replaced.
        assert_eq!(hide("../alice/x", "/home/[USER]/y"), None);
        assert_eq!(hide("../alice/x", "/srv/data/x"), None);
        assert_eq!(hide("alice/x", "relative/x"), None);
    }
}
