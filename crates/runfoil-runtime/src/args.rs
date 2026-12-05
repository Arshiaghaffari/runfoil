//! Helpers for reading structured syscall arguments defensively. Every helper tolerates
//! missing arguments and unexpected shapes; recursive walks are depth- and size-bounded.

use runfoil_core::Arg;

use crate::path::hex_to_text;

/// Maximum nesting depth visited by recursive argument walks.
const MAX_WALK_DEPTH: usize = 16;
/// Maximum argument nodes visited by one recursive walk.
const MAX_WALK_NODES: usize = 4096;
/// Maximum names collected by one recursive walk.
const MAX_WALK_NAMES: usize = 64;
/// Maximum `InOut` unwrapping steps.
const MAX_INOUT_STEPS: usize = 8;

/// Integer value of an `Int`, `Fd` or fitting `Hex` argument.
pub(crate) fn int_of(arg: Option<&Arg>) -> Option<i64> {
    arg.and_then(Arg::as_int)
}

/// `-y` annotation of a descriptor argument.
pub(crate) fn fd_annotation(arg: Option<&Arg>) -> Option<&str> {
    match arg {
        Some(Arg::Fd { path, .. }) => Some(path.as_str()),
        _ => None,
    }
}

/// True when `arg` is a flag set or symbol containing `name`.
pub(crate) fn has_flag(arg: Option<&Arg>, name: &str) -> bool {
    arg.is_some_and(|a| a.has_flag(name))
}

/// Flag names of a `Flags`/`Sym` argument, the literal of a `Num`/`Hex`, or the decimal
/// text of an `Int`. Anything else yields nothing.
pub(crate) fn flags_of(arg: Option<&Arg>) -> Vec<String> {
    match arg {
        Some(Arg::Flags { v }) => v.clone(),
        Some(Arg::Sym { v } | Arg::Num { v } | Arg::Hex { v }) => vec![v.clone()],
        Some(Arg::Int { v }) => vec![v.to_string()],
        _ => Vec::new(),
    }
}

/// Symbolic names only (`Flags`/`Sym`).
pub(crate) fn symbols_of(arg: Option<&Arg>) -> Vec<String> {
    match arg {
        Some(Arg::Flags { v }) => v.clone(),
        Some(Arg::Sym { v }) => vec![v.clone()],
        _ => Vec::new(),
    }
}

/// Text of a string argument: `Str` verbatim, `Bytes` with `\xHH` escapes.
pub(crate) fn text_of(arg: Option<&Arg>) -> Option<String> {
    match arg {
        Some(Arg::Str { v, .. }) => Some(v.clone()),
        Some(Arg::Bytes { hex, .. }) => Some(hex_to_text(hex)),
        _ => None,
    }
}

/// Scalar text of an argument (strings, symbols, literals, integers).
pub(crate) fn scalar_text(arg: &Arg) -> Option<String> {
    match arg {
        Arg::Str { v, .. } | Arg::Sym { v } | Arg::Num { v } | Arg::Hex { v } | Arg::Expr { v } => {
            Some(v.clone())
        }
        Arg::Int { v } => Some(v.to_string()),
        Arg::Bytes { hex, .. } => Some(hex_to_text(hex)),
        Arg::Fd { v, .. } => Some(v.to_string()),
        _ => None,
    }
}

/// Follows `InOut` values to the value on exit (bounded).
pub(crate) fn unwrap_inout(arg: &Arg) -> &Arg {
    let mut cur = arg;
    for _ in 0..MAX_INOUT_STEPS {
        match cur {
            Arg::InOut { after, .. } => cur = after,
            _ => break,
        }
    }
    cur
}

/// Named field of a structure argument.
pub(crate) fn field<'a>(arg: &'a Arg, key: &str) -> Option<&'a Arg> {
    match unwrap_inout(arg) {
        Arg::Struct { v, .. } => v.iter().find(|f| f.k.as_deref() == Some(key)).map(|f| &f.v),
        _ => None,
    }
}

/// First element of an array argument (`[0]`, `[ECONNREFUSED]`), or the argument itself.
pub(crate) fn first_element(arg: &Arg) -> &Arg {
    match unwrap_inout(arg) {
        Arg::Array { v, .. } => v.first().map(unwrap_inout).unwrap_or(arg),
        other => other,
    }
}

/// Elements of an array argument.
pub(crate) fn elements(arg: Option<&Arg>) -> &[Arg] {
    match arg.map(unwrap_inout) {
        Some(Arg::Array { v, .. }) => v,
        _ => &[],
    }
}

/// Collects symbolic names anywhere inside `args` (flag sets, symbols, identifier tokens of
/// unmodeled expressions, nested structures/arrays/calls) for which `keep` is true. Order of
/// first occurrence, unique, bounded.
pub(crate) fn deep_names(args: &[Arg], keep: &dyn Fn(&str) -> bool) -> Vec<String> {
    let mut walk = Walk {
        keep,
        out: Vec::new(),
        nodes: 0,
    };
    for a in args {
        walk.visit(a, 0);
    }
    walk.out
}

struct Walk<'k> {
    keep: &'k dyn Fn(&str) -> bool,
    out: Vec<String>,
    nodes: usize,
}

impl Walk<'_> {
    fn push(&mut self, name: &str) {
        if self.out.len() < MAX_WALK_NAMES
            && (self.keep)(name)
            && !self.out.iter().any(|n| n == name)
        {
            self.out.push(name.to_string());
        }
    }

    fn visit(&mut self, arg: &Arg, depth: usize) {
        if depth > MAX_WALK_DEPTH || self.nodes >= MAX_WALK_NODES {
            return;
        }
        self.nodes = self.nodes.saturating_add(1);
        match arg {
            Arg::Flags { v } => v.iter().for_each(|n| self.push(n)),
            Arg::Sym { v } => self.push(v),
            Arg::Expr { v } => v
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .filter(|t| !t.is_empty())
                .for_each(|t| self.push(t)),
            Arg::Array { v, .. } => v.iter().for_each(|a| self.visit(a, depth + 1)),
            Arg::Struct { v, .. } => v.iter().for_each(|f| self.visit(&f.v, depth + 1)),
            Arg::Call { args, .. } => args.iter().for_each(|a| self.visit(a, depth + 1)),
            Arg::InOut { before, after } => {
                self.visit(before, depth + 1);
                self.visit(after, depth + 1);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use runfoil_core::Field;

    fn sym(s: &str) -> Arg {
        Arg::Sym { v: s.into() }
    }

    #[test]
    fn flags_and_text() {
        let f = Arg::Flags {
            v: vec!["O_RDONLY".into(), "O_CLOEXEC".into()],
        };
        assert_eq!(flags_of(Some(&f)), vec!["O_RDONLY", "O_CLOEXEC"]);
        assert_eq!(flags_of(Some(&Arg::Int { v: 7 })), vec!["7"]);
        assert!(flags_of(None).is_empty());
        assert!(symbols_of(Some(&Arg::Int { v: 7 })).is_empty());
        assert!(has_flag(Some(&f), "O_CLOEXEC"));
        assert!(has_flag(Some(&sym("AT_FDCWD")), "AT_FDCWD"));
        assert_eq!(
            text_of(Some(&Arg::Bytes {
                hex: "2fff".into(),
                truncated: false
            })),
            Some("/\\xff".to_string())
        );
        assert_eq!(text_of(Some(&sym("NULL"))), None);
    }

    #[test]
    fn deep_names_finds_nested_and_expr_tokens() {
        let args = vec![
            Arg::Struct {
                v: vec![Field {
                    k: Some("flags".into()),
                    v: Arg::Flags {
                        v: vec!["CLONE_VM".into(), "CLONE_THREAD".into()],
                    },
                }],
                truncated: false,
            },
            Arg::Expr {
                v: "flags=CLONE_FILES|SIGCHLD".into(),
            },
        ];
        let names = deep_names(&args, &|n| n.starts_with("CLONE_") || n.starts_with("SIG"));
        assert_eq!(
            names,
            vec!["CLONE_VM", "CLONE_THREAD", "CLONE_FILES", "SIGCHLD"]
        );
    }

    #[test]
    fn deep_names_is_depth_bounded() {
        let mut a = sym("CLONE_THREAD");
        for _ in 0..100 {
            a = Arg::Array {
                v: vec![a],
                truncated: false,
            };
        }
        assert!(deep_names(&[a], &|_| true).is_empty());
    }

    #[test]
    fn inout_and_arrays() {
        let io = Arg::InOut {
            before: Box::new(Arg::Int { v: 1 }),
            after: Box::new(Arg::Array {
                v: vec![sym("ECONNREFUSED")],
                truncated: false,
            }),
        };
        assert_eq!(first_element(&io), &sym("ECONNREFUSED"));
        assert_eq!(elements(Some(&io)).len(), 1);
        assert!(elements(None).is_empty());
    }
}
