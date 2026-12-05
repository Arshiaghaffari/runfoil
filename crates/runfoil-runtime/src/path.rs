//! Lexical path handling. Nothing here touches the filesystem or resolves symlinks.

use std::borrow::Cow;
use std::fmt::Write as _;

/// Upper bound in bytes for a path produced by joining a base directory with a relative
/// path. A longer result is not derived (relation `unknown`, note `path_limit`).
pub(crate) const MAX_PATH_BYTES: usize = 8192;

/// Lexically normalizes `path`.
///
/// Empty and `.` components and duplicate `/` are removed, `..` cancels the preceding
/// component and never climbs above `/` for absolute paths; leading `..` components of a
/// relative path are kept. Trailing slashes are dropped. An empty relative result is `.`.
/// Symlinks are not resolved, so `a/../b` is `b` even when `a` is a symlink (documented
/// approximation).
pub fn normalize_path(path: &str) -> String {
    normalize_checked(path).0
}

/// [`normalize_path`], also reporting whether a `..` component cancelled a preceding
/// component. Such a result is a lexical guess: when the cancelled component is a symbolic
/// link, the kernel resolves the original text to a different file. (A `..` at the root of
/// an absolute path cancels nothing and is exact.)
pub(crate) fn normalize_checked(path: &str) -> (String, bool) {
    let absolute = path.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    let mut cancelled = false;
    for comp in path.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                if stack.last().is_some_and(|c| *c != "..") {
                    stack.pop();
                    cancelled = true;
                } else if !absolute {
                    stack.push("..");
                }
            }
            c => stack.push(c),
        }
    }
    (render(absolute, stack, path.len()), cancelled)
}

/// Renders normalized components.
fn render(absolute: bool, stack: Vec<&str>, capacity: usize) -> String {
    if absolute {
        let mut out = String::with_capacity(capacity.max(1));
        if stack.is_empty() {
            out.push('/');
        }
        for c in stack {
            out.push('/');
            out.push_str(c);
        }
        out
    } else if stack.is_empty() {
        ".".to_string()
    } else {
        stack.join("/")
    }
}

/// Final component of `path` (after the last `/`, ignoring trailing slashes).
pub fn file_name(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(i) => trimmed.get(i.saturating_add(1)..).unwrap_or(""),
        None => trimmed,
    }
}

/// True when the file name of `path` looks like a shared library: `<stem>.so` or
/// `<stem>.so.<version>` where the version consists of digits and dots and starts with a
/// digit (`libc.so.6`, `libssl.so.1.1`). Deliberately narrower than the glob `*.so.*` so
/// that loader configuration such as `ld.so.cache` or `ld.so.preload` is not a library.
pub fn is_library_path(path: &str) -> bool {
    let name = file_name(path);
    name.match_indices(".so").any(|(i, _)| {
        if i == 0 {
            return false;
        }
        let Some(rest) = name.get(i.saturating_add(3)..) else {
            return false;
        };
        rest.is_empty()
            || rest.strip_prefix('.').is_some_and(|v| {
                v.starts_with(|c: char| c.is_ascii_digit())
                    && v.chars().all(|c| c.is_ascii_digit() || c == '.')
            })
    })
}

/// Parent directory of a normalized path (`/a/b` → `/a`, `/a` → `/`, `./a/b` → `./a`,
/// `a` → `.`).
pub(crate) fn parent_dir(path: &str) -> String {
    match path.rfind('/') {
        Some(0) => "/".to_string(),
        Some(i) => path.get(..i).unwrap_or(".").to_string(),
        None => ".".to_string(),
    }
}

/// Renders a relative path whose base directory is unknown: `./<normalized>` (or `.`).
pub(crate) fn unknown_relative(rel: &str) -> String {
    let n = normalize_path(rel.trim_start_matches('/'));
    if n == "." { n } else { format!("./{n}") }
}

/// True when a `-y` descriptor annotation names a filesystem path (as opposed to
/// `socket:[N]`, `TCP:[...]`, `pipe:[N]`, `anon_inode:[...]`).
pub(crate) fn is_path_annotation(annotation: &str) -> bool {
    annotation.starts_with('/')
}

/// True when a non-path annotation describes a socket.
pub(crate) fn is_socket_annotation(annotation: &str) -> bool {
    !is_path_annotation(annotation)
        && !annotation.starts_with("pipe:")
        && !annotation.starts_with("anon_inode:")
        && annotation.contains(":[")
}

/// Normalized path from a `-y` path annotation (escapes decoded, see
/// [`decode_annotation`]), without a trailing ` (deleted)` marker.
pub(crate) fn annotation_path(annotation: &str) -> String {
    let decoded = decode_annotation(annotation);
    normalize_path(decoded.strip_suffix(" (deleted)").unwrap_or(&decoded))
}

/// Decodes the C-style escapes strace prints inside a `-y` annotation (`\ooo` octal,
/// `\xHH`, `\n`, `\t`, `\\`, `\"`, ...; `<` and `>` are printed as octal) the way the
/// importer decodes quoted string arguments, which the evidence keeps decoded while it
/// keeps annotations as printed. A non-ASCII or non-printable file name therefore resolves
/// to the same text whether it comes from an argument or an annotation. Bytes that are not
/// UTF-8 render as `\xHH`, as for `Bytes` arguments; an unknown escape, or an octal value
/// over 255, stays literal.
pub(crate) fn decode_annotation(raw: &str) -> Cow<'_, str> {
    if !raw.contains('\\') {
        return Cow::Borrowed(raw);
    }
    let s = raw.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(s.len());
    let mut i = 0usize;
    while let Some(&b) = s.get(i) {
        i = i.saturating_add(1);
        if b != b'\\' {
            out.push(b);
            continue;
        }
        let simple = match s.get(i) {
            Some(b'n') => Some(b'\n'),
            Some(b't') => Some(b'\t'),
            Some(b'r') => Some(b'\r'),
            Some(b'v') => Some(0x0b),
            Some(b'f') => Some(0x0c),
            Some(b'a') => Some(0x07),
            Some(b'b') => Some(0x08),
            Some(b'\\') => Some(b'\\'),
            Some(b'"') => Some(b'"'),
            Some(b'\'') => Some(b'\''),
            _ => None,
        };
        if let Some(c) = simple {
            out.push(c);
            i = i.saturating_add(1);
            continue;
        }
        let (radix, start, max) = match s.get(i) {
            Some(b'x') => (16, i.saturating_add(1), 2),
            Some(b'0'..=b'7') => (8, i, 3),
            // Unknown escape or trailing backslash: keep the backslash literally.
            _ => {
                out.push(b'\\');
                continue;
            }
        };
        let digits = s
            .get(start..)
            .unwrap_or_default()
            .iter()
            .take(max)
            .take_while(|d| char::from(**d).is_digit(radix))
            .count();
        let value = s
            .get(start..start.saturating_add(digits))
            .and_then(|d| std::str::from_utf8(d).ok())
            .and_then(|d| u8::from_str_radix(d, radix).ok());
        match value {
            Some(v) if digits > 0 => {
                out.push(v);
                i = start.saturating_add(digits);
            }
            _ => out.push(b'\\'),
        }
    }
    Cow::Owned(bytes_to_text(&out))
}

/// Renders bytes as text: valid UTF-8 runs verbatim, every other byte as `\xHH`.
fn bytes_to_text(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        out.push_str(chunk.valid());
        for b in chunk.invalid() {
            let _ = write!(out, "\\x{b:02x}");
        }
    }
    out
}

/// Decodes lowercase/uppercase hex (as stored in `Arg::Bytes`) and renders it as text:
/// valid UTF-8 runs verbatim, every other byte as `\xHH`. Invalid hex pairs are skipped.
pub(crate) fn hex_to_text(hex: &str) -> String {
    let (pairs, _odd) = hex.as_bytes().as_chunks::<2>();
    let bytes: Vec<u8> = pairs
        .iter()
        .filter_map(|pair| {
            let s = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(s, 16).ok()
        })
        .collect();
    bytes_to_text(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_absolute_paths() {
        assert_eq!(normalize_path("/a/./b//c/../d/"), "/a/b/d");
        assert_eq!(normalize_path("/../.."), "/");
        assert_eq!(normalize_path("/"), "/");
        assert_eq!(normalize_path("//x"), "/x");
        assert_eq!(normalize_path("/a/b/../../.."), "/");
    }

    #[test]
    fn reports_cancelled_dotdot() {
        assert_eq!(
            normalize_checked("/tmp/d/../shadow"),
            ("/tmp/shadow".to_string(), true)
        );
        assert_eq!(
            normalize_checked("/../etc/x"),
            ("/etc/x".to_string(), false)
        );
        assert_eq!(
            normalize_checked("/a/./b//c"),
            ("/a/b/c".to_string(), false)
        );
        assert_eq!(normalize_checked("../../x"), ("../../x".to_string(), false));
        assert_eq!(normalize_checked("a/../b"), ("b".to_string(), true));
    }

    #[test]
    fn normalizes_relative_paths() {
        assert_eq!(normalize_path("a/../../b"), "../b");
        assert_eq!(normalize_path("./x/./y"), "x/y");
        assert_eq!(normalize_path(""), ".");
        assert_eq!(normalize_path("a/.."), ".");
        assert_eq!(normalize_path("../../x"), "../../x");
    }

    #[test]
    fn unknown_relative_rendering() {
        assert_eq!(unknown_relative("conf/app.ini"), "./conf/app.ini");
        assert_eq!(unknown_relative("./x/../y"), "./y");
        assert_eq!(unknown_relative("."), ".");
        assert_eq!(unknown_relative("../up"), "./../up");
    }

    #[test]
    fn file_names() {
        assert_eq!(file_name("/usr/lib/libc.so.6"), "libc.so.6");
        assert_eq!(file_name("libc.so.6"), "libc.so.6");
        assert_eq!(file_name("/a/b/"), "b");
        assert_eq!(file_name("/"), "");
    }

    #[test]
    fn library_paths() {
        assert!(is_library_path("/lib/x86_64-linux-gnu/libc.so.6"));
        assert!(is_library_path("libfoo.so"));
        assert!(is_library_path("/opt/libssl.so.1.1"));
        assert!(!is_library_path("/etc/ld.so.cache"));
        assert!(!is_library_path("/etc/ld.so.preload"));
        assert!(!is_library_path("/x/.so"));
        assert!(!is_library_path("/x/libfoo.so.6.bak"));
        assert!(!is_library_path("/x/libfoo.so."));
        assert!(!is_library_path("/x/libfoo.sox"));
        assert!(!is_library_path("/x/so"));
    }

    #[test]
    fn parent_dirs() {
        assert_eq!(parent_dir("/a/b"), "/a");
        assert_eq!(parent_dir("/a"), "/");
        assert_eq!(parent_dir("./a/b"), "./a");
        assert_eq!(parent_dir("a"), ".");
    }

    #[test]
    fn annotations() {
        assert!(is_path_annotation("/dev/pts/0"));
        assert!(!is_path_annotation("TCP:[1]"));
        assert!(is_socket_annotation("TCP:[127.0.0.1:1->127.0.0.1:2]"));
        assert!(is_socket_annotation("socket:[1234]"));
        assert!(!is_socket_annotation("pipe:[1234]"));
        assert!(!is_socket_annotation("anon_inode:[eventfd]"));
        assert_eq!(annotation_path("/tmp/x (deleted)"), "/tmp/x");
    }

    #[test]
    fn annotation_escapes_decode_like_string_arguments() {
        assert_eq!(decode_annotation("/etc/hosts"), "/etc/hosts");
        assert!(matches!(decode_annotation("/etc/hosts"), Cow::Borrowed(_)));
        assert_eq!(
            decode_annotation(r"/srv/caf\303\251.conf"),
            "/srv/caf\u{e9}.conf"
        );
        assert_eq!(
            decode_annotation(r"/srv/a\342\200\256gpj.txt"),
            "/srv/a\u{202e}gpj.txt"
        );
        assert_eq!(decode_annotation(r"/t/\74x\76"), "/t/<x>");
        assert_eq!(decode_annotation(r"/t/\33[2J"), "/t/\u{1b}[2J");
        assert_eq!(decode_annotation(r"/t/\0331"), "/t/\u{1b}1");
        assert_eq!(decode_annotation(r"/t/\x41\x4g"), "/t/A\u{4}g");
        assert_eq!(decode_annotation(r#"/t/q\"\\b\n"#), "/t/q\"\\b\n");
        assert_eq!(decode_annotation(r"/t/\377"), r"/t/\xff");
        assert_eq!(decode_annotation(r"/t/\777"), r"/t/\777");
        assert_eq!(decode_annotation(r"/t/\q\"), r"/t/\q\");
        assert_eq!(decode_annotation(r"/t/\x"), r"/t/\x");
        assert_eq!(annotation_path(r"/tmp/x\303\251 (deleted)"), "/tmp/x\u{e9}");
    }

    #[test]
    fn hex_rendering() {
        assert_eq!(hex_to_text("2f746d702f"), "/tmp/");
        assert_eq!(hex_to_text("61ff62"), "a\\xffb");
        assert_eq!(hex_to_text("zz61"), "a");
        assert_eq!(hex_to_text("6"), "");
    }
}
