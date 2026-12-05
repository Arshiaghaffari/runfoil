//! Iterative byte-level scanning helpers shared by the line and argument parsers.
//!
//! None of these functions recurse; every loop advances its index by at least one byte,
//! so each call is linear in the length of the input slice.
//!
//! The callers stay linear too. [`element_end`] and [`find_close`] call [`skip_angle`] at
//! every descriptor-annotation start they meet, and after a failed match they continue one
//! byte later, so the failing scans must not add up to more than a constant number of visits
//! per byte. [`skip_angle`] therefore gives up as soon as the annotation nests deeper than
//! [`MAX_ANNOTATION_ANGLE_DEPTH`] angle brackets or [`MAX_ANNOTATION_SQUARE_DEPTH`] square
//! brackets, and at a `]` that closes a square bracket opened before the annotation (an
//! annotation's square brackets balance). Two scans that are both still running at a byte
//! see that byte at the same square-bracket depth only if they started at the same depth,
//! and then the earlier one counted the later one's opening `<`, so their angle depths
//! differ. A running scan is 0 to [`MAX_ANNOTATION_SQUARE_DEPTH`] square brackets above its
//! start and 1 to [`MAX_ANNOTATION_ANGLE_DEPTH`] angle brackets deep, so at most
//! `(MAX_ANNOTATION_SQUARE_DEPTH + 1) * MAX_ANNOTATION_ANGLE_DEPTH` (72) scans run over any
//! byte, and one pass over a slice visits each byte at most 73 times. Inputs such as
//! `1<1<1<…`, `[1<][1<][1<]…` or `1<<CAP_CHOWN|…` cost a bounded number of visits per byte.
//! Real annotations nest at most two levels of each kind (`1</dev/pts/0<char 136:0>>`,
//! `5<TCPv6:[[::1]:80->[::1]:5555]>`). An annotation whose file name has an unmatched square
//! bracket (`3</tmp/a]b>`) is not recognized as an annotation.

/// Deepest `<…>` nesting accepted inside one descriptor annotation.
pub(crate) const MAX_ANNOTATION_ANGLE_DEPTH: usize = 8;
/// Deepest `[…]` nesting accepted inside one descriptor annotation.
pub(crate) const MAX_ANNOTATION_SQUARE_DEPTH: usize = 8;
/// Most [`skip_angle`] scans that can be running over one byte (see the module
/// documentation): one per square-bracket depth above the start and angle depth.
#[cfg(test)]
pub(crate) const MAX_RUNNING_SCANS: usize =
    (MAX_ANNOTATION_SQUARE_DEPTH + 1) * MAX_ANNOTATION_ANGLE_DEPTH;

#[cfg(test)]
thread_local! {
    /// Bytes visited by [`skip_angle`] on this thread (tests only).
    pub(crate) static ANGLE_VISITS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// True for ASCII spaces and tabs.
pub(crate) fn is_space(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

/// True for bytes that may start an identifier.
pub(crate) fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

/// True for bytes that may continue an identifier.
pub(crate) fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Returns the index of the first non-space byte at or after `i`.
pub(crate) fn skip_spaces(s: &[u8], mut i: usize) -> usize {
    while s.get(i).is_some_and(|b| is_space(*b)) {
        i += 1;
    }
    i
}

/// Returns the end (exclusive) of an identifier starting at `i`, or `i` when none starts
/// there.
pub(crate) fn ident_end(s: &[u8], i: usize) -> usize {
    match s.get(i) {
        Some(b) if is_ident_start(*b) => {
            let mut j = i + 1;
            while s.get(j).is_some_and(|b| is_ident_char(*b)) {
                j += 1;
            }
            j
        }
        _ => i,
    }
}

/// `i` points at `"`. Returns the index one past the closing quote, or `s.len()` when the
/// string is unterminated.
pub(crate) fn skip_string(s: &[u8], i: usize) -> usize {
    let mut j = i + 1;
    while let Some(b) = s.get(j) {
        match b {
            b'\\' => j += 2,
            b'"' => return j + 1,
            _ => j += 1,
        }
    }
    s.len()
}

/// `i` points at `/` of `/*`. Returns the index one past `*/`, or `s.len()`.
pub(crate) fn skip_comment(s: &[u8], i: usize) -> usize {
    let mut j = i + 2;
    while j < s.len() {
        if s.get(j) == Some(&b'*') && s.get(j + 1) == Some(&b'/') {
            return j + 2;
        }
        j += 1;
    }
    s.len()
}

/// `i` points at the `<` of a descriptor annotation (`3</path>`, `5<TCP:[a->b]>`,
/// `1</dev/pts/0<char 136:0>>`). Returns the index one past the matching `>`.
///
/// `>` inside `[...]` does not close the annotation (socket descriptions contain `->`);
/// nested `<...>` pairs are balanced. Returns `None` when no matching `>` exists, as soon as
/// the nesting exceeds [`MAX_ANNOTATION_ANGLE_DEPTH`] or [`MAX_ANNOTATION_SQUARE_DEPTH`], and
/// at a `]` with no matching `[` inside the annotation (see the module documentation).
pub(crate) fn skip_angle(s: &[u8], i: usize) -> Option<usize> {
    angle_end(s, i, true)
}

/// [`skip_angle`] for a caller that matches at most one annotation per slice (the
/// descriptor a call returned): a `]` with no matching `[` is an ordinary byte, so a file
/// name such as `/tmp/a]b` is still read. One scan is linear; callers that try every start
/// in a slice must use [`skip_angle`].
pub(crate) fn skip_angle_once(s: &[u8], i: usize) -> Option<usize> {
    angle_end(s, i, false)
}

fn angle_end(s: &[u8], i: usize, balanced_squares: bool) -> Option<usize> {
    let mut angle = 0usize;
    let mut square = 0usize;
    let mut j = i;
    while let Some(b) = s.get(j) {
        #[cfg(test)]
        ANGLE_VISITS.with(|v| v.set(v.get() + 1));
        match b {
            b'<' if square == 0 => {
                angle += 1;
                if angle > MAX_ANNOTATION_ANGLE_DEPTH {
                    return None;
                }
            }
            b'>' if square == 0 => {
                angle = angle.saturating_sub(1);
                if angle == 0 {
                    return Some(j + 1);
                }
            }
            b'[' => {
                square += 1;
                if square > MAX_ANNOTATION_SQUARE_DEPTH {
                    return None;
                }
            }
            b']' => {
                if square == 0 && balanced_squares {
                    return None;
                }
                square = square.saturating_sub(1);
            }
            _ => {}
        }
        j += 1;
    }
    None
}

/// True when `<` at `i` opens a descriptor annotation: it directly follows a decimal digit.
pub(crate) fn is_fd_annotation_start(s: &[u8], i: usize) -> bool {
    s.get(i) == Some(&b'<') && i > 0 && s.get(i - 1).is_some_and(u8::is_ascii_digit)
}

/// Scans from `start` to the end of one list element: the first `,` or unmatched closing
/// bracket at nesting level zero, or the end of the slice. Strings, comments and
/// descriptor annotations are skipped as units. A `<` after a digit that [`skip_angle`]
/// cannot match is an ordinary byte (`3<x, 4` is the element `3<x`, then `4`).
pub(crate) fn element_end(s: &[u8], start: usize) -> usize {
    let mut depth = 0usize;
    let mut i = start;
    while let Some(b) = s.get(i) {
        match b {
            b'"' => i = skip_string(s, i),
            b'(' | b'[' | b'{' => {
                depth += 1;
                i += 1;
            }
            b')' | b']' | b'}' => {
                if depth == 0 {
                    return i;
                }
                depth -= 1;
                i += 1;
            }
            b',' if depth == 0 => return i,
            b'/' if s.get(i + 1) == Some(&b'*') => i = skip_comment(s, i),
            b'<' if is_fd_annotation_start(s, i) => match skip_angle(s, i) {
                Some(end) => i = end,
                None => i += 1,
            },
            _ => i += 1,
        }
    }
    s.len()
}

/// Scans from `start` (just after an opening bracket) for the matching `closer` at
/// nesting level zero. Returns its index, or `None` when the bracket is unbalanced.
pub(crate) fn find_close(s: &[u8], start: usize, closer: u8) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = start;
    while let Some(b) = s.get(i) {
        match b {
            b'"' => i = skip_string(s, i),
            b'(' | b'[' | b'{' => {
                depth += 1;
                i += 1;
            }
            b')' | b']' | b'}' => {
                if depth == 0 {
                    return (*b == closer).then_some(i);
                }
                depth -= 1;
                i += 1;
            }
            b'/' if s.get(i + 1) == Some(&b'*') => i = skip_comment(s, i),
            b'<' if is_fd_annotation_start(s, i) => match skip_angle(s, i) {
                Some(end) => i = end,
                None => i += 1,
            },
            _ => i += 1,
        }
    }
    None
}

/// Trims ASCII whitespace from both ends.
pub(crate) fn trim(s: &[u8]) -> &[u8] {
    s.trim_ascii()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_and_comments() {
        assert_eq!(skip_string(br#""a\"b" x"#, 0), 6);
        assert_eq!(skip_string(br#""abc"#, 0), 4);
        assert_eq!(skip_string(b"\"a\\", 0), 3);
        assert_eq!(skip_comment(b"/* x */y", 0), 7);
        assert_eq!(skip_comment(b"/* x", 0), 4);
    }

    #[test]
    fn angles() {
        let s = b"5<TCP:[1.2.3.4:5->6.7.8.9:10]>, 1";
        assert_eq!(skip_angle(s, 1), Some(30));
        let s = b"1</dev/pts/0<char 136:0>>)";
        assert_eq!(skip_angle(s, 1), Some(25));
        assert_eq!(skip_angle(b"3</x", 1), None);
        assert!(is_fd_annotation_start(b"3<", 1));
        assert!(!is_fd_annotation_start(b"a<", 1));
        assert!(!is_fd_annotation_start(b"<", 0));
    }

    #[test]
    fn elements() {
        let s = br#"a(1, 2), "x,y", [1, 2]"#;
        assert_eq!(element_end(s, 0), 7);
        assert_eq!(element_end(s, 8), 14);
        assert_eq!(element_end(b"3</a,b>, 4", 0), 7);
        assert_eq!(element_end(b"x]", 0), 1);
        assert_eq!(find_close(b"1, (2), \")\")) = 0", 0, b')'), Some(11));
        assert_eq!(find_close(b"1, 2", 0, b')'), None);
        assert_eq!(find_close(b"1]", 0, b')'), None);
        // An unterminated annotation start is an ordinary byte.
        assert_eq!(element_end(b"3<x, 4", 0), 3);
        assert_eq!(find_close(b"3<x) = 0", 0, b')'), Some(3));
        // Capability sets print `1<<CAP_X`; the line still closes normally.
        let caps = b"{effective=1<<CAP_CHOWN|1<<CAP_KILL, inheritable=0}) = 0";
        assert_eq!(find_close(caps, 0, b')'), Some(51));
        assert_eq!(element_end(b"1<<CAP_CHOWN|1<<CAP_KILL, 3</a,b>", 0), 24);
    }

    #[test]
    fn annotation_depth_bounds() {
        let ok = b"1<a<b<c<d<e<f<g<h>>>>>>>>";
        assert_eq!(skip_angle(ok, 1), Some(ok.len()));
        let deep = b"1<a<b<c<d<e<f<g<h<i>>>>>>>>>";
        assert_eq!(skip_angle(deep, 1), None);
        let sq = b"5<x:[[[[[[[[y]]]]]]]]>";
        assert_eq!(skip_angle(sq, 1), Some(sq.len()));
        let sq_deep = b"5<x:[[[[[[[[[y]]]]]]]]]>";
        assert_eq!(skip_angle(sq_deep, 1), None);
        let v6 = b"5<TCPv6:[[::1]:80->[::1]:5555]>";
        assert_eq!(skip_angle(v6, 1), Some(v6.len()));
    }

    #[test]
    fn unmatched_square_bracket_ends_an_annotation() {
        // A `]` that closes a bracket opened before the annotation means `<` did not open
        // one; the scan stops there instead of running on at the outer depth.
        assert_eq!(skip_angle(b"3</tmp/a]b>", 1), None);
        assert_eq!(skip_angle(b"3</tmp/[a]b>", 1), Some(12));
        // A returned descriptor is matched once per line and keeps such names.
        assert_eq!(skip_angle_once(b"3</tmp/a]b>", 1), Some(11));
        assert_eq!(skip_angle_once(b"3</tmp/a]b", 1), None);
        assert_eq!(element_end(b"[3</a]b>, 4]", 1), 5);
        assert_eq!(find_close(b"3</a]b>) = 0", 0, b')'), None);
    }

    /// Bytes `skip_angle` visits while `f` runs on this thread.
    fn visits(f: impl FnOnce()) -> u64 {
        ANGLE_VISITS.with(|v| v.set(0));
        f();
        ANGLE_VISITS.with(std::cell::Cell::get)
    }

    /// Visits allowed for one `element_end` and one `find_close` pass over `n` bytes.
    fn two_pass_bound(n: u64) -> u64 {
        2 * (MAX_RUNNING_SCANS as u64 + 1) * n
    }

    /// The shape that keeps the most scans running: eight starts at each of nine
    /// square-bracket depths, then a long tail every one of them runs over.
    fn widest_shape(tail: usize) -> String {
        let level = "1<".repeat(MAX_ANNOTATION_ANGLE_DEPTH);
        let mut s = level.clone();
        for _ in 0..MAX_ANNOTATION_SQUARE_DEPTH {
            s.push('[');
            s.push_str(&level);
        }
        s.push_str(&"x".repeat(tail));
        s
    }

    /// Regression for quadratic rescans of unterminated annotation starts: each failed start
    /// used to rescan to the end of the slice (about `len² / 4` visits, one billion for the
    /// first input). `[1<]…` stayed quadratic with depth bounds alone, because a `]` that
    /// closed an outer bracket was ignored and every start then ran to the end.
    #[test]
    fn unterminated_annotation_starts_scan_linearly() {
        let flat = "1<".repeat(32_768);
        let s = flat.as_bytes();
        let n = s.len() as u64;
        let v = visits(|| assert_eq!(element_end(s, 0), s.len()));
        assert!(v <= 10 * n, "element_end visited {v} bytes for {n}");
        let v = visits(|| assert_eq!(find_close(s, 0, b')'), None));
        assert!(v <= 10 * n, "find_close visited {v} bytes for {n}");
        let mut shapes = vec![
            format!("1<{}", "<>".repeat(30_000)),
            "1<[".repeat(20_000),
            "1<[1<]".repeat(10_000),
            format!("{}{}", "1<x".repeat(20_000), ">".repeat(20_000)),
            "1<<>".repeat(15_000),
            format!("{}1<{}", "[".repeat(7), "1<".repeat(30_000)),
            format!("1<{}", "[1<]".repeat(16_000)),
            format!("{}{}", "[".repeat(14), "[1<]".repeat(16_000)),
            format!("{}{}", "[".repeat(8), "[1<]]".repeat(12_000)),
            "[[1<]]".repeat(10_000),
            "1<]>".repeat(15_000),
            widest_shape(60_000),
        ];
        shapes.push(format!("1<{}", shapes[0]));
        for shape in &shapes {
            let s = shape.as_bytes();
            let n = s.len() as u64;
            let v = visits(|| {
                let _ = element_end(s, 0);
                let _ = find_close(s, 0, b')');
            });
            assert!(
                v <= two_pass_bound(n),
                "visited {v} bytes for {n}: {}",
                &shape[..16]
            );
        }
        // The bound is reached, not just stated: every scan of the widest shape runs over
        // the tail.
        let wide = widest_shape(60_000);
        let v = visits(|| {
            let _ = find_close(wide.as_bytes(), 0, b')');
        });
        assert!(v >= MAX_RUNNING_SCANS as u64 * 60_000, "{v}");
    }

    proptest::proptest! {
        #[test]
        fn scanners_stay_linear_on_bracket_soup(
            parts in proptest::collection::vec(
                proptest::sample::select(vec![
                    "1<", "<", ">", "[", "]", "x", ",", "(", ")", "\"", "1<[", "]>", "[1<]", "1<]",
                ]),
                0..3000,
            )
        ) {
            let text: String = parts.concat();
            let s = text.as_bytes();
            let n = s.len() as u64 + 1;
            let v = visits(|| {
                let _ = element_end(s, 0);
                let _ = find_close(s, 0, b')');
            });
            proptest::prop_assert!(v <= two_pass_bound(n), "visited {} bytes for {}", v, n);
        }
    }
}
