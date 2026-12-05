//! Secret discovery in fixture lines and secret scanning of produced artifacts.

use crate::util::{hex, html_escaped, json_escaped, markdown_escaped};

/// Keys after which a fixture line carries a secret value.
const SECRET_KEYS: [&str; 3] = ["--password=", "token=", "Bearer "];

/// Secret values on one raw fixture line: the value after `--password=`, `token=` and
/// `Bearer `, up to a quote, a backslash (an strace escape such as `\n` or `\r`), white
/// space, a comma or the end of the line. Values shorter than 8 bytes are ignored.
pub fn secret_values_in_line(line: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for key in SECRET_KEYS {
        let mut from = 0;
        while let Some(pos) = line[from..].find(key) {
            let start = from + pos + key.len();
            let value: String = line[start..]
                .chars()
                .take_while(|c| !matches!(c, '"' | '\\' | ',' | ']' | ')') && !c.is_whitespace())
                .collect();
            if value.len() >= 8 && !out.contains(&value) {
                out.push(value);
            }
            from = start;
        }
    }
    out
}

/// A needle to search for and a label that does not reveal it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Needle {
    /// Label shown in reports (never the secret itself).
    pub label: String,
    /// Bytes searched for.
    pub bytes: Vec<u8>,
}

/// Needles for a set of secret values. Each value is searched in every encoding a Runfoil
/// output can give it, so an escaped copy cannot pass for a clean artifact:
///
/// * as is (terminal text, and JSON when the value needs no escaping);
/// * lowercase hex of its bytes (the evidence's encoding of a non-UTF-8 string);
/// * Markdown-escaped (`\_` for `_`, ...), as the Markdown report writes it;
/// * HTML-escaped (`&amp;`, `&lt;`, ...), as the HTML report writes it;
/// * JSON-escaped, as hardened JSON writes it inside a string literal.
///
/// Forms identical to an earlier form of the same value are not repeated.
pub fn needles(values: &[String]) -> Vec<Needle> {
    let mut out: Vec<Needle> = Vec::new();
    for (i, v) in values.iter().enumerate() {
        let forms = [
            ("", v.as_bytes().to_vec()),
            ("-hex", hex(v.as_bytes()).into_bytes()),
            ("-markdown", markdown_escaped(v).into_bytes()),
            ("-html", html_escaped(v).into_bytes()),
            ("-json", json_escaped(v).into_bytes()),
        ];
        let first = out.len();
        for (suffix, bytes) in forms {
            if bytes.is_empty() || out[first..].iter().any(|n| n.bytes == bytes) {
                continue;
            }
            out.push(Needle {
                label: format!("secret#{}{suffix}", i + 1),
                bytes,
            });
        }
    }
    out
}

/// Byte offsets of every occurrence of `needle` in `haystack`.
pub fn find_all(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return Vec::new();
    }
    haystack
        .windows(needle.len())
        .enumerate()
        .filter(|(_, w)| *w == needle)
        .map(|(i, _)| i)
        .collect()
}

/// One occurrence of a needle in an artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// Artifact name.
    pub artifact: String,
    /// Needle label.
    pub needle: String,
    /// Byte offset in the artifact.
    pub offset: usize,
}

/// Scan every artifact for every needle.
pub fn scan<'a>(
    artifacts: impl IntoIterator<Item = (&'a str, &'a [u8])>,
    needles: &[Needle],
) -> Vec<Hit> {
    let mut hits = Vec::new();
    for (name, data) in artifacts {
        for n in needles {
            for offset in find_all(data, &n.bytes) {
                hits.push(Hit {
                    artifact: name.to_string(),
                    needle: n.label.clone(),
                    offset,
                });
            }
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    const MARK: &str = "DUMMY_SECRET_abcdef12";

    #[test]
    fn extracts_values_from_secret_lines() {
        let exec =
            format!(r#"1 execve("/bin/x", ["x", "--password={MARK}"], 0x1 /* 2 vars */) = 0"#);
        assert_eq!(secret_values_in_line(&exec), vec![MARK.to_string()]);
        let read = format!(r#"1 read(3</etc/x.conf>, "store=/var\ntoken={MARK}\n", 4096) = 9"#);
        assert_eq!(secret_values_in_line(&read), vec![MARK.to_string()]);
        let send = format!(
            r#"1 sendto(5, "POST / HTTP/1.1\r\nAuthorization: Bearer {MARK}\r\n\r\n", 7) = 7"#
        );
        assert_eq!(secret_values_in_line(&send), vec![MARK.to_string()]);
        let two = r#"x --password=firstsecret token=secondsecret token=short"#;
        assert_eq!(
            secret_values_in_line(two),
            vec!["firstsecret".to_string(), "secondsecret".to_string()]
        );
        assert!(secret_values_in_line("1 brk(NULL) = 0x0").is_empty());
    }

    #[test]
    fn scan_finds_markdown_and_html_escaped_values() {
        // A Markdown report writes `_` as `\_`; the plain needle alone would miss it.
        let n = needles(&["RUNFOIL_DUMMY_SECRET_abc".into()]);
        let md = b"x RUNFOIL\\_DUMMY\\_SECRET\\_abc y".as_slice();
        let hits = scan([("r.md", md)], &n);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].needle, "secret#1-markdown");
        assert_eq!(hits[0].offset, 2);
        // An HTML report writes `&` as `&amp;`.
        let n = needles(&["RUNFOIL_DUMMY_SECRET_x&y<z".into()]);
        let html = b"<td>RUNFOIL_DUMMY_SECRET_x&amp;y&lt;z</td>".as_slice();
        let hits = scan([("r.html", html)], &n);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].needle, "secret#1-html");
        // JSON writes `"` and `\\` escaped.
        let n = needles(&["RUNFOIL_DUMMY_SECRET_q\"b\\".into()]);
        let json = br#"{"v":"RUNFOIL_DUMMY_SECRET_q\"b\\"}"#.as_slice();
        let hits = scan([("r.json", json)], &n);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].needle, "secret#1-json");
        // No form of a value reveals it in its label.
        assert!(n.iter().all(|x| !x.label.contains("RUNFOIL")));
    }

    #[test]
    fn identical_forms_are_not_repeated() {
        // Letters and digits only: Markdown, HTML and JSON forms equal the plain form.
        let n = needles(&["abcdef12".into(), "x_y".into()]);
        let labels: Vec<&str> = n.iter().map(|x| x.label.as_str()).collect();
        assert_eq!(
            labels,
            vec![
                "secret#1",
                "secret#1-hex",
                "secret#2",
                "secret#2-hex",
                "secret#2-markdown"
            ]
        );
    }

    #[test]
    fn scan_finds_plain_and_hex_forms() {
        let needles = needles(&[MARK.to_string()]);
        assert_eq!(needles.len(), 3);
        assert!(needles.iter().all(|n| !n.label.contains(MARK)));
        let plain = format!("{{\"v\": \"{MARK}\"}} and {MARK}");
        let hexed = format!("{{\"hex\": \"00{}\"}}", hex(MARK.as_bytes()));
        let clean = "nothing to see";
        let hits = scan(
            [
                ("plain.json", plain.as_bytes()),
                ("hex.json", hexed.as_bytes()),
                ("clean.txt", clean.as_bytes()),
            ],
            &needles,
        );
        assert_eq!(hits.len(), 3);
        assert_eq!(hits[0].artifact, "plain.json");
        assert_eq!(hits[0].offset, 7);
        assert_eq!(hits[2].artifact, "hex.json");
        assert_eq!(hits[2].needle, "secret#1-hex");
        assert!(find_all(b"aaa", b"aa") == vec![0, 1]);
        assert!(find_all(b"a", b"").is_empty());
    }
}
