//! Deliberate corruption of evidence bundles, and manifest recomputation.
//!
//! Every helper edits bytes in place at spans found by [`crate::jspan`], so all bytes the
//! helper does not mean to change stay identical. The manifest's digest preimage is the
//! exact evidence file (`docs/INTEGRITY.md`, section 3), so recomputing it means hashing
//! exactly the bytes written, which these helpers return.

use crate::jspan::{self, Edit, Kind, Node};
use crate::util::sha256_hex;

/// Result of a tampering helper: the new bytes and a short description of the change.
#[derive(Debug, Clone)]
pub struct Tampered {
    /// The modified file.
    pub bytes: Vec<u8>,
    /// What was changed (JSON pointer and values; no payload text).
    pub what: String,
    /// JSON pointer of the location the change concerns, when there is one.
    pub pointer: Option<String>,
}

fn parse(bytes: &[u8], what: &str) -> Result<Node, String> {
    jspan::parse(bytes).map_err(|e| format!("{what} is not valid JSON: {e}"))
}

/// Change exactly one byte while keeping the document valid JSON and the same length:
/// the first single-digit exit code of a process record (`/processes/N/exit/code`), or
/// failing that, one ASCII letter of `/capture/source/name`.
pub fn change_one_byte(evidence: &[u8]) -> Result<Tampered, String> {
    let root = parse(evidence, "evidence")?;
    if let Some(procs) = root.get("processes").and_then(Node::elements) {
        for (i, p) in procs.iter().enumerate() {
            let Some(code) = p.pointer("/exit/code") else {
                continue;
            };
            if let Kind::Number(n) = &code.kind
                && n.len() == 1
                && let Some(d) = n.bytes().next().filter(u8::is_ascii_digit)
            {
                let new = b'0' + (d - b'0' + 7) % 10;
                let mut bytes = evidence.to_vec();
                bytes[code.start] = new;
                return Ok(Tampered {
                    bytes,
                    what: format!(
                        "/processes/{i}/exit/code {} -> {}",
                        char::from(d),
                        char::from(new)
                    ),
                    pointer: Some(format!("/processes/{i}/exit/code")),
                });
            }
        }
    }
    let name = root
        .pointer("/capture/source/name")
        .ok_or("evidence has neither a one-digit exit code nor a source name")?;
    let Some(s) = name.as_str() else {
        return Err("/capture/source/name is not a string".into());
    };
    if s.len() + 2 != name.end - name.start {
        return Err("/capture/source/name contains escapes; refusing to edit it".into());
    }
    let (offset, old) = s
        .bytes()
        .enumerate()
        .find(|(_, b)| b.is_ascii_lowercase())
        .ok_or("source name has no lowercase ASCII letter")?;
    let new = if old == b'z' { b'a' } else { old + 1 };
    let mut bytes = evidence.to_vec();
    bytes[name.start + 1 + offset] = new;
    Ok(Tampered {
        bytes,
        what: format!(
            "/capture/source/name byte {offset} {} -> {}",
            char::from(old),
            char::from(new)
        ),
        pointer: Some("/capture/source/name".into()),
    })
}

/// The first reference from a process record to an event: `parent.event` of the first
/// process that has one, else `first_event` of the first process. Returns the pointer and
/// the referenced event ID.
pub fn first_event_reference(root: &Node) -> Option<(String, String)> {
    let procs = root.get("processes")?.elements()?;
    for (i, p) in procs.iter().enumerate() {
        if let Some(id) = p.pointer("/parent/event").and_then(Node::as_str) {
            return Some((format!("/processes/{i}/parent/event"), id.to_string()));
        }
    }
    let id = procs.first()?.get("first_event")?.as_str()?;
    Some(("/processes/0/first_event".into(), id.to_string()))
}

/// Remove the event that a process record references (see [`first_event_reference`])
/// from the `events` array. Nothing else changes, so counts and the manifest go stale.
pub fn remove_referenced_event(evidence: &[u8]) -> Result<Tampered, String> {
    let root = parse(evidence, "evidence")?;
    let (pointer, id) =
        first_event_reference(&root).ok_or("no process record references an event")?;
    let events = root.get("events").ok_or("evidence has no events array")?;
    let items = events.elements().ok_or("events is not an array")?;
    let index = items
        .iter()
        .position(|e| e.get("id").and_then(Node::as_str) == Some(id.as_str()))
        .ok_or_else(|| format!("referenced event {id} is not in the events array"))?;
    let edit = jspan::remove_element(events, index).ok_or("cannot remove the event")?;
    let bytes = jspan::apply(evidence, vec![edit])?;
    Ok(Tampered {
        bytes,
        what: format!("removed event {id} (/events/{index}), referenced by {pointer}"),
        pointer: Some(pointer),
    })
}

/// Point the first process-to-event reference at an event ID that does not exist.
pub fn dangling_reference(evidence: &[u8]) -> Result<Tampered, String> {
    let root = parse(evidence, "evidence")?;
    let (pointer, old) =
        first_event_reference(&root).ok_or("no process record references an event")?;
    let max_seq = root
        .get("events")
        .and_then(Node::elements)
        .map(|evs| {
            evs.iter()
                .filter_map(|e| e.get("seq").and_then(Node::as_u64))
                .max()
                .unwrap_or(0)
        })
        .unwrap_or(0);
    let new = format!("e{}", max_seq.saturating_add(1000));
    let node = root.pointer(&pointer).ok_or("reference vanished")?;
    let bytes = jspan::apply(evidence, vec![Edit::replace(node, jspan::quote(&new))])?;
    Ok(Tampered {
        bytes,
        what: format!("{pointer} {old} -> {new} (no such event)"),
        pointer: Some(pointer),
    })
}

/// A consistent, structurally valid rewrite: one letter of `/capture/source/name` changes.
/// With a recomputed manifest this must verify, which shows that an unkeyed digest proves
/// consistency, not origin.
pub fn rename_source(evidence: &[u8]) -> Result<Tampered, String> {
    let root = parse(evidence, "evidence")?;
    let name = root
        .pointer("/capture/source/name")
        .ok_or("evidence has no /capture/source/name")?;
    let s = name
        .as_str()
        .ok_or("/capture/source/name is not a string")?;
    let pos = s
        .char_indices()
        .rev()
        .find(|(_, c)| c.is_ascii_lowercase())
        .map(|(i, _)| i)
        .ok_or("source name has no lowercase ASCII letter")?;
    let mut renamed: Vec<char> = s.chars().collect();
    let char_index = s[..pos].chars().count();
    let old = renamed[char_index];
    renamed[char_index] = if old == 'z' {
        'a'
    } else {
        char::from(old as u8 + 1)
    };
    let renamed: String = renamed.into_iter().collect();
    let bytes = jspan::apply(evidence, vec![Edit::replace(name, jspan::quote(&renamed))])?;
    Ok(Tampered {
        bytes,
        what: "/capture/source/name changed by one letter".into(),
        pointer: Some("/capture/source/name".into()),
    })
}

/// Change the last hex digit of `/capture/capture_id`. The result keeps capture ID syntax,
/// so only a check that recomputes the ID from what it is derived from (the input digest,
/// the parse limits and the redaction policy) can notice.
pub fn edit_capture_id(evidence: &[u8]) -> Result<Tampered, String> {
    let root = parse(evidence, "evidence")?;
    let node = root
        .pointer("/capture/capture_id")
        .ok_or("evidence has no /capture/capture_id")?;
    let old = node
        .as_str()
        .ok_or("/capture/capture_id is not a string")?
        .to_string();
    let last = old.chars().last().ok_or("empty capture ID")?;
    let digit = last
        .to_digit(16)
        .ok_or("capture ID does not end in a hex digit")?;
    let new_digit = std::char::from_digit((digit + 1) % 16, 16).ok_or("bad digit")?;
    let new = format!("{}{new_digit}", &old[..old.len() - last.len_utf8()]);
    let bytes = jspan::apply(evidence, vec![Edit::replace(node, jspan::quote(&new))])?;
    Ok(Tampered {
        bytes,
        what: format!("/capture/capture_id {old} -> {new}"),
        pointer: Some("/capture/capture_id".into()),
    })
}

/// Recompute a manifest for `evidence`: `evidence.sha256` and `evidence.bytes` over the
/// exact evidence bytes, `event_count` and `process_count` from the document's arrays, and
/// `capture_id` from `/capture/capture_id` when both documents have one. Every other
/// manifest byte is kept.
pub fn recompute_manifest(manifest: &[u8], evidence: &[u8]) -> Result<Vec<u8>, String> {
    let m = parse(manifest, "manifest")?;
    let e = parse(evidence, "evidence")?;
    let count = |key: &str| -> Result<usize, String> {
        e.get(key)
            .and_then(Node::elements)
            .map(<[Node]>::len)
            .ok_or_else(|| format!("evidence has no {key} array"))
    };
    let events = count("events")?;
    let processes = count("processes")?;
    let field = |p: &str| m.pointer(p).ok_or_else(|| format!("manifest has no {p}"));
    let mut edits = vec![
        Edit::replace(
            field("/evidence/sha256")?,
            jspan::quote(&sha256_hex(evidence)),
        ),
        Edit::replace(field("/evidence/bytes")?, evidence.len().to_string()),
        Edit::replace(field("/event_count")?, events.to_string()),
        Edit::replace(field("/process_count")?, processes.to_string()),
    ];
    if let (Some(slot), Some(id)) = (
        m.get("capture_id"),
        e.pointer("/capture/capture_id").and_then(Node::as_str),
    ) {
        edits.push(Edit::replace(slot, jspan::quote(id)));
    }
    jspan::apply(manifest, edits)
}

/// Set the manifest's `format_version` to an unsupported value.
pub fn unsupported_manifest(manifest: &[u8], version: u64) -> Result<Vec<u8>, String> {
    let m = parse(manifest, "manifest")?;
    let v = m
        .get("format_version")
        .ok_or("manifest has no format_version")?;
    jspan::apply(manifest, vec![Edit::replace(v, version.to_string())])
}

/// Cut the manifest in half so it is no longer JSON.
pub fn malformed_manifest(manifest: &[u8]) -> Result<Vec<u8>, String> {
    let cut = manifest[..manifest.len() / 2].to_vec();
    if jspan::parse(&cut).is_ok() {
        return Err("a truncated manifest still parsed as JSON".into());
    }
    Ok(cut)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVIDENCE: &str = r#"{
  "format": "runfoil-evidence",
  "capture": {
    "source": {
      "name": "demo.strace"
    }
  },
  "processes": [
    {
      "id": "p1",
      "parent": {
        "process": null,
        "event": null
      },
      "first_event": "e1",
      "exit": {
        "code": 0,
        "event": "e3"
      }
    },
    {
      "id": "p2",
      "parent": {
        "process": "p1",
        "event": "e2"
      },
      "first_event": "e3",
      "exit": null
    }
  ],
  "events": [
    {
      "id": "e1",
      "seq": 1
    },
    {
      "id": "e2",
      "seq": 2
    },
    {
      "id": "e3",
      "seq": 3
    }
  ]
}
"#;

    const MANIFEST: &str = r#"{
  "format": "runfoil-manifest",
  "format_version": 1,
  "evidence": {
    "file": "evidence.json",
    "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
    "bytes": 1,
    "format": "runfoil-evidence",
    "format_version": 1
  },
  "event_count": 99,
  "process_count": 99,
  "digest_preimage": "exact-file-bytes"
}
"#;

    fn diff_positions(a: &[u8], b: &[u8]) -> Vec<usize> {
        a.iter()
            .zip(b)
            .enumerate()
            .filter(|(_, (x, y))| x != y)
            .map(|(i, _)| i)
            .collect()
    }

    #[test]
    fn one_byte_change_keeps_json_and_length() {
        let t = change_one_byte(EVIDENCE.as_bytes()).unwrap();
        assert_eq!(t.bytes.len(), EVIDENCE.len());
        assert_eq!(diff_positions(EVIDENCE.as_bytes(), &t.bytes).len(), 1);
        let root = jspan::parse(&t.bytes).unwrap();
        assert_eq!(
            root.pointer("/processes/0/exit/code").unwrap().as_u64(),
            Some(7)
        );
        assert_eq!(t.pointer.as_deref(), Some("/processes/0/exit/code"));
    }

    #[test]
    fn one_byte_change_falls_back_to_source_name() {
        let doc = EVIDENCE.replace("\"code\": 0", "\"code\": 10");
        let t = change_one_byte(doc.as_bytes()).unwrap();
        assert_eq!(diff_positions(doc.as_bytes(), &t.bytes).len(), 1);
        let root = jspan::parse(&t.bytes).unwrap();
        assert_eq!(
            root.pointer("/capture/source/name").unwrap().as_str(),
            Some("eemo.strace")
        );
    }

    #[test]
    fn removes_the_referenced_event_only() {
        let t = remove_referenced_event(EVIDENCE.as_bytes()).unwrap();
        let root = jspan::parse(&t.bytes).unwrap();
        let ids: Vec<&str> = root
            .get("events")
            .unwrap()
            .elements()
            .unwrap()
            .iter()
            .map(|e| e.get("id").unwrap().as_str().unwrap())
            .collect();
        assert_eq!(ids, ["e1", "e3"]);
        assert_eq!(t.pointer.as_deref(), Some("/processes/1/parent/event"));
        // Everything before the removed element is byte-identical.
        let cut = EVIDENCE.find("{\n      \"id\": \"e2\"").unwrap();
        assert_eq!(&t.bytes[..cut - 6], &EVIDENCE.as_bytes()[..cut - 6]);
        assert_eq!(
            t.bytes.len(),
            EVIDENCE.len() - ",\n    {\n      \"id\": \"e2\",\n      \"seq\": 2\n    }".len()
        );
    }

    #[test]
    fn dangling_reference_names_a_missing_event() {
        let t = dangling_reference(EVIDENCE.as_bytes()).unwrap();
        let root = jspan::parse(&t.bytes).unwrap();
        assert_eq!(
            root.pointer("/processes/1/parent/event").unwrap().as_str(),
            Some("e1003")
        );
        assert_eq!(
            jspan::parse(EVIDENCE.as_bytes())
                .unwrap()
                .get("events")
                .unwrap()
                .elements()
                .unwrap()
                .len(),
            root.get("events").unwrap().elements().unwrap().len()
        );
    }

    #[test]
    fn recomputed_manifest_describes_the_exact_bytes() {
        let t = remove_referenced_event(EVIDENCE.as_bytes()).unwrap();
        let m = recompute_manifest(MANIFEST.as_bytes(), &t.bytes).unwrap();
        let root = jspan::parse(&m).unwrap();
        assert_eq!(
            root.pointer("/evidence/sha256").unwrap().as_str(),
            Some(sha256_hex(&t.bytes).as_str())
        );
        assert_eq!(
            root.pointer("/evidence/bytes").unwrap().as_u64(),
            Some(t.bytes.len() as u64)
        );
        assert_eq!(root.get("event_count").unwrap().as_u64(), Some(2));
        assert_eq!(root.get("process_count").unwrap().as_u64(), Some(2));
        // Layout and the other members are untouched.
        let text = String::from_utf8(m).unwrap();
        assert!(
            text.starts_with("{\n  \"format\": \"runfoil-manifest\",\n  \"format_version\": 1,\n")
        );
        assert!(text.ends_with("  \"digest_preimage\": \"exact-file-bytes\"\n}\n"));
        assert_eq!(text.lines().count(), MANIFEST.lines().count());
    }

    #[test]
    fn capture_id_edit_keeps_syntax_and_the_manifest_follows() {
        let ev = EVIDENCE.replace(
            "\"capture\": {",
            "\"capture\": {\n    \"capture_id\": \"cap-00000000000000af\",",
        );
        let man = MANIFEST.replace(
            "\"event_count\"",
            "\"capture_id\": \"cap-00000000000000af\",\n  \"event_count\"",
        );
        let t = edit_capture_id(ev.as_bytes()).unwrap();
        assert_eq!(diff_positions(ev.as_bytes(), &t.bytes).len(), 1);
        let root = jspan::parse(&t.bytes).unwrap();
        assert_eq!(
            root.pointer("/capture/capture_id").unwrap().as_str(),
            Some("cap-00000000000000a0")
        );
        let m = recompute_manifest(man.as_bytes(), &t.bytes).unwrap();
        let mroot = jspan::parse(&m).unwrap();
        assert_eq!(
            mroot.get("capture_id").unwrap().as_str(),
            Some("cap-00000000000000a0")
        );
        assert_eq!(
            mroot.pointer("/evidence/sha256").unwrap().as_str(),
            Some(sha256_hex(&t.bytes).as_str())
        );
    }

    #[test]
    fn manifest_variants() {
        let v2 = unsupported_manifest(MANIFEST.as_bytes(), 2).unwrap();
        let root = jspan::parse(&v2).unwrap();
        assert_eq!(root.get("format_version").unwrap().as_u64(), Some(2));
        assert_eq!(
            root.pointer("/evidence/format_version").unwrap().as_u64(),
            Some(1)
        );
        let bad = malformed_manifest(MANIFEST.as_bytes()).unwrap();
        assert!(jspan::parse(&bad).is_err());
    }

    #[test]
    fn rename_source_is_consistent_json() {
        let t = rename_source(EVIDENCE.as_bytes()).unwrap();
        let root = jspan::parse(&t.bytes).unwrap();
        assert_eq!(
            root.pointer("/capture/source/name").unwrap().as_str(),
            Some("demo.stracf")
        );
        assert_eq!(t.bytes.len(), EVIDENCE.len());
    }
}
