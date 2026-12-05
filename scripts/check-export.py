#!/usr/bin/env python3
"""Validate a Runfoil JSONL export (runfoil-export/1) and optionally convert it to an
Elasticsearch/OpenSearch `_bulk` request body.

Standard library only. Run it with `python3 -I` so nothing from the current directory is
imported.

    python3 -I scripts/check-export.py export.jsonl
    python3 -I scripts/check-export.py --forbid 'some-secret' export.jsonl
    runfoil export ... | python3 -I scripts/check-export.py -
    python3 -I scripts/check-export.py --bulk export.bulk.ndjson --index runfoil-export-v1 export.jsonl

Checks: every line is UTF-8 JSON terminated by a newline (no CR, no duplicate keys, no
NaN/Infinity); `schema` is runfoil-export/1; the header comes first and the trailer last,
records appear in the order header, process, event, finding, accounting, trailer; every
record carries the fields its type requires and only those; one capture ID throughout;
process and event identifiers are well formed, unique and qualified correctly; event
sequence numbers increase; events name exported processes; finding identifiers have the
documented form `<rule_id>@<event_id>` or `<rule_id>@capture` (optionally `#<n>`), name the
finding's own rule and are unique; the typed finding fields (rule_id, rule_version, kind,
severity, confidence, title, statement, coverage_limited) have their schema types; finding
references name exported events; header and trailer counts match the records; no
`--forbid` string appears in any raw line or decoded string.

`--forbid` searches each value in several forms, because Runfoil's outputs encode text
differently: as given (raw line and every decoded string, so JSON `\\uXXXX` escapes are
seen through); Markdown-escaped (every ASCII punctuation character preceded by a
backslash, as the Markdown report writes it); HTML-escaped (`&amp; &lt; &gt; &quot; &#39;`,
as the HTML report writes it); and as bytes inside `{"t": "bytes", "hex": ...}` values,
where the evidence keeps non-UTF-8 strings as lowercase hex. A forbidden value is never
printed; messages name it by its position (#1, #2, ...).

A record of the wrong shape (for example a list where a string belongs, or nesting too
deep to decode) is reported as invalid for its line, never as a Python traceback.

Exit status: 0 valid, 1 invalid, 2 usage or I/O error. `--bulk` is written only for a valid
export, to a new file (never overwritten) with mode 0600. Records are not kept in memory:
with `--bulk` they are streamed to a private temporary file next to OUT, which is linked to
OUT only when the whole export is valid and removed otherwise.
"""

import argparse
import json
import os
import re
import secrets
import string
import sys

SCHEMA = "runfoil-export/1"
ORDER = ["header", "process", "event", "finding", "accounting", "trailer"]
COMMON = ["schema", "record", "capture_id"]
FIELDS = {
    "header": [
        "tool", "evidence_sha256", "evidence_bytes", "input_sha256", "input_bytes",
        "source_kind", "source_name", "producer", "created_at", "timestamp_format",
        "verification", "completeness", "redaction", "live", "event_count", "process_count",
        "limits",
    ],
    "process": [
        "process_id", "ref", "pid", "generation", "tasks", "parent", "executable", "role",
        "first_event", "last_event", "exec_events", "exit",
    ],
    "event": [
        "event_id", "ref", "seq", "process_id", "task", "source", "timestamp", "time", "kind",
        "family", "name", "outcome", "errno", "ret", "args", "duration_us", "parse",
        "confidence", "redacted", "notes", "op",
    ],
    "finding": [
        "finding_id", "rank", "rule_id", "rule_version", "kind", "severity", "confidence",
        "outcome", "errno", "title", "statement", "target", "why_it_matters", "root_cause",
        "supporting_events", "supporting_events_total", "symptoms", "assumptions",
        "alternatives", "missing_context", "next_steps", "coverage_limited",
    ],
    "accounting": [
        "accounting", "line_identity_holds", "warning_codes", "runtime_notes",
        "runtime_truncated",
    ],
    "trailer": ["counts", "records_total", "findings_total", "findings_not_exported"],
}
VERIFICATION = {"verified": "pass", "unverified": "fail"}
CAPTURE_RE = re.compile(r"cap-[0-9a-f]{16}\Z")
EVENT_RE = re.compile(r"e[1-9][0-9]{0,18}\Z")
PROCESS_RE = re.compile(r"p[1-9][0-9]{0,18}\Z")
SHA_RE = re.compile(r"[0-9a-f]{64}\Z")
RULE_RE = re.compile(r"RF-[DB][0-9]{3}\Z")
# `<rule_id>@<anchor event_id>` or `<rule_id>@capture`, with `#<n>` for the rare collisions
# (docs/DETECTION_ENGINE.md, schemas/diagnosis.v1.schema.json).
FINDING_ID_RE = re.compile(r"(RF-[DB][0-9]{3})@(?:e[1-9][0-9]{0,18}|capture)(?:#[1-9][0-9]{0,9})?\Z")
FINDING_KINDS = ("observation", "diagnosis")
SEVERITIES = ("info", "low", "medium", "high")
CONFIDENCES = ("verified", "derived", "correlated", "hypothesis", "unknown")
INDEX_FORBIDDEN = set('\\/*?"<>| ,#:')
MAX_ERRORS = 50
DEFAULT_MAX_LINE_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_RECORDS = 10_000_000


class Invalid(Exception):
    """One validation failure."""


def shown(value, limit=80):
    """Printable, bounded rendering of an untrusted value for messages."""
    text = ascii(value)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def no_duplicates(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate key " + shown(key))
        obj[key] = value
    return obj


def reject_constant(name):
    raise ValueError("non-standard number " + name)


def strings(value, depth=0):
    """Yields every string (keys included) inside a decoded JSON value."""
    if depth > 64:
        raise Invalid("nesting deeper than 64 levels")
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from strings(item, depth + 1)
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from strings(item, depth + 1)


def is_uint(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def need(cond, message):
    if not cond:
        raise Invalid(message)


# The characters Runfoil's text renderers show as visible `\u{XX}` escapes: exactly the set
# of runfoil_core::text::is_dangerous, which is a fixed list (controls Cc, line and paragraph
# separators Zl and Zp, and the format characters Cf of Unicode 16), not the Unicode version
# of the Python running this script. Inclusive code point ranges, sorted and merged, one per
# line. The tests `dangerous_ranges_match_runfoil_core` and `script_is_dangerous_uses_the_table`
# in crates/runfoil-report/tests/check_export.rs keep this table equal to is_dangerous.
DANGEROUS_RANGES = (
    (0x0000, 0x001F),  # C0 controls
    (0x007F, 0x009F),  # DEL and C1 controls
    (0x00AD, 0x00AD),  # soft hyphen
    (0x0600, 0x0605),
    (0x061C, 0x061C),  # Arabic letter mark
    (0x06DD, 0x06DD),
    (0x070F, 0x070F),
    (0x0890, 0x0891),
    (0x08E2, 0x08E2),
    (0x180E, 0x180E),  # Mongolian vowel separator
    (0x200B, 0x200F),  # zero-width and directional marks
    (0x2028, 0x202E),  # line and paragraph separators, bidirectional embeddings and overrides
    (0x2060, 0x2064),
    (0x2066, 0x206F),  # bidirectional isolates and deprecated format characters
    (0xFEFF, 0xFEFF),  # zero-width no-break space (BOM)
    (0xFFF9, 0xFFFB),  # interlinear annotation controls
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0001, 0xE0001),
    (0xE0020, 0xE007F),  # tag characters
)
DANGEROUS = frozenset(cp for lo, hi in DANGEROUS_RANGES for cp in range(lo, hi + 1))


def is_dangerous(ch):
    """True for the characters in DANGEROUS_RANGES (runfoil_core::text::is_dangerous)."""
    return ord(ch) in DANGEROUS


def visible_escape(ch):
    return "\\u{%x}" % ord(ch)


def markdown_escaped(value):
    """`value` as Runfoil's Markdown renderer writes untrusted text."""
    out = []
    for ch in value:
        if is_dangerous(ch):
            out.append(visible_escape(ch))
        elif ch in string.punctuation:
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


HTML_ENTITIES = {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}


def html_escaped(value):
    """`value` as Runfoil's HTML renderer writes untrusted text."""
    out = []
    for ch in value:
        if ch in HTML_ENTITIES:
            out.append(HTML_ENTITIES[ch])
        elif is_dangerous(ch):
            out.append(visible_escape(ch))
        else:
            out.append(ch)
    return "".join(out)


def forbidden_forms(value):
    """(label, text) forms of one forbidden value: as given, Markdown-escaped and
    HTML-escaped, without duplicates."""
    forms = []
    for label, text in (
        ("", value),
        (" (Markdown-escaped form)", markdown_escaped(value)),
        (" (HTML-escaped form)", html_escaped(value)),
    ):
        if text and all(text != t for _, t in forms):
            forms.append((label, text))
    return forms


def bytes_values(value, depth=0):
    """Yields the `hex` text of every `{"t": "bytes", "hex": ...}` value inside a decoded
    JSON value (the evidence's encoding of non-UTF-8 strings)."""
    if depth > 64:
        raise Invalid("nesting deeper than 64 levels")
    if isinstance(value, dict):
        if value.get("t") == "bytes" and isinstance(value.get("hex"), str):
            yield value["hex"]
        for item in value.values():
            yield from bytes_values(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            yield from bytes_values(item, depth + 1)


def hex_contains(hex_text, needle):
    """True when the bytes encoded by `hex_text` contain `needle` (byte-aligned). Text that is
    not valid hex is searched as text for the lowercase hex of `needle`."""
    try:
        return needle in bytes.fromhex(hex_text)
    except ValueError:
        return needle.hex() in hex_text.lower()


class Checker:
    def __init__(self, forbid, sink=None):
        # (number, label, text, utf-8 bytes) for every form of every forbidden value.
        self.forbid = []
        self.forbid_raw = []
        for n, f in enumerate([f for f in forbid if f], start=1):
            for label, text in forbidden_forms(f):
                self.forbid.append((n, label, text, text.encode("utf-8")))
            self.forbid_raw.append((n, f.encode("utf-8")))
        # Called with every record that passed its checks (the --bulk writer); records are
        # never kept here, so memory does not grow with the export.
        self.sink = sink
        self.findings = set()
        self.counts = {k: 0 for k in ORDER}
        self.capture = None
        self.stage = -1
        self.processes = set()
        self.events = set()
        self.last_seq = 0
        self.last_rank = 0
        self.header = None
        self.trailer = None

    def line(self, raw, lineno):
        need(raw.endswith(b"\n"), "missing final newline")
        body = raw[:-1]
        need(b"\r" not in body, "carriage return in line")
        # A forbidden value is reported for its line, but a record that is otherwise well
        # formed still enters the structural state, so later records that refer to it are
        # not reported as dangling as well. One message per line: the forbidden value wins.
        hit = None
        for n, label, _, data in self.forbid:
            if hit is None and data in body:
                hit = "forbidden string #%d%s found in the raw line" % (n, label)
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError as e:
            raise Invalid(hit or "not UTF-8: %s" % e.reason)
        try:
            rec = json.loads(
                text, object_pairs_hook=no_duplicates, parse_constant=reject_constant
            )
        except RecursionError:
            raise Invalid(hit or "nesting too deep to decode")
        except ValueError as e:
            raise Invalid(hit or "not JSON: %s" % shown(str(e), 160))
        need(isinstance(rec, dict), hit or "record is not a JSON object")
        try:
            decoded = list(strings(rec))
        except Invalid:
            if hit is not None:
                raise Invalid(hit)
            raise
        for n, label, f, _ in self.forbid:
            if hit is None and any(f in s for s in decoded):
                hit = "forbidden string #%d%s found in a decoded value" % (n, label)
        if hit is None and self.forbid_raw:
            hexes = list(bytes_values(rec))
            for n, data in self.forbid_raw:
                if hit is None and any(hex_contains(h, data) for h in hexes):
                    hit = "forbidden string #%d found inside a hex-encoded bytes value" % n
        try:
            self.record(rec, lineno)
        except Exception:
            if hit is not None:
                raise Invalid(hit)
            raise
        need(hit is None, hit)
        if self.sink is not None:
            self.sink(rec)

    def record(self, rec, lineno):
        need(rec.get("schema") == SCHEMA, "schema is %s, expected %s" % (shown(rec.get("schema")), SCHEMA))
        kind = rec.get("record")
        need(isinstance(kind, str) and kind in FIELDS, "unknown record type %s" % shown(kind))
        expected = COMMON + FIELDS[kind]
        keys = list(rec.keys())
        missing = [k for k in expected if k not in rec]
        extra = [k for k in keys if k not in expected]
        need(not missing, "%s record lacks %s" % (kind, ", ".join(missing)))
        need(not extra, "%s record has unknown field(s) %s" % (kind, shown(extra)))
        need(keys[:2] == ["schema", "record"], "schema and record must be the first keys")

        stage = ORDER.index(kind)
        if lineno == 1:
            need(kind == "header", "the first record must be the header")
        need(self.trailer is None, "record after the trailer")
        need(stage >= self.stage, "%s record after %s records" % (kind, ORDER[self.stage]))
        if kind in ("header", "accounting", "trailer"):
            need(self.counts[kind] == 0, "more than one %s record" % kind)
        self.stage = stage
        self.counts[kind] += 1

        cap = rec["capture_id"]
        need(isinstance(cap, str) and CAPTURE_RE.match(cap) is not None, "malformed capture_id %s" % shown(cap))
        if self.capture is None:
            self.capture = cap
        need(cap == self.capture, "capture_id %s differs from the header's" % shown(cap))
        getattr(self, "check_" + kind)(rec, cap)

    def check_header(self, rec, cap):
        self.header = rec
        need(isinstance(rec["evidence_sha256"], str) and SHA_RE.match(rec["evidence_sha256"]) is not None, "malformed evidence_sha256")
        need(isinstance(rec["input_sha256"], str) and SHA_RE.match(rec["input_sha256"]) is not None, "malformed input_sha256")
        for k in ("evidence_bytes", "input_bytes", "event_count", "process_count"):
            need(is_uint(rec[k]), "%s is not a non-negative integer" % k)
        v = rec["verification"]
        need(isinstance(v, dict), "verification is not an object")
        status = v.get("status")
        need(
            isinstance(status, str) and status in VERIFICATION,
            "verification.status is %s" % shown(status),
        )
        need(v.get("overall") == VERIFICATION[status], "verification.overall %s contradicts status %s" % (shown(v.get("overall")), status))
        if status == "verified":
            need(v.get("integrity") == "pass", "verified evidence without passing integrity")
        else:
            need(v.get("integrity") == "not_checked", "unverified evidence with integrity %s" % shown(v.get("integrity")))
        need(v.get("structure") == "pass", "structure is not pass")

    def check_process(self, rec, cap):
        pid = rec["process_id"]
        need(isinstance(pid, str) and PROCESS_RE.match(pid) is not None, "malformed process_id %s" % shown(pid))
        need(pid not in self.processes, "duplicate process_id %s" % pid)
        need(rec["ref"] == cap + ":" + pid, "process ref is not capture_id:process_id")
        self.processes.add(pid)

    def check_event(self, rec, cap):
        eid = rec["event_id"]
        need(isinstance(eid, str) and EVENT_RE.match(eid) is not None, "malformed event_id %s" % shown(eid))
        need(eid not in self.events, "duplicate event_id %s" % eid)
        need(rec["ref"] == cap + ":" + eid, "event ref is not capture_id:event_id")
        seq = rec["seq"]
        need(is_uint(seq) and seq > self.last_seq, "seq does not increase")
        self.last_seq = seq
        owner = rec["process_id"]
        need(
            isinstance(owner, str) and owner in self.processes,
            "event names an unexported process %s" % shown(owner),
        )
        spans = rec["source"]
        need(isinstance(spans, list) and spans, "event without source spans")
        for s in spans:
            need(isinstance(s, dict), "source span is not an object")
            line, start, end = s.get("line"), s.get("byte_start"), s.get("byte_end")
            need(is_uint(line) and line >= 1, "source line must be >= 1")
            need(is_uint(start) and is_uint(end) and start <= end, "byte span is not ordered")
        time = rec["time"]
        need(time is None or isinstance(time, str), "time is neither null nor a string")
        self.events.add(eid)

    def check_finding(self, rec, cap):
        fid, rule = rec["finding_id"], rec["rule_id"]
        need(isinstance(rule, str) and RULE_RE.match(rule) is not None, "malformed rule_id %s" % shown(rule))
        m = FINDING_ID_RE.match(fid) if isinstance(fid, str) else None
        need(m is not None, "malformed finding_id %s" % shown(fid))
        need(m.group(1) == rule, "finding_id %s does not name its rule_id %s" % (shown(fid), rule))
        need(fid not in self.findings, "duplicate finding_id %s" % fid)
        need(is_uint(rec["rule_version"]) and rec["rule_version"] <= 0xFFFFFFFF, "rule_version is not a 32-bit unsigned integer")
        need(rec["kind"] in FINDING_KINDS, "finding kind is %s" % shown(rec["kind"]))
        need(rec["severity"] in SEVERITIES, "severity is %s" % shown(rec["severity"]))
        need(rec["confidence"] in CONFIDENCES, "confidence is %s" % shown(rec["confidence"]))
        for k in ("title", "statement"):
            need(isinstance(rec[k], str), "%s is not a string" % k)
        need(isinstance(rec["coverage_limited"], bool), "coverage_limited is not a boolean")
        rank = rec["rank"]
        need(is_uint(rank) and rank > self.last_rank, "finding ranks do not increase")
        self.last_rank = rank
        refs = rec["supporting_events"]
        need(isinstance(refs, list), "supporting_events is not a list")
        for r in refs:
            need(isinstance(r, str) and r.startswith(cap + ":"), "supporting event %s is not qualified with this capture" % shown(r))
            need(r[len(cap) + 1:] in self.events, "supporting event %s is not exported" % shown(r))
        need(is_uint(rec["supporting_events_total"]) and rec["supporting_events_total"] >= len(refs), "supporting_events_total below the references listed")
        self.findings.add(fid)

    def check_accounting(self, rec, cap):
        need(isinstance(rec["accounting"], dict), "accounting is not an object")
        need(isinstance(rec["line_identity_holds"], bool), "line_identity_holds is not a boolean")

    def check_trailer(self, rec, cap):
        self.trailer = rec

    def finish(self, lines):
        need(lines > 0, "empty export")
        need(self.header is not None, "no header record")
        need(self.trailer is not None, "the last record must be the trailer")
        need(self.counts["accounting"] == 1, "no accounting record")
        t = self.trailer
        counts = t["counts"]
        need(isinstance(counts, dict), "trailer counts is not an object")
        for k in ORDER[:-1]:
            need(counts.get(k) == self.counts[k], "trailer counts %s=%s, found %d" % (k, shown(counts.get(k)), self.counts[k]))
        need(sorted(counts) == sorted(ORDER[:-1]), "trailer counts has unexpected keys")
        need(t["records_total"] == lines, "trailer records_total=%s, found %d" % (shown(t["records_total"]), lines))
        total, hidden = t["findings_total"], t["findings_not_exported"]
        need(is_uint(total) and is_uint(hidden), "finding totals are not non-negative integers")
        need(total - hidden == self.counts["finding"], "findings_total - findings_not_exported != finding records")
        need(self.header["event_count"] == self.counts["event"], "header event_count differs from the event records")
        need(self.header["process_count"] == self.counts["process"], "header process_count differs from the process records")


def bulk_id(rec):
    cap, kind = rec["capture_id"], rec["record"]
    if kind in ("process", "event"):
        return rec["ref"]
    if kind == "finding":
        return "%s:finding:%s" % (cap, rec["finding_id"])
    return "%s:%s" % (cap, kind)


def valid_index(name):
    return (
        0 < len(name.encode("utf-8")) <= 255
        and name == name.lower()
        and name not in (".", "..")
        and name[0] not in "-_+"
        and not (set(name) & INDEX_FORBIDDEN)
    )


class BulkWriter:
    """Streams the `_bulk` body to a private temporary file next to the output and publishes
    it under the output name only when the export proved valid (never overwriting)."""

    def __init__(self, path, index):
        self.path = path
        self.index = index
        d = os.path.dirname(os.path.abspath(path))
        base = os.path.basename(path)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        self.tmp = os.path.join(d, ".%s.tmp-%d-%s" % (base, os.getpid(), secrets.token_hex(8)))
        fd = os.open(self.tmp, flags, 0o600)
        self.out = os.fdopen(fd, "w", encoding="utf-8", newline="\n")

    def __call__(self, rec):
        action = {"index": {"_index": self.index, "_id": bulk_id(rec)}}
        self.out.write(json.dumps(action, ensure_ascii=True, separators=(",", ":")))
        self.out.write("\n")
        self.out.write(json.dumps(rec, ensure_ascii=True, separators=(",", ":")))
        self.out.write("\n")

    def commit(self):
        """Publish the body under the output name; refuses an existing name."""
        try:
            self.out.flush()
            os.fsync(self.out.fileno())
            self.out.close()
            try:
                os.link(self.tmp, self.path)
            except FileExistsError:
                raise
            except OSError:
                # No hard links on this file system: copy into a new, exclusive file.
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(self.path, flags, 0o600)
                try:
                    with os.fdopen(fd, "wb") as dst, open(self.tmp, "rb") as src:
                        while True:
                            chunk = src.read(1 << 20)
                            if not chunk:
                                break
                            dst.write(chunk)
                except BaseException:
                    try:
                        os.unlink(self.path)
                    except OSError:
                        pass
                    raise
        finally:
            self.discard()

    def discard(self):
        if not self.out.closed:
            self.out.close()
        try:
            os.unlink(self.tmp)
        except OSError:
            pass


def read_lines(source, max_line_bytes, max_records):
    lineno = 0
    while True:
        raw = source.readline(max_line_bytes + 1)
        if not raw:
            return
        lineno += 1
        if lineno > max_records:
            raise Invalid("more than %d records" % max_records)
        if len(raw) > max_line_bytes and not raw.endswith(b"\n"):
            raise Invalid("line longer than %d bytes" % max_line_bytes)
        yield lineno, raw


def main(argv):
    p = argparse.ArgumentParser(
        prog="check-export.py",
        description="Validate a runfoil-export/1 JSONL file; optionally write an "
        "Elasticsearch/OpenSearch _bulk body.",
    )
    p.add_argument("path", help="export file, or - for standard input")
    p.add_argument("--forbid", action="append", default=[], metavar="TEXT",
                   help="fail if TEXT occurs in any line or decoded value, also in its "
                   "Markdown- or HTML-escaped form or as bytes inside a hex-encoded bytes "
                   "value (repeatable)")
    p.add_argument("--bulk", metavar="OUT",
                   help="write a _bulk request body to OUT (new file, mode 0600) if valid")
    p.add_argument("--index", default="runfoil-export-v1",
                   help="index name for --bulk (default: runfoil-export-v1)")
    p.add_argument("--max-line-bytes", type=int, default=DEFAULT_MAX_LINE_BYTES)
    p.add_argument("--max-records", type=int, default=DEFAULT_MAX_RECORDS)
    p.add_argument("--quiet", action="store_true", help="print nothing on success")
    args = p.parse_args(argv)
    if not valid_index(args.index):
        p.error("invalid index name %s" % shown(args.index))
    if args.max_line_bytes < 1 or args.max_records < 1:
        p.error("limits must be positive")

    errors = []
    lines = 0
    try:
        source = sys.stdin.buffer if args.path == "-" else open(args.path, "rb")
    except OSError as e:
        print("check-export: cannot read %s: %s" % (shown(args.path), e.strerror), file=sys.stderr)
        return 2
    bulk = None
    if args.bulk:
        if os.path.lexists(args.bulk):
            print("check-export: cannot write %s: File exists" % shown(args.bulk), file=sys.stderr)
            if source is not sys.stdin.buffer:
                source.close()
            return 2
        try:
            bulk = BulkWriter(args.bulk, args.index)
        except OSError as e:
            print("check-export: cannot write %s: %s" % (shown(args.bulk), e.strerror), file=sys.stderr)
            if source is not sys.stdin.buffer:
                source.close()
            return 2
    checker = Checker(args.forbid, bulk)
    try:
        try:
            for lineno, raw in read_lines(source, args.max_line_bytes, args.max_records):
                lines = lineno
                try:
                    checker.line(raw, lineno)
                except Invalid as e:
                    errors.append("line %d: %s" % (lineno, e))
                except (TypeError, KeyError, AttributeError, ValueError, RecursionError) as e:
                    # A value of an unexpected type or shape that a check did not anticipate:
                    # the record is invalid. Only the exception type is shown, never input.
                    errors.append("line %d: malformed record (%s)" % (lineno, type(e).__name__))
                if len(errors) >= MAX_ERRORS:
                    break
        except Invalid as e:
            errors.append("line %d: %s" % (lines + 1, e))
        if not errors:
            try:
                checker.finish(lines)
            except Invalid as e:
                errors.append("export: %s" % e)
            except (TypeError, KeyError, AttributeError, ValueError) as e:
                errors.append("export: malformed header or trailer (%s)" % type(e).__name__)
    except OSError as e:
        if bulk is not None:
            bulk.discard()
        print("check-export: read or write error: %s" % e.strerror, file=sys.stderr)
        return 2
    except BaseException:
        if bulk is not None:
            bulk.discard()
        raise
    finally:
        if source is not sys.stdin.buffer:
            source.close()

    if errors:
        if bulk is not None:
            bulk.discard()
        for e in errors:
            print(e, file=sys.stderr)
        if len(errors) >= MAX_ERRORS:
            print("(stopped after %d errors)" % MAX_ERRORS, file=sys.stderr)
        print("invalid: %d problem(s)" % len(errors), file=sys.stderr)
        return 1

    if bulk is not None:
        try:
            bulk.commit()
        except OSError as e:
            print("check-export: cannot write %s: %s" % (shown(args.bulk), e.strerror), file=sys.stderr)
            return 2

    if not args.quiet:
        c = checker.counts
        print(
            "ok: %d records (%d process, %d event, %d finding) for %s, verification %s%s"
            % (
                lines, c["process"], c["event"], c["finding"], checker.capture,
                checker.header["verification"]["status"],
                ("; bulk body written to %s" % shown(args.bulk)) if args.bulk else "",
            )
        )
    return 0


def guarded_main(argv):
    try:
        return main(argv)
    except Exception as e:  # never a traceback: report a fixed line and fail
        print("check-export: internal error (%s)" % type(e).__name__, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(guarded_main(sys.argv[1:]))
