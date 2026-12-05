//! Defensive ASCII layer around [`runfoil_core::redact::Redactor`], plus the importer's
//! own redaction rules for partial records.
//!
//! The core redactor compares bytes and handles non-ASCII text itself. This module still
//! hands it ASCII only, as a defensive layer whose output the evidence format already
//! depends on (removing it must not change any redacted value):
//!
//! * Events and strings that are pure ASCII are passed through unchanged (fast path).
//! * Otherwise every byte `>= 0x80` (and the escape introducer `0x01` itself) is replaced
//!   by a three-byte escape made of ASCII control characters, redaction runs, and the
//!   escapes are decoded again. Control characters other than tab/LF/CR are neither token
//!   characters nor delimiters in any redaction pattern, exactly like non-ASCII bytes, so
//!   the same values are found and replaced. Replacement boundaries always fall on ASCII
//!   delimiters, never inside an escape.
//! * Lengths recorded in `Redacted { len }` are restored from the original values.
//!
//! Core redacts payload buffers by argument position. A resumed fragment stored without its
//! unfinished part starts at an unknown position, so [`redact_partial_payload`] treats every
//! string-like value of such a record of a payload syscall as payload, and
//! [`redact_orphan_exec`] applies the `execve` argument-vector and environment rules to
//! every array of such an exec fragment.
//!
//! [`redact_stray_payload`] adds the importer's own positional payload rules: text that the
//! traced program wrote into the trace stream lands inside a record of the very call that
//! wrote it (`write(2, "x", 1x) = 1`), so for payload syscalls an unmodeled expression and
//! any argument past the call's argument count are payload; and a socket option value
//! printed as text (`setsockopt`/`getsockopt` argument 3) is payload too.
//!
//! Redaction can lengthen a value (`[REDACTED]` and `[USER]` replace shorter text), so
//! [`redact_record`] finally bounds every argument again by the import's limits
//! ([`bound_args`]): evidence never holds an argument its own persisted limits forbid.

use runfoil_core::digest::hex;
use runfoil_core::model::{Arg, Confidence, Event, EventKind, Family, Outcome, ParseQuality};
use runfoil_core::redact::Redactor;
use runfoil_core::text::truncate_bytes;

use crate::args::{ArgLimits, ArgNotes, MAX_BYTES_ARG_LEN, NOTE_EXPR_TOO_LONG, bytes_to_arg};
use crate::codes::note;
use crate::families::syscall_family;

/// Payload syscalls the importer adds to the core redactor's list
/// ([`runfoil_core::redact::is_payload_syscall`]). Empty while the core list covers every
/// name the importer knows; kept so an importer-only spelling can be added in one place.
const EXTRA_PAYLOAD_SYSCALLS: &[&str] = &[];

/// True for syscalls whose buffers are I/O payload: every name the core redactor treats as
/// payload (by argument position, in iovec arrays or in `value` fields, including the
/// extended-attribute calls and `pread`/`pwrite`), plus [`EXTRA_PAYLOAD_SYSCALLS`].
pub(crate) fn is_payload_syscall(name: &str) -> bool {
    runfoil_core::redact::is_payload_syscall(name) || EXTRA_PAYLOAD_SYSCALLS.contains(&name)
}

/// Replaces every string-like value (`str`, `bytes`, `expr`, also inside arrays, structures
/// and in/out pairs) of a partial payload-syscall record by `redacted { reason: "payload" }`.
/// Descriptors, numbers, symbols, flags and function-like forms are kept. Returns the
/// number of values replaced.
pub(crate) fn redact_partial_payload(ev: &mut Event) -> u64 {
    let n = redact_strings(ev.args.iter_mut().collect());
    if n > 0 {
        ev.redacted = true;
    }
    n
}

/// Argument count of each payload syscall the core redactor knows: arguments at or past it
/// are not part of the call as strace prints it. `keyctl` takes up to five.
const PAYLOAD_ARITY: &[(&str, usize)] = &[
    ("read", 3),
    ("write", 3),
    ("pread64", 4),
    ("pwrite64", 4),
    ("pread", 4),
    ("pwrite", 4),
    ("readv", 3),
    ("writev", 3),
    ("preadv", 4),
    ("pwritev", 4),
    ("preadv2", 5),
    ("pwritev2", 5),
    ("send", 4),
    ("sendto", 6),
    ("recv", 4),
    ("recvfrom", 6),
    ("sendmsg", 3),
    ("recvmsg", 3),
    ("sendmmsg", 4),
    ("recvmmsg", 5),
    ("vmsplice", 4),
    ("process_vm_readv", 6),
    ("process_vm_writev", 6),
    ("msgsnd", 4),
    ("msgrcv", 5),
    ("mq_timedsend", 5),
    ("mq_timedreceive", 5),
    ("add_key", 5),
    ("keyctl", 5),
    ("request_key", 4),
    ("getrandom", 3),
    ("setxattr", 5),
    ("lsetxattr", 5),
    ("fsetxattr", 5),
    ("getxattr", 4),
    ("lgetxattr", 4),
    ("fgetxattr", 4),
    ("setxattrat", 6),
    ("getxattrat", 6),
];

/// Socket-option calls whose option value ([`SOCKOPT_VALUE_INDEX`]) is payload when strace
/// prints it as text (for example a `TCP_MD5SIG` key).
const SOCKOPT_SYSCALLS: &[&str] = &["setsockopt", "getsockopt"];
/// Position of the option value in [`SOCKOPT_SYSCALLS`].
const SOCKOPT_VALUE_INDEX: usize = 3;

/// The importer's positional payload rules, applied before the core redactor when the
/// policy redacts payloads (the core rules then find only markers there):
///
/// * In a payload syscall record ([`is_payload_syscall`]), an `expr` argument is replaced
///   by `redacted { reason: "payload" }`, and so is every argument at or past the call's
///   argument count ([`PAYLOAD_ARITY`]) except `omitted`. Text the traced program wrote to
///   the trace stream is printed inside the record of the call that wrote it, glued to its
///   last argument, so a payload can reach those positions.
/// * In `setsockopt`/`getsockopt`, every string-like value of the option value is payload.
///
/// Returns the number of values replaced.
pub(crate) fn redact_stray_payload(ev: &mut Event) -> u64 {
    if ev.kind != EventKind::Syscall {
        return 0;
    }
    let mut n = 0u64;
    if SOCKOPT_SYSCALLS.contains(&ev.name.as_str())
        && let Some(a) = ev.args.get_mut(SOCKOPT_VALUE_INDEX)
    {
        n += redact_strings(vec![a]);
    }
    if is_payload_syscall(&ev.name) {
        let arity = PAYLOAD_ARITY
            .iter()
            .find(|(name, _)| *name == ev.name)
            .map_or(usize::MAX, |(_, k)| *k);
        for (i, a) in ev.args.iter_mut().enumerate() {
            let len = match &*a {
                Arg::Omitted { .. } | Arg::Redacted { .. } => continue,
                Arg::Expr { .. } => None,
                _ if i < arity => continue,
                Arg::Str { v, .. } => u64::try_from(v.len()).ok(),
                Arg::Bytes { hex: h, .. } => u64::try_from(h.len() / 2).ok(),
                _ => None,
            };
            *a = Arg::Redacted {
                reason: "payload".into(),
                len,
            };
            n += 1;
        }
    }
    if n > 0 {
        ev.redacted = true;
    }
    n
}

/// Applies the `execve` argument-vector rule and (when the policy drops environment values)
/// the environment rule to every top-level array of an exec record stored as an orphan
/// resumed fragment (note `orphan_resume`): its argument positions are unknown, so the
/// core redactor's positional rules would miss them. Arrays that are not argument vectors
/// only lose more: a `NAME=value` element keeps its name.
pub(crate) fn redact_orphan_exec(r: &mut Redactor, ev: &mut Event) {
    if ev.kind != EventKind::Syscall
        || !matches!(ev.name.as_str(), "execve" | "execveat")
        || !ev.notes.iter().any(|n| n == note::ORPHAN_RESUME)
    {
        return;
    }
    let env = r.policy().env_values;
    let mut changed = false;
    for a in ev.args.iter_mut() {
        if !matches!(a, Arg::Array { .. }) {
            continue;
        }
        // execve's argument vector is argument 1, its environment argument 2.
        let positions: &[usize] = if env { &[1, 2] } else { &[1] };
        for &pos in positions {
            let mut args = vec![
                Arg::Omitted { note: None },
                Arg::Omitted { note: None },
                Arg::Omitted { note: None },
            ];
            if let Some(slot) = args.get_mut(pos) {
                std::mem::swap(slot, a);
            }
            let mut tmp = Event {
                id: String::new(),
                seq: 0,
                source: Vec::new(),
                task: 0,
                process: String::new(),
                timestamp: None,
                kind: EventKind::Syscall,
                family: Family::Process,
                name: "execve".into(),
                args,
                ret: None,
                outcome: Outcome::Unknown,
                duration_us: None,
                parse: ParseQuality::Partial,
                confidence: Confidence::Unknown,
                redacted: false,
                notes: Vec::new(),
            };
            redact_event(r, &mut tmp);
            changed |= tmp.redacted;
            if let Some(slot) = tmp.args.get_mut(pos) {
                std::mem::swap(slot, a);
            }
        }
    }
    if changed {
        ev.redacted = true;
    }
}

/// Replaces every string-like value reachable from `stack` (see
/// [`redact_partial_payload`]). Returns the number replaced.
fn redact_strings(mut stack: Vec<&mut Arg>) -> u64 {
    let mut n = 0u64;
    while let Some(a) = stack.pop() {
        let len = match &*a {
            Arg::Str { v, .. } => Some(u64::try_from(v.len()).ok()),
            Arg::Bytes { hex: h, .. } => Some(u64::try_from(h.len() / 2).ok()),
            Arg::Expr { .. } => Some(None),
            _ => None,
        };
        if let Some(len) = len {
            *a = Arg::Redacted {
                reason: "payload".into(),
                len,
            };
            n += 1;
            continue;
        }
        match a {
            Arg::Array { v, .. } => stack.extend(v.iter_mut()),
            Arg::Struct { v, .. } => stack.extend(v.iter_mut().map(|f| &mut f.v)),
            Arg::InOut { before, after } => {
                stack.push(before);
                stack.push(after);
            }
            _ => {}
        }
    }
    n
}

/// Result of [`redact_record`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Redacted {
    /// Limit notes the bounding added to the event: only notes it did not carry yet, so the
    /// caller can report their warnings and completeness reason once.
    pub(crate) added: ArgNotes,
    /// Values replaced by the importer's own rules ([`redact_stray_payload`]), which the
    /// core redactor's count does not include.
    pub(crate) extra: u64,
}

/// Applies the full redaction policy to a record before it is stored (the importer's
/// positional payload rules and orphan exec rule, the syscall-aware event pass, then the
/// unknown syscall name and the return text) and then bounds its arguments by `lim` again
/// ([`bound_args`]).
pub(crate) fn redact_record(r: &mut Redactor, ev: &mut Event, lim: &ArgLimits) -> Redacted {
    let extra = if r.policy().payloads {
        redact_stray_payload(ev)
    } else {
        0
    };
    redact_orphan_exec(r, ev);
    redact_fields(r, ev);
    let cut = bound_args(&mut ev.args, lim);
    let mut added = ArgNotes::default();
    for (flag, code, slot) in [
        (
            cut.args_truncated,
            note::ARGS_TRUNCATED,
            &mut added.args_truncated,
        ),
        (
            cut.string_truncated,
            note::STRING_TRUNCATED,
            &mut added.string_truncated,
        ),
    ] {
        if flag && !ev.notes.iter().any(|n| n == code) {
            ev.notes.push(code.to_string());
            *slot = true;
        }
    }
    if added != ArgNotes::default() {
        ev.notes.sort();
    }
    Redacted { added, extra }
}

/// Keeps every argument within the import's limits after redaction lengthened it.
///
/// * `str` values longer than `max_string_bytes` are cut on a character boundary and marked
///   `truncated` (note `string_truncated`), like strings the parser cuts. The cut removes
///   only a tail of text that was already redacted, so it exposes nothing.
/// * `bytes` values keep at most `min(max_string_bytes, MAX_BYTES_ARG_LEN)` bytes, marked
///   `truncated` (note `string_truncated`); a cut that leaves valid UTF-8 becomes `str`.
/// * Descriptor paths longer than `max_string_bytes` are cut (note `args_truncated`), as
///   the parser cuts long annotations.
/// * `num`, `hex`, `sym` and `expr` text longer than `max_string_bytes`, and flag sets with
///   a token that long, become `omitted` (`expr_too_long`, note `args_truncated`), as the
///   parser stores such text; flag sets keep at most `max_elements` tokens.
/// * Argument lists and containers keep at most `max_elements` entries (redaction never
///   adds any; checked defensively), and field and call names at most
///   `max(max_string_bytes, 1)` bytes, as the parser keeps them.
///
/// Iterative; every node is visited once.
pub(crate) fn bound_args(args: &mut Vec<Arg>, lim: &ArgLimits) -> ArgNotes {
    let mut n = ArgNotes::default();
    let max_str = lim.max_string_bytes;
    let max_name = max_str.max(1);
    let max_bytes = max_str.min(MAX_BYTES_ARG_LEN);
    if args.len() > lim.max_elements {
        args.truncate(lim.max_elements);
        n.args_truncated = true;
    }
    let too_long = || Arg::Omitted {
        note: Some(NOTE_EXPR_TOO_LONG.to_string()),
    };
    let mut stack: Vec<&mut Arg> = args.iter_mut().collect();
    while let Some(a) = stack.pop() {
        match a {
            Arg::Str { v, truncated } => {
                if v.len() > max_str {
                    *v = truncate_bytes(v, max_str).to_string();
                    *truncated = true;
                    n.string_truncated = true;
                }
            }
            Arg::Bytes { hex: h, .. } => {
                if h.len() / 2 > max_bytes {
                    let mut raw = hex_decode(h);
                    raw.truncate(max_bytes);
                    let (cut, _) = bytes_to_arg(raw, true);
                    *a = cut;
                    n.string_truncated = true;
                }
            }
            Arg::Fd { path, .. } => {
                if path.len() > max_str {
                    *path = truncate_bytes(path, max_str).to_string();
                    n.args_truncated = true;
                }
            }
            Arg::Num { v } | Arg::Hex { v } | Arg::Sym { v } | Arg::Expr { v } => {
                if v.len() > max_str {
                    *a = too_long();
                    n.args_truncated = true;
                }
            }
            Arg::Flags { v } => {
                if v.iter().any(|t| t.len() > max_str) {
                    *a = too_long();
                    n.args_truncated = true;
                } else if v.len() > lim.max_elements {
                    v.truncate(lim.max_elements);
                    n.args_truncated = true;
                }
            }
            Arg::Array { v, truncated } => {
                if v.len() > lim.max_elements {
                    v.truncate(lim.max_elements);
                    *truncated = true;
                    n.args_truncated = true;
                }
                stack.extend(v.iter_mut());
            }
            Arg::Struct { v, truncated } => {
                if v.len() > lim.max_elements {
                    v.truncate(lim.max_elements);
                    *truncated = true;
                    n.args_truncated = true;
                }
                for f in v.iter_mut() {
                    if let Some(k) = f.k.as_mut()
                        && k.len() > max_name
                    {
                        *k = truncate_bytes(k, max_name).to_string();
                    }
                    stack.push(&mut f.v);
                }
            }
            Arg::Call { name, args } => {
                if name.len() > max_name {
                    *name = truncate_bytes(name, max_name).to_string();
                }
                if args.len() > lim.max_elements {
                    args.truncate(lim.max_elements);
                    n.args_truncated = true;
                }
                stack.extend(args.iter_mut());
            }
            Arg::InOut { before, after } => {
                stack.push(before);
                stack.push(after);
            }
            Arg::Int { .. } | Arg::Omitted { .. } | Arg::Redacted { .. } => {}
        }
    }
    n
}

/// The redaction passes of [`redact_record`]: the syscall-aware event pass, then the
/// unknown syscall name and the return text.
fn redact_fields(r: &mut Redactor, ev: &mut Event) {
    redact_event(r, ev);
    let mut extra = false;
    if ev.kind == EventKind::Syscall
        && syscall_family(&ev.name).is_none()
        && let Some(red) = redact_text(r, &ev.name)
    {
        ev.name = red;
        extra = true;
    }
    if let Some(ret) = ev.ret.as_mut() {
        if let Some(red) = redact_text(r, &ret.raw) {
            ret.raw = red;
            extra = true;
        }
        if let Some(t) = ret.errno_text.as_ref()
            && let Some(red) = redact_text(r, t)
        {
            ret.errno_text = Some(red);
            extra = true;
        }
    }
    if extra {
        ev.redacted = true;
    }
}

const ESC: u8 = 0x01;
/// Sixteen control characters (excluding tab, LF and CR) used as hex nibbles.
const NIBBLES: [u8; 16] = [
    0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x0b, 0x0c, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14,
];

fn nibble(b: u8) -> u8 {
    NIBBLES.get(usize::from(b & 0x0f)).copied().unwrap_or(0x02)
}

fn nibble_value(b: u8) -> Option<u8> {
    NIBBLES
        .iter()
        .position(|n| *n == b)
        .and_then(|p| u8::try_from(p).ok())
}

/// Escapes every non-ASCII byte and every `ESC` byte.
pub(crate) fn encode_bytes(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for &b in input {
        if b >= 0x80 || b == ESC {
            out.extend_from_slice(&[ESC, nibble(b >> 4), nibble(b)]);
        } else {
            out.push(b);
        }
    }
    out
}

/// Reverses [`encode_bytes`]; incomplete escapes are kept literally.
pub(crate) fn decode_bytes(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0usize;
    while let Some(&b) = input.get(i) {
        if b == ESC
            && let (Some(hi), Some(lo)) = (
                input.get(i + 1).and_then(|x| nibble_value(*x)),
                input.get(i + 2).and_then(|x| nibble_value(*x)),
            )
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(b);
        i += 1;
    }
    out
}

fn encode_str(s: &str) -> String {
    String::from_utf8_lossy(&encode_bytes(s.as_bytes())).into_owned()
}

fn decode_str(s: &str) -> String {
    match String::from_utf8(decode_bytes(s.as_bytes())) {
        Ok(v) => v,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    }
}

fn hex_decode(h: &str) -> Vec<u8> {
    (0..h.len() / 2)
        .filter_map(|i| {
            h.get(i * 2..i * 2 + 2)
                .and_then(|x| u8::from_str_radix(x, 16).ok())
        })
        .collect()
}

/// Redacts free text without panicking on non-ASCII input.
pub(crate) fn redact_text(r: &mut Redactor, s: &str) -> Option<String> {
    if s.is_ascii() {
        return r.redact_text(s);
    }
    r.redact_text(&encode_str(s)).map(|out| decode_str(&out))
}

/// Redacts an argument vector without panicking on non-ASCII input. `cut[i]` marks
/// element `i` as cut short (for example by the live-capture element bound), so the
/// redactor's tail rules for cut text apply to it
/// ([`Redactor::redact_argv_marked`]); missing entries mean "not cut".
pub(crate) fn redact_argv(r: &mut Redactor, argv: &mut [String], cut: &[bool]) -> bool {
    if argv.iter().all(|a| a.is_ascii()) {
        return r.redact_argv_marked(argv, cut);
    }
    for a in argv.iter_mut() {
        *a = encode_str(a);
    }
    let changed = r.redact_argv_marked(argv, cut);
    for a in argv.iter_mut() {
        *a = decode_str(a);
    }
    changed
}

fn arg_is_ascii(args: &[Arg]) -> bool {
    let mut stack: Vec<&Arg> = args.iter().collect();
    while let Some(a) = stack.pop() {
        let ok = match a {
            Arg::Str { v, .. }
            | Arg::Expr { v }
            | Arg::Sym { v }
            | Arg::Num { v }
            | Arg::Hex { v } => v.is_ascii(),
            Arg::Fd { path, .. } => path.is_ascii(),
            // Bytes are invalid UTF-8 and therefore always contain a byte >= 0x80.
            Arg::Bytes { .. } => false,
            Arg::Omitted { note } => note.as_deref().is_none_or(str::is_ascii),
            Arg::Flags { v } => v.iter().all(|f| f.is_ascii()),
            Arg::Array { v, .. } => {
                stack.extend(v.iter());
                true
            }
            Arg::Struct { v, .. } => {
                stack.extend(v.iter().map(|f| &f.v));
                v.iter().all(|f| f.k.as_deref().is_none_or(str::is_ascii))
            }
            Arg::Call { name, args } => {
                stack.extend(args.iter());
                name.is_ascii()
            }
            Arg::InOut { before, after } => {
                stack.push(before);
                stack.push(after);
                true
            }
            Arg::Int { .. } | Arg::Redacted { .. } => true,
        };
        if !ok {
            return false;
        }
    }
    true
}

fn encode_args(args: &mut [Arg]) {
    let mut stack: Vec<&mut Arg> = args.iter_mut().collect();
    while let Some(a) = stack.pop() {
        match a {
            Arg::Str { v, .. }
            | Arg::Expr { v }
            | Arg::Sym { v }
            | Arg::Num { v }
            | Arg::Hex { v } => *v = encode_str(v),
            Arg::Fd { path, .. } => *path = encode_str(path),
            Arg::Bytes { hex: h, .. } => *h = hex(&encode_bytes(&hex_decode(h))),
            Arg::Omitted { note: Some(n) } => *n = encode_str(n),
            Arg::Flags { v } => v.iter_mut().for_each(|f| *f = encode_str(f)),
            Arg::Array { v, .. } => stack.extend(v.iter_mut()),
            Arg::Struct { v, .. } => {
                for f in v.iter_mut() {
                    if let Some(k) = f.k.as_mut() {
                        *k = encode_str(k);
                    }
                    stack.push(&mut f.v);
                }
            }
            Arg::Call { name, args } => {
                *name = encode_str(name);
                stack.extend(args.iter_mut());
            }
            Arg::InOut { before, after } => {
                stack.push(before);
                stack.push(after);
            }
            Arg::Int { .. } | Arg::Omitted { note: None } | Arg::Redacted { .. } => {}
        }
    }
}

/// Decodes every string in `a` (used where no original counterpart is available).
fn decode_args(args: &mut [Arg]) {
    let mut stack: Vec<&mut Arg> = args.iter_mut().collect();
    while let Some(a) = stack.pop() {
        decode_one(a, &mut stack);
    }
}

/// Decodes one node (and queues its children). A `str` whose decoded bytes are not valid
/// UTF-8 becomes `bytes`: the core redactor turns a `bytes` value it rewrote (an escaped
/// non-UTF-8 home path, `/home/<user>/x\xff` → `/home/[USER]/x\xff`) into `str`, because the
/// escaped form is ASCII; decoding restores the original bytes around the replacement.
fn decode_one<'a>(a: &'a mut Arg, stack: &mut Vec<&'a mut Arg>) {
    if let Arg::Str { v, truncated } = &*a {
        let t = *truncated;
        *a = match String::from_utf8(decode_bytes(v.as_bytes())) {
            Ok(v) => Arg::Str { v, truncated: t },
            Err(e) => Arg::Bytes {
                hex: hex(e.as_bytes()),
                truncated: t,
            },
        };
        return;
    }
    match a {
        Arg::Str { .. } => {}
        Arg::Expr { v } | Arg::Sym { v } | Arg::Num { v } | Arg::Hex { v } => {
            *v = decode_str(v);
        }
        Arg::Fd { path, .. } => *path = decode_str(path),
        Arg::Bytes { hex: h, .. } => *h = hex(&decode_bytes(&hex_decode(h))),
        Arg::Omitted { note: Some(n) } => *n = decode_str(n),
        Arg::Flags { v } => v.iter_mut().for_each(|f| *f = decode_str(f)),
        Arg::Array { v, .. } => stack.extend(v.iter_mut()),
        Arg::Struct { v, .. } => {
            for f in v.iter_mut() {
                if let Some(k) = f.k.as_mut() {
                    *k = decode_str(k);
                }
                stack.push(&mut f.v);
            }
        }
        Arg::Call { name, args } => {
            *name = decode_str(name);
            stack.extend(args.iter_mut());
        }
        Arg::InOut { before, after } => {
            stack.push(before);
            stack.push(after);
        }
        Arg::Int { .. } | Arg::Omitted { note: None } | Arg::Redacted { .. } => {}
    }
}

/// Restores decoded strings and original lengths, walking original and redacted trees in
/// parallel (redaction only ever replaces a node by `Redacted`).
fn restore_args(orig: &[Arg], red: &mut [Arg]) {
    let mut stack: Vec<(&Arg, &mut Arg)> = orig.iter().zip(red.iter_mut()).collect();
    let mut loose: Vec<&mut Arg> = Vec::new();
    while let Some((o, r)) = stack.pop() {
        if let Arg::Redacted { len, .. } = r {
            if len.is_some() {
                match o {
                    Arg::Str { v, .. } => *len = u64::try_from(v.len()).ok(),
                    Arg::Bytes { hex: h, .. } => *len = u64::try_from(h.len() / 2).ok(),
                    _ => {}
                }
            }
            continue;
        }
        if matches!((o, &*r), (Arg::Bytes { .. }, Arg::Bytes { .. })) {
            *r = o.clone();
            continue;
        }
        let same_shape = match (o, &*r) {
            (Arg::Array { v: a, .. }, Arg::Array { v: b, .. }) => a.len() == b.len(),
            (Arg::Struct { v: a, .. }, Arg::Struct { v: b, .. }) => a.len() == b.len(),
            (Arg::Call { args: a, .. }, Arg::Call { args: b, .. }) => a.len() == b.len(),
            (Arg::InOut { .. }, Arg::InOut { .. }) => true,
            _ => false,
        };
        if !same_shape {
            loose.push(r);
            continue;
        }
        match (o, r) {
            (Arg::Array { v: ov, .. }, Arg::Array { v: rv, .. }) => {
                stack.extend(ov.iter().zip(rv.iter_mut()));
            }
            (Arg::Struct { v: ov, .. }, Arg::Struct { v: rv, .. }) => {
                for (of, rf) in ov.iter().zip(rv.iter_mut()) {
                    if let Some(k) = rf.k.as_mut() {
                        *k = decode_str(k);
                    }
                    stack.push((&of.v, &mut rf.v));
                }
            }
            (Arg::Call { args: oa, .. }, Arg::Call { name, args: ra }) => {
                *name = decode_str(name);
                stack.extend(oa.iter().zip(ra.iter_mut()));
            }
            (
                Arg::InOut {
                    before: ob,
                    after: oa,
                },
                Arg::InOut {
                    before: rb,
                    after: ra,
                },
            ) => {
                stack.push((ob, rb));
                stack.push((oa, ra));
            }
            (_, r) => loose.push(r),
        }
    }
    while let Some(a) = loose.pop() {
        decode_one(a, &mut loose);
    }
}

/// Applies the full syscall-aware redaction policy to `ev` without panicking.
pub(crate) fn redact_event(r: &mut Redactor, ev: &mut Event) {
    let ret_ascii = ev.ret.as_ref().is_none_or(|x| {
        x.fd_path.as_deref().is_none_or(str::is_ascii)
            && x.annotation.as_deref().is_none_or(str::is_ascii)
    });
    if ret_ascii && arg_is_ascii(&ev.args) {
        r.redact_event(ev);
        return;
    }
    let orig = ev.args.clone();
    encode_args(&mut ev.args);
    if let Some(ret) = ev.ret.as_mut() {
        ret.fd_path = ret.fd_path.as_deref().map(encode_str);
        ret.annotation = ret.annotation.as_deref().map(encode_str);
    }
    r.redact_event(ev);
    if orig.len() == ev.args.len() {
        restore_args(&orig, &mut ev.args);
    } else {
        decode_args(&mut ev.args);
    }
    if let Some(ret) = ev.ret.as_mut() {
        ret.fd_path = ret.fd_path.as_deref().map(decode_str);
        ret.annotation = ret.annotation.as_deref().map(decode_str);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use runfoil_core::model::{
        Confidence, Family, Field, Outcome, ParseQuality, ReturnValue, SourceSpan,
    };
    use runfoil_core::redact::RedactionPolicy;

    const SECRET: &str = "hunter2-unit-marker";

    fn lim() -> ArgLimits {
        ArgLimits::from_parse_limits(&runfoil_core::limits::ParseLimits::default())
    }

    fn s(v: &str) -> Arg {
        Arg::Str {
            v: v.into(),
            truncated: false,
        }
    }

    fn field(k: &str, v: Arg) -> Field {
        Field {
            k: Some(k.into()),
            v,
        }
    }

    fn event(name: &str, args: Vec<Arg>, ret: Option<ReturnValue>) -> Event {
        Event {
            id: "e1".into(),
            seq: 1,
            source: vec![SourceSpan {
                line: 1,
                byte_start: 0,
                byte_end: 1,
            }],
            task: 1,
            process: String::new(),
            timestamp: None,
            kind: EventKind::Syscall,
            family: syscall_family(name).unwrap_or(Family::Other),
            name: name.into(),
            args,
            ret,
            outcome: Outcome::Completed,
            duration_us: None,
            parse: ParseQuality::Complete,
            confidence: Confidence::Verified,
            redacted: false,
            notes: Vec::new(),
        }
    }

    /// Every argument variant, with non-ASCII text and escape bytes in every string slot.
    fn every_variant() -> Vec<Arg> {
        vec![
            s("caf\u{e9}\u{1}"),
            Arg::Expr {
                v: "\u{e9}+1".into(),
            },
            Arg::Sym {
                v: "S\u{e9}".into(),
            },
            Arg::Num {
                v: "1\u{e9}".into(),
            },
            Arg::Hex {
                v: "0x\u{e9}".into(),
            },
            Arg::Fd {
                v: 3,
                path: "/tmp/\u{fc}".into(),
            },
            Arg::Bytes {
                hex: "ff01e9".into(),
                truncated: true,
            },
            Arg::Omitted {
                note: Some("n\u{f6}te".into()),
            },
            Arg::Omitted { note: None },
            Arg::Flags {
                v: vec!["F\u{e9}".into(), "G".into()],
            },
            Arg::Array {
                v: vec![s("\u{2028}"), Arg::Int { v: -1 }],
                truncated: false,
            },
            Arg::Struct {
                v: vec![
                    field("k\u{e9}y", s("v\u{e9}")),
                    Field {
                        k: None,
                        v: s("\u{e9}"),
                    },
                ],
                truncated: false,
            },
            Arg::Call {
                name: "f\u{fc}nc".into(),
                args: vec![s("\u{e9}")],
            },
            Arg::InOut {
                before: Box::new(s("b\u{e9}")),
                after: Box::new(s("a\u{e9}")),
            },
            Arg::Redacted {
                reason: "payload".into(),
                len: Some(3),
            },
        ]
    }

    #[test]
    fn decode_args_reverses_encode_args_for_every_variant() {
        let orig = every_variant();
        let mut args = orig.clone();
        encode_args(&mut args);
        let text = serde_json::to_string(&args).unwrap_or_default();
        assert!(text.is_ascii(), "{text}");
        assert_ne!(args, orig);
        decode_args(&mut args);
        assert_eq!(args, orig);
    }

    #[test]
    fn restore_args_decodes_subtrees_whose_shape_changed() {
        let orig = vec![
            Arg::Array {
                v: vec![s("\u{e9}1"), s("\u{e9}2")],
                truncated: false,
            },
            Arg::Struct {
                v: vec![field("\u{e9}", s("\u{e9}"))],
                truncated: false,
            },
            Arg::Call {
                name: "\u{e9}".into(),
                args: vec![s("\u{e9}")],
            },
            s("\u{e9}"),
        ];
        let mut red = orig.clone();
        encode_args(&mut red);
        // Shapes that differ from the original: a shorter array, a struct where the
        // original had another variant, and a different variant at the top level.
        if let Some(Arg::Array { v, .. }) = red.get_mut(0) {
            v.pop();
        }
        let call = red.remove(2);
        red.insert(2, s(&encode_str("\u{fc}")));
        red.push(call);
        red.swap(3, 4);
        red.truncate(4);
        restore_args(&orig, &mut red);
        assert_eq!(
            red[0],
            Arg::Array {
                v: vec![s("\u{e9}1")],
                truncated: false
            }
        );
        assert_eq!(red[1], orig[1]);
        assert_eq!(red[2], s("\u{fc}"));
        assert_eq!(red[3], orig[2]);
    }

    #[test]
    fn non_ascii_events_are_redacted_and_restored_in_every_slot() {
        let mut r = Redactor::new(RedactionPolicy::default());
        let secret = format!("token={SECRET}");
        let mut ev = event(
            "frob",
            vec![
                Arg::Struct {
                    v: vec![
                        field("n\u{e4}me", s(&format!("\u{e9} {secret}"))),
                        field("password", s("\u{e9}")),
                    ],
                    truncated: false,
                },
                Arg::Call {
                    name: "f\u{fc}nc".into(),
                    args: vec![s(&format!("\u{e9}{secret}"))],
                },
                Arg::InOut {
                    before: Box::new(s("\u{e9}")),
                    after: Box::new(s(&format!("\u{e9} {secret}"))),
                },
            ],
            Some(ReturnValue {
                raw: "3".into(),
                value: Some(3),
                errno: None,
                errno_text: None,
                fd_path: Some(format!("/tmp/\u{fc}/{secret}")),
                annotation: Some(format!("(\u{e9} {secret})")),
            }),
        );
        let added = redact_record(&mut r, &mut ev, &lim()).added;
        assert_eq!(added, ArgNotes::default());
        let text = serde_json::to_string(&ev).unwrap_or_default();
        assert!(!text.contains(SECRET), "{text}");
        assert!(ev.redacted);
        assert!(r.count() >= 5);
        match &ev.args[0] {
            Arg::Struct { v, .. } => {
                assert_eq!(v[0].k.as_deref(), Some("n\u{e4}me"));
                assert!(
                    matches!(&v[1].v, Arg::Redacted { reason, .. } if reason == "secret_field")
                );
            }
            other => panic!("{other:?}"),
        }
        match &ev.args[1] {
            Arg::Call { name, .. } => assert_eq!(name, "f\u{fc}nc"),
            other => panic!("{other:?}"),
        }
        match &ev.args[2] {
            Arg::InOut { before, .. } => assert_eq!(**before, s("\u{e9}")),
            other => panic!("{other:?}"),
        }
        let ret = ev.ret.as_ref().map(|x| x.fd_path.clone());
        assert!(ret.flatten().is_some_and(|p| p.starts_with("/tmp/\u{fc}/")));
    }

    #[test]
    fn partial_payload_replaces_every_string_like_value() {
        let mut ev = event(
            "recvmsg",
            vec![
                Arg::Fd {
                    v: 3,
                    path: "socket:[1]".into(),
                },
                Arg::Struct {
                    v: vec![
                        field(
                            "msg_iov",
                            Arg::Array {
                                v: vec![Arg::Struct {
                                    v: vec![
                                        field("iov_base", s("abc")),
                                        field("iov_len", Arg::Int { v: 3 }),
                                    ],
                                    truncated: false,
                                }],
                                truncated: false,
                            },
                        ),
                        field(
                            "msg_control",
                            Arg::Bytes {
                                hex: "ff00".into(),
                                truncated: false,
                            },
                        ),
                    ],
                    truncated: false,
                },
                Arg::InOut {
                    before: Box::new(Arg::Expr { v: "x+1".into() }),
                    after: Box::new(Arg::Int { v: 1 }),
                },
                Arg::Flags {
                    v: vec!["MSG_DONTWAIT".into()],
                },
            ],
            None,
        );
        assert_eq!(redact_partial_payload(&mut ev), 3);
        assert!(ev.redacted);
        let text = serde_json::to_string(&ev).unwrap_or_default();
        assert!(!text.contains("\"abc\""));
        assert!(!text.contains("ff00"));
        assert!(text.contains("socket:[1]"));
        assert!(text.contains("MSG_DONTWAIT"));
        assert!(text.contains("\"len\":2"));
        let mut quiet = event("read", vec![Arg::Int { v: 3 }], None);
        assert_eq!(redact_partial_payload(&mut quiet), 0);
        assert!(!quiet.redacted);
    }

    #[test]
    fn payload_syscall_list_covers_the_review_families() {
        for name in [
            "read", "recv", "recvfrom", "recvmsg", "recvmmsg", "write", "send", "sendto",
            "sendmsg", "sendmmsg", "pread", "pwrite", "pread64", "pwrite64", "readv", "writev",
            "preadv", "pwritev", "preadv2", "pwritev2",
        ] {
            assert!(is_payload_syscall(name), "{name}");
        }
        assert!(!is_payload_syscall("openat"));
    }

    /// Core CR1: the importer's list is the core redactor's list, so the extended-attribute
    /// calls (whose values core redacts by position or in `value` fields) also get the
    /// whole-record rule for partial records. Every core payload name is covered.
    #[test]
    fn payload_syscalls_include_every_core_name_and_the_xattr_calls() {
        for name in [
            "setxattr",
            "lsetxattr",
            "fsetxattr",
            "getxattr",
            "lgetxattr",
            "fgetxattr",
            "setxattrat",
            "getxattrat",
            "pread",
            "pwrite",
        ] {
            assert!(is_payload_syscall(name), "{name}");
            assert!(runfoil_core::redact::is_payload_syscall(name), "{name}");
        }
        for name in ["listxattr", "removexattr", "openat", "execve", "stat"] {
            assert_eq!(
                is_payload_syscall(name),
                runfoil_core::redact::is_payload_syscall(name),
                "{name}"
            );
        }
    }

    fn limits(max_elements: u32, max_string_bytes: u32) -> ArgLimits {
        ArgLimits::from_parse_limits(&runfoil_core::limits::ParseLimits {
            max_elements,
            max_string_bytes,
            ..runfoil_core::limits::ParseLimits::default()
        })
    }

    #[test]
    fn bound_args_cuts_every_value_redaction_lengthened() {
        let l = limits(3, 8);
        let mut args = vec![
            s("token=[REDACTED]"),
            Arg::Fd {
                v: 3,
                path: "/home/[USER]/x".into(),
            },
            Arg::Array {
                v: vec![
                    Arg::Expr {
                        v: "a=[REDACTED]".into(),
                    },
                    Arg::Sym {
                        v: "[REDACTED]".into(),
                    },
                    Arg::Flags {
                        v: vec!["A".into(), "[REDACTED]".into()],
                    },
                    Arg::Flags {
                        v: vec!["A".into(); 5],
                    },
                ],
                truncated: false,
            },
            Arg::Int { v: 1 },
        ];
        let n = bound_args(&mut args, &l);
        assert!(n.args_truncated && n.string_truncated);
        assert_eq!(args.len(), 3);
        assert_eq!(
            args[0],
            Arg::Str {
                v: "token=[R".into(),
                truncated: true
            }
        );
        assert_eq!(
            args[1],
            Arg::Fd {
                v: 3,
                path: "/home/[U".into()
            }
        );
        let too_long = Arg::Omitted {
            note: Some(NOTE_EXPR_TOO_LONG.into()),
        };
        assert_eq!(
            args[2],
            Arg::Array {
                v: vec![too_long.clone(), too_long.clone(), too_long,],
                truncated: true
            }
        );
        // Within the limits nothing changes.
        let mut ok = vec![
            s("abcdefgh"),
            Arg::Flags {
                v: vec!["A".into(); 3],
            },
        ];
        let before = ok.clone();
        assert_eq!(bound_args(&mut ok, &l), ArgNotes::default());
        assert_eq!(ok, before);
        // Flag sets keep at most max_elements tokens.
        let mut flags = vec![Arg::Flags {
            v: vec!["A".into(); 5],
        }];
        assert!(bound_args(&mut flags, &l).args_truncated);
        assert_eq!(
            flags[0],
            Arg::Flags {
                v: vec!["A".into(); 3]
            }
        );
    }

    #[test]
    fn bound_args_cuts_bytes_and_keeps_the_model_encoding() {
        let l = limits(64, 4);
        // Non-UTF-8 after the cut: stays bytes.
        let mut a = vec![Arg::Bytes {
            hex: "ff6162636465".into(),
            truncated: false,
        }];
        assert!(bound_args(&mut a, &l).string_truncated);
        assert_eq!(
            a[0],
            Arg::Bytes {
                hex: "ff616263".into(),
                truncated: true
            }
        );
        // Valid UTF-8 after the cut: becomes str.
        let mut a = vec![Arg::Bytes {
            hex: "61626364ff".into(),
            truncated: false,
        }];
        assert!(bound_args(&mut a, &l).string_truncated);
        assert_eq!(
            a[0],
            Arg::Str {
                v: "abcd".into(),
                truncated: true
            }
        );
    }

    /// RP-4 at import: a non-UTF-8 home path keeps its bytes (as hex) around `[USER]`, and
    /// the user name is gone in every encoding.
    #[test]
    fn home_redaction_of_bytes_paths_keeps_bytes_encoding() {
        use runfoil_core::redact::RedactionPolicy;
        let mut r = Redactor::new(RedactionPolicy {
            home_paths: true,
            ..RedactionPolicy::default()
        });
        let mut ev = event(
            "openat",
            vec![
                Arg::Sym {
                    v: "AT_FDCWD".into(),
                },
                Arg::Bytes {
                    hex: hex(b"/home/someuser/notes\xff.txt"),
                    truncated: false,
                },
                Arg::Bytes {
                    hex: hex(b"/Users/w\xd1\x88user/z\xff"),
                    truncated: true,
                },
            ],
            None,
        );
        let _ = redact_record(&mut r, &mut ev, &lim());
        assert_eq!(
            ev.args[1],
            Arg::Bytes {
                hex: hex(b"/home/[USER]/notes") + "ff" + &hex(b".txt"),
                truncated: false
            }
        );
        assert_eq!(
            ev.args[2],
            Arg::Bytes {
                hex: hex(b"/Users/[USER]/z") + "ff",
                truncated: true
            }
        );
        let text = serde_json::to_string(&ev).unwrap_or_default();
        assert!(!text.contains("someuser") && !text.contains(&hex(b"someuser")));
        assert!(!text.contains(&hex(b"user/")), "{text}");
        assert!(ev.redacted);
        assert_eq!(r.count(), 2);
    }

    #[test]
    fn round_trip() {
        for s in [
            "",
            "abc",
            "é",
            "\u{1}x\u{1}",
            "日本語/パス",
            "\u{FFFD}\u{1}\u{2}",
        ] {
            assert_eq!(decode_str(&encode_str(s)), s);
            assert!(encode_str(s).is_ascii());
        }
        let raw = [0x00u8, 0x01, 0x7f, 0x80, 0xff];
        assert_eq!(decode_bytes(&encode_bytes(&raw)), raw);
    }

    #[test]
    fn non_ascii_text_is_redacted_without_panic() {
        let mut r = Redactor::new(RedactionPolicy::default());
        let out = redact_text(&mut r, "café password=sécret more").unwrap();
        assert_eq!(out, "café password=[REDACTED] more");
        assert_eq!(redact_text(&mut r, "/home/josé/x"), None);
        let mut argv = vec!["é".to_string(), "--password".into(), "sécret".into()];
        assert!(redact_argv(&mut r, &mut argv, &[]));
        assert_eq!(argv, vec!["é", "--password", "[REDACTED]"]);
    }
}
